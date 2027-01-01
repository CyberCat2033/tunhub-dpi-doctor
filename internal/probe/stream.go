package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"time"
)

const (
	streamSmallBytes = 1024
	streamLargeBytes = 65536
)

// ProbeStream runs a 1 KiB header/small probe followed by a 64 KiB stream probe
// to detect TSPU/DPI mid-stream resets after 16–32 KiB or aggressive throttling.
func ProbeStream(
	ctx context.Context,
	target StreamTarget,
	allowDoHOnBlocked bool,
	lookupDoH func(context.Context, string) ([]netip.Addr, error),
) StreamResult {
	res := StreamResult{
		Label:       target.Label,
		Host:        target.Host,
		TargetBytes: streamLargeBytes,
	}

	var (
		ip  netip.Addr
		err error
	)
	if target.PinnedIP.IsValid() {
		if ClassifyIP(target.PinnedIP) != IPPublic {
			res.Status = "ssrf_blocked"
			res.Detail = ErrSSRFBlocked.Error()
			return res
		}
		ip = target.PinnedIP.Unmap()
	} else {
		resolveCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		ip, _, _, _, err = ResolveSafePublicIP(resolveCtx, target.Host, allowDoHOnBlocked, nil, lookupDoH)
		cancel()
		if err != nil {
			if errors.Is(err, ErrSSRFBlocked) {
				res.Status = "ssrf_blocked"
			} else {
				res.Status = "blocked"
			}
			res.Detail = compactErr(err)
			return res
		}
	}
	res.ResolvedIP = ip.String()

	client := pinnedHTTPSClient(ip, target.Host)
	defer client.CloseIdleConnections()

	// 1. Small 1 KiB probe (establishes baseline reachability before 16 KB threshold).
	smallPath := target.SmallPath
	useRange := smallPath == ""
	if smallPath == "" {
		smallPath = target.Path
	}
	smallBytes, smallMs, smallErr := fetchBounded(ctx, client, "https://"+target.Host+smallPath, streamSmallBytes, useRange, 3500*time.Millisecond)
	res.SmallBytes = smallBytes
	res.SmallMs = smallMs
	smallOK := smallErr == nil && smallBytes > 0

	if !smallOK {
		res.Status, res.SpeedKBps, res.Detail = ClassifyStream(false, smallBytes, smallMs, 0, streamLargeBytes, 0, smallErr)
		return res
	}

	// 2. Large 64 KiB probe to expose mid-stream TSPU cutoff after ~16 KB.
	largeBytes, largeMs, largeErr := fetchBounded(ctx, client, "https://"+target.Host+target.Path, streamLargeBytes, target.SmallPath == "", 5500*time.Millisecond)
	res.LargeBytes = largeBytes
	res.LargeMs = largeMs
	res.Status, res.SpeedKBps, res.Detail = ClassifyStream(true, smallBytes, smallMs, largeBytes, streamLargeBytes, largeMs, largeErr)
	return res
}

func pinnedHTTPSClient(ip netip.Addr, serverName string) *http.Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	tr := &http.Transport{
		DialContext: func(c context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(c, "tcp", net.JoinHostPort(ip.String(), "443"))
		},
		TLSClientConfig: &tls.Config{
			ServerName: serverName,
			MinVersion: tls.VersionTLS12,
		},
		DisableCompression: true, // Measure real wire payload bytes cleanly.
		DisableKeepAlives:  true,
		ForceAttemptHTTP2:  true,
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func fetchBounded(ctx context.Context, client *http.Client, url string, maxBytes int, sendRange bool, timeout time.Duration) (int, int64, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("User-Agent", "TunHub-DPI-Doctor/1.0")
	if sendRange {
		req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", maxBytes-1))
	}

	t0 := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, time.Since(t0).Milliseconds(), err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, time.Since(t0).Milliseconds(), fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	buf := make([]byte, 4096)
	total := 0
	for total < maxBytes {
		want := min(len(buf), maxBytes-total)
		n, rerr := resp.Body.Read(buf[:want])
		total += n
		if rerr != nil {
			elapsed := time.Since(t0).Milliseconds()
			if errors.Is(rerr, io.EOF) {
				return total, elapsed, nil
			}
			return total, elapsed, rerr
		}
	}
	return total, time.Since(t0).Milliseconds(), nil
}

// ClassifyStream distinguishes clean 64 KiB delivery, 16–32 KiB TSPU cutoffs, and severe throttling.
func ClassifyStream(smallOK bool, smallBytes int, smallMs int64, largeBytes, targetBytes int, largeMs int64, err error) (status string, speedKBps float64, detail string) {
	if !smallOK {
		return "blocked", 0, fmt.Sprintf("1 KiB probe failed before stream start (%s)", compactErr(err))
	}

	secs := float64(max(largeMs, 1)) / 1000.0
	speedKBps = math.Round((float64(largeBytes)/1024.0/secs)*10) / 10

	if err != nil {
		if largeBytes >= 16*1024 && largeBytes <= 32*1024 && largeBytes < targetBytes {
			return "cutoff_16kb", speedKBps, fmt.Sprintf("1 KiB passed (%d ms) but 64 KiB stalled/reset at %.1f KiB (%s)", smallMs, float64(largeBytes)/1024.0, compactErr(err))
		}
		if largeBytes > 0 {
			return "incomplete", speedKBps, fmt.Sprintf("1 KiB passed (%d ms) but stream aborted at %d bytes (%s)", smallMs, largeBytes, compactErr(err))
		}
		return "incomplete", speedKBps, fmt.Sprintf("1 KiB passed (%d ms) but 64 KiB request failed (%s)", smallMs, compactErr(err))
	}

	if largeBytes >= targetBytes {
		if speedKBps < 24 || (largeMs > 4000 && smallMs < 600) {
			return "throttled", speedKBps, fmt.Sprintf("Completed %.1f KiB slowly in %d ms (%.1f KB/s) — severe throttling suspected", float64(largeBytes)/1024.0, largeMs, speedKBps)
		}
		return "ok", speedKBps, fmt.Sprintf("64 KiB delivered cleanly in %d ms (%.1f KB/s)", largeMs, speedKBps)
	}

	// Server returned a short response cleanly without error (e.g. small landing page on custom domain).
	return "short", speedKBps, fmt.Sprintf("Delivered %d bytes cleanly in %d ms (endpoint body smaller than 64 KiB)", largeBytes, largeMs)
}
