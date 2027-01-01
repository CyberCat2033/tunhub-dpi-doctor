package probe

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

type dohEndpoint struct {
	name       string
	ip         string
	serverName string
	pathPrefix string
}

var dohEndpoints = []dohEndpoint{
	{name: "Cloudflare DoH (1.1.1.1)", ip: "1.1.1.1", serverName: "cloudflare-dns.com", pathPrefix: "/dns-query?type=A&name="},
	{name: "Google DoH (8.8.8.8)", ip: "8.8.8.8", serverName: "dns.google", pathPrefix: "/resolve?type=A&name="},
}

type dohJSONResponse struct {
	Status int `json:"Status"`
	Answer []struct {
		Type int    `json:"type"`
		Data string `json:"data"`
	} `json:"Answer"`
}

// QueryDoH resolves A records for domain over direct-IP DoH to avoid circular DNS poisoning.
func QueryDoH(ctx context.Context, domain string) (ips []netip.Addr, provider string, latencyMs int64, rcode int, err error) {
	var lastErr error
	for _, ep := range dohEndpoints {
		epCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		resIPs, ms, rc, e := querySingleDoH(epCtx, ep, domain)
		cancel()
		if e == nil {
			return resIPs, ep.name, ms, rc, nil
		}
		lastErr = e
	}
	if lastErr == nil {
		lastErr = errors.New("all DoH providers failed")
	}
	return nil, "", 0, -1, lastErr
}

func querySingleDoH(ctx context.Context, ep dohEndpoint, domain string) ([]netip.Addr, int64, int, error) {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	tr := &http.Transport{
		DialContext: func(c context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(c, "tcp4", net.JoinHostPort(ep.ip, "443"))
		},
		TLSClientConfig: &tls.Config{
			ServerName: ep.serverName,
			MinVersion: tls.VersionTLS12,
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	reqURL := "https://" + ep.serverName + ep.pathPrefix + url.QueryEscape(domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, 0, -1, err
	}
	req.Header.Set("Accept", "application/dns-json")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, time.Since(start).Milliseconds(), -1, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, time.Since(start).Milliseconds(), -1, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return nil, elapsed, -1, err
	}
	var parsed dohJSONResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, elapsed, -1, err
	}
	var ips []netip.Addr
	for _, ans := range parsed.Answer {
		if ans.Type == 1 || ans.Type == 28 {
			if addr, parseErr := netip.ParseAddr(strings.TrimSpace(ans.Data)); parseErr == nil {
				ips = append(ips, addr.Unmap())
			}
		}
	}
	return ips, elapsed, parsed.Status, nil
}

// ProbeDNS compares system DNS against DoH for domain and verifies mismatched public IPs via TLS cert.
func ProbeDNS(ctx context.Context, domain string) DNSResult {
	sysLookup := func(c context.Context, d string) ([]netip.Addr, int64, error) {
		c, cancel := context.WithTimeout(c, 3*time.Second)
		defer cancel()
		t0 := time.Now()
		ips, err := net.DefaultResolver.LookupNetIP(c, "ip4", d)
		if err != nil || len(ips) == 0 {
			ips, err = net.DefaultResolver.LookupNetIP(c, "ip", d)
		}
		return ips, time.Since(t0).Milliseconds(), err
	}
	return probeDNSWithDeps(ctx, domain, sysLookup, QueryDoH)
}

func probeDNSWithDeps(
	ctx context.Context,
	domain string,
	sysLookup func(context.Context, string) ([]netip.Addr, int64, error),
	dohQuery func(context.Context, string) ([]netip.Addr, string, int64, int, error),
) DNSResult {
	var (
		sysIPs []netip.Addr
		sysErr error
		sysMs  int64

		dohIPs []netip.Addr
		dohErr error
		dohMs  int64
		dohPrv string
		rcode  int
	)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		sysIPs, sysMs, sysErr = sysLookup(ctx, domain)
	}()
	go func() {
		defer wg.Done()
		dohIPs, dohPrv, dohMs, rcode, dohErr = dohQuery(ctx, domain)
	}()
	wg.Wait()

	certCheck := func(ip netip.Addr) bool {
		c, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
		defer cancel()
		d := &net.Dialer{Timeout: 1200 * time.Millisecond}
		conn, err := d.DialContext(c, "tcp", net.JoinHostPort(ip.String(), "443"))
		if err != nil {
			return false
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		tc := tls.Client(conn, &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12})
		return tc.HandshakeContext(c) == nil
	}

	return ClassifyDNSDiff(domain, sysIPs, sysErr, sysMs, dohIPs, dohErr, dohMs, dohPrv, rcode, certCheck)
}

// ClassifyDNSDiff compares system DNS vs DoH results without false positives on CDN GeoDNS.
func ClassifyDNSDiff(
	domain string,
	sysIPs []netip.Addr,
	sysErr error,
	sysMs int64,
	dohIPs []netip.Addr,
	dohErr error,
	dohMs int64,
	dohProvider string,
	dohRcode int,
	verifyCert func(netip.Addr) bool,
) DNSResult {
	res := DNSResult{
		Domain:      domain,
		SystemIPs:   addrsToStrings(sysIPs),
		DoHIPs:      addrsToStrings(dohIPs),
		SystemMs:    sysMs,
		DoHMs:       dohMs,
		DoHProvider: dohProvider,
	}

	// 1. Check for Fake-IP VPN (198.18.0.0/15) first — never treat VPN Fake-IP as ISP poisoning.
	for _, ip := range sysIPs {
		if ClassifyIP(ip) == IPFakeIP {
			res.Status = "fake_ip"
			res.Detail = fmt.Sprintf("System resolver returned %s (198.18.0.0/15 Fake-IP TUN mode)", ip.Unmap())
			return res
		}
	}

	// 2. System lookup failed while DoH returned valid public records -> NXDOMAIN hijack or DNS drop.
	if sysErr != nil || len(sysIPs) == 0 {
		if dohErr == nil && dohRcode == 0 && len(dohIPs) > 0 {
			res.Status = "nxdomain_hijack"
			res.Detail = fmt.Sprintf("System DNS failed (%s) while %s resolved %s", compactErr(sysErr), dohProvider, res.DoHIPs[0])
			return res
		}
		res.Status = "error"
		res.Detail = fmt.Sprintf("Both system DNS and DoH failed (%s)", compactErr(sysErr))
		return res
	}

	// 3. System returned a private/loopback/bogon sinkhole IP (e.g., 127.0.0.1, 0.0.0.0, 10.x).
	for _, ip := range sysIPs {
		if ClassifyIP(ip) == IPBlocked {
			res.Status = "poisoned"
			res.Detail = fmt.Sprintf("System DNS returned sinkhole/private IP %s instead of public address", ip.Unmap())
			return res
		}
	}

	// 4. DoH failed while system DNS succeeded with a public IP.
	if dohErr != nil || len(dohIPs) == 0 {
		res.Status = "doh_blocked"
		res.Detail = fmt.Sprintf("System DNS resolved %s, but DoH endpoints were unreachable (%s)", res.SystemIPs[0], compactErr(dohErr))
		return res
	}

	// 5. Same IP or same /16 prefix -> clean match.
	if sharesSubnet16(sysIPs, dohIPs) {
		res.Status = "clean"
		res.Detail = fmt.Sprintf("System DNS matches %s (%s)", dohProvider, res.SystemIPs[0])
		return res
	}

	// 6. Disjoint public IPs: distinguish regional CDN GeoDNS from ISP IP substitution using TLS cert.
	if verifyCert != nil && verifyCert(sysIPs[0].Unmap()) {
		res.Status = "clean"
		res.CertVerified = true
		res.Detail = fmt.Sprintf("Regional CDN IP %s differs from DoH (%s) but passed TLS cert check", res.SystemIPs[0], res.DoHIPs[0])
		return res
	}

	res.Status = "poisoned"
	res.Detail = fmt.Sprintf("System IP %s differs from DoH (%s) and failed TLS certificate verification", res.SystemIPs[0], res.DoHIPs[0])
	return res
}

func sharesSubnet16(a, b []netip.Addr) bool {
	for _, x := range a {
		ux := x.Unmap()
		for _, y := range b {
			uy := y.Unmap()
			if ux == uy {
				return true
			}
			if ux.Is4() && uy.Is4() {
				xb, yb := ux.As4(), uy.As4()
				if xb[0] == yb[0] && xb[1] == yb[1] {
					return true
				}
			}
		}
	}
	return false
}

func addrsToStrings(addrs []netip.Addr) []string {
	if len(addrs) == 0 {
		return nil
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.Unmap().String())
	}
	return out
}

func compactErr(err error) string {
	if err == nil {
		return "unknown error"
	}
	msg := err.Error()
	if len(msg) > 120 {
		return msg[:117] + "..."
	}
	return msg
}
