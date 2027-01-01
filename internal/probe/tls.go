package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ProbeTLS executes a pinned-IP TCP + TLS 1.3/1.2 SNI handshake and classifies DPI block signatures.
func ProbeTLS(
	ctx context.Context,
	spec TargetSpec,
	allowDoHOnBlocked bool,
	lookupDoH func(context.Context, string) ([]netip.Addr, error),
) TLSResult {
	port := spec.Port
	if port <= 0 {
		port = 443
	}
	target := spec.Host
	if port != 443 {
		target = net.JoinHostPort(spec.Host, strconv.Itoa(port))
	}
	res := TLSResult{
		Target:     target,
		Host:       spec.Host,
		Port:       port,
		IsBaseline: spec.IsBaseline,
		IsCustom:   spec.IsCustom,
	}

	var (
		ip     netip.Addr
		source string
		err    error
	)
	if spec.PinnedIP.IsValid() {
		if ClassifyIP(spec.PinnedIP) != IPPublic {
			res.IPSource = "blocked"
			res.Status = "ssrf_blocked"
			res.Detail = ErrSSRFBlocked.Error()
			return res
		}
		ip = spec.PinnedIP.Unmap()
		source = spec.PinnedSource
		if source == "" {
			source = "pinned"
		}
	} else {
		resolveCtx, resolveCancel := context.WithTimeout(ctx, 3*time.Second)
		ip, source, _, _, err = ResolveSafePublicIP(resolveCtx, spec.Host, allowDoHOnBlocked, nil, lookupDoH)
		resolveCancel()
		if err != nil {
			res.IPSource = source
			switch {
			case errors.Is(err, ErrSSRFBlocked):
				res.Status = "ssrf_blocked"
				res.Detail = err.Error()
			case errors.Is(err, ErrFakeIPOnly), errors.Is(err, ErrFakeIPTarget):
				res.Status = "fake_ip_only"
				res.Detail = err.Error()
			default:
				res.Status = "error"
				res.Detail = compactErr(err)
			}
			return res
		}
	}
	res.ResolvedIP = ip.String()
	res.IPSource = source

	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	t0 := time.Now()
	dialer := &net.Dialer{Timeout: 3500 * time.Millisecond}
	tcpCtx, tcpCancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	conn, err := dialer.DialContext(tcpCtx, "tcp", addr)
	tcpCancel()
	res.TCPMs = time.Since(t0).Milliseconds()
	if err != nil {
		res.TotalMs = res.TCPMs
		res.Status, res.Detail = ClassifyTLSError(err, "tcp")
		return res
	}
	defer conn.Close()

	tlsStart := time.Now()
	tlsCtx, tlsCancel := context.WithTimeout(ctx, 4*time.Second)
	defer tlsCancel()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
	}
	// Go checks the IP SAN for a literal and omits the SNI extension.
	cfg.ServerName = spec.Host
	tlsConn := tls.Client(conn, cfg)
	if err := tlsConn.HandshakeContext(tlsCtx); err != nil {
		res.TLSMs = time.Since(tlsStart).Milliseconds()
		res.TotalMs = time.Since(t0).Milliseconds()
		res.Status, res.Detail = ClassifyTLSError(err, "tls")
		return res
	}

	res.TLSMs = time.Since(tlsStart).Milliseconds()
	res.TotalMs = time.Since(t0).Milliseconds()
	state := tlsConn.ConnectionState()
	res.Status = "ok"
	res.TLSVersion = tlsVersionName(state.Version)
	res.ALPN = state.NegotiatedProtocol
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		if cert.Subject.CommonName != "" {
			res.CertSubject = cert.Subject.CommonName
		} else if len(cert.DNSNames) > 0 {
			res.CertSubject = cert.DNSNames[0]
		}
	}
	res.Detail = fmt.Sprintf("%s handshake succeeded in %d ms (TCP %d ms + TLS %d ms)", res.TLSVersion, res.TotalMs, res.TCPMs, res.TLSMs)
	return res
}

// ClassifyTLSError maps low-level network and X.509 errors to concrete DPI block signatures.
func ClassifyTLSError(err error, stage string) (status, detail string) {
	if err == nil {
		return "ok", "Handshake succeeded"
	}

	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &certInvalid) {
		return "mitm_cert", fmt.Sprintf("Certificate verification failed: %s", compactErr(err))
	}

	var netErr net.Error
	isTimeout := errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout())
	isReset := errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
	isRefused := errors.Is(err, syscall.ECONNREFUSED)
	lower := strings.ToLower(err.Error())

	if stage == "tcp" {
		if isRefused || isReset || strings.Contains(lower, "connection refused") || strings.Contains(lower, "connection reset") {
			return "tcp_reset", fmt.Sprintf("TCP Blocked / Reset before TLS (%s)", compactErr(err))
		}
		if isTimeout || strings.Contains(lower, "timeout") {
			return "tcp_blocked", "TCP Blocked / Blackhole (SYN timeout)"
		}
		return "tcp_blocked", fmt.Sprintf("TCP Blocked (%s)", compactErr(err))
	}

	if isReset || strings.Contains(lower, "connection reset") || strings.Contains(lower, "eof") || strings.Contains(lower, "broken pipe") {
		return "tls_reset", "TLS connection closed or reset during handshake"
	}
	if isTimeout || strings.Contains(lower, "timeout") {
		return "tls_timeout", "TLS handshake timed out"
	}
	if strings.Contains(lower, "remote error: tls:") || strings.Contains(lower, "alert") {
		return "tls_alert", fmt.Sprintf("TLS fatal alert (%s)", compactErr(err))
	}
	return "error", compactErr(err)
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
