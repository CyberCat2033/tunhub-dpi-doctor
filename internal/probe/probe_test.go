package probe

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"tunhub-dpi-doctor/internal/session"
)

func TestClassifyIPAndSSRF(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.255.255.254", "0.0.0.0",
		"10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.1.1",
		"100.64.0.1", "100.127.255.254", // CGNAT
		"169.254.169.254", // Cloud metadata
		"::1", "::", "fc00::1", "fd12:3456::1", "fe80::1", "ff02::1",
		"::ffff:169.254.169.254", "::ffff:127.0.0.1", "::ffff:10.0.0.5",
		"fe80::1%eth0", "2606:4700:4700::1111%eth0", "::ffff:1.1.1.1%lo", "::ffff:198.18.0.1%eth0",
		"2002:7f00:0001::1", "2002:a9fe:a9fe::1", "::ffff:0:127.0.0.1", "::ffff:0:0:1",
		"64:ff9b:1::1", "2001:2::1", "2001:10::1", "2001:20::1",
	}
	for _, s := range blocked {
		ip := netip.MustParseAddr(s)
		if got := ClassifyIP(ip); got != IPBlocked {
			t.Errorf("ClassifyIP(%s) = %s, want blocked", s, got)
		}
	}

	fakeIPs := []string{"198.18.0.1", "198.18.42.99", "198.19.255.254", "::ffff:198.18.0.2"}
	for _, s := range fakeIPs {
		ip := netip.MustParseAddr(s)
		if got := ClassifyIP(ip); got != IPFakeIP {
			t.Errorf("ClassifyIP(%s) = %s, want fake_ip", s, got)
		}
	}

	public := []string{"1.1.1.1", "8.8.8.8", "104.16.132.229", "140.82.121.4", "2606:4700:4700::1111"}
	for _, s := range public {
		ip := netip.MustParseAddr(s)
		if got := ClassifyIP(ip); got != IPPublic {
			t.Errorf("ClassifyIP(%s) = %s, want public", s, got)
		}
	}
}

func TestParseTarget(t *testing.T) {
	h, p, err := ParseTarget("https://Discord.com:8443/channels", 443)
	if err != nil || h != "discord.com" || p != 8443 {
		t.Fatalf("ParseTarget valid = (%q, %d, %v)", h, p, err)
	}
	h, p, err = ParseTarget("1.1.1.1", 443)
	if err != nil || h != "1.1.1.1" || p != 443 {
		t.Fatalf("ParseTarget public IP = (%q, %d, %v)", h, p, err)
	}

	// Fake-IP literal must return ErrFakeIPTarget cleanly.
	if _, _, err := ParseTarget("198.18.0.15", 443); !errors.Is(err, ErrFakeIPTarget) {
		t.Fatalf("expected ErrFakeIPTarget, got %v", err)
	}

	for _, bad := range []string{
		"localhost", "sub.localhost", "printer.local", "meta.internal",
		"127.0.0.1", "169.254.169.254", "10.0.0.1:443", "[::1]:443", "192.168.0.1",
		"[2606:4700:4700::1111%eth0]:443", "[2002:7f00:0001::1]:443", "[64:ff9b:1::1]:443",
	} {
		if _, _, err := ParseTarget(bad, 443); !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("ParseTarget(%q) err=%v, want ErrSSRFBlocked", bad, err)
		}
	}
	for _, invalid := range []string{
		"user@cloudflare.com", "", "bad host", "example.com:99999", "singlelabel", "bad_host.com", "example..com",
	} {
		if _, _, err := ParseTarget(invalid, 443); !errors.Is(err, ErrInvalidTarget) {
			t.Errorf("ParseTarget(%q) err=%v, want ErrInvalidTarget", invalid, err)
		}
	}
}

func TestResolveSafePublicIPFakeIPAndSSRF(t *testing.T) {
	ctx := t.Context()

	// Fake-IP detected + DoH fallback yields public IP transparently.
	ip, src, fakeIP, sample, err := ResolveSafePublicIP(
		ctx,
		"discord.com",
		false,
		func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.18.0.42")}, nil
		},
		func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("162.159.135.232")}, nil
		},
	)
	if err != nil || !fakeIP || sample != "198.18.0.42" || src != "doh" || ip.String() != "162.159.135.232" {
		t.Fatalf("fake-ip fallback failed: ip=%v src=%s fake=%v sample=%s err=%v", ip, src, fakeIP, sample, err)
	}

	// Fake-IP without DoH returns ErrFakeIPOnly cleanly (not ErrSSRFBlocked).
	_, _, fakeIP, _, err = ResolveSafePublicIP(
		ctx,
		"discord.com",
		false,
		func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.18.0.9")}, nil
		},
		func(context.Context, string) ([]netip.Addr, error) {
			return nil, errors.New("doh blocked")
		},
	)
	if !fakeIP || !errors.Is(err, ErrFakeIPOnly) {
		t.Fatalf("expected ErrFakeIPOnly, got fake=%v err=%v", fakeIP, err)
	}

	// Custom target resolving to cloud metadata IP is strictly blocked even if DoH would return public.
	_, _, _, _, err = ResolveSafePublicIP(
		ctx,
		"evil-rebind.example.com",
		false,
		func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		},
		func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		},
	)
	if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on metadata IP, got %v", err)
	}

	// P0 #2b: mixed Fake-IP + blocked IP (198.18.0.1 + 127.0.0.1) MUST NEVER bypass SSRF.
	dohCalled := false
	_, _, _, _, err = ResolveSafePublicIP(
		ctx,
		"mixed-evil.example.com",
		false,
		func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("198.18.0.1"),
				netip.MustParseAddr("127.0.0.1"),
			}, nil
		},
		func(context.Context, string) ([]netip.Addr, error) {
			dohCalled = true
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		},
	)
	if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on mixed Fake-IP + loopback, got %v", err)
	}
	if dohCalled {
		t.Fatal("DoH fallback must not run when mixed Fake-IP + blocked IP fails strict SSRF")
	}
}

func TestProbeCustomPinsResolvedIPAndCachesDoH(t *testing.T) {
	pinned := netip.MustParseAddr("104.16.132.229")
	var sysCalls, dohCalls atomic.Int32
	var tlsIP, quicIP, streamIP netip.Addr

	runner := &RealRunner{
		lookupSystem: func(context.Context, string) ([]netip.Addr, error) {
			if sysCalls.Add(1) == 1 {
				return []netip.Addr{netip.MustParseAddr("198.18.0.42")}, nil
			}
			// Simulate DNS rebinding to loopback on any second lookup!
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		queryDoH: func(context.Context, string) ([]netip.Addr, string, int64, int, error) {
			dohCalls.Add(1)
			return []netip.Addr{pinned}, "Test DoH", 12, 0, nil
		},
		probeTLS: func(_ context.Context, spec TargetSpec, _ bool, lookupDoH func(context.Context, string) ([]netip.Addr, error)) TLSResult {
			if lookupDoH != nil {
				t.Errorf("ProbeTLS should receive nil lookupDoH when IP is pinned")
			}
			tlsIP = spec.PinnedIP
			return TLSResult{Target: spec.Host, Host: spec.Host, Port: spec.Port, ResolvedIP: spec.PinnedIP.String(), Status: "ok"}
		},
		probeQUIC: func(_ context.Context, spec TargetSpec, _ bool, lookupDoH func(context.Context, string) ([]netip.Addr, error)) QUICResult {
			if lookupDoH != nil {
				t.Errorf("ProbeQUIC should receive nil lookupDoH when IP is pinned")
			}
			quicIP = spec.PinnedIP
			return QUICResult{Host: spec.Host, Port: spec.Port, ResolvedIP: spec.PinnedIP.String(), Status: "ok"}
		},
		probeStream: func(_ context.Context, target StreamTarget, _ bool, lookupDoH func(context.Context, string) ([]netip.Addr, error)) StreamResult {
			if lookupDoH != nil {
				t.Errorf("ProbeStream should receive nil lookupDoH when IP is pinned")
			}
			streamIP = target.PinnedIP
			return StreamResult{Label: target.Label, Host: target.Host, ResolvedIP: target.PinnedIP.String(), Status: "ok"}
		},
	}

	rep, err := runner.ProbeCustom(t.Context(), "discord.com")
	if err != nil {
		t.Fatalf("ProbeCustom failed: %v", err)
	}
	if rep.ResolvedIP != pinned.String() {
		t.Fatalf("ResolvedIP = %q, want %q", rep.ResolvedIP, pinned.String())
	}
	if sysCalls.Load() != 1 {
		t.Fatalf("system DNS called %d times, want 1 (zero TOCTOU)", sysCalls.Load())
	}
	if dohCalls.Load() != 1 {
		t.Fatalf("DoH called %d times, want 1 (zero 5x amplification)", dohCalls.Load())
	}
	if tlsIP != pinned || quicIP != pinned || streamIP != pinned {
		t.Fatalf("pillars did not receive exact pinned IP: tls=%v quic=%v stream=%v", tlsIP, quicIP, streamIP)
	}

	// Defensive check: direct calls with blocked PinnedIP must reject without dialing.
	badIP := netip.MustParseAddr("127.0.0.1")
	if r := ProbeTLS(t.Context(), TargetSpec{Host: "example.com", Port: 443, PinnedIP: badIP}, false, nil); r.Status != "ssrf_blocked" {
		t.Fatalf("ProbeTLS accepted blocked PinnedIP: %+v", r)
	}
	if r := ProbeQUIC(t.Context(), TargetSpec{Host: "example.com", Port: 443, PinnedIP: badIP}, false, nil); r.Status != "ssrf_blocked" {
		t.Fatalf("ProbeQUIC accepted blocked PinnedIP: %+v", r)
	}
	if r := ProbeStream(t.Context(), StreamTarget{Label: "example.com", Host: "example.com", Path: "/", PinnedIP: badIP}, false, nil); r.Status != "ssrf_blocked" {
		t.Fatalf("ProbeStream accepted blocked PinnedIP: %+v", r)
	}
}

func TestQUICProbeImmediateCancellation(t *testing.T) {
	// Blackhole local UDP listener never replies; cancelling ctx must unblock conn.Read immediately.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	conn, err := net.Dial("udp4", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		time.Sleep(35 * time.Millisecond)
		cancel()
	}()

	t0 := time.Now()
	res := probeQUICOverConn(ctx, conn, QUICResult{Host: "example.com", Port: 443, ReplyType: "none"})
	elapsed := time.Since(t0)
	if res.Status != "error" || res.Detail != "Probe cancelled" {
		t.Fatalf("unexpected cancelled QUIC result: %+v", res)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("QUIC cancellation took %v (expected immediate unblock via context.AfterFunc)", elapsed)
	}
}

func TestClassifyDNSDiff(t *testing.T) {
	pubCF := []netip.Addr{netip.MustParseAddr("104.16.132.229")}
	pubCF2 := []netip.Addr{netip.MustParseAddr("104.16.133.229")}
	pubOther := []netip.Addr{netip.MustParseAddr("185.199.108.153")}

	if r := ClassifyDNSDiff("discord.com", []netip.Addr{netip.MustParseAddr("198.18.0.5")}, nil, 2, pubCF, nil, 20, "CF", 0, nil); r.Status != "fake_ip" {
		t.Fatalf("want fake_ip, got %+v", r)
	}
	if r := ClassifyDNSDiff("discord.com", []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil, 2, pubCF, nil, 20, "CF", 0, nil); r.Status != "poisoned" {
		t.Fatalf("want poisoned, got %+v", r)
	}
	if r := ClassifyDNSDiff("discord.com", nil, errors.New("no such host"), 5, pubCF, nil, 20, "CF", 0, nil); r.Status != "nxdomain_hijack" {
		t.Fatalf("want nxdomain_hijack, got %+v", r)
	}
	if r := ClassifyDNSDiff("cloudflare.com", pubCF, nil, 5, nil, errors.New("timeout"), 2500, "", -1, nil); r.Status != "doh_blocked" {
		t.Fatalf("want doh_blocked, got %+v", r)
	}
	if r := ClassifyDNSDiff("cloudflare.com", pubCF, nil, 5, pubCF2, nil, 20, "CF", 0, nil); r.Status != "clean" {
		t.Fatalf("want clean on same /16, got %+v", r)
	}
	// Regional CDN IP passing TLS cert check -> clean (no false positive).
	if r := ClassifyDNSDiff("youtube.com", pubOther, nil, 5, pubCF, nil, 20, "CF", 0, func(netip.Addr) bool { return true }); r.Status != "clean" || !r.CertVerified {
		t.Fatalf("want clean certVerified CDN, got %+v", r)
	}
	// Substituted public IP failing TLS cert check -> poisoned.
	if r := ClassifyDNSDiff("youtube.com", pubOther, nil, 5, pubCF, nil, 20, "CF", 0, func(netip.Addr) bool { return false }); r.Status != "poisoned" {
		t.Fatalf("want poisoned on failed cert check, got %+v", r)
	}
}

func TestClassifyTLSErrorAndStream(t *testing.T) {
	if st, _ := ClassifyTLSError(syscall.ECONNRESET, "tls"); st != "tls_reset" {
		t.Errorf("want tls_reset, got %s", st)
	}
	if st, _ := ClassifyTLSError(io.EOF, "tls"); st != "tls_reset" {
		t.Errorf("want tls_reset on EOF, got %s", st)
	}
	if st, _ := ClassifyTLSError(context.DeadlineExceeded, "tls"); st != "tls_timeout" {
		t.Errorf("want tls_timeout, got %s", st)
	}
	if st, _ := ClassifyTLSError(x509.UnknownAuthorityError{}, "tls"); st != "mitm_cert" {
		t.Errorf("want mitm_cert, got %s", st)
	}
	if st, _ := ClassifyTLSError(syscall.ECONNREFUSED, "tcp"); st != "tcp_reset" {
		t.Errorf("want tcp_reset, got %s", st)
	}
	if st, _ := ClassifyTLSError(context.DeadlineExceeded, "tcp"); st != "tcp_blocked" {
		t.Errorf("want tcp_blocked, got %s", st)
	}

	if st, _, _ := ClassifyStream(true, 1024, 30, 16384, 65536, 5200, syscall.ECONNRESET); st != "cutoff_16kb" {
		t.Errorf("want cutoff_16kb, got %s", st)
	}
	if st, _, _ := ClassifyStream(true, 1024, 30, 65536, 65536, 4800, nil); st != "throttled" {
		t.Errorf("want throttled, got %s", st)
	}
	if st, _, _ := ClassifyStream(true, 1024, 30, 65536, 65536, 120, nil); st != "ok" {
		t.Errorf("want ok, got %s", st)
	}
	if st, _, _ := ClassifyStream(false, 0, 3500, 0, 65536, 0, context.DeadlineExceeded); st != "blocked" {
		t.Errorf("want blocked, got %s", st)
	}
}

func TestQUICPacketBuilderAndReplyParser(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	scid := []byte{9, 10, 11, 12, 13, 14, 15, 16}
	pkt := BuildQUICProbePacket(dcid, scid)

	if len(pkt) != 1200 {
		t.Fatalf("QUIC Initial datagram len = %d, want 1200", len(pkt))
	}
	if pkt[0] != 0xc0 || binary.BigEndian.Uint32(pkt[1:5]) != quicGreaseVersion {
		t.Fatalf("bad QUIC Long Header: %x", pkt[:6])
	}

	// Build a valid RFC 9000 Version Negotiation reply echoing scid as DCID and dcid as SCID.
	var reply []byte
	reply = append(reply, 0x80, 0, 0, 0, 0) // Long header + Version 0
	reply = append(reply, byte(len(scid)))
	reply = append(reply, scid...)
	reply = append(reply, byte(len(dcid)))
	reply = append(reply, dcid...)
	reply = binary.BigEndian.AppendUint32(reply, 0x1a2a3a4a) // GREASE (should be skipped)
	reply = binary.BigEndian.AppendUint32(reply, quicVersion1)
	reply = binary.BigEndian.AppendUint32(reply, quicVersion2)

	rtype, versions, valid := ParseQUICReply(reply, dcid, scid)
	if !valid || rtype != "version_negotiation" || len(versions) != 2 || versions[0] != "QUIC v1" || versions[1] != "QUIC v2" {
		t.Fatalf("unexpected ParseQUICReply: valid=%v type=%s versions=%v", valid, rtype, versions)
	}

	// A reserved version elicits a populated version list with matching IDs.
	for _, malformed := range [][]byte{reply[:len(reply)-1], reply[:len(reply)-12], reply[:len(reply)-8], pkt} {
		if _, _, ok := ParseQUICReply(malformed, dcid, scid); ok {
			t.Fatal("accepted malformed or unrelated QUIC reply")
		}
	}
	// Reject mismatched CIDs and short headers.
	if _, _, ok := ParseQUICReply(reply, []byte{0, 0, 0, 0, 0, 0, 0, 0}, scid); ok {
		t.Fatal("accepted Version Negotiation with mismatched SCID")
	}
	shortHdr := append([]byte{0x40}, reply[1:]...)
	if _, _, ok := ParseQUICReply(shortHdr, dcid, scid); ok {
		t.Fatal("accepted Short Header packet")
	}
}

func TestAdvisoryAndMockRunnerWithAllProtocols(t *testing.T) {
	sess := &session.Session{
		Active:     true,
		TargetCore: "mihomo",
		BaseTemplate: session.BaseTemplateSummary{
			Present:    true,
			HasDNS:     true,
			HasSniffer: false,
		},
		Proxies: []session.ProxyDescriptor{
			{Name: "VLESS-1", Type: "vless", Protocol: "vless", Label: "VLESS", Transport: "tcp", CoreCompatible: true},
			{Name: "AnyTLS-2", Type: "anytls", Protocol: "anytls", Label: "AnyTLS", Transport: "tcp", CoreCompatible: true},
			{Name: "Trojan-3", Type: "trojan", Protocol: "trojan", Label: "Trojan", Transport: "tcp", CoreCompatible: true},
			{Name: "SS-4", Type: "ss", Protocol: "ss", Label: "Shadowsocks", Transport: "tcp", CoreCompatible: true},
			{Name: "Hysteria2-5", Type: "hysteria2", Protocol: "hysteria2", Label: "Hysteria2", Transport: "quic", CoreCompatible: true},
			{Name: "TUIC-6", Type: "tuic", Protocol: "tuic", Label: "TUIC", Transport: "quic", CoreCompatible: true},
			{Name: "AWG-7", Type: "wireguard", Protocol: "awg", Label: "AmneziaWG", Transport: "udp", CoreCompatible: true},
			{Name: "TT-8", Type: "trusttunnel", Protocol: "tt", Label: "TrustTunnel", Transport: "hybrid", CoreCompatible: true},
			{Name: "Naive-9", Type: "naive", Protocol: "naive", Label: "Naive", Transport: "tcp", CoreCompatible: false},
		},
	}

	runner := NewMockRunner(time.Millisecond)
	var events []Event
	report, err := runner.Run(t.Context(), RunOptions{
		Preset:        "cn",
		CustomTargets: []string{"example.com", "169.254.169.254"},
		Session:       sess,
	}, func(ev Event) {
		events = append(events, ev)
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) < 10 || events[0].Type != "start" || events[len(events)-1].Type != "complete" {
		t.Fatalf("unexpected event sequence (%d events)", len(events))
	}
	if len(report.Pillars) != 5 || len(report.Protocols) != 6 {
		t.Fatalf("expected 5 pillars and 6 protocol verdicts, got %d / %d", len(report.Pillars), len(report.Protocols))
	}

	// Under CN mock preset, UDP 443 is fully blocked -> Hysteria2/TUIC must be "blocked", VLESS "go".
	verdictMap := map[string]ProtocolVerdict{}
	for _, pv := range report.Protocols {
		verdictMap[pv.ID] = pv
	}
	if verdictMap["hysteria2_tuic"].Status != "blocked" || len(verdictMap["hysteria2_tuic"].UserNodes) != 2 {
		t.Fatalf("unexpected Hysteria2/TUIC verdict: %+v", verdictMap["hysteria2_tuic"])
	}
	if verdictMap["vless_reality"].Status != "go" || len(verdictMap["vless_reality"].UserNodes) != 1 {
		t.Fatalf("unexpected VLESS verdict: %+v", verdictMap["vless_reality"])
	}
	if len(verdictMap["anytls_trojan"].UserNodes) != 2 || len(verdictMap["mieru_ss"].UserNodes) != 1 {
		t.Fatalf("expected AnyTLS+Trojan user nodes (2), got %d", len(verdictMap["anytls_trojan"].UserNodes))
	}
	if len(verdictMap["naive_tt"].UserNodes) != 2 {
		t.Fatalf("expected Naive+TT user nodes (2), got %d", len(verdictMap["naive_tt"].UserNodes))
	}

	// Fake-IP VPN detection test in Evaluate.
	fakeReport := &Report{
		Route: BuildRouteStatus([]DNSResult{{Domain: "cloudflare.com", Status: "fake_ip", SystemIPs: []string{"198.18.0.1"}}}, []string{"Meta"}),
		DNS:   []DNSResult{{Domain: "cloudflare.com", Status: "fake_ip", SystemIPs: []string{"198.18.0.1"}}},
	}
	Evaluate(fakeReport, nil)
	if !fakeReport.Route.FakeIPDetected || fakeReport.Route.Mode != "fake_ip_vpn" || fakeReport.ScoreLabel != "VPN Active · Re-test Direct" {
		t.Fatalf("unexpected Fake-IP evaluation: %+v", fakeReport)
	}

	// MockRunner.Run enforces maxCustomTargets (8) and deduplicates just like RealRunner.
	many := []string{
		"c1.example.com", "c1.example.com", "c2.example.com", "c3.example.com",
		"c4.example.com", "c5.example.com", "c6.example.com", "c7.example.com",
		"c8.example.com", "c9.example.com", "c10.example.com",
	}
	capped, err := runner.Run(t.Context(), RunOptions{Preset: "global", CustomTargets: many}, nil)
	if err != nil {
		t.Fatal(err)
	}
	customCount := 0
	for _, tr := range capped.TLS {
		if tr.IsCustom {
			customCount++
		}
	}
	if customCount != maxCustomTargets {
		t.Fatalf("MockRunner custom target count = %d, want %d", customCount, maxCustomTargets)
	}
}

func TestInconclusiveTransportResults(t *testing.T) {
	for _, n := range []int{1024, 32768, 65535} {
		if st, _, _ := ClassifyStream(true, 1024, 50, n, 65536, 110, nil); st != "short" {
			t.Error(st)
		}
	}
	if st, _, _ := ClassifyStream(true, 1024, 50, 1234, 65536, 110, syscall.ECONNRESET); st != "incomplete" {
		t.Error(st)
	}
	for _, r := range []*Report{{}, {QUIC: []QUICResult{{Status: "udp_reply"}, {Status: "error"}}}} {
		Evaluate(r, nil)
		for _, v := range r.Protocols {
			if v.Status != "caution" {
				t.Error(v)
			}
		}
		if r.ScoreLabel != "Incomplete measurements" {
			t.Error(r.ScoreLabel)
		}
	}
}

func TestNonQUICResponse(t *testing.T) {
	client, remote := net.Pipe()
	defer client.Close()
	go func() {
		defer remote.Close()
		if _, err := io.ReadFull(remote, make([]byte, 1200)); err == nil {
			_, _ = remote.Write([]byte("arbitrary UDP response"))
		}
	}()
	result := probeQUICOverConn(t.Context(), client, QUICResult{Port: 443})
	if result.Status != "udp_reply" || summarizeQUIC([]QUICResult{result}).Status == "ok" {
		t.Fatal("unrecognized datagram counted as QUIC")
	}
}
