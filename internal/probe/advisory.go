package probe

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"tunhub-dpi-doctor/internal/session"
)

// BuildRouteStatus combines DNS Fake-IP findings with active local TUN/WG interfaces.
func BuildRouteStatus(dnsResults []DNSResult, tunIfaces []string) RouteStatus {
	rs := RouteStatus{
		Mode:          "direct",
		TUNInterfaces: tunIfaces,
	}
	for _, d := range dnsResults {
		if d.Status == "fake_ip" {
			rs.FakeIPDetected = true
			if len(d.SystemIPs) > 0 {
				rs.FakeIPSample = d.SystemIPs[0]
			}
			break
		}
	}
	switch {
	case rs.FakeIPDetected:
		rs.Mode = "fake_ip_vpn"
		rs.Banner = fmt.Sprintf("Active TUN / Fake-IP VPN detected (%s in 198.18.0.0/15) — re-run on Direct route to test raw ISP DPI.", rs.FakeIPSample)
	case len(tunIfaces) > 0:
		rs.Mode = "tun_vpn"
		rs.Banner = fmt.Sprintf("Active VPN/TUN interface detected (%s) — verify Direct route if testing raw ISP DPI.", strings.Join(tunIfaces, ", "))
	default:
		rs.Mode = "direct"
		rs.Banner = "No local tunnel indicators found. Verify the active route."
	}
	return rs
}

// Evaluate synthesizes all 4 network pillars + optional TunHub session into scores,
// 5-pillar heatmap summaries, protocol verdict cards, and prioritized advisories.
func Evaluate(report *Report, sess *session.Session) {
	if sess != nil && sess.Active {
		report.TargetCore = sess.TargetCore
	}

	dnsPillar := summarizeDNS(report.DNS)
	tlsPillar := summarizeTLS(report.TLS)
	streamPillar := summarizeStream(report.Stream)
	quicPillar := summarizeQUIC(report.QUIC)
	latPillar := summarizeLatency(report.TLS, report.QUIC)

	report.Pillars = []PillarSummary{dnsPillar, tlsPillar, streamPillar, quicPillar, latPillar}

	// Unmeasured pillars contribute neither points nor weight.
	var weighted, total float64
	weights := []float64{.20, .30, .20, .20, .10}
	for i, p := range report.Pillars {
		if p.Status != "idle" {
			weighted += float64(p.Score) * weights[i]
			total += weights[i]
		}
	}
	report.Score = 0
	if total > 0 {
		report.Score = int(math.Round(weighted / total))
	}

	switch {
	case report.Route.FakeIPDetected:
		report.ScoreLabel = "VPN Active · Re-test Direct"
	case len(report.TLS) == 0 || len(report.DNS) == 0 || len(report.Stream) == 0 || len(report.QUIC) == 0:
		report.ScoreLabel = "Incomplete measurements"
	case report.Score >= 85:
		report.ScoreLabel = "Most checks passed"
	case report.Score >= 60:
		report.ScoreLabel = "Mixed results"
	case report.Score >= 35:
		report.ScoreLabel = "Many checks failed"
	default:
		report.ScoreLabel = "Low reachability"
	}

	report.Protocols = buildProtocolVerdicts(report, sess)
	report.Advisories = buildAdvisories(report, sess)
	report.Summary = buildTopSummary(report)
}

func summarizeDNS(items []DNSResult) PillarSummary {
	p := PillarSummary{ID: "dns", Label: "DNS Integrity", Status: "idle", Score: 100, Headline: "No DNS targets"}
	if len(items) == 0 {
		return p
	}
	var clean, poisoned, nxHijack, fakeIP, dohBlocked int
	for _, d := range items {
		switch d.Status {
		case "clean":
			clean++
		case "fake_ip":
			fakeIP++
		case "poisoned":
			poisoned++
		case "nxdomain_hijack":
			nxHijack++
		case "doh_blocked":
			dohBlocked++
		}
	}
	switch {
	case fakeIP > 0:
		p.Status = "warn"
		p.Score = 75
		p.Headline = fmt.Sprintf("Fake-IP VPN (%d/%d)", fakeIP, len(items))
	case poisoned+nxHijack > 0:
		p.Status = "bad"
		p.Score = max(15, 100-((poisoned+nxHijack)*100)/len(items))
		p.Headline = fmt.Sprintf("%d/%d hijacked or poisoned", poisoned+nxHijack, len(items))
	case dohBlocked > 0:
		p.Status = "warn"
		p.Score = 65
		p.Headline = fmt.Sprintf("DoH blocked (%d/%d)", dohBlocked, len(items))
	case clean == len(items):
		p.Status = "ok"
		p.Score = 100
		p.Headline = fmt.Sprintf("%d/%d verified clean", clean, len(items))
	default:
		p.Status = "warn"
		p.Score = max(40, (clean*100)/len(items))
		p.Headline = fmt.Sprintf("%d/%d resolved cleanly", clean, len(items))
	}
	return p
}

func summarizeTLS(items []TLSResult) PillarSummary {
	p := PillarSummary{ID: "tls", Label: "TLS SNI DPI", Status: "idle", Score: 100, Headline: "No TLS targets"}
	if len(items) == 0 {
		return p
	}
	var okCount, resets, timeouts, mitm, tcpBlock int
	for _, t := range items {
		switch t.Status {
		case "ok":
			okCount++
		case "tls_reset":
			resets++
		case "tls_timeout":
			timeouts++
		case "mitm_cert":
			mitm++
		case "tcp_blocked", "tcp_reset":
			tcpBlock++
		}
	}
	p.Score = (okCount * 100) / len(items)
	blocked := len(items) - okCount
	switch {
	case mitm > 0:
		p.Status = "bad"
		p.Headline = fmt.Sprintf("Certificate error on %d/%d", mitm, len(items))
	case blocked == 0:
		p.Status = "ok"
		p.Headline = fmt.Sprintf("%d/%d handshakes clean", okCount, len(items))
	case resets > 0 || timeouts > 0:
		if p.Score < 55 {
			p.Status = "bad"
		} else {
			p.Status = "warn"
		}
		p.Headline = fmt.Sprintf("%d blocked (%d RST, %d drop)", blocked, resets, timeouts)
	case tcpBlock > 0:
		p.Status = "bad"
		p.Headline = fmt.Sprintf("%d/%d TCP blocked", tcpBlock, len(items))
	default:
		p.Status = "warn"
		p.Headline = fmt.Sprintf("%d/%d passed", okCount, len(items))
	}
	return p
}

func summarizeStream(items []StreamResult) PillarSummary {
	p := PillarSummary{ID: "stream", Label: "16–64 KB Stream", Status: "idle", Score: 100, Headline: "No stream targets"}
	if len(items) == 0 {
		return p
	}
	var okCount, cutoffs, throttled int
	for _, s := range items {
		switch s.Status {
		case "ok":
			okCount++
		case "cutoff_16kb":
			cutoffs++
		case "throttled":
			throttled++
		}
	}
	switch {
	case cutoffs > 0:
		p.Status = "bad"
		p.Score = max(15, (okCount*100)/len(items)-15)
		p.Headline = fmt.Sprintf("16 KB cutoff (%d/%d)", cutoffs, len(items))
	case throttled > 0:
		p.Status = "warn"
		p.Score = max(45, (okCount*100)/len(items))
		p.Headline = fmt.Sprintf("Throttled (%d/%d)", throttled, len(items))
	case okCount == len(items):
		p.Status = "ok"
		p.Score = 100
		p.Headline = fmt.Sprintf("%d/%d 64 KiB clean", okCount, len(items))
	default:
		p.Status = "bad"
		p.Score = (okCount * 100) / len(items)
		p.Headline = fmt.Sprintf("%d/%d delivered", okCount, len(items))
	}
	return p
}

func summarizeQUIC(items []QUICResult) PillarSummary {
	p := PillarSummary{ID: "quic", Label: "QUIC / UDP 443", Status: "idle", Score: 100, Headline: "No QUIC targets"}
	if len(items) == 0 {
		return p
	}
	var okCount int
	for _, q := range items {
		if q.Status == "ok" {
			okCount++
		}
	}
	p.Score = (okCount * 100) / len(items)
	switch {
	case okCount == len(items):
		p.Status = "ok"
		p.Headline = fmt.Sprintf("%d/%d QUIC replies", okCount, len(items))
	case okCount == 0:
		p.Status = "bad"
		p.Headline = fmt.Sprintf("0/%d QUIC replies", len(items))
	default:
		p.Status = "warn"
		p.Headline = fmt.Sprintf("%d/%d QUIC replies", okCount, len(items))
	}
	return p
}

func summarizeLatency(tlsItems []TLSResult, quicItems []QUICResult) PillarSummary {
	p := PillarSummary{ID: "latency", Label: "Latency Matrix", Status: "idle", Score: 80, Headline: "No samples"}
	var sum int64
	var count int64
	for _, t := range tlsItems {
		if t.Status == "ok" {
			// On TUN/Fake-IP VPNs local TCP accept can be 0-1 ms; use TLS handshake RTT instead.
			sample := t.TCPMs
			if sample <= 2 && t.TLSMs > 0 {
				sample = t.TLSMs
			}
			sum += sample
			count++
		}
	}
	for _, q := range quicItems {
		if q.Status == "ok" {
			sum += q.RTTMs
			count++
		}
	}
	if len(tlsItems) == 0 && len(quicItems) == 0 {
		return p
	}
	if count == 0 {
		p.Status = "bad"
		p.Score = 20
		p.Headline = "Unreachable"
		return p
	}
	avg := sum / count
	p.Headline = fmt.Sprintf("Avg %d ms RTT", avg)
	switch {
	case avg <= 90:
		p.Status = "ok"
		p.Score = 100
	case avg <= 180:
		p.Status = "ok"
		p.Score = 86
	case avg <= 350:
		p.Status = "warn"
		p.Score = 65
	default:
		p.Status = "bad"
		p.Score = 40
	}
	return p
}

func buildProtocolVerdicts(r *Report, sess *session.Session) []ProtocolVerdict {
	baselineOK := 0
	baselineTotal := 0
	mitmCount := 0
	for _, t := range r.TLS {
		if t.IsBaseline {
			baselineTotal++
			if t.Status == "ok" {
				baselineOK++
			}
		}
		if t.Status == "mitm_cert" {
			mitmCount++
		}
	}
	tcpHealthy := baselineOK > 0

	streamCutoff := false
	for _, s := range r.Stream {
		if s.Status == "cutoff_16kb" {
			streamCutoff = true
		}
	}

	quicOK := 0
	for _, q := range r.QUIC {
		if q.Status == "ok" {
			quicOK++
		}
	}
	quicTotal := len(r.QUIC)

	nodesFor := func(protos ...string) []session.ProxyDescriptor {
		if sess == nil {
			return nil
		}
		want := map[string]bool{}
		for _, pr := range protos {
			want[pr] = true
		}
		var out []session.ProxyDescriptor
		for _, n := range sess.Proxies {
			if want[n.Protocol] || want[n.Type] {
				out = append(out, n)
			}
		}
		return out
	}

	// These are transport controls. A probe never contacts a user's proxy.
	tcpStatus, tcpSummary := "caution", "No TCP baseline"
	switch {
	case baselineTotal > 0 && baselineOK == 0:
		tcpStatus, tcpSummary = "blocked", "Baseline TLS connections failed"
	case tcpHealthy && (streamCutoff || mitmCount > 0 || baselineOK < baselineTotal):
		tcpSummary = "Mixed TLS or stream results"
	case baselineOK > 0:
		tcpStatus, tcpSummary = "go", "TCP baseline responded"
	}
	tcp := func(id, name, transport, detail string, protocols ...string) ProtocolVerdict {
		return ProtocolVerdict{ID: id, Name: name, Transport: transport, Status: tcpStatus, Summary: tcpSummary, Detail: detail, UserNodes: nodesFor(protocols...)}
	}
	udp := ProtocolVerdict{ID: "hysteria2_tuic", Name: "Hysteria2 / TUIC", Transport: "QUIC", Status: "caution", Summary: "QUIC path unconfirmed", Detail: "Keep a TCP alternative. Version negotiation alone cannot verify authentication, sustained throughput or your server.", UserNodes: nodesFor("hysteria2", "tuic")}
	failed := 0
	for _, q := range r.QUIC {
		if q.Status == "udp_blocked" || q.Status == "icmp_unreachable" {
			failed++
		}
	}
	if quicTotal > 0 && failed == quicTotal {
		udp.Status, udp.Summary = "blocked", "All sampled QUIC paths failed"
	}
	if quicOK > 0 {
		udp.Summary = fmt.Sprintf("%d/%d QUIC replies", quicOK, quicTotal)
		if quicOK == quicTotal {
			udp.Status = "go"
		}
	}
	return []ProtocolVerdict{
		tcp("vless_reality", "VLESS Reality", "TCP", "Verify the configured TLS destination and test a long transfer.", "vless"),
		tcp("anytls_trojan", "AnyTLS / Trojan", "TLS over TCP", "Verify the certificate and SNI. A normal HTTPS handshake cannot establish proxy compatibility.", "anytls", "trojan"),
		tcp("mieru_ss", "Mieru / Shadowsocks", "Encrypted TCP", "Check sustained transfers separately. TCP reachability does not establish that encrypted streams will pass.", "mieru", "ss", "shadowsocks", "shadowsocks-2022"),
		udp,
		{ID: "awg", Name: "AmneziaWG / WireGuard", Transport: "UDP", Status: "caution", Summary: "Requires a separate UDP check", Detail: "QUIC and WireGuard use different packet formats and may use different ports.", UserNodes: nodesFor("awg", "wireguard")},
		tcp("naive_tt", "Naive / TrustTunnel", "HTTPS", "Select a TCP transport where supported if QUIC is unreliable.", "naive", "trusttunnel", "tt"),
	}
}

func buildAdvisories(r *Report, sess *session.Session) []Advisory {
	var out []Advisory

	if r.Route.FakeIPDetected {
		out = append(out, Advisory{
			Severity: "warn",
			Title:    "Active TUN / Fake-IP VPN Detected",
			Detail:   fmt.Sprintf("System DNS returned %s (198.18.0.0/15). Live probes likely traversed your active VPN instead of your raw ISP.", r.Route.FakeIPSample),
			Action:   "Disconnect VPN or switch TunHub to Direct route and re-run to inspect raw ISP DPI.",
		})
	} else if r.Route.Mode == "tun_vpn" {
		out = append(out, Advisory{
			Severity: "info",
			Title:    "VPN / TUN Interface Present",
			Detail:   fmt.Sprintf("Detected active tunnel interfaces: %s.", strings.Join(r.Route.TUNInterfaces, ", ")),
			Action:   "Confirm traffic is routed Direct if you want pure ISP diagnostics.",
		})
	}

	// QUIC / UDP advice
	quicOK := 0
	for _, q := range r.QUIC {
		if q.Status == "ok" {
			quicOK++
		}
	}
	if len(r.QUIC) > 0 && quicOK == 0 {
		out = append(out, Advisory{
			Severity: "warn",
			Title:    "QUIC reachability unconfirmed",
			Detail:   fmt.Sprintf("0/%d probes received a valid QUIC reply. Check DNS and endpoint support before attributing failures to filtering.", len(r.QUIC)),
			Action:   "Keep a working TCP route available.",
		})
	} else if len(r.QUIC) > 0 && quicOK == len(r.QUIC) {
		out = append(out, Advisory{
			Severity: "ok",
			Title:    "QUIC replies received",
			Detail:   fmt.Sprintf("All %d/%d QUIC targets returned matching replies.", quicOK, len(r.QUIC)),
			Action:   "Check sustained transfers on your own UDP route.",
		})
	} else if len(r.QUIC) > 0 {
		out = append(out, Advisory{
			Severity: "warn",
			Title:    "Mixed QUIC reachability",
			Detail:   fmt.Sprintf("%d/%d QUIC endpoints responded across the sampled destinations.", quicOK, len(r.QUIC)),
			Action:   "Keep a TCP alternative and compare with another network.",
		})
	}

	// 16 KB stream cutoff advice
	cutoffs := 0
	for _, s := range r.Stream {
		if s.Status == "cutoff_16kb" {
			cutoffs++
		}
	}
	if cutoffs > 0 {
		out = append(out, Advisory{
			Severity: "critical",
			Title:    "Stream interrupted at 16–32 KiB",
			Detail:   fmt.Sprintf("%d/%d CDN probes passed 1 KiB headers but stalled/reset before 64 KiB.", cutoffs, len(r.Stream)),
			Action:   "Repeat from another network to check for endpoint or path issues.",
		})
	}

	// DNS poisoning advice
	dnsBad := 0
	for _, d := range r.DNS {
		if d.Status == "poisoned" || d.Status == "nxdomain_hijack" {
			dnsBad++
		}
	}
	if dnsBad > 0 {
		action := "Enable encrypted DoH/DoT + Fake-IP + DNS sniffer in TunHub base.yml."
		if sess != nil && sess.BaseTemplate.Present && sess.BaseTemplate.HasDoH && sess.BaseTemplate.HasSniffer {
			action = "Your TunHub base.yml already has encrypted DNS + sniffer enabled — good protection!"
		}
		out = append(out, Advisory{
			Severity: "critical",
			Title:    "DNS answers diverged",
			Detail:   fmt.Sprintf("%d/%d domains had inconsistent local and DoH results.", dnsBad, len(r.DNS)),
			Action:   action,
		})
	}

	// TLS SNI DPI advice
	tlsBad := 0
	for _, t := range r.TLS {
		if t.Status == "tls_reset" || t.Status == "tls_timeout" || t.Status == "mitm_cert" {
			tlsBad++
		}
	}
	if tlsBad > 0 {
		out = append(out, Advisory{
			Severity: "warn",
			Title:    "TLS handshake errors",
			Detail:   fmt.Sprintf("%d/%d targets had connection closures, timeouts or certificate errors.", tlsBad, len(r.TLS)),
			Action:   "Verify the certificate, system time and route. Compare with another network.",
		})
	}

	// Session-specific TunHub base.yml & node compatibility advisories
	if sess != nil && sess.Active {
		var incompat []string
		var udpNodes []string
		for _, n := range sess.Proxies {
			if !n.CoreCompatible {
				incompat = append(incompat, fmt.Sprintf("%s (%s)", n.Name, n.Label))
			}
			if n.Transport == "quic" || n.Transport == "udp" {
				udpNodes = append(udpNodes, n.Name)
			}
		}
		if len(incompat) > 0 {
			out = append(out, Advisory{
				Severity: "info",
				Title:    fmt.Sprintf("Nodes Incompatible With Active Core (%s)", sess.TargetCore),
				Detail:   fmt.Sprintf("%d server(s) are marked incompatible with %s: %s.", len(incompat), sess.TargetCore, strings.Join(incompat, ", ")),
				Action:   "Switch TunHub target core or prioritize core-compatible nodes from the Verdict cards above.",
			})
		}
		if len(udpNodes) > 0 && len(r.QUIC) > 0 && quicOK == 0 {
			out = append(out, Advisory{
				Severity: "warn",
				Title:    "Your UDP/QUIC TunHub Nodes May Fail on This ISP",
				Detail:   fmt.Sprintf("Configured UDP/QUIC servers (%s) require a separate connectivity check.", strings.Join(udpNodes, ", ")),
				Action:   "Promote your TCP 443 servers (VLESS / AnyTLS / Naive) as primary in TunHub.",
			})
		}
		if sess.BaseTemplate.Present && !sess.BaseTemplate.HasSniffer {
			out = append(out, Advisory{
				Severity: "info",
				Title:    "TunHub base.yml Missing Domain Sniffer",
				Detail:   "Your loaded base.yml does not show a `sniffer:` block, which helps domain-based routing resist stale/poisoned DNS.",
				Action:   "Consider enabling TLS/HTTP sniffer in TunHub Config Studio.",
			})
		}
	}

	if len(out) == 0 {
		out = append(out, Advisory{
			Severity: "ok",
			Title:    "No conclusive findings",
			Detail:   "Some checks may have no samples.",
			Action:   "Check the individual results before choosing a transport.",
		})
	}
	severityRank := map[string]int{"critical": 0, "warn": 1, "info": 2, "ok": 3}
	slices.SortStableFunc(out, func(a, b Advisory) int {
		return severityRank[a.Severity] - severityRank[b.Severity]
	})
	return out
}

func buildTopSummary(r *Report) string {
	if r.Route.FakeIPDetected {
		return "Fake-IP VPN mode is active (198.18.0.0/15). Switch to Direct route to measure your raw ISP."
	}
	if len(r.Advisories) > 0 {
		return r.Advisories[0].Title + " — " + r.Advisories[0].Action
	}
	return "Diagnostics complete across all five pillars."
}
