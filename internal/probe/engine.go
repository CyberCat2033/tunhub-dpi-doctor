package probe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxConcurrentWorkers = 6
	maxCustomTargets     = 8
)

// Runner executes live or mocked diagnostic runs and custom host probes.
type Runner interface {
	Run(ctx context.Context, opts RunOptions, emit func(Event)) (*Report, error)
	ProbeCustom(ctx context.Context, rawTarget string) (*CustomTargetReport, error)
	IsMock() bool
}

// RealRunner performs live unprivileged network probes with bounded concurrency.
type RealRunner struct {
	lookupSystem func(context.Context, string) ([]netip.Addr, error)
	queryDoH     func(context.Context, string) ([]netip.Addr, string, int64, int, error)
	probeTLS     func(context.Context, TargetSpec, bool, func(context.Context, string) ([]netip.Addr, error)) TLSResult
	probeQUIC    func(context.Context, TargetSpec, bool, func(context.Context, string) ([]netip.Addr, error)) QUICResult
	probeStream  func(context.Context, StreamTarget, bool, func(context.Context, string) ([]netip.Addr, error)) StreamResult
}

func NewRealRunner() *RealRunner { return &RealRunner{} }
func (*RealRunner) IsMock() bool { return false }

func (r *RealRunner) Run(ctx context.Context, opts RunOptions, emit func(Event)) (*Report, error) {
	preset, ok := LookupPreset(opts.Preset)
	if !ok {
		return nil, fmt.Errorf("unknown preset %q", opts.Preset)
	}
	if emit == nil {
		emit = func(Event) {}
	}
	var emitMu sync.Mutex
	safeEmit := func(ev Event) {
		emitMu.Lock()
		emit(ev)
		emitMu.Unlock()
	}

	// Parse and validate optional custom targets up front (deduplicated, capped).
	var customSpecs []TargetSpec
	seenCustom := map[string]bool{}
	for _, raw := range opts.CustomTargets {
		if len(customSpecs) >= maxCustomTargets {
			break
		}
		host, port, err := ParseTarget(raw, 443)
		if err != nil {
			continue
		}
		key := fmt.Sprintf("%s:%d", host, port)
		if seenCustom[key] {
			continue
		}
		seenCustom[key] = true
		customSpecs = append(customSpecs, TargetSpec{Host: host, Port: port, IsCustom: true})
	}

	tlsTargets := append([]TargetSpec(nil), preset.TLSTargets...)
	tlsTargets = append(tlsTargets, customSpecs...)
	quicTargets := append([]TargetSpec(nil), preset.QUICTargets...)
	for _, cs := range customSpecs {
		if cs.Port == 443 {
			quicTargets = append(quicTargets, cs)
		}
	}

	totalSteps := len(preset.DNSDomains) + len(tlsTargets) + len(preset.StreamTargets) + len(quicTargets)
	if totalSteps == 0 {
		totalSteps = 1
	}
	var completedSteps atomic.Int64
	progress := func() int {
		done := completedSteps.Add(1)
		p := int((done * 90) / int64(totalSteps))
		return min(95, max(5, p))
	}

	startTime := time.Now()
	report := &Report{
		ID:          newReportID(startTime),
		Timestamp:   startTime.UTC(),
		Preset:      preset.ID,
		PresetLabel: preset.Label,
		DNS:         make([]DNSResult, len(preset.DNSDomains)),
		TLS:         make([]TLSResult, len(tlsTargets)),
		Stream:      make([]StreamResult, len(preset.StreamTargets)),
		QUIC:        make([]QUICResult, len(quicTargets)),
	}

	safeEmit(Event{
		Type:     "start",
		Progress: 2,
		Message:  fmt.Sprintf("Starting %s diagnostic run (%d checks)", preset.Label, totalSteps),
		Data:     map[string]any{"preset": preset.ID, "presetLabel": preset.Label, "totalSteps": totalSteps},
	})

	// Shared per-run DoH cache avoids duplicate DoH lookups across pillars.
	var dohCache sync.Map
	cachedDoH := func(c context.Context, host string) ([]netip.Addr, error) {
		if v, ok := dohCache.Load(host); ok {
			return v.([]netip.Addr), nil
		}
		ips, _, _, _, err := QueryDoH(c, host)
		if err == nil && len(ips) > 0 {
			dohCache.Store(host, ips)
		}
		return ips, err
	}

	sem := make(chan struct{}, maxConcurrentWorkers)
	acquire := func() bool {
		select {
		case sem <- struct{}{}:
			return true
		case <-ctx.Done():
			return false
		}
	}
	release := func() { <-sem }

	// Phase 1: DNS pillar (runs first so Fake-IP route banner & DoH cache populate immediately).
	var dnsWG sync.WaitGroup
	for i, domain := range preset.DNSDomains {
		if !acquire() {
			break
		}
		dnsWG.Add(1)
		go func(idx int, dom string) {
			defer dnsWG.Done()
			defer release()
			res := ProbeDNS(ctx, dom)
			report.DNS[idx] = res
			if len(res.DoHIPs) > 0 {
				var parsed []netip.Addr
				for _, s := range res.DoHIPs {
					if a, e := netip.ParseAddr(s); e == nil {
						parsed = append(parsed, a)
					}
				}
				if len(parsed) > 0 {
					dohCache.Store(dom, parsed)
				}
			}
			safeEmit(Event{Type: "item", Pillar: "dns", Progress: progress(), Data: res})
		}(i, domain)
	}
	dnsWG.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	report.Route = BuildRouteStatus(report.DNS, DetectTUNInterfaces())
	safeEmit(Event{Type: "route", Progress: min(30, int((completedSteps.Load()*90)/int64(totalSteps))), Data: report.Route})
	safeEmit(Event{Type: "pillar", Pillar: "dns", Progress: min(35, int((completedSteps.Load()*90)/int64(totalSteps))), Data: summarizeDNS(report.DNS)})

	// Phase 2: TLS SNI, 16-64 KB Stream, and QUIC/UDP pillars concurrently in the bounded worker pool.
	var tlsWG, streamWG, quicWG sync.WaitGroup

	for i, spec := range tlsTargets {
		if !acquire() {
			break
		}
		tlsWG.Add(1)
		go func(idx int, sp TargetSpec) {
			defer tlsWG.Done()
			defer release()
			res := ProbeTLS(ctx, sp, !sp.IsCustom, cachedDoH)
			report.TLS[idx] = res
			safeEmit(Event{Type: "item", Pillar: "tls", Progress: progress(), Data: res})
		}(i, spec)
	}

	for i, st := range preset.StreamTargets {
		if !acquire() {
			break
		}
		streamWG.Add(1)
		go func(idx int, target StreamTarget) {
			defer streamWG.Done()
			defer release()
			res := ProbeStream(ctx, target, true, cachedDoH)
			report.Stream[idx] = res
			safeEmit(Event{Type: "item", Pillar: "stream", Progress: progress(), Data: res})
		}(i, st)
	}

	for i, qSpec := range quicTargets {
		if !acquire() {
			break
		}
		quicWG.Add(1)
		go func(idx int, sp TargetSpec) {
			defer quicWG.Done()
			defer release()
			res := ProbeQUIC(ctx, sp, !sp.IsCustom, cachedDoH)
			report.QUIC[idx] = res
			safeEmit(Event{Type: "item", Pillar: "quic", Progress: progress(), Data: res})
		}(i, qSpec)
	}

	// Emit pillar completions as each pillar group finishes.
	var pillarWG sync.WaitGroup
	pillarWG.Add(3)
	go func() {
		defer pillarWG.Done()
		tlsWG.Wait()
		if ctx.Err() == nil {
			safeEmit(Event{Type: "pillar", Pillar: "tls", Progress: min(94, int((completedSteps.Load()*90)/int64(totalSteps))), Data: summarizeTLS(report.TLS)})
		}
	}()
	go func() {
		defer pillarWG.Done()
		streamWG.Wait()
		if ctx.Err() == nil {
			safeEmit(Event{Type: "pillar", Pillar: "stream", Progress: min(94, int((completedSteps.Load()*90)/int64(totalSteps))), Data: summarizeStream(report.Stream)})
		}
	}()
	go func() {
		defer pillarWG.Done()
		quicWG.Wait()
		if ctx.Err() == nil {
			safeEmit(Event{Type: "pillar", Pillar: "quic", Progress: min(94, int((completedSteps.Load()*90)/int64(totalSteps))), Data: summarizeQUIC(report.QUIC)})
		}
	}()
	pillarWG.Wait()

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	report.DurationMs = time.Since(startTime).Milliseconds()
	Evaluate(report, opts.Session)
	safeEmit(Event{Type: "pillar", Pillar: "latency", Progress: 98, Data: report.Pillars[4]})
	safeEmit(Event{Type: "complete", Progress: 100, Message: report.Summary, Data: report})
	return report, nil
}

// ProbeCustom tests a single user-entered domain[:port] with strict SSRF enforcement.
func (r *RealRunner) ProbeCustom(ctx context.Context, rawTarget string) (*CustomTargetReport, error) {
	host, port, err := ParseTarget(rawTarget, 443)
	out := &CustomTargetReport{Target: rawTarget, Host: host, Port: port}
	if err != nil {
		switch {
		case errors.Is(err, ErrFakeIPTarget):
			out.IPClass = string(IPFakeIP)
			out.Error = err.Error()
			return out, nil
		case errors.Is(err, ErrSSRFBlocked):
			out.IPClass = string(IPBlocked)
			out.Error = err.Error()
			return out, ErrSSRFBlocked
		default:
			out.IPClass = string(IPBlocked)
			out.Error = err.Error()
			return out, ErrInvalidTarget
		}
	}

	// Cache system DNS and DoH once per ProbeCustom call to eliminate TOCTOU DNS rebinding
	// and prevent 5x DoH query amplification across pillars.
	var (
		sysOnce sync.Once
		sysIPs  []netip.Addr
		sysMs   int64
		sysErr  error

		dohOnce  sync.Once
		dohIPs   []netip.Addr
		dohProv  string
		dohMs    int64
		dohRcode int
		dohErr   error
	)
	sysFn := r.lookupSystem
	if sysFn == nil {
		sysFn = func(c context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(c, "ip", h)
		}
	}
	dohFn := r.queryDoH
	if dohFn == nil {
		dohFn = QueryDoH
	}
	cachedSys := func(c context.Context, h string) ([]netip.Addr, error) {
		sysOnce.Do(func() {
			sc, cancel := context.WithTimeout(c, 3*time.Second)
			defer cancel()
			t0 := time.Now()
			sysIPs, sysErr = sysFn(sc, h)
			sysMs = time.Since(t0).Milliseconds()
		})
		return sysIPs, sysErr
	}
	cachedSysTimed := func(c context.Context, h string) ([]netip.Addr, int64, error) {
		ips, e := cachedSys(c, h)
		return ips, sysMs, e
	}
	cachedDoHFull := func(c context.Context, h string) ([]netip.Addr, string, int64, int, error) {
		dohOnce.Do(func() {
			dohIPs, dohProv, dohMs, dohRcode, dohErr = dohFn(c, h)
		})
		return dohIPs, dohProv, dohMs, dohRcode, dohErr
	}
	lookupDoH := func(c context.Context, h string) ([]netip.Addr, error) {
		ips, _, _, _, e := cachedDoHFull(c, h)
		return ips, e
	}

	// Strict SSRF check before any dial: custom targets NEVER bypass private/loopback/metadata IPs.
	ip, source, fakeIP, _, resolveErr := ResolveSafePublicIP(ctx, host, false, cachedSys, lookupDoH)
	if resolveErr != nil {
		if errors.Is(resolveErr, ErrSSRFBlocked) {
			out.IPClass = string(IPBlocked)
			out.Error = resolveErr.Error()
			return out, ErrSSRFBlocked
		}
		if fakeIP {
			out.IPClass = string(IPFakeIP)
			out.Error = resolveErr.Error()
			return out, nil
		}
		out.IPClass = "unresolved"
		out.Error = resolveErr.Error()
		return out, nil
	}
	out.ResolvedIP = ip.String()
	out.IPClass = string(IPPublic)
	if fakeIP {
		out.IPClass = string(IPFakeIP)
	}

	tlsFn := r.probeTLS
	if tlsFn == nil {
		tlsFn = ProbeTLS
	}
	quicFn := r.probeQUIC
	if quicFn == nil {
		quicFn = ProbeQUIC
	}
	streamFn := r.probeStream
	if streamFn == nil {
		streamFn = ProbeStream
	}

	var wg sync.WaitGroup
	var dnsRes DNSResult
	var tlsRes TLSResult
	var quicRes QUICResult
	var streamRes StreamResult

	isLiteralIP := false
	if _, e := netip.ParseAddr(host); e == nil {
		isLiteralIP = true
	}

	if !isLiteralIP {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dnsRes = probeDNSWithDeps(ctx, host, cachedSysTimed, cachedDoHFull)
		}()
	}
	pinnedSpec := TargetSpec{
		Host:         host,
		Port:         port,
		IsCustom:     true,
		PinnedIP:     ip,
		PinnedSource: source,
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		tlsRes = tlsFn(ctx, pinnedSpec, false, nil)
	}()
	go func() {
		defer wg.Done()
		quicRes = quicFn(ctx, pinnedSpec, false, nil)
	}()
	if port == 443 && !isLiteralIP {
		wg.Add(1)
		go func() {
			defer wg.Done()
			streamRes = streamFn(ctx, StreamTarget{Label: host, Host: host, Path: "/", PinnedIP: ip}, false, nil)
		}()
	}
	wg.Wait()

	if !isLiteralIP {
		out.DNS = &dnsRes
	}
	out.TLS = &tlsRes
	out.QUIC = &quicRes
	if port == 443 && !isLiteralIP {
		out.Stream = &streamRes
	}
	return out, nil
}

// MockRunner provides deterministic, realistic regional DPI profiles for offline tests and UI verification.
type MockRunner struct {
	StepDelay time.Duration
}

func NewMockRunner(stepDelay time.Duration) *MockRunner {
	return &MockRunner{StepDelay: stepDelay}
}

func (*MockRunner) IsMock() bool { return true }

func (m *MockRunner) sleep(ctx context.Context) error {
	if m.StepDelay <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(m.StepDelay)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *MockRunner) Run(ctx context.Context, opts RunOptions, emit func(Event)) (*Report, error) {
	preset, ok := LookupPreset(opts.Preset)
	if !ok {
		return nil, fmt.Errorf("unknown preset %q", opts.Preset)
	}
	if emit == nil {
		emit = func(Event) {}
	}
	startTime := time.Now()
	dns, tlsList, streams, quics, route := buildMockDataset(preset)
	customCount := 0
	seenCustom := map[string]bool{}
	for _, raw := range opts.CustomTargets {
		if customCount >= maxCustomTargets {
			break
		}
		h, p, err := ParseTarget(raw, 443)
		if err != nil {
			continue
		}
		key := fmt.Sprintf("%s:%d", h, p)
		if seenCustom[key] {
			continue
		}
		seenCustom[key] = true
		customCount++
		tlsList = append(tlsList, TLSResult{
			Target: h, Host: h, Port: p, ResolvedIP: "104.18.32.7", IPSource: "system",
			Status: "ok", TCPMs: 28, TLSMs: 36, TotalMs: 64, TLSVersion: "TLS 1.3", ALPN: "h2",
			CertSubject: h, Detail: "TLS 1.3 handshake succeeded in 64 ms (mock)", IsCustom: true,
		})
	}

	total := len(dns) + len(tlsList) + len(streams) + len(quics)
	step := 0
	nextProg := func() int {
		step++
		return min(95, max(5, (step*90)/max(total, 1)))
	}

	emit(Event{
		Type:     "start",
		Progress: 2,
		Message:  fmt.Sprintf("Starting %s simulated DPI diagnostic (%d checks)", preset.Label, total),
		Data:     map[string]any{"preset": preset.ID, "presetLabel": preset.Label, "totalSteps": total, "mockMode": true},
	})

	for _, d := range dns {
		if err := m.sleep(ctx); err != nil {
			return nil, err
		}
		emit(Event{Type: "item", Pillar: "dns", Progress: nextProg(), Data: d})
	}
	emit(Event{Type: "route", Progress: 28, Data: route})
	emit(Event{Type: "pillar", Pillar: "dns", Progress: 30, Data: summarizeDNS(dns)})

	for _, t := range tlsList {
		if err := m.sleep(ctx); err != nil {
			return nil, err
		}
		emit(Event{Type: "item", Pillar: "tls", Progress: nextProg(), Data: t})
	}
	emit(Event{Type: "pillar", Pillar: "tls", Progress: 60, Data: summarizeTLS(tlsList)})

	for _, s := range streams {
		if err := m.sleep(ctx); err != nil {
			return nil, err
		}
		emit(Event{Type: "item", Pillar: "stream", Progress: nextProg(), Data: s})
	}
	emit(Event{Type: "pillar", Pillar: "stream", Progress: 78, Data: summarizeStream(streams)})

	for _, q := range quics {
		if err := m.sleep(ctx); err != nil {
			return nil, err
		}
		emit(Event{Type: "item", Pillar: "quic", Progress: nextProg(), Data: q})
	}
	emit(Event{Type: "pillar", Pillar: "quic", Progress: 92, Data: summarizeQUIC(quics)})

	report := &Report{
		ID:          newReportID(startTime),
		Timestamp:   startTime.UTC(),
		Preset:      preset.ID,
		PresetLabel: preset.Label,
		DurationMs:  max(1, time.Since(startTime).Milliseconds()),
		MockMode:    true,
		Route:       route,
		DNS:         dns,
		TLS:         tlsList,
		Stream:      streams,
		QUIC:        quics,
	}
	Evaluate(report, opts.Session)
	emit(Event{Type: "pillar", Pillar: "latency", Progress: 98, Data: report.Pillars[4]})
	emit(Event{Type: "complete", Progress: 100, Message: report.Summary, Data: report})
	return report, nil
}

func (m *MockRunner) ProbeCustom(ctx context.Context, rawTarget string) (*CustomTargetReport, error) {
	host, port, err := ParseTarget(rawTarget, 443)
	out := &CustomTargetReport{Target: rawTarget, Host: host, Port: port}
	if err != nil {
		if errors.Is(err, ErrFakeIPTarget) {
			out.IPClass = string(IPFakeIP)
			out.Error = err.Error()
			return out, nil
		}
		out.IPClass = string(IPBlocked)
		out.Error = err.Error()
		if errors.Is(err, ErrSSRFBlocked) {
			return out, ErrSSRFBlocked
		}
		return out, ErrInvalidTarget
	}
	if err := m.sleep(ctx); err != nil {
		return nil, err
	}
	out.ResolvedIP = "162.159.135.232"
	out.IPClass = string(IPPublic)
	out.DNS = &DNSResult{
		Domain: host, Status: "clean", SystemIPs: []string{"162.159.135.232"}, DoHIPs: []string{"162.159.135.232"},
		SystemMs: 14, DoHMs: 31, DoHProvider: "Cloudflare DoH (1.1.1.1)",
		Detail: "System DNS matches Cloudflare DoH (simulated)",
	}
	status := "ok"
	detail := "TLS 1.3 handshake succeeded in 67 ms (TCP 26 ms + TLS 41 ms)"
	if host == "discord.com" || host == "instagram.com" {
		status = "tls_reset"
		detail = "TLS Reset (RST) after ClientHello — active SNI DPI injection"
	} else if host == "youtube.com" {
		status = "tls_timeout"
		detail = "TLS Timeout / Blackhole — ClientHello silently dropped by DPI"
	}
	out.TLS = &TLSResult{
		Target: rawTarget, Host: host, Port: port, ResolvedIP: "162.159.135.232", IPSource: "system",
		Status: status, TCPMs: 26, TLSMs: 41, TotalMs: 67, TLSVersion: "TLS 1.3", ALPN: "h2",
		CertSubject: host, Detail: detail, IsCustom: true,
	}
	out.QUIC = &QUICResult{
		Host: host, Port: port, ResolvedIP: "162.159.135.232", Status: "udp_blocked", ReplyType: "none",
		Detail: "Silent UDP/443 drop after 2 attempts — QUIC likely filtered (simulated)",
	}
	out.Stream = &StreamResult{
		Label: host, Host: host, ResolvedIP: "162.159.135.232", Status: "ok",
		SmallBytes: 1024, SmallMs: 29, LargeBytes: 65536, TargetBytes: 65536, LargeMs: 142, SpeedKBps: 450.7,
		Detail: "64 KiB delivered cleanly in 142 ms (450.7 KB/s)",
	}
	return out, nil
}

func buildMockDataset(preset PresetInfo) ([]DNSResult, []TLSResult, []StreamResult, []QUICResult, RouteStatus) {
	route := RouteStatus{
		Mode:   "direct",
		Banner: "Direct ISP route detected — measurements reflect your raw ISP / DPI path (simulated).",
	}
	switch preset.ID {
	case "global":
		dns := []DNSResult{
			{Domain: "cloudflare.com", Status: "clean", SystemIPs: []string{"104.16.132.229"}, DoHIPs: []string{"104.16.132.229"}, SystemMs: 11, DoHMs: 24, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System DNS matches Cloudflare DoH"},
			{Domain: "github.com", Status: "clean", SystemIPs: []string{"140.82.121.4"}, DoHIPs: []string{"140.82.121.4"}, SystemMs: 14, DoHMs: 26, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System DNS matches Cloudflare DoH"},
			{Domain: "google.com", Status: "clean", SystemIPs: []string{"142.250.185.78"}, DoHIPs: []string{"142.250.185.78"}, SystemMs: 10, DoHMs: 22, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System DNS matches Cloudflare DoH"},
			{Domain: "wikipedia.org", Status: "clean", SystemIPs: []string{"185.15.59.224"}, DoHIPs: []string{"185.15.59.224"}, SystemMs: 16, DoHMs: 28, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System DNS matches Cloudflare DoH"},
		}
		tlsList := []TLSResult{
			{Target: "cloudflare.com", Host: "cloudflare.com", Port: 443, ResolvedIP: "104.16.132.229", IPSource: "system", Status: "ok", TCPMs: 18, TLSMs: 27, TotalMs: 45, TLSVersion: "TLS 1.3", ALPN: "h2", CertSubject: "cloudflare.com", Detail: "TLS 1.3 handshake succeeded in 45 ms", IsBaseline: true},
			{Target: "github.com", Host: "github.com", Port: 443, ResolvedIP: "140.82.121.4", IPSource: "system", Status: "ok", TCPMs: 24, TLSMs: 34, TotalMs: 58, TLSVersion: "TLS 1.3", ALPN: "h2", CertSubject: "github.com", Detail: "TLS 1.3 handshake succeeded in 58 ms", IsBaseline: true},
			{Target: "google.com", Host: "google.com", Port: 443, ResolvedIP: "142.250.185.78", IPSource: "system", Status: "ok", TCPMs: 19, TLSMs: 28, TotalMs: 47, TLSVersion: "TLS 1.3", ALPN: "h2", CertSubject: "*.google.com", Detail: "TLS 1.3 handshake succeeded in 47 ms", IsBaseline: true},
			{Target: "wikipedia.org", Host: "wikipedia.org", Port: 443, ResolvedIP: "185.15.59.224", IPSource: "system", Status: "ok", TCPMs: 29, TLSMs: 39, TotalMs: 68, TLSVersion: "TLS 1.3", ALPN: "h2", CertSubject: "*.wikipedia.org", Detail: "TLS 1.3 handshake succeeded in 68 ms", IsBaseline: true},
			{Target: "mozilla.org", Host: "mozilla.org", Port: 443, ResolvedIP: "34.117.35.28", IPSource: "system", Status: "ok", TCPMs: 31, TLSMs: 41, TotalMs: 72, TLSVersion: "TLS 1.3", ALPN: "h2", CertSubject: "mozilla.org", Detail: "TLS 1.3 handshake succeeded in 72 ms", IsBaseline: true},
		}
		streams := []StreamResult{
			{Label: "Cloudflare Edge 64 KiB", Host: "speed.cloudflare.com", ResolvedIP: "104.18.38.10", Status: "ok", SmallBytes: 1024, SmallMs: 24, LargeBytes: 65536, TargetBytes: 65536, LargeMs: 82, SpeedKBps: 780.5, Detail: "64 KiB delivered cleanly in 82 ms (780.5 KB/s)"},
			{Label: "Cloudflare CDN (cdnjs)", Host: "cdnjs.cloudflare.com", ResolvedIP: "104.17.24.14", Status: "ok", SmallBytes: 1024, SmallMs: 22, LargeBytes: 65536, TargetBytes: 65536, LargeMs: 91, SpeedKBps: 703.3, Detail: "64 KiB delivered cleanly in 91 ms (703.3 KB/s)"},
			{Label: "Google CDN (ajax)", Host: "ajax.googleapis.com", ResolvedIP: "142.250.185.74", Status: "ok", SmallBytes: 1024, SmallMs: 25, LargeBytes: 65536, TargetBytes: 65536, LargeMs: 96, SpeedKBps: 666.7, Detail: "64 KiB delivered cleanly in 96 ms (666.7 KB/s)"},
		}
		quics := []QUICResult{
			{Host: "cloudflare.com", Port: 443, ResolvedIP: "104.16.132.229", Status: "ok", RTTMs: 21, ReplyType: "version_negotiation", Versions: []string{"QUIC v1", "QUIC v2"}, Detail: "UDP/443 QUIC reachable in 21 ms (version_negotiation · QUIC v1, QUIC v2)"},
			{Host: "google.com", Port: 443, ResolvedIP: "142.250.185.78", Status: "ok", RTTMs: 23, ReplyType: "version_negotiation", Versions: []string{"QUIC v1", "QUIC v2"}, Detail: "UDP/443 QUIC reachable in 23 ms (version_negotiation · QUIC v1, QUIC v2)"},
		}
		return dns, tlsList, streams, quics, route

	case "cn":
		dns := []DNSResult{
			{Domain: "cloudflare.com", Status: "clean", SystemIPs: []string{"104.16.132.229"}, DoHIPs: []string{"104.16.132.229"}, SystemMs: 18, DoHMs: 65, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System DNS matches Cloudflare DoH"},
			{Domain: "github.com", Status: "clean", SystemIPs: []string{"20.205.243.166"}, DoHIPs: []string{"20.205.243.166"}, SystemMs: 22, DoHMs: 70, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System DNS matches Cloudflare DoH"},
			{Domain: "google.com", Status: "poisoned", SystemIPs: []string{"31.13.79.1"}, DoHIPs: []string{"142.250.185.78"}, SystemMs: 9, DoHMs: 68, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System IP 31.13.79.1 differs from DoH (142.250.185.78) and failed TLS cert check"},
			{Domain: "wikipedia.org", Status: "poisoned", SystemIPs: []string{"199.59.148.96"}, DoHIPs: []string{"185.15.59.224"}, SystemMs: 8, DoHMs: 72, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "GFW DNS injection detected"},
			{Domain: "youtube.com", Status: "poisoned", SystemIPs: []string{"127.0.0.1"}, DoHIPs: []string{"142.250.185.78"}, SystemMs: 7, DoHMs: 69, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System DNS returned sinkhole IP 127.0.0.1"},
		}
		tlsList := []TLSResult{
			{Target: "cloudflare.com", Host: "cloudflare.com", Port: 443, ResolvedIP: "104.16.132.229", IPSource: "system", Status: "ok", TCPMs: 52, TLSMs: 69, TotalMs: 121, TLSVersion: "TLS 1.3", ALPN: "h2", CertSubject: "cloudflare.com", Detail: "TLS 1.3 handshake succeeded in 121 ms", IsBaseline: true},
			{Target: "github.com", Host: "github.com", Port: 443, ResolvedIP: "20.205.243.166", IPSource: "system", Status: "ok", TCPMs: 64, TLSMs: 98, TotalMs: 162, TLSVersion: "TLS 1.3", ALPN: "h2", CertSubject: "github.com", Detail: "TLS 1.3 handshake succeeded in 162 ms", IsBaseline: true},
			{Target: "google.com", Host: "google.com", Port: 443, ResolvedIP: "142.250.185.78", IPSource: "doh", Status: "tls_reset", TCPMs: 58, TLSMs: 34, TotalMs: 92, Detail: "TLS Reset (RST) after ClientHello — active SNI DPI injection"},
			{Target: "wikipedia.org", Host: "wikipedia.org", Port: 443, ResolvedIP: "185.15.59.224", IPSource: "doh", Status: "tls_reset", TCPMs: 71, TLSMs: 29, TotalMs: 100, Detail: "TLS Reset (RST) after ClientHello — active SNI DPI injection"},
			{Target: "youtube.com", Host: "youtube.com", Port: 443, ResolvedIP: "142.250.185.78", IPSource: "doh", Status: "tls_timeout", TCPMs: 61, TLSMs: 4000, TotalMs: 4061, Detail: "TLS Timeout / Blackhole — ClientHello silently dropped by DPI"},
			{Target: "openai.com", Host: "openai.com", Port: 443, ResolvedIP: "104.18.33.45", IPSource: "doh", Status: "tls_reset", TCPMs: 59, TLSMs: 31, TotalMs: 90, Detail: "TLS Reset (RST) after ClientHello — active SNI DPI injection"},
		}
		streams := []StreamResult{
			{Label: "Cloudflare Edge 64 KiB", Host: "speed.cloudflare.com", ResolvedIP: "104.18.38.10", Status: "ok", SmallBytes: 1024, SmallMs: 72, LargeBytes: 65536, TargetBytes: 65536, LargeMs: 390, SpeedKBps: 164.1, Detail: "64 KiB delivered cleanly in 390 ms (164.1 KB/s)"},
			{Label: "Cloudflare CDN (cdnjs)", Host: "cdnjs.cloudflare.com", ResolvedIP: "104.17.24.14", Status: "throttled", SmallBytes: 1024, SmallMs: 78, LargeBytes: 65536, TargetBytes: 65536, LargeMs: 3100, SpeedKBps: 20.6, Detail: "Completed 64.0 KiB slowly in 3100 ms (20.6 KB/s)"},
			{Label: "Google CDN (ajax)", Host: "ajax.googleapis.com", ResolvedIP: "142.250.185.74", Status: "blocked", SmallBytes: 0, SmallMs: 3500, LargeBytes: 0, TargetBytes: 65536, Detail: "1 KiB probe failed before stream start (TLS RST)"},
		}
		quics := []QUICResult{
			{Host: "cloudflare.com", Port: 443, ResolvedIP: "104.16.132.229", Status: "udp_blocked", ReplyType: "none", Detail: "Silent UDP/443 drop after 2 attempts — QUIC / Hysteria2 / TUIC likely blocked"},
			{Host: "google.com", Port: 443, ResolvedIP: "142.250.185.78", Status: "udp_blocked", ReplyType: "none", Detail: "Silent UDP/443 drop after 2 attempts — QUIC / Hysteria2 / TUIC likely blocked"},
			{Host: "youtube.com", Port: 443, ResolvedIP: "142.250.185.78", Status: "udp_blocked", ReplyType: "none", Detail: "Silent UDP/443 drop after 2 attempts — QUIC / Hysteria2 / TUIC likely blocked"},
		}
		return dns, tlsList, streams, quics, route

	case "ir":
		dns := []DNSResult{
			{Domain: "cloudflare.com", Status: "clean", SystemIPs: []string{"104.16.132.229"}, DoHIPs: []string{"104.16.132.229"}, SystemMs: 25, DoHMs: 84, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System DNS matches Cloudflare DoH"},
			{Domain: "github.com", Status: "clean", SystemIPs: []string{"140.82.121.4"}, DoHIPs: []string{"140.82.121.4"}, SystemMs: 28, DoHMs: 88, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System DNS matches Cloudflare DoH"},
			{Domain: "telegram.org", Status: "poisoned", SystemIPs: []string{"10.10.34.35"}, DoHIPs: []string{"149.154.167.99"}, SystemMs: 6, DoHMs: 82, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System DNS returned sinkhole/private IP 10.10.34.35"},
			{Domain: "youtube.com", Status: "poisoned", SystemIPs: []string{"10.10.34.36"}, DoHIPs: []string{"142.250.185.78"}, SystemMs: 6, DoHMs: 85, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System DNS returned sinkhole/private IP 10.10.34.36"},
			{Domain: "signal.org", Status: "nxdomain_hijack", DoHIPs: []string{"76.223.92.165"}, SystemMs: 12, DoHMs: 87, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System DNS returned NXDOMAIN while Cloudflare DoH resolved 76.223.92.165"},
		}
		tlsList := []TLSResult{
			{Target: "cloudflare.com", Host: "cloudflare.com", Port: 443, ResolvedIP: "104.16.132.229", IPSource: "system", Status: "ok", TCPMs: 68, TLSMs: 91, TotalMs: 159, TLSVersion: "TLS 1.3", ALPN: "h2", CertSubject: "cloudflare.com", Detail: "TLS 1.3 handshake succeeded in 159 ms", IsBaseline: true},
			{Target: "github.com", Host: "github.com", Port: 443, ResolvedIP: "140.82.121.4", IPSource: "system", Status: "ok", TCPMs: 74, TLSMs: 102, TotalMs: 176, TLSVersion: "TLS 1.3", ALPN: "h2", CertSubject: "github.com", Detail: "TLS 1.3 handshake succeeded in 176 ms", IsBaseline: true},
			{Target: "telegram.org", Host: "telegram.org", Port: 443, ResolvedIP: "149.154.167.99", IPSource: "doh", Status: "tcp_blocked", TCPMs: 3500, TotalMs: 3500, Detail: "TCP Blocked / Blackhole (SYN timeout)"},
			{Target: "youtube.com", Host: "youtube.com", Port: 443, ResolvedIP: "142.250.185.78", IPSource: "doh", Status: "tls_timeout", TCPMs: 79, TLSMs: 4000, TotalMs: 4079, Detail: "TLS Timeout / Blackhole — ClientHello silently dropped by DPI"},
			{Target: "instagram.com", Host: "instagram.com", Port: 443, ResolvedIP: "157.240.20.174", IPSource: "doh", Status: "tls_reset", TCPMs: 72, TLSMs: 48, TotalMs: 120, Detail: "TLS Reset (RST) after ClientHello — active SNI DPI injection"},
			{Target: "signal.org", Host: "signal.org", Port: 443, ResolvedIP: "76.223.92.165", IPSource: "doh", Status: "tls_timeout", TCPMs: 85, TLSMs: 4000, TotalMs: 4085, Detail: "TLS Timeout / Blackhole — ClientHello silently dropped by DPI"},
		}
		streams := []StreamResult{
			{Label: "Cloudflare Edge 64 KiB", Host: "speed.cloudflare.com", ResolvedIP: "104.18.38.10", Status: "ok", SmallBytes: 1024, SmallMs: 92, LargeBytes: 65536, TargetBytes: 65536, LargeMs: 520, SpeedKBps: 123.1, Detail: "64 KiB delivered cleanly in 520 ms (123.1 KB/s)"},
			{Label: "Cloudflare CDN (cdnjs)", Host: "cdnjs.cloudflare.com", ResolvedIP: "104.17.24.14", Status: "throttled", SmallBytes: 1024, SmallMs: 95, LargeBytes: 65536, TargetBytes: 65536, LargeMs: 4200, SpeedKBps: 15.2, Detail: "Completed 64.0 KiB slowly in 4200 ms (15.2 KB/s)"},
			{Label: "Google CDN (ajax)", Host: "ajax.googleapis.com", ResolvedIP: "142.250.185.74", Status: "cutoff_16kb", SmallBytes: 1024, SmallMs: 89, LargeBytes: 16384, TargetBytes: 65536, LargeMs: 5500, SpeedKBps: 2.9, Detail: "1 KiB passed (89 ms) but 64 KiB stalled at 16.0 KiB"},
		}
		quics := []QUICResult{
			{Host: "cloudflare.com", Port: 443, ResolvedIP: "104.16.132.229", Status: "udp_blocked", ReplyType: "none", Detail: "Silent UDP/443 drop after 2 attempts"},
			{Host: "google.com", Port: 443, ResolvedIP: "142.250.185.78", Status: "udp_blocked", ReplyType: "none", Detail: "Silent UDP/443 drop after 2 attempts"},
			{Host: "youtube.com", Port: 443, ResolvedIP: "142.250.185.78", Status: "udp_blocked", ReplyType: "none", Detail: "Silent UDP/443 drop after 2 attempts"},
		}
		return dns, tlsList, streams, quics, route

	default: // "ru" — realistic Russian TSPU profile
		dns := []DNSResult{
			{Domain: "cloudflare.com", Status: "clean", SystemIPs: []string{"104.16.132.229"}, DoHIPs: []string{"104.16.132.229"}, SystemMs: 14, DoHMs: 36, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System DNS matches Cloudflare DoH"},
			{Domain: "github.com", Status: "clean", SystemIPs: []string{"140.82.121.4"}, DoHIPs: []string{"140.82.121.4"}, SystemMs: 16, DoHMs: 38, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System DNS matches Cloudflare DoH"},
			{Domain: "discord.com", Status: "clean", SystemIPs: []string{"162.159.135.232"}, DoHIPs: []string{"162.159.135.232"}, SystemMs: 15, DoHMs: 35, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System DNS matches Cloudflare DoH (block is at TLS SNI layer)"},
			{Domain: "youtube.com", Status: "clean", SystemIPs: []string{"142.250.185.78"}, DoHIPs: []string{"142.250.185.78"}, SystemMs: 13, DoHMs: 34, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System DNS matches Cloudflare DoH (throttled at TLS/QUIC layer)"},
			{Domain: "instagram.com", Status: "clean", SystemIPs: []string{"157.240.20.174"}, DoHIPs: []string{"157.240.20.174"}, SystemMs: 17, DoHMs: 40, DoHProvider: "Cloudflare DoH (1.1.1.1)", Detail: "System DNS matches Cloudflare DoH"},
		}
		tlsList := []TLSResult{
			{Target: "cloudflare.com", Host: "cloudflare.com", Port: 443, ResolvedIP: "104.16.132.229", IPSource: "system", Status: "ok", TCPMs: 32, TLSMs: 44, TotalMs: 76, TLSVersion: "TLS 1.3", ALPN: "h2", CertSubject: "cloudflare.com", Detail: "TLS 1.3 handshake succeeded in 76 ms", IsBaseline: true},
			{Target: "github.com", Host: "github.com", Port: 443, ResolvedIP: "140.82.121.4", IPSource: "system", Status: "ok", TCPMs: 39, TLSMs: 52, TotalMs: 91, TLSVersion: "TLS 1.3", ALPN: "h2", CertSubject: "github.com", Detail: "TLS 1.3 handshake succeeded in 91 ms", IsBaseline: true},
			{Target: "discord.com", Host: "discord.com", Port: 443, ResolvedIP: "162.159.135.232", IPSource: "system", Status: "tls_reset", TCPMs: 34, TLSMs: 28, TotalMs: 62, Detail: "TLS Reset (RST) after ClientHello — active TSPU SNI injection"},
			{Target: "youtube.com", Host: "youtube.com", Port: 443, ResolvedIP: "142.250.185.78", IPSource: "system", Status: "tls_timeout", TCPMs: 36, TLSMs: 4000, TotalMs: 4036, Detail: "TLS Timeout / Blackhole — ClientHello silently dropped by TSPU"},
			{Target: "instagram.com", Host: "instagram.com", Port: 443, ResolvedIP: "157.240.20.174", IPSource: "system", Status: "tls_reset", TCPMs: 41, TLSMs: 22, TotalMs: 63, Detail: "TLS Reset (RST) after ClientHello — active TSPU SNI injection"},
			{Target: "chatgpt.com", Host: "chatgpt.com", Port: 443, ResolvedIP: "104.18.32.47", IPSource: "system", Status: "ok", TCPMs: 35, TLSMs: 48, TotalMs: 83, TLSVersion: "TLS 1.3", ALPN: "h2", CertSubject: "chatgpt.com", Detail: "TLS 1.3 handshake succeeded in 83 ms"},
		}
		streams := []StreamResult{
			{Label: "Cloudflare Edge 64 KiB", Host: "speed.cloudflare.com", ResolvedIP: "104.18.38.10", Status: "ok", SmallBytes: 1024, SmallMs: 42, LargeBytes: 65536, TargetBytes: 65536, LargeMs: 185, SpeedKBps: 345.9, Detail: "64 KiB delivered cleanly in 185 ms (345.9 KB/s)"},
			{Label: "Cloudflare CDN (cdnjs)", Host: "cdnjs.cloudflare.com", ResolvedIP: "104.17.24.14", Status: "cutoff_16kb", SmallBytes: 1024, SmallMs: 39, LargeBytes: 16384, TargetBytes: 65536, LargeMs: 5500, SpeedKBps: 2.9, Detail: "1 KiB passed (39 ms) but 64 KiB stalled at 16.0 KiB — classic 16–32 KB TSPU cutoff"},
			{Label: "Google CDN (ajax)", Host: "ajax.googleapis.com", ResolvedIP: "142.250.185.74", Status: "ok", SmallBytes: 1024, SmallMs: 44, LargeBytes: 65536, TargetBytes: 65536, LargeMs: 210, SpeedKBps: 304.8, Detail: "64 KiB delivered cleanly in 210 ms (304.8 KB/s)"},
		}
		quics := []QUICResult{
			{Host: "cloudflare.com", Port: 443, ResolvedIP: "104.16.132.229", Status: "ok", RTTMs: 34, ReplyType: "version_negotiation", Versions: []string{"QUIC v1", "QUIC v2"}, Detail: "UDP/443 QUIC reachable in 34 ms (version_negotiation · QUIC v1, QUIC v2)"},
			{Host: "google.com", Port: 443, ResolvedIP: "142.250.185.78", Status: "udp_blocked", ReplyType: "none", Detail: "Silent UDP/443 drop after 2 attempts — QUIC filtered"},
			{Host: "youtube.com", Port: 443, ResolvedIP: "142.250.185.78", Status: "udp_blocked", ReplyType: "none", Detail: "Silent UDP/443 drop after 2 attempts — QUIC filtered"},
		}
		return dns, tlsList, streams, quics, route
	}
}

func newReportID(ts time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return ts.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b[:])
}
