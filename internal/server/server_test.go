package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"tunhub-dpi-doctor/internal/history"
	"tunhub-dpi-doctor/internal/probe"
	"tunhub-dpi-doctor/internal/session"
)

func startServer(t *testing.T, cfg Config) (*Server, <-chan error) {
	t.Helper()
	if cfg.Runner == nil {
		cfg.Runner = probe.NewMockRunner(0)
	}
	s, err := Listen(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		defer close(done)
		done <- s.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("server shutdown timed out")
		}
	})
	return s, done
}

func doReq(t *testing.T, s *Server, method, path, body, auth, origin string, want int) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, s.origin+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != want {
		t.Fatalf("%s %s: status=%d want=%d body=%q err=%v", method, path, resp.StatusCode, want, data, err)
	}
	for k, v := range map[string]string{
		"Cache-Control":          "no-store",
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "same-origin",
		"X-Frame-Options":        "DENY",
	} {
		if resp.Header.Get(k) != v {
			t.Errorf("missing security header %s=%q", k, resp.Header.Get(k))
		}
	}
	return data
}

func TestLoopbackSecuritySSRFAndSSE(t *testing.T) {
	for _, bad := range []string{"0.0.0.0:0", "localhost:8080", "[::1]:0", ":8080"} {
		if _, err := Listen(Config{Listen: bad}); err == nil {
			t.Fatalf("accepted non-127.0.0.1 listen addr %q", bad)
		}
	}

	hist := history.NewStore(filepath.Join(t.TempDir(), "reports"))
	s, _ := startServer(t, Config{History: hist})
	if !regexp.MustCompile(`^http://127\.0\.0\.1:[1-9][0-9]{0,4}/\?token=[0-9a-f]{64}$`).MatchString(s.URL()) {
		t.Fatalf("invalid standalone URL: %s", s.URL())
	}

	auth := "Bearer " + s.token
	// Static assets served without bearer token.
	doReq(t, s, "GET", "/", "", "", "", http.StatusOK)

	// Token enforcement on /api/* (must return structured JSON error).
	for _, badTok := range []string{"", "Bearer " + strings.Repeat("0", 64), s.token} {
		errBody := doReq(t, s, "GET", "/api/meta?token="+s.token, "", badTok, "", http.StatusUnauthorized)
		var errObj map[string]string
		if err := json.Unmarshal(errBody, &errObj); err != nil || errObj["code"] != "unauthorized" {
			t.Fatalf("expected JSON unauthorized error, got %q", errBody)
		}
	}

	// Origin enforcement on /api/* (structured JSON).
	for _, tc := range []struct{ method, path, body, origin string }{
		{"GET", "/api/meta", "", "https://evil.example"},
		{"POST", "/api/probe/custom", `{"target":"discord.com"}`, "null"},
	} {
		errBody := doReq(t, s, tc.method, tc.path, tc.body, auth, tc.origin, http.StatusForbidden)
		var errObj map[string]string
		if err := json.Unmarshal(errBody, &errObj); err != nil || errObj["code"] != "forbidden_origin" {
			t.Fatalf("expected JSON forbidden_origin error, got %q", errBody)
		}
	}

	// Host header enforcement (DNS rebinding defense-in-depth).
	{
		req, err := http.NewRequestWithContext(t.Context(), "GET", s.origin+"/api/meta", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "rebind.evil.example:41938"
		req.Header.Set("Authorization", auth)
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), `"forbidden_host"`) {
			t.Fatalf("expected 403 forbidden_host on bad Host header, got %d %q", resp.StatusCode, body)
		}
	}

	// Malformed JSON and missing history return structured JSON errors.
	badJSON := doReq(t, s, "POST", "/api/probe/custom", `{"unknown":1}`, auth, s.origin, http.StatusBadRequest)
	if !strings.Contains(string(badJSON), `"invalid_request"`) {
		t.Fatalf("expected JSON invalid_request error, got %q", badJSON)
	}
	notFound := doReq(t, s, "GET", "/api/history/invalid-id", "", auth, s.origin, http.StatusNotFound)
	if !strings.Contains(string(notFound), `"not_found"`) {
		t.Fatalf("expected JSON not_found error, got %q", notFound)
	}

	// Valid meta & ping.
	meta := doReq(t, s, "GET", "/api/meta", "", auth, s.origin, http.StatusOK)
	if !strings.Contains(string(meta), `"connected":true`) || !strings.Contains(string(meta), `"mockMode":true`) {
		t.Fatalf("unexpected meta: %s", meta)
	}
	doReq(t, s, "GET", "/api/ping", "", auth, s.origin, http.StatusNoContent)

	// Custom probe SSRF blocking (metadata, RFC1918, loopback) vs Fake-IP transparent reporting.
	for _, blocked := range []string{"169.254.169.254", "127.0.0.1", "10.0.0.1", "localhost", "[::1]:443"} {
		body := doReq(t, s, "POST", "/api/probe/custom", `{"target":"`+blocked+`"}`, auth, s.origin, http.StatusBadRequest)
		if !strings.Contains(string(body), `"ssrf_blocked"`) {
			t.Fatalf("expected ssrf_blocked for %s, got %s", blocked, body)
		}
	}
	fakeResp := doReq(t, s, "POST", "/api/probe/custom", `{"target":"198.18.0.10"}`, auth, s.origin, http.StatusOK)
	if !strings.Contains(string(fakeResp), `"ipClass":"fake_ip"`) {
		t.Fatalf("expected transparent fake_ip response, got %s", fakeResp)
	}
	customOK := doReq(t, s, "POST", "/api/probe/custom", `{"target":"discord.com:443"}`, auth, s.origin, http.StatusOK)
	if !strings.Contains(string(customOK), `"tls_reset"`) {
		t.Fatalf("unexpected custom probe response: %s", customOK)
	}

	// SSE probe stream in mock mode MUST NOT pollute real history!
	streamBody := string(doReq(t, s, "POST", "/api/probe/stream", `{"preset":"ru","customTargets":["example.com"]}`, auth, s.origin, http.StatusOK))
	for _, wantEvent := range []string{"event: start", "event: route", "event: pillar", "event: complete"} {
		if !strings.Contains(streamBody, wantEvent) {
			t.Fatalf("SSE stream missing %q:\n%s", wantEvent, streamBody)
		}
	}

	histRaw := doReq(t, s, "GET", "/api/history", "", auth, s.origin, http.StatusOK)
	var histResp struct {
		Entries []history.Entry `json:"entries"`
	}
	if err := json.Unmarshal(histRaw, &histResp); err != nil || len(histResp.Entries) != 0 {
		t.Fatalf("mock run must not save to history, got: %s (%v)", histRaw, err)
	}

	// Real (non-mock) runner persists report to history cleanly.
	liveHist := history.NewStore(filepath.Join(t.TempDir(), "live-reports"))
	sLive, _ := startServer(t, Config{Runner: &fakeRealRunner{}, History: liveHist})
	liveAuth := "Bearer " + sLive.token
	doReq(t, sLive, "POST", "/api/probe/stream", `{"preset":"ru"}`, liveAuth, sLive.origin, http.StatusOK)
	liveHistRaw := doReq(t, sLive, "GET", "/api/history", "", liveAuth, sLive.origin, http.StatusOK)
	var liveHistResp struct {
		Entries []history.Entry `json:"entries"`
	}
	if err := json.Unmarshal(liveHistRaw, &liveHistResp); err != nil || len(liveHistResp.Entries) != 1 {
		t.Fatalf("unexpected live history list: %s (%v)", liveHistRaw, err)
	}
	repRaw := doReq(t, sLive, "GET", "/api/history/"+liveHistResp.Entries[0].ID, "", liveAuth, sLive.origin, http.StatusOK)
	var saved probe.Report
	if err := json.Unmarshal(repRaw, &saved); err != nil || saved.Preset != "ru" || saved.Score <= 0 {
		t.Fatalf("unexpected saved report: %s (%v)", repRaw, err)
	}
}

type fakeRealRunner struct{}

func (*fakeRealRunner) IsMock() bool { return false }
func (*fakeRealRunner) ProbeCustom(context.Context, string) (*probe.CustomTargetReport, error) {
	return &probe.CustomTargetReport{Host: "example.com", Port: 443, IPClass: "public"}, nil
}
func (*fakeRealRunner) Run(_ context.Context, opts probe.RunOptions, emit func(probe.Event)) (*probe.Report, error) {
	rep := &probe.Report{
		ID:          "20261231T120000Z-1234abcd",
		Timestamp:   time.Now().UTC(),
		Preset:      opts.Preset,
		PresetLabel: "Russia · TSPU",
		Score:       88,
		ScoreLabel:  "Clean ISP",
		Route:       probe.RouteStatus{Mode: "direct"},
	}
	if emit != nil {
		emit(probe.Event{Type: "complete", Progress: 100, Data: rep})
	}
	return rep, nil
}

func TestSessionURLAndIdleShutdown(t *testing.T) {
	sess := &session.Session{
		Dir:        t.TempDir(),
		ID:         strings.Repeat("b", 32),
		Active:     true,
		TargetCore: "concord",
		Proxies: []session.ProxyDescriptor{
			{Name: "AnyTLS-1", Type: "anytls", Protocol: "anytls", Label: "AnyTLS", Transport: "tcp", CoreCompatible: true},
		},
	}
	s, done := startServer(t, Config{
		Session:     sess,
		IdleTimeout: 120 * time.Millisecond,
	})
	if !regexp.MustCompile(`^http://127\.0\.0\.1:[1-9][0-9]{0,4}/\?session=1&token=[0-9a-f]{64}$`).MatchString(s.URL()) {
		t.Fatalf("session URL violates plugin-session-v1 ready schema: %s", s.URL())
	}

	meta := string(doReq(t, s, "GET", "/api/meta", "", "Bearer "+s.token, s.origin, http.StatusOK))
	if !strings.Contains(meta, `"targetCore":"concord"`) || !strings.Contains(meta, `"AnyTLS-1"`) ||
		strings.Contains(meta, sess.ID) || strings.Contains(meta, sess.Dir) {
		t.Fatalf("meta leaked private fields or missed session info: %s", meta)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not shut down after idle timeout")
	}
}

type blockingRunner struct {
	mu      sync.Mutex
	calls   int
	started []chan struct{}
	ctxs    []context.Context
	release []chan struct{}
}

func (*blockingRunner) IsMock() bool { return true }
func (*blockingRunner) ProbeCustom(context.Context, string) (*probe.CustomTargetReport, error) {
	return &probe.CustomTargetReport{}, nil
}
func (b *blockingRunner) Run(ctx context.Context, _ probe.RunOptions, _ func(probe.Event)) (*probe.Report, error) {
	b.mu.Lock()
	idx := b.calls
	b.calls++
	started := b.started[idx]
	release := b.release[idx]
	b.ctxs[idx] = ctx
	b.mu.Unlock()
	close(started)
	<-release
	return nil, ctx.Err()
}

func TestProbeStreamRunSeqConcurrency(t *testing.T) {
	r := &blockingRunner{
		started: []chan struct{}{make(chan struct{}), make(chan struct{}), make(chan struct{})},
		ctxs:    make([]context.Context, 3),
		release: []chan struct{}{make(chan struct{}), make(chan struct{}), make(chan struct{})},
	}
	s, _ := startServer(t, Config{Runner: r})
	auth := "Bearer " + s.token
	startStream := func() chan struct{} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			req, _ := http.NewRequestWithContext(t.Context(), "POST", s.origin+"/api/probe/stream", strings.NewReader(`{"preset":"ru"}`))
			req.Header.Set("Authorization", auth)
			req.Header.Set("Origin", s.origin)
			req.Header.Set("Content-Type", "application/json")
			resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
			if err != nil {
				t.Errorf("stream request failed: %v", err)
				return
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}()
		return done
	}

	doneA := startStream()
	<-r.started[0]

	doneB := startStream()
	<-r.started[1]
	select {
	case <-r.ctxs[0].Done():
	case <-time.After(time.Second):
		t.Fatal("run A was not canceled when run B started")
	}

	// Let run A's defer finish while run B is still active.
	close(r.release[0])
	<-doneA

	// Run C must still cancel run B (proves A's defer did not clear B's runCancel).
	doneC := startStream()
	<-r.started[2]
	select {
	case <-r.ctxs[1].Done():
	case <-time.After(time.Second):
		t.Fatal("run B was not canceled when run C started")
	}

	close(r.release[1])
	close(r.release[2])
	<-doneB
	<-doneC

	s.runMu.Lock()
	leftover := s.runCancel
	s.runMu.Unlock()
	if leftover != nil {
		t.Fatal("expected runCancel to be cleared after final run finished")
	}
}

func TestUnauthRequestsDoNotResetIdleTimeout(t *testing.T) {
	s, done := startServer(t, Config{IdleTimeout: 160 * time.Millisecond})

	// Repeatedly hit unauthenticated endpoints faster than IdleTimeout; server MUST still shut down.
	stopPoke := make(chan struct{})
	go func() {
		client := &http.Client{Timeout: time.Second}
		for {
			select {
			case <-stopPoke:
				return
			case <-time.After(30 * time.Millisecond):
				req, _ := http.NewRequestWithContext(t.Context(), "GET", s.origin+"/api/meta", nil)
				if resp, err := client.Do(req); err == nil {
					_, _ = io.ReadAll(resp.Body)
					resp.Body.Close()
				}
			}
		}
	}()
	defer close(stopPoke)

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("unauthenticated requests kept idle server alive indefinitely")
	}
}

type blockingCustomRunner struct {
	started chan struct{}
	release chan struct{}
}

func (*blockingCustomRunner) IsMock() bool { return false }
func (*blockingCustomRunner) Run(context.Context, probe.RunOptions, func(probe.Event)) (*probe.Report, error) {
	return nil, nil
}
func (b *blockingCustomRunner) ProbeCustom(ctx context.Context, _ string) (*probe.CustomTargetReport, error) {
	b.started <- struct{}{}
	select {
	case <-b.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return &probe.CustomTargetReport{Host: "example.com", Port: 443, IPClass: "public"}, nil
}

func TestCustomProbeConcurrencyLimit(t *testing.T) {
	r := &blockingCustomRunner{
		started: make(chan struct{}, 4),
		release: make(chan struct{}),
	}
	s, _ := startServer(t, Config{Runner: r})
	auth := "Bearer " + s.token

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			doReq(t, s, "POST", "/api/probe/custom", `{"target":"example.com"}`, auth, s.origin, http.StatusOK)
		}()
	}
	for i := 0; i < 4; i++ {
		select {
		case <-r.started:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for 4 custom probes to start")
		}
	}

	// 5th concurrent request must immediately receive JSON 429.
	body := doReq(t, s, "POST", "/api/probe/custom", `{"target":"example.com"}`, auth, s.origin, http.StatusTooManyRequests)
	if !strings.Contains(string(body), `"too_many_requests"`) {
		t.Fatalf("expected JSON too_many_requests on 5th custom probe, got %q", body)
	}

	close(r.release)
	wg.Wait()
}
