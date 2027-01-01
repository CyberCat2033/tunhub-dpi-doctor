// Package server serves the embedded M3 Expressive UI and authenticated loopback DPI API.
package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	dpidoctor "tunhub-dpi-doctor"
	"tunhub-dpi-doctor/internal/history"
	"tunhub-dpi-doctor/internal/probe"
	"tunhub-dpi-doctor/internal/session"
)

type Config struct {
	Listen      string
	Session     *session.Session
	Runner      probe.Runner
	History     *history.Store
	IdleTimeout time.Duration
}

type Server struct {
	cfg          Config
	listener     net.Listener
	listenAddr   string
	origin       string
	token        string
	lastActivity atomic.Int64
	customSem    chan struct{}

	runMu     sync.Mutex
	runSeq    uint64
	runCancel context.CancelFunc
}

func Listen(cfg Config) (*Server, error) {
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:0"
	}
	addr, err := netip.ParseAddrPort(cfg.Listen)
	if err != nil || addr.Addr() != netip.MustParseAddr("127.0.0.1") {
		return nil, errors.New("listen address must be 127.0.0.1:<port>")
	}
	if cfg.Runner == nil {
		cfg.Runner = probe.NewRealRunner()
	}
	ln, err := net.Listen("tcp4", addr.String())
	if err != nil {
		return nil, err
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		ln.Close()
		return nil, err
	}
	listenAddr := ln.Addr().String()
	s := &Server{
		cfg:        cfg,
		listener:   ln,
		listenAddr: listenAddr,
		origin:     "http://" + listenAddr,
		token:      hex.EncodeToString(secret[:]),
		customSem:  make(chan struct{}, 4),
	}
	s.lastActivity.Store(time.Now().UnixNano())
	return s, nil
}

func (s *Server) Origin() string { return s.origin }

func (s *Server) URL() string {
	if s.cfg.Session != nil {
		return s.origin + "/?session=1&token=" + s.token
	}
	return s.origin + "/?token=" + s.token
}

func (s *Server) Serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	srv := &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}

	done := make(chan error, 1)
	go func() { done <- srv.Serve(s.listener) }()

	idle := make(chan struct{})
	if s.cfg.IdleTimeout > 0 {
		tickInterval := min(10*time.Second, max(50*time.Millisecond, s.cfg.IdleTimeout/4))
		go func() {
			ticker := time.NewTicker(tickInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if time.Since(time.Unix(0, s.lastActivity.Load())) >= s.cfg.IdleTimeout {
						close(idle)
						return
					}
				}
			}
		}()
	}

	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
	case <-idle:
	}

	cancel()
	shutdownCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return srv.Close()
	}
	return nil
}

func (s *Server) touch() {
	s.lastActivity.Store(time.Now().UnixNano())
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/meta", s.handleMeta)
	mux.HandleFunc("GET /api/ping", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /api/probe/stream", s.handleProbeStream)
	mux.HandleFunc("POST /api/probe/custom", s.handleProbeCustom)
	mux.HandleFunc("GET /api/history", s.handleHistoryList)
	mux.HandleFunc("GET /api/history/{id}", s.handleHistoryGet)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found", "code": "not_found"})
	})

	files := http.FileServerFS(dpidoctor.Web())
	mux.Handle("GET /{$}", files)
	mux.Handle("GET /style.css", files)
	mux.Handle("GET /app.js", files)

	expectedAuth := []byte("Bearer " + s.token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")

		isAPI := strings.HasPrefix(r.URL.Path, "/api/")
		if r.Host != s.listenAddr {
			if isAPI {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden host", "code": "forbidden_host"})
			} else {
				http.Error(w, "forbidden host", http.StatusForbidden)
			}
			return
		}

		if isAPI {
			authVals := r.Header.Values("Authorization")
			if len(authVals) != 1 || subtle.ConstantTimeCompare([]byte(authVals[0]), expectedAuth) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "code": "unauthorized"})
				return
			}
			origins := r.Header.Values("Origin")
			if len(origins) > 1 || (len(origins) == 1 && origins[0] != s.origin) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin", "code": "forbidden_origin"})
				return
			}
			s.touch()
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, struct {
		Connected bool               `json:"connected"`
		Version   string             `json:"version"`
		MockMode  bool               `json:"mockMode"`
		Presets   []probe.PresetInfo `json:"presets"`
		Session   *session.Session   `json:"session,omitempty"`
	}{
		Connected: true,
		Version:   session.PluginVersion,
		MockMode:  s.cfg.Runner.IsMock(),
		Presets:   probe.Presets(),
		Session:   s.cfg.Session,
	})
}

func (s *Server) handleProbeStream(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Preset        string   `json:"preset"`
		CustomTargets []string `json:"customTargets"`
	}
	if !decodeJSON(w, r, 16<<10, &req) {
		return
	}
	if _, ok := probe.LookupPreset(req.Preset); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown preset", "code": "invalid_preset"})
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported", "code": "streaming_unsupported"})
		return
	}

	// Cancel any previous active probe stream so only one full suite runs at a time.
	runCtx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	s.runMu.Lock()
	s.runSeq++
	mySeq := s.runSeq
	if s.runCancel != nil {
		s.runCancel()
	}
	s.runCancel = cancel
	s.runMu.Unlock()
	defer func() {
		cancel()
		s.runMu.Lock()
		if s.runSeq == mySeq {
			s.runCancel = nil
		}
		s.runMu.Unlock()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	var writeMu sync.Mutex
	sendEvent := func(ev probe.Event) {
		s.touch()
		payload, err := json.Marshal(ev)
		if err != nil {
			return
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, payload)
		flusher.Flush()
	}

	report, err := s.cfg.Runner.Run(runCtx, probe.RunOptions{
		Preset:        req.Preset,
		CustomTargets: req.CustomTargets,
		Session:       s.cfg.Session,
	}, sendEvent)
	if err != nil {
		if runCtx.Err() == nil {
			sendEvent(probe.Event{Type: "error", Message: err.Error()})
		}
		return
	}
	if s.cfg.History != nil && report != nil && !report.MockMode && !s.cfg.Runner.IsMock() {
		_ = s.cfg.History.Save(report)
	}
}

func (s *Server) handleProbeCustom(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target string `json:"target"`
	}
	if !decodeJSON(w, r, 4<<10, &req) {
		return
	}
	if strings.TrimSpace(req.Target) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target is required", "code": "invalid_target"})
		return
	}

	select {
	case s.customSem <- struct{}{}:
		defer func() { <-s.customSem }()
	default:
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many concurrent custom probe requests", "code": "too_many_requests"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	res, err := s.cfg.Runner.ProbeCustom(ctx, req.Target)
	if err != nil {
		code := "probe_error"
		status := http.StatusBadRequest
		if errors.Is(err, probe.ErrSSRFBlocked) {
			code = "ssrf_blocked"
		} else if errors.Is(err, probe.ErrInvalidTarget) {
			code = "invalid_target"
		}
		writeJSON(w, status, map[string]any{"error": err.Error(), "code": code, "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleHistoryList(w http.ResponseWriter, r *http.Request) {
	if s.cfg.History == nil {
		writeJSON(w, http.StatusOK, map[string]any{"entries": []history.Entry{}})
		return
	}
	entries, err := s.cfg.History.List()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cannot list history", "code": "history_error"})
		return
	}
	if entries == nil {
		entries = []history.Entry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (s *Server) handleHistoryGet(w http.ResponseWriter, r *http.Request) {
	if s.cfg.History == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found", "code": "not_found"})
		return
	}
	id := r.PathValue("id")
	raw, err := s.cfg.History.Get(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found", "code": "not_found"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request", "code": "invalid_request"})
		return false
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request", "code": "invalid_request"})
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
