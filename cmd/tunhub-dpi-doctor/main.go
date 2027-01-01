package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"tunhub-dpi-doctor/internal/history"
	"tunhub-dpi-doctor/internal/localfs"
	"tunhub-dpi-doctor/internal/probe"
	"tunhub-dpi-doctor/internal/server"
	"tunhub-dpi-doctor/internal/session"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	var cfg server.Config
	sessionDir := flag.String("tunhub-session", "", "TunHub plugin session directory")
	installPlugin := flag.Bool("install-tunhub-plugin", false, "register this executable as a TunHub desktop plugin")
	noOpen := flag.Bool("no-open", false, "print URL without launching a browser")
	appMode := flag.Bool("app", false, "open in Chromium app window when available")
	mockProbes := flag.Bool("mock-probes", false, "use deterministic simulated DPI probes (for offline tests and previews)")
	flag.StringVar(&cfg.Listen, "listen", "", "loopback listen address (default 127.0.0.1:41938 standalone, 127.0.0.1:0 session)")
	flag.Parse()
	envDir, protocol := os.Getenv("TUNHUB_SESSION_DIR"), os.Getenv("TUNHUB_PLUGIN_PROTOCOL")
	if protocol != "" && (protocol != "1" || envDir == "") || envDir != "" && *sessionDir != "" && *sessionDir != envDir {
		return fmt.Errorf("invalid TunHub launch environment")
	}
	if *sessionDir == "" {
		*sessionDir = envDir
	}

	if *installPlugin {
		if *sessionDir != "" {
			return fmt.Errorf("cannot install plugin during an active session")
		}
		home, err := localfs.Home()
		if err != nil {
			return err
		}
		bin, err := os.Executable()
		if err != nil {
			return err
		}
		canonical, err := filepath.EvalSymlinks(bin)
		if err != nil {
			return err
		}
		path, digest, err := session.InstallPluginManifest(canonical, filepath.Join(home, ".local/share/tunhub/plugins"))
		if err != nil {
			return err
		}
		fmt.Printf("%s\nSHA-256 %s\n", path, digest)
		return nil
	}

	if *sessionDir != "" {
		absDir, err := filepath.Abs(*sessionDir)
		if err != nil {
			return err
		}
		active, err := session.Load(absDir)
		if err != nil {
			return err
		}
		if err := os.Setenv("TUNHUB_SESSION_DIR", absDir); err != nil {
			return err
		}
		cfg.Session = active
	}

	if *mockProbes {
		cfg.Runner = probe.NewMockRunner(12 * time.Millisecond)
	} else {
		cfg.Runner = probe.NewRealRunner()
	}

	if cfg.Session != nil {
		cfg.History = history.NewStore(filepath.Join(cfg.Session.Dir, "home", ".cache", "tunhub-dpi-doctor", "reports"))
	} else if histDir, err := history.DefaultDir(); err == nil {
		cfg.History = history.NewStore(histDir)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var srv *server.Server
	var err error
	if cfg.Session != nil {
		if cfg.Listen == "" {
			cfg.Listen = "127.0.0.1:0"
		}
		cfg.IdleTimeout = 5 * time.Minute
		srv, err = server.Listen(cfg)
	} else {
		if !*noOpen {
			cfg.IdleTimeout = 3 * time.Minute
		}
		if cfg.Listen == "" {
			cfg.Listen = "127.0.0.1:41938"
			srv, err = server.Listen(cfg)
			if err != nil {
				cfg.Listen = "127.0.0.1:0"
				srv, err = server.Listen(cfg)
			}
		} else {
			srv, err = server.Listen(cfg)
		}
	}
	if err != nil {
		return err
	}

	if cfg.Session != nil {
		// os.Stdout is unbuffered; Encode emits the exact single-line plugin-session-v1 ready record.
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(struct {
			Ready bool   `json:"ready"`
			URL   string `json:"url"`
		}{Ready: true, URL: srv.URL()}); err != nil {
			return err
		}
	} else {
		fmt.Println(srv.URL())
		if !*noOpen {
			openBrowser(srv.URL(), *appMode)
		}
	}
	return srv.Serve(ctx)
}

func openBrowser(url string, appMode bool) {
	cmd := exec.Command("xdg-open", url)
	if appMode {
		for _, candidate := range []string{"chromium", "google-chrome", "brave"} {
			if bin, err := exec.LookPath(candidate); err == nil {
				cmd = exec.Command(bin, "--app="+url)
				break
			}
		}
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "Could not open browser automatically. Open this URL manually:", url)
		return
	}
	go func() { _ = cmd.Wait() }()
}
