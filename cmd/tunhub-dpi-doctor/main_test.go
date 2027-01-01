package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"tunhub-dpi-doctor/internal/session"
)

// Run the actual command in the restricted environment used by TunHub.
// All probes are mocked, including when a browser requests metadata.
func TestSessionLaunch(t *testing.T) {
	if os.Getenv("DPI_DOCTOR_TEST_HELPER") == "1" {
		os.Args = []string{"tunhub-dpi-doctor", "--mock-probes", "--no-open", "--tunhub-session", os.Getenv("TUNHUB_SESSION_DIR")}
		main()
		return
	}
	dir := t.TempDir()
	for _, sub := range []string{"input", "output", "home", "tmp"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	req := `{"sessionId":"22222222222222222222222222222222","pluginId":"tunhub-dpi-doctor","targetCore":"mihomo","baseTemplatePath":"input/base.yml","resultPath":"output/result.json","proxyDescriptors":[{"name":"Mieru-1","type":"mieru","protocol":"mieru","coreCompatible":false}]}`
	for path, text := range map[string]string{"input/base.yml": "proxies: []\n", "input/request.json": req} {
		if err := os.WriteFile(filepath.Join(dir, path), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestSessionLaunch$")
	cmd.Dir = dir
	cmd.Env = []string{"DPI_DOCTOR_TEST_HELPER=1", "TUNHUB_PLUGIN_PROTOCOL=1", "TUNHUB_SESSION_DIR=" + dir, "HOME=" + dir + "/home", "TMPDIR=" + dir + "/tmp"}
	reader, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	}()
	var ready struct {
		Ready bool
		URL   string
	}
	line, err := bufio.NewReader(reader).ReadBytes('\n')
	if err != nil || len(line) > 65536 || json.Unmarshal(line, &ready) != nil || !ready.Ready {
		t.Fatal("missing ready line")
	}
	u, err := url.Parse(ready.URL)
	if err != nil || u.Hostname() != "127.0.0.1" || u.Scheme != "http" || len(u.Query()["token"]) != 1 {
		t.Fatal("invalid ready URL")
	}
	request, err := http.NewRequestWithContext(ctx, "GET", "http://"+u.Host+"/api/meta", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+u.Query().Get("token"))
	resp, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var meta struct {
		Version  string
		MockMode bool
		Session  session.Session
	}
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		t.Fatal(err)
	}
	if !meta.MockMode || meta.Version != session.PluginVersion || !meta.Session.Active || len(meta.Session.Proxies) != 1 || meta.Session.Proxies[0].Label != "Mieru" || meta.Session.Proxies[0].CoreCompatible {
		t.Fatal("session metadata mismatch")
	}
}
