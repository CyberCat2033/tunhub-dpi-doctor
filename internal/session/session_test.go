package session

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const testSessionID = "0123456789abcdef0123456789abcdef"

const allProtocolsRequest = `{
  "sessionId": "` + testSessionID + `",
  "pluginId": "tunhub-dpi-doctor",
  "targetCore": "mihomo",
  "baseTemplatePath": "input/base.yml",
  "resultPath": "output/result.json",
  "proxyDescriptors": [
    {"name": "VLESS-1", "type": "vless", "protocol": "vless", "coreCompatible": true},
    {"name": "AnyTLS-2", "type": "anytls", "protocol": "anytls", "coreCompatible": true},
    {"name": "Trojan-3", "type": "trojan", "protocol": "trojan", "coreCompatible": true},
    {"name": "SS-4", "type": "ss", "protocol": "ss", "coreCompatible": true},
    {"name": "Hysteria2-5", "type": "hysteria2", "protocol": "hysteria2", "coreCompatible": true},
    {"name": "TUIC-6", "type": "tuic", "protocol": "tuic", "coreCompatible": true},
    {"name": "AWG-7", "type": "wireguard", "protocol": "awg", "coreCompatible": true},
    {"name": "TT-8", "type": "trusttunnel", "protocol": "tt", "coreCompatible": true},
    {"name": "Naive-9", "type": "naive", "protocol": "naive", "coreCompatible": false}
  ]
}`

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestSessionLoadAllProtocolsAndSymlinkRejection(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "input")
	must(t, os.Mkdir(input, 0700))
	must(t, os.WriteFile(filepath.Join(input, "request.json"), []byte(allProtocolsRequest), 0600))
	baseYAML := "dns:\n  enhanced-mode: fake-ip\n  nameserver:\n    - https://1.1.1.1/dns-query\nsniffer:\n  enable: true\ntun:\n  enable: true\n"
	must(t, os.WriteFile(filepath.Join(input, "base.yml"), []byte(baseYAML), 0600))

	s, err := Load(dir)
	must(t, err)
	if !s.Active || s.ID != testSessionID || s.TargetCore != "mihomo" || len(s.Proxies) != 9 {
		t.Fatalf("unexpected session: %+v", s)
	}
	if !s.BaseTemplate.Present || !s.BaseTemplate.HasDNS || !s.BaseTemplate.HasFakeIP ||
		!s.BaseTemplate.HasSniffer || !s.BaseTemplate.HasTUN || !s.BaseTemplate.HasDoH {
		t.Fatalf("unexpected base template summary: %+v", s.BaseTemplate)
	}
	if s.Proxies[4].Label != "Hysteria2" || s.Proxies[4].Transport != "quic" ||
		s.Proxies[1].Label != "AnyTLS" || s.Proxies[8].CoreCompatible {
		t.Fatalf("unexpected proxy mapping: %+v", s.Proxies)
	}

	// Ensure symlinks for input/, request.json, and base.yml are strictly rejected.
	for _, name := range []string{"base.yml", "request.json", "input"} {
		path := filepath.Join(input, name)
		if name == "input" {
			path = input
		}
		must(t, os.Rename(path, path+".real"))
		must(t, os.Symlink(name+".real", path))
		if _, err := Load(dir); err == nil {
			t.Errorf("accepted symlink %s", name)
		}
		must(t, os.Remove(path))
		must(t, os.Rename(path+".real", path))
	}
}

func TestSessionRejectsInvalidRequests(t *testing.T) {
	badCases := map[string]string{
		testSessionID:            strings.Repeat("A", 32),
		`"pluginId"`:             `"PluginId"`,
		`"tunhub-dpi-doctor"`:    `"other-plugin"`,
		`"mihomo"`:               `"singbox"`,
		`"input/base.yml"`:       `"../base.yml"`,
		`"output/result.json"`:   `"/tmp/result.json"`,
		`"VLESS-1"`:              `"VLESS-01"`,
		`"anytls"`:               `"AnyTLS"`,
		`"sessionId":`:           `"extra":1,"sessionId":`,
		`"name":`:                `"extra":false,"name":`,
		`"coreCompatible": true`: `"coreCompatible": null`,
	}
	for from, to := range badCases {
		mutated := strings.Replace(allProtocolsRequest, from, to, 1)
		if _, err := parseRequest([]byte(mutated)); err == nil {
			t.Errorf("accepted invalid request mutation %s -> %s", from, to)
		}
	}

	// Reject duplicate JSON keys at both top-level and inside proxyDescriptors.
	dupTop := strings.Replace(allProtocolsRequest, `"pluginId": "tunhub-dpi-doctor",`, `"pluginId": "evil", "pluginId": "tunhub-dpi-doctor",`, 1)
	if _, err := parseRequest([]byte(dupTop)); err == nil {
		t.Fatal("accepted duplicate top-level JSON key")
	}
	dupNested := strings.Replace(allProtocolsRequest, `"name": "VLESS-1",`, `"name": "bad", "name": "VLESS-1",`, 1)
	if _, err := parseRequest([]byte(dupNested)); err == nil {
		t.Fatal("accepted duplicate nested JSON key")
	}
}

func TestInspectBaseYAMLNoFalsePositives(t *testing.T) {
	yamlNoFP := `
dns:
  enable: true
  enhanced-mode: redir-host
  fake-ip-filter:
    - '*.lan'
  nameserver:
    - 8.8.8.8
sniffer:
  enable: false
tun:
  enable: false
rule-providers:
  reject:
    type: http
    url: https://example.com/rules.yaml
`
	got := InspectBaseYAML(yamlNoFP)
	if !got.Present || !got.HasDNS {
		t.Fatalf("expected Present && HasDNS, got %+v", got)
	}
	if got.HasFakeIP || got.HasSniffer || got.HasTUN || got.HasDoH {
		t.Fatalf("false positives in InspectBaseYAML: %+v", got)
	}

	yamlDisabledDNS := `
dns:
  enable: false
  enhanced-mode: fake-ip
  nameserver:
    - https://1.1.1.1/dns-query
`
	gotDisabled := InspectBaseYAML(yamlDisabledDNS)
	if gotDisabled.HasDNS || gotDisabled.HasFakeIP || gotDisabled.HasDoH {
		t.Fatalf("disabled dns section should report false flags, got %+v", gotDisabled)
	}
}

func TestInstallPluginManifest(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "tunhub-dpi-doctor")
	content := []byte("#!/bin/sh\necho ok\n")
	must(t, os.WriteFile(bin, content, 0755))

	pluginsDir := filepath.Join(dir, "plugins")
	path, digest, err := InstallPluginManifest(bin, pluginsDir)
	must(t, err)

	wantHash := fmt.Sprintf("%x", sha256.Sum256(content))
	if path != filepath.Join(pluginsDir, "tunhub-dpi-doctor/manifest.json") || digest != wantHash {
		t.Fatalf("got path=%s digest=%s wantHash=%s", path, digest, wantHash)
	}

	for target, mode := range map[string]os.FileMode{path: 0600, filepath.Dir(path): 0700} {
		info, err := os.Stat(target)
		must(t, err)
		if info.Mode().Perm() != mode {
			t.Errorf("%s perm = %o, want %o", target, info.Mode().Perm(), mode)
		}
	}

	raw, err := os.ReadFile(path)
	must(t, err)
	var got, want map[string]any
	must(t, json.Unmarshal(raw, &got))
	must(t, json.Unmarshal(fmt.Appendf(nil, `{
		"schemaVersion": 1,
		"format": "tunhub-plugin-manifest",
		"id": "tunhub-dpi-doctor",
		"name": {"en": "TunHub DPI Doctor", "ru": "TunHub DPI Doctor"},
		"description": {
			"en": "Compare DNS, TLS, download and QUIC results with your node types. Linux x64, interactive loopback UI.",
			"ru": "Сопоставление DNS, TLS, загрузок и QUIC с типами ваших узлов. Linux x64, локальный интерфейс и сетевые тесты по запросу."
		},
		"repository": "https://github.com/CyberCat2033/tunhub-dpi-doctor",
		"version": "1.1.0",
		"apiVersion": 1,
		"capabilities": ["diagnostics_tool"],
		"scopes": ["base_template.read", "proxy_descriptors.names_only", "ui.local_loopback"],
		"platforms": ["linux-x64"],
		"executable": {"path": %q, "expectedSha256": %q},
		"launchArgs": ["--tunhub-session", "{sessionDir}"]
	}`, bin, wantHash), &want))
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("manifest mismatch:\ngot:  %s\nwant: %+v", raw, want)
	}

	// Reject symlinks, non-canonical paths, non-executable files, and bad characters.
	must(t, os.Symlink(bin, bin+".link"))
	noExec := filepath.Join(dir, "not-exec")
	must(t, os.WriteFile(noExec, content, 0644))
	for _, p := range []string{bin + ".link", dir + "/./tunhub-dpi-doctor", noExec, dir + "/bad:name", dir + "/bad..name"} {
		if strings.Contains(p, "bad") {
			must(t, os.WriteFile(p, content, 0755))
		}
		if _, _, err := InstallPluginManifest(p, pluginsDir); err == nil {
			t.Errorf("accepted invalid executable path %q", p)
		}
	}
}
