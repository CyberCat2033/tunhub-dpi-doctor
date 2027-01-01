package session

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode/utf8"

	"tunhub-dpi-doctor/internal/localfs"
)

var reExecutablePath = regexp.MustCompile(`^/[^<>:"|?*\x00-\x1f]+$`)

// InstallPluginManifest canonicalizes execPath with O_NOFOLLOW, computes its SHA-256,
// and writes a plugin-manifest-v1.json compliant manifest (0700 dir, 0600 file).
func InstallPluginManifest(execPath, pluginRootDir string) (path, digest string, err error) {
	canonical, err := filepath.EvalSymlinks(execPath)
	if err != nil {
		return "", "", err
	}
	if execPath != canonical || !utf8.ValidString(execPath) || utf8.RuneCountInString(execPath) > 1024 ||
		strings.Contains(execPath, "..") || !reExecutablePath.MatchString(execPath) {
		return "", "", errors.New("expected a canonical executable path")
	}

	f, err := os.OpenFile(execPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", "", err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode()&0111 == 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|0022) != 0 {
		return "", "", errors.New("invalid executable")
	}

	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) {
		return "", "", errors.New("invalid executable owner")
	}
	hash := sha256.New()
	if _, err = io.Copy(hash, f); err != nil {
		return "", "", err
	}
	digest = hex.EncodeToString(hash.Sum(nil))

	manifest := map[string]any{
		"schemaVersion": 1,
		"format":        "tunhub-plugin-manifest",
		"id":            PluginID,
		"name": map[string]string{
			"en": "TunHub DPI Doctor",
			"ru": "TunHub DPI Doctor",
		},
		"description": map[string]string{
			"en": "Compare DNS, TLS, download and QUIC results with your node types. Linux x64, interactive loopback UI.",
			"ru": "Сопоставление DNS, TLS, загрузок и QUIC с типами ваших узлов. Linux x64, локальный интерфейс и сетевые тесты по запросу.",
		},
		"repository":   "https://github.com/CyberCat2033/tunhub-dpi-doctor",
		"version":      PluginVersion,
		"apiVersion":   1,
		"capabilities": []string{"diagnostics_tool"},
		"scopes": []string{
			"base_template.read",
			"proxy_descriptors.names_only",
			"ui.local_loopback",
		},
		"platforms": []string{"linux-x64"},
		"executable": map[string]string{
			"path":           execPath,
			"expectedSha256": digest,
		},
		"launchArgs": []string{"--tunhub-session", "{sessionDir}"},
	}

	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", "", err
	}
	data = append(data, '\n')

	dir, err := localfs.PrivateDir(filepath.Join(pluginRootDir, PluginID))
	if err != nil {
		return "", "", err
	}
	defer dir.Close()
	if err = localfs.Write(dir, "manifest.json", data); err != nil {
		return "", "", err
	}
	return filepath.Join(dir.Name(), "manifest.json"), digest, nil
}
