// Package session validates TunHub desktop session v1 data and diagnostic manifests.
package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"tunhub-dpi-doctor/internal/localfs"
)

const (
	PluginID      = "tunhub-dpi-doctor"
	PluginVersion = "1.1.0"
)

var (
	reSessionID = regexp.MustCompile(`^[0-9a-f]{32}$`)
	reProxyName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*-[1-9][0-9]*$`)
	reProxyType = regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)
	reProtocol  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,47}$`)
	errInvalid  = errors.New("invalid TunHub session request")
)

var protocolMeta = map[string]struct {
	label     string
	transport string
}{
	"vless":       {"VLESS", "tcp"},
	"mieru":       {"Mieru", "tcp"},
	"anytls":      {"AnyTLS", "tcp"},
	"trojan":      {"Trojan", "tcp"},
	"ss":          {"Shadowsocks", "tcp"},
	"shadowsocks": {"Shadowsocks", "tcp"},
	"hysteria2":   {"Hysteria2", "quic"},
	"tuic":        {"TUIC", "quic"},
	"awg":         {"AmneziaWG", "udp"},
	"wireguard":   {"WireGuard", "udp"},
	"tt":          {"TrustTunnel", "hybrid"},
	"trusttunnel": {"TrustTunnel", "hybrid"},
	"naive":       {"Naive", "hybrid"},
	"vmess":       {"VMess", "tcp"},
	"socks5":      {"SOCKS5", "tcp"},
	"http":        {"HTTP", "tcp"},
	"ssh":         {"SSH", "tcp"},
}

type ProxyDescriptor struct {
	Name           string `json:"name"`
	Type           string `json:"type"`
	Protocol       string `json:"protocol"`
	Label          string `json:"label"`
	Transport      string `json:"transport"`
	CoreCompatible bool   `json:"coreCompatible"`
}

type BaseTemplateSummary struct {
	Present    bool `json:"present"`
	HasDNS     bool `json:"hasDns"`
	HasFakeIP  bool `json:"hasFakeIp"`
	HasSniffer bool `json:"hasSniffer"`
	HasTUN     bool `json:"hasTun"`
	HasDoH     bool `json:"hasDoh"`
	LineCount  int  `json:"lineCount"`
}

type Session struct {
	Dir          string              `json:"-"`
	ID           string              `json:"-"`
	Active       bool                `json:"active"`
	TargetCore   string              `json:"targetCore"`
	Proxies      []ProxyDescriptor   `json:"proxies"`
	BaseTemplate BaseTemplateSummary `json:"baseTemplate"`
}

func openInputDir(path string) (*os.Root, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	canonical, err := filepath.EvalSymlinks(absolute)
	if err != nil || canonical != absolute {
		return nil, errors.New("invalid session directory")
	}
	root, err := os.OpenRoot(absolute)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return localfs.Subdir(root, "input", false)
}

// Load validates and loads input/request.json and input/base.yml from a TunHub session directory.
func Load(dir string) (*Session, error) {
	input, err := openInputDir(dir)
	if err != nil {
		return nil, err
	}
	defer input.Close()

	data, err := localfs.Read(input, "request.json", 8<<20)
	if err != nil {
		return nil, err
	}
	s, err := parseRequest(data)
	if err != nil {
		return nil, err
	}

	yamlBytes, err := localfs.Read(input, "base.yml", localfs.MaxYAML)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	} else {
		if !utf8.Valid(yamlBytes) {
			return nil, errInvalid
		}
		s.BaseTemplate = InspectBaseYAML(string(yamlBytes))
	}
	s.Dir = dir
	return s, nil
}

// decodeStrictJSON parses UTF-8 JSON and rejects duplicate object keys or trailing tokens.
func decodeStrictJSON(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, errInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	val, err := readStrictJSONValue(dec, 0)
	if err != nil {
		return nil, errInvalid
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errInvalid
	}
	return val, nil
}

func readStrictJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 32 {
		return nil, errInvalid
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := make(map[string]any)
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				k, ok := kt.(string)
				if !ok {
					return nil, errInvalid
				}
				if _, dup := obj[k]; dup {
					return nil, errInvalid
				}
				v, err := readStrictJSONValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj[k] = v
			}
			if end, err := dec.Token(); err != nil || end != json.Delim('}') {
				return nil, errInvalid
			}
			return obj, nil
		case '[':
			arr := make([]any, 0)
			for dec.More() {
				v, err := readStrictJSONValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			if end, err := dec.Token(); err != nil || end != json.Delim(']') {
				return nil, errInvalid
			}
			return arr, nil
		default:
			return nil, errInvalid
		}
	case string, float64, bool, nil:
		return t, nil
	default:
		return nil, errInvalid
	}
}

// parseRequest enforces exact TunHub plugin-session-v1 request keys and regexes.
// encoding/json struct decoding is case-insensitive and allows duplicate keys, so we decode strictly.
func parseRequest(data []byte) (*Session, error) {
	return ParseRequest(data, PluginID)
}

// ParseRequest binds a request to the calling companion's manifest ID.
func ParseRequest(data []byte, expectedID string) (*Session, error) {
	rawVal, err := decodeStrictJSON(data)
	if err != nil {
		return nil, errInvalid
	}
	req, ok := rawVal.(map[string]any)
	if !ok || len(req) != 6 {
		return nil, errInvalid
	}
	id, _ := req["sessionId"].(string)
	pluginID, _ := req["pluginId"].(string)
	core, _ := req["targetCore"].(string)
	basePath, _ := req["baseTemplatePath"].(string)
	resultPath, _ := req["resultPath"].(string)
	rawProxies, ok := req["proxyDescriptors"].([]any)
	if !reSessionID.MatchString(id) ||
		pluginID != expectedID || !reProtocol.MatchString(pluginID) ||
		(core != "mihomo" && core != "concord") ||
		basePath != "input/base.yml" ||
		resultPath != "output/result.json" ||
		!ok || len(rawProxies) > 5000 {
		return nil, errInvalid
	}

	s := &Session{
		Active:     true,
		ID:         id,
		TargetCore: core,
		Proxies:    make([]ProxyDescriptor, 0, len(rawProxies)),
	}
	for _, item := range rawProxies {
		d, ok := item.(map[string]any)
		if !ok || len(d) != 4 {
			return nil, errInvalid
		}
		name, _ := d["name"].(string)
		kind, _ := d["type"].(string)
		protocol, _ := d["protocol"].(string)
		compatible, ok := d["coreCompatible"].(bool)
		if !ok || len(name) > 128 ||
			!reProxyName.MatchString(name) ||
			!reProxyType.MatchString(kind) ||
			!reProtocol.MatchString(protocol) {
			return nil, errInvalid
		}
		label, transport := describeProtocol(protocol, kind)
		s.Proxies = append(s.Proxies, ProxyDescriptor{
			Name:           name,
			Type:           kind,
			Protocol:       protocol,
			Label:          label,
			Transport:      transport,
			CoreCompatible: compatible,
		})
	}
	return s, nil
}

func describeProtocol(protocol, kind string) (label, transport string) {
	if m, ok := protocolMeta[protocol]; ok {
		return m.label, m.transport
	}
	if m, ok := protocolMeta[kind]; ok {
		return m.label, m.transport
	}
	return strings.ToUpper(protocol), "unknown"
}

func stripYAMLComment(line string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			if i == 0 || line[i-1] != '\\' {
				inDouble = !inDouble
			}
		} else if c == '#' && !inSingle && !inDouble && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

func hasEncryptedDNSScheme(s string) bool {
	return strings.Contains(s, "https://") ||
		strings.Contains(s, "tls://") ||
		strings.Contains(s, "quic://") ||
		strings.Contains(s, "h3://")
}

// InspectBaseYAML extracts non-secret configuration flags from base.yml for DPI advisories.
func InspectBaseYAML(yamlText string) BaseTemplateSummary {
	summary := BaseTemplateSummary{Present: true}
	var (
		section            string
		sectionChildIndent = -1
		sawDNS             bool
		dnsEnabled         = true
		sawSniffer         bool
		snifferEnabled     = true
		sawTUN             bool
		tunEnabled         = true
		hasFakeIP          bool
		hasDoH             bool
	)

	for _, raw := range strings.Split(yamlText, "\n") {
		summary.LineCount++
		line := stripYAMLComment(raw)
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := 0
		for indent < len(line) && (line[indent] == ' ' || line[indent] == '\t') {
			indent++
		}
		lower := strings.ToLower(trimmed)

		if indent == 0 {
			if strings.HasPrefix(lower, "-") {
				section = ""
				sectionChildIndent = -1
				continue
			}
			key, rest, hasColon := strings.Cut(lower, ":")
			if !hasColon {
				continue
			}
			section = strings.TrimSpace(key)
			sectionChildIndent = -1
			val := strings.TrimSpace(rest)
			switch section {
			case "dns":
				sawDNS = true
				dnsEnabled = true
				if strings.Contains(val, "enable: false") || strings.Contains(val, "enable:false") {
					dnsEnabled = false
				}
				if strings.Contains(val, "enhanced-mode: fake-ip") || strings.Contains(val, "enhanced-mode:fake-ip") {
					hasFakeIP = true
				}
				if hasEncryptedDNSScheme(val) {
					hasDoH = true
				}
			case "sniffer":
				sawSniffer = true
				snifferEnabled = true
				if strings.Contains(val, "enable: false") || strings.Contains(val, "enable:false") {
					snifferEnabled = false
				}
			case "tun":
				sawTUN = true
				tunEnabled = true
				if strings.Contains(val, "enable: false") || strings.Contains(val, "enable:false") {
					tunEnabled = false
				}
			}
			continue
		}

		if sectionChildIndent == -1 || indent < sectionChildIndent {
			sectionChildIndent = indent
		}
		switch section {
		case "dns":
			if hasEncryptedDNSScheme(lower) {
				hasDoH = true
			}
			if indent == sectionChildIndent {
				if k, v, ok := strings.Cut(lower, ":"); ok {
					k = strings.TrimSpace(k)
					v = strings.Trim(strings.TrimSpace(v), `"'`)
					switch k {
					case "enable":
						dnsEnabled = v != "false"
					case "enhanced-mode":
						if v == "fake-ip" {
							hasFakeIP = true
						} else if v != "" {
							hasFakeIP = false
						}
					}
				}
			}
		case "sniffer":
			if indent == sectionChildIndent {
				if k, v, ok := strings.Cut(lower, ":"); ok {
					k = strings.TrimSpace(k)
					v = strings.Trim(strings.TrimSpace(v), `"'`)
					if k == "enable" {
						snifferEnabled = v != "false"
					}
				}
			}
		case "tun":
			if indent == sectionChildIndent {
				if k, v, ok := strings.Cut(lower, ":"); ok {
					k = strings.TrimSpace(k)
					v = strings.Trim(strings.TrimSpace(v), `"'`)
					if k == "enable" {
						tunEnabled = v != "false"
					}
				}
			}
		}
	}

	summary.HasDNS = sawDNS && dnsEnabled
	summary.HasFakeIP = summary.HasDNS && hasFakeIP
	summary.HasDoH = summary.HasDNS && hasDoH
	summary.HasSniffer = sawSniffer && snifferEnabled
	summary.HasTUN = sawTUN && tunEnabled
	return summary
}
