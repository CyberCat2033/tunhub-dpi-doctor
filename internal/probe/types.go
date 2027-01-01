// Package probe implements unprivileged DPI/TSPU/GFW diagnostics across five pillars.
package probe

import (
	"net/netip"
	"time"

	"tunhub-dpi-doctor/internal/session"
)

type PresetInfo struct {
	ID            string         `json:"id"`
	Label         string         `json:"label"`
	Region        string         `json:"region"`
	Description   string         `json:"description"`
	DNSDomains    []string       `json:"dnsDomains"`
	TLSTargets    []TargetSpec   `json:"tlsTargets"`
	StreamTargets []StreamTarget `json:"streamTargets"`
	QUICTargets   []TargetSpec   `json:"quicTargets"`
}

type TargetSpec struct {
	Host         string     `json:"host"`
	Port         int        `json:"port"`
	IsBaseline   bool       `json:"isBaseline,omitempty"`
	IsCustom     bool       `json:"isCustom,omitempty"`
	PinnedIP     netip.Addr `json:"-"`
	PinnedSource string     `json:"-"`
}

type StreamTarget struct {
	Label string `json:"label"`
	Host  string `json:"host"`
	Path  string `json:"path"`
	// SmallPath, if non-empty, is requested for the 1 KiB probe instead of Range header.
	SmallPath string     `json:"smallPath,omitempty"`
	PinnedIP  netip.Addr `json:"-"`
}

type RouteStatus struct {
	Mode           string   `json:"mode"` // direct | fake_ip_vpn | tun_vpn
	FakeIPDetected bool     `json:"fakeIpDetected"`
	FakeIPSample   string   `json:"fakeIpSample,omitempty"`
	TUNInterfaces  []string `json:"tunInterfaces,omitempty"`
	Banner         string   `json:"banner"`
}

type DNSResult struct {
	Domain       string   `json:"domain"`
	Status       string   `json:"status"` // clean | fake_ip | poisoned | nxdomain_hijack | doh_blocked | error
	SystemIPs    []string `json:"systemIps,omitempty"`
	DoHIPs       []string `json:"dohIps,omitempty"`
	SystemMs     int64    `json:"systemMs"`
	DoHMs        int64    `json:"dohMs"`
	DoHProvider  string   `json:"dohProvider,omitempty"`
	CertVerified bool     `json:"certVerified,omitempty"`
	Detail       string   `json:"detail"`
}

type TLSResult struct {
	Target      string `json:"target"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	ResolvedIP  string `json:"resolvedIp,omitempty"`
	IPSource    string `json:"ipSource,omitempty"`
	Status      string `json:"status"` // ok | tls_reset | tls_timeout | tcp_blocked | tcp_reset | mitm_cert | tls_alert | ssrf_blocked | fake_ip_only | error
	TCPMs       int64  `json:"tcpMs"`
	TLSMs       int64  `json:"tlsMs"`
	TotalMs     int64  `json:"totalMs"`
	TLSVersion  string `json:"tlsVersion,omitempty"`
	ALPN        string `json:"alpn,omitempty"`
	CertSubject string `json:"certSubject,omitempty"`
	Detail      string `json:"detail"`
	IsBaseline  bool   `json:"isBaseline,omitempty"`
	IsCustom    bool   `json:"isCustom,omitempty"`
}

type StreamResult struct {
	Label       string  `json:"label"`
	Host        string  `json:"host"`
	ResolvedIP  string  `json:"resolvedIp,omitempty"`
	Status      string  `json:"status"` // ok | cutoff_16kb | throttled | blocked | ssrf_blocked | error
	SmallBytes  int     `json:"smallBytes"`
	SmallMs     int64   `json:"smallMs"`
	LargeBytes  int     `json:"largeBytes"`
	TargetBytes int     `json:"targetBytes"`
	LargeMs     int64   `json:"largeMs"`
	SpeedKBps   float64 `json:"speedKbps"`
	Detail      string  `json:"detail"`
}

type QUICResult struct {
	Host       string   `json:"host"`
	Port       int      `json:"port"`
	ResolvedIP string   `json:"resolvedIp,omitempty"`
	Status     string   `json:"status"` // ok | udp_blocked | icmp_unreachable | ssrf_blocked | error
	RTTMs      int64    `json:"rttMs"`
	ReplyType  string   `json:"replyType"` // version_negotiation | initial | none
	Versions   []string `json:"versions,omitempty"`
	Detail     string   `json:"detail"`
}

type ProtocolVerdict struct {
	ID        string                    `json:"id"`
	Name      string                    `json:"name"`
	Transport string                    `json:"transport"`
	Status    string                    `json:"status"` // go | caution | blocked
	Summary   string                    `json:"summary"`
	Detail    string                    `json:"detail"`
	UserNodes []session.ProxyDescriptor `json:"userNodes,omitempty"`
}

type Advisory struct {
	Severity string `json:"severity"` // critical | warn | info | ok
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Action   string `json:"action,omitempty"`
}

type PillarSummary struct {
	ID       string `json:"id"` // dns | tls | stream | quic | latency
	Label    string `json:"label"`
	Status   string `json:"status"` // ok | warn | bad | idle
	Score    int    `json:"score"`
	Headline string `json:"headline"`
}

type Report struct {
	ID          string            `json:"id"`
	Timestamp   time.Time         `json:"timestamp"`
	Preset      string            `json:"preset"`
	PresetLabel string            `json:"presetLabel"`
	DurationMs  int64             `json:"durationMs"`
	MockMode    bool              `json:"mockMode,omitempty"`
	Score       int               `json:"score"`
	ScoreLabel  string            `json:"scoreLabel"`
	Summary     string            `json:"summary"`
	Route       RouteStatus       `json:"route"`
	Pillars     []PillarSummary   `json:"pillars"`
	DNS         []DNSResult       `json:"dns"`
	TLS         []TLSResult       `json:"tls"`
	Stream      []StreamResult    `json:"stream"`
	QUIC        []QUICResult      `json:"quic"`
	Protocols   []ProtocolVerdict `json:"protocols"`
	Advisories  []Advisory        `json:"advisories"`
	TargetCore  string            `json:"targetCore,omitempty"`
}

type CustomTargetReport struct {
	Target     string        `json:"target"`
	Host       string        `json:"host"`
	Port       int           `json:"port"`
	ResolvedIP string        `json:"resolvedIp,omitempty"`
	IPClass    string        `json:"ipClass"`
	DNS        *DNSResult    `json:"dns,omitempty"`
	TLS        *TLSResult    `json:"tls,omitempty"`
	QUIC       *QUICResult   `json:"quic,omitempty"`
	Stream     *StreamResult `json:"stream,omitempty"`
	Error      string        `json:"error,omitempty"`
}

type RunOptions struct {
	Preset        string
	CustomTargets []string
	Session       *session.Session
}

type Event struct {
	Type     string `json:"type"` // start | route | item | pillar | complete | error
	Pillar   string `json:"pillar,omitempty"`
	Progress int    `json:"progress"`
	Message  string `json:"message,omitempty"`
	Data     any    `json:"data,omitempty"`
}

var defaultStreamTargets = []StreamTarget{
	{
		Label:     "Cloudflare Edge 64 KiB",
		Host:      "speed.cloudflare.com",
		SmallPath: "/__down?bytes=1024",
		Path:      "/__down?bytes=65536",
	},
	{
		Label: "Cloudflare CDN (cdnjs)",
		Host:  "cdnjs.cloudflare.com",
		Path:  "/ajax/libs/lodash.js/4.17.21/lodash.min.js",
	},
	{
		Label: "Google CDN (ajax)",
		Host:  "ajax.googleapis.com",
		Path:  "/ajax/libs/jquery/3.7.1/jquery.min.js",
	},
}

var presetCatalog = []PresetInfo{
	{
		ID:          "ru",
		Label:       "Russia · TSPU",
		Region:      "Russia",
		Description: "Detects TSPU SNI resets/blackholes, 16–64 KB CDN cutoffs, QUIC/UDP 443 drops, and ISP DNS hijacks.",
		DNSDomains:  []string{"cloudflare.com", "github.com", "discord.com", "youtube.com", "instagram.com"},
		TLSTargets: []TargetSpec{
			{Host: "cloudflare.com", Port: 443, IsBaseline: true},
			{Host: "github.com", Port: 443, IsBaseline: true},
			{Host: "discord.com", Port: 443},
			{Host: "youtube.com", Port: 443},
			{Host: "instagram.com", Port: 443},
			{Host: "chatgpt.com", Port: 443},
		},
		StreamTargets: defaultStreamTargets,
		QUICTargets: []TargetSpec{
			{Host: "cloudflare.com", Port: 443, IsBaseline: true},
			{Host: "google.com", Port: 443, IsBaseline: true},
			{Host: "youtube.com", Port: 443},
		},
	},
	{
		ID:          "cn",
		Label:       "China · GFW",
		Region:      "China",
		Description: "Detects GFW DNS poisoning, TLS 1.3 SNI RST injection, QUIC/UDP 443 blocking, and cross-border throttling.",
		DNSDomains:  []string{"cloudflare.com", "github.com", "google.com", "wikipedia.org", "youtube.com"},
		TLSTargets: []TargetSpec{
			{Host: "cloudflare.com", Port: 443, IsBaseline: true},
			{Host: "github.com", Port: 443, IsBaseline: true},
			{Host: "google.com", Port: 443},
			{Host: "wikipedia.org", Port: 443},
			{Host: "youtube.com", Port: 443},
			{Host: "openai.com", Port: 443},
		},
		StreamTargets: defaultStreamTargets,
		QUICTargets: []TargetSpec{
			{Host: "cloudflare.com", Port: 443, IsBaseline: true},
			{Host: "google.com", Port: 443},
			{Host: "youtube.com", Port: 443},
		},
	},
	{
		ID:          "ir",
		Label:       "Iran",
		Region:      "Iran",
		Description: "Detects Iranian DPI SNI filtering, DNS manipulation, UDP/QUIC blocking, and stream throttling.",
		DNSDomains:  []string{"cloudflare.com", "github.com", "telegram.org", "youtube.com", "signal.org"},
		TLSTargets: []TargetSpec{
			{Host: "cloudflare.com", Port: 443, IsBaseline: true},
			{Host: "github.com", Port: 443, IsBaseline: true},
			{Host: "telegram.org", Port: 443},
			{Host: "youtube.com", Port: 443},
			{Host: "instagram.com", Port: 443},
			{Host: "signal.org", Port: 443},
		},
		StreamTargets: defaultStreamTargets,
		QUICTargets: []TargetSpec{
			{Host: "cloudflare.com", Port: 443, IsBaseline: true},
			{Host: "google.com", Port: 443, IsBaseline: true},
			{Host: "youtube.com", Port: 443},
		},
	},
	{
		ID:          "global",
		Label:       "Global",
		Region:      "Global",
		Description: "Baseline DNS integrity, TLS 1.3 handshake, 64 KB CDN throughput, and QUIC/HTTP3 UDP reachability.",
		DNSDomains:  []string{"cloudflare.com", "github.com", "google.com", "wikipedia.org"},
		TLSTargets: []TargetSpec{
			{Host: "cloudflare.com", Port: 443, IsBaseline: true},
			{Host: "github.com", Port: 443, IsBaseline: true},
			{Host: "google.com", Port: 443, IsBaseline: true},
			{Host: "wikipedia.org", Port: 443, IsBaseline: true},
			{Host: "mozilla.org", Port: 443, IsBaseline: true},
		},
		StreamTargets: defaultStreamTargets,
		QUICTargets: []TargetSpec{
			{Host: "cloudflare.com", Port: 443, IsBaseline: true},
			{Host: "google.com", Port: 443, IsBaseline: true},
		},
	},
}

// Presets returns a copy of the built-in regional diagnostic presets.
func Presets() []PresetInfo {
	out := make([]PresetInfo, len(presetCatalog))
	copy(out, presetCatalog)
	return out
}

// LookupPreset resolves a preset ID, returning ("ru") if empty and ok=false if unknown.
func LookupPreset(id string) (PresetInfo, bool) {
	if id == "" {
		id = "ru"
	}
	for _, p := range presetCatalog {
		if p.ID == id {
			return p, true
		}
	}
	return PresetInfo{}, false
}
