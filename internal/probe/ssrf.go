package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

type IPClass string

const (
	IPPublic  IPClass = "public"
	IPFakeIP  IPClass = "fake_ip"
	IPBlocked IPClass = "blocked"
)

var (
	ErrInvalidTarget = errors.New("invalid target host or port")
	ErrSSRFBlocked   = errors.New("target resolves to a private, loopback, link-local, CGNAT, ULA, or metadata address")
	ErrFakeIPTarget  = errors.New("target is in 198.18.0.0/15 Fake-IP VPN range")
	ErrFakeIPOnly    = errors.New("system DNS returned Fake-IP (198.18.0.0/15) and DoH fallback could not resolve a public IP")

	fakeIPPrefix = netip.MustParsePrefix("198.18.0.0/15")

	blockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT
		netip.MustParsePrefix("127.0.0.0/8"),     // Loopback
		netip.MustParsePrefix("169.254.0.0/16"),  // Link-local & cloud metadata 169.254.169.254
		netip.MustParsePrefix("172.16.0.0/12"),   // RFC1918
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
		netip.MustParsePrefix("192.168.0.0/16"),  // RFC1918
		netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
		netip.MustParsePrefix("224.0.0.0/4"),     // Multicast
		netip.MustParsePrefix("240.0.0.0/4"),     // Reserved / Broadcast
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("::ffff:0:0:0/96"),  // IPv4-translated (RFC 2765)
		netip.MustParsePrefix("64:ff9b::/96"),     // NAT64 well-known prefix
		netip.MustParsePrefix("64:ff9b:1::/48"),   // NAT64 local-use (RFC 8215)
		netip.MustParsePrefix("100::/64"),         // Discard-Only
		netip.MustParsePrefix("2001::/32"),        // Teredo
		netip.MustParsePrefix("2001:2::/48"),      // Benchmarking (RFC 5180)
		netip.MustParsePrefix("2001:10::/28"),     // ORCHID (RFC 4843)
		netip.MustParsePrefix("2001:20::/28"),     // ORCHIDv2 (RFC 7343)
		netip.MustParsePrefix("2001:db8::/32"),    // Documentation
		netip.MustParsePrefix("2002::/16"),        // 6to4 (can embed arbitrary IPv4)
		netip.MustParsePrefix("fc00::/7"),         // ULA
		netip.MustParsePrefix("fe80::/10"),        // Link-local IPv6
		netip.MustParsePrefix("ff00::/8"),         // Multicast IPv6
	}

	reHostname = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

// ClassifyIP categorizes an IP address for SSRF enforcement and Fake-IP VPN detection.
func ClassifyIP(ip netip.Addr) IPClass {
	if !ip.IsValid() || ip.Zone() != "" {
		return IPBlocked
	}
	ip = ip.Unmap()
	if fakeIPPrefix.Contains(ip) {
		return IPFakeIP
	}
	if ip.IsPrivate() {
		return IPBlocked
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return IPBlocked
		}
	}
	if !ip.IsGlobalUnicast() {
		return IPBlocked
	}
	return IPPublic
}

// ParseTarget normalizes a user-supplied domain or host[:port] and rejects local/SSRF syntax.
func ParseTarget(raw string, defaultPort int) (host string, port int, err error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 300 {
		return "", 0, ErrInvalidTarget
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return "", 0, ErrInvalidTarget
		}
	}
	if strings.HasPrefix(strings.ToLower(s), "https://") {
		s = s[len("https://"):]
	} else if strings.HasPrefix(strings.ToLower(s), "http://") {
		s = s[len("http://"):]
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if strings.Contains(s, "@") {
		return "", 0, ErrInvalidTarget
	}

	port = defaultPort
	if port <= 0 {
		port = 443
	}

	if strings.HasPrefix(s, "[") {
		h, pStr, splitErr := net.SplitHostPort(s)
		if splitErr != nil {
			s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
			host = s
		} else {
			host = h
			p, convErr := strconv.Atoi(pStr)
			if convErr != nil || p < 1 || p > 65535 {
				return "", 0, ErrInvalidTarget
			}
			port = p
		}
	} else if strings.Count(s, ":") == 1 {
		h, pStr, splitErr := net.SplitHostPort(s)
		if splitErr != nil {
			return "", 0, ErrInvalidTarget
		}
		p, convErr := strconv.Atoi(pStr)
		if convErr != nil || p < 1 || p > 65535 {
			return "", 0, ErrInvalidTarget
		}
		host = h
		port = p
	} else {
		host = s
	}

	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || len(host) > 253 {
		return "", 0, ErrInvalidTarget
	}

	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		switch ClassifyIP(ip) {
		case IPFakeIP:
			return ip.Unmap().String(), port, ErrFakeIPTarget
		case IPBlocked:
			return "", 0, ErrSSRFBlocked
		default:
			return ip.Unmap().String(), port, nil
		}
	}

	if host == "localhost" ||
		strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".home.arpa") {
		return "", 0, ErrSSRFBlocked
	}
	if !reHostname.MatchString(host) {
		return "", 0, ErrInvalidTarget
	}
	return host, port, nil
}

// ResolveSafePublicIP resolves host once and guarantees the returned address is strictly IPPublic.
// If system DNS returns 198.18.0.0/15 (Active TUN Fake-IP VPN), it records fakeIP=true and
// attempts DoH fallback so probes can still dial a verified public IP without bypassing SSRF rules.
// If allowDoHOnBlocked is false (strict mode for user custom targets), any blocked system IP aborts immediately.
func ResolveSafePublicIP(
	ctx context.Context,
	host string,
	allowDoHOnBlocked bool,
	lookupSystem func(context.Context, string) ([]netip.Addr, error),
	lookupDoH func(context.Context, string) ([]netip.Addr, error),
) (ip netip.Addr, source string, fakeIP bool, fakeSample string, err error) {
	if literal, parseErr := netip.ParseAddr(host); parseErr == nil {
		switch ClassifyIP(literal) {
		case IPPublic:
			return literal.Unmap(), "literal", false, "", nil
		case IPFakeIP:
			return netip.Addr{}, "fake_ip", true, literal.Unmap().String(), ErrFakeIPTarget
		default:
			return netip.Addr{}, "blocked", false, "", ErrSSRFBlocked
		}
	}

	if lookupSystem == nil {
		lookupSystem = func(c context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(c, "ip", h)
		}
	}

	sysIPs, sysErr := lookupSystem(ctx, host)
	if sysErr == nil && len(sysIPs) > 0 {
		var publicIPs []netip.Addr
		var sawBlocked bool
		for _, addr := range sysIPs {
			switch ClassifyIP(addr) {
			case IPFakeIP:
				u := addr.Unmap()
				fakeIP = true
				if fakeSample == "" {
					fakeSample = u.String()
				}
			case IPBlocked:
				sawBlocked = true
			case IPPublic:
				publicIPs = append(publicIPs, addr.Unmap())
			}
		}
		if sawBlocked && !allowDoHOnBlocked {
			return netip.Addr{}, "blocked", false, "", ErrSSRFBlocked
		}
		if !sawBlocked && !fakeIP && len(publicIPs) > 0 {
			return pickPreferredIP(publicIPs), "system", false, "", nil
		}
	}

	if lookupDoH != nil {
		dohIPs, dohErr := lookupDoH(ctx, host)
		if dohErr == nil && len(dohIPs) > 0 {
			var publicDoH []netip.Addr
			for _, addr := range dohIPs {
				if ClassifyIP(addr) != IPPublic {
					return netip.Addr{}, "blocked", fakeIP, fakeSample, ErrSSRFBlocked
				}
				publicDoH = append(publicDoH, addr.Unmap())
			}
			if len(publicDoH) > 0 {
				return pickPreferredIP(publicDoH), "doh", fakeIP, fakeSample, nil
			}
		}
	}

	if fakeIP {
		return netip.Addr{}, "fake_ip", true, fakeSample, ErrFakeIPOnly
	}
	if sysErr != nil {
		return netip.Addr{}, "system", false, "", fmt.Errorf("dns lookup failed: %w", sysErr)
	}
	return netip.Addr{}, "blocked", false, "", ErrSSRFBlocked
}

func pickPreferredIP(ips []netip.Addr) netip.Addr {
	for _, ip := range ips {
		if ip.Is4() {
			return ip
		}
	}
	return ips[0]
}

// DetectTUNInterfaces lists active UP network interfaces that look like VPN/TUN tunnels.
func DetectTUNInterfaces() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	prefixes := []string{"tun", "utun", "wg", "awg", "mihomo", "meta", "sing", "clash", "tailscale", "nebula"}
	var found []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		lower := strings.ToLower(iface.Name)
		for _, p := range prefixes {
			if strings.HasPrefix(lower, p) {
				found = append(found, iface.Name)
				break
			}
		}
	}
	return found
}
