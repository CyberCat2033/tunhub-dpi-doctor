package probe

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

const (
	quicMinDatagramSize = 1200
	quicGreaseVersion   = 0x0a0a0a0a // RFC 9000 §15 reserved version triggers Version Negotiation
	quicVersion1        = 0x00000001
	quicVersion2        = 0x6b3343cf
)

// BuildQUICProbePacket creates a standards-compliant 1200-byte RFC 9000 QUIC Long Header
// UDP datagram carrying a reserved GREASE version so compliant QUIC v1/v2 servers reply
// immediately with a verifiable Version Negotiation packet.
func BuildQUICProbePacket(dcid, scid []byte) []byte {
	if len(dcid) == 0 || len(dcid) > 20 {
		dcid = make([]byte, 8)
		_, _ = rand.Read(dcid)
	}
	if len(scid) == 0 || len(scid) > 20 {
		scid = make([]byte, 8)
		_, _ = rand.Read(scid)
	}
	pkt := make([]byte, quicMinDatagramSize)
	// Header Form = 1 (Long), Fixed Bit = 1, Long Packet Type = 0 (Initial)
	pkt[0] = 0xc0
	binary.BigEndian.PutUint32(pkt[1:5], quicGreaseVersion)
	pkt[5] = byte(len(dcid))
	off := 6
	copy(pkt[off:], dcid)
	off += len(dcid)
	pkt[off] = byte(len(scid))
	off++
	copy(pkt[off:], scid)
	return pkt
}

// ParseQUICReply accepts only correlated Version Negotiation responses.
// The client sent a reserved version, so Initial and Retry are inconclusive.
func ParseQUICReply(pkt, sentDCID, sentSCID []byte) (replyType string, versions []string, valid bool) {
	if len(pkt) < 7 {
		return "none", nil, false
	}
	// Bit 7 (0x80) must be set for Long Header packets (Version Negotiation & Initial).
	if pkt[0]&0x80 == 0 {
		return "none", nil, false
	}
	version := binary.BigEndian.Uint32(pkt[1:5])
	dcidLen := int(pkt[5])
	off := 6
	if off+dcidLen >= len(pkt) {
		return "none", nil, false
	}
	echoDCID := pkt[off : off+dcidLen]
	off += dcidLen
	scidLen := int(pkt[off])
	off++
	if off+scidLen > len(pkt) {
		return "none", nil, false
	}
	echoSCID := pkt[off : off+scidLen]
	off += scidLen

	if version == 0 {
		// RFC 9000 §17.2.1: Version Negotiation echoes client SCID as DCID and client DCID as SCID.
		if len(sentSCID) == 0 || !bytes.Equal(echoDCID, sentSCID) {
			return "none", nil, false
		}
		if len(sentDCID) == 0 || !bytes.Equal(echoSCID, sentDCID) {
			return "none", nil, false
		}
		remaining := pkt[off:]
		if len(remaining) < 4 || len(remaining)%4 != 0 {
			return "none", nil, false
		}
		seen := map[string]bool{}
		for i := 0; i+4 <= len(remaining); i += 4 {
			v := binary.BigEndian.Uint32(remaining[i : i+4])
			if v == 0 || v == quicGreaseVersion {
				return "none", nil, false
			}
			if isQUICGrease(v) {
				continue
			}
			label := formatQUICVersion(v)
			if !seen[label] {
				seen[label] = true
				versions = append(versions, label)
			}
		}
		if len(versions) == 0 {
			return "none", nil, false
		}
		return "version_negotiation", versions, true
	}

	return "none", nil, false
}

func isQUICGrease(v uint32) bool {
	return (v & 0x0f0f0f0f) == 0x0a0a0a0a
}

func formatQUICVersion(v uint32) string {
	switch v {
	case quicVersion1:
		return "QUIC v1"
	case quicVersion2:
		return "QUIC v2"
	case 0xff00001d:
		return "draft-29"
	default:
		return fmt.Sprintf("0x%08x", v)
	}
}

// ProbeQUIC sends a 1200-byte QUIC Long Header UDP probe to port 443 and checks for a reply.
func ProbeQUIC(
	ctx context.Context,
	spec TargetSpec,
	allowDoHOnBlocked bool,
	lookupDoH func(context.Context, string) ([]netip.Addr, error),
) QUICResult {
	port := spec.Port
	if port <= 0 {
		port = 443
	}
	res := QUICResult{
		Host:      spec.Host,
		Port:      port,
		ReplyType: "none",
	}

	var (
		ip  netip.Addr
		err error
	)
	if spec.PinnedIP.IsValid() {
		if ClassifyIP(spec.PinnedIP) != IPPublic {
			res.Status = "ssrf_blocked"
			res.Detail = ErrSSRFBlocked.Error()
			return res
		}
		ip = spec.PinnedIP.Unmap()
	} else {
		resolveCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		ip, _, _, _, err = ResolveSafePublicIP(resolveCtx, spec.Host, allowDoHOnBlocked, nil, lookupDoH)
		cancel()
		if err != nil {
			if errors.Is(err, ErrSSRFBlocked) {
				res.Status = "ssrf_blocked"
			} else {
				res.Status = "error"
			}
			res.Detail = compactErr(err)
			return res
		}
	}
	res.ResolvedIP = ip.String()

	raddr := &net.UDPAddr{IP: ip.AsSlice(), Port: port}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		res.Status = "error"
		res.Detail = compactErr(err)
		return res
	}
	defer conn.Close()

	return probeQUICOverConn(ctx, conn, res)
}

func probeQUICOverConn(ctx context.Context, conn net.Conn, res QUICResult) QUICResult {
	dcid := make([]byte, 8)
	scid := make([]byte, 8)
	_, _ = rand.Read(dcid)
	_, _ = rand.Read(scid)
	pkt := BuildQUICProbePacket(dcid, scid)

	buf := make([]byte, 2048)
	var lastErr error
	port := res.Port
	// Send up to 2 attempts to tolerate random single-packet UDP loss.
	for attempt := 0; attempt < 2; attempt++ {
		if ctx.Err() != nil {
			res.Status = "error"
			res.Detail = "Probe cancelled"
			return res
		}
		t0 := time.Now()
		_ = conn.SetDeadline(time.Now().Add(1700 * time.Millisecond))
		stop := context.AfterFunc(ctx, func() {
			_ = conn.SetDeadline(time.Now())
		})
		_, werr := conn.Write(pkt)
		var n int
		var err error
		if werr == nil {
			n, err = conn.Read(buf)
		} else {
			err = werr
		}
		stop()
		if ctx.Err() != nil {
			res.Status = "error"
			res.Detail = "Probe cancelled"
			return res
		}
		if werr != nil {
			lastErr = werr
			break
		}
		rtt := time.Since(t0).Milliseconds()
		if err == nil && n > 0 {
			replyType, versions, valid := ParseQUICReply(buf[:n], dcid, scid)
			if valid {
				res.Status = "ok"
				res.RTTMs = rtt
				res.ReplyType = replyType
				res.Versions = versions
				verText := "QUIC"
				if len(versions) > 0 {
					verText = strings.Join(versions, ", ")
				}
				res.Detail = fmt.Sprintf("UDP/%d QUIC reachable in %d ms (%s · %s)", port, rtt, replyType, verText)
				return res
			}
			// Non-QUIC UDP reply still proves UDP port 443 is not blackholed.
			res.Status = "udp_reply"
			res.RTTMs = rtt
			res.ReplyType = "udp_reply"
			res.Detail = fmt.Sprintf("Received %d-byte UDP reply on port %d in %d ms", n, port, rtt)
			return res
		}
		lastErr = err
		if errors.Is(err, syscall.ECONNREFUSED) {
			res.Status = "icmp_unreachable"
			res.RTTMs = rtt
			res.Detail = fmt.Sprintf("UDP/%d rejected with ICMP Port Unreachable (firewall or QUIC disabled)", port)
			return res
		}
	}

	res.Status = "udp_blocked"
	if lastErr != nil {
		res.Detail = fmt.Sprintf("No confirmed QUIC reply on UDP/%d", port)
	} else {
		res.Detail = fmt.Sprintf("No QUIC reply on UDP/%d", port)
	}
	return res
}
