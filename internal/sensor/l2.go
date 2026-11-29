package sensor

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

var (
	errARP = errors.New("arp: not Ethernet/IPv4 or truncated")
	errRA  = errors.New("ra: truncated or malformed router advertisement")
)

// arpInfo is an Ethernet/IPv4 ARP packet (RFC 826).
type arpInfo struct {
	op                   uint16 // 1 request, 2 reply
	senderMAC, targetMAC MAC
	senderIP, targetIP   netip.Addr
}

// parseARP decodes the ARP payload of an Ethernet frame.
func parseARP(p []byte) (arpInfo, error) {
	var a arpInfo
	if len(p) < 28 || binary.BigEndian.Uint16(p[0:2]) != 1 || binary.BigEndian.Uint16(p[2:4]) != 0x0800 || p[4] != 6 || p[5] != 4 {
		return a, errARP
	}
	a.op = binary.BigEndian.Uint16(p[6:8])
	a.senderMAC, _ = macFrom(p[8:14])
	a.senderIP = netip.AddrFrom4([4]byte(p[14:18]))
	a.targetMAC, _ = macFrom(p[18:24])
	a.targetIP = netip.AddrFrom4([4]byte(p[24:28]))
	return a, nil
}

// raInfo is an IPv6 router advertisement (RFC 4861 section 4.2).
type raInfo struct {
	lifetime uint16 // seconds; 0 means "not a default router"
	prefixes []raPrefix
}

// raPrefix is a prefix information option. A valid lifetime of 0 withdraws
// the prefix; 0xffffffff means infinity.
type raPrefix struct {
	p     netip.Prefix
	valid uint32
}

const (
	raMaxPrefixes = 16
	ndOptSLLA     = 1
	ndOptPrefix   = 3
)

// parseRA decodes the body of an ICMPv6 router advertisement, after the
// type, code and checksum. It keeps prefix information options that are
// on-link or autonomous.
func parseRA(body []byte) (raInfo, error) {
	var ra raInfo
	if len(body) < 12 {
		return ra, errRA
	}
	ra.lifetime = binary.BigEndian.Uint16(body[2:4])
	for opts := body[12:]; len(opts) > 0; {
		if len(opts) < 2 || opts[1] == 0 {
			return ra, errRA // a zero length would never advance (RFC 4861 4.6)
		}
		n := int(opts[1]) * 8
		if n > len(opts) {
			return ra, errRA
		}
		if opts[0] == ndOptPrefix && n == 32 && len(ra.prefixes) < raMaxPrefixes {
			bits, flags := int(opts[2]), opts[3]
			valid := binary.BigEndian.Uint32(opts[4:8])
			addr := netip.AddrFrom16([16]byte(opts[16:32]))
			if bits <= 128 && flags&0xC0 != 0 {
				if p, err := addr.Prefix(bits); err == nil {
					ra.prefixes = append(ra.prefixes, raPrefix{p: p, valid: valid})
				}
			}
		}
		opts = opts[n:]
	}
	return ra, nil
}
