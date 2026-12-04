package sensor

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"github.com/devsoftx/local-firewall-agent/internal/identity"
)

// DHCP message types (option 53).
var dhcpMessageTypes = []string{"", "DISCOVER", "OFFER", "REQUEST", "DECLINE", "ACK", "NAK", "RELEASE", "INFORM"}

const (
	dhcpOpRequest = 1
	dhcpOpReply   = 2
	dhcpOffer     = 2
	dhcpACK       = 5
	dhcpMaxPRL    = 64 // parameter request list entries kept
)

var errDHCPShort = errors.New("dhcp: truncated or not BOOTP")

// dhcpInfo is what the sensor takes from a DHCPv4 message (RFC 2131).
type dhcpInfo struct {
	op          uint8
	msgType     uint8
	chaddr      MAC // valid when hasChaddr
	hasChaddr   bool
	ciaddr      netip.Addr
	hostname    string       // option 12
	prl         []uint8      // option 55, the "DHCP fingerprint"
	vendorClass string       // option 60, without any serial number
	requestedIP netip.Addr   // option 50
	routers     []netip.Addr // option 3
}

func (d dhcpInfo) messageType() string {
	if int(d.msgType) < len(dhcpMessageTypes) {
		return dhcpMessageTypes[d.msgType]
	}
	return "TYPE" + strconv.Itoa(int(d.msgType))
}

// fingerprint is option 55 as a comma-separated list, the common format of
// DHCP fingerprint databases.
func (d dhcpInfo) fingerprint() string {
	parts := make([]string, len(d.prl))
	for i, v := range d.prl {
		parts[i] = strconv.Itoa(int(v))
	}
	return strings.Join(parts, ",")
}

// parseDHCP decodes a BOOTP/DHCPv4 message from a UDP payload. Options
// repeated in the message are concatenated (RFC 3396). Option overload
// (option 52) is not followed.
func parseDHCP(p []byte) (dhcpInfo, error) {
	var d dhcpInfo
	if len(p) < 240 || p[236] != 99 || p[237] != 130 || p[238] != 83 || p[239] != 99 {
		return d, errDHCPShort
	}
	d.op = p[0]
	if p[1] == 1 && p[2] == 6 { // Ethernet
		d.chaddr, d.hasChaddr = macFrom(p[28:34])
	}
	d.ciaddr = netip.AddrFrom4([4]byte(p[12:16]))

	opts := map[uint8][]byte{}
	for i := 240; i < len(p); {
		code := p[i]
		if code == 0 { // pad
			i++
			continue
		}
		if code == 255 || i+1 >= len(p) {
			break
		}
		n := int(p[i+1])
		if i+2+n > len(p) {
			break
		}
		switch code {
		case 3, 12, 50, 53, 55, 60:
			opts[code] = append(opts[code], p[i+2:i+2+n]...)
		}
		i += 2 + n
	}
	if v := opts[53]; len(v) == 1 {
		d.msgType = v[0]
	}
	if v := opts[12]; len(v) > 0 {
		d.hostname = escapeText(v)
	}
	if v := opts[55]; len(v) > 0 {
		d.prl = append([]uint8(nil), v[:min(len(v), dhcpMaxPRL)]...)
	}
	if v := opts[60]; len(v) > 0 {
		d.vendorClass = identity.CleanVendorClass(escapeText(v))
	}
	if v := opts[50]; len(v) == 4 {
		d.requestedIP = netip.AddrFrom4([4]byte(v))
	}
	for v := opts[3]; len(v) >= 4 && len(d.routers) < maxRouterIPs; v = v[4:] {
		if a := netip.AddrFrom4([4]byte(v[:4])); !a.IsUnspecified() {
			d.routers = append(d.routers, a)
		}
	}
	return d, nil
}
