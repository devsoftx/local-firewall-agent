package sensor

import (
	"encoding/binary"
	"net/netip"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// frame is one decoded Ethernet frame, reused across packets. Slices point
// into the packet buffer and must not outlive the call that filled them.
type frame struct {
	srcMAC, dstMAC MAC

	arp []byte // ARP payload, when the frame is ARP

	ip           bool
	srcIP, dstIP netip.Addr
	ipLen        int // IP bytes: IPv4 total length, or IPv6 payload plus header
	proto        uint8
	hopLimit     uint8

	// Fragments. A first fragment carries the L4 header and is decoded as
	// usual; later ones (fragment) carry no ports and are matched to their
	// flow through fragID.
	fragment  bool
	firstFrag bool
	fragID    uint32

	l4               bool // TCP or UDP header decoded
	srcPort, dstPort uint16
	tcp              *layers.TCP // valid when proto is TCP and l4 is set
	payload          []byte      // TCP or UDP payload

	icmp6Type uint8
	icmp6Code uint8
	icmp6Body []byte // ICMPv6 message after type, code, checksum
}

// decoder decodes exactly one Ethernet header, up to two VLAN tags, and one
// IP header with its IPv6 extension headers, using gopacket's layer types.
// It never descends into tunnels (IP-in-IP, 6in4, GRE, Ethernet over
// anything): an inner header must not overwrite the outer one, or a
// tunnelled packet could hide its real peer or forge MACs. Everything above
// L4 is parsed by this package.
type decoder struct {
	eth   layers.Ethernet
	dot1q layers.Dot1Q
	ip4   layers.IPv4
	ip6   layers.IPv6
	tcp   layers.TCP
	udp   layers.UDP
	icmp6 layers.ICMPv6
}

func newDecoder() *decoder { return &decoder{} }

var nofb = gopacket.NilDecodeFeedback

// decode fills fr from data. It returns false only when not even the
// Ethernet header decoded. A failure in a higher layer leaves the layers
// below it filled in.
func (d *decoder) decode(data []byte, fr *frame) bool {
	*fr = frame{}
	if d.eth.DecodeFromBytes(data, nofb) != nil {
		return false
	}
	fr.srcMAC, _ = macFrom(d.eth.SrcMAC)
	fr.dstMAC, _ = macFrom(d.eth.DstMAC)
	et, p := d.eth.EthernetType, d.eth.Payload
	for range 2 {
		if et != layers.EthernetTypeDot1Q && et != layers.EthernetTypeQinQ {
			break
		}
		if d.dot1q.DecodeFromBytes(p, nofb) != nil {
			return true
		}
		et, p = d.dot1q.Type, d.dot1q.Payload
	}
	switch et {
	case layers.EthernetTypeARP:
		fr.arp = p
	case layers.EthernetTypeIPv4:
		d.decodeIPv4(p, fr)
	case layers.EthernetTypeIPv6:
		d.decodeIPv6(p, fr)
	}
	return true
}

func (d *decoder) decodeIPv4(p []byte, fr *frame) {
	ip := &d.ip4
	if ip.DecodeFromBytes(p, nofb) != nil || ip.Version != 4 {
		return
	}
	fr.srcIP, _ = netip.AddrFromSlice(ip.SrcIP.To4())
	fr.dstIP, _ = netip.AddrFromSlice(ip.DstIP.To4())
	if !fr.srcIP.IsValid() || !fr.dstIP.IsValid() {
		return
	}
	fr.ip, fr.ipLen, fr.proto, fr.hopLimit = true, int(ip.Length), uint8(ip.Protocol), ip.TTL
	if ip.FragOffset != 0 {
		fr.fragment, fr.fragID = true, uint32(ip.Id)
		return
	}
	if ip.Flags&layers.IPv4MoreFragments != 0 {
		fr.firstFrag, fr.fragID = true, uint32(ip.Id)
	}
	d.decodeL4(ip.Payload, fr)
}

// IPv6 extension headers walked to find the upper-layer header.
const (
	ipv6HopByHop = 0
	ipv6Routing  = 43
	ipv6Fragment = 44
	ipv6AH       = 51
	ipv6DestOpts = 60
	ipv6MaxExt   = 8
)

func (d *decoder) decodeIPv6(p []byte, fr *frame) {
	ip := &d.ip6
	if ip.DecodeFromBytes(p, nofb) != nil || ip.Version != 6 {
		return
	}
	fr.srcIP, _ = netip.AddrFromSlice(ip.SrcIP)
	fr.dstIP, _ = netip.AddrFromSlice(ip.DstIP)
	if !fr.srcIP.IsValid() || !fr.dstIP.IsValid() {
		return
	}
	next := ip.NextHeader
	if ip.HopByHop != nil {
		next = ip.HopByHop.NextHeader
	}
	fr.ip, fr.ipLen, fr.hopLimit = true, int(ip.Length)+40, ip.HopLimit
	pl := ip.Payload
	for range ipv6MaxExt {
		switch uint8(next) {
		case ipv6HopByHop, ipv6Routing, ipv6DestOpts:
			if len(pl) < 2 || len(pl) < (int(pl[1])+1)*8 {
				fr.proto = uint8(next)
				return
			}
			next, pl = layers.IPProtocol(pl[0]), pl[(int(pl[1])+1)*8:]
			continue
		case ipv6AH:
			if len(pl) < 2 || len(pl) < (int(pl[1])+2)*4 {
				fr.proto = uint8(next)
				return
			}
			next, pl = layers.IPProtocol(pl[0]), pl[(int(pl[1])+2)*4:]
			continue
		case ipv6Fragment:
			if len(pl) < 8 {
				fr.proto = uint8(next)
				return
			}
			offset, more := binary.BigEndian.Uint16(pl[2:4])>>3, pl[3]&1 == 1
			fr.fragID = binary.BigEndian.Uint32(pl[4:8])
			next, pl = layers.IPProtocol(pl[0]), pl[8:]
			if offset != 0 {
				fr.proto, fr.fragment = uint8(next), true
				return
			}
			fr.firstFrag = more
			continue
		}
		break
	}
	fr.proto = uint8(next)
	d.decodeL4(pl, fr)
}

func (d *decoder) decodeL4(p []byte, fr *frame) {
	switch fr.proto {
	case protoTCP:
		if d.tcp.DecodeFromBytes(p, nofb) == nil {
			fr.l4, fr.tcp = true, &d.tcp
			fr.srcPort, fr.dstPort, fr.payload = uint16(d.tcp.SrcPort), uint16(d.tcp.DstPort), d.tcp.Payload
		}
	case protoUDP:
		if d.udp.DecodeFromBytes(p, nofb) == nil {
			fr.l4 = true
			fr.srcPort, fr.dstPort, fr.payload = uint16(d.udp.SrcPort), uint16(d.udp.DstPort), d.udp.Payload
			if n := int(d.udp.Length) - 8; n >= 0 && n < len(fr.payload) {
				fr.payload = fr.payload[:n]
			}
		}
	case protoICMPv6:
		if d.icmp6.DecodeFromBytes(p, nofb) == nil {
			fr.icmp6Type, fr.icmp6Code = d.icmp6.TypeCode.Type(), d.icmp6.TypeCode.Code()
			fr.icmp6Body = d.icmp6.Payload
		}
	}
}
