package sensor

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// Test network. Addresses come from documentation ranges (RFC 5737, RFC
// 3849) and MACs are locally administered, so fixtures say nothing about a
// real network. The LAN is deliberately not RFC 1918: direction must come
// from MACs, not address ranges.
var (
	macRouter = hw("02:00:00:00:00:01")
	macCam    = hw("02:00:00:00:00:0a") // IoT camera
	macLaptop = hw("02:00:00:00:00:0b")
	macPhone  = hw("02:00:00:00:00:0c") // IPv6 device with a public address
	macCast   = hw("02:00:00:00:00:0d") // mDNS speaker
	macTV     = hw("02:00:00:00:00:0e") // SSDP TV
	macPi     = hw("02:00:00:00:00:99") // the sensor's own interface
	macBcast  = hw("ff:ff:ff:ff:ff:ff")

	ipRouter = ip("192.0.2.1")
	ipCam    = ip("192.0.2.10")
	ipLaptop = ip("192.0.2.11")
	ipCast   = ip("192.0.2.13")
	ipTV     = ip("192.0.2.14")
	ipPi     = ip("192.0.2.99")
	ipWeb    = ip("203.0.113.9")
	ipNTP    = ip("198.51.100.20")
	ipRemote = ip("198.51.100.66")

	ip6RouterLL = ip("fe80::1")
	ip6Phone    = ip("2001:db8:1::c")
	ip6PhoneLL  = ip("fe80::c")
	ip6Phone2   = ip("2001:db8:1::c2")
	ip6Web      = ip("2001:db8:ffff::443")
	ip6DNS      = ip("2001:db8:ffff::53")
	ip6Attacker = ip("2001:db8:bad::6")
	prefixLAN6  = netip.MustParsePrefix("2001:db8:1::/64")
)

var fixtureStart = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

// TestMain silences the sensor's informational logs (gateway learned and
// so on), which tests trigger constantly.
func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(m.Run())
}

func hw(s string) net.HardwareAddr {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func mac(h net.HardwareAddr) MAC { m, _ := macFrom(h); return m }

func ap(a netip.Addr, port uint16) netip.AddrPort { return netip.AddrPortFrom(a, port) }

// testConfig is the sensor configuration golden tests start from.
func testConfig() Config {
	return Config{
		OwnMACs:           []MAC{mac(macPi)},
		FlowMaxEntries:    1024,
		IdleTimeoutTCP:    5 * time.Minute,
		IdleTimeoutUDP:    time.Minute,
		ActiveTimeout:     5 * time.Minute,
		NamesMaxEntries:   1024,
		NamesMaxAge:       30 * time.Minute,
		ScanWindow:        time.Minute,
		ScanDistinctPorts: 100,
		ScanDistinctHosts: 100,
	}
}

// --- Frames ---

func serialize(t testing.TB, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		t.Fatal(err)
	}
	return bytes.Clone(buf.Bytes())
}

// ipLayers returns Ethernet and IP layers for a packet from src to dst.
func ipLayers(srcMAC, dstMAC net.HardwareAddr, src, dst netip.Addr, proto layers.IPProtocol, hopLimit uint8) (*layers.Ethernet, gopacket.SerializableLayer, gopacket.NetworkLayer) {
	if src.Is4() {
		ip4 := &layers.IPv4{Version: 4, IHL: 5, TTL: hopLimit, Protocol: proto, SrcIP: src.AsSlice(), DstIP: dst.AsSlice()}
		return &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv4}, ip4, ip4
	}
	ip6 := &layers.IPv6{Version: 6, HopLimit: hopLimit, NextHeader: proto, SrcIP: src.AsSlice(), DstIP: dst.AsSlice()}
	return &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv6}, ip6, ip6
}

// tcpFrame builds a TCP segment. flags is any of "S", "A", "F", "R", "P".
func tcpFrame(t testing.TB, srcMAC, dstMAC net.HardwareAddr, src, dst netip.AddrPort, flags string, seq, ack uint32, payload []byte) []byte {
	t.Helper()
	eth, ipl, nl := ipLayers(srcMAC, dstMAC, src.Addr(), dst.Addr(), layers.IPProtocolTCP, 64)
	tcp := &layers.TCP{SrcPort: layers.TCPPort(src.Port()), DstPort: layers.TCPPort(dst.Port()), Seq: seq, Ack: ack, Window: 65535}
	for _, f := range flags {
		switch f {
		case 'S':
			tcp.SYN = true
		case 'A':
			tcp.ACK = true
		case 'F':
			tcp.FIN = true
		case 'R':
			tcp.RST = true
		case 'P':
			tcp.PSH = true
		default:
			t.Fatalf("bad TCP flag %q", f)
		}
	}
	if err := tcp.SetNetworkLayerForChecksum(nl); err != nil {
		t.Fatal(err)
	}
	return serialize(t, eth, ipl, tcp, gopacket.Payload(payload))
}

// SYN options of common stacks: a window scale, MSS and timestamps with
// made-up values, in the order each stack writes them.
var (
	optMSS = layers.TCPOption{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{5, 0xb4}}
	optNOP = layers.TCPOption{OptionType: layers.TCPOptionKindNop, OptionLength: 1}
	optWS  = layers.TCPOption{OptionType: layers.TCPOptionKindWindowScale, OptionLength: 3, OptionData: []byte{7}}
	optSOK = layers.TCPOption{OptionType: layers.TCPOptionKindSACKPermitted, OptionLength: 2}
	optTS  = layers.TCPOption{OptionType: layers.TCPOptionKindTimestamps, OptionLength: 10, OptionData: make([]byte, 8)}
	optEOL = layers.TCPOption{OptionType: layers.TCPOptionKindEndList, OptionLength: 1}

	synLinux   = []layers.TCPOption{optMSS, optSOK, optTS, optNOP, optWS}
	synApple   = []layers.TCPOption{optMSS, optNOP, optWS, optNOP, optNOP, optTS, optSOK, optEOL}
	synWindows = []layers.TCPOption{optMSS, optNOP, optWS, optNOP, optNOP, optSOK}
)

// synFrame builds a SYN with the given TTL and options.
func synFrame(t testing.TB, srcMAC, dstMAC net.HardwareAddr, src, dst netip.AddrPort, ttl uint8, opts []layers.TCPOption) []byte {
	t.Helper()
	eth, ipl, nl := ipLayers(srcMAC, dstMAC, src.Addr(), dst.Addr(), layers.IPProtocolTCP, ttl)
	tcp := &layers.TCP{SrcPort: layers.TCPPort(src.Port()), DstPort: layers.TCPPort(dst.Port()), Seq: 1, SYN: true, Window: 65535, Options: opts}
	if err := tcp.SetNetworkLayerForChecksum(nl); err != nil {
		t.Fatal(err)
	}
	return serialize(t, eth, ipl, tcp)
}

func udpFrame(t testing.TB, srcMAC, dstMAC net.HardwareAddr, src, dst netip.AddrPort, payload []byte) []byte {
	t.Helper()
	eth, ipl, nl := ipLayers(srcMAC, dstMAC, src.Addr(), dst.Addr(), layers.IPProtocolUDP, 64)
	udp := &layers.UDP{SrcPort: layers.UDPPort(src.Port()), DstPort: layers.UDPPort(dst.Port())}
	if err := udp.SetNetworkLayerForChecksum(nl); err != nil {
		t.Fatal(err)
	}
	return serialize(t, eth, ipl, udp, gopacket.Payload(payload))
}

func arpFrame(t testing.TB, srcMAC, dstMAC net.HardwareAddr, op uint16, senderIP, targetIP netip.Addr, targetMAC net.HardwareAddr) []byte {
	t.Helper()
	if targetMAC == nil {
		targetMAC = make(net.HardwareAddr, 6)
	}
	return serialize(t,
		&layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeARP},
		&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4,
			Operation: op, SourceHwAddress: srcMAC, SourceProtAddress: senderIP.AsSlice(),
			DstHwAddress: targetMAC, DstProtAddress: targetIP.AsSlice()})
}

// raBody builds a router advertisement after the ICMPv6 header.
func raBody(lifetime uint16, sll net.HardwareAddr, prefixes ...netip.Prefix) []byte {
	b := make([]byte, 12)
	b[0] = 64 // cur hop limit
	binary.BigEndian.PutUint16(b[2:], lifetime)
	if sll != nil {
		b = append(b, ndOptSLLA, 1)
		b = append(b, sll...)
	}
	for _, p := range prefixes {
		o := make([]byte, 32)
		o[0], o[1], o[2], o[3] = ndOptPrefix, 4, byte(p.Bits()), 0xC0
		binary.BigEndian.PutUint32(o[4:], 86400)
		binary.BigEndian.PutUint32(o[8:], 14400)
		a := p.Addr().As16()
		copy(o[16:], a[:])
		b = append(b, o...)
	}
	return b
}

func raFrame(t testing.TB, srcMAC net.HardwareAddr, src netip.Addr, hopLimit uint8, body []byte) []byte {
	t.Helper()
	eth, ipl, nl := ipLayers(srcMAC, hw("33:33:00:00:00:01"), src, ip("ff02::1"), layers.IPProtocolICMPv6, hopLimit)
	icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeRouterAdvertisement, 0)}
	if err := icmp.SetNetworkLayerForChecksum(nl); err != nil {
		t.Fatal(err)
	}
	return serialize(t, eth, ipl, icmp, gopacket.Payload(body))
}

// --- Application payloads ---

type dhcpOpt struct {
	code byte
	data []byte
}

func dhcpMsg(op byte, xid uint32, chaddr net.HardwareAddr, ciaddr, yiaddr netip.Addr, opts ...dhcpOpt) []byte {
	b := make([]byte, 240)
	b[0], b[1], b[2] = op, 1, 6
	binary.BigEndian.PutUint32(b[4:], xid)
	if ciaddr.IsValid() {
		copy(b[12:16], ciaddr.AsSlice())
	}
	if yiaddr.IsValid() {
		copy(b[16:20], yiaddr.AsSlice())
	}
	copy(b[28:], chaddr)
	copy(b[236:], []byte{99, 130, 83, 99})
	for _, o := range opts {
		b = append(b, o.code, byte(len(o.data)))
		b = append(b, o.data...)
	}
	return append(b, 255)
}

func dnsName(name string) []byte {
	var b []byte
	for _, l := range splitLabels(name) {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func splitLabels(name string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			if i > start {
				out = append(out, name[start:i])
			}
			start = i + 1
		}
	}
	return out
}

type rr struct {
	name  string
	rtype uint16
	ttl   uint32
	data  []byte
}

func rrA(name string, a netip.Addr, ttl uint32) rr {
	t := uint16(dnsTypeA)
	if a.Is6() {
		t = dnsTypeAAAA
	}
	return rr{name, t, ttl, a.AsSlice()}
}
func rrCNAME(name, target string) rr { return rr{name, dnsTypeCNAME, 300, dnsName(target)} }
func rrPTR(name, target string) rr   { return rr{name, dnsTypePTR, 4500, dnsName(target)} }
func rrSRV(name string, port uint16, target string) rr {
	d := []byte{0, 0, 0, 0, byte(port >> 8), byte(port)}
	return rr{name, dnsTypeSRV, 120, append(d, dnsName(target)...)}
}
func rrTXT(name string, strs ...string) rr {
	var d []byte
	for _, s := range strs {
		d = append(d, byte(len(s)))
		d = append(d, s...)
	}
	return rr{name, dnsTypeTXT, 4500, d}
}

// dnsMsg builds a DNS message without compression. answers go in the
// answer section, extra in the additional section.
func dnsMsg(id uint16, response bool, rcode uint8, qname string, qtype uint16, answers []rr, extra []rr) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b, id)
	flags := uint16(0x0100) // RD
	if response {
		flags |= 0x8000 | 0x0080 // QR, RA
	}
	flags |= uint16(rcode)
	binary.BigEndian.PutUint16(b[2:], flags)
	if qname != "" {
		binary.BigEndian.PutUint16(b[4:], 1)
		b = append(b, dnsName(qname)...)
		b = binary.BigEndian.AppendUint16(b, qtype)
		b = binary.BigEndian.AppendUint16(b, 1)
	}
	binary.BigEndian.PutUint16(b[6:], uint16(len(answers)))
	binary.BigEndian.PutUint16(b[10:], uint16(len(extra)))
	for _, r := range append(append([]rr(nil), answers...), extra...) {
		b = append(b, dnsName(r.name)...)
		b = binary.BigEndian.AppendUint16(b, r.rtype)
		b = binary.BigEndian.AppendUint16(b, 1)
		b = binary.BigEndian.AppendUint32(b, r.ttl)
		b = binary.BigEndian.AppendUint16(b, uint16(len(r.data)))
		b = append(b, r.data...)
	}
	return b
}

// The JA4 reference ClientHello (FoxIO technical_details/JA4.md): these
// ciphers, extensions and signature algorithms give
// t13d1516h2_8daaf6152771_e5627efa2ab1. GREASE values are added to check
// they are ignored.
var (
	ja4Ciphers    = []uint16{0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}
	ja4Extensions = []uint16{0x3a3a, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015}
	ja4SigAlgs    = []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}
)

const ja4Reference = "t13d1516h2_8daaf6152771_e5627efa2ab1"

// clientHelloMsg builds a ClientHello handshake message with the reference
// cipher and extension lists. keyShare sets the key_share size, so a hello
// can be made large enough to span TCP segments.
func clientHelloMsg(sni string, alpn []string, keyShare int) []byte {
	u16 := func(b []byte, v int) []byte { return binary.BigEndian.AppendUint16(b, uint16(v)) }
	var body []byte
	body = u16(body, 0x0303)
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session id
	body = u16(body, 2*len(ja4Ciphers))
	for _, c := range ja4Ciphers {
		body = u16(body, int(c))
	}
	body = append(body, 1, 0) // compression: null
	var exts []byte
	for _, e := range ja4Extensions {
		var d []byte
		switch e {
		case extSNI:
			if sni == "" {
				continue
			}
			d = u16(d, len(sni)+3)
			d = append(d, 0)
			d = u16(d, len(sni))
			d = append(d, sni...)
		case extALPN:
			var list []byte
			for _, p := range alpn {
				list = append(list, byte(len(p)))
				list = append(list, p...)
			}
			d = u16(d, len(list))
			d = append(d, list...)
		case extSupportedVersions:
			d = []byte{6, 0x1a, 0x1a, 0x03, 0x04, 0x03, 0x03}
		case extSignatureAlgs:
			d = u16(d, 2*len(ja4SigAlgs))
			for _, s := range ja4SigAlgs {
				d = u16(d, int(s))
			}
		case 0x0033: // key_share
			d = make([]byte, keyShare)
		}
		exts = u16(exts, int(e))
		exts = u16(exts, len(d))
		exts = append(exts, d...)
	}
	body = u16(body, len(exts))
	body = append(body, exts...)
	msg := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(msg, body...)
}

// tlsRecord wraps handshake bytes in one TLS record.
func tlsRecord(hs []byte) []byte {
	r := []byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	return append(r, hs...)
}

// --- Captures ---

// capture collects frames with timestamps, then writes a pcap.
type capture struct {
	t    testing.TB
	now  time.Time
	pkts []capturedPacket
}

type capturedPacket struct {
	ts   time.Time
	data []byte
}

func newCapture(t testing.TB) *capture { return &capture{t: t, now: fixtureStart} }

// at sets the time of the next frames as an offset from fixtureStart.
func (c *capture) at(d time.Duration) *capture { c.now = fixtureStart.Add(d); return c }

// after moves the clock forward by d.
func (c *capture) after(d time.Duration) *capture { c.now = c.now.Add(d); return c }

func (c *capture) add(frames ...[]byte) *capture {
	for _, f := range frames {
		c.pkts = append(c.pkts, capturedPacket{c.now, f})
	}
	return c
}

// sorted returns the frames in time order; builders may add them out of order.
func (c *capture) sorted() []capturedPacket {
	pkts := slices.Clone(c.pkts)
	slices.SortStableFunc(pkts, func(a, b capturedPacket) int { return a.ts.Compare(b.ts) })
	return pkts
}

func (c *capture) pcap() []byte {
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		c.t.Fatal(err)
	}
	for _, p := range c.sorted() {
		ci := gopacket.CaptureInfo{Timestamp: p.ts, CaptureLength: len(p.data), Length: len(p.data)}
		if err := w.WritePacket(ci, p.data); err != nil {
			c.t.Fatal(err)
		}
	}
	return buf.Bytes()
}

// feed runs frames through a sensor directly, with a manual clock, and
// returns the events.
func feed(t testing.TB, cfg Config, c *capture) ([]event.Event, *Sensor) {
	t.Helper()
	var events []event.Event
	clock := event.NewManualClock(fixtureStart)
	s := New(cfg, Options{Clock: clock, IDs: event.NewDeterministicIDs(1)}, func(e event.Event) { events = append(events, e) })
	for _, p := range c.sorted() {
		clock.Set(p.ts)
		s.HandleFrame(p.data)
	}
	s.Drain()
	return events, s
}

// tcpSession appends a full TCP exchange: handshake, client data, server
// data, and a FIN from each side.
func tcpSession(c *capture, clientMAC, serverMAC net.HardwareAddr, client, server netip.AddrPort, clientData, serverData []byte) {
	t := c.t
	c.add(tcpFrame(t, clientMAC, serverMAC, client, server, "S", 1000, 0, nil))
	c.after(20 * time.Millisecond).add(tcpFrame(t, serverMAC, clientMAC, server, client, "SA", 5000, 1001, nil))
	c.after(time.Millisecond).add(tcpFrame(t, clientMAC, serverMAC, client, server, "A", 1001, 5001, nil))
	seq := uint32(1001)
	if len(clientData) > 0 {
		c.after(time.Millisecond).add(tcpFrame(t, clientMAC, serverMAC, client, server, "PA", seq, 5001, clientData))
		seq += uint32(len(clientData))
	}
	sseq := uint32(5001)
	if len(serverData) > 0 {
		c.after(30 * time.Millisecond).add(tcpFrame(t, serverMAC, clientMAC, server, client, "PA", sseq, seq, serverData))
		sseq += uint32(len(serverData))
	}
	c.after(500 * time.Millisecond).add(tcpFrame(t, clientMAC, serverMAC, client, server, "FA", seq, sseq, nil))
	c.after(20 * time.Millisecond).add(tcpFrame(t, serverMAC, clientMAC, server, client, "FA", sseq, seq+1, nil))
	c.after(time.Millisecond).add(tcpFrame(t, clientMAC, serverMAC, client, server, "A", seq+1, sseq+1, nil))
}
