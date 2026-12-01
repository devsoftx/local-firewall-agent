package main

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// The synthetic home network. Addresses are private (LAN) and from the
// documentation ranges (the internet), so nothing here is anyone's real
// network.
var (
	gatewayMAC = net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	gatewayIP  = netip.MustParseAddr("192.168.77.1")
)

const (
	mss          = 1400
	maxFlows     = 400       // concurrent flows
	newDeviceGap = time.Hour // a device appears (R-0001)
	telnetGap    = 10 * time.Minute
	scanGap      = time.Hour // one device scans 150 ports (scan_suspected)
	mdnsGap      = 5 * time.Minute
)

type device struct {
	mac  net.HardwareAddr
	ip   netip.Addr
	kind int // 0 phone, 1 computer, 2 iot
	next uint16
}

type flow struct {
	dev          *device
	dst          netip.Addr
	sport, dport uint16
	seqOut       uint32
	seqIn        uint32
	outLeft      int    // bytes still to send, device to destination
	inLeft       int    // and back
	out, in      []byte // data segment templates, patched per segment
}

// gen makes frames of a busy home network: DNS lookups, TCP flows with a
// TLS ClientHello and data both ways, DHCP from new devices, mDNS
// announcements, and now and then a Telnet attempt or a port scan, which
// the seed rules alert or escalate on.
type gen struct {
	rng                                     *rand.Rand
	emit                                    func([]byte) error
	devices                                 []*device
	names                                   []string
	flows                                   []*flow
	buf                                     gopacket.SerializeBuffer
	opts                                    gopacket.SerializeOptions
	sent                                    int64 // bytes
	frames                                  int64
	lastNew, lastTelnet, lastScan, lastMDNS time.Time
	nextMAC                                 int
}

func newGen(seed uint64, devices int, emit func([]byte) error) *gen {
	g := &gen{
		rng: rand.New(rand.NewPCG(seed, seed^0x5eed)), emit: emit,
		buf: gopacket.NewSerializeBuffer(), opts: gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
	}
	for i := range devices {
		g.addDevice(i)
	}
	for i := range 3000 {
		g.names = append(g.names, fmt.Sprintf("svc%d.%s", i, []string{"example.com", "example.net", "example.org"}[i%3]))
	}
	return g
}

func (g *gen) addDevice(i int) *device {
	g.nextMAC++
	d := &device{
		mac:  net.HardwareAddr{0x02, 0x00, 0x00, 0xaa, byte(g.nextMAC >> 8), byte(g.nextMAC)},
		ip:   netip.AddrFrom4([4]byte{192, 168, 77, byte(10 + g.nextMAC%240)}),
		kind: i % 3, next: 40000,
	}
	g.devices = append(g.devices, d)
	return d
}

// addrOf maps a name to a stable documentation-range address.
func addrOf(i int) netip.Addr {
	nets := [][3]byte{{203, 0, 113}, {198, 51, 100}, {192, 0, 2}}
	n := nets[i%3]
	return netip.AddrFrom4([4]byte{n[0], n[1], n[2], byte(1 + i%250)})
}

// step sends frames until about budget bytes have gone out.
func (g *gen) step(now time.Time, budget int) error {
	if err := g.periodic(now); err != nil {
		return err
	}
	for budget > 0 {
		for len(g.flows) < maxFlows {
			if err := g.startFlow(); err != nil {
				return err
			}
		}
		i := g.rng.IntN(len(g.flows))
		f := g.flows[i]
		n, done, err := g.advance(f)
		if err != nil {
			return err
		}
		budget -= n
		if done {
			g.flows[i] = g.flows[len(g.flows)-1]
			g.flows = g.flows[:len(g.flows)-1]
		}
	}
	return nil
}

func (g *gen) periodic(now time.Time) error {
	if now.Sub(g.lastNew) >= newDeviceGap {
		g.lastNew = now
		d := g.addDevice(len(g.devices))
		if err := g.dhcp(d); err != nil {
			return err
		}
	}
	if now.Sub(g.lastMDNS) >= mdnsGap {
		g.lastMDNS = now
		for _, d := range g.devices {
			if d.kind == 2 {
				if err := g.mdns(d); err != nil {
					return err
				}
			}
		}
	}
	if now.Sub(g.lastTelnet) >= telnetGap {
		g.lastTelnet = now
		d := g.pick(2)
		if err := g.tcp(d.mac, gatewayMAC, d.ip, addrOf(g.rng.IntN(250)), g.port(d), 23, layers.TCP{SYN: true}, nil); err != nil {
			return err
		}
	}
	if now.Sub(g.lastScan) >= scanGap {
		g.lastScan = now
		d := g.pick(1)
		dst := addrOf(7)
		for p := range 150 {
			if err := g.tcp(d.mac, gatewayMAC, d.ip, dst, g.port(d), uint16(1000+p), layers.TCP{SYN: true}, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g *gen) pick(kind int) *device {
	for range 100 {
		if d := g.devices[g.rng.IntN(len(g.devices))]; d.kind == kind {
			return d
		}
	}
	return g.devices[0]
}

func (g *gen) port(d *device) uint16 {
	d.next++
	if d.next < 40000 {
		d.next = 40000
	}
	return d.next
}

// startFlow looks a name up and opens a TLS connection to it.
func (g *gen) startFlow() error {
	d := g.devices[g.rng.IntN(len(g.devices))]
	ni := g.rng.IntN(len(g.names))
	// Most names are popular; a long tail is not.
	if g.rng.IntN(10) < 8 {
		ni = g.rng.IntN(200)
	}
	name, dst := g.names[ni], addrOf(ni)
	if err := g.dns(d, name, dst); err != nil {
		return err
	}
	f := &flow{dev: d, dst: dst, sport: g.port(d), dport: 443, seqOut: g.rng.Uint32(), seqIn: g.rng.Uint32()}
	// Sizes: mostly small pages and API calls, now and then a download.
	f.outLeft = 2000 + g.rng.IntN(20000)
	f.inLeft = 5000 + g.rng.IntN(100000)
	if g.rng.IntN(50) == 0 {
		f.inLeft = 2_000_000 + g.rng.IntN(20_000_000)
	}
	if err := g.tcp(d.mac, gatewayMAC, d.ip, dst, f.sport, 443, layers.TCP{SYN: true, Seq: f.seqOut}, nil); err != nil {
		return err
	}
	if err := g.tcp(gatewayMAC, d.mac, dst, d.ip, 443, f.sport, layers.TCP{SYN: true, ACK: true, Seq: f.seqIn, Ack: f.seqOut + 1}, nil); err != nil {
		return err
	}
	f.seqOut++
	f.seqIn++
	hello := clientHello(name)
	if err := g.tcp(d.mac, gatewayMAC, d.ip, dst, f.sport, 443, layers.TCP{ACK: true, PSH: true, Seq: f.seqOut, Ack: f.seqIn}, hello); err != nil {
		return err
	}
	f.seqOut += uint32(len(hello))
	f.out = g.template(d.mac, gatewayMAC, d.ip, dst, f.sport, 443)
	f.in = g.template(gatewayMAC, d.mac, dst, d.ip, 443, f.sport)
	g.flows = append(g.flows, f)
	return nil
}

// advance sends the flow's next data segment, or its FINs at the end.
// Data segments are templates whose sequence number is patched in place;
// the TCP checksum stays as built, since the sensor does not check it.
func (g *gen) advance(f *flow) (int, bool, error) {
	const seqAt = 14 + 20 + 4 // Ethernet, IPv4 without options, TCP ports
	switch {
	case f.inLeft > 0 && (f.outLeft <= 0 || g.rng.IntN(4) > 0):
		binary.BigEndian.PutUint32(f.in[seqAt:], f.seqIn)
		f.seqIn += mss
		f.inLeft -= mss
		return len(f.in), false, g.emitCount(f.in)
	case f.outLeft > 0:
		binary.BigEndian.PutUint32(f.out[seqAt:], f.seqOut)
		f.seqOut += mss
		f.outLeft -= mss
		return len(f.out), false, g.emitCount(f.out)
	}
	d := f.dev
	err := g.tcp(d.mac, gatewayMAC, d.ip, f.dst, f.sport, f.dport, layers.TCP{FIN: true, ACK: true, Seq: f.seqOut, Ack: f.seqIn}, nil)
	if err == nil {
		err = g.tcp(gatewayMAC, d.mac, f.dst, d.ip, f.dport, f.sport, layers.TCP{FIN: true, ACK: true, Seq: f.seqIn, Ack: f.seqOut + 1}, nil)
	}
	return 120, true, err
}

func (g *gen) emitCount(b []byte) error {
	g.sent += int64(len(b))
	g.frames++
	return g.emit(b)
}

func (g *gen) template(src, dst net.HardwareAddr, sip, dip netip.Addr, sport, dport uint16) []byte {
	g.buf.Clear()
	_ = gopacket.SerializeLayers(g.buf, g.opts,
		&layers.Ethernet{SrcMAC: src, DstMAC: dst, EthernetType: layers.EthernetTypeIPv4},
		&layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: sip.AsSlice(), DstIP: dip.AsSlice()},
		withPorts(&layers.TCP{ACK: true, Window: 65535}, sport, dport, sip, dip),
		gopacket.Payload(make([]byte, mss)))
	return append([]byte(nil), g.buf.Bytes()...)
}

func withPorts(t *layers.TCP, sport, dport uint16, sip, dip netip.Addr) *layers.TCP {
	t.SrcPort, t.DstPort = layers.TCPPort(sport), layers.TCPPort(dport)
	t.Window = 65535
	ip := &layers.IPv4{Version: 4, Protocol: layers.IPProtocolTCP, SrcIP: sip.AsSlice(), DstIP: dip.AsSlice()}
	_ = t.SetNetworkLayerForChecksum(ip)
	return t
}

func (g *gen) tcp(src, dst net.HardwareAddr, sip, dip netip.Addr, sport, dport uint16, t layers.TCP, payload []byte) error {
	g.buf.Clear()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: sip.AsSlice(), DstIP: dip.AsSlice()}
	tc := t
	tc.SrcPort, tc.DstPort, tc.Window = layers.TCPPort(sport), layers.TCPPort(dport), 65535
	_ = tc.SetNetworkLayerForChecksum(ip)
	if err := gopacket.SerializeLayers(g.buf, g.opts,
		&layers.Ethernet{SrcMAC: src, DstMAC: dst, EthernetType: layers.EthernetTypeIPv4}, ip, &tc, gopacket.Payload(payload)); err != nil {
		return err
	}
	return g.emitCount(g.buf.Bytes())
}

func (g *gen) udp(src, dst net.HardwareAddr, sip, dip netip.Addr, sport, dport uint16, payload gopacket.SerializableLayer) error {
	g.buf.Clear()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: sip.AsSlice(), DstIP: dip.AsSlice()}
	u := &layers.UDP{SrcPort: layers.UDPPort(sport), DstPort: layers.UDPPort(dport)}
	_ = u.SetNetworkLayerForChecksum(ip)
	if err := gopacket.SerializeLayers(g.buf, g.opts,
		&layers.Ethernet{SrcMAC: src, DstMAC: dst, EthernetType: layers.EthernetTypeIPv4}, ip, u, payload); err != nil {
		return err
	}
	return g.emitCount(g.buf.Bytes())
}

// dns sends a query for name to the router and its answer.
func (g *gen) dns(d *device, name string, addr netip.Addr) error {
	id := uint16(g.rng.Uint32())
	q := layers.DNSQuestion{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN}
	sport := g.port(d)
	if err := g.udp(d.mac, gatewayMAC, d.ip, gatewayIP, sport, 53, &layers.DNS{ID: id, RD: true, Questions: []layers.DNSQuestion{q}}); err != nil {
		return err
	}
	ans := layers.DNSResourceRecord{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 300, IP: addr.AsSlice()}
	return g.udp(gatewayMAC, d.mac, gatewayIP, d.ip, 53, sport, &layers.DNS{ID: id, QR: true, RD: true, RA: true,
		Questions: []layers.DNSQuestion{q}, Answers: []layers.DNSResourceRecord{ans}})
}

// dhcp sends a new device's DHCP request, broadcast, with a host name and
// a vendor class.
func (g *gen) dhcp(d *device) error {
	g.buf.Clear()
	host := fmt.Sprintf("dev-%d", g.nextMAC)
	msg := &layers.DHCPv4{Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6,
		Xid: g.rng.Uint32(), ClientHWAddr: d.mac, Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeRequest)}),
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte(host)),
			layers.NewDHCPOption(layers.DHCPOptClassID, []byte("udhcp 1.36.1")),
			layers.NewDHCPOption(layers.DHCPOptParamsRequest, []byte{1, 3, 6, 15}),
			layers.NewDHCPOption(layers.DHCPOptEnd, nil),
		}}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4zero.To4(), DstIP: net.IPv4bcast.To4()}
	u := &layers.UDP{SrcPort: 68, DstPort: 67}
	_ = u.SetNetworkLayerForChecksum(ip)
	if err := gopacket.SerializeLayers(g.buf, g.opts,
		&layers.Ethernet{SrcMAC: d.mac, DstMAC: layers.EthernetBroadcast, EthernetType: layers.EthernetTypeIPv4}, ip, u, msg); err != nil {
		return err
	}
	return g.emitCount(g.buf.Bytes())
}

// mdns sends an IoT device's announcement of an AirPlay-like service.
func (g *gen) mdns(d *device) error {
	inst := fmt.Sprintf("Speaker %d._airplay._tcp.local", d.mac[5])
	rr := layers.DNSResourceRecord{Name: []byte("_airplay._tcp.local"), Type: layers.DNSTypePTR, Class: layers.DNSClassIN, TTL: 120, PTR: []byte(inst)}
	mc := netip.MustParseAddr("224.0.0.251")
	return g.udp(d.mac, net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}, d.ip, mc, 5353, 5353,
		&layers.DNS{QR: true, AA: true, Answers: []layers.DNSResourceRecord{rr}})
}

// clientHello is a TLS 1.3 ClientHello with an SNI, wrapped in a record.
func clientHello(sni string) []byte {
	u16 := func(b []byte, v int) []byte { return binary.BigEndian.AppendUint16(b, uint16(v)) }
	var body []byte
	body = u16(body, 0x0303)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)
	ciphers := []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f}
	body = u16(body, 2*len(ciphers))
	for _, c := range ciphers {
		body = u16(body, int(c))
	}
	body = append(body, 1, 0)
	var exts []byte
	ext := func(typ int, d []byte) {
		exts = u16(exts, typ)
		exts = u16(exts, len(d))
		exts = append(exts, d...)
	}
	var s []byte
	s = u16(s, len(sni)+3)
	s = append(s, 0)
	s = u16(s, len(sni))
	ext(0x0000, append(s, sni...))
	ext(0x0010, []byte{0, 3, 2, 'h', '2'})                                // ALPN h2
	ext(0x002b, []byte{4, 0x03, 0x04, 0x03, 0x03})                        // supported versions
	ext(0x000d, []byte{0, 4, 0x04, 0x03, 0x08, 0x04})                     // signature algorithms
	ext(0x0033, append([]byte{0, 36, 0, 29, 0, 32}, make([]byte, 32)...)) // key share
	body = u16(body, len(exts))
	body = append(body, exts...)
	hs := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}
