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
	scanGap      = time.Hour       // one device scans 150 ports (scan_suspected)
	mdnsGap      = 5 * time.Minute // announcements, and DHCP renewals far more often than real ones
	sshGap       = 4 * time.Minute // an SSH session, to the Internet and on the LAN in turn
)

type device struct {
	mac     net.HardwareAddr
	ip      netip.Addr
	persona *persona
	next    uint16
}

// flow is a connection that sends what it has as fast as step lets it.
type flow struct {
	dev          *device
	peer         net.HardwareAddr // the other side's MAC: the router's, or a LAN device's
	dst          netip.Addr
	sport, dport uint16
	udp          bool // QUIC: datagrams, no sequence numbers and no FIN
	seqOut       uint32
	seqIn        uint32
	outLeft      int    // bytes still to send, device to destination
	inLeft       int    // and back
	out, in      []byte // data segment templates, patched per segment
}

// gen makes frames of a busy home network: DNS lookups, TCP flows with a
// TLS ClientHello and data both ways, QUIC, plain HTTP with its media
// types and WebSocket upgrades, SSH sessions, video and audio streams and
// calls paced in time (media.go), what the devices announce about
// themselves (DHCP, mDNS, SSDP), and now and then a Telnet attempt or a
// port scan, which the seed rules alert or escalate on.
type gen struct {
	rng                                     *rand.Rand
	emit                                    func([]byte) error
	devices                                 []*device
	names                                   []string
	certs                                   [][]byte
	flows                                   []*flow
	streams                                 []*stream
	mediaMax                                float64 // bit/s all streams together may take
	nextStream                              time.Time
	planAt, videos                          int // streams tried, and videos started
	buf                                     gopacket.SerializeBuffer
	opts                                    gopacket.SerializeOptions
	sent                                    int64 // bytes
	frames                                  int64
	streamBytes                             int64 // of sent, what streams sent
	lastNew, lastTelnet, lastScan, lastMDNS time.Time
	lastSSH                                 time.Time
	sshLateral                              bool
	nextMAC                                 int
}

// newGen makes a generator for a network whose typical rate is mbps: the
// streams take at most mediaShare of it.
func newGen(seed uint64, devices int, mbps float64, emit func([]byte) error) *gen {
	g := &gen{
		rng: rand.New(rand.NewPCG(seed, seed^0x5eed)), emit: emit, mediaMax: mbps * 1e6 * mediaShare,
		buf: gopacket.NewSerializeBuffer(), opts: gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
	}
	for i := range devices {
		g.addDevice(i)
	}
	for i := range 3000 {
		g.names = append(g.names, fmt.Sprintf("svc%d.%s", i, []string{"example.com", "example.net", "example.org"}[i%3]))
	}
	g.certs = certificates(g.names, 64)
	return g
}

func (g *gen) addDevice(i int) *device {
	g.nextMAC++
	d := &device{
		mac:     net.HardwareAddr{0x02, 0x00, 0x00, 0xaa, byte(g.nextMAC >> 8), byte(g.nextMAC)},
		ip:      netip.AddrFrom4([4]byte{192, 168, 77, byte(10 + g.nextMAC%240)}),
		persona: &personas[i%len(personas)], next: 40000,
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

// step sends what is due by now: the periodic frames and the streams'
// packets, whatever the budget, then bulk flows until about budget bytes
// have gone out in all. A step that owes bytes (budget below what the
// streams sent) sends no bulk.
func (g *gen) step(now time.Time, budget int) error {
	before := g.sent
	if err := g.periodic(now); err != nil {
		return err
	}
	if err := g.pace(now); err != nil {
		return err
	}
	budget -= int(g.sent - before)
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
			if err := g.announce(d); err != nil {
				return err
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
	if now.Sub(g.lastSSH) >= sshGap {
		g.lastSSH = now
		if err := g.ssh(); err != nil {
			return err
		}
	}
	return nil
}

func (g *gen) pick(kind int) *device {
	for range 100 {
		if d := g.devices[g.rng.IntN(len(g.devices))]; d.persona.kind == kind {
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

// startFlow looks a name up and opens a connection to it: TLS mostly,
// QUIC for one in five, plain HTTP for one in twenty.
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
	f := &flow{dev: d, peer: gatewayMAC, dst: dst, sport: g.port(d), dport: 443, seqOut: g.rng.Uint32(), seqIn: g.rng.Uint32()}
	// Sizes: mostly small pages and API calls, now and then a download.
	f.outLeft = 2000 + g.rng.IntN(20000)
	f.inLeft = 5000 + g.rng.IntN(100000)
	if g.rng.IntN(50) == 0 {
		f.inLeft = 2_000_000 + g.rng.IntN(20_000_000)
	}
	var err error
	switch r := g.rng.IntN(20); {
	case r == 0:
		err = g.plainHTTP(f, name)
	case r <= 4:
		f.udp = true
		_, err = g.quicConnect(f)
	default:
		// The server answers: TLS 1.3 mostly, else TLS 1.2 with its
		// certificate in the clear.
		answer := serverHello13()
		if g.rng.IntN(10) < 3 {
			answer = serverFlight12(g.certs[ni%len(g.certs)])
		}
		err = g.connect(f, clientHello(name), answer)
	}
	if err != nil {
		return err
	}
	g.flows = append(g.flows, f)
	return nil
}

// plainHTTP opens a plain HTTP connection on port 80 with a User-Agent:
// one of the exchanges, its response's head, and its body as f's data.
func (g *gen) plainHTTP(f *flow, host string) error {
	f.dport = 80
	x := pickExchange(g.rng.IntN(exchangeWeights))
	f.inLeft = x.in[0] + g.rng.IntN(x.in[1]-x.in[0])
	ua := userAgents[g.rng.IntN(len(userAgents))]
	return g.connect(f, httpRequest(host, ua, x.path, x.contentType == ""), httpResponse(x.contentType, f.inLeft))
}

// ssh opens an SSH session from a computer: to a server on the Internet,
// and in turn to the Raspberry Pi on the LAN (a lateral flow).
func (g *gen) ssh() error {
	d := g.pick(1)
	f := &flow{dev: d, peer: gatewayMAC, sport: g.port(d), dport: 22, seqOut: g.rng.Uint32(), seqIn: g.rng.Uint32()}
	f.outLeft = 5_000 + g.rng.IntN(40_000)
	f.inLeft = 10_000 + g.rng.IntN(300_000)
	if g.sshLateral = !g.sshLateral; g.sshLateral {
		for _, pi := range g.devices {
			if pi.persona.host == "raspberrypi" && pi != d {
				f.peer, f.dst = pi.mac, pi.ip
				break
			}
		}
	}
	if !f.dst.IsValid() {
		f.dst = addrOf(sshHost)
		if err := g.dns(d, "ssh.example.net", f.dst); err != nil {
			return err
		}
	}
	if err := g.connect(f, []byte(sshClients[g.rng.IntN(len(sshClients))]), []byte(sshServer)); err != nil {
		return err
	}
	g.flows = append(g.flows, f)
	return nil
}

// connect opens f's TCP connection as the device's system does, sends the
// client's first message and the server's answer (nil for none), and makes
// f's data templates.
func (g *gen) connect(f *flow, first, answer []byte) error {
	d := f.dev
	if err := g.syn(d, f.peer, f.dst, f.sport, f.dport, f.seqOut); err != nil {
		return err
	}
	if err := g.tcp(f.peer, d.mac, f.dst, d.ip, f.dport, f.sport, layers.TCP{SYN: true, ACK: true, Seq: f.seqIn, Ack: f.seqOut + 1}, nil); err != nil {
		return err
	}
	f.seqOut++
	f.seqIn++
	if first != nil {
		if err := g.tcp(d.mac, f.peer, d.ip, f.dst, f.sport, f.dport, layers.TCP{ACK: true, PSH: true, Seq: f.seqOut, Ack: f.seqIn}, first); err != nil {
			return err
		}
		f.seqOut += uint32(len(first))
	}
	if answer != nil {
		if err := g.tcp(f.peer, d.mac, f.dst, d.ip, f.dport, f.sport, layers.TCP{ACK: true, PSH: true, Seq: f.seqIn, Ack: f.seqOut}, answer); err != nil {
			return err
		}
		f.seqIn += uint32(len(answer))
	}
	f.out = g.template(d.mac, f.peer, d.ip, f.dst, f.sport, f.dport, mss)
	f.in = g.template(f.peer, d.mac, f.dst, d.ip, f.dport, f.sport, mss)
	return nil
}

// Where TCP templates hold their sequence and acknowledgment numbers:
// after Ethernet, IPv4 without options, and the TCP ports.
const (
	seqAt = 14 + 20 + 4
	ackAt = seqAt + 4
)

// advance sends the flow's next data segment, or its FINs at the end.
// Data segments are templates whose sequence number is patched in place;
// the TCP checksum stays as built, since the sensor does not check it.
// QUIC datagrams are sent as built, and a QUIC flow just stops.
func (g *gen) advance(f *flow) (int, bool, error) {
	seg := mss
	if f.udp {
		seg = quicSize
	}
	switch {
	case f.inLeft > 0 && (f.outLeft <= 0 || g.rng.IntN(4) > 0):
		if !f.udp {
			binary.BigEndian.PutUint32(f.in[seqAt:], f.seqIn)
		}
		f.seqIn += uint32(seg)
		f.inLeft -= seg
		return len(f.in), false, g.emitCount(f.in)
	case f.outLeft > 0:
		if !f.udp {
			binary.BigEndian.PutUint32(f.out[seqAt:], f.seqOut)
		}
		f.seqOut += uint32(seg)
		f.outLeft -= seg
		return len(f.out), false, g.emitCount(f.out)
	case f.udp:
		return 0, true, nil
	}
	return 120, true, g.fins(f)
}

// fins closes f's TCP connection, the device first.
func (g *gen) fins(f *flow) error {
	d := f.dev
	err := g.tcp(d.mac, f.peer, d.ip, f.dst, f.sport, f.dport, layers.TCP{FIN: true, ACK: true, Seq: f.seqOut, Ack: f.seqIn}, nil)
	if err == nil {
		err = g.tcp(f.peer, d.mac, f.dst, d.ip, f.dport, f.sport, layers.TCP{FIN: true, ACK: true, Seq: f.seqIn, Ack: f.seqOut + 1}, nil)
	}
	return err
}

func (g *gen) emitCount(b []byte) error {
	g.sent += int64(len(b))
	g.frames++
	return g.emit(b)
}

// emitTCP sends a TCP template with its sequence and acknowledgment
// numbers patched in.
func (g *gen) emitTCP(b []byte, seq, ack uint32) error {
	binary.BigEndian.PutUint32(b[seqAt:], seq)
	binary.BigEndian.PutUint32(b[ackAt:], ack)
	return g.emitCount(b)
}

// template is a TCP segment carrying size bytes.
func (g *gen) template(src, dst net.HardwareAddr, sip, dip netip.Addr, sport, dport uint16, size int) []byte {
	g.buf.Clear()
	_ = gopacket.SerializeLayers(g.buf, g.opts,
		&layers.Ethernet{SrcMAC: src, DstMAC: dst, EthernetType: layers.EthernetTypeIPv4},
		&layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: sip.AsSlice(), DstIP: dip.AsSlice()},
		withPorts(&layers.TCP{ACK: true, Window: 65535}, sport, dport, sip, dip),
		gopacket.Payload(make([]byte, size)))
	return append([]byte(nil), g.buf.Bytes()...)
}

// udpTemplate is a UDP datagram carrying payload.
func (g *gen) udpTemplate(src, dst net.HardwareAddr, sip, dip netip.Addr, sport, dport uint16, payload []byte) []byte {
	g.buf.Clear()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: sip.AsSlice(), DstIP: dip.AsSlice()}
	u := &layers.UDP{SrcPort: layers.UDPPort(sport), DstPort: layers.UDPPort(dport)}
	_ = u.SetNetworkLayerForChecksum(ip)
	_ = gopacket.SerializeLayers(g.buf, g.opts,
		&layers.Ethernet{SrcMAC: src, DstMAC: dst, EthernetType: layers.EthernetTypeIPv4}, ip, u, gopacket.Payload(payload))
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
	return g.tcpTTL(src, dst, sip, dip, sport, dport, 64, t, payload)
}

func (g *gen) tcpTTL(src, dst net.HardwareAddr, sip, dip netip.Addr, sport, dport uint16, ttl uint8, t layers.TCP, payload []byte) error {
	g.buf.Clear()
	ip := &layers.IPv4{Version: 4, TTL: ttl, Protocol: layers.IPProtocolTCP, SrcIP: sip.AsSlice(), DstIP: dip.AsSlice()}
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
