package sensor

import (
	"encoding/binary"
	"math"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// Regression tests for evasion and robustness problems found in review.
// Each one is something a hostile endpoint or LAN host could do on purpose.

func staticConfig() Config {
	c := testConfig()
	staticGateway(&c)
	return c
}

func countType(evs []event.Event, typ event.Type) int {
	n := 0
	for _, e := range evs {
		if e.Type == typ {
			n++
		}
	}
	return n
}

// ipv4Fragments splits an IPv4 frame's payload into fragments of at most
// size bytes (a multiple of 8), as a router or the sending host would.
func ipv4Fragments(t testing.TB, frame []byte, size int, id uint16) [][]byte {
	t.Helper()
	eth := frame[:14]
	ihl := int(frame[14]&0x0F) * 4
	hdr, body := frame[14:14+ihl], frame[14+ihl:]
	var out [][]byte
	for off := 0; off < len(body); off += size {
		end := min(off+size, len(body))
		ip4 := &layers.IPv4{Version: 4, IHL: 5, TTL: hdr[8], Protocol: layers.IPProtocol(hdr[9]), Id: id,
			SrcIP: net.IP(hdr[12:16]), DstIP: net.IP(hdr[16:20]), FragOffset: uint16(off / 8)}
		if end < len(body) {
			ip4.Flags = layers.IPv4MoreFragments
		}
		out = append(out, serialize(t, &layers.Ethernet{SrcMAC: net.HardwareAddr(eth[6:12]), DstMAC: net.HardwareAddr(eth[0:6]), EthernetType: layers.EthernetTypeIPv4},
			ip4, gopacket.Payload(body[off:end])))
	}
	return out
}

// insertIPv6Ext puts an extension header right after the IPv6 header of
// frame. ext[0] (its next header) is filled in.
func insertIPv6Ext(frame []byte, typ byte, ext []byte) []byte {
	out := append([]byte(nil), frame[:14+40]...)
	ext = append([]byte(nil), ext...)
	ext[0] = out[14+6]
	out[14+6] = typ
	binary.BigEndian.PutUint16(out[14+4:], binary.BigEndian.Uint16(out[14+4:])+uint16(len(ext)))
	out = append(out, ext...)
	return append(out, frame[14+40:]...)
}

func TestFragmentsJoinTheirFlow(t *testing.T) {
	big := udpFrame(t, macCam, macRouter, ap(ipCam, 40000), ap(ipNTP, 9999), make([]byte, 3000))
	frags := ipv4Fragments(t, big, 1480, 7)
	if len(frags) != 3 {
		t.Fatalf("%d fragments", len(frags))
	}
	evs, s := feed(t, staticConfig(), newCapture(t).add(frags...))
	end := flowEvent(t, evs, event.FlowEnd, ap(ipNTP, 9999), 40000).Fields.(*event.FlowEndFields)
	want := uint64(0)
	for _, f := range frags {
		want += uint64(len(f) - 14)
	}
	if end.Packets != 3 || end.BytesOut != want {
		t.Errorf("fragmented datagram counted as %d packets, %d bytes; want 3, %d", end.Packets, end.BytesOut, want)
	}
	if s.Stats().Fragments != 3 {
		t.Errorf("fragments: %d", s.Stats().Fragments)
	}

	// IPv6: a destination-options header before TCP, and a fragmented UDP
	// datagram behind a fragment header.
	dstOpts := []byte{0, 0, 1, 4, 0, 0, 0, 0} // PadN
	syn := insertIPv6Ext(tcpFrame(t, macPhone, macRouter, ap(ip6Phone, 50000), ap(ip6Web, 443), "S", 1, 0, nil), ipv6DestOpts, dstOpts)
	dgram := udpFrame(t, macPhone, macRouter, ap(ip6Phone, 40001), ap(ip6DNS, 53), dnsMsg(9, false, 0, "frag.example", dnsTypeA, nil, nil))
	first := insertIPv6Ext(dgram, ipv6Fragment, []byte{0, 0, 0, 1, 0, 0, 0, 42}) // offset 0, M=1
	later := insertIPv6Ext(dgram[:14+40], ipv6Fragment, []byte{0, 0, 0, 0x10, 0, 0, 0, 42})
	later = append(later, make([]byte, 64)...) // offset 2 (16 bytes), M=0
	binary.BigEndian.PutUint16(later[14+4:], uint16(8+64))
	evs, s = feed(t, staticConfig(), newCapture(t).add(syn, first, later))
	checkDir(t, flowEvent(t, evs, event.FlowStart, ap(ip6Web, 443), 50000), event.Egress, macPhone.String())
	if q := flowEvent(t, evs, event.DNSQuery, ap(ip6DNS, 53), 40001).Fields.(*event.DNSQueryFields); q.QName != "frag.example" {
		t.Errorf("query behind a fragment header: %+v", q)
	}
	if end := flowEvent(t, evs, event.FlowEnd, ap(ip6DNS, 53), 40001).Fields.(*event.FlowEndFields); end.Packets != 2 {
		t.Errorf("IPv6 fragments joined: %d packets, want 2", end.Packets)
	}
	if s.Stats().Fragments != 2 {
		t.Errorf("IPv6 fragments counted: %d", s.Stats().Fragments)
	}
}

func TestTunnelsAreNotUnwrapped(t *testing.T) {
	// IP-in-IP from the laptop to a relay: the flow is to the relay, and
	// the inner destination is not reported as if it were the peer.
	inner := tcpFrame(t, macLaptop, macRouter, ap(ipLaptop, 50000), ap(ipWeb, 443), "S", 1, 0, nil)[14:]
	relay := ip("198.51.100.200")
	outer := serialize(t, &layers.Ethernet{SrcMAC: macLaptop, DstMAC: macRouter, EthernetType: layers.EthernetTypeIPv4},
		&layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolIPv4, SrcIP: ipLaptop.AsSlice(), DstIP: relay.AsSlice()},
		gopacket.Payload(inner))
	// 6in4 from the router's MAC carrying a router advertisement.
	ra := raFrame(t, macRouter, ip("fe80::bad"), 255, raBody(1800, macRouter, netipPrefix("2001:4860::/32")))[14:]
	sixin4 := serialize(t, &layers.Ethernet{SrcMAC: macRouter, DstMAC: macCam, EthernetType: layers.EthernetTypeIPv4},
		&layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolIPv6, SrcIP: ipRemote.AsSlice(), DstIP: ipCam.AsSlice()},
		gopacket.Payload(ra))
	// Ethernet over Ethernet (0x6558) claiming the camera's MAC inside.
	inEth := tcpFrame(t, macRouter, macCam, ap(ipRemote, 40000), ap(ipCam, 22), "S", 1, 0, nil)
	teb := append(append([]byte(nil), macRouter...), macLaptop...)
	teb = append(teb, 0x65, 0x58)
	teb = append(teb, inEth...)

	evs, s := feed(t, staticConfig(), newCapture(t).add(outer, sixin4, teb))
	tunnel := flowEvent(t, evs, event.FlowStart, netip.AddrPortFrom(relay, 0), 0)
	if tunnel.Proto != "ipip" || tunnel.SrcIP != ipLaptop {
		t.Errorf("IP-in-IP flow: %+v", tunnel)
	}
	checkDir(t, tunnel, event.Egress, macLaptop.String())
	encoded := string(encodeEvents(t, evs))
	if strings.Contains(encoded, ipWeb.String()) || strings.Contains(encoded, `"dst_port":22`) {
		t.Errorf("an inner header leaked into events:\n%s", encoded)
	}
	if s.internal.Contains(ip("2001:4860::1")) {
		t.Error("a tunnelled router advertisement taught a prefix")
	}
	if s.Stats().NonIP != 1 {
		t.Errorf("Ethernet-over-Ethernet frame should count as non-IP, stats %+v", s.Stats())
	}
}

func TestOtherProtocolsAreFlows(t *testing.T) {
	eth, ipl, _ := ipLayers(macCam, macRouter, ipCam, ipNTP, layers.IPProtocolICMPv4, 64)
	ping := serialize(t, eth, ipl, &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(8, 0), Id: 1, Seq: 1}, gopacket.Payload(make([]byte, 56)))
	// Neighbour solicitation between LAN hosts is link control, not a flow.
	eth6, ip6l, nl := ipLayers(macPhone, macRouter, ip6Phone, ip6RouterLL, layers.IPProtocolICMPv6, 255)
	icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeNeighborSolicitation, 0)}
	_ = icmp.SetNetworkLayerForChecksum(nl)
	ns := serialize(t, eth6, ip6l, icmp, gopacket.Payload(make([]byte, 20)))
	evs, _ := feed(t, staticConfig(), newCapture(t).add(ping, ns))
	f := flowEvent(t, evs, event.FlowStart, netip.AddrPortFrom(ipNTP, 0), 0)
	if f.Proto != "icmp" {
		t.Errorf("ping flow proto %q", f.Proto)
	}
	checkDir(t, f, event.Egress, macCam.String())
	if n := countType(evs, event.FlowStart); n != 1 {
		t.Errorf("%d flow_start events, want only the ping", n)
	}
}

func TestForgedResetAndFINAreIgnored(t *testing.T) {
	cl, sv := ap(ipCam, 51000), ap(ipWeb, 443)
	c := newCapture(t)
	c.add(tcpFrame(t, macCam, macRouter, cl, sv, "S", 100, 0, nil))
	c.after(time.Millisecond).add(tcpFrame(t, macRouter, macCam, sv, cl, "SA", 900, 101, nil))
	c.after(time.Millisecond).add(tcpFrame(t, macCam, macRouter, cl, sv, "A", 101, 901, nil))
	// A reset the server would ignore (RFC 5961): far outside the window.
	c.after(time.Millisecond).add(tcpFrame(t, macCam, macRouter, cl, sv, "R", 101+1<<20, 0, nil))
	// FINs from both sides that do not fit the streams either.
	c.after(time.Millisecond).add(tcpFrame(t, macCam, macRouter, cl, sv, "FA", 5000, 901, nil))
	c.after(time.Millisecond).add(tcpFrame(t, macRouter, macCam, sv, cl, "FA", 77777, 101, nil))
	seq := uint32(101)
	for range 10 {
		c.after(10 * time.Millisecond).add(tcpFrame(t, macCam, macRouter, cl, sv, "PA", seq, 901, make([]byte, 1000)))
		seq += 1000
	}
	// A real reset: the next sequence number.
	c.after(time.Millisecond).add(tcpFrame(t, macCam, macRouter, cl, sv, "R", seq, 0, nil))
	evs, s := feed(t, staticConfig(), c)
	if n := countType(evs, event.FlowEnd); n != 1 {
		t.Fatalf("%d flow_end events, want 1", n)
	}
	end := flowEvent(t, evs, event.FlowEnd, sv, 51000).Fields.(*event.FlowEndFields)
	if end.EndReason != event.EndRST || end.BytesOut < 10*1040 {
		t.Errorf("flow_end %s with %d bytes out; the data after the forged reset is missing", end.EndReason, end.BytesOut)
	}
	if st := s.Stats(); st.IgnoredResets != 1 || st.IgnoredFINs != 2 || st.LingerPackets != 0 {
		t.Errorf("ignored resets %d, FINs %d, absorbed %d", st.IgnoredResets, st.IgnoredFINs, st.LingerPackets)
	}
}

func TestStreamSequenceWrapDoesNotPanic(t *testing.T) {
	cl, sv := ap(ipCam, 51000), ap(ipWeb, 443)
	hello := tlsRecord(clientHelloMsg("wrap.example", nil, 1500))
	c := newCapture(t).
		add(tcpFrame(t, macCam, macRouter, cl, sv, "S", 10, 0, nil)).
		add(tcpFrame(t, macCam, macRouter, cl, sv, "A", 11, 1, hello[:1000])).
		add(tcpFrame(t, macCam, macRouter, cl, sv, "A", 11+1000+1<<31, 1, hello[1000:]))
	cfg := staticConfig()
	clock := event.NewManualClock(fixtureStart)
	s := New(cfg, Options{Clock: clock, IDs: event.NewDeterministicIDs(1)}, func(event.Event) {})
	s.panicsPropagate = true
	for _, p := range c.sorted() {
		s.HandleFrame(p.data)
	}
	if s.Stats().TLSIncomplete != 1 || s.openStreams() != 0 {
		t.Errorf("stats %+v, open streams %d", s.Stats(), s.openStreams())
	}
	var b streamBuf
	b.add(0, []byte("x"))
	if ok, _ := b.add(1+math.MaxInt32+1, []byte("y")); ok {
		t.Error("a segment 2^31 away must be a gap")
	}
}

func TestStalledStreamsDoNotBlindTLS(t *testing.T) {
	c := newCapture(t)
	start := tlsRecord(clientHelloMsg("stall.example", nil, 1500))[:200]
	for i := range maxAppStreams + 88 {
		cl := ap(netipAddrFrom4(192, 0, 2, byte(i)), uint16(20000+i))
		c.add(tcpFrame(t, macLaptop, macRouter, cl, ap(ipWeb, 443), "S", 1, 0, nil))
		c.add(tcpFrame(t, macLaptop, macRouter, cl, ap(ipWeb, 443), "A", 2, 1, start))
	}
	// A browser's two-segment ClientHello a moment later.
	hello := tlsRecord(clientHelloMsg("real.example", []string{"h2"}, 1500))
	cl := ap(ipCam, 51000)
	c.after(time.Second).add(tcpFrame(t, macCam, macRouter, cl, ap(ipWeb, 443), "S", 1, 0, nil))
	c.add(tcpFrame(t, macCam, macRouter, cl, ap(ipWeb, 443), "A", 2, 1, hello[:1400]))
	c.add(tcpFrame(t, macCam, macRouter, cl, ap(ipWeb, 443), "A", 2+1400, 1, hello[1400:]))
	// A start completed only after streamMaxAge is abandoned.
	late := ap(ipCam, 51001)
	c.add(tcpFrame(t, macCam, macRouter, late, ap(ipWeb, 443), "S", 1, 0, nil))
	c.add(tcpFrame(t, macCam, macRouter, late, ap(ipWeb, 443), "A", 2, 1, hello[:1400]))
	c.after(streamMaxAge + time.Second).add(tcpFrame(t, macCam, macRouter, late, ap(ipWeb, 443), "A", 2+1400, 1, hello[1400:]))
	evs, s := feed(t, staticConfig(), c)
	var snis []string
	for _, e := range evs {
		if e.Type == event.TLSHello {
			snis = append(snis, e.Fields.(*event.TLSHelloFields).SNI)
		}
	}
	if len(snis) != 1 || snis[0] != "real.example" {
		t.Errorf("tls_hello SNIs %v, want only real.example", snis)
	}
	if s.openStreams() > maxAppStreams || s.Stats().StreamsAbandoned < 88 {
		t.Errorf("open %d, abandoned %d", s.openStreams(), s.Stats().StreamsAbandoned)
	}
}

func TestTCPFastOpenHello(t *testing.T) {
	cl, sv := ap(ipCam, 51000), ap(ipWeb, 443)
	hello := tlsRecord(clientHelloMsg("tfo.example", nil, 1500))
	c := newCapture(t).
		add(tcpFrame(t, macCam, macRouter, cl, sv, "S", 1000, 0, hello[:1200])).
		add(tcpFrame(t, macCam, macRouter, cl, sv, "A", 1001+1200, 1, hello[1200:]))
	evs, _ := feed(t, staticConfig(), c)
	if h := flowEvent(t, evs, event.TLSHello, sv, 51000).Fields.(*event.TLSHelloFields); h.SNI != "tfo.example" {
		t.Errorf("got %+v", h)
	}
}

func TestForgedDNSAnswersTeachNothing(t *testing.T) {
	bad := ip("203.0.113.77")
	forged := dnsMsg(5, true, 0, "update.example.com", dnsTypeA, []rr{rrA("update.example.com", bad, 300)}, nil)
	c := newCapture(t).
		// A "response" sent to port 53 from a client port.
		add(udpFrame(t, macCam, macRouter, ap(ipCam, 40000), ap(ipRemote, 53), forged)).
		// A response from port 53 that answers no query seen.
		add(udpFrame(t, macRouter, macCam, ap(ipRouter, 53), ap(ipCam, 40001), forged))
	c.after(time.Second).add(tcpFrame(t, macCam, macRouter, ap(ipCam, 50000), ap(bad, 443), "S", 1, 0, nil))
	evs, s := feed(t, staticConfig(), c)
	if f := flowEvent(t, evs, event.FlowStart, ap(bad, 443), 50000).Fields.(*event.FlowStartFields); f.NameSource != event.NameNone {
		t.Errorf("forged answer named the flow: %+v", f)
	}
	if n := countType(evs, event.DNSAnswer); n != 1 {
		t.Errorf("%d dns_answer events, want 1 (the unsolicited one is still reported)", n)
	}
	if st := s.Stats(); st.DNSStray != 1 || st.DNSUnsolicited != 1 {
		t.Errorf("stray %d unsolicited %d", st.DNSStray, st.DNSUnsolicited)
	}
}

func TestNonSYNScanDetectedAfterGrace(t *testing.T) {
	cfg := staticConfig()
	cfg.ScanDistinctPorts = 20
	finScan := func(c *capture, base uint16) {
		for p := range 30 {
			c.add(tcpFrame(t, macRouter, macCam, ap(ipRemote, 61000), ap(ipCam, base+uint16(p)), "F", 1, 0, nil))
			c.after(time.Millisecond)
		}
	}
	// Right after start, a burst of mid-stream flows is expected (flows
	// that predate the sensor) and is not a scan.
	c := newCapture(t)
	finScan(c, 1)
	// After the grace period (the TCP idle timeout), the same is a FIN scan.
	c.after(cfg.IdleTimeoutTCP + time.Minute)
	finScan(c, 1001)
	evs, _ := feed(t, cfg, c)
	var scans []event.Event
	for _, e := range evs {
		if e.Type == event.ScanSuspected {
			scans = append(scans, e)
		}
	}
	if len(scans) != 1 || scans[0].TS.Sub(fixtureStart) < cfg.IdleTimeoutTCP {
		t.Fatalf("scan_suspected events: %+v", scans)
	}
	checkDir(t, scans[0], event.Ingress, macCam.String())
}

func TestLearnedStateExpires(t *testing.T) {
	c := newCapture(t)
	body := raBody(60, macRouter, prefixLAN6)
	binary.BigEndian.PutUint32(body[len(body)-32+4:], 120) // valid lifetime 120 s
	c.add(raFrame(t, macRouter, ip6RouterLL, 255, body))
	tick := func(d time.Duration) {
		c.after(d).add(udpFrame(t, macPhone, macRouter, ap(ip6Phone, 40000), ap(ip6Web, 443), nil))
	}
	tick(30 * time.Second)
	evs, s := feed(t, testConfig(), c)
	if !s.gw.isGateway(mac(macRouter)) || !s.internal.Contains(ip6Phone) {
		t.Fatal("RA not learned")
	}
	checkDir(t, evs[len(evs)-1], event.Egress, macPhone.String())

	tick(45 * time.Second) // 75 s: router lifetime (60 s) is over
	_, s = feed(t, testConfig(), c)
	if s.gw.known() {
		t.Error("gateway outlived its router lifetime")
	}
	if !s.internal.Contains(ip6Phone) {
		t.Error("prefix expired before its valid lifetime")
	}
	tick(60 * time.Second) // 135 s: valid lifetime (120 s) is over
	_, s = feed(t, testConfig(), c)
	if len(s.internal.LearnedPrefixes()) != 0 {
		t.Error("prefix outlived its valid lifetime")
	}

	// A router advertisement with lifetime 0 withdraws the gateway, and a
	// prefix with valid lifetime 0 is withdrawn too.
	c = newCapture(t).add(raFrame(t, macRouter, ip6RouterLL, 255, raBody(1800, macRouter, prefixLAN6)))
	gone := raBody(0, macRouter, prefixLAN6)
	binary.BigEndian.PutUint32(gone[len(gone)-32+4:], 0)
	c.after(time.Second).add(raFrame(t, macRouter, ip6RouterLL, 255, gone))
	_, s = feed(t, testConfig(), c)
	if s.gw.known() || len(s.internal.LearnedPrefixes()) != 0 {
		t.Error("withdrawal by lifetime 0 ignored")
	}

	// A gateway learned from DHCP and ARP is refreshed by the router's ARP.
	c = newCapture(t).add(
		udpFrame(t, macRouter, macBcast, ap(ipRouter, 67), ap(ipBcast4, 68), dhcpMsg(2, 1, macCam, netipAddr{}, ipCam, opt(53, 5), optIP(3, ipRouter))),
		arpFrame(t, macRouter, macBcast, 1, ipRouter, ipCam, nil))
	c.after(20 * time.Hour).add(arpFrame(t, macRouter, macBcast, 1, ipRouter, ipLaptop, nil))
	c.after(20 * time.Hour).add(arpFrame(t, macLaptop, macBcast, 1, ipLaptop, ipRouter, nil))
	_, s = feed(t, testConfig(), c)
	if !s.gw.isGateway(mac(macRouter)) {
		t.Error("router's ARP did not refresh the gateway")
	}
}
