package sensor

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

func fixtureByName(t *testing.T, name string) fixture {
	t.Helper()
	for _, f := range fixtures {
		if f.name == name {
			return f
		}
	}
	t.Fatalf("no fixture %q", name)
	return fixture{}
}

// flowEvent finds the event of type typ for the flow with this server
// address and client port.
func flowEvent(t *testing.T, evs []event.Event, typ event.Type, server netip.AddrPort, clientPort uint16) event.Event {
	t.Helper()
	for _, e := range evs {
		if e.Type == typ && e.DstIP == server.Addr() && e.DstPort == server.Port() && (clientPort == 0 || e.SrcPort == clientPort) {
			return e
		}
	}
	t.Fatalf("no %s event for %s (client port %d)", typ, server, clientPort)
	return event.Event{}
}

func checkDir(t *testing.T, e event.Event, dir event.Direction, device string) {
	t.Helper()
	if e.Direction != dir || e.DeviceMAC != device {
		t.Errorf("%s %s:%d -> %s:%d: direction %q device %q, want %q device %q",
			e.Type, e.SrcIP, e.SrcPort, e.DstIP, e.DstPort, e.Direction, e.DeviceMAC, dir, device)
	}
}

func TestDirection_IPv4(t *testing.T) {
	evs, st := replayFixture(t, fixtureByName(t, "ipv4_home"))
	cam, laptop := macCam.String(), macLaptop.String()

	// Before the gateway is learned direction is unknown; flow_end is
	// classified again and gets it right.
	checkDir(t, flowEvent(t, evs, event.FlowStart, ap(ipNTP, 123), 40123), event.Unknown, "")
	checkDir(t, flowEvent(t, evs, event.FlowEnd, ap(ipNTP, 123), 40123), event.Egress, cam)

	// To the gateway MAC: egress, even to the router's own address.
	checkDir(t, flowEvent(t, evs, event.FlowStart, ap(ipRouter, 53), 40000), event.Egress, cam)
	checkDir(t, flowEvent(t, evs, event.DNSQuery, ap(ipRouter, 53), 40000), event.Egress, cam)
	checkDir(t, flowEvent(t, evs, event.FlowStart, ap(ipWeb, 443), 51544), event.Egress, cam)
	checkDir(t, flowEvent(t, evs, event.TLSHello, ap(ipWeb, 443), 51544), event.Egress, cam)

	// From the gateway MAC: ingress, device is the destination.
	in := flowEvent(t, evs, event.FlowStart, ap(ipCam, 8080), 40001)
	checkDir(t, in, event.Ingress, cam)
	if in.SrcIP != ipRemote {
		t.Errorf("ingress src: got %s", in.SrcIP)
	}

	// Between two LAN MACs: lateral, device is the initiator, peer_mac the other.
	lat := flowEvent(t, evs, event.FlowStart, ap(ipCam, 554), 50000)
	checkDir(t, lat, event.Lateral, laptop)
	if p := lat.Fields.(*event.FlowStartFields).PeerMAC; p != cam {
		t.Errorf("lateral peer_mac: got %q", p)
	}
	if st.GatewaysLearned != 1 {
		t.Errorf("gateways learned: %d", st.GatewaysLearned)
	}
}

func TestDirection_PublicIPv6(t *testing.T) {
	evs, st := replayFixture(t, fixtureByName(t, "ipv6_public"))
	phone := macPhone.String()
	if !ip6Phone.IsGlobalUnicast() || ip6Phone.IsPrivate() {
		t.Fatal("test address must be a public-style global unicast address")
	}
	checkDir(t, flowEvent(t, evs, event.FlowStart, ap(ip6Web, 443), 50000), event.Unknown, "")
	checkDir(t, flowEvent(t, evs, event.FlowStart, ap(ip6Web, 443), 50001), event.Egress, phone)
	checkDir(t, flowEvent(t, evs, event.FlowEnd, ap(ip6Web, 443), 50001), event.Egress, phone)
	checkDir(t, flowEvent(t, evs, event.DNSQuery, ap(ip6DNS, 53), 40001), event.Egress, phone)
	in := flowEvent(t, evs, event.FlowStart, ap(ip6Phone, 22), 51000)
	checkDir(t, in, event.Ingress, phone)
	if in.SrcIP != ip6Attacker {
		t.Errorf("ingress src: got %s", in.SrcIP)
	}
	checkDir(t, flowEvent(t, evs, event.FlowStart, ap(ip6Web, 443), 40500), event.Egress, phone)
	if st.GatewaysLearned != 1 || st.PrefixesLearned != 1 || st.RAErrors != 1 {
		t.Errorf("RA learning: gateways %d prefixes %d rejected %d, want 1, 1, 1", st.GatewaysLearned, st.PrefixesLearned, st.RAErrors)
	}
}

func TestMidstreamFlaggedAndOriented(t *testing.T) {
	evs, _ := replayFixture(t, fixtureByName(t, "midstream"))
	cam := macCam.String()
	cases := []struct {
		about      string
		server     netip.AddrPort
		clientPort uint16
		client     netip.Addr
		midstream  bool
		dir        event.Direction
	}{
		{"server data first: lower port is the server", ap(ipWeb, 443), 51700, ipCam, true, event.Egress},
		{"equal ports: LAN side is the client", ap(ipRemote, 5000), 5000, ipCam, true, event.Egress},
		{"inbound SSH seen mid-stream", ap(ipCam, 22), 60000, ipRemote, true, event.Ingress},
		{"SYN-ACK without SYN", ap(ipWeb, 443), 51800, ipCam, false, event.Egress},
		{"UDP from outside", ap(ipCam, 40000), 3478, ip("198.51.100.9"), false, event.Ingress},
	}
	for _, c := range cases {
		e := flowEvent(t, evs, event.FlowStart, c.server, c.clientPort)
		f := e.Fields.(*event.FlowStartFields)
		if e.SrcIP != c.client || f.Midstream != c.midstream {
			t.Errorf("%s: client %s midstream %v, want %s %v", c.about, e.SrcIP, f.Midstream, c.client, c.midstream)
		}
		checkDir(t, e, c.dir, cam)
	}
	// The stray ACK after FIN/FIN started nothing; the later SYN did.
	n := 0
	for _, e := range evs {
		if e.Type == event.FlowStart && e.SrcPort == 51900 {
			if e.Fields.(*event.FlowStartFields).Midstream {
				t.Error("packets after close must not start a mid-stream flow")
			}
			n++
		}
	}
	if n != 2 {
		t.Errorf("flow_start for port 51900: got %d, want 2 (session, then new SYN)", n)
	}
}

func TestOwnTrafficExcluded(t *testing.T) {
	f := fixtureByName(t, "ipv4_home")
	evs, st := replayFixture(t, f)
	if st.OwnFrames != 4 {
		t.Errorf("own frames dropped: got %d, want 4", st.OwnFrames)
	}
	encoded := string(encodeEvents(t, evs))
	for _, s := range []string{macPi.String(), ipPi.String(), ipPiDst.String(), "own.example"} {
		if strings.Contains(encoded, s) {
			t.Errorf("own traffic leaked into events: %q", s)
		}
	}
	// Control: without the own-MAC list the same frames do produce events.
	c := newCapture(t)
	f.build(c)
	cfg := f.config()
	cfg.OwnMACs = nil
	evs2, _ := feed(t, cfg, c)
	if !strings.Contains(string(encodeEvents(t, evs2)), ipPi.String()) {
		t.Error("control run should see the Pi's traffic")
	}
}

func TestFlowTableBounded(t *testing.T) {
	const max, flows = 16, 5000
	cfg := testConfig()
	cfg.GatewayMACs = []MAC{mac(macRouter)}
	cfg.FlowMaxEntries = max
	var starts, ends, evictedEnds int
	clock := event.NewManualClock(fixtureStart)
	s := New(cfg, Options{Clock: clock, IDs: event.NewDeterministicIDs(1)}, func(e event.Event) {
		switch e.Type {
		case event.FlowStart:
			starts++
		case event.FlowEnd:
			ends++
			if e.Fields.(*event.FlowEndFields).EndReason == event.EndIdle {
				evictedEnds++
			}
		}
	})
	for i := range flows {
		clock.Set(fixtureStart.Add(time.Duration(i) * time.Millisecond))
		dst := ap(netipAddrFrom4(203, 0, 113, byte(i)), uint16(1000+i))
		s.HandleFrame(udpFrame(t, macCam, macRouter, ap(ipCam, 40000), dst, []byte("x")))
		if n := s.flows.len(); n > max {
			t.Fatalf("flow table holds %d entries, limit %d", n, max)
		}
		if len(s.flows.h) != s.flows.len() {
			t.Fatalf("heap and map disagree: %d vs %d", len(s.flows.h), s.flows.len())
		}
	}
	st := s.Stats()
	if st.FlowsEvicted != flows-max {
		t.Errorf("evictions counted: got %d, want %d", st.FlowsEvicted, flows-max)
	}
	if evictedEnds != flows-max {
		t.Errorf("each evicted flow should end with flow_end: got %d", evictedEnds)
	}
	s.Drain()
	if starts != flows || ends != flows || s.flows.len() != 0 {
		t.Errorf("starts %d ends %d open %d, want %d %d 0", starts, ends, s.flows.len(), flows, flows)
	}
}

// TestEvictionPrefersLeastRecentlyUsed keeps one flow busy while others
// churn: the busy flow survives.
func TestEvictionPrefersLeastRecentlyUsed(t *testing.T) {
	cfg := testConfig()
	cfg.FlowMaxEntries = 4
	c := newCapture(t)
	busy := ap(ipWeb, 443)
	for i := range 50 {
		c.at(time.Duration(i) * time.Second)
		c.add(udpFrame(t, macCam, macRouter, ap(ipCam, 40000), busy, []byte("keep")))
		c.add(udpFrame(t, macCam, macRouter, ap(ipCam, uint16(41000+i)), ap(ipNTP, 123), []byte("churn")))
	}
	evs, _ := feed(t, cfg, c)
	n := 0
	for _, e := range evs {
		if e.DstIP == busy.Addr() {
			n++
		}
	}
	if n != 2 { // one flow_start, one flow_end at drain
		t.Fatalf("busy flow was evicted: %d events for it", n)
	}
}

// TestInvariant_I8 covers the sensor's part of I8: its output queue never
// blocks capture (a full queue drops and counts), and all its state is
// bounded however much traffic arrives.
func TestInvariant_I8(t *testing.T) {
	t.Run("full queue drops and counts", func(t *testing.T) {
		out := make(chan event.Event, 2)
		var st SourceStats
		emit := dropWhenFull(out, &st)
		done := make(chan struct{})
		go func() {
			for range 10 {
				emit(event.Event{Type: event.FlowStart})
			}
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("emit blocked on a full queue")
		}
		if st.EventsQueued != 2 || st.EventsDropped != 8 {
			t.Fatalf("queued %d dropped %d, want 2 and 8", st.EventsQueued, st.EventsDropped)
		}
	})
	t.Run("state stays bounded under a flood", func(t *testing.T) {
		cfg := testConfig()
		cfg.FlowMaxEntries, cfg.NamesMaxEntries = 64, 64
		clock := event.NewManualClock(fixtureStart)
		s := New(cfg, Options{Clock: clock, IDs: event.NewDeterministicIDs(1)}, func(event.Event) {})
		for i := range 6000 {
			clock.Set(fixtureStart.Add(time.Duration(i) * time.Millisecond))
			m := hw("02:10:00:00:00:00")
			m[3], m[4], m[5] = byte(i>>16), byte(i>>8), byte(i)
			src := netipAddrFrom4(192, 0, 2, byte(i))
			if i%2 == 0 {
				src = netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(i >> 8), byte(i)})
			}
			dst := netipAddrFrom4(203, 0, 113, byte(i))
			if src.Is6() {
				dst = ip6Web
			}
			// New MAC, new flow, a DNS answer, an ARP binding, an RA, and mDNS data each time.
			s.HandleFrame(udpFrame(t, m, macRouter, ap(src, uint16(i)), ap(dst, 53),
				dnsMsg(1, true, 0, "n.example", dnsTypeA, []rr{rrA("n.example", netipAddrFrom4(198, 51, 100, byte(i)), 60)}, nil)))
			s.HandleFrame(arpFrame(t, m, macBcast, 1, netipAddrFrom4(192, 0, 2, byte(i)), ipRouter, nil))
			s.HandleFrame(raFrame(t, m, ip("fe80::1"), 255, raBody(1800, m, netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(i >> 8), byte(i)}), 64))))
			group := ip("224.0.0.251")
			if src.Is6() {
				group = ip("ff02::fb")
			}
			s.HandleFrame(udpFrame(t, m, hw("01:00:5e:00:00:fb"), ap(src, 5353), ap(group, 5353),
				dnsMsg(0, true, 0, "", 0, []rr{rrA("h"+string(rune('a'+i%26))+".local", src, 120)}, nil)))
		}
		checks := []struct {
			what     string
			got, max int
		}{
			{"flows", s.flows.len(), cfg.FlowMaxEntries},
			{"names", s.names.m.len(), cfg.NamesMaxEntries},
			{"stations", s.stations.len(), maxStations},
			{"device facts", s.facts.len(), maxFacts},
			{"named MACs", s.named.len(), maxNamed},
			{"scan sources", s.scans.sources.len(), maxScanSources},
			{"gateways", len(s.gw.macs), maxGateways},
			{"arp", s.gw.arp.len(), maxARPEntries},
			{"learned prefixes", len(s.internal.learned), maxLearnedPrefix},
			{"fragments", s.frags.len(), maxFragments},
			{"internal addresses", s.internal.addrs.len(), maxInternalAddrs},
			{"reassembly streams", s.openStreams(), maxAppStreams},
		}
		for _, c := range checks {
			if c.got > c.max {
				t.Errorf("%s: %d entries, limit %d", c.what, c.got, c.max)
			}
		}
	})
}

func TestGatewayLearnedWhicheverComesFirst(t *testing.T) {
	offer := udpFrame(t, macRouter, macBcast, ap(ipRouter, 67), ap(ipBcast4, 68),
		dhcpMsg(2, 1, macCam, netipAddr{}, ipCam, opt(53, 2), optIP(3, ipRouter)))
	arp := arpFrame(t, macRouter, macBcast, 1, ipRouter, ipCam, nil)
	for name, order := range map[string][][]byte{"dhcp then arp": {offer, arp}, "arp then dhcp": {arp, offer}} {
		c := newCapture(t).add(order...)
		_, s := feed(t, testConfig(), c)
		if !s.gw.isGateway(mac(macRouter)) {
			t.Errorf("%s: gateway not learned", name)
		}
	}
	// An ARP from a host that is not the DHCP router teaches nothing.
	c := newCapture(t).add(offer, arpFrame(t, macLaptop, macBcast, 1, ipLaptop, ipCam, nil))
	if _, s := feed(t, testConfig(), c); s.gw.known() {
		t.Error("a non-router ARP made a gateway")
	}
}

func TestConfiguredGatewayDisablesLearning(t *testing.T) {
	cfg := testConfig()
	cfg.GatewayMACs = []MAC{mac(macRouter)}
	rogue := hw("02:00:00:00:00:66")
	c := newCapture(t).
		add(raFrame(t, rogue, ip("fe80::66"), 255, raBody(1800, rogue, netipPrefix("2001:db8:66::/64")))).
		add(raFrame(t, macRouter, ip6RouterLL, 255, raBody(1800, macRouter, prefixLAN6)))
	_, s := feed(t, cfg, c)
	if s.gw.isGateway(mac(rogue)) || len(s.gw.macs) != 1 {
		t.Error("a router advertisement changed configured gateways")
	}
	if s.internal.Contains(ip("2001:db8:66::1")) {
		t.Error("prefix from a non-gateway RA accepted while gateways are configured")
	}
	if !s.internal.Contains(ip6Phone) {
		t.Error("prefix from the configured gateway's RA should be learned")
	}
}

func TestInternalAddresses(t *testing.T) {
	f := fixtureByName(t, "ipv6_public")
	c := newCapture(t)
	f.build(c)
	cfg := f.config()
	internal := NewInternalSet([]netip.Prefix{netipPrefix("10.0.0.0/8"), netipPrefix("fe80::/10")})
	var evs []event.Event
	clock := event.NewManualClock(fixtureStart)
	s := New(cfg, Options{Clock: clock, IDs: event.NewDeterministicIDs(1), Internal: internal}, func(e event.Event) { evs = append(evs, e) })
	for _, p := range c.sorted() {
		clock.Set(p.ts)
		s.HandleFrame(p.data)
	}
	for _, a := range []netip.Addr{ip6Phone, ip6Phone2, ip("2001:db8:1::abcd"), ip("10.1.2.3"), ip6RouterLL} {
		if !internal.Contains(a) {
			t.Errorf("%s should be internal", a)
		}
	}
	for _, a := range []netip.Addr{ip6Web, ip6DNS, ip6Attacker, ip("2001:db8:bad::1")} {
		if internal.Contains(a) {
			t.Errorf("%s should not be internal", a)
		}
	}
	if got := internal.LearnedPrefixes(); len(got) != 1 || got[0] != prefixLAN6 {
		t.Errorf("learned prefixes: %v", got)
	}

	// IPv4: LAN sources become internal once the gateway is known; traffic
	// arriving through the gateway MAC does not.
	_, s4 := feed(t, testConfig(), func() *capture { c := newCapture(t); buildIPv4Home(c); return c }())
	for a, want := range map[netip.Addr]bool{ipCam: true, ipLaptop: true, ipWeb: false, ipNTP: false, ipRemote: false} {
		if got := s4.internal.Contains(a); got != want {
			t.Errorf("IPv4 %s internal: got %v, want %v", a, got, want)
		}
	}
	if added, _ := s4.internal.learnPrefix(netipPrefix("2000::/3"), time.Hour, fixtureStart); added {
		t.Error("an implausibly short RA prefix must not become internal")
	}
}

func TestNameSourcePreference(t *testing.T) {
	evs, _ := replayFixture(t, fixtureByName(t, "ipv4_home"))
	start := flowEvent(t, evs, event.FlowStart, ap(ipWeb, 443), 51544).Fields.(*event.FlowStartFields)
	end := flowEvent(t, evs, event.FlowEnd, ap(ipWeb, 443), 51544).Fields.(*event.FlowEndFields)
	if start.DstName != "www.example.com" || start.NameSource != event.NameDNS {
		t.Errorf("flow_start name: %q from %s, want the DNS question name", start.DstName, start.NameSource)
	}
	if end.DstName != "api.example.com" || end.NameSource != event.NameSNI {
		t.Errorf("flow_end name: %q from %s, want the SNI", end.DstName, end.NameSource)
	}
	none := flowEvent(t, evs, event.FlowStart, ap(ipTelnet, 23), 51600).Fields.(*event.FlowStartFields)
	if none.DstName != "" || none.NameSource != event.NameNone {
		t.Errorf("unnamed flow: %q %s", none.DstName, none.NameSource)
	}
}

func TestNamesExpire(t *testing.T) {
	cfg := testConfig()
	cfg.GatewayMACs = []MAC{mac(macRouter)}
	cfg.NamesMaxAge = time.Minute
	query := udpFrame(t, macCam, macRouter, ap(ipCam, 40000), ap(ipRouter, 53),
		dnsMsg(1, false, 0, "short.example", dnsTypeA, nil, nil))
	answer := udpFrame(t, macRouter, macCam, ap(ipRouter, 53), ap(ipCam, 40000),
		dnsMsg(1, true, 0, "short.example", dnsTypeA, []rr{rrA("short.example", ipWeb, 30)}, nil))
	c := newCapture(t).add(query, answer)
	c.after(30 * time.Second).add(tcpFrame(t, macCam, macRouter, ap(ipCam, 50000), ap(ipWeb, 443), "S", 1, 0, nil))
	c.after(2 * time.Minute).add(tcpFrame(t, macCam, macRouter, ap(ipCam, 50001), ap(ipWeb, 443), "S", 1, 0, nil))
	evs, _ := feed(t, cfg, c)
	if f := flowEvent(t, evs, event.FlowStart, ap(ipWeb, 443), 50000).Fields.(*event.FlowStartFields); f.DstName != "short.example" {
		t.Errorf("fresh name missing: %+v", f)
	}
	if f := flowEvent(t, evs, event.FlowStart, ap(ipWeb, 443), 50001).Fields.(*event.FlowStartFields); f.NameSource != event.NameNone {
		t.Errorf("expired name used: %+v", f)
	}
}

func TestReplayPcapngMatchesPcap(t *testing.T) {
	f := fixtureByName(t, "discovery")
	c := newCapture(t)
	f.build(c)
	var ng bytes.Buffer
	w, err := pcapgo.NewNgWriter(&ng, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range c.sorted() {
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: p.ts, CaptureLength: len(p.data), Length: len(p.data)}, p.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	got := replayBytes(t, f.config(), ng.Bytes())
	want, _ := replayFixture(t, f)
	if !bytes.Equal(encodeEvents(t, got), encodeEvents(t, want)) {
		t.Fatal("pcapng replay differs from pcap replay")
	}
}

func replayBytes(t *testing.T, cfg Config, data []byte) []event.Event {
	t.Helper()
	r := &Replay{Reader: bytes.NewReader(data), Config: cfg, IDs: event.NewDeterministicIDs(1)}
	out := make(chan event.Event, 1<<12)
	if err := r.Run(context.Background(), out); err != nil {
		t.Fatal(err)
	}
	close(out)
	var evs []event.Event
	for e := range out {
		evs = append(evs, e)
	}
	return evs
}

func TestReplayRejectsNonEthernet(t *testing.T) {
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeLinuxSLL); err != nil {
		t.Fatal(err)
	}
	r := &Replay{Reader: &buf, Config: testConfig(), IDs: event.NewDeterministicIDs(1)}
	err := r.Run(context.Background(), make(chan event.Event, 1))
	if err == nil || !strings.Contains(err.Error(), "Ethernet") {
		t.Fatalf("got %v", err)
	}
	if err := (&Replay{Reader: strings.NewReader("not a pcap"), Config: testConfig(), IDs: event.NewDeterministicIDs(1)}).Run(context.Background(), nil); err == nil {
		t.Fatal("garbage should not replay")
	}
}

func TestReplayTimestampRegressionKeepsTimeMonotonic(t *testing.T) {
	c := newCapture(t)
	c.pkts = append(c.pkts,
		capturedPacket{fixtureStart.Add(10 * time.Second), udpFrame(t, macCam, macRouter, ap(ipCam, 40000), ap(ipNTP, 123), nil)},
		capturedPacket{fixtureStart.Add(5 * time.Second), udpFrame(t, macCam, macRouter, ap(ipCam, 40001), ap(ipNTP, 123), nil)})
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	_ = w.WriteFileHeader(65535, layers.LinkTypeEthernet)
	for _, p := range c.pkts { // deliberately unsorted
		_ = w.WritePacket(gopacket.CaptureInfo{Timestamp: p.ts, CaptureLength: len(p.data), Length: len(p.data)}, p.data)
	}
	r := &Replay{Reader: &buf, Config: testConfig(), IDs: event.NewDeterministicIDs(1)}
	out := make(chan event.Event, 64)
	if err := r.Run(context.Background(), out); err != nil {
		t.Fatal(err)
	}
	close(out)
	var last time.Time
	for e := range out {
		if e.TS.Before(last) {
			t.Fatalf("event time went backwards: %s after %s", e.TS, last)
		}
		last = e.TS
	}
	if r.Stats().TimestampRegressions != 1 {
		t.Errorf("regressions: %d", r.Stats().TimestampRegressions)
	}
}

func TestReplayStopsOnCancel(t *testing.T) {
	f := fixtureByName(t, "scan")
	data := func() []byte { c := newCapture(t); f.build(c); return c.pcap() }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := &Replay{Reader: bytes.NewReader(data), Config: f.config(), IDs: event.NewDeterministicIDs(1)}
	if err := r.Run(ctx, make(chan event.Event)); err == nil {
		t.Fatal("a cancelled replay should report the context error")
	}
}

func TestTLSReassemblyGapGivesUp(t *testing.T) {
	cfg := testConfig()
	cfg.GatewayMACs = []MAC{mac(macRouter)}
	hello := tlsRecord(clientHelloMsg("gap.example", nil, 1500))
	cl, sv := ap(ipCam, 50000), ap(ipWeb, 443)
	c := newCapture(t).
		add(tcpFrame(t, macCam, macRouter, cl, sv, "S", 10, 0, nil)).
		add(tcpFrame(t, macCam, macRouter, cl, sv, "A", 11, 1, hello[:1000])).
		add(tcpFrame(t, macCam, macRouter, cl, sv, "A", 11+1100, 1, hello[1100:]))
	evs, s := feed(t, cfg, c)
	for _, e := range evs {
		if e.Type == event.TLSHello {
			t.Fatal("a hello with a gap must not be reported")
		}
	}
	if st := s.Stats(); st.TLSIncomplete != 1 || s.openStreams() != 0 {
		t.Errorf("incomplete %d, open streams %d", st.TLSIncomplete, s.openStreams())
	}
}

func TestEventsMarshal(t *testing.T) {
	for _, f := range fixtures {
		evs, _ := replayFixture(t, f)
		for _, e := range evs {
			b, err := json.Marshal(e)
			if err != nil {
				t.Fatalf("%s: %v", f.name, err)
			}
			var back event.Event
			if err := json.Unmarshal(b, &back); err != nil {
				t.Fatalf("%s: %v in %s", f.name, err, b)
			}
		}
	}
}
