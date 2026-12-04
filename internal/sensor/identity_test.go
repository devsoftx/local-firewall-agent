package sensor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// TestNoSerialNumbersInEvents: the identity scenario puts "PRIVATE" where
// devices announce serial numbers, MAC addresses and account data. None of
// it may leave the sensor (SPEC sections 6 and 17, M9).
func TestNoSerialNumbersInEvents(t *testing.T) {
	for _, f := range fixtures {
		if f.name != "identity" {
			continue
		}
		pcap, err := os.ReadFile(f.pcapPath())
		if err != nil {
			t.Fatal(err)
		}
		if n := bytes.Count(pcap, []byte("PRIVATE")); n < 10 {
			t.Fatalf("the scenario holds only %d private values", n)
		}
		evs, _ := replayFixture(t, f)
		if b := encodeEvents(t, evs); bytes.Contains(b, []byte("PRIVATE")) {
			t.Errorf("private data in the events:\n%s", b)
		}
		return
	}
	t.Fatal("no identity fixture")
}

func TestSplitInstance(t *testing.T) {
	for _, tc := range []struct{ name, instance, service string }{
		{`Kitchen._googlecast._tcp.local`, "Kitchen", "_googlecast._tcp"},
		{`Kitchen 2\.0._hap._TCP.local`, "Kitchen 2.0", "_hap._tcp"},
		{`a\\b._hap._udp.local`, `a\b`, "_hap._udp"},
		{`iPhone\194\160de\194\160Marie._companion-link._tcp.local`, "iPhone de Marie", "_companion-link._tcp"},
		{`a\\194\\160._hap._udp.local`, `a\194\160`, "_hap._udp"},                   // a backslash of its own
		{`Fake\._airplay\._tcp._hap._tcp.local`, "Fake._airplay._tcp", "_hap._tcp"}, // one label
		{`_googlecast._tcp.local`, "", ""},
		{`Kitchen-Speaker.local`, "", ""},
		{`x._printer._sub._http._tcp.local`, "", ""},
		{`x`, "", ""}, {``, "", ""}, {`x\`, "", ""}, {`x.`, "", ""},
	} {
		in, svc, ok := splitInstance(tc.name)
		if !ok {
			in, svc = "", ""
		}
		if in != tc.instance || svc != tc.service {
			t.Errorf("%s: got %q %q", tc.name, in, svc)
		}
	}
}

// TestAnnouncedIsBounded: a message cannot announce more identities than
// the cap, nor pool one service's text records with another's.
func TestAnnouncedIsBounded(t *testing.T) {
	var rrs []rr
	for i := range 60 {
		rrs = append(rrs, rrTXT(fmt.Sprintf("d%d._hap._tcp.local", i), fmt.Sprintf("md=M%d", i)))
	}
	info, err := parseMDNS(dnsMsg(0, true, 0, "", 0, rrs, nil), ipCast)
	if err != nil || len(info.announced) != mdnsMaxAnnounced {
		t.Fatalf("%d announced, %v", len(info.announced), err)
	}
	for i, a := range info.announced {
		if a.TXT["md"] != fmt.Sprintf("M%d", i) {
			t.Errorf("%d: %+v", i, a)
		}
	}
}

// TestMDNSQueriesAreNotErrors: a query with many questions is skipped, and a
// broken answer still counts as an error.
func TestMDNSQueriesAreNotErrors(t *testing.T) {
	q := []byte{0, 0, 0, 0, 0, 19, 0, 0, 0, 0, 0, 0}
	for range 19 {
		q = append(q, 4, '_', 'h', 'a', 'p', 0, 0, dnsTypePTR, 0, 1)
	}
	if _, err := parseMDNS(q, ipCast); err != errNoMDNS {
		t.Errorf("a query: %v", err)
	}
	q[2] = 0x84
	if _, err := parseMDNS(q, ipCast); err == nil || err == errNoMDNS {
		t.Errorf("an answer with 19 questions: %v", err)
	}
	if _, err := parseMDNS(nil, ipCast); err == nil || err == errNoMDNS {
		t.Errorf("an empty message: %v", err)
	}
}

// TestAnnouncementsForOthers: what a device announces for another one (a
// sleeping Mac, a bulb behind a Thread border router) is not its own.
func TestAnnouncementsForOthers(t *testing.T) {
	airplay := func(name, model, host string) []rr {
		n := name + "._airplay._tcp.local"
		return []rr{rrPTR("_airplay._tcp.local", n), rrSRV(n, 7000, host), rrTXT(n, "model="+model)}
	}
	parse := func(rrs ...rr) mdnsInfo {
		t.Helper()
		info, err := parseMDNS(dnsMsg(0, true, 0, "", 0, rrs, nil), ipCast)
		if err != nil && err != errNoMDNS {
			t.Fatal(err)
		}
		return info
	}
	mac := append(airplay("Mac", "Mac14,2", "mac.local"), rrA("Mac.local", ipLaptop, 120))
	own := append(airplay("Den", "AppleTV6,2", "den.local"), rrA("Den.local", ipCast, 120))

	if got := parse(mac...); got.hostname != "" || len(got.services)+len(got.announced) != 0 {
		t.Errorf("an answer for another host: %+v", got)
	}
	for _, rrs := range [][]rr{append(slices.Clone(mac), own...), append(slices.Clone(own), mac...)} {
		if got := parse(rrs...); got.hostname != "Den.local" || len(got.announced) != 1 || got.announced[0].TXT["model"] != "AppleTV6,2" {
			t.Errorf("both in one message: %+v", got)
		}
	}
	// A bulb behind a border router has only IPv6 addresses, whatever the
	// message itself travels over.
	bulb := []rr{rrPTR("_hap._udp.local", "Bulb._hap._udp.local"), rrSRV("Bulb._hap._udp.local", 5683, "bulb.local"), rrTXT("Bulb._hap._udp.local", "md=A19"), rrA("bulb.local", ip6Phone, 120)}
	if got := parse(append(bulb, rrA("Den.local", ipCast, 120))...); len(got.announced)+len(got.services) != 0 || got.hostname != "Den.local" {
		t.Errorf("a bulb behind the sender: %+v", got)
	}
	// _device-info has no SRV record to tie it to a host: beside another
	// host's addresses it may be that one's.
	info := rrTXT("Mac._device-info._tcp.local", "model=Mac14,2", "osxvers=24")
	if got := parse(info, rrA("Mac.local", ipLaptop, 120), rrA("Den.local", ipCast, 120)); len(got.announced) != 0 {
		t.Errorf("another host's device-info: %+v", got)
	}
	if got := parse(info, rrA("Mac.local", ipCast, 120)); len(got.announced) != 1 {
		t.Errorf("its own device-info: %+v", got)
	}
	// A computer that shares a printer reserves the name _printer with
	// port 0.
	if got := parse(rrSRV("HP @ laptop._printer._tcp.local", 0, "den.local"), rrTXT("HP @ laptop._printer._tcp.local", "")); len(got.announced) != 0 {
		t.Errorf("a placeholder: %+v", got)
	}
	// One of several addresses is enough, and so are none.
	if got := parse(append(own, rrA("den.local", ip6Phone, 120))...); len(got.announced) != 1 {
		t.Errorf("two addresses: %+v", got)
	}
	if got := parse(airplay("Den", "AppleTV6,2", "den.local")...); len(got.announced) != 1 || got.hostname != "den.local" {
		t.Errorf("no addresses: %+v", got)
	}
}

// TestSYNSignature: a device's way of opening connections is one event, not
// one per connection, and only its own.
func TestSYNSignature(t *testing.T) {
	seen := func(cfg Config, build func(*capture)) []string {
		c := newCapture(t)
		build(c)
		evs, _ := feed(t, cfg, c)
		var out []string
		for _, e := range evs {
			if f, ok := e.Fields.(*event.DeviceSeenFields); ok && f.Source == event.SourceTCP {
				out = append(out, e.DeviceMAC+" "+f.Details.TCPSignature)
			}
		}
		return out
	}
	gw := testConfig()
	staticGateway(&gw)
	laptop := macLaptop.String()
	got := seen(gw, func(c *capture) {
		for i := range 50 {
			c.after(time.Second).add(synFrame(t, macLaptop, macRouter, ap(ipLaptop, uint16(50000+i)), ap(ipWeb, 443), 64, synLinux))
		}
		// Another address family and destination: the same signature.
		c.after(time.Second).add(synFrame(t, macLaptop, macCam, ap(ip6Phone, 50000), ap(ip6Phone2, 80), 64, synLinux))
		c.after(time.Second).add(synFrame(t, macLaptop, macRouter, ap(ipLaptop, 40000), ap(ipWeb, 443), 63, synWindows)) // forwarded
		c.after(time.Second).add(synFrame(t, macLaptop, macRouter, ap(ipLaptop, 40001), ap(ipWeb, 443), 64, nil))        // no options
		c.after(time.Second).add(synFrame(t, macRouter, macLaptop, ap(ipWeb, 40000), ap(ipLaptop, 22), 64, synWindows))  // from outside
	})
	if len(got) != 1 || got[0] != laptop+" 64:mss,sok,ts,nop,ws" {
		t.Errorf("got %q", got)
	}
	// Until a gateway is known, a SYN may be one the router forwarded.
	if got := seen(testConfig(), func(c *capture) {
		c.after(time.Second).add(synFrame(t, macLaptop, macRouter, ap(ipLaptop, 50000), ap(ipWeb, 443), 64, synLinux))
	}); len(got) != 0 {
		t.Errorf("without a gateway: %q", got)
	}
}

// BenchmarkSYN: every connection of a known device takes this path.
func BenchmarkSYN(b *testing.B) {
	cfg := testConfig()
	staticGateway(&cfg)
	s := New(cfg, Options{Clock: event.NewManualClock(fixtureStart), IDs: event.NewDeterministicIDs(1)}, func(event.Event) {})
	fr := &frame{}
	if !newDecoder().decode(synFrame(b, macLaptop, macRouter, ap(ipLaptop, 50000), ap(ipWeb, 443), 64, synLinux), fr) {
		b.Fatal("not decoded")
	}
	s.handleSYN(fr)
	b.ReportAllocs()
	for b.Loop() {
		s.handleSYN(fr)
	}
}

// TestOldEventsDecode: events stored before M9 hold text records as one
// list; they still decode, without it.
func TestOldEventsDecode(t *testing.T) {
	old := `{"id":"x","ts":"2026-11-28T12:00:00.000Z","type":"device_seen","direction":"unknown","device_mac":"02:00:00:00:00:0d",` +
		`"fields":{"source":"mdns","details":{"hostname":"h.local","txt":["md=Speaker Mini","fn=Kitchen"]}}}`
	var e event.Event
	if err := json.Unmarshal([]byte(old), &e); err != nil {
		t.Fatal(err)
	}
	if f := e.Fields.(*event.DeviceSeenFields); f.Details.Hostname != "h.local" || f.Details.Announced != nil {
		t.Errorf("%+v", f.Details)
	}
}

// TestLateGateway: until a gateway is known, the sender of an announcement
// may be a router that repeats it, so it gives no identity; afterwards the
// device's own does. An SSDP answer from the Internet never does.
func TestLateGateway(t *testing.T) {
	n := "Den._airplay._tcp.local"
	msg := dnsMsg(0, true, 0, "", 0, []rr{rrPTR("_airplay._tcp.local", n), rrSRV(n, 7000, "annas-iphone.local"), rrTXT(n, "model=AppleTV6,2")}, nil)
	mdns := func(m net.HardwareAddr, src netip.Addr) []byte {
		return udpFrame(t, m, hw("01:00:5e:00:00:fb"), ap(src, 5353), ap(ip("224.0.0.251"), 5353), msg)
	}
	ssdp := func(src netip.Addr) []byte {
		return udpFrame(t, macRouter, macLaptop, ap(src, 1900), ap(ipLaptop, 50000), []byte("HTTP/1.1 200 OK\r\nST: x\r\nSERVER: Roku/9.2.0 UPnP/1.0 Roku/9.2.0\r\n\r\n"))
	}
	c := newCapture(t)
	c.at(0).add(mdns(macRouter, ipRouter), mdns(macCast, ipCast), ssdp(ipRemote))
	// The gateway is learned from a router advertisement.
	c.after(time.Second).add(raFrame(t, macRouter, ip6RouterLL, 255, raBody(1800, macRouter, prefixLAN6)))
	c.after(time.Second).add(mdns(macRouter, ipRouter), mdns(macCast, ipCast), ssdp(ipRemote))
	evs, s := feed(t, testConfig(), c)
	if !s.gw.known() {
		t.Fatal("no gateway was learned")
	}
	var late int
	for _, e := range evs {
		f, ok := e.Fields.(*event.DeviceSeenFields)
		if !ok || f.Source != event.SourceMDNS && f.Source != event.SourceSSDP {
			continue
		}
		if f.Source == event.SourceSSDP {
			t.Errorf("an answer from the Internet: %+v", e)
		}
		if len(f.Details.Announced) > 0 || f.Details.Hostname != "" {
			if e.DeviceMAC != macCast.String() || e.TS.Equal(fixtureStart) {
				t.Errorf("%s at %s: %+v", e.DeviceMAC, e.TS, f.Details)
			}
			late++
		}
	}
	if late != 1 {
		t.Errorf("%d identities, want the device's own, once the gateway is known", late)
	}
}

// longNames is a 1.5 KB message of long names that share their ends through
// compression pointers: the costliest for a parser that compares them.
// rdata follows each record's type and class.
func longNames(rtype byte, rdata []byte, records int) []byte {
	b := []byte{0, 0, 0x84, 0, 0, 0, 0, byte(min(64, records)), 0, 0, 0, byte(max(0, records-64))}
	first := len(b)
	for range 120 {
		b = append(b, 1, 'a')
	}
	b = append(b, 0)
	tail := append([]byte{0, rtype, 0, 1, 0, 0, 0, 1, 0, byte(len(rdata))}, rdata...)
	b = append(b, tail...)
	for i := 1; i < records; i++ {
		at := first + 2*(i%110)
		b = append(b, 0xC0|byte(at>>8), byte(at))
		b = append(b, tail...)
	}
	return b
}

// BenchmarkMDNSLongNames: what one hostile packet costs (invariant I8).
func BenchmarkMDNSLongNames(b *testing.B) {
	for _, bc := range []struct {
		name    string
		rtype   byte
		rdata   []byte
		records int
	}{
		{"TXT", dnsTypeTXT, nil, 104},
		{"SRV", dnsTypeSRV, []byte{0, 0, 0, 0, 0, 80, 0xC0, 12}, 64 - 2},
		{"PTR", dnsTypePTR, []byte{0xC0, 12}, 64 + 25},
	} {
		b.Run(bc.name, func(b *testing.B) {
			msg := longNames(bc.rtype, bc.rdata, bc.records)
			if m, err := parseDNS(msg, false, true); err != nil || len(m.answers)+len(m.extra) != bc.records || len(msg) > 1500 {
				b.Fatalf("%d bytes, %d records, %v", len(msg), len(m.answers)+len(m.extra), err)
			}
			for b.Loop() {
				_, _ = parseMDNS(msg, ipCast)
			}
		})
	}
}
