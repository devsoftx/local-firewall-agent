package sensor

import (
	"bytes"
	"encoding/json"
	"fmt"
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
