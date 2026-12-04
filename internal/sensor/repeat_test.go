package sensor

import (
	"encoding/binary"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// seenFields returns the fields of a device_seen event, or nil.
func seenFields(e event.Event) *event.DeviceSeenFields {
	f, _ := e.Fields.(*event.DeviceSeenFields)
	return f
}

// TestQuietDevicesKeepBeingSeen: devices without flows that only repeat
// themselves for an hour. At every frame, the latest report of its sender,
// and of the address it announced, is less than repeatAfter old.
func TestQuietDevicesKeepBeingSeen(t *testing.T) {
	c := newCapture(t)
	buildQuietHour(c)
	cfg := testConfig()
	staticGateway(&cfg)
	evs, _ := feed(t, cfg, c)

	uses := map[string]netip.Addr{
		macRouter.String(): ipRouter, macCam.String(): ipCam, macCast.String(): ipCast, macTV.String(): ipTV,
		macPhone.String(): {}, // it only asks, so its address is not known
	}
	for _, p := range c.sorted() {
		src := net.HardwareAddr(p.data[6:12]).String()
		var mac, addr time.Time
		for _, e := range evs {
			if e.DeviceMAC != src || e.TS.After(p.ts) {
				continue
			}
			mac = e.TS
			if e.SrcIP == uses[src] {
				addr = e.TS
			}
		}
		if lag := p.ts.Sub(mac); lag >= repeatAfter {
			t.Errorf("%s at %s: last reported %s before", src, p.ts.Sub(fixtureStart), lag)
		}
		if lag := p.ts.Sub(addr); lag >= repeatAfter {
			t.Errorf("%s at %s: its address was last reported %s before", src, p.ts.Sub(fixtureStart), lag)
		}
	}

	// What a device announces is reported once: only "frame" repeats. A
	// rule on source and details then matches each announcement once,
	// whatever it says about the details.
	last := map[string]time.Time{}
	announced := map[string]bool{}
	for _, e := range evs {
		f := seenFields(e)
		if want := uses[e.DeviceMAC]; e.SrcIP != want && !last[e.DeviceMAC].IsZero() {
			t.Errorf("%s by %s names address %q, want %q", e.DeviceMAC, f.Source, e.SrcIP, want)
		}
		if f.Source != event.SourceFrame {
			if k := e.DeviceMAC + " " + string(f.Source); announced[k] {
				t.Errorf("%s reported again at %s", k, e.TS.Sub(fixtureStart))
			} else {
				announced[k] = true
			}
			continue
		}
		if !reflect.DeepEqual(f.Details, event.DeviceDetails{}) {
			t.Errorf("a frame of %s has details %+v", e.DeviceMAC, f.Details)
		}
		if at, ok := last[e.DeviceMAC]; ok && e.TS.Sub(at) < repeatAfter {
			t.Errorf("a frame of %s repeated after %s", e.DeviceMAC, e.TS.Sub(at))
		}
		last[e.DeviceMAC] = e.TS
	}
}

// addressReports counts the events that name each address.
func addressReports(evs []event.Event) map[netip.Addr]int {
	n := map[netip.Addr]int{}
	for _, e := range evs {
		n[e.SrcIP]++
	}
	return n
}

// TestAddressInUseIsReported: an address that a device announced once, and
// then only uses, is reported while it is in use, whether a gateway is
// known or not. Frames from any other address do not give it to the
// sender, which may be a router that is not known as one: the inventory
// keeps a device's addresses, and the agent takes them for internal.
func TestAddressInUseIsReported(t *testing.T) {
	ssdpMAC, ssdpGroup := hw("01:00:5e:7f:ff:fa"), ap(ip("239.255.255.250"), 1900)
	secondRouter := hw("02:00:00:00:00:02")
	c := newCapture(t)
	c.add(udpFrame(t, macTV, ssdpMAC, ap(ipTV, 1900), ssdpGroup, []byte("NOTIFY * HTTP/1.1\r\nNTS: ssdp:alive\r\nNT: upnp:rootdevice\r\n\r\n")))
	c.add(arpFrame(t, secondRouter, macBcast, 1, ipLaptop, ipTV, nil))
	for d := time.Minute; d <= 3*repeatAfter; d += time.Minute {
		c.at(d).add(udpFrame(t, macTV, ssdpMAC, ap(ipTV, 50123), ssdpGroup, []byte("M-SEARCH * HTTP/1.1\r\nMAN: \"ssdp:discover\"\r\n\r\n")))
		c.add(tcpFrame(t, secondRouter, macTV, ap(ipWeb, 443), ap(ipTV, 50000), "A", 1, 1, nil))
		c.add(arpFrame(t, macCam, macBcast, 1, ipZero4, ipCam, nil)) // a probe: no address yet
	}
	for name, gateway := range map[string]func(*Config){"gateway known": staticGateway, "gateway unknown": func(*Config) {}} {
		cfg := testConfig()
		gateway(&cfg)
		evs, _ := feed(t, cfg, c)
		var seen []event.Event
		for _, e := range evs {
			if e.Type == event.DeviceSeen {
				seen = append(seen, e)
			}
		}
		// Without an address: three first frames, three repeats of the router
		// and two of the camera, which came a minute later. Each address with
		// its announcement, and the TV's with three repeats.
		want := map[netip.Addr]int{{}: 3 + 3 + 2, ipTV: 1 + 3, ipLaptop: 1}
		if got := addressReports(seen); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}

// TestAnnouncementCountsAsReport: something new that a device announces is
// a report of it and of its address, so the next repeat is repeatAfter
// later.
func TestAnnouncementCountsAsReport(t *testing.T) {
	notify := func(nt string) []byte {
		return udpFrame(t, macTV, hw("01:00:5e:7f:ff:fa"), ap(ipTV, 1900), ap(ip("239.255.255.250"), 1900),
			[]byte("NOTIFY * HTTP/1.1\r\nNTS: ssdp:alive\r\nNT: "+nt+"\r\n\r\n"))
	}
	c := newCapture(t).add(notify("upnp:rootdevice"))
	for d := time.Minute; d <= 10*time.Minute; d += time.Minute {
		c.at(d)
		if d == 3*time.Minute {
			c.add(notify("urn:schemas-upnp-org:device:MediaRenderer:1"))
		} else {
			c.add(notify("upnp:rootdevice"))
		}
	}
	evs, _ := feed(t, testConfig(), c)
	var got []string
	for _, e := range evs {
		got = append(got, string(seenFields(e).Source)+" "+e.TS.Sub(fixtureStart).String())
	}
	if want := []string{"frame 0s", "ssdp 0s", "ssdp 3m0s", "frame 8m0s"}; !reflect.DeepEqual(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// TestManyAddresses: every address is reported again while it is in use, if
// no more are than are remembered. Of more, as many are as fit.
func TestManyAddresses(t *testing.T) {
	for _, n := range []int{maxAddrs, maxAddrs + 1, 2 * maxAddrs} {
		c := newCapture(t)
		for d := time.Duration(0); d <= time.Hour; d += time.Minute {
			c.at(d)
			for i := range n {
				c.add(arpFrame(t, macLaptop, macBcast, 1, numberedIP(i), ipRouter, nil))
			}
		}
		evs, _ := feed(t, testConfig(), c)
		repeats, addrs := 0, map[netip.Addr]bool{}
		for _, e := range evs {
			if seenFields(e).Source == event.SourceFrame && e.SrcIP.IsValid() {
				repeats++
				addrs[e.SrcIP] = true
			}
		}
		if want := 12 * maxAddrs; repeats != want && n == maxAddrs || repeats > want || repeats < want*3/4 {
			t.Errorf("%d addresses: %d repeats in an hour, want %d", n, repeats, want)
		}
		if len(addrs) < maxAddrs {
			t.Errorf("%d addresses: only %d were reported again", n, len(addrs))
		}
	}
}

// TestRepeatedDHCP: a DHCP client behind an extender never sends a frame of
// its own here, so its messages keep it seen. One that does is reported by
// its frames, not twice.
func TestRepeatedDHCP(t *testing.T) {
	extender := hw("02:00:00:00:00:20")
	request := func(src net.HardwareAddr) []byte {
		return udpFrame(t, src, macBcast, ap(ipZero4, 68), ap(ipBcast4, 67),
			dhcpMsg(1, 7, macLaptop, netip.Addr{}, netip.Addr{}, opt(53, 3), optS(12, "laptop")))
	}
	for _, tc := range []struct {
		name string
		src  net.HardwareAddr
		want []event.DeviceSource
	}{
		{"through an extender", extender, []event.DeviceSource{event.SourceDHCP, event.SourceFrame}},
		{"directly", macLaptop, []event.DeviceSource{event.SourceFrame, event.SourceDHCP, event.SourceFrame}},
	} {
		c := newCapture(t)
		c.at(0).add(request(tc.src)).at(time.Minute).add(request(tc.src)).at(repeatAfter).add(request(tc.src))
		evs, _ := feed(t, testConfig(), c)
		var got []event.DeviceSource
		for _, e := range evs {
			if e.DeviceMAC == macLaptop.String() {
				got = append(got, seenFields(e).Source)
			}
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func numberedMAC(i int) net.HardwareAddr {
	m := hw("02:10:00:00:00:00")
	binary.BigEndian.PutUint32(m[2:], uint32(i))
	return m
}

// numberedIP is in the range for benchmarks (RFC 2544): documentation
// ranges are too small for a flood.
func numberedIP(i int) netip.Addr { return netipAddrFrom4(198, 18, byte(i>>8), byte(i)) }

// dhcpRenewal is a message of the laptop's DHCP client that claims a.
func dhcpRenewal(t *testing.T, a netip.Addr) []byte {
	return udpFrame(t, macLaptop, macBcast, ap(a, 68), ap(ipBcast4, 67),
		dhcpMsg(1, 7, macLaptop, a, netip.Addr{}, opt(53, 3), optS(12, "laptop")))
}

// TestRepeatsUnderFlood: a flood of MACs that the tables cannot hold makes
// the events it made before there were repeats. One that fits adds one for
// each MAC, and for each of at most maxAddrs addresses it announced, every
// repeatAfter (invariant I8).
func TestRepeatsUnderFlood(t *testing.T) {
	const every, rounds = 150 * time.Second, 7 // a quarter of an hour
	// flood sends the same frames every round and counts the events.
	flood := func(n int, frame func(i int) []byte) int {
		frames := make([][]byte, n)
		for i := range frames {
			frames[i] = frame(i)
		}
		events := 0
		clock := event.NewManualClock(fixtureStart)
		cfg := testConfig()
		staticGateway(&cfg)
		s := New(cfg, Options{Clock: clock, IDs: event.NewDeterministicIDs(1)}, func(event.Event) { events++ })
		for r := range rounds {
			clock.Set(fixtureStart.Add(time.Duration(r) * every))
			for _, f := range frames {
				s.HandleFrame(f)
			}
		}
		for _, table := range []*lru[MAC, *station]{s.stations, s.named} {
			for e := table.l.Front(); e != nil; e = e.Next() {
				if n := len(e.Value.(*lruEntry[MAC, *station]).v.addrs); n > maxAddrs {
					t.Fatalf("%d addresses remembered for a MAC, limit %d", n, maxAddrs)
				}
			}
		}
		return events
	}
	// A packet to everyone that announces nothing.
	silent := func(m net.HardwareAddr, a netip.Addr) []byte {
		return udpFrame(t, m, macBcast, ap(a, 9), ap(ipBcast4, 9), nil)
	}
	// An ARP request that the laptop sends in another's name.
	named := func(i int) []byte {
		f := arpFrame(t, numberedMAC(i), macBcast, 1, numberedIP(i), ipRouter, nil)
		copy(f[6:12], macLaptop)
		return f
	}
	const reports = 1 + 3 // the first, and one for each repeatAfter in the quarter of an hour
	for _, tc := range []struct {
		name  string
		n     int
		frame func(int) []byte
		want  int
	}{
		{"as many MACs as fit", maxStations, func(i int) []byte { return silent(numberedMAC(i), numberedIP(i)) }, maxStations * reports},
		{"more MACs than fit", maxStations + 1, func(i int) []byte { return silent(numberedMAC(i), numberedIP(i)) }, (maxStations + 1) * rounds},
		{"as many named MACs as fit", maxNamed, named, maxNamed*reports + reports},
		{"more named MACs than fit", maxNamed + 1, named, (maxNamed+1)*rounds + reports},
		// One MAC with more addresses than are remembered for it.
		{"addresses, silent", maxStations, func(i int) []byte { return silent(macLaptop, numberedIP(i)) }, reports},
		{"addresses by ARP", maxFacts, func(i int) []byte { return arpFrame(t, macLaptop, macBcast, 1, numberedIP(i), ipRouter, nil) }, 1 + maxFacts + 3 + 3*maxAddrs},
		{"addresses by DHCP", maxFacts, func(i int) []byte { return dhcpRenewal(t, numberedIP(i)) }, 1 + reports + 3*maxAddrs},
	} {
		if got := flood(tc.n, tc.frame); got != tc.want {
			t.Errorf("%s: %d events, want %d", tc.name, got, tc.want)
		}
	}
}

// TestNoisyHostDoesNotHideOthers: a host that uses a new address in every
// message pushes out only its own.
func TestNoisyHostDoesNotHideOthers(t *testing.T) {
	c := newCapture(t)
	n := 0
	for d := time.Duration(0); d < 4*repeatAfter; d += time.Second {
		c.at(d)
		if d%(2*time.Minute) == 0 {
			c.add(arpFrame(t, macCam, macBcast, 1, ipCam, ipRouter, nil))
		}
		for range 20 { // more than maxStations, maxNamed or maxFacts in repeatAfter
			c.add(dhcpRenewal(t, numberedIP(n)))
			n++
		}
	}
	cfg := testConfig()
	staticGateway(&cfg)
	evs, _ := feed(t, cfg, c)
	var last time.Time
	reports := 0
	for _, e := range evs {
		if e.DeviceMAC == macCam.String() && e.SrcIP == ipCam {
			if !last.IsZero() && e.TS.Sub(last) > repeatAfter+2*time.Minute {
				t.Errorf("the camera's address was not reported for %s", e.TS.Sub(last))
			}
			last = e.TS
			reports++
		}
	}
	if reports != 4 { // at 0, 6, 12 and 18 minutes
		t.Errorf("the camera's address was reported %d times in 20 minutes, want 4", reports)
	}
}

// BenchmarkKnownDevice: what a frame costs when there is nothing to report,
// which is nearly every frame.
func BenchmarkKnownDevice(b *testing.B) {
	for _, bc := range []struct {
		name  string
		frame []byte
	}{
		{"TCP", tcpFrame(b, macLaptop, macRouter, ap(ipLaptop, 50000), ap(ipWeb, 443), "A", 1, 1, make([]byte, 1000))},
		{"multicast", udpFrame(b, macLaptop, hw("01:00:5e:00:00:fb"), ap(ipLaptop, 5353), ap(ip("224.0.0.251"), 5353),
			dnsMsg(0, false, 0, "_ipp._tcp.local", dnsTypePTR, nil, nil))},
	} {
		b.Run(bc.name, func(b *testing.B) {
			cfg := testConfig()
			staticGateway(&cfg)
			s := New(cfg, Options{Clock: event.NewManualClock(fixtureStart), IDs: event.NewDeterministicIDs(1)}, func(event.Event) {})
			b.ReportAllocs()
			for b.Loop() {
				s.HandleFrame(bc.frame)
			}
		})
	}
}
