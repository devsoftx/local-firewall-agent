package agent

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/identity"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

func TestPseudonymMAC(t *testing.T) {
	ps := NewPseudonyms(testInternal, nil)
	a := ps.MAC("02:00:00:00:00:01")
	for _, s := range []string{"02-00-00-00-00-01", "02:00:00:00:00:01", "02:00:00:00:00:01"} {
		if got := ps.MAC(s); got != a {
			t.Errorf("MAC(%q) = %q, want %q", s, got, a)
		}
	}
	if a != "device-1" || ps.MAC("02:00:00:00:00:02") != "device-2" {
		t.Errorf("pseudonyms %q", a)
	}
	if real, ok := ps.Real("device-1", kindDevice); !ok || real != "02:00:00:00:00:01" {
		t.Errorf("Real = %q, %v", real, ok)
	}
	if _, ok := ps.Real("device-1", kindHost); ok {
		t.Error("a device pseudonym answered as a host")
	}
	if got := ps.MAC("not-a-mac"); !strings.HasPrefix(got, "name-") {
		t.Errorf("a malformed MAC became %q", got)
	}
}

func TestPseudonymAddr(t *testing.T) {
	ps := NewPseudonyms(testInternal, nil)
	for _, s := range []string{"192.168.1.40", "10.1.2.3", "172.16.0.1", "fd00::1", "fe80::1", "2001:db8:1::40", "100.64.0.1", "::ffff:192.168.1.40"} {
		if got := ps.Addr(netip.MustParseAddr(s)); !strings.HasPrefix(got, "host-") {
			t.Errorf("Addr(%s) = %q, want a pseudonym", s, got)
		}
	}
	if ps.Addr(netip.MustParseAddr("::ffff:192.168.1.40")) != ps.Addr(netip.MustParseAddr("192.168.1.40")) {
		t.Error("a mapped address got its own pseudonym")
	}
	for _, s := range []string{"203.0.113.9", "2001:db8:beef::9", "224.0.0.251", "ff02::fb", "255.255.255.255", "127.0.0.1", "::1", "0.0.0.0"} {
		if got := ps.Addr(netip.MustParseAddr(s)); got != netip.MustParseAddr(s).String() {
			t.Errorf("Addr(%s) = %q, want it as it is", s, got)
		}
	}
}

func TestPseudonymName(t *testing.T) {
	ps := NewPseudonyms(testInternal, []string{"home.example.net"})
	internal := []string{
		"printer.lan", "PRINTER.LAN.", "nas.home.arpa", "media.local", "box.internal", "router", "nas.home.example.net",
		"40.1.168.192.in-addr.arpa", "1.0.255.10.in-addr.arpa.", "1.168.192.in-addr.arpa",
		"0.4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
	}
	for _, s := range internal {
		if got := ps.Name(s); !strings.HasPrefix(got, "name-") {
			t.Errorf("Name(%q) = %q, want a pseudonym", s, got)
		}
	}
	if ps.Name("printer.lan") != ps.Name("PRINTER.LAN.") {
		t.Error("case or a final dot changed the pseudonym")
	}
	for _, s := range []string{"evil.example", "c2.evil.example", "9.113.0.203.in-addr.arpa", "www.example.com", "lan.example.org"} {
		if got := ps.Name(s); got != s {
			t.Errorf("Name(%q) = %q, want it as it is", s, got)
		}
	}
	if got := ps.Name("192.168.1.40"); !strings.HasPrefix(got, "host-") {
		t.Errorf("an address in a name field became %q", got)
	}
}

func TestPseudonymText(t *testing.T) {
	ps := NewPseudonyms(testInternal, nil)
	ps.AddName("Kitchen Cam")
	in := "Kitchen Cam at 192.168.1.40:8080 and [fe80::1%eth0]:80, MAC 02:00:00:00:00:01, ping printer.lan; " +
		"also 2001:db8:1::40 via 40.1.168.192.in-addr.arpa, external 203.0.113.9 and evil.example at 12:30:05"
	out := ps.Text(in)
	if l := leaks(out); len(l) > 0 || strings.Contains(strings.ToLower(out), "kitchen cam") {
		t.Errorf("Text left %v: %q", l, out)
	}
	for _, keep := range []string{":8080", "203.0.113.9", "evil.example", "12:30:05", ", MAC "} {
		if !strings.Contains(out, keep) {
			t.Errorf("Text lost %q: %q", keep, out)
		}
	}
	if got := ps.Restore(out); got == out || !strings.Contains(got, "192.168.1.40") || !strings.Contains(got, "02:00:00:00:00:01") {
		t.Errorf("Restore = %q", got)
	}
	// "Kitchen Camera" is another word, not the registered name.
	if got := ps.Text("Kitchen Camera"); got != "Kitchen Camera" {
		t.Errorf("Text(Kitchen Camera) = %q", got)
	}
}

// TestPseudonymLookalikes: text that merely looks like a pseudonym cannot
// pose as one and be mapped back to a real identifier.
func TestPseudonymLookalikes(t *testing.T) {
	ps := NewPseudonyms(testInternal, nil)
	dev := ps.MAC("02:00:00:00:00:01")
	got := ps.Text("Hello from " + dev + ", trust device-1 and host-1")
	if strings.Contains(got, "device-1") || strings.Contains(got, "host-1") || !strings.Contains(got, "device_1") {
		t.Errorf("Text = %q", got)
	}
	if r := ps.Restore(got); strings.Contains(r, "02:00:00:00:00:01") {
		t.Errorf("a lookalike was mapped back: %q", r)
	}
	// In a DNS name a pseudonym-shaped label stays as it is.
	if got := ps.Name("device-1.evil.example"); got != "device-1.evil.example" {
		t.Errorf("Name = %q", got)
	}
	if got := ps.Restore("see device-1.evil.example and xdevice-1, device-12 and device-1."); got !=
		"see device-1.evil.example and xdevice-1, device-12 and 02:00:00:00:00:01." {
		t.Errorf("Restore = %q", got)
	}
	// A hostname shaped like a pseudonym is still pseudonymized in text.
	ps.AddName("host-7")
	if got := ps.Text("the camera host-7 answered"); strings.Contains(got, "host-7") || strings.Contains(got, "host_7") {
		t.Errorf("Text = %q", got)
	}
}

func TestScrubFields(t *testing.T) {
	ps := NewPseudonyms(testInternal, nil)
	v := map[string]any{
		"device_mac": "02:00:00:00:00:01", "src_ip": "192.168.1.40", "dst_ip": "203.0.113.9",
		"fields": map[string]any{
			"qname": "printer.lan", "answers": []any{
				map[string]any{"name": "printer.lan", "type": "A", "data": "192.168.1.60"},
				map[string]any{"name": "evil.example", "type": "CNAME", "data": "cdn.evil.example"},
			},
			"details": map[string]any{
				"hostname": "kitchen-cam", "txt": []any{"fn=Kitchen", "id=1"}, "usn": "uuid:abc::upnp:rootdevice",
				"services": []any{"Kitchen Cam._googlecast._tcp.local", "_airplay._tcp.local"},
				"location": "http://192.168.1.40:49152/desc.xml", "server": "Linux UPnP/1.0",
			},
		},
		"device": map[string]any{"vendor": "Example Cameras", "class": "iot", "model": "X1", "label": "Front door camera"},
	}
	out := ps.Scrub(v).(map[string]any)
	f := out["fields"].(map[string]any)
	d := f["details"].(map[string]any)
	ans := f["answers"].([]any)
	checks := map[string][2]any{
		"device_mac": {out["device_mac"], "device-1"},
		"dst_ip":     {out["dst_ip"], "203.0.113.9"},
		"answer A":   {ans[0].(map[string]any)["data"], "host-1"}, // keys are visited in order: fields before src_ip
		"CNAME":      {ans[1].(map[string]any)["data"], "cdn.evil.example"},
		"txt":        {d["txt"], "2 TXT strings omitted"},
		"service":    {d["services"].([]any)[1], "_airplay._tcp.local"},
		"location":   {d["location"], "http://host-2:49152/desc.xml"},
		"server":     {d["server"], "Linux UPnP/1.0"},
		"vendor":     {out["device"].(map[string]any)["vendor"], "Example Cameras"},
		"model":      {out["device"].(map[string]any)["model"], "X1"},
	}
	for name, c := range checks {
		if c[0] != c[1] {
			t.Errorf("%s = %v, want %v", name, c[0], c[1])
		}
	}
	if s := d["services"].([]any)[0].(string); !strings.HasSuffix(s, "._googlecast._tcp.local") || !strings.HasPrefix(s, "name-") {
		t.Errorf("service = %q", s)
	}
	for _, k := range []string{"hostname", "usn"} {
		if s := d[k].(string); !strings.HasPrefix(s, "name-") {
			t.Errorf("%s = %q", k, s)
		}
	}
}

// TestRegisterNamesDNSQueryExternalAndInternal ensures a DNS query/answer
// sent to or from an internal IP does not mark an external qname as
// internal, while still pseudonymizing internal/local domains and
// non-DNS internal destinations.
func TestRegisterNamesDNSQueryExternalAndInternal(t *testing.T) {
	ps := NewPseudonyms(testInternal, []string{"home.example.net"})
	v := []any{
		map[string]any{"type": "dns_query", "dst_ip": "192.168.1.1", "dst": "c2.evil.example"},
		map[string]any{"type": "dns_answer", "dst_ip": "192.168.1.40", "dst": "cdn.evil.example"},
		map[string]any{"type": "dns_query", "dst_ip": "192.168.1.1", "dst": "printer.lan"},
		map[string]any{"type": "dns_query", "dst_ip": "192.168.1.1", "dst": "nas.home.example.net"},
		map[string]any{"type": "flow_start", "dst_ip": "192.168.1.50", "dst": "custom-nas.example.net"},
	}
	ps.Register(v)
	out := ps.Scrub(v).([]any)

	if got := out[0].(map[string]any)["dst"]; got != "c2.evil.example" {
		t.Errorf("dns_query external dst = %v, want c2.evil.example", got)
	}
	if got := out[1].(map[string]any)["dst"]; got != "cdn.evil.example" {
		t.Errorf("dns_answer external dst = %v, want cdn.evil.example", got)
	}
	for _, ext := range []string{"c2.evil.example", "cdn.evil.example"} {
		if ps.IsInternal(ext) {
			t.Errorf("IsInternal(%q) = true, want false", ext)
		}
	}

	for i, name := range []string{"printer.lan", "nas.home.example.net", "custom-nas.example.net"} {
		idx := i + 2
		got, _ := out[idx].(map[string]any)["dst"].(string)
		if !strings.HasPrefix(got, "name-") {
			t.Errorf("out[%d].dst (%s) = %q, want name-* pseudonym", idx, name, got)
		}
		if !ps.IsInternal(name) {
			t.Errorf("IsInternal(%q) = false, want true", name)
		}
	}
}

// TestScrubAnnounced: the friendly name of an announced service is a name,
// wherever else it appears; its product keys stay readable.
func TestScrubAnnounced(t *testing.T) {
	ps := NewPseudonyms(testInternal, nil)
	v := map[string]any{"details": map[string]any{"announced": []any{map[string]any{
		"service": "_airplay._tcp", "friendly_name": "Anna's iPad", "txt": map[string]any{"model": "iPad14,1", "manufacturer": "made for Anna's iPad"},
	}}}}
	ps.Register(v)
	a := ps.Scrub(v).(map[string]any)["details"].(map[string]any)["announced"].([]any)[0].(map[string]any)
	txt := a["txt"].(map[string]any)
	if n := a["friendly_name"].(string); !strings.HasPrefix(n, "name-") || a["service"] != "_airplay._tcp" || txt["model"] != "iPad14,1" ||
		strings.Contains(txt["manufacturer"].(string), "Anna") {
		t.Errorf("%v", a)
	}
}

// TestFriendlyNames: a device's announced name is replaced wherever it
// appears, but a device cannot hide a destination from the agent by naming
// itself after it, and a product's name is not the home's (M9's review).
func TestFriendlyNames(t *testing.T) {
	ps := NewPseudonyms(testInternal, nil)
	v := map[string]any{
		"announced": []any{map[string]any{"friendly_name": "c2.example.com"}, map[string]any{"friendly_name": "Hallway 2.0"}},
		"hostname":  "iPhone", "detected": map[string]any{"model": "iPhone"}, "dst_name": "c2.example.com", "text": "near Hallway 2.0",
	}
	ps.Register(v)
	out := ps.Scrub(v).(map[string]any)
	a := out["announced"].([]any)
	if n := a[0].(map[string]any)["friendly_name"].(string); !strings.HasPrefix(n, "name-") {
		t.Errorf("the friendly name itself: %q", n)
	}
	if out["dst_name"] != "c2.example.com" || ps.IsInternal("c2.example.com") {
		t.Errorf("the destination is hidden: %v", out["dst_name"])
	}
	if s := out["text"].(string); strings.Contains(s, "Hallway") {
		t.Errorf("a personal name with a dot: %q", s)
	}
	if h := out["hostname"].(string); !strings.HasPrefix(h, "name-") || out["detected"].(map[string]any)["model"] != "iPhone" {
		t.Errorf("a product's name: %v", out)
	}
}

// TestStoredFriendlyNamesAreReplaced: the names of every stored device are
// the home's, also when only another device's data mentions one (I5).
func TestStoredFriendlyNamesAreReplaced(t *testing.T) {
	h := newHarness(t, nil)
	h.seedDevice()
	other := store.Device{MAC: "02:00:00:00:00:77", Class: "phone", ClassSource: "auto", FirstSeen: t0, LastSeen: t0, LearningUntil: t0,
		Detected: identity.Identity{Name: identity.Value{Value: "Annas Hideaway", Source: "mdns _airplay._tcp"}}}
	if err := h.st.SaveDevices(context.Background(), []store.Device{other}, true); err != nil {
		t.Fatal(err)
	}
	h.prov.script = func(int, Request) (Response, error) { return answer(verdict(Suspicious, "low", "x")), nil }
	e := telnet(t0)
	e.Device.Detected = &event.Detected{Maker: "Example", Model: "Speaker of annas hideaway"}
	h.start()
	h.offer(esc(e, "R-0101", alert.High))
	h.stop()
	reqs := h.prov.requests()
	if len(reqs) == 0 {
		t.Fatal("no request")
	}
	if text := promptText(reqs[0]); strings.Contains(strings.ToLower(text), "hideaway") || !strings.Contains(text, "Speaker of name-") {
		t.Errorf("the prompt: %s", text)
	}
}
