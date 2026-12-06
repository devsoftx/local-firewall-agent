package rules

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/event"
)

var update = flag.Bool("update", false, "rewrite testdata/rules golden files")

// seedCases exercises every seed rule with events that should match it
// and near misses that should not. Each ID names the case.
func seedCases() []event.Event {
	cam := func(id string, typ event.Type, dst string, port uint16) event.Event {
		return egress(id, typ, camMAC, iot, dst, port)
	}
	pc := func(id string, typ event.Type, dst string, port uint16) event.Event {
		return egress(id, typ, pcMAC, computer, dst, port)
	}
	newDest := func(e event.Event) event.Event { return withBaseline(e, false, true) }
	tcp23Lateral := flow("r0101-lateral-is-not-egress", event.FlowStart, event.Lateral, camMAC, iot, camIP, pcIP, 50000, 23, "tcp")
	udp23 := cam("r0101-udp-is-not-telnet", event.FlowStart, "203.0.113.9", 23)
	udp23.Proto = "udp"

	return []event.Event{
		// R-0010: destination IP in a C2 or malware set, on flow_start.
		pc("r0010-threatfox-ip", event.FlowStart, "203.0.113.66", 443),
		pc("r0010-feodo-ip", event.FlowStart, "198.51.100.77", 8080),
		pc("r0010-flow-end-is-not-flow-start", event.FlowEnd, "198.51.100.77", 443),
		cam("r0010-wins-over-r0101", event.FlowStart, "198.51.100.77", 23),
		// 203.0.113.66 is also in owner_allow: alert rules run first.
		cam("r0010-wins-over-the-allowlist", event.FlowStart, "203.0.113.66", 443),

		// R-0011: DNS query for a domain in a malware set.
		dnsQuery("r0011-threatfox-domain", pcMAC, computer, "192.0.2.1", "malware.example"),
		dnsQuery("r0011-urlhaus-subdomain", pcMAC, computer, "192.0.2.1", "cdn.payload.example"),
		dnsQuery("r0011-lookalike-is-not-a-subdomain", pcMAC, computer, "192.0.2.1", "notmalware.example"),
		// "::1%x.payload.example" also parses as an IPv6 address with a zone;
		// it is still a name under payload.example.
		dnsQuery("r0011-zoned-address-label", pcMAC, computer, "192.0.2.1", "::1%x.payload.example"),

		// R-0001: a device absent from the store.
		deviceSeen("r0001-new-device", newMAC, true),
		deviceSeen("r0001-known-device", camMAC, false),

		// R-0900: the owner's allowlist stops escalations.
		newDest(withName(cam("r0900-allowlisted-name", event.FlowEnd, "203.0.113.50", 443), "cloud.allowed.example")),
		newDest(cam("r0900-allowlisted-ip", event.FlowEnd, "203.0.113.200", 443)),
		withName(cam("r0900-allowlisted-sni-on-tls", event.TLSHello, "203.0.113.51", 443), "allowed.example"),
		newDest(flow("r0900-lateral-to-allowlisted-nas", event.FlowEnd, event.Lateral, camMAC, iot, camIP, "192.0.2.12", 50000, 445, "tcp")),
		// Inbound to the allowlisted NAS: its address is the destination, but
		// the allowlist covers traffic LAN devices start, so R-0110 escalates.
		flow("r0900-not-for-inbound", event.FlowStart, event.Ingress, newMAC, kevCam, "198.51.100.99", "192.0.2.12", 40000, 443, "tcp"),

		// R-0110: inbound to a device with a KEV match, not midstream.
		ingress("r0110-inbound-to-kev-device", camMAC, kevCam, "203.0.113.80", 8443),
		midstream(ingress("r0110-midstream-is-skipped", camMAC, kevCam, "203.0.113.80", 8443)),
		ingress("r0110-no-kev-match", camMAC, iot, "203.0.113.80", 8443),

		// R-0101: IoT, outbound Telnet or SSH.
		cam("r0101-iot-telnet", event.FlowStart, "203.0.113.9", 23),
		cam("r0101-iot-ssh-2222", event.FlowStart, "203.0.113.9", 2222),
		pc("r0101-computer-ssh-is-fine", event.FlowStart, "203.0.113.9", 22),
		udp23,
		tcp23Lateral,
		egress("r0101-no-device-snapshot", event.FlowStart, camMAC, nil, "203.0.113.9", 23),

		// R-0102: scan from an IoT device.
		scan("r0102-iot-scans-out", event.Egress, camMAC, iot),
		scan("r0102-inbound-scan-of-iot", event.Ingress, camMAC, iot),

		// R-0020: inbound from an abuse-listed IP, not midstream.
		ingress("r0020-abuse-listed-source", pcMAC, computer, "198.51.100.99", 22),
		midstream(ingress("r0020-midstream-is-skipped", pcMAC, computer, "198.51.100.99", 22)),
		pc("r0020-outbound-to-listed-ip", event.FlowStart, "198.51.100.99", 443),

		// R-0104 and R-0100: IoT flow_end outside the baseline.
		withBytesOut(newDest(cam("r0104-large-upload", event.FlowEnd, "203.0.113.70", 443)), 60_000_000),
		withBytesOut(newDest(cam("r0104-exactly-50mib-is-r0100", event.FlowEnd, "203.0.113.70", 443)), 52428800),
		withBytesOut(withBaseline(cam("r0104-while-learning", event.FlowEnd, "203.0.113.70", 443), true, false), 60_000_000),
		newDest(cam("r0100-new-destination", event.FlowEnd, "203.0.113.71", 443)),
		withBaseline(cam("r0100-known-destination", event.FlowEnd, "203.0.113.71", 443), false, false),
		newDest(pc("r0100-computer-is-fine", event.FlowEnd, "203.0.113.71", 443)),
		newDest(cam("r0100-flow-start-is-not-flow-end", event.FlowStart, "203.0.113.71", 443)),

		// R-0103: IoT DNS to a resolver neither configured nor learned.
		withBaseline(dnsQuery("r0103-unexpected-resolver", camMAC, iot, "198.51.100.53", "update.example.org"), false, true),
		withBaseline(dnsQuery("r0103-configured-resolver", camMAC, iot, "192.0.2.1", "update.example.org"), false, true),
		withBaseline(dnsQuery("r0103-learned-resolver", camMAC, iot, "198.51.100.53", "update.example.org"), false, false),

		// No rule: the default verdict.
		cam("default-allow", event.TLSHello, "203.0.113.9", 443),
	}
}

// verdictLine is one golden line: the event in brief and its verdict.
type verdictLine struct {
	ID        string          `json:"id"`
	Type      event.Type      `json:"type"`
	Direction event.Direction `json:"direction"`
	DeviceMAC string          `json:"device_mac,omitempty"`
	Dst       string          `json:"dst,omitempty"`
	Verdict   Verdict         `json:"verdict"`
	Rule      string          `json:"rule_id,omitempty"`
	Severity  alert.Severity  `json:"severity,omitempty"`
}

func dst(e *event.Event) string {
	d := alert.Destination(e)
	if hasPortFields(e) && e.DstIP.IsValid() {
		return netip.AddrPortFrom(e.DstIP, e.DstPort).String() + " " + e.Proto + nameSuffix(d, e)
	}
	return d
}

func hasPortFields(e *event.Event) bool { return e.Proto == "tcp" || e.Proto == "udp" }

func nameSuffix(d string, e *event.Event) string {
	if d != "" && d != e.DstIP.String() {
		return " " + strconv.Quote(d)
	}
	return ""
}

func verdictsJSONL(t *testing.T, en *Engine, evs []event.Event) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for i := range evs {
		r := en.Process(&evs[i])
		if err := enc.Encode(verdictLine{ID: evs[i].ID, Type: evs[i].Type, Direction: evs[i].Direction, DeviceMAC: evs[i].DeviceMAC,
			Dst: dst(&evs[i]), Verdict: r.Verdict, Rule: r.RuleID, Severity: r.Severity}); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("..", "..", "testdata", "rules", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/rules -update)", err)
	}
	if !bytes.Equal(got, want) {
		gl, wl := bytes.Split(got, []byte("\n")), bytes.Split(want, []byte("\n"))
		for i := 0; i < max(len(gl), len(wl)); i++ {
			var g, w []byte
			if i < len(gl) {
				g = gl[i]
			}
			if i < len(wl) {
				w = wl[i]
			}
			if !bytes.Equal(g, w) {
				t.Fatalf("%s differs at line %d:\n got %s\nwant %s", name, i+1, g, w)
			}
		}
	}
}

// TestVerdictsGolden is an M3 acceptance criterion: events in, expected
// verdicts out (SPEC section 16), for the seed rules with fixture
// indicator sets.
func TestVerdictsGolden(t *testing.T) {
	t.Run("seed_cases", func(t *testing.T) {
		en := newEngine(t, seedSet(t), Options{})
		checkGolden(t, "seed_cases.verdicts.jsonl", verdictsJSONL(t, en, seedCases()))
	})
	// The enriched streams M2 produces from the sensor fixtures.
	for _, name := range []string{"ipv4_home", "ipv6_public", "home_devices", "identity", "baseline_week", "quiet_hour", "connections", "traffic"} {
		t.Run(name, func(t *testing.T) {
			evs := readEvents(t, filepath.Join("..", "..", "testdata", "inventory", name+".events.jsonl"))
			en := newEngine(t, seedSet(t), Options{})
			checkGolden(t, name+".verdicts.jsonl", verdictsJSONL(t, en, evs))
		})
	}
}

func readEvents(t testing.TB, path string) []event.Event {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []event.Event
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var e event.Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestSeedCasesCoverEverySeedRule keeps the cases honest: every seed rule
// matches at least one of them.
func TestSeedCasesCoverEverySeedRule(t *testing.T) {
	en := newEngine(t, seedSet(t), Options{})
	hit := map[string]bool{}
	for _, e := range seedCases() {
		hit[en.Process(&e).RuleID] = true
	}
	for _, r := range seedRules(t) {
		if !hit[r.ID] {
			t.Errorf("no case matches %s", r.ID)
		}
	}
}
