package rules

import (
	"strconv"
	"strings"
	"testing"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// rule wraps conditions in a minimal alert rule.
func rule(id string, priority int, when string) string {
	return "- id: " + id + "\n  name: test rule " + id + "\n  priority: " + itoa(priority) +
		"\n  verdict: alert\n  severity: high\n  when:\n" + indent(when, "    ")
}

func itoa(n int) string { return strconv.Itoa(n) }

func indent(s, pre string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = pre + l
	}
	return strings.Join(lines, "\n") + "\n"
}

func TestParseErrors(t *testing.T) {
	ok := rule("R-1", 10, "event: flow_start")
	for _, tc := range []struct {
		name, src, want string
	}{
		{"unknown key", ok + "  foo: 1\n", `unknown key "foo"`},
		{"no verdict", "- id: R-1\n  name: x\n  priority: 10\n  when: {event: flow_start}\n", "verdict is required"},
		{"bad verdict", strings.Replace(ok, "verdict: alert", "verdict: block", 1), `verdict "block" is not one of`},
		{"alert without severity", strings.Replace(ok, "  severity: high\n", "", 1), "severity must be one of"},
		{"allow with severity", strings.Replace(ok, "verdict: alert", "verdict: allow", 1), "severity applies to alert and escalate rules only"},
		{"priority zero", strings.Replace(ok, "priority: 10", "priority: 0", 1), "priority must be between 1 and 9999"},
		{"priority text", strings.Replace(ok, "priority: 10", "priority: high", 1), "priority must be an integer"},
		{"bad id", strings.Replace(ok, "id: R-1", "id: 'R 1'", 1), "id must be a letter"},
		{"enabled text", ok + "  enabled: yes please\n", "enabled must be true or false"},
		{"key twice", ok + "  priority: 11\n", "priority is given twice"},
		{"bad tag", ok + "  tags: [IoT]\n", `tag "IoT"`},
		{"no when", "- id: R-1\n  name: x\n  priority: 10\n  verdict: alert\n  severity: low\n", "when is required"},
		{"empty when", strings.Replace(ok, "    event: flow_start\n", "    {}\n", 1), "when is required"},
		{"not a list", "id: R-1\n", "expected a list of rules"},
		{"two documents", ok + "---\n" + ok, "more than one YAML document"},
		{"alias", "- &r\n  id: R-1\n- *r\n", "aliases are not allowed"},
		{"not a mapping", "- just text\n", "a rule must be a mapping"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseFile("test.yaml", []byte(tc.src))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestCompileErrors(t *testing.T) {
	for _, tc := range []struct {
		name, when, want string
	}{
		{"unknown field", "dst_prt: 22", "dst_prt: unknown field"},
		{"field not on type", "event: dns_query\nfields.bytes_out: { gt: 1 }", "dns_query events do not carry this field"},
		{"field not on any listed type", "event: { in: [dns_query, device_seen] }\nfields.end_reason: fin", "dns_query and device_seen events do not carry"},
		{"bad event type", "event: flow_begin", `"flow_begin" is not one of`},
		{"enum typo", "device.class: IoT", `"IoT" is not one of iot, computer`},
		{"bad ip", "dst_ip: 300.1.1.1", "not an IP address"},
		{"ip for a network", "dst_ip: 198.51.100.0/24", "use { cidr: ... }"},
		{"bad mac", "device_mac: cam", "not a MAC address"},
		{"cidr on a port", "dst_port: { cidr: 198.51.100.0/24 }", "cidr applies to IP address fields only"},
		{"bad cidr", "dst_ip: { cidr: 198.51.100.0/33 }", "not a network"},
		{"short mapped cidr", "dst_ip: { cidr: '::ffff:0:0/80' }", "IPv4-mapped ones need /96 or longer"},
		{"zoned ip", "dst_ip: 'fe80::1%eth0'", "without a zone"},
		{"gt on text", "proto: { gt: 5 }", "gt applies to number fields only"},
		{"in on bool", "fields.midstream: { in: [true] }", "in does not apply"},
		{"empty in", "dst_port: { in: [] }", "in expects a list of 1 to"},
		{"list without matcher", "dst_port: [22, 23]", "a list needs a matcher"},
		{"unknown matcher", "dst_port: { eq: 22 }", `unknown matcher "eq"`},
		{"negative", "dst_port: -1", "at least 0"},
		{"number as text", `dst_port: "22"`, `"22" is not a whole number`},
		{"bool as text", `fields.midstream: "false"`, "is not true or false"},
		{"unknown set", "dst_ip: { in_set: threatfox_ipp }", `unknown indicator set "threatfox_ipp"`},
		{"set of the wrong kind", "fields.qname: { in_set: feodo_ip }", "set feodo_ip holds IP addresses; this field is a domain name"},
		{"domain set on an address", "dst_ip: { in_set: urlhaus_domain }", "holds domain names"},
		{"in_set on text", "proto: { in_set: owner_allow }", "in_set applies to IP address and domain name fields only"},
		{"null value", "proto: null", "expected a single text"},
		{"condition twice", "dst_port: 22\ndst_port: 23", "dst_port: given twice"},
		{"not with a list", "not: [dst_port: 22]", "not: expects a mapping"},
		{"empty any", "any: []", "any: expects a list of 1 to 32"},
		{"any of values", "any: [22]", "each entry must be a mapping"},
		{"rate inside not", "not: { rate: { count: 5, window: 60s } }", "rate: allowed only at the top level"},
		{"rate count too small", "rate: { count: 1, window: 60s }", "rate.count: must be a whole number from 2 to 1000"},
		{"rate count too large", "rate: { count: 5000, window: 60s }", "rate.count"},
		{"rate window number", "rate: { count: 5, window: 60 }", "rate.window: must be a duration"},
		{"rate window too long", "rate: { count: 5, window: 48h }", "rate.window"},
		{"rate by list", "rate: { count: 5, window: 60s, by: fields.alpn }", "fields.alpn is a list"},
		{"rate by unknown", "rate: { count: 5, window: 60s, by: mac }", "mac: unknown field"},
		{"rate without window", "rate: { count: 5 }", "count and window are required"},
		{"rate unknown key", "rate: { count: 5, window: 60s, per: device_mac }", `unknown key "per"`},
		{"long value", "proto: " + strings.Repeat("x", 300), "longer than 255 bytes"},
		{"too deep", strings.Repeat("not: {", 10) + "proto: tcp" + strings.Repeat("}", 10), "nested more than 8 levels"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs, err := ParseFile("test.yaml", []byte(rule("R-1", 10, tc.when)))
			if err == nil {
				_, err = Compile(rs)
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestErrorsNameFileAndLine checks that messages lead the owner to the
// problem, and that every problem is reported at once.
func TestErrorsNameFileAndLine(t *testing.T) {
	src := rule("R-1", 10, "dst_prt: 22") + rule("R-2", 20, "device.class: IoT")
	_, err := Compile(parse(t, src))
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{"R-1 (test.yaml:7): when: dst_prt: unknown field", "R-2 (test.yaml:14): when: device.class:"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
}

func TestDuplicateIDs(t *testing.T) {
	_, err := Compile(parse(t, rule("R-1", 10, "proto: tcp")+rule("R-1", 20, "proto: udp")))
	if err == nil || !strings.Contains(err.Error(), "id R-1 is already used by R-1 (test.yaml:1)") {
		t.Fatalf("error = %v", err)
	}
}

func evalWith(t *testing.T, rs *RuleSet, e event.Event) Result {
	t.Helper()
	return newEngine(t, rs, Options{}).Process(&e)
}

func TestMatchers(t *testing.T) {
	tel := egress("e", event.FlowStart, camMAC, iot, "203.0.113.9", 23)
	end := withName(withBaseline(egress("e", event.FlowEnd, camMAC, iot, "203.0.113.9", 443), false, true), "Cloud.Example.COM")
	dns := dnsQuery("e", camMAC, iot, "198.51.100.53", "Update.Example.Org")
	hello := withName(flow("e", event.TLSHello, event.Egress, camMAC, iot, camIP, "2001:db8::1", 50000, 443, "tcp"), "api.example.net")
	hello.Fields.(*event.TLSHelloFields).ALPN = []string{"h2", "http/1.1"}
	icmp := flow("e", event.FlowStart, event.Egress, camMAC, iot, camIP, "203.0.113.9", 0, 0, "icmp")
	bare := egress("e", event.FlowStart, camMAC, nil, "203.0.113.9", 23) // no device snapshot
	mapped := egress("e", event.FlowStart, camMAC, iot, "::ffff:203.0.113.9", 23)

	for _, tc := range []struct {
		name string
		when string
		e    event.Event
		want bool
	}{
		{"equal text", "proto: tcp", tel, true},
		{"equal text, other value", "proto: udp", tel, false},
		{"equal number", "dst_port: 23", tel, true},
		{"equal bool", "fields.midstream: false", tel, true},
		{"equal ip", "dst_ip: 203.0.113.9", tel, true},
		{"equal ip, mapped event address", "dst_ip: 203.0.113.9", mapped, true},
		{"equal ip, mapped rule address", "dst_ip: '::ffff:203.0.113.9'", tel, true},
		{"equal mac ignores case", "device_mac: 02:00:00:00:00:0A", tel, true},
		{"equal domain ignores case", "fields.dst_name: cloud.example.com.", end, true},
		{"equal domain folds ASCII only", "fields.dst_name: \u212Aloud.example.com", withName(end, "kloud.example.com"), false},
		{"in_set, a label that parses as a zoned address", "fields.qname: { in_set: urlhaus_domain }", dnsQuery("e", camMAC, iot, "192.0.2.1", "::1%x.payload.example"), true},
		{"in_set, zoned look-alike under a malware domain", "fields.qname: { in_set: threatfox_domain }", dnsQuery("e", camMAC, iot, "192.0.2.1", "fe80::1%c2.malware.example"), true},
		{"in_set, an IP literal SNI", "fields.sni: { in_set: owner_allow }", withName(hello, "203.0.113.200"), true},
		{"cidr, IPv4-mapped prefix", "dst_ip: { cidr: '::ffff:203.0.113.0/120' }", tel, true},
		{"equal enum", "direction: egress", tel, true},
		{"in numbers", "dst_port: { in: [22, 23] }", tel, true},
		{"in numbers, miss", "dst_port: { in: [22, 2323] }", tel, false},
		{"in domains ignores case", "fields.qname: { in: [update.example.org, x.example] }", dns, true},
		{"in addresses", "dst_ip: { in: [192.0.2.1, 203.0.113.9] }", tel, true},
		{"in a list field", "fields.alpn: { in: [h3, h2] }", hello, true},
		{"equal on a list field", "fields.alpn: http/1.1", hello, true},
		{"equal on a list field, miss", "fields.alpn: h3", hello, false},
		{"cidr", "dst_ip: { cidr: 203.0.113.0/24 }", tel, true},
		{"cidr list, IPv6", "dst_ip: { cidr: [192.0.2.0/24, '2001:db8::/32'] }", hello, true},
		{"cidr, miss", "dst_ip: { cidr: 198.51.100.0/24 }", tel, false},
		{"gt", "fields.bytes_out: { gt: 1000 }", end, true},
		{"gt is strict", "fields.bytes_out: { gt: 1200 }", end, false},
		{"range", "fields.bytes_out: { gt: 1000, lt: 2000 }", end, true},
		{"range, outside", "fields.bytes_out: { gt: 1000, lt: 1100 }", end, false},
		{"in_set address", "dst_ip: { in_set: threatfox_ip }", egress("e", event.FlowStart, camMAC, iot, "203.0.113.66", 443), true},
		{"in_set any of several", "dst_ip: { in_set: [threatfox_ip, feodo_ip] }", egress("e", event.FlowStart, camMAC, iot, "198.51.100.77", 443), true},
		{"in_set domain, parent", "fields.qname: { in_set: urlhaus_domain }", dnsQuery("e", camMAC, iot, "192.0.2.1", "a.b.payload.example"), true},
		{"in_set domain, miss", "fields.qname: { in_set: urlhaus_domain }", dns, false},
		{"in_set on an IP destination", "baseline.destination: { in_set: owner_allow }",
			withBaseline(egress("e", event.FlowEnd, camMAC, iot, "203.0.113.200", 443), false, true), true},
		{"not", "not: { proto: udp }", tel, true},
		{"not, matching", "not: { proto: tcp }", tel, false},
		{"any", "any:\n  - dst_port: 22\n  - dst_port: 23", tel, true},
		{"any, none", "any:\n  - dst_port: 22\n  - proto: udp", tel, false},
		{"all conditions", "proto: tcp\ndst_port: 23\ndevice.class: iot", tel, true},
		{"all conditions, one fails", "proto: tcp\ndst_port: 23\ndevice.class: phone", tel, false},
		{"missing device", "device.class: iot", bare, false},
		{"not of missing", "not: { device.class: iot }", bare, true},
		{"missing baseline", "baseline.new_destination: false", tel, false},
		{"no ports for icmp", "dst_port: 0", icmp, false},
		{"ports for tcp", "src_port: 50000", tel, true},
		{"field of another type", "fields.qname: x.example", tel, false},
		{"vendor empty is missing", "device.vendor: ''", tel, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs := compileSrc(t, rule("R-1", 10, tc.when))
			got := evalWith(t, rs, tc.e).Verdict == Alert
			if got != tc.want {
				t.Errorf("matched = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFirstMatchWins(t *testing.T) {
	src := rule("R-B", 20, "proto: tcp") + rule("R-A", 20, "proto: tcp") + rule("R-C", 5, "dst_port: 23") +
		strings.Replace(rule("R-D", 1, "proto: tcp"), "verdict: alert", "verdict: alert\n  enabled: false", 1)
	rs := compileSrc(t, src)
	e := egress("e", event.FlowStart, camMAC, iot, "203.0.113.9", 23)
	if r := evalWith(t, rs, e); r.RuleID != "R-C" {
		t.Errorf("rule = %s, want R-C (lowest priority)", r.RuleID)
	}
	e.DstPort = 80
	if r := evalWith(t, rs, e); r.RuleID != "R-A" {
		t.Errorf("rule = %s, want R-A (same priority, lower ID; R-D is disabled)", r.RuleID)
	}
	e.Proto = "udp"
	if r := evalWith(t, rs, e); r.Verdict != Allow || r.RuleID != "" {
		t.Errorf("no match gave %+v, want the default allow", r)
	}
	ids := []string{}
	for _, r := range rs.Rules() {
		ids = append(ids, r.ID)
	}
	if strings.Join(ids, ",") != "R-D,R-C,R-A,R-B" || rs.Len() != 3 {
		t.Errorf("order = %v, enabled = %d", ids, rs.Len())
	}
}

func TestResultCarriesRule(t *testing.T) {
	src := "- id: R-7\n  name: x\n  priority: 210\n  when: { proto: tcp }\n  verdict: escalate\n  severity: high\n  tags: [iot, botnet]\n"
	r := evalWith(t, compileSrc(t, src), egress("e", event.FlowStart, camMAC, iot, "203.0.113.9", 23))
	if r.Verdict != Escalate || r.RuleID != "R-7" || r.Severity != alert.High || strings.Join(r.Tags, ",") != "iot,botnet" {
		t.Errorf("result = %+v", r)
	}
}

// TestValidatorWarnsAllowBeforeAlert is an M3 acceptance criterion: an
// allow rule that runs before an alert rule is a warning, not an error.
func TestValidatorWarnsAllowBeforeAlert(t *testing.T) {
	allow := func(id string, p int, extra string) string {
		return "- id: " + id + "\n  name: allow " + id + "\n  priority: " + itoa(p) + "\n  when: { proto: tcp }\n  verdict: allow\n" + extra
	}
	esc := "- id: R-E\n  name: esc\n  priority: 3\n  when: { proto: tcp }\n  verdict: escalate\n  severity: low\n"
	rs, err := Compile(parse(t, allow("R-A", 5, "")+rule("R-10", 10, "proto: tcp")+rule("R-11", 11, "proto: udp")+allow("R-Z", 150, "")))
	if err != nil {
		t.Fatalf("a shadowing allow rule made the set invalid: %v", err)
	}
	w := rs.Warnings()
	if len(w) != 1 || !strings.Contains(w[0], "R-A (test.yaml:1) (allow, priority 5) runs before alert rule R-10 (priority 10), R-11 (priority 11)") {
		t.Errorf("warnings = %q", w)
	}
	// It still runs as written: first match wins.
	if r := evalWith(t, rs, egress("e", event.FlowStart, camMAC, iot, "203.0.113.9", 23)); r.RuleID != "R-A" {
		t.Errorf("rule = %s, want R-A", r.RuleID)
	}

	rs = compileSrc(t, esc+rule("R-10", 10, "proto: tcp"))
	if w := rs.Warnings(); len(w) != 1 || !strings.Contains(w[0], "R-E (test.yaml:1) (escalate, priority 3) runs before alert rule R-10") {
		t.Errorf("escalate warnings = %q", w)
	}
	// After the alert rules, or disabled: no warning.
	rs = compileSrc(t, rule("R-10", 10, "proto: tcp")+allow("R-A", 100, "")+allow("R-B", 1, "  enabled: false\n"))
	if w := rs.Warnings(); len(w) != 0 {
		t.Errorf("warnings = %q, want none", w)
	}
}

func TestSeedsAreValidWithoutWarnings(t *testing.T) {
	rs := seedSet(t)
	if w := rs.Warnings(); len(w) != 0 {
		t.Errorf("seed warnings: %q", w)
	}
	want := map[string]struct {
		priority int
		verdict  Verdict
		severity alert.Severity
	}{
		"R-0010": {10, Alert, alert.Critical}, "R-0011": {20, Alert, alert.High}, "R-0001": {50, Alert, alert.Low},
		"R-0900": {100, Allow, ""}, "R-0110": {200, Escalate, alert.High}, "R-0101": {210, Escalate, alert.High},
		"R-0102": {220, Escalate, alert.High}, "R-0020": {230, Escalate, alert.Medium}, "R-0104": {240, Escalate, alert.Medium},
		"R-0100": {250, Escalate, alert.Medium}, "R-0103": {260, Escalate, alert.Low},
	}
	got := rs.Rules()
	if len(got) != len(want) {
		t.Errorf("%d seed rules, want %d (SPEC section 8)", len(got), len(want))
	}
	for _, r := range got {
		w, ok := want[r.ID]
		if !ok {
			t.Errorf("unexpected seed %s", r.ID)
			continue
		}
		if r.Priority != w.priority || r.Verdict != w.verdict || r.Severity != w.severity || !r.Enabled || r.SeedVersion < 1 {
			t.Errorf("%s = priority %d, %s %s, enabled %v, seed_version %d; SPEC section 8 says %d, %s %s",
				r.ID, r.Priority, r.Verdict, r.Severity, r.Enabled, r.SeedVersion, w.priority, w.verdict, w.severity)
		}
	}
}

func TestEmptySetsWarn(t *testing.T) {
	rs := seedSet(t)
	en := NewEngine(rs, Options{Alerts: alert.NewInbox(16)})
	h := strings.Join(en.Health(), "\n")
	for _, want := range []string{"threatfox_ip is empty", "R-0010", "urlhaus_domain is empty", "abuseipdb_blacklist is empty"} {
		if !strings.Contains(h, want) {
			t.Errorf("health lacks %q:\n%s", want, h)
		}
	}
	// owner_allow and dns_resolvers are not feeds: empty is normal.
	if strings.Contains(h, "owner_allow") || strings.Contains(h, "dns_resolvers") {
		t.Errorf("health warns about a set that is not synced:\n%s", h)
	}
	// Sets waiting for the next event count: feed sync loads what is
	// stored before Run, and the log then said that those sets were empty.
	en.SetSets(fixtureSets(t))
	if h := en.Health(); len(h) != 0 {
		t.Errorf("health with every set waiting: %q", h)
	}
	e := deviceSeen("e", newMAC, false)
	en.Process(&e) // installs the sets
	if h := en.Health(); len(h) != 0 {
		t.Errorf("health with every set filled: %q", h)
	}
}

// TestHealthOfWaitingRules: a rule set that waits for the next event is
// already the one Health speaks of, and stays so while it is installed.
func TestHealthOfWaitingRules(t *testing.T) {
	quiet := compileSrc(t, "- { id: L-1, name: a, priority: 1, when: { event: flow_start }, verdict: alert, severity: low }")
	loud := compileSrc(t, "- { id: L-1, name: a, priority: 1, when: { event: flow_end, fields.kind: video }, verdict: allow }")
	if len(quiet.Warnings()) != 0 || len(loud.Warnings()) == 0 {
		t.Fatalf("the test's rules: warnings %q and %q", quiet.Warnings(), loud.Warnings())
	}
	en := NewEngine(quiet, Options{Alerts: alert.NewInbox(16)})
	en.Swap(loud)
	if h := en.Health(); len(h) == 0 {
		t.Error("health does not mention the waiting rules' warning")
	}
	for range 2000 {
		en := NewEngine(quiet, Options{Alerts: alert.NewInbox(16)})
		en.Swap(loud)
		done := make(chan struct{})
		go func() { defer close(done); en.install() }()
		for installed := false; !installed; {
			select {
			case <-done:
				installed = true
			default:
			}
			if len(en.Health()) == 0 {
				t.Fatal("health spoke of the old rules while the new ones were installed")
			}
		}
	}
}

func TestBodyRoundTrip(t *testing.T) {
	for _, r := range seedRules(t) {
		body, err := r.Body()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(body, "seed_version") || strings.Contains(body, "#") {
			t.Errorf("%s body keeps seed_version or a comment:\n%s", r.ID, body)
		}
		back, err := ParseRule("body", []byte(body))
		if err != nil {
			t.Fatalf("%s: %v\n%s", r.ID, err, body)
		}
		again, _ := back.Body()
		if again != body {
			t.Errorf("%s: body changed on a round trip:\n%s\n---\n%s", r.ID, body, again)
		}
	}
}

func TestFieldNames(t *testing.T) {
	names := FieldNames()
	for _, want := range []string{"event", "direction", "dst_port", "fields.bytes_out", "fields.qname", "device.kev", "device.label", "baseline.new_destination"} {
		found := false
		for _, n := range names {
			found = found || n == want
		}
		if !found {
			t.Errorf("field %s is missing (SPEC section 8 names it)", want)
		}
	}
	for _, n := range names {
		f := fieldTable[n]
		if f.kind == kEnum && len(f.enum) == 0 {
			t.Errorf("%s: enum without values", n)
		}
		for _, typ := range f.types {
			if typeBit(typ) == 0 {
				t.Errorf("%s: unknown event type %s", n, typ)
			}
		}
	}
}

// TestParseRuleOneDocument: a stored body or a proposal holds one rule; a
// second YAML document is refused, not ignored.
func TestParseRuleOneDocument(t *testing.T) {
	one := "id: R-9001\nname: x\nenabled: true\npriority: 30\nwhen:\n  event: flow_start\nverdict: alert\nseverity: high\n"
	if _, err := ParseRule("body", []byte(one)); err != nil {
		t.Fatal(err)
	}
	two := one + "---\nid: R-9002\nname: y\nenabled: true\npriority: 100\nwhen:\n  event: flow_start\nverdict: allow\n"
	if _, err := ParseRule("body", []byte(two)); err == nil || !strings.Contains(err.Error(), "more than one YAML document") {
		t.Errorf("error %v", err)
	}
}

// TestDetectedFields: rules can match what a device says about itself, and
// an allow rule that does gets a warning, however deep the condition is
// (SPEC section 7, M9).
func TestDetectedFields(t *testing.T) {
	e := egress("e", event.FlowStart, camMAC, iot, "203.0.113.9", 23)
	dev := *e.Device
	dev.Detected = &event.Detected{Maker: "Example", Model: "EX-1", OS: "Linux", Firmware: "1.0"}
	e.Device = &dev
	src := func(verdict, when string) string {
		out := "- id: R-D\n  name: d\n  priority: 150\n  when: " + when + "\n  verdict: " + verdict + "\n"
		if verdict != "allow" {
			out += "  severity: low\n"
		}
		return out
	}
	all := "{ event: flow_start, device.detected.maker: Example, device.detected.model: EX-1, device.detected.os: Linux, device.detected.firmware: \"1.0\" }"
	rs := compileSrc(t, src("alert", all))
	if r := evalWith(t, rs, e); r.RuleID != "R-D" {
		t.Errorf("no match: %+v", r)
	}
	if w := rs.Warnings(); len(w) != 0 {
		t.Errorf("an alert rule: %q", w)
	}
	plain := e
	plain.Device = &event.DeviceSnapshot{Class: "iot", ClassSource: "auto"}
	if r := evalWith(t, rs, plain); r.RuleID == "R-D" {
		t.Error("matched a device that announced nothing")
	}
	for _, when := range []string{"{ device.detected.maker: Example }", "{ proto: tcp, any: [ { not: { device.detected.maker: Example } } ] }"} {
		w := compileSrc(t, src("allow", when)).Warnings()
		if len(w) != 1 || !strings.Contains(w[0], "device.detected.maker, which the sender writes or shapes itself") {
			t.Errorf("%s: warnings %q", when, w)
		}
	}
}
