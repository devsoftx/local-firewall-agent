package rules

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// goldenRepeats returns the repeated device_seen events of an hour in which
// five quiet devices say the same over and over, as Tier 1 gets them.
func goldenRepeats(t testing.TB) []event.Event {
	t.Helper()
	var out []event.Event
	for _, e := range readEvents(t, filepath.Join("..", "..", "testdata", "inventory", "quiet_hour.events.jsonl")) {
		if f, ok := e.Fields.(*event.DeviceSeenFields); ok && f.Source == event.SourceFrame && !f.NewDevice {
			out = append(out, e)
		}
	}
	if len(out) < 20 {
		t.Fatalf("%d repeats in quiet_hour, want at least 20", len(out))
	}
	return out
}

// checkRepeats checks that a rule the validator does not warn about neither
// matches nor counts a repeat.
func checkRepeats(t testing.TB, rs *RuleSet, repeats []event.Event, en *env) {
	t.Helper()
	for _, c := range rs.rules {
		if c.repeats {
			continue
		}
		for i := range repeats {
			e := &repeats[i]
			if c.cond(e, en) && (c.rate == nil || newRateTable().counts(c, e)) {
				t.Fatalf("%s matches a repeat, which the validator does not know: %+v", c.rule.Where(), e)
			}
		}
	}
}

// counts reports whether a rate matcher counts e.
func (t *rateTable) counts(c *compiled, e *event.Event) bool {
	t.hit(c, e)
	keys, _ := t.size()
	return keys > 0
}

// TestRepeatIsWhatTheSensorSends keeps the validator's idea of a repeat
// true: every field that it takes as fixed has that value in real ones.
func TestRepeatIsWhatTheSensorSends(t *testing.T) {
	for _, e := range goldenRepeats(t) {
		for path, f := range fieldTable {
			if variesOnRepeat(path) {
				continue
			}
			got, ok := f.get(&e)
			want, wantOK := f.get(&repeat)
			if ok != wantOK || !reflect.DeepEqual(got, want) {
				t.Errorf("%s: %s = %+v (%v), the validator expects %+v (%v)", e.ID, path, got, ok, want, wantOK)
			}
		}
	}
}

// TestValidatorWarnsAboutRepeats: an alert or escalate rule that matches the
// device_seen events a known device keeps causing gets a warning, and stays
// valid (SPEC section 8, DECISIONS.md D-052 and D-116).
func TestValidatorWarnsAboutRepeats(t *testing.T) {
	for _, tc := range []struct {
		name, when string
		want       string // how the rule uses repeats; empty: no warning
	}{
		{"any device_seen", "event: device_seen", "matches"},
		{"source frame", "event: device_seen\nfields.source: frame", "matches"},
		{"source frame among others", "event: device_seen\nfields.source: { in: [arp, frame] }", "matches"},
		{"one device", "event: device_seen\ndevice_mac: 02:00:00:00:00:01", "matches"},
		{"a class of devices", "event: device_seen\ndevice.class: iot", "matches"},
		{"an address", "event: device_seen\nsrc_ip: { cidr: 192.0.2.0/24 }", "matches"},
		{"among other events", "event: { in: [flow_start, device_seen] }\ndevice.class: iot", "matches"},
		{"no event", "device.class: iot", "matches"},
		{"a missing field makes not true", "event: device_seen\nnot: { fields.details.hostname: printer }", "matches"},
		{"one branch of any", "event: device_seen\nany: [ { fields.source: arp }, { not: { device.vendor: Example } } ]", "matches"},
		{"none of other sources", "event: device_seen\nnot: { any: [ { fields.source: arp }, { fields.source: dhcp } ] }", "matches"},
		{"only known devices", "event: device_seen\nfields.new_device: false", "matches"},
		{"not new", "event: device_seen\nnot: { fields.new_device: true }", "matches"},
		{"rate", "event: device_seen\nrate: { count: 20, window: 1h, distinct: device_mac }", "counts"},
		{"rate per address", "event: device_seen\nrate: { count: 5, window: 1h, by: src_ip }", "counts"},

		{"new devices", "event: device_seen\nfields.new_device: true", ""},
		{"new devices, source frame", "event: device_seen\nfields.source: frame\nfields.new_device: true", ""},
		{"rate of new devices", "event: device_seen\nfields.new_device: true\nrate: { count: 20, window: 1h, distinct: device_mac }", ""},
		{"another source", "event: device_seen\nfields.source: dhcp", ""},
		{"not source frame", "event: device_seen\nnot: { fields.source: frame }", ""},
		{"a detail", "event: device_seen\nfields.details.hostname: printer", ""},
		{"a detail's absence, another source", "event: device_seen\nfields.source: dhcp\nnot: { fields.details.hostname: printer }", ""},
		{"no branch of any", "event: device_seen\nany: [ { fields.source: arp }, { fields.new_device: true } ]", ""},
		{"none of some sources", "event: device_seen\nnot: { any: [ { fields.source: arp }, { fields.source: frame } ] }", ""},
		{"another event", "event: flow_start\ndevice.class: iot", ""},
		{"no event, but a direction", "direction: egress\ndevice.class: iot", ""},
		{"no event, but a port", "dst_port: 23", ""},
		{"rate by a field that repeats lack", "device.class: iot\nrate: { count: 30, window: 60s, by: device_mac, distinct: dst_port }", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs := compileSrc(t, rule("R-1", 10, tc.when))
			w := rs.Warnings()
			switch {
			case tc.want == "" && len(w) != 0:
				t.Errorf("warnings = %q, want none", w)
			case tc.want != "" && (len(w) != 1 || !strings.HasPrefix(w[0], "R-1 (test.yaml:1) (alert) "+tc.want+" the device_seen events that repeat")):
				t.Errorf("warnings = %q, want one that says the rule %s repeats", w, tc.want)
			}
			checkRepeats(t, rs, goldenRepeats(t), &env{})
		})
	}
}

// TestRepeatWarningsByVerdict: escalate rules are warned about like alert
// rules. Allowing a repeat is what happens without a rule, and a disabled
// rule does nothing, so neither gets a warning.
func TestRepeatWarningsByVerdict(t *testing.T) {
	src := func(verdict, extra string) string {
		return "- id: R-1\n  name: x\n  priority: 150\n  when: { event: device_seen }\n  verdict: " + verdict + "\n" + extra
	}
	if w := compileSrc(t, src("escalate", "  severity: low\n")).Warnings(); len(w) != 1 || !strings.Contains(w[0], "(escalate) matches the device_seen events") {
		t.Errorf("escalate: warnings = %q", w)
	}
	for name, s := range map[string]string{"allow": src("allow", ""), "disabled": src("alert", "  severity: low\n  enabled: false\n")} {
		if w := compileSrc(t, s).Warnings(); len(w) != 0 {
			t.Errorf("%s: warnings = %q, want none", name, w)
		}
	}
}
