package rules

import (
	"io/fs"
	"testing"

	"github.com/devsoftx/local-firewall-agent/deploy"
	"github.com/devsoftx/local-firewall-agent/internal/alert"
)

// FuzzRules feeds arbitrary rule files through the parser and compiler,
// and runs whatever compiles over the seed cases. Nothing may panic, and
// a set that compiles must give each event exactly one verdict.
func FuzzRules(f *testing.F) {
	files, _ := fs.Glob(deploy.SeedRules, deploy.SeedDir+"/*.yaml")
	for _, n := range files {
		b, _ := fs.ReadFile(deploy.SeedRules, n)
		f.Add(b)
	}
	f.Add([]byte(rule("R-1", 10, "rate: { count: 3, window: 60s, distinct: dst_port, by: device_mac }\nnot: { any: [ {proto: udp}, {dst_ip: {cidr: [192.0.2.0/24]}} ] }")))
	f.Add([]byte(rule("R-1", 10, "fields.qname: { in_set: [urlhaus_domain, owner_allow] }\nfields.alpn: h2")))
	f.Add([]byte("- &a {id: R-1}\n- *a\n"))
	f.Add([]byte("- id: R-1\n  when: {a: {b: {c: {d: [1, {e: f}]}}}}\n"))
	sets := fixtureSets(f)
	cases := seedCases()
	f.Add([]byte(rule("R-1", 10, "event: device_seen\nany: [ {not: {fields.source: arp}}, {device.class: iot} ]\nrate: { count: 2, window: 60s, by: device_mac, distinct: src_ip }")))
	repeats := goldenRepeats(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		rules, err := ParseFile("fuzz.yaml", data)
		if err != nil {
			return
		}
		rs, err := Compile(rules)
		if err != nil {
			return
		}
		_ = rs.Warnings()
		checkRepeats(t, rs, repeats, &env{sets: sets})
		_ = rs.EmptySets(sets)
		inbox := alert.NewInbox(8)
		en := NewEngine(rs, Options{Alerts: inbox, Sets: sets})
		for i := range cases {
			e := cases[i]
			r := en.Process(&e)
			switch r.Verdict {
			case Allow, Alert, Escalate:
			default:
				t.Fatalf("verdict %q", r.Verdict)
			}
			if r.Verdict != Allow && r.RuleID == "" {
				t.Fatalf("%s verdict without a rule", r.Verdict)
			}
		}
		for i := range rules {
			if _, err := rules[i].Body(); err != nil {
				t.Fatalf("Body: %v", err)
			}
		}
	})
}
