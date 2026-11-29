package rules

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), store.FileName), store.Options{BatchWait: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func newManager(st *store.Store, seeds []Rule) *Manager {
	return NewManager(st, seeds, event.NewManualClock(t0), nil)
}

func rows(t *testing.T, st *store.Store) map[string]store.RuleRow {
	t.Helper()
	rs, err := st.Rules(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]store.RuleRow{}
	for _, r := range rs {
		out[r.ID] = r
	}
	return out
}

func audit(t *testing.T, st *store.Store) []store.AuditEntry {
	t.Helper()
	a, err := st.AuditLog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func actions(log []store.AuditEntry) []string {
	var out []string
	for _, a := range log {
		out = append(out, a.Action+" "+a.Target)
	}
	return out
}

// reseed returns the seeds with one changed: f edits it, and its
// seed_version is bumped.
func reseed(seeds []Rule, id string, f func(*Rule)) []Rule {
	out := slices.Clone(seeds)
	for i := range out {
		if out[i].ID == id {
			f(&out[i])
			out[i].SeedVersion++
		}
	}
	return out
}

func TestSeedsFillAnEmptyStore(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	seeds := seedRules(t)
	rs, err := newManager(st, seeds).Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := rows(t, st)
	if len(got) != len(seeds) || rs.Len() != len(seeds) {
		t.Fatalf("%d rows, %d rules running; want %d", len(got), rs.Len(), len(seeds))
	}
	for _, s := range seeds {
		r := got[s.ID]
		body, _ := s.Body()
		if r.Version != 1 || r.Origin != store.OriginSeed || r.SeedVersion != s.SeedVersion || r.Edited || r.Body != body {
			t.Errorf("%s stored as %+v", s.ID, r)
		}
	}
	for _, r := range rs.Rules() {
		if r.Version != 1 {
			t.Errorf("%s runs as version %d, want the stored 1", r.ID, r.Version)
		}
	}
	log := audit(t, st)
	if len(log) != len(seeds) || log[0].Action != ActionSeedAdded || log[0].Actor != SystemActor {
		t.Fatalf("audit = %v", actions(log))
	}
	// A restart changes nothing.
	if _, err := newManager(st, seeds).Start(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(audit(t, st)); n != len(seeds) {
		t.Errorf("restart added %d audit entries", n-len(seeds))
	}
}

// TestSeedUpgrade follows SPEC section 8: on upgrade, a seed rule the
// owner never edited is updated to the shipped version, an edited one
// keeps the owner's version (and records that a newer seed exists), and
// new seed rules are added. Every change is audit-logged.
func TestSeedUpgrade(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	v1 := seedRules(t)
	m := newManager(st, v1)
	if _, err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	// The owner raises R-0100's severity.
	edited := ruleByID(t, v1, "R-0100")
	edited.Severity = alert.High
	edited.SeedVersion = 0
	if _, err := m.Put(ctx, "owner", edited); err != nil {
		t.Fatal(err)
	}
	ownerBody, _ := edited.Body()

	// The next release changes R-0101 and R-0100, and adds R-0120.
	v2 := reseed(v1, "R-0101", func(r *Rule) { r.Name = "Outbound Telnet or SSH from an IoT device (v2)" })
	v2 = reseed(v2, "R-0100", func(r *Rule) { r.Name = "R-0100, shipped v2" })
	extra := parse(t, "- id: R-0120\n  name: new seed\n  seed_version: 1\n  priority: 270\n  when: { event: tls_hello, device.class: iot }\n  verdict: escalate\n  severity: low\n")
	v2 = append(v2, extra...)
	before := len(audit(t, st))
	rs, err := newManager(st, v2).Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := rows(t, st)
	if r := got["R-0101"]; r.Version != 2 || r.SeedVersion != 2 || !strings.Contains(r.Body, "(v2)") || r.Edited {
		t.Errorf("unedited R-0101 = %+v, want the shipped v2", r)
	}
	if r := got["R-0100"]; r.Body != ownerBody || !r.Edited || r.SeedVersion != 1 || r.NewerSeed != 2 || r.Version != 2 {
		t.Errorf("edited R-0100 = %+v, want the owner's version, newer_seed 2", r)
	}
	if r := got["R-0120"]; r.Version != 1 || r.Origin != store.OriginSeed {
		t.Errorf("new seed R-0120 = %+v", r)
	}
	if r := got["R-0001"]; r.Version != 1 {
		t.Errorf("unchanged R-0001 moved to version %d", r.Version)
	}
	if rs.Len() != len(v2) {
		t.Errorf("%d rules running, want %d", rs.Len(), len(v2))
	}
	log := audit(t, st)[before:]
	want := []string{ActionSeedHeld + " R-0100", ActionSeedUpdated + " R-0101", ActionSeedAdded + " R-0120"}
	if a := actions(log); !slices.Equal(a, want) {
		t.Errorf("upgrade audit = %v, want %v", a, want)
	}
	if d := log[1].Detail; d["from_seed_version"] != float64(1) || d["seed_version"] != float64(2) || d["version"] != float64(2) {
		t.Errorf("seed_updated detail = %v", d)
	}

	// Starting again, or with the older seeds, changes nothing.
	n := len(audit(t, st))
	for _, seeds := range [][]Rule{v2, v1} {
		if _, err := newManager(st, seeds).Start(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(audit(t, st)) != n || rows(t, st)["R-0101"].SeedVersion != 2 {
		t.Error("a repeated or older seed set changed the store")
	}
}

func ruleByID(t *testing.T, rs []Rule, id string) Rule {
	t.Helper()
	for _, r := range rs {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("no rule %s", id)
	return Rule{}
}

// TestInvalidRuleSetRejectedAtomically is an M3 acceptance criterion: a
// change that makes the set invalid is rejected whole. Nothing is stored,
// nothing is audit-logged, and Tier 1 keeps running the previous set.
func TestInvalidRuleSetRejectedAtomically(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	m := newManager(st, seedRules(t))
	rs, err := m.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	en := newEngine(t, rs, Options{})
	m.Attach(en)
	telnet := egress("tel", event.FlowStart, camMAC, iot, "203.0.113.9", 23)
	if r := en.Process(&telnet); r.RuleID != "R-0101" {
		t.Fatalf("before: %s", r.RuleID)
	}
	rowsBefore, auditBefore := rows(t, st), len(audit(t, st))

	// Disabling R-0101 is fine on its own, but this version of it also
	// names a field that does not exist.
	bad := parse(t, "- id: R-0101\n  name: x\n  enabled: false\n  priority: 210\n  when: { event: flow_start, dst_prt: 23 }\n  verdict: escalate\n  severity: high\n")[0]
	if _, err := m.Put(ctx, "owner", bad); err == nil || !strings.Contains(err.Error(), "dst_prt: unknown field") {
		t.Fatalf("err = %v", err)
	}
	if got := rows(t, st); len(got) != len(rowsBefore) || got["R-0101"] != rowsBefore["R-0101"] {
		t.Error("the rejected change reached the store")
	}
	if n := len(audit(t, st)); n != auditBefore {
		t.Error("the rejected change was audit-logged")
	}
	if r := en.Process(&telnet); r.RuleID != "R-0101" || en.Stats().Swaps != 0 {
		t.Errorf("Tier 1 changed sets: %s, %d swaps", r.RuleID, en.Stats().Swaps)
	}

	// A stored set that no longer compiles is refused by Reload too.
	broken := store.RuleChange{ID: "R-0101", Body: "id: R-0101\nname: x\n", Author: "test", Origin: store.OriginSeed, SeedVersion: 1}
	if err := st.ApplyRuleChanges(ctx, []store.RuleChange{broken}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Reload(ctx); err == nil {
		t.Fatal("Reload accepted an invalid stored set")
	}
	if r := en.Process(&telnet); r.RuleID != "R-0101" || en.Stats().Swaps != 0 {
		t.Error("Tier 1 left its set after a failed reload")
	}
}

// TestHotReload: a valid change is stored with a new version and an audit
// entry, and Tier 1 applies it from the next event.
func TestHotReload(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	m := newManager(st, seedRules(t))
	rs, err := m.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	en := newEngine(t, rs, Options{})
	m.Attach(en)
	r := ruleByID(t, seedRules(t), "R-0101")
	r.Enabled, r.SeedVersion = false, 0
	got, err := m.Put(ctx, "owner", r)
	if err != nil {
		t.Fatal(err)
	}
	if got.Len() != rs.Len()-1 {
		t.Errorf("%d enabled rules after disabling one of %d", got.Len(), rs.Len())
	}
	telnet := egress("tel", event.FlowStart, camMAC, iot, "203.0.113.9", 23)
	if res := en.Process(&telnet); res.Verdict != Allow {
		t.Errorf("after disabling R-0101: %+v", res)
	}
	row := rows(t, st)["R-0101"]
	if row.Version != 2 || !row.Edited || row.Origin != store.OriginSeed || row.SeedVersion != 1 {
		t.Errorf("row = %+v", row)
	}
	last := audit(t, st)[len(audit(t, st))-1]
	if last.Action != ActionUpdated || last.Actor != "owner" || last.Target != "R-0101" || last.Detail["from_version"] != float64(1) {
		t.Errorf("audit = %+v", last)
	}

	// The same body again is not a new version.
	if _, err := m.Put(ctx, "owner", r); err != nil {
		t.Fatal(err)
	}
	if v := rows(t, st)["R-0101"].Version; v != 2 {
		t.Errorf("an unchanged body made version %d", v)
	}

	// An owner rule: added, versioned from 1, origin owner.
	own := parse(t, "- id: U-0001\n  name: camera talks to the NAS\n  priority: 150\n  when: { device.class: iot, dst_ip: 192.0.2.20 }\n  verdict: allow\n")[0]
	if _, err := m.Put(ctx, "owner", own); err != nil {
		t.Fatal(err)
	}
	if row := rows(t, st)["U-0001"]; row.Origin != store.OriginOwner || row.Version != 1 || row.Edited {
		t.Errorf("owner rule = %+v", row)
	}
	// Seeds with seed_version and actors are checked.
	if _, err := m.Put(ctx, "owner", ruleByID(t, seedRules(t), "R-0001")); err == nil {
		t.Error("Put accepted a rule with seed_version")
	}
	if _, err := m.Put(ctx, "", own); err == nil {
		t.Error("Put accepted an empty actor")
	}
}

// TestStartFallsBackToSeeds: if the stored set does not compile, Tier 1
// still runs (the shipped seeds), and says why.
func TestStartFallsBackToSeeds(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	seeds := seedRules(t)
	if _, err := newManager(st, seeds).Start(ctx); err != nil {
		t.Fatal(err)
	}
	broken := store.RuleChange{ID: "U-0009", Body: "id: U-0009\nname: from an older binary\npriority: 150\nwhen: {retired_field: 1}\nverdict: allow\n",
		Author: "owner", Origin: store.OriginOwner}
	if err := st.ApplyRuleChanges(ctx, []store.RuleChange{broken}, t0); err != nil {
		t.Fatal(err)
	}
	rs, err := newManager(st, seeds).Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rs.Len() != len(seeds) {
		t.Errorf("%d rules running, want the %d seeds", rs.Len(), len(seeds))
	}
	if w := rs.Warnings(); len(w) == 0 || !strings.Contains(w[0], "stored rule set is invalid") || !strings.Contains(w[0], "retired_field") {
		t.Errorf("warnings = %q", w)
	}
	if _, ok := rows(t, st)["U-0009"]; !ok {
		t.Error("the stored rule was removed; it should stay for the owner to fix")
	}

	// The owner can fix it: another change is refused while it is broken,
	// replacing it works.
	m := newManager(st, seeds)
	en := newEngine(t, rs, Options{})
	m.Attach(en)
	other := parse(t, "- id: U-0010\n  name: x\n  priority: 150\n  when: {proto: tcp}\n  verdict: allow\n")[0]
	if _, err := m.Put(ctx, "owner", other); err == nil || !strings.Contains(err.Error(), "retired_field") {
		t.Errorf("a change beside a broken rule: err = %v", err)
	}
	fixed := parse(t, "- id: U-0009\n  name: fixed\n  priority: 150\n  when: {proto: udp}\n  verdict: allow\n")[0]
	got, err := m.Put(ctx, "owner", fixed, other)
	if err != nil {
		t.Fatalf("fixing the broken rule: %v", err)
	}
	if got.Len() != len(seeds)+2 || len(got.Warnings()) != 0 || en.Current() != got {
		// Swap applies on the next event; Current follows once installed.
		e := deviceSeen("e", newMAC, false)
		en.Process(&e)
		if en.Current() != got {
			t.Errorf("Tier 1 did not move to the repaired set (%d rules)", got.Len())
		}
	}
	if row := rows(t, st)["U-0009"]; row.Version != 2 || !strings.Contains(row.Body, "fixed") {
		t.Errorf("U-0009 = %+v", row)
	}
}

// TestRulesRoundTripThroughPut: a rule read back from the running set (as
// the dashboard will) can be changed and put again.
func TestRulesRoundTripThroughPut(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	m := newManager(st, seedRules(t))
	rs, err := m.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r := ruleByID(t, rs.Rules(), "R-0100")
	r.Enabled = false
	if _, err := m.Put(ctx, "owner", r); err != nil {
		t.Fatalf("Put of a rule from Rules(): %v", err)
	}
	if row := rows(t, st)["R-0100"]; row.Version != 2 || row.SeedVersion != 1 || !row.Edited {
		t.Errorf("R-0100 = %+v", row)
	}
}

// TestPutResyncsTier1: when a change reached the store but Tier 1 was not
// swapped (the caller's request ended between the two), putting the same
// rule again brings Tier 1 to the stored set.
func TestPutResyncsTier1(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	m := newManager(st, seedRules(t))
	rs, err := m.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r := ruleByID(t, rs.Rules(), "R-0101")
	r.Enabled = false
	if _, err := m.Put(ctx, "owner", r); err != nil { // stored, but no engine attached yet
		t.Fatal(err)
	}
	en := newEngine(t, rs, Options{}) // still the old set
	m.Attach(en)
	if _, err := m.Put(ctx, "owner", r); err != nil {
		t.Fatal(err)
	}
	telnet := egress("tel", event.FlowStart, camMAC, iot, "203.0.113.9", 23)
	if res := en.Process(&telnet); res.Verdict != Allow {
		t.Errorf("Tier 1 still runs the old R-0101: %+v", res)
	}
	if v := rows(t, st)["R-0101"].Version; v != 2 {
		t.Errorf("version %d, want 2 (the repeat is not a new version)", v)
	}
	// A request cancelled before Put reads the store changes nothing, in the
	// store or in Tier 1. (Once validated, the write itself ignores ctx.)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	r.Enabled = true
	if _, err := m.Put(cancelled, "owner", r); err == nil {
		t.Fatal("Put with a cancelled context succeeded")
	}
	if v := rows(t, st)["R-0101"].Version; v != 2 {
		t.Errorf("after a cancelled Put: version %d, want 2", v)
	}
	if res := en.Process(&telnet); res.Verdict != Allow {
		t.Errorf("a cancelled Put changed Tier 1: %+v", res)
	}
}

func TestCheckSeedsNeedsSeedVersion(t *testing.T) {
	seeds := seedRules(t)
	seeds[0].SeedVersion = 0
	if _, err := CheckSeeds(seeds); err == nil || !strings.Contains(err.Error(), "seed_version of at least 1") {
		t.Errorf("err = %v", err)
	}
}
