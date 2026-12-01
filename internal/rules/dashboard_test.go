package rules

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// TestSetEnabledAndAcceptSeed: turning a rule off is a new version and,
// for a seed rule, the owner's edit; accepting the shipped seed undoes
// the edit. Both are audited.
func TestSetEnabledAndAcceptSeed(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	v1 := seedRules(t)
	m := newManager(st, v1)
	if _, err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetEnabled(ctx, "admin", "R-9999", false); !errors.Is(err, ErrNoRule) {
		t.Errorf("an unknown rule: %v", err)
	}
	rs, err := m.SetEnabled(ctx, "admin", "R-0101", false)
	if err != nil {
		t.Fatal(err)
	}
	if r := ruleByID(t, rs.Rules(), "R-0101"); r.Enabled || r.Version != 2 {
		t.Errorf("R-0101 after turning it off: %+v", r)
	}
	if row := rows(t, st)["R-0101"]; !row.Edited {
		t.Errorf("turning a seed rule off is not an edit: %+v", row)
	}
	if _, err := m.AcceptSeed(ctx, "admin", "R-0100"); err == nil {
		t.Error("an unedited seed was accepted again")
	}

	// A newer release holds R-0101 back; the owner takes it.
	v2 := reseed(v1, "R-0101", func(r *Rule) { r.Name = "R-0101 v2" })
	m2 := newManager(st, v2)
	if _, err := m2.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if row := rows(t, st)["R-0101"]; row.NewerSeed != 2 {
		t.Fatalf("held back: %+v", row)
	}
	rs, err = m2.AcceptSeed(ctx, "admin", "R-0101")
	if err != nil {
		t.Fatal(err)
	}
	row := rows(t, st)["R-0101"]
	if row.Edited || row.NewerSeed != 0 || row.SeedVersion != 2 || !strings.Contains(row.Body, "R-0101 v2") || row.Version != 3 {
		t.Errorf("after accepting the seed: %+v", row)
	}
	if r := ruleByID(t, rs.Rules(), "R-0101"); !r.Enabled {
		t.Errorf("the shipped seed is on: %+v", r)
	}
	log := actions(audit(t, st))
	if !slices.Contains(log, ActionUpdated+" R-0101") || log[len(log)-1] != ActionSeedAccepted+" R-0101" {
		t.Errorf("audit %v", log)
	}
}

// TestDryRun: a change's effect on past events, with nothing stored and
// nothing alerted.
func TestDryRun(t *testing.T) {
	cur := compileSrc(t, rule("R-A", 10, "event: flow_start\ndst_port: 23"))
	next := compileSrc(t, rule("R-A", 10, "event: flow_start\ndst_port: { in: [23, 2323] }"))
	var evs []event.Event
	for i, port := range []uint16{23, 2323, 443, 2323} {
		e := conn(i, camMAC, port)
		e.ID = "dry-" + string(rune('a'+i))
		evs = append(evs, e)
	}
	res := DryRun(cur, next, fixtureSets(t), evs, 1)
	if res.Events != 4 || res.Differ != 2 || len(res.Changed) != 1 || res.Changed[0].Event.ID != "dry-b" ||
		res.Changed[0].Current.Verdict != Allow || res.Changed[0].Proposed.Verdict != Alert {
		t.Fatalf("dry run %+v", res)
	}
	if res.Current[Alert] != 1 || res.Proposed[Alert] != 3 {
		t.Errorf("verdict counts %v %v", res.Current, res.Proposed)
	}
}
