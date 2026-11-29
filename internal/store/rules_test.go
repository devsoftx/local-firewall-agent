package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRuleChangesAreVersionedAndAudited(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	add := RuleChange{ID: "R-0001", Body: "id: R-0001\n", Author: "seed", Origin: OriginSeed, SeedVersion: 1,
		Audit: &AuditEntry{Actor: "system", Action: "rule.seed_added", Target: "R-0001", Detail: map[string]any{"seed_version": 1}}}
	if err := s.ApplyRuleChanges(ctx, []RuleChange{add}, t0); err != nil {
		t.Fatal(err)
	}
	edit := RuleChange{ID: "R-0001", Body: "id: R-0001\nenabled: false\n", Author: "owner", Origin: OriginSeed, SeedVersion: 1, Edited: true,
		Audit: &AuditEntry{Actor: "owner", Action: "rule.updated", Target: "R-0001"}}
	held := RuleChange{ID: "R-0001", Origin: OriginSeed, NewerSeed: 2, Audit: &AuditEntry{Actor: "system", Action: "rule.seed_held", Target: "R-0001"}}
	if err := s.ApplyRuleChanges(ctx, []RuleChange{edit, held}, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	rows, err := s.Rules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := RuleRow{ID: "R-0001", Version: 2, Body: edit.Body, Origin: OriginSeed, SeedVersion: 1, Edited: true, NewerSeed: 2, UpdatedAt: t0.Add(time.Hour)}
	if len(rows) != 1 || rows[0] != want {
		t.Fatalf("rows = %+v\nwant %+v", rows, want)
	}
	vs, err := s.RuleVersions(ctx, "R-0001")
	if err != nil || len(vs) != 2 || vs[0].Body != add.Body || vs[0].Author != "seed" || vs[1].Version != 2 || vs[1].Author != "owner" {
		t.Fatalf("versions = %+v, %v", vs, err)
	}
	log, err := s.AuditLog(ctx)
	if err != nil || len(log) != 3 {
		t.Fatalf("audit = %+v, %v", log, err)
	}
	if log[0].Action != "rule.seed_added" || fmt.Sprint(log[0].Detail["version"]) != "1" || fmt.Sprint(log[0].Detail["seed_version"]) != "1" ||
		!log[0].TS.Equal(t0) || log[1].Actor != "owner" || fmt.Sprint(log[1].Detail["version"]) != "2" || log[2].Action != "rule.seed_held" {
		t.Errorf("audit = %+v", log)
	}
}

// TestRuleChangesAreAtomic: one failing change leaves the store as it
// was, audit log included (SPEC section 8: rejected whole).
func TestRuleChangesAreAtomic(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	good := RuleChange{ID: "R-1", Body: "x", Author: "owner", Origin: OriginOwner, Audit: &AuditEntry{Actor: "owner", Action: "rule.added", Target: "R-1"}}
	bad := RuleChange{ID: "R-2", Origin: OriginOwner, NewerSeed: 1} // metadata update of a rule that does not exist
	err := s.ApplyRuleChanges(ctx, []RuleChange{good, bad}, t0)
	if err == nil || !strings.Contains(err.Error(), "no such rule") {
		t.Fatalf("err = %v", err)
	}
	rows, _ := s.Rules(ctx)
	log, _ := s.AuditLog(ctx)
	vs, _ := s.RuleVersions(ctx, "R-1")
	if len(rows) != 0 || len(log) != 0 || len(vs) != 0 {
		t.Errorf("a failed change left rows %v, audit %v, versions %v", rows, log, vs)
	}
}

func TestEventsAndVerdicts(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	for i := range 3 {
		e := EventRow{ID: fmt.Sprintf("E%d", i), TS: t0.Add(time.Duration(i) * time.Hour), Type: "flow_start", Direction: "egress",
			DeviceMAC: "02:00:00:00:00:0a", Data: []byte(`{"id":"E` + fmt.Sprint(i) + `"}`)}
		if !s.SaveTier1(e, VerdictRow{Tier: 1, Verdict: "escalate", Severity: "high", RuleID: "R-0101", RuleVersion: 3, TS: e.TS}) {
			t.Fatal("bulk write dropped")
		}
	}
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	evs, err := s.Events(ctx, t0, t0.Add(24*time.Hour))
	if err != nil || len(evs) != 3 {
		t.Fatalf("events = %+v, %v", evs, err)
	}
	e := evs[1]
	if e.ID != "E1" || string(e.Data) != `{"id":"E1"}` || len(e.Verdicts) != 1 || e.Verdicts[0] !=
		(VerdictRow{EventID: "E1", Tier: 1, Verdict: "escalate", Severity: "high", RuleID: "R-0101", RuleVersion: 3, TS: t0.Add(time.Hour)}) {
		t.Errorf("event = %+v", e)
	}
	n, err := s.PruneEvents(ctx, t0.Add(90*time.Minute))
	if err != nil || n != 2 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	evs, _ = s.Events(ctx, t0, t0.Add(24*time.Hour))
	if len(evs) != 1 || evs[0].ID != "E2" {
		t.Errorf("after pruning: %+v", evs)
	}
	var verdicts int
	if err := s.read.QueryRow(`SELECT COUNT(*) FROM verdicts`).Scan(&verdicts); err != nil || verdicts != 1 {
		t.Errorf("%d verdicts left (%v); pruned events must take theirs", verdicts, err)
	}
}
