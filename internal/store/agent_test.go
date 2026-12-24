package store

import (
	"context"
	"testing"
	"time"
)

func TestAgentResults(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	at := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	ev := EventRow{ID: "01EVENT0000000000000000001", TS: at, Type: "flow_start", Direction: "egress", DeviceMAC: "02:00:00:00:00:01", Data: []byte(`{"id":"01EVENT0000000000000000001"}`)}
	// Tier 1's copy was dropped: the agent's write stores the event too.
	err := s.SaveAgentResults(ctx, []AgentResult{{
		Event: ev, JobID: "job1", TS: at.Add(time.Second), Disposition: DismissedByAgent, Verdict: "benign", Severity: "high",
		Confidence: 0.7, Summary: "Fine.", Evidence: []string{"Vendor update server."}, RecommendedAction: "None.", Model: "m",
		RuleID: "R-0101", RuleVersion: 3,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	se, ok, err := s.Event(ctx, ev.ID)
	if err != nil || !ok || len(se.Verdicts) != 1 || se.Verdicts[0].Tier != 2 || se.Verdicts[0].Verdict != "benign" || se.Verdicts[0].RuleVersion != 3 {
		t.Fatalf("event %+v %v %v", se, ok, err)
	}
	rs, err := s.AgentResults(ctx)
	if err != nil || len(rs) != 1 {
		t.Fatalf("results %v %v", rs, err)
	}
	if r := rs[0]; r.Disposition != DismissedByAgent || r.Evidence[0] != "Vendor update server." || r.RuleID != "R-0101" || r.Confidence != 0.7 {
		t.Errorf("result %+v", r)
	}
	// The fallback stores verdict "unavailable".
	ev2 := ev
	ev2.ID = "01EVENT0000000000000000002"
	if err := s.SaveAgentResults(ctx, []AgentResult{{Event: ev2, JobID: "job2", TS: at, Disposition: Fallback, Severity: "high", Reason: "x"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	se, _, _ = s.Event(ctx, ev2.ID)
	if se.Verdicts[0].Verdict != "unavailable" {
		t.Errorf("fallback verdict %+v", se.Verdicts)
	}
	// Retention removes the results with their events.
	if _, err := s.PruneEvents(ctx, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if rs, _ := s.AgentResults(ctx); len(rs) != 0 {
		t.Errorf("results outlived their events: %v", rs)
	}
}

func TestLLMUsage(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	day := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	for i, u := range []LLMUsage{
		{TS: day.Add(-time.Minute), JobID: "a", Provider: "p", Model: "m", InputTokens: 1000, OutputTokens: 1000, Outcome: "answer"},
		{TS: day.Add(time.Hour), JobID: "b", Provider: "p", Model: "m", InputTokens: 300, OutputTokens: 20, Latency: 1500 * time.Millisecond, ToolCalls: 2, Outcome: "tool_use"},
		{TS: day.Add(2 * time.Hour), JobID: "b", Provider: "p", Model: "m", InputTokens: 400, OutputTokens: 80, Outcome: "answer"},
	} {
		if err := s.SaveLLMUsage(ctx, u); err != nil {
			t.Fatal(i, err)
		}
	}
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	calls, tokens, err := s.LLMUsageTotals(ctx, day, day.Add(24*time.Hour))
	if err != nil || calls != 2 || tokens != 800 {
		t.Errorf("totals %d calls, %d tokens, %v", calls, tokens, err)
	}
	rows, err := s.LLMUsageRows(ctx, day, day.Add(24*time.Hour))
	if err != nil || len(rows) != 2 || rows[0].Latency != 1500*time.Millisecond || rows[0].ToolCalls != 2 {
		t.Errorf("rows %+v %v", rows, err)
	}
	if n, err := s.PruneLLMUsage(ctx, day); err != nil || n != 1 {
		t.Errorf("pruned %d, %v", n, err)
	}
}

func TestProposals(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	at := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	if err := s.SaveProposal(ctx, RuleProposal{TS: at, JobID: "j", EventID: "e", RuleID: "R-9001", Body: "id: R-9001\n"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	ps, err := s.Proposals(ctx)
	if err != nil || len(ps) != 1 || ps[0].Status != "pending" || ps[0].RuleID != "R-9001" || !ps[0].TS.Equal(at) {
		t.Errorf("proposals %+v %v", ps, err)
	}
}

func TestDeviceAndEventReads(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	at := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	mac := "02:00:00:00:00:01"
	if err := s.SaveDevices(ctx, []Device{{MAC: mac, Hostname: "cam", Class: "iot", ClassSource: "auto", FirstSeen: at, LastSeen: at, LearningUntil: at}}, true); err != nil {
		t.Fatal(err)
	}
	if d, ok, err := s.Device(ctx, mac); err != nil || !ok || d.Hostname != "cam" {
		t.Errorf("device %+v %v %v", d, ok, err)
	}
	if _, ok, _ := s.Device(ctx, "02:00:00:00:00:09"); ok {
		t.Error("an unknown device was found")
	}
	ev := func(id string, ts time.Time, mac, dst string) {
		row := EventRow{ID: id, TS: ts, Type: "flow_start", Direction: "egress", DeviceMAC: mac, Data: []byte(`{"dst_ip":"` + dst + `"}`)}
		if !s.SaveTier1(row, VerdictRow{Tier: 1, Verdict: "escalate", Severity: "low", RuleID: "R-1", TS: ts}) {
			t.Fatal("bulk full")
		}
		if err := s.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	ev("e1", at.Add(-2*time.Hour), mac, "203.0.113.1")
	ev("e2", at.Add(-time.Hour), mac, "203.0.113.2")
	ev("e3", at, mac, "203.0.113.3")
	ev("e4", at.Add(10*time.Minute), "02:00:00:00:00:02", "203.0.113.3") // other device, same destination
	ev("e5", at.Add(3*time.Hour), mac, "203.0.113.3")                    // outside the window
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	list, err := s.DeviceEvents(ctx, mac, at.Add(-90*time.Minute), at.Add(time.Millisecond), 10)
	if err != nil || len(list) != 2 || list[0].ID != "e3" || list[1].ID != "e2" || len(list[0].Verdicts) != 1 {
		t.Errorf("device events %+v %v", list, err)
	}
	if list, _ := s.DeviceEvents(ctx, mac, at.Add(-24*time.Hour), at.Add(24*time.Hour), 2); len(list) != 2 {
		t.Errorf("limit not applied: %d", len(list))
	}
	rel, err := s.RelatedEvents(ctx, "e3", time.Hour, 10)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range rel {
		got = append(got, e.ID)
	}
	if len(got) != 2 || got[0] != "e4" || got[1] != "e2" {
		t.Errorf("related %v, want e4 (same destination, 10 min) then e2 (same device, 1 h)", got)
	}
}

// TestRecentReviews: one row per job, newest first, from its first event.
// Jobs without a verdict are a list of their own, so an outage cannot hide
// the reviews; a fallback that never was a job is in neither.
func TestRecentReviews(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	at := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	res := func(ev, job, disposition string) AgentResult {
		r := AgentResult{Event: EventRow{ID: ev, TS: at, Type: "flow_start", Direction: "egress", DeviceMAC: "02:00:00:00:00:01", Data: []byte(`{"id":"` + ev + `"}`)},
			JobID: job, TS: at, Disposition: disposition, Verdict: "benign", Severity: "high", Summary: "From " + ev + ".", Evidence: []string{"x"}, RuleID: "R-0101", RuleVersion: 2}
		if disposition == Fallback {
			r.Verdict, r.Summary, r.Reason = "", "", "timed out"
		}
		return r
	}
	if err := s.SaveAgentResults(ctx, []AgentResult{
		res("E2", "J1", DismissedByAgent), res("E1", "J1", DismissedByAgent), res("E3", "J2", Fallback),
		res("E4", "J3", Alerted), res("E5", "J1", DismissedByAgent), res("E6", "", Fallback),
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := s.RecentReviews(ctx, false, 2)
	if err != nil || len(got) != 2 {
		t.Fatalf("%d reviews, %v: %+v", len(got), err, got)
	}
	if r := got[1]; got[0].JobID != "J3" || r.JobID != "J1" || r.Events != 3 ||
		r.Event.ID != "E1" || r.Summary != "From E1." || string(r.Event.Data) != `{"id":"E1"}` || r.RuleID != "R-0101" || len(r.Evidence) != 1 || !r.TS.Equal(at) {
		t.Errorf("reviews %+v", got)
	}
	if got, err = s.RecentReviews(ctx, true, 10); err != nil || len(got) != 1 || got[0].JobID != "J2" || got[0].Reason != "timed out" {
		t.Errorf("without a verdict: %v, %+v", err, got)
	}
	if got, _ = s.RecentReviews(ctx, false, 1); len(got) != 1 || got[0].JobID != "J3" {
		t.Errorf("the latest one is %+v", got)
	}
}
