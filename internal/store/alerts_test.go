package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAlertsRoundTrip(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	at := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	a := AlertRow{
		ID: "01ALERT0000000000000000001", Created: at, Updated: at, First: at, Last: at,
		DeviceMAC: "02:00:00:00:00:01", RuleID: "R-0101", RuleVersion: 2, Destination: "203.0.113.9",
		Severity: "high", Source: SourceTier1, Count: 1, FirstEventID: "e1", LastEventID: "e1",
		Event: []byte(`{"id":"e1"}`), Tags: []string{"iot"},
	}
	if err := s.SaveAlerts(ctx, []AlertRow{a}); err != nil {
		t.Fatal(err)
	}
	// The owner mutes it; the dispatcher's next write leaves the state be.
	if err := s.SetAlertState(ctx, a.ID, AlertMuted, at.Add(30*time.Second), "owner"); err != nil {
		t.Fatal(err)
	}
	b := a
	b.Updated, b.Count, b.Last, b.LastEventID = at.Add(time.Minute), 4, at.Add(time.Minute), "e4"
	b.Severity, b.Source, b.Agent, b.State = "critical", SourceAgent, []byte(`{"verdict":"malicious"}`), AlertOpen
	b.Event, b.FirstEventID = []byte(`{"id":"other"}`), "other" // not changed by a later write
	// A stale write, with an older event and a smaller count, changes
	// neither the latest event nor the count.
	stale := b
	stale.Count, stale.Last, stale.LastEventID, stale.Agent = 2, at.Add(-time.Minute), "e0", nil
	if err := s.SaveAlerts(ctx, []AlertRow{b, stale}); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Alert(ctx, a.ID)
	if err != nil || !ok {
		t.Fatalf("alert %v %v", ok, err)
	}
	if got.Count != 4 || got.LastEventID != "e4" || !got.Last.Equal(at.Add(time.Minute)) || got.Severity != "critical" ||
		got.Source != SourceAgent || string(got.Agent) != `{"verdict":"malicious"}` || got.RuleVersion != 2 ||
		got.State != AlertMuted || string(got.Event) != `{"id":"e1"}` || got.FirstEventID != "e1" || got.Tags[0] != "iot" {
		t.Errorf("alert = %+v", got)
	}
	if _, ok, _ := s.Alert(ctx, "nope"); ok {
		t.Error("found an alert that does not exist")
	}
}

func TestAlertStates(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	at := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	for i, id := range []string{"a1", "a2", "a3"} {
		ts := at.Add(time.Duration(i) * time.Hour)
		if err := s.SaveAlerts(ctx, []AlertRow{{ID: id, Created: ts, Updated: ts, First: ts, Last: ts, RuleID: "R-1", Severity: "low", Source: SourceTier1, Count: 1}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetAlertState(ctx, "a1", AlertMuted, at.Add(time.Minute), "owner"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAlertState(ctx, "a2", AlertClosed, at.Add(time.Minute), "owner"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAlertState(ctx, "a2", AlertOpen, at.Add(2*time.Minute), "owner"); !errors.Is(err, ErrAlertClosed) {
		t.Errorf("reopening a closed alert: %v", err)
	}
	if err := s.SetAlertState(ctx, "zz", AlertOpen, at, "owner"); !errors.Is(err, ErrNoAlert) {
		t.Errorf("unknown alert: %v", err)
	}
	if err := s.SetAlertState(ctx, "a1", "snoozed", at, "owner"); err == nil {
		t.Error("an unknown state was accepted")
	}
	a1, _, _ := s.Alert(ctx, "a1")
	if a1.State != AlertMuted || !a1.StateChanged.Equal(at.Add(time.Minute)) {
		t.Errorf("a1 = %+v", a1)
	}
	open, err := s.Alerts(ctx, AlertFilter{NotState: AlertClosed, Since: at})
	if err != nil || len(open) != 2 || open[0].ID != "a3" || open[1].ID != "a1" {
		t.Fatalf("not closed = %+v %v", open, err)
	}
	if muted, _ := s.Alerts(ctx, AlertFilter{State: AlertMuted}); len(muted) != 1 {
		t.Errorf("muted = %+v", muted)
	}
	if recent, _ := s.Alerts(ctx, AlertFilter{Since: at.Add(90 * time.Minute)}); len(recent) != 1 || recent[0].ID != "a3" {
		t.Errorf("since = %+v", recent)
	}
	if one, _ := s.Alerts(ctx, AlertFilter{Limit: 1}); len(one) != 1 {
		t.Errorf("limit = %+v", one)
	}
}
