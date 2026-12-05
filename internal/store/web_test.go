package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestUsersAndSessions(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if n, err := s.UserCount(ctx); err != nil || n != 0 {
		t.Fatalf("users %d %v", n, err)
	}
	if err := s.SetPassword(ctx, "admin", "$argon2id$one", at, "cli", ""); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{"h1", "h2"} {
		if err := s.CreateSession(ctx, SessionRow{TokenHash: tok, User: "admin", CSRF: "c-" + tok, Created: at, LastSeen: at, Client: "192.0.2.5"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.TouchSession(ctx, "h1", at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	r, ok, err := s.Session(ctx, "h1")
	if err != nil || !ok || r.User != "admin" || r.CSRF != "c-h1" || !r.LastSeen.Equal(at.Add(time.Minute)) {
		t.Fatalf("session %+v %v %v", r, ok, err)
	}
	// A new password ends every other session.
	if err := s.SetPassword(ctx, "admin", "$argon2id$two", at.Add(time.Hour), "admin", "h1"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Session(ctx, "h2"); ok {
		t.Error("the other session survived a password change")
	}
	if _, ok, _ := s.Session(ctx, "h1"); !ok {
		t.Error("the caller's session ended")
	}
	if u, ok, _ := s.User(ctx, "admin"); !ok || u.Hash != "$argon2id$two" || !u.Created.Equal(at) {
		t.Errorf("user %+v", u)
	}
	if err := s.EndSession(ctx, "h1", &AuditEntry{TS: at, Actor: "admin", Action: ActionLogout, Target: "admin"}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Session(ctx, "h1"); ok {
		t.Error("the session survived logout")
	}
	if err := s.CreateSession(ctx, SessionRow{TokenHash: "old", User: "admin", CSRF: "x", Created: at, LastSeen: at}); err != nil {
		t.Fatal(err)
	}
	if err := s.PruneSessions(ctx, at.Add(time.Second), at); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Session(ctx, "old"); ok {
		t.Error("an expired session was not pruned")
	}
	audit, _ := s.AuditTail(ctx, 10)
	var actions []string
	for _, a := range audit {
		actions = append(actions, a.Action)
	}
	want := []string{ActionLogin, ActionLogout, ActionPasswordSet, ActionLogin, ActionLogin, ActionPasswordSet}
	if len(actions) != len(want) {
		t.Fatalf("audit %v", actions)
	}
	for i := range want {
		if actions[i] != want[i] {
			t.Errorf("audit %v, want %v (newest first)", actions, want)
			break
		}
	}
}

func TestConnectorSettingsAndProposals(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if err := s.SetConnectorEnabled(ctx, "feodo", false, at, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetConnectorEnabled(ctx, "nvd", true, at, "admin"); err != nil {
		t.Fatal(err)
	}
	m, err := s.ConnectorSettings(ctx)
	if err != nil || len(m) != 2 || m["feodo"] || !m["nvd"] {
		t.Fatalf("settings %v %v", m, err)
	}
	if err := s.SaveProposal(ctx, RuleProposal{TS: at, JobID: "j", EventID: "e", RuleID: "R-1000", Body: "id: R-1000"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	ps, _ := s.Proposals(ctx)
	if len(ps) != 1 {
		t.Fatalf("proposals %+v", ps)
	}
	if err := s.SetProposalStatus(ctx, ps[0].ID, "approved", at, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetProposalStatus(ctx, ps[0].ID, "rejected", at, "admin"); !errors.Is(err, ErrNoProposal) {
		t.Errorf("a decided proposal changed again: %v", err)
	}
	if p, ok, _ := s.Proposal(ctx, ps[0].ID); !ok || p.Status != "approved" {
		t.Errorf("proposal %+v", p)
	}
	audit, _ := s.AuditTail(ctx, 10)
	if len(audit) != 3 || audit[0].Action != ActionProposalStatus || audit[1].Target != "nvd" || audit[2].Detail["enabled"] != false {
		t.Errorf("audit %+v", audit)
	}
}

func TestOverviewCounts(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	rows := []AlertRow{
		{ID: "a1", Created: at, Updated: at, First: at, Last: at, RuleID: "R-1", Destination: "x.example", Severity: "high", Source: SourceTier1, Count: 3},
		{ID: "a2", Created: at, Updated: at, First: at, Last: at, RuleID: "R-2", Destination: "y.example", Severity: "high", Source: SourceTier1, Count: 1},
		{ID: "a3", Created: at, Updated: at, First: at, Last: at, RuleID: "R-3", Destination: "x.example", Severity: "low", Source: SourceTier1, Count: 1,
			Event: []byte(`{"id":"e3","remote":{"asn":64497,"owner":"Example Cloud, Inc.","country":"US"}}`)},
		{ID: "a4", Created: at, Updated: at, First: at.Add(-time.Minute), Last: at, RuleID: "R-4", Destination: "x.example", Severity: "low", Source: SourceTier1, Count: 2,
			Event: []byte(`{"id":"e4","remote":{"asn":64496,"owner":"Example Networks","country":"NL"}}`)},
	}
	if err := s.SaveAlerts(ctx, rows); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAlertFeedback(ctx, "a3", FeedbackFalsePositive, at, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAlertFeedback(ctx, "zz", FeedbackFalsePositive, at, "admin"); !errors.Is(err, ErrNoAlert) {
		t.Errorf("feedback on an unknown alert: %v", err)
	}
	dest, err := s.TopDestinations(ctx, at.Add(-time.Hour), 5)
	// The network is the earliest alert's, whole: never one alert's owner
	// with another's country.
	if err != nil || len(dest) != 2 || dest[0].Key != "x.example" || dest[0].Count != 6 || !strings.Contains(string(dest[0].Event), `"e4"`) ||
		dest[1].Key != "y.example" || dest[1].Count != 1 || dest[1].Event != nil {
		t.Errorf("destinations %+v %v", dest, err)
	}
	sev, err := s.AlertSeverities(ctx, at.Add(-time.Hour))
	if err != nil || len(sev) != 2 {
		t.Errorf("severities %+v %v", sev, err)
	}
	if a, _, _ := s.Alert(ctx, "a3"); a.Feedback != FeedbackFalsePositive {
		t.Errorf("feedback %+v", a)
	}
	if high, _ := s.Alerts(ctx, AlertFilter{Severity: "high", Rule: "R-2"}); len(high) != 1 || high[0].ID != "a2" {
		t.Errorf("filtered %+v", high)
	}
}
