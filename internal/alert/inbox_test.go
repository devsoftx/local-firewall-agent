package alert

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func candidate(device, rule, dst string, i int, sev Severity) Candidate {
	e := event.Event{
		ID: fmt.Sprintf("e%03d", i), TS: t0.Add(time.Duration(i) * time.Second), Type: event.FlowStart,
		Direction: event.Egress, DeviceMAC: device, DstIP: netip.MustParseAddr(dst), Proto: "tcp",
		Fields: &event.FlowStartFields{NameSource: event.NameNone},
	}
	return Candidate{Key: KeyOf(&e, rule), Severity: sev, Event: e}
}

func TestInboxCoalescesRepeatedKeys(t *testing.T) {
	b := NewInbox(8)
	b.Put(candidate("02:00:00:00:00:01", "R-0010", "203.0.113.9", 1, Critical))
	b.Put(candidate("02:00:00:00:00:01", "R-0010", "203.0.113.9", 2, Critical))
	b.Put(candidate("02:00:00:00:00:02", "R-0010", "203.0.113.9", 3, Critical))
	b.Put(candidate("02:00:00:00:00:01", "R-0010", "203.0.113.9", 4, Critical))
	select {
	case <-b.Ready():
	default:
		t.Fatal("Ready was not signalled")
	}
	items, lost := b.Take()
	if lost != 0 || len(items) != 2 {
		t.Fatalf("got %d items, %d lost; want 2, 0", len(items), lost)
	}
	p := items[0]
	if p.Count != 3 || p.Event.ID != "e001" || p.LastEventID != "e004" || !p.First.Equal(t0.Add(time.Second)) || !p.Last.Equal(t0.Add(4*time.Second)) {
		t.Errorf("first entry = %+v", p)
	}
	if items[1].Key.Device != "02:00:00:00:00:02" || items[1].Count != 1 {
		t.Errorf("second entry = %+v", items[1])
	}
	if s := b.Stats(); s.Received != 4 || s.Coalesced != 2 || s.Pending != 0 {
		t.Errorf("stats = %+v", s)
	}
	// After Take, a repeat of a taken key starts a new entry.
	b.Put(candidate("02:00:00:00:00:01", "R-0010", "203.0.113.9", 5, Critical))
	if items, _ := b.Take(); len(items) != 1 || items[0].Count != 1 {
		t.Errorf("after Take: %+v", items)
	}
}

func TestInboxNeverLowersSeverity(t *testing.T) {
	b := NewInbox(4)
	b.Put(candidate("02:00:00:00:00:01", "R-0101", "203.0.113.9", 1, Medium))
	b.Put(candidate("02:00:00:00:00:01", "R-0101", "203.0.113.9", 2, High))
	b.Put(candidate("02:00:00:00:00:01", "R-0101", "203.0.113.9", 3, Low))
	items, _ := b.Take()
	if items[0].Severity != High {
		t.Errorf("severity = %s, want high", items[0].Severity)
	}
}

// TestInvariant_I8 covers the inbox: it is bounded, Put never blocks, and
// what does not fit is counted so the dispatcher can report it (I1: alerts
// are never lost silently).
func TestInvariant_I8(t *testing.T) {
	b := NewInbox(4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 1000 {
			b.Put(candidate("02:00:00:00:00:01", "R-0010", fmt.Sprintf("203.0.113.%d", i%200), i, Critical))
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Put blocked with nobody taking")
	}
	items, lost := b.Take()
	if len(items) != 4 {
		t.Fatalf("pending = %d, want 4 (the bound)", len(items))
	}
	total := lost
	for _, p := range items {
		total += uint64(p.Count)
	}
	if total != 1000 {
		t.Errorf("accounted for %d of 1000 candidates", total)
	}
	if s := b.Stats(); s.Overflow != lost || s.Received != 1000 {
		t.Errorf("stats = %+v, lost = %d", s, lost)
	}
	if _, lost := b.Take(); lost != 0 {
		t.Error("overflow was reported twice")
	}
}

func TestDestination(t *testing.T) {
	dst := netip.MustParseAddr("203.0.113.9")
	for _, tc := range []struct {
		e    event.Event
		want string
	}{
		{event.Event{Type: event.FlowStart, DstIP: dst, Fields: &event.FlowStartFields{}}, "203.0.113.9"},
		{event.Event{Type: event.FlowEnd, DstIP: dst, Fields: &event.FlowEndFields{DstName: "www.example.com"}}, "www.example.com"},
		{event.Event{Type: event.DNSQuery, DstIP: dst, Fields: &event.DNSQueryFields{QName: "example.org"}}, "example.org"},
		{event.Event{Type: event.DNSAnswer, DstIP: dst, Fields: &event.DNSAnswerFields{QName: "example.org"}}, "example.org"},
		{event.Event{Type: event.TLSHello, DstIP: dst, Fields: &event.TLSHelloFields{}}, "203.0.113.9"},
		{event.Event{Type: event.TLSHello, DstIP: dst, Fields: &event.TLSHelloFields{SNI: "example.net"}}, "example.net"},
		{event.Event{Type: event.ScanSuspected, Fields: &event.ScanFields{}}, ""},
		{event.Event{Type: event.DeviceSeen, Fields: &event.DeviceSeenFields{}}, ""},
	} {
		if got := Destination(&tc.e); got != tc.want {
			t.Errorf("%s: Destination = %q, want %q", tc.e.Type, got, tc.want)
		}
	}
}

func TestSeverityRank(t *testing.T) {
	if !(Info.Rank() < Low.Rank() && Low.Rank() < Medium.Rank() && Medium.Rank() < High.Rank() && High.Rank() < Critical.Rank()) {
		t.Error("severities out of order")
	}
	if Severity("urgent").Rank() != 0 {
		t.Error("an unknown severity has a rank")
	}
}

// TestAgentVerdictOutranksFallback: when a Tier 2 verdict and a fallback
// share a key, the pending alert shows the verdict.
func TestAgentVerdictOutranksFallback(t *testing.T) {
	b := NewInbox(4)
	k := Key{Device: "02:00:00:00:00:01", Rule: "R-0101", Destination: "evil.example"}
	b.Put(Candidate{Key: k, Severity: High, AgentUnavailable: true, Reason: "Tier 2 queue full"})
	b.Put(Candidate{Key: k, Severity: Critical, Agent: &AgentVerdict{Verdict: "malicious", Summary: "Bad."}})
	items, _ := b.Take()
	if len(items) != 1 || items[0].Agent == nil || items[0].AgentUnavailable || items[0].Reason != "" || items[0].Severity != Critical || items[0].Count != 2 {
		t.Errorf("pending %+v", items)
	}
}
