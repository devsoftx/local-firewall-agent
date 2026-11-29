package rules

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// refusingStore drops every write, as a full bulk channel does.
type refusingStore struct {
	mu    sync.Mutex
	tries int
}

func (s *refusingStore) SaveTier1(store.EventRow, store.VerdictRow) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tries++
	return false
}

// accounted sums an inbox's pending counts and its overflow.
func accounted(b *alert.Inbox) (pending []alert.Pending, total uint64) {
	items, lost := b.Take()
	total = lost
	for _, p := range items {
		total += uint64(p.Count)
	}
	return items, total
}

// TestInvariant_I1 checks invariant I1 up to the dispatcher's input (the
// M3 acceptance criterion): every Tier 1 alert verdict reaches the inbox,
// as an entry, as a repeat added to an entry's count, or as counted
// overflow that the dispatcher will report. A full inbox, a store that
// drops every write, and rule reloads in the middle change none of that,
// and Tier 1 never blocks.
func TestInvariant_I1(t *testing.T) {
	rsA := compileSrc(t, rule("R-A", 10, "event: flow_start"))
	rsB := compileSrc(t, rule("R-B", 10, "event: flow_start")+rule("R-C", 5, "dst_port: 23"))
	inbox := alert.NewInbox(16)
	st := &refusingStore{}
	en := newEngine(t, rsA, Options{Alerts: inbox, Store: st})

	in := make(chan event.Event)
	done := make(chan struct{})
	go func() { en.Run(in); close(done) }()
	const n = 3000
	for i := range n {
		if i%500 == 0 {
			en.Swap([]*RuleSet{rsA, rsB}[i/500%2])
		}
		// 300 destinations and 3 devices: far more keys than the inbox holds.
		e := conn(i, []string{camMAC, pcMAC, newMAC}[i%3], uint16(20+i%5))
		e.ID = fmt.Sprintf("i1-%d", i)
		e.Fields = &event.FlowStartFields{DstName: fmt.Sprintf("h%d.example.com", i%300), NameSource: event.NameDNS}
		select {
		case in <- e:
		case <-time.After(5 * time.Second):
			t.Fatalf("Tier 1 blocked at event %d", i)
		}
	}
	close(in)
	<-done

	s := en.Stats()
	if s.Alerts != n || s.Events != n {
		t.Fatalf("stats = %+v, want %d alert verdicts", s, n)
	}
	if s.StoreDropped != n || st.tries != n {
		t.Errorf("store drops = %d (tries %d), want %d", s.StoreDropped, st.tries, n)
	}
	items, total := accounted(inbox)
	if total != n {
		t.Errorf("the inbox accounts for %d of %d alert verdicts", total, n)
	}
	if len(items) != 16 {
		t.Errorf("%d pending keys, want the inbox's 16", len(items))
	}
	if is := inbox.Stats(); is.Overflow == 0 {
		t.Error("expected overflow with 16 slots for 900 keys")
	}
}

// TestInvariant_I1_NothingBetweenTier1AndTheInbox: the alert reaches the
// inbox while Tier 1 processes the event, before anything else can fail.
func TestInvariant_I1_NothingBetweenTier1AndTheInbox(t *testing.T) {
	inbox := alert.NewInbox(16)
	en := newEngine(t, seedSet(t), Options{Alerts: inbox, Store: &refusingStore{}})
	e := deviceSeen("new", newMAC, true)
	if r := en.Process(&e); r.RuleID != "R-0001" {
		t.Fatalf("rule = %s, want R-0001", r.RuleID)
	}
	items, lost := inbox.Take()
	if len(items) != 1 || lost != 0 {
		t.Fatalf("inbox = %+v, lost %d", items, lost)
	}
	p := items[0]
	if p.Key != (alert.Key{Device: newMAC, Rule: "R-0001"}) || p.Severity != alert.Low || p.Event.ID != "new" || p.AgentUnavailable {
		t.Errorf("candidate = %+v", p)
	}
}

// TestInvariant_I3 covers Tier 1's side of invariant I3: an escalation
// that Tier 2 cannot take (there is no agent before M5, or its queue is
// full) still alerts, at the rule's default severity, marked as such.
func TestInvariant_I3(t *testing.T) {
	telnet := egress("tel", event.FlowStart, camMAC, iot, "203.0.113.9", 23)
	for _, tc := range []struct {
		name     string
		escalate func(Escalation) bool
		reason   string
	}{
		{"no agent", nil, "no Tier 2 agent"},
		{"queue full", func(Escalation) bool { return false }, "Tier 2 queue full"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inbox := alert.NewInbox(16)
			en := newEngine(t, seedSet(t), Options{Alerts: inbox, Escalate: tc.escalate})
			e := telnet
			if r := en.Process(&e); r.Verdict != Escalate || r.RuleID != "R-0101" {
				t.Fatalf("result = %+v", r)
			}
			items, _ := inbox.Take()
			if len(items) != 1 {
				t.Fatalf("inbox = %+v", items)
			}
			p := items[0]
			if !p.AgentUnavailable || p.Reason != tc.reason || p.Severity != alert.High || p.Key.Rule != "R-0101" {
				t.Errorf("fallback = %+v", p)
			}
			if s := en.Stats(); s.Escalations != 1 || s.Fallbacks != 1 {
				t.Errorf("stats = %+v", s)
			}
		})
	}
	t.Run("taken by Tier 2", func(t *testing.T) {
		inbox := alert.NewInbox(16)
		var got []Escalation
		en := newEngine(t, seedSet(t), Options{Alerts: inbox, Escalate: func(e Escalation) bool { got = append(got, e); return true }})
		e := telnet
		en.Process(&e)
		if items, _ := inbox.Take(); len(items) != 0 {
			t.Errorf("an escalation Tier 2 took also alerted: %+v", items)
		}
		if len(got) != 1 || got[0].Event.ID != "tel" || got[0].Result.Severity != alert.High {
			t.Errorf("Tier 2 got %+v", got)
		}
	})
}

// TestInvariant_I8 covers Tier 1: its outputs never block it (a full
// inbox, a store refusing every write), and its own state is bounded
// (TestRateIsBounded covers the rate counters).
func TestInvariant_I8(t *testing.T) {
	inbox := alert.NewInbox(1)
	en := newEngine(t, seedSet(t), Options{Alerts: inbox, Store: &refusingStore{}, Escalate: func(Escalation) bool { return false }})
	in := make(chan event.Event, 64)
	done := make(chan struct{})
	go func() { en.Run(in); close(done) }()
	start := time.Now()
	for i := range 2000 {
		e := egress(fmt.Sprintf("e%d", i), event.FlowStart, camMAC, iot, "203.0.113.9", 23)
		e.SrcPort = uint16(i)
		in <- e
	}
	close(in)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Tier 1 blocked")
	}
	if s := en.Stats(); s.Events != 2000 || s.Fallbacks != 2000 || s.StoreDropped != 2000 {
		t.Errorf("stats = %+v", s)
	}
	if _, total := accounted(inbox); total != 2000 {
		t.Errorf("inbox accounts for %d of 2000", total)
	}
	t.Logf("2000 events in %s", time.Since(start))
}

// TestSwapIsAtomic: an invalid set never reaches the engine (Compile
// refuses it whole), and a valid one applies from the next event on.
func TestSwapIsAtomic(t *testing.T) {
	en := newEngine(t, compileSrc(t, rule("R-OLD", 10, "proto: tcp")), Options{})
	bad := rule("R-NEW", 10, "proto: tcp") + rule("R-BAD", 20, "dst_prt: 1")
	if _, err := Compile(parse(t, bad)); err == nil {
		t.Fatal("a set with an invalid rule compiled")
	}
	e := egress("e", event.FlowStart, camMAC, iot, "203.0.113.9", 23)
	if r := en.Process(&e); r.RuleID != "R-OLD" {
		t.Errorf("rule = %s, want R-OLD", r.RuleID)
	}
	en.Swap(compileSrc(t, rule("R-NEW", 10, "proto: tcp")))
	if r := en.Process(&e); r.RuleID != "R-NEW" {
		t.Errorf("rule = %s, want R-NEW right after Swap", r.RuleID)
	}
	if en.Current().Rules()[0].ID != "R-NEW" || en.Stats().Swaps != 1 {
		t.Error("Current or Stats did not follow the swap")
	}
}
