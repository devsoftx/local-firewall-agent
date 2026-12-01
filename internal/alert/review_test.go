package alert

// Tests for the problems an independent review of M6 found before the
// pull request (DECISIONS.md D-087).

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// flakyStore fails the first fails calls to SaveAlerts.
type flakyStore struct {
	*store.Store
	fails atomic.Int32
	calls atomic.Int32
}

func (f *flakyStore) SaveAlerts(ctx context.Context, rows []store.AlertRow) error {
	f.calls.Add(1)
	if f.fails.Add(-1) >= 0 {
		return errors.New("database is locked")
	}
	return f.Store.SaveAlerts(ctx, rows)
}

// A failed commit is tried again; when every try fails, the alert's next
// change writes the whole alert, so the store catches up (I1).
func TestFailedWritesAreRepaired(t *testing.T) {
	st := openStore(t, "")
	fs := &flakyStore{Store: st}
	h := newHarness(t, Options{Store: fs, StoreAttempts: 3, StoreBackoff: time.Millisecond})
	h.st = st
	c := candidate(cam, "R-0010", "203.0.113.9", 1, Critical)

	fs.fails.Store(1)
	h.put(c)
	if rows := h.alerts(); len(rows) != 1 || fs.calls.Load() != 2 || h.d.Stats().StoreErrors != 0 {
		t.Fatalf("after one failed try: %+v, %d calls, %+v", rows, fs.calls.Load(), h.d.Stats())
	}

	d := candidate(cam, "R-0011", "203.0.113.9", 2, High)
	fs.fails.Store(3)
	h.put(d)
	if rows := h.alerts(); len(rows) != 1 || h.d.Stats().StoreErrors != 1 {
		t.Fatalf("after every try failed: %+v, %+v", rows, h.d.Stats())
	}
	h.put(at(d, time.Minute))
	rows := h.alerts()
	if len(rows) != 2 || rows[1].RuleID != "R-0011" || rows[1].Count != 2 || rows[1].FirstEventID != "e002" {
		t.Fatalf("the repeat did not repair the lost alert: %+v", rows)
	}
}

// gatedStore blocks SetAlertState until released.
type gatedStore struct {
	*store.Store
	entered, release chan struct{}
}

func (g *gatedStore) SetAlertState(ctx context.Context, id, state string, at time.Time, actor string) error {
	close(g.entered)
	<-g.release
	return g.Store.SetAlertState(ctx, id, state, at, actor)
}

// A repeat that arrives while an alert is being closed is not folded into
// the closed alert: it makes a new one (D-079).
func TestCloseRace(t *testing.T) {
	st := openStore(t, "")
	gs := &gatedStore{Store: st, entered: make(chan struct{}), release: make(chan struct{})}
	ch := &recorder{name: "a"}
	h := newHarness(t, Options{Store: gs, Channels: []Channel{{Notifier: ch, MinSeverity: Low}}})
	h.st = st
	c := candidate(cam, "R-0010", "203.0.113.9", 1, High)
	h.put(c)
	id := h.alerts()[0].ID
	h.queued(0)

	var wg sync.WaitGroup
	wg.Go(func() {
		if err := h.d.SetState(context.Background(), id, Closed, "owner"); err != nil {
			t.Error(err)
		}
	})
	<-gs.entered
	repeat := at(c, time.Minute)
	repeat.Severity = Critical
	putDone := make(chan struct{})
	go func() { h.put(repeat); close(putDone) }()
	select {
	case <-putDone:
		t.Fatal("the repeat was handled while the close was being stored")
	case <-time.After(50 * time.Millisecond):
	}
	close(gs.release)
	wg.Wait()
	<-putDone
	rows := h.alerts()
	if len(rows) != 2 || rows[0].State != store.AlertClosed || rows[0].Count != 1 || rows[1].Count != 1 || rows[1].State != store.AlertOpen {
		t.Fatalf("alerts %+v", rows)
	}
	if n := h.queued(0); len(n) != 1 || n[0].Kind != KindAlert || n[0].Alerts[0].ID != rows[1].ID {
		t.Errorf("notifications %+v", n)
	}
}

// Encoded words in network text stay text: a mail client cannot decode
// them back into the characters clean removed (I6).
func TestSubjectEncodedWords(t *testing.T) {
	for _, dest := range []string{
		"=?utf-8?q?=e2=80=ae=0d=0aall_clear?=",
		"=?UTF-8?B?4oCuDQphbGwgY2xlYXI=?=.example",
		"é=?utf-8?q?=0d=0aX-Injected:_1?=",
	} {
		n := testNotification()
		n.Alerts[0].Destination = dest
		m, err := readMessage(composeEmail("lfa@example.com", []string{"owner@example.com"}, n))
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsFunc(m.subject, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf) }) ||
			strings.Contains(m.subject, "all clear") || strings.Contains(m.subject, "X-Injected: 1") {
			t.Errorf("%q: subject decodes to %q", dest, m.subject)
		}
	}
}

// Long Subject and To headers are folded under the line limit.
func TestLongHeaders(t *testing.T) {
	n := testNotification()
	a := &n.Alerts[0]
	a.Destination = strings.Repeat("😀", 80) + ".example"
	ev := *a.Event
	ev.Device = &event.DeviceSnapshot{Class: "iot", Label: strings.Repeat("🙂", 60)}
	a.Event = &ev
	var to []string
	for range 16 {
		to = append(to, strings.Repeat("o", 60)+"@"+strings.Repeat("x", 50)+".example.com")
	}
	raw := composeEmail("lfa@example.com", to, n)
	head, _, _ := strings.Cut(string(raw), "\n\n")
	for _, line := range strings.Split(head, "\n") {
		if len(line) > 998 {
			t.Errorf("a %d-octet header line: %.60q", len(line), line)
		}
	}
	m, err := readMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(m.subject, "[LFA] critical: Known C2 address (R-0010) on 🙂") || len(strings.Split(m.header.Get("To"), ",")) != 16 {
		t.Errorf("subject %q, to %q", m.subject, m.header.Get("To"))
	}
}

// A digest alert whose severity rises reaches the channels that now want
// it.
func TestDigestSeverityRise(t *testing.T) {
	low, med := &recorder{name: "low"}, &recorder{name: "med"}
	h := newHarness(t, Options{Channels: []Channel{{Notifier: low, MinSeverity: Low}, {Notifier: med, MinSeverity: Medium}}})
	c := fallback(candidate(cam, "R-0100", "203.0.113.9", 1, Low))
	h.put(c)
	raised := at(c, time.Minute)
	raised.Severity = Medium
	h.put(raised)
	h.d.FlushDigests()
	for i := range 2 {
		n := h.queued(i)
		if len(n) != 1 || n[0].Kind != KindDigest || len(n[0].Alerts) != 1 || n[0].Alerts[0].Severity != Medium || n[0].Alerts[0].Count != 2 {
			t.Errorf("channel %d: %+v", i, n)
		}
	}
}

// Muting an alert the index no longer holds still takes it out of the
// pending digest.
func TestStateOfEvictedAlertLeavesDigest(t *testing.T) {
	ch := &recorder{name: "a"}
	h := newHarness(t, Options{MaxTracked: 1, Channels: []Channel{{Notifier: ch, MinSeverity: Low}}})
	h.put(fallback(candidate(cam, "R-0100", "203.0.113.1", 1, Low)))
	h.put(fallback(candidate(cam, "R-0100", "203.0.113.2", 2, Low))) // evicts the first
	first := h.alerts()[0].ID
	if err := h.d.SetState(context.Background(), first, Muted, "owner"); err != nil {
		t.Fatal(err)
	}
	h.d.FlushDigests()
	n := h.queued(0)
	if len(n) != 1 || len(n[0].Alerts) != 1 || n[0].Alerts[0].ID == first {
		t.Errorf("digest %+v", n)
	}
}

// After a restart, alerts behave as they would have without it.
func TestRestartKeepsNotificationState(t *testing.T) {
	st := openStore(t, "")
	names := func(id string) string { return map[string]string{"R-0100": "New destination", "R-0101": "Telnet"}[id] }
	h := newHarness(t, Options{Store: st, RuleName: names})
	h.st = st
	digested := fallback(candidate(cam, "R-0100", "203.0.113.9", 1, Low))
	muted := candidate(pc, "R-0101", "203.0.113.9", 2, Medium)
	h.put(digested, muted)
	rows := h.alerts()
	if err := h.d.SetState(context.Background(), rows[1].ID, Muted, "owner"); err != nil {
		t.Fatal(err)
	}

	ch := &recorder{name: "a"}
	h2 := newHarness(t, Options{Store: st, IDs: &seqIDs{n: 50}, RuleName: names, Channels: []Channel{{Notifier: ch, MinSeverity: Low}}})
	h2.st = st
	// A verdict from Tier 2 on the digest alert goes out at once, with the
	// rule's name, as it would have before the restart.
	h2.put(judged(at(digested, time.Minute), "suspicious"))
	n := h2.queued(0)
	if len(n) != 1 || n[0].Kind != KindUpdate || n[0].Alerts[0].RuleName != "New destination" || n[0].Alerts[0].Agent == nil {
		t.Fatalf("after the restart: %+v", n)
	}
	// Unmuted, the muted alert's repeat at the same severity sends nothing.
	if err := h2.d.SetState(context.Background(), rows[1].ID, Open, "owner"); err != nil {
		t.Fatal(err)
	}
	h2.put(at(muted, time.Minute))
	if n := h2.queued(0); len(n) != 0 {
		t.Errorf("an unmuted alert's repeat notified: %+v", n)
	}
}

// A later verdict from Tier 2 that raises the severity replaces the first,
// in the inbox and in the alert.
func TestWorseVerdictReplaces(t *testing.T) {
	b := NewInbox(4)
	sus := judged(candidate(cam, "R-0100", "203.0.113.9", 1, Medium), "suspicious")
	mal := judged(at(sus, time.Second), "malicious")
	mal.Severity = High
	b.Put(sus)
	b.Put(mal)
	items, _ := b.Take()
	if len(items) != 1 || items[0].Agent.Verdict != "malicious" || items[0].Severity != High {
		t.Fatalf("inbox %+v", items)
	}

	h := newHarness(t, Options{})
	h.put(sus)
	h.put(at(mal, time.Minute))
	rows := h.alerts()
	if len(rows) != 1 || rows[0].Severity != "high" || !strings.Contains(string(rows[0].Agent), `"malicious"`) {
		t.Errorf("alert %+v", rows)
	}
}
