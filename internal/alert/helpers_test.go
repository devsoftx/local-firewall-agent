package alert

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

const (
	cam = "02:00:00:00:00:01"
	pc  = "02:00:00:00:00:02"
)

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func openStore(t *testing.T, path string) *store.Store {
	t.Helper()
	if path == "" {
		path = filepath.Join(t.TempDir(), store.FileName)
	}
	st, err := store.Open(context.Background(), path, store.Options{PriorityQueue: 64, BulkQueue: 64, BatchWait: 2 * time.Millisecond, Logger: discard()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// seqIDs makes alert IDs A0001, A0002, ...
type seqIDs struct {
	mu sync.Mutex
	n  int
}

func (s *seqIDs) NewID(time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	return fmt.Sprintf("A%04d", s.n)
}

// recorder is a Notifier that keeps what it is sent. fail, when set,
// decides each attempt's outcome.
type recorder struct {
	name string
	mu   sync.Mutex
	got  []Notification
	n    int // attempts
	fail func(attempt int, n Notification) error
}

func (r *recorder) Name() string { return r.name }

func (r *recorder) Notify(ctx context.Context, n Notification) error {
	r.mu.Lock()
	r.n++
	attempt, fail := r.n, r.fail
	r.mu.Unlock()
	if fail != nil {
		if err := fail(attempt, n); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, n)
	return nil
}

func (r *recorder) sent() []Notification {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Notification(nil), r.got...)
}

// harness is a dispatcher on a real store, with a manual clock.
type harness struct {
	t     *testing.T
	d     *Dispatcher
	inbox *Inbox
	st    *store.Store
	clock *event.ManualClock
}

func newHarness(t *testing.T, o Options) *harness {
	t.Helper()
	h := &harness{t: t, clock: event.NewManualClock(t0)}
	if o.Store == nil {
		h.st = openStore(t, "")
		o.Store = h.st
	}
	if o.Inbox == nil {
		o.Inbox = NewInbox(64)
	}
	h.inbox = o.Inbox
	if o.Clock == nil {
		o.Clock = h.clock
	}
	if o.IDs == nil {
		o.IDs = &seqIDs{}
	}
	if o.Logger == nil {
		o.Logger = discard()
	}
	if o.Delivery.Backoff == 0 {
		o.Delivery.Backoff, o.Delivery.MaxBackoff, o.Delivery.Grace = time.Millisecond, 4*time.Millisecond, time.Second
	}
	h.d = NewDispatcher(o)
	if err := h.d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return h
}

// put hands candidates to the inbox and lets the dispatcher take them,
// without Run: notifications stay in the channels' queues.
func (h *harness) put(cs ...Candidate) {
	for _, c := range cs {
		h.inbox.Put(c)
	}
	h.d.take()
}

// queued drains channel i's queues, the reviews last (Run is not running).
func (h *harness) queued(i int) []Notification {
	var out []Notification
	for {
		select {
		case n := <-h.d.outs[i].q:
			out = append(out, n)
			continue
		default:
		}
		select {
		case n := <-h.d.outs[i].revq:
			out = append(out, n)
		default:
			return out
		}
	}
}

// alerts returns the stored alerts in creation order.
func (h *harness) alerts() []store.AlertRow {
	h.t.Helper()
	return storedAlerts(h.t, h.st)
}

func storedAlerts(t *testing.T, st *store.Store) []store.AlertRow {
	t.Helper()
	if err := st.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	rows, err := st.Alerts(context.Background(), store.AlertFilter{})
	if err != nil {
		t.Fatal(err)
	}
	// Creation order: the test IDs count up.
	slices.SortFunc(rows, func(a, b store.AlertRow) int { return strings.Compare(a.ID, b.ID) })
	return rows
}

// named is a candidate whose destination is a name.
func named(device, rule, name string, i int, sev Severity) Candidate {
	c := candidate(device, rule, "203.0.113.50", i, sev)
	c.Event.Fields = &event.FlowStartFields{DstName: name, NameSource: event.NameDNS}
	c.Key = KeyOf(&c.Event, rule)
	return c
}

// at moves a candidate's event to t0+d.
func at(c Candidate, d time.Duration) Candidate {
	c.Event.TS = t0.Add(d)
	return c
}

func fallback(c Candidate) Candidate {
	c.AgentUnavailable, c.Reason = true, "Tier 2 queue full"
	return c
}

func judged(c Candidate, verdict string) Candidate {
	c.Agent = &AgentVerdict{JobID: "j1", Verdict: verdict, Confidence: 0.8, Summary: "Looks like C2.", Evidence: []string{"Listed by ThreatFox."}, Model: "m"}
	return c
}

func totalCount(rows []store.AlertRow) int {
	n := 0
	for _, r := range rows {
		n += r.Count
	}
	return n
}
