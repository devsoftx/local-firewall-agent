package alert_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/rules"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

const rulesSrc = `
- id: R-A
  name: Telnet
  enabled: true
  priority: 10
  when: { event: flow_start, dst_port: 23 }
  verdict: alert
  severity: high
- id: R-B
  name: Anything else
  enabled: true
  priority: 20
  when: { event: flow_start }
  verdict: alert
  severity: low
`

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), store.FileName), store.Options{
		PriorityQueue: 64, BulkQueue: 64, BatchWait: 2 * time.Millisecond, Logger: quiet(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func engine(t *testing.T, inbox *alert.Inbox) *rules.Engine {
	t.Helper()
	parsed, err := rules.ParseFile("test.yaml", []byte(rulesSrc))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rules.Compile(parsed)
	if err != nil {
		t.Fatal(err)
	}
	return rules.NewEngine(rs, rules.Options{Alerts: inbox, Logger: quiet()})
}

func flowEvent(i int) event.Event {
	mac := fmt.Sprintf("02:00:00:00:00:%02x", 1+i%3)
	return event.Event{
		ID: fmt.Sprintf("e%05d", i), TS: t0.Add(time.Duration(i) * time.Millisecond), Type: event.FlowStart, Direction: event.Egress,
		DeviceMAC: mac, SrcIP: netip.MustParseAddr("192.0.2.10"), DstIP: netip.AddrFrom4([4]byte{203, 0, 113, byte(i % 200)}),
		SrcPort: 40000, DstPort: uint16(22 + i%2), Proto: "tcp", Fields: &event.FlowStartFields{NameSource: event.NameNone},
	}
}

// slow is a notifier that hangs until its context ends, or fails.
type slow struct {
	name  string
	hang  bool
	calls atomic.Int64
}

func (s *slow) Name() string { return s.name }

func (s *slow) Notify(ctx context.Context, _ alert.Notification) error {
	s.calls.Add(1)
	if s.hang {
		<-ctx.Done()
		return ctx.Err()
	}
	return errors.New("connection refused")
}

func total(t *testing.T, st *store.Store) (int, []store.AlertRow) {
	t.Helper()
	if err := st.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	rows, err := st.Alerts(context.Background(), store.AlertFilter{})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range rows {
		n += r.Count
	}
	return n, rows
}

// TestInvariant_I1 extends I1 to stored alerts: every Tier 1 alert verdict
// is in the store, as a new alert or in an alert's count, or in the
// overflow alert's count when the dispatcher's input was full. Muting,
// acknowledging and closing alerts, and failing notifiers, change none of
// it.
func TestInvariant_I1(t *testing.T) {
	st := openStore(t)
	inbox := alert.NewInbox(32) // far fewer than the keys, so it overflows
	hang, fail := &slow{name: "hang", hang: true}, &slow{name: "fail"}
	d := alert.NewDispatcher(alert.Options{
		Inbox: inbox, Store: st, Clock: event.NewManualClock(t0), Logger: quiet(),
		Channels: []alert.Channel{{Notifier: hang, MinSeverity: alert.Info}, {Notifier: fail, MinSeverity: alert.Info}},
		Delivery: alert.DeliveryOptions{Queue: 4, Attempts: 3, Backoff: time.Millisecond, MaxBackoff: time.Millisecond, Grace: 50 * time.Millisecond},
	})
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	en := engine(t, inbox)
	in := make(chan event.Event)
	tier1Done, dispDone := make(chan struct{}), make(chan struct{})
	go func() { en.Run(in); inbox.Close(); close(tier1Done) }()
	go func() { d.Run(context.Background()); close(dispDone) }()

	// The owner changes states while alerts arrive.
	stopOwner := make(chan struct{})
	var owner sync.WaitGroup
	owner.Go(func() {
		states := []alert.State{alert.Muted, alert.Acknowledged, alert.Closed}
		for i := 0; ; i++ {
			select {
			case <-stopOwner:
				return
			case <-time.After(time.Millisecond):
			}
			rows, _ := st.Alerts(context.Background(), store.AlertFilter{NotState: store.AlertClosed, Limit: 3})
			for _, r := range rows {
				_ = d.SetState(context.Background(), r.ID, states[i%3], "owner")
			}
		}
	})

	const n = 6000
	for i := range n {
		select {
		case in <- flowEvent(i):
		case <-time.After(5 * time.Second):
			t.Fatalf("Tier 1 blocked at event %d", i)
		}
	}
	close(in)
	<-tier1Done
	select {
	case <-dispDone:
	case <-time.After(10 * time.Second):
		t.Fatal("the dispatcher did not stop: a notifier stalled it")
	}
	close(stopOwner)
	owner.Wait()

	if s := en.Stats(); s.Alerts != n {
		t.Fatalf("Tier 1 gave %d alert verdicts, want %d", s.Alerts, n)
	}
	got, rows := total(t, st)
	if got != n {
		t.Fatalf("stored alerts account for %d of %d alert verdicts", got, n)
	}
	ds := d.Stats()
	if ds.StoreErrors != 0 {
		t.Errorf("store errors: %+v", ds)
	}
	overflow := 0
	for _, r := range rows {
		if r.RuleID == alert.OverflowRule {
			overflow += r.Count
		}
	}
	if is := inbox.Stats(); uint64(overflow) != is.Overflow || ds.Lost != is.Overflow {
		t.Errorf("overflow alerts count %d, the inbox lost %d, the dispatcher %d", overflow, is.Overflow, ds.Lost)
	}
	t.Logf("%d alerts, %d of the %d verdicts lost to overflow and counted; dispatcher %+v", len(rows), overflow, n, ds)
}

// TestNotifierFailureDoesNotStall is M6's notifier failure test: with one
// channel hanging and one failing, Tier 1 never waits, every alert is
// stored as it comes, and the dispatcher stops within its grace period.
func TestNotifierFailureDoesNotStall(t *testing.T) {
	st := openStore(t)
	inbox := alert.NewInbox(1024)
	hang, fail := &slow{name: "hang", hang: true}, &slow{name: "fail"}
	const grace = 200 * time.Millisecond
	d := alert.NewDispatcher(alert.Options{
		Inbox: inbox, Store: st, Clock: event.NewManualClock(t0), Logger: quiet(),
		Channels: []alert.Channel{{Notifier: hang, MinSeverity: alert.Info}, {Notifier: fail, MinSeverity: alert.Info}},
		Delivery: alert.DeliveryOptions{Queue: 8, Attempts: 1000, Backoff: time.Hour, Grace: grace},
	})
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { d.Run(context.Background()); close(done) }()
	en := engine(t, inbox)

	// Alerts keep arriving while both channels are stuck: each is stored
	// promptly.
	for round := range 5 {
		start := time.Now()
		for i := range 200 {
			e := flowEvent(round*200 + i)
			en.Process(&e)
		}
		if el := time.Since(start); el > time.Second {
			t.Fatalf("Tier 1 took %s for 200 events", el)
		}
		want := (round + 1) * 200
		deadline := time.Now().Add(5 * time.Second)
		for {
			got, _ := total(t, st)
			if got == want {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("round %d: %d of %d alerts stored", round, got, want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	start := time.Now()
	inbox.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the dispatcher did not stop")
	}
	if el := time.Since(start); el > grace+2*time.Second {
		t.Errorf("stopping took %s, beyond the grace period %s", el, grace)
	}
	s := d.Stats()
	for _, c := range s.Channels {
		if c.Sent != 0 || c.Dropped == 0 {
			t.Errorf("channel %+v: expected nothing sent and drops counted", c)
		}
	}
	if hang.calls.Load() == 0 || fail.calls.Load() == 0 {
		t.Errorf("calls: hang %d, fail %d", hang.calls.Load(), fail.calls.Load())
	}
}
