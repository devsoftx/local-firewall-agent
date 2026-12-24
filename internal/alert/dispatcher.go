package alert

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// Store is what the dispatcher needs from the store. *store.Store
// implements it.
type Store interface {
	SaveAlerts(ctx context.Context, rows []store.AlertRow) error
	SetAlertState(ctx context.Context, id, state string, at time.Time, actor string) error
	Alerts(ctx context.Context, f store.AlertFilter) ([]store.AlertRow, error)
}

// Options configures a Dispatcher.
type Options struct {
	Inbox *Inbox
	Store Store
	Clock event.Clock       // stamps alerts and drives nothing else; packet time in replay
	IDs   event.IDGenerator // alert IDs
	// DedupeWindow: a candidate whose first event is within this long
	// after the latest event of an alert with its key, in event time, adds
	// to that alert. 0: 1 h.
	DedupeWindow time.Duration
	// MaxTracked bounds the alerts kept in memory for dedupe (invariant
	// I8). The least recently changed goes first; a repeat of its key then
	// makes a new alert. 0: 4096.
	MaxTracked int
	Channels   []Channel
	// DigestMaxSeverity: fallback alerts at or below it are notified in a
	// digest per channel. "": medium.
	DigestMaxSeverity Severity
	// DigestInterval is how often digests go out; 0: 1 h. Wall time.
	DigestInterval time.Duration
	// DigestMaxAlerts bounds the alerts one digest lists; the rest are
	// counted (invariant I8). 0: 100.
	DigestMaxAlerts int
	Delivery        DeliveryOptions
	// StoreAttempts and StoreBackoff: a failed write of a batch of alerts
	// is tried again this many times in all, waiting StoreBackoff, then
	// twice that, between tries. 0: 3 and 250 ms.
	StoreAttempts int
	StoreBackoff  time.Duration
	// RuleName returns a rule's name for notifications; nil: none.
	RuleName func(id string) string
	Logger   *slog.Logger
	// LogAlerts logs each new alert at info (lfa run).
	LogAlerts bool
	// Alive, when set, is called from a ticker in the main loop: the
	// watchdog's liveness mark (SPEC section 15).
	Alive func()
}

// Stats are the dispatcher's counters.
type Stats struct {
	Created     uint64         `json:"created"`
	Updated     uint64         `json:"updated"`  // candidates added to an existing alert's count
	Overflows   uint64         `json:"overflow"` // times the inbox overflowed
	Lost        uint64         `json:"lost"`     // candidates lost to it, counted in overflow alerts
	StoreErrors uint64         `json:"store_errors"`
	Tracked     int            `json:"tracked"`
	Channels    []ChannelStats `json:"channels,omitempty"`
}

// tracked is an alert kept for dedupe.
type tracked struct {
	a Alert
	// notified is the highest severity rank sent at once (not in a digest);
	// 0 when none was.
	notified int
	elem     *list.Element
}

// pendingDigest is one channel's digest being gathered.
type pendingDigest struct {
	order   []string
	alerts  map[string]Alert
	omitted int
}

// Dispatcher turns the inbox's candidates into stored alerts and
// notifications (SPEC section 11). Every candidate becomes a new alert or
// adds to an existing one's count; nothing it does can suppress one
// (invariant I1). Muting an alert stops its notifications, not its count.
type Dispatcher struct {
	o   Options
	log *slog.Logger

	mu      sync.Mutex
	byKey   map[Key]*tracked
	byID    map[string]*tracked
	lru     *list.List // of *tracked; front: most recently changed
	outs    []*outbox
	digests []*pendingDigest

	created, updated, overflows, lost, storeErrors atomic.Uint64
}

// NewDispatcher returns a dispatcher. Call Start, then Run.
func NewDispatcher(o Options) *Dispatcher {
	if o.DedupeWindow <= 0 {
		o.DedupeWindow = time.Hour
	}
	if o.MaxTracked <= 0 {
		o.MaxTracked = 4096
	}
	if o.DigestMaxSeverity.Rank() == 0 {
		o.DigestMaxSeverity = Medium
	}
	if o.DigestInterval <= 0 {
		o.DigestInterval = time.Hour
	}
	if o.DigestMaxAlerts <= 0 {
		o.DigestMaxAlerts = 100
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.StoreAttempts <= 0 {
		o.StoreAttempts = 3
	}
	if o.StoreBackoff <= 0 {
		o.StoreBackoff = 250 * time.Millisecond
	}
	if o.Clock == nil {
		o.Clock = event.SystemClock{}
	}
	if o.IDs == nil {
		o.IDs = event.NewSecureIDs()
	}
	o.Delivery.defaults()
	d := &Dispatcher{o: o, log: o.Logger, byKey: map[Key]*tracked{}, byID: map[string]*tracked{}, lru: list.New()}
	for _, ch := range o.Channels {
		d.outs = append(d.outs, newOutbox(ch, o.Delivery, o.Clock, o.Logger))
		d.digests = append(d.digests, newDigest())
	}
	return d
}

func newDigest() *pendingDigest { return &pendingDigest{alerts: map[string]Alert{}} }

// Start loads the alerts that a repeat could still add to: not closed, and
// with their latest event inside the dedupe window. Dedupe then holds
// across a restart.
func (d *Dispatcher) Start(ctx context.Context) error {
	rows, err := d.o.Store.Alerts(ctx, store.AlertFilter{
		NotState: store.AlertClosed, Since: d.o.Clock.Now().Add(-d.o.DedupeWindow), Limit: d.o.MaxTracked,
	})
	if err != nil {
		return fmt.Errorf("alerts: %w", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := len(rows) - 1; i >= 0; i-- { // oldest first, so the newest ends at the front
		a, err := fromRow(rows[i])
		if err != nil {
			d.log.Warn("stored alert not loaded for dedupe", "err", err)
			continue
		}
		if a.RuleName == "" && d.o.RuleName != nil && a.Source != FromOverflow {
			a.RuleName = d.o.RuleName(a.Rule)
		} else if a.Source == FromOverflow {
			a.RuleName = overflowName
		}
		t := &tracked{a: a}
		if !d.digestable(a) {
			// Sent at once before the restart (or muted after it was): a
			// repeat at the same severity sends nothing, as it would have.
			// A digest alert was not sent at once, so a verdict from Tier 2
			// still is.
			t.notified = a.Severity.Rank()
		}
		d.track(t)
	}
	return nil
}

// Run takes candidates from the inbox until the inbox is closed and empty,
// sends digests every DigestInterval, then gives queued notifications the
// grace period. It does not stop when ctx ends: the stages before it are
// still draining then, and their alerts must be stored (invariant I1).
// ctx bounds only the notifiers' waits.
func (d *Dispatcher) Run(ctx context.Context) {
	wctx, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()
	var wg sync.WaitGroup
	for _, b := range d.outs {
		wg.Go(func() { b.run(wctx) })
	}
	tick := time.NewTicker(d.o.DigestInterval)
	defer tick.Stop()
	beat := time.NewTicker(2 * time.Second)
	defer beat.Stop()
loop:
	for {
		select {
		case <-d.o.Inbox.Ready():
			d.take()
		case <-tick.C:
			d.FlushDigests()
		case <-beat.C:
			if d.o.Alive != nil {
				d.o.Alive()
			}
		case <-d.o.Inbox.Done():
			d.take()
			break loop
		}
	}
	d.FlushDigests()
	for _, b := range d.outs {
		b.close()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	t := time.NewTimer(d.o.Delivery.Grace)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		stop()
		<-done
	}
}

// take handles everything the inbox holds, stores the alerts it made or
// changed in one write, then sends their notifications.
func (d *Dispatcher) take() {
	items, reviews, lost := d.o.Inbox.TakeAll()
	var batch []Alert
	var notes []queued
	pos := map[string]int{}
	keep := func(a Alert, n []queued) {
		if i, ok := pos[a.ID]; ok {
			batch[i] = a
		} else {
			pos[a.ID] = len(batch)
			batch = append(batch, a)
		}
		notes = append(notes, n...)
	}
	for _, p := range items {
		keep(d.handle(p))
	}
	if lost > 0 {
		keep(d.overflow(lost))
	}
	for _, r := range reviews {
		notes = append(notes, d.review(r, notes)...)
	}
	d.save(batch)
	d.send(notes)
}

// review returns the notifications of a finished Tier 2 job: one on every
// channel that asks for reviews, except where notes already hold the alert
// the job raised, with the same summary. While the alert it belongs with is
// muted it sends nothing, also past the dedupe window: a dismissal makes no
// new alert that would end the mute.
func (d *Dispatcher) review(r Review, notes []queued) []queued {
	d.mu.Lock()
	defer d.mu.Unlock()
	if t := d.byKey[r.key()]; t != nil {
		if t.a.State == Muted {
			return nil
		}
		r.Alert = &StandingAlert{ID: t.a.ID, Severity: t.a.Severity, State: t.a.State, Count: t.a.Count}
	}
	if r.RuleName == "" && d.o.RuleName != nil {
		r.RuleName = d.o.RuleName(r.Rule)
	}
	var out []queued
	for i, ch := range d.o.Channels {
		if ch.AgentReviews && !slices.ContainsFunc(notes, func(q queued) bool { return q.out == d.outs[i] && q.n.carries(r.Agent.JobID) }) {
			out = append(out, queued{d.outs[i], Notification{Kind: KindReview, Review: &r}})
		}
	}
	return out
}

// carries reports whether n tells of an alert with this job's verdict.
func (n Notification) carries(jobID string) bool {
	return slices.ContainsFunc(n.Alerts, func(a Alert) bool { return a.Agent != nil && a.Agent.JobID == jobID })
}

// overflowName names the overflow alert's "rule".
const overflowName = "Alerts lost"

// overflow raises the one high alert that reports how many candidates the
// full inbox lost (invariants I1 and I8). Within the dedupe window, later
// losses add to its count.
func (d *Dispatcher) overflow(lost uint64) (Alert, []queued) {
	d.overflows.Add(1)
	d.lost.Add(lost)
	now := d.o.Clock.Now()
	n := int(min(lost, math.MaxInt32))
	d.log.Error("alerts lost: the dispatcher's input was full; raising an overflow alert", "lost", lost, "severity", High)
	return d.handle(Pending{
		Candidate: Candidate{
			Key: Key{Rule: OverflowRule}, Severity: High,
			Reason: "the dispatcher's input was full: count is the number of alerts lost (queues.alerts)",
		},
		Count: n, First: now, Last: now,
	})
}

func sourceOf(p Pending) Source {
	switch {
	case p.Key.Rule == OverflowRule && p.Event.ID == "":
		return FromOverflow
	case p.Agent != nil:
		return FromAgent
	case p.AgentUnavailable:
		return FromFallback
	}
	return FromTier1
}

// handle turns one candidate into a new alert or adds it to the alert its
// key has within the dedupe window. It returns the alert as it now is, to
// store, and the notifications it calls for.
func (d *Dispatcher) handle(p Pending) (Alert, []queued) {
	now := d.o.Clock.Now()
	if p.Severity.Rank() == 0 {
		p.Severity = High // never happens with a valid rule set; never lose the alert over it
	}
	if p.Count < 1 {
		p.Count = 1
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	t := d.byKey[p.Key]
	if t != nil && (t.a.State == Closed || p.First.After(t.a.Last.Add(d.o.DedupeWindow))) {
		d.untrack(t)
		t = nil
	}
	if t == nil {
		t = &tracked{a: d.newAlert(p, now)}
		d.track(t)
		d.created.Add(1)
		if d.o.LogAlerts {
			d.logAlert(t.a)
		}
		return cloneAlert(t.a), d.route(t, KindAlert)
	}
	notes := d.add(t, p, now)
	d.updated.Add(1)
	d.log.Debug("alert updated", "alert", t.a.ID, "rule", t.a.Rule, "count", t.a.Count, "severity", t.a.Severity)
	return cloneAlert(t.a), notes
}

func (d *Dispatcher) newAlert(p Pending, now time.Time) Alert {
	a := Alert{
		ID: d.o.IDs.NewID(now), Created: now, Updated: now, First: p.First, Last: p.Last, Severity: p.Severity,
		State: Open, Source: sourceOf(p), Count: p.Count, Rule: p.Key.Rule, RuleVersion: p.RuleVersion,
		Device: p.Key.Device, Destination: p.Key.Destination, Tags: p.Tags, Reason: p.Reason, Agent: p.Agent,
		FirstEventID: p.Event.ID, LastEventID: p.LastEventID,
	}
	if a.Source != FromOverflow {
		ev := p.Event
		a.Event = &ev
	}
	if a.Source == FromOverflow {
		a.RuleName = overflowName
	} else if d.o.RuleName != nil {
		a.RuleName = d.o.RuleName(a.Rule)
	}
	return a
}

// add folds p into t's alert and returns the notifications it calls for.
// Called with d.mu held.
func (d *Dispatcher) add(t *tracked, p Pending, now time.Time) []queued {
	a := &t.a
	a.Count += p.Count
	a.Updated = now
	if !p.Last.Before(a.Last) {
		a.Last, a.LastEventID = p.Last, p.LastEventID
	}
	raised := p.Severity.Rank() > a.Severity.Rank()
	if raised { // never lowered (invariant I2)
		a.Severity = p.Severity
	}
	a.RuleVersion = max(a.RuleVersion, p.RuleVersion)
	if p.Agent != nil && (a.Agent == nil || raised) {
		// Tier 2 judged the key after a fallback, or judged it worse: the
		// alert shows that verdict from now on.
		a.Agent, a.Source, a.Reason = p.Agent, FromAgent, ""
	}
	d.lru.MoveToFront(t.elem)
	switch {
	case a.State == Muted || a.State == Closed:
		return nil
	case d.digestable(*a):
		if raised {
			// Still digest material, at a severity more channels may want.
			return d.route(t, KindUpdate)
		}
		// Refresh the copy a pending digest holds.
		for _, g := range d.digests {
			if _, ok := g.alerts[a.ID]; ok {
				g.alerts[a.ID] = cloneAlert(*a)
			}
		}
		return nil
	}
	// No longer digest material (the agent judged it, or its severity rose
	// past the digest's): it leaves any pending digest, and goes out at
	// once if it outranks what was sent.
	for _, g := range d.digests {
		g.remove(a.ID)
	}
	if a.Severity.Rank() > t.notified {
		return d.route(t, KindUpdate)
	}
	return nil
}

// queued is a notification bound for one channel.
type queued struct {
	out *outbox
	n   Notification
}

// digestable reports whether a is notified in the digest rather than at
// once: a fallback alert at or below the digest severity.
func (d *Dispatcher) digestable(a Alert) bool {
	return a.Source == FromFallback && a.Severity.Rank() <= d.o.DigestMaxSeverity.Rank()
}

// route decides where t's alert goes: the channels' digests, or a
// notification now on every channel whose minimum it meets. Called with
// d.mu held; the caller sends what it returns after unlocking.
func (d *Dispatcher) route(t *tracked, kind Kind) []queued {
	if t.a.RuleName == "" && d.o.RuleName != nil && t.a.Source != FromOverflow {
		t.a.RuleName = d.o.RuleName(t.a.Rule)
	}
	a := t.a
	if a.State == Muted || a.State == Closed {
		return nil
	}
	if d.digestable(a) {
		for i, ch := range d.o.Channels {
			if a.Severity.Rank() >= ch.MinSeverity.Rank() {
				d.digests[i].add(cloneAlert(a), d.o.DigestMaxAlerts)
			}
		}
		return nil
	}
	t.notified = a.Severity.Rank()
	var out []queued
	for i, ch := range d.o.Channels {
		if a.Severity.Rank() >= ch.MinSeverity.Rank() {
			out = append(out, queued{d.outs[i], Notification{Kind: kind, Alerts: []Alert{cloneAlert(a)}}})
		}
	}
	return out
}

func (d *Dispatcher) send(notes []queued) {
	for _, q := range notes {
		q.out.offer(q.n)
	}
}

func (g *pendingDigest) add(a Alert, limit int) {
	if _, ok := g.alerts[a.ID]; ok {
		g.alerts[a.ID] = a
		return
	}
	if len(g.order) >= limit {
		g.omitted++
		return
	}
	g.order = append(g.order, a.ID)
	g.alerts[a.ID] = a
}

func (g *pendingDigest) remove(id string) {
	if _, ok := g.alerts[id]; !ok {
		return
	}
	delete(g.alerts, id)
	for i, v := range g.order {
		if v == id {
			g.order = append(g.order[:i], g.order[i+1:]...)
			break
		}
	}
}

// FlushDigests sends each channel's pending digest, if it has one. Run
// calls it every DigestInterval and when it stops.
func (d *Dispatcher) FlushDigests() {
	var notes []queued
	d.mu.Lock()
	for i, g := range d.digests {
		if len(g.order) == 0 && g.omitted == 0 {
			continue
		}
		n := Notification{Kind: KindDigest, Omitted: g.omitted}
		for _, id := range g.order {
			n.Alerts = append(n.Alerts, g.alerts[id])
		}
		notes = append(notes, queued{d.outs[i], n})
		d.digests[i] = newDigest()
	}
	d.mu.Unlock()
	d.send(notes)
}

// logAlert logs a new alert (lfa run).
func (d *Dispatcher) logAlert(a Alert) {
	attrs := []any{"alert", a.ID, "rule", a.Rule, "severity", a.Severity, "device", a.Device, "destination", a.Destination,
		"count", a.Count, "first_event", a.FirstEventID, "first", a.First, "last", a.Last}
	if a.Event != nil {
		attrs = append(attrs, "event_type", a.Event.Type)
	}
	switch a.Source {
	case FromFallback:
		attrs = append(attrs, "agent", "unavailable", "reason", a.Reason)
	case FromAgent:
		attrs = append(attrs, "agent", a.Agent.Verdict, "summary", a.Agent.Summary, "confidence", a.Agent.Confidence)
	}
	d.log.Info("alert", attrs...)
}

// save writes a batch of alerts and waits for the commit, trying again
// with backoff when it fails. Each row is the whole alert, so if every
// try fails, the alert's next change writes it again. Writes ignore the
// caller's cancellation: the store closes after the dispatcher stops.
func (d *Dispatcher) save(batch []Alert) {
	if len(batch) == 0 {
		return
	}
	rows := make([]store.AlertRow, 0, len(batch))
	for _, a := range batch {
		r, err := a.row()
		if err != nil {
			d.storeErrors.Add(1)
			d.log.Error("alert not stored", "alert", a.ID, "rule", a.Rule, "err", err)
			continue
		}
		rows = append(rows, r)
	}
	wait := d.o.StoreBackoff
	var err error
	for try := 1; ; try++ {
		if err = d.o.Store.SaveAlerts(context.Background(), rows); err == nil || errors.Is(err, store.ErrClosed) || try >= d.o.StoreAttempts {
			break
		}
		d.log.Warn("alerts not stored yet; trying again", "alerts", len(rows), "try", try, "err", err)
		time.Sleep(wait)
		wait *= 2
	}
	if err == nil {
		return
	}
	d.storeErrors.Add(uint64(len(rows)))
	for _, a := range batch {
		d.log.Error("alert not stored; its next change writes it again", "alert", a.ID, "rule", a.Rule, "severity", a.Severity,
			"device", a.Device, "destination", a.Destination, "count", a.Count, "err", err)
	}
}

// ErrUnknownState is returned by SetState for a state that is not one of
// the four.
var ErrUnknownState = errors.New("unknown alert state")

// SetState changes an alert's state, logged in the audit log under actor
// (the dashboard calls it, M7). A muted
// alert keeps counting repeats but sends nothing; a closed one stays
// closed, and a repeat of its key makes a new alert.
func (d *Dispatcher) SetState(ctx context.Context, id string, s State, actor string) error {
	if !s.Valid() {
		return fmt.Errorf("%w: %q", ErrUnknownState, s)
	}
	// The lock is held across the write, so no candidate is folded into
	// the alert between the change being stored and the index knowing it.
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.o.Clock.Now()
	if err := d.o.Store.SetAlertState(ctx, id, string(s), now, actor); err != nil {
		return err
	}
	if s != Open {
		// The owner has seen it: no digest for it, tracked or not.
		for _, g := range d.digests {
			g.remove(id)
		}
	}
	t := d.byID[id]
	if t == nil {
		return nil
	}
	t.a.State, t.a.Updated = s, now
	if s == Closed {
		d.untrack(t)
	}
	return nil
}

// track adds t to the dedupe index, evicting the least recently changed
// alert beyond MaxTracked. Called with d.mu held.
func (d *Dispatcher) track(t *tracked) {
	if old := d.byKey[alertKey(t.a)]; old != nil {
		d.untrack(old)
	}
	t.elem = d.lru.PushFront(t)
	d.byKey[alertKey(t.a)] = t
	d.byID[t.a.ID] = t
	for d.lru.Len() > d.o.MaxTracked {
		d.untrack(d.lru.Back().Value.(*tracked))
	}
}

func (d *Dispatcher) untrack(t *tracked) {
	if d.byKey[alertKey(t.a)] == t {
		delete(d.byKey, alertKey(t.a))
	}
	delete(d.byID, t.a.ID)
	if t.elem != nil {
		d.lru.Remove(t.elem)
		t.elem = nil
	}
}

func alertKey(a Alert) Key { return Key{Device: a.Device, Rule: a.Rule, Destination: a.Destination} }

func cloneAlert(a Alert) Alert {
	if a.Tags != nil {
		a.Tags = append([]string(nil), a.Tags...)
	}
	return a
}

// Stats returns a snapshot of the counters.
func (d *Dispatcher) Stats() Stats {
	d.mu.Lock()
	tracked := d.lru.Len()
	d.mu.Unlock()
	s := Stats{
		Created: d.created.Load(), Updated: d.updated.Load(), Overflows: d.overflows.Load(), Lost: d.lost.Load(),
		StoreErrors: d.storeErrors.Load(), Tracked: tracked,
	}
	for _, b := range d.outs {
		s.Channels = append(s.Channels, b.stats())
	}
	return s
}
