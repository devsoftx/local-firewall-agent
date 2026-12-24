package rules

import (
	"encoding/json"
	"log/slog"
	"slices"
	"sync/atomic"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// VerdictStore stores non-allow events with their verdicts. It never
// waits: false means the write was dropped and counted (invariant I8).
type VerdictStore interface {
	SaveTier1(store.EventRow, store.VerdictRow) bool
}

// Counter adds to the per-minute metrics.
type Counter interface {
	Add(ts time.Time, metric, key string, delta int64)
}

// Escalation is an event Tier 1 escalated, for the Tier 2 queue (M5).
type Escalation struct {
	Event  event.Event
	Result Result
}

// Options configures an Engine.
type Options struct {
	Sets   intel.Sets   // indicator sets at start; SetSets replaces them
	Alerts *alert.Inbox // the dispatcher's input; required
	// Escalate hands an escalation to Tier 2 without blocking and reports
	// whether it was taken. Nil until Tier 2 exists (M5): every escalation
	// then takes the fallback path (invariant I3).
	Escalate func(Escalation) bool
	Store    VerdictStore // nil: verdicts are not stored
	Metrics  Counter      // nil: no rollups
	Logger   *slog.Logger
	// OnVerdict, when set, sees every event and its verdict, in Tier 1's
	// goroutine (lfa rules test, golden tests).
	OnVerdict func(*event.Event, Result)
	// OnChange, when set, is called in Tier 1's goroutine after a new rule
	// set is installed: Tier 2 then clears its verdict cache (SPEC section
	// 10). New indicator sets do not call it: Tier 2 compares each event's
	// matches itself (D-135). It must not block.
	OnChange func()
	// Alive, when set, is called from a ticker in the main loop: the
	// watchdog's liveness mark (SPEC section 15).
	Alive func()
}

// Stats are Tier 1's counters.
type Stats struct {
	Events       uint64 `json:"events"`
	Allowed      uint64 `json:"allowed"`
	Alerts       uint64 `json:"alerts"`
	Escalations  uint64 `json:"escalations"`
	Fallbacks    uint64 `json:"fallbacks"`     // escalations that alerted at the rule's severity (I3)
	StoreDropped uint64 `json:"store_dropped"` // verdicts not stored: bulk channel full (I8)
	RateEvicted  uint64 `json:"rate_evicted"`  // rate keys evicted to stay in bounds (I8)
	Swaps        uint64 `json:"swaps"`         // rule sets installed after the first
}

// Engine is Tier 1 (SPEC section 8): deterministic, first match wins. Run
// and Process belong to one goroutine; Swap, SetSets, Current, Health and
// Stats may be called from any.
type Engine struct {
	cur   *RuleSet
	env   env
	rates *rateTable
	o     Options
	log   *slog.Logger

	pendingRules atomic.Pointer[RuleSet]
	pendingSets  atomic.Pointer[intel.Sets]
	wake         chan struct{}
	current      atomic.Pointer[RuleSet]
	currentSets  atomic.Pointer[intel.Sets]

	events, allowed, alerts, escalations, fallbacks, storeDropped, rateEvicted, swaps atomic.Uint64
}

// NewEngine returns an engine running rs.
func NewEngine(rs *RuleSet, o Options) *Engine {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Alerts == nil {
		panic("rules: Options.Alerts is required (invariant I1)")
	}
	en := &Engine{cur: rs, env: env{sets: o.Sets}, rates: newRateTable(), o: o, log: o.Logger, wake: make(chan struct{}, 1)}
	en.current.Store(rs)
	sets := o.Sets
	en.currentSets.Store(&sets)
	return en
}

// Swap installs rs before the next event: an atomic switch from one whole
// valid set to another. Rate counters of unchanged rules carry over. It
// never blocks; when called twice before the switch, the later set wins.
func (en *Engine) Swap(rs *RuleSet) {
	en.pendingRules.Store(rs)
	en.poke()
}

// SetSets installs new indicator sets before the next event (feed sync).
func (en *Engine) SetSets(s intel.Sets) {
	en.pendingSets.Store(&s)
	en.poke()
}

func (en *Engine) poke() {
	select {
	case en.wake <- struct{}{}:
	default:
	}
}

// Current returns the rule set in use.
func (en *Engine) Current() *RuleSet { return en.current.Load() }

// Sets returns the indicator sets in use.
func (en *Engine) Sets() intel.Sets { return *en.currentSets.Load() }

// Health returns the validator's warnings for the rule set, and one per
// feed set it names that is still empty (SPEC section 8). It speaks of
// what the next event will be matched with: a rule set or indicator sets
// waiting to be installed count, so the sets that feed sync loads at start,
// before Run, are not reported as empty (D-131).
func (en *Engine) Health() []string {
	rs, sets := en.pendingRules.Load(), en.pendingSets.Load()
	if rs == nil {
		rs = en.current.Load()
	}
	if sets == nil {
		sets = en.currentSets.Load()
	}
	return append(rs.Warnings(), rs.EmptySets(*sets)...)
}

// Stats returns a snapshot of the counters.
func (en *Engine) Stats() Stats {
	return Stats{
		Events: en.events.Load(), Allowed: en.allowed.Load(), Alerts: en.alerts.Load(), Escalations: en.escalations.Load(),
		Fallbacks: en.fallbacks.Load(), StoreDropped: en.storeDropped.Load(), RateEvicted: en.rateEvicted.Load(), Swaps: en.swaps.Load(),
	}
}

// install takes what waits. It stores the new value as current before it
// clears the pending one, so that Health never sees neither. When a later
// one came in between, the clearing fails, and its own wake installs it.
func (en *Engine) install() {
	rulesChanged := false
	if rs := en.pendingRules.Load(); rs != nil {
		en.cur = rs
		en.rates.retain(rs)
		en.current.Store(rs)
		en.pendingRules.CompareAndSwap(rs, nil)
		en.swaps.Add(1)
		rulesChanged = true
	}
	if s := en.pendingSets.Load(); s != nil {
		en.env.sets = *s
		en.currentSets.Store(s)
		en.pendingSets.CompareAndSwap(s, nil)
	}
	if rulesChanged && en.o.OnChange != nil {
		en.o.OnChange()
	}
}

// Run evaluates every event from in until in is closed. It never blocks
// on its outputs: the inbox and the store's bulk channel do not wait, and
// Escalate must not either (invariant I8).
func (en *Engine) Run(in <-chan event.Event) {
	var beat <-chan time.Time
	if en.o.Alive != nil {
		t := time.NewTicker(aliveEvery)
		defer t.Stop()
		beat = t.C
	}
	for {
		select {
		case e, ok := <-in:
			if !ok {
				return
			}
			en.Process(&e)
		case <-en.wake:
			en.install()
		case <-beat:
			en.o.Alive()
		}
	}
}

// aliveEvery is how often a stage marks its liveness.
const aliveEvery = 2 * time.Second

// Process evaluates one event and acts on its verdict.
func (en *Engine) Process(e *event.Event) Result {
	en.install()
	r := en.cur.eval(e, &en.env, en.rates)
	en.rateEvicted.Store(en.rates.evicted)
	en.events.Add(1)
	if en.o.Metrics != nil {
		en.o.Metrics.Add(e.TS, "verdicts", string(r.Verdict), 1)
	}
	switch r.Verdict {
	case Alert:
		en.alerts.Add(1)
		// I1: every alert verdict reaches the dispatcher's input, whatever
		// happens to its stored copy.
		en.o.Alerts.Put(candidate(e, r, false, ""))
		en.save(e, r)
	case Escalate:
		en.escalations.Add(1)
		en.save(e, r)
		reason := "no Tier 2 agent"
		if en.o.Escalate != nil {
			if en.o.Escalate(Escalation{Event: *e, Result: r}) {
				break
			}
			reason = "Tier 2 queue full"
		}
		// I3: an escalation Tier 2 cannot take still alerts, at the rule's
		// default severity.
		en.fallbacks.Add(1)
		en.o.Alerts.Put(candidate(e, r, true, reason))
	default:
		en.allowed.Add(1)
	}
	if en.o.OnVerdict != nil {
		en.o.OnVerdict(e, r)
	}
	return r
}

func candidate(e *event.Event, r Result, fallback bool, reason string) alert.Candidate {
	return alert.Candidate{
		Key: alert.KeyOf(e, r.RuleID), RuleVersion: r.Version, Severity: r.Severity, Tags: slices.Clone(r.Tags),
		Event: *e, AgentUnavailable: fallback, Reason: reason,
	}
}

// save stores a non-allow event and its verdict (SPEC section 8), or
// counts the drop.
func (en *Engine) save(e *event.Event, r Result) {
	if en.o.Store == nil {
		return
	}
	data, err := json.Marshal(e)
	if err != nil {
		en.log.Error("cannot encode event for the store", "id", e.ID, "err", err)
		return
	}
	row := store.EventRow{ID: e.ID, TS: e.TS, Type: string(e.Type), Direction: string(e.Direction), DeviceMAC: e.DeviceMAC, Data: data}
	v := store.VerdictRow{Tier: 1, Verdict: string(r.Verdict), Severity: string(r.Severity), RuleID: r.RuleID, RuleVersion: r.Version, TS: e.TS}
	if !en.o.Store.SaveTier1(row, v) {
		en.storeDropped.Add(1)
	}
}
