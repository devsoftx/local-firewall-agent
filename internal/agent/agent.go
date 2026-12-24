package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
	"github.com/devsoftx/local-firewall-agent/internal/rules"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// Store is the part of the store the agent uses: it writes its results,
// its calls and its proposals, and reads devices and stored events. It
// has no way to change rules, config or baselines (invariant I7).
type Store interface {
	SaveAgentResults(ctx context.Context, results []store.AgentResult) error
	SaveLLMUsage(ctx context.Context, u store.LLMUsage) error
	LLMUsageTotals(ctx context.Context, from, to time.Time) (int, int64, error)
	SaveProposal(ctx context.Context, p store.RuleProposal) error
	Device(ctx context.Context, mac string) (store.Device, bool, error)
	Devices(ctx context.Context) ([]store.Device, error)
	DeviceEvents(ctx context.Context, mac string, from, to time.Time, limit int) ([]store.StoredEvent, error)
	RelatedEvents(ctx context.Context, id string, window time.Duration, limit int) ([]store.StoredEvent, error)
}

// Counter adds to the per-minute metrics.
type Counter interface {
	Add(ts time.Time, metric, key string, delta int64)
}

// Options configures an Agent.
type Options struct {
	// Alive, when set, is called from a ticker in the main loop: the
	// watchdog's liveness mark (SPEC section 15).
	Alive        func()
	Config       config.LLM
	Provider     LLMProvider
	ProviderName string // for llm_usage
	Lookups      Lookups
	Store        Store
	Alerts       *alert.Inbox // the dispatcher's input; required (invariant I3)
	// Internal and LocalDomains say what is internal, for pseudonyms
	// (invariant I5).
	Internal     intel.Internal
	LocalDomains []string
	Sets         func() intel.Sets      // Tier 1's indicator sets, for matching indicators
	RuleName     func(id string) string // a rule's name, for context
	Clock        event.Clock            // event time: the grouping window and the verdict cache
	Wall         event.Clock            // wall time: budget days and timestamps
	IDs          event.IDGenerator      // job IDs
	Metrics      Counter
	Logger       *slog.Logger
}

// Stats are the agent's counters.
type Stats struct {
	Offered                 uint64 `json:"offered"`
	NotEscalations          uint64 `json:"not_escalations"` // refused (invariant I2)
	QueueFull               uint64 `json:"queue_full"`      // took the fallback (invariant I3)
	Jobs                    uint64 `json:"jobs"`
	Attached                uint64 `json:"attached"`
	CacheHits               uint64 `json:"cache_hits"`
	Alerted                 uint64 `json:"alerted"`
	Dismissed               uint64 `json:"dismissed"`
	Fallbacks               uint64 `json:"fallbacks"`
	Calls                   uint64 `json:"calls"`
	ToolCalls               uint64 `json:"tool_calls"`
	Invalid                 uint64 `json:"invalid_answers"`
	Refusals                uint64 `json:"refusals"`
	OverBudget              uint64 `json:"over_budget"`
	ProposalsStored         uint64 `json:"proposals_stored"`
	ProposalsAllowDiscarded uint64 `json:"proposals_allow_discarded"`
	ProposalsInvalid        uint64 `json:"proposals_invalid"`
	StoreErrors             uint64 `json:"store_errors"`
	Groups                  int    `json:"groups"`
}

// Bounds (invariant I8).
const (
	maxCache  = 4096
	storeWait = 10 * time.Second // a store write's limit, also at shutdown
)

// Agent is Tier 2 (SPEC section 10). Offer takes escalations from Tier 1
// without blocking; Run groups them, runs one job per group on a few
// workers, and hands the outcome to the dispatcher's input: an alert on a
// suspicious or malicious verdict, nothing on a benign one (the event stays
// stored as dismissed_by_agent), and the fallback alert at the rule's
// severity when no valid verdict comes (invariant I3).
type Agent struct {
	o      Options
	cfg    config.LLM
	log    *slog.Logger
	tools  []ToolSpec
	schema map[string]any

	mu     sync.RWMutex // guards closed against Offer
	closed bool
	offers chan rules.Escalation

	jobs    chan *job
	results chan jobDone
	budget  budget
	gen     atomic.Uint64 // bumped when the rule set changes

	// Dispatcher state, owned by Run's goroutine.
	groups       map[alert.Key]*group
	maxGroups    int
	pendingTotal int
	maxPending   int
	cache        map[string]cached
	cacheOrder   []string
	inflight     int

	offered, notEscalations, queueFull, jobsStarted, attached, cacheHits, alerted, dismissed, fallbacks             atomic.Uint64
	calls, toolCalls, invalid, refusals, overBudget, proposalsStored, proposalsAllow, proposalsInvalid, storeErrors atomic.Uint64

	groupCount atomic.Int64

	// The breaker: after breakerFailures failed calls in a row, jobs take
	// the fallback at once for breakerPause, so an outage cannot hold every
	// queued escalation for a job timeout each.
	failMu      sync.Mutex
	failures    int
	pausedUntil time.Time
}

const (
	breakerFailures = 3
	breakerPause    = time.Minute
)

type job struct {
	id     string
	sig    string
	first  rules.Escalation
	g      *group
	known  map[string]bool // event IDs shown to the model
	marks  string          // the indicator matches shown to the model; the worker's until the job is done
	queued time.Time       // wall time it entered the queue
}

type group struct {
	start   time.Time // the first event's time
	gen     uint64    // the rules it was judged under
	done    bool
	judged  event.Event // the event the verdict is about
	marks   string      // once done: the indicator matches it was judged with
	result  outcome
	pending []rules.Escalation
}

type cached struct {
	out   outcome
	at    time.Time
	gen   uint64
	marks string
}

type jobDone struct {
	job *job
	out outcome
}

// outcome is a job's result, shared by the events of its group.
type outcome struct {
	jobID       string
	disposition string // store.Alerted, store.DismissedByAgent, store.Fallback
	verdict     string
	severity    string
	confidence  float64
	summary     string
	evidence    []string
	action      string
	reason      string
	model       string
}

func fallback(reason string) outcome { return outcome{disposition: store.Fallback, reason: reason} }

// New returns an agent. Call Start, then Run.
func New(o Options) (*Agent, error) {
	switch {
	case o.Provider == nil:
		return nil, errors.New("agent: no provider")
	case o.Alerts == nil:
		return nil, errors.New("agent: Options.Alerts is required (invariant I3)")
	case o.Store == nil || o.Lookups == nil:
		return nil, errors.New("agent: Options.Store and Options.Lookups are required")
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Clock == nil {
		o.Clock = event.SystemClock{}
	}
	if o.Wall == nil {
		o.Wall = event.SystemClock{}
	}
	if o.IDs == nil {
		o.IDs = event.NewSecureIDs()
	}
	c := o.Config
	q := max(c.Queue, 1)
	a := &Agent{
		o: o, cfg: c, log: o.Logger, tools: ToolSpecs(), schema: OutputSchema(),
		offers: make(chan rules.Escalation, q), jobs: make(chan *job, q), results: make(chan jobDone, max(c.Workers, 1)),
		budget: budget{wall: o.Wall, maxCalls: c.Budget.CallsPerDay, maxTokens: c.Budget.TokensPerDay},
		groups: map[alert.Key]*group{}, cache: map[string]cached{},
		// Every running group fits, with room for finished ones that late
		// events may still attach to.
		maxGroups: q + max(c.Workers, 1) + 4096, maxPending: 4 * q,
	}
	return a, nil
}

// Start reads today's LLM use from the store, so a restart does not reset
// the budget.
func (a *Agent) Start(ctx context.Context) error {
	day := utcDay(a.o.Wall.Now())
	calls, tokens, err := a.o.Store.LLMUsageTotals(ctx, day, day.Add(24*time.Hour))
	if err != nil {
		return fmt.Errorf("agent: today's LLM use: %w", err)
	}
	a.budget.set(calls, tokens)
	return nil
}

// Offer hands an escalation to Tier 2 without blocking (invariant I8) and
// reports whether it was taken. False means the queue is full or the agent
// is closed: Tier 1 then takes the fallback path (invariant I3). Anything
// but an escalation is refused and counted (invariant I2), and reported as
// taken, since there is nothing to fall back to.
func (a *Agent) Offer(esc rules.Escalation) bool {
	if esc.Result.Verdict != rules.Escalate {
		a.notEscalations.Add(1)
		return true
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.closed {
		a.queueFull.Add(1)
		return false
	}
	select {
	case a.offers <- esc:
		a.offered.Add(1)
		return true
	default:
		a.queueFull.Add(1)
		return false
	}
}

// Close ends the input. Run then handles what is queued, waits for the
// running jobs, and returns. Call it after Tier 1 has stopped.
func (a *Agent) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.closed {
		a.closed = true
		close(a.offers)
	}
}

// Invalidate clears the verdict cache: the rule set changed (SPEC section
// 10). A feed sync does not come here: a verdict is reused only for an event
// with the same indicator matches (marksOf). Safe from any goroutine; it
// never blocks.
func (a *Agent) Invalidate() { a.gen.Add(1) }

// Run dispatches until Close and the last job is done. Cancelling ctx
// cancels the running jobs, which then take the fallback; Run still
// returns only after Close.
func (a *Agent) Run(ctx context.Context) {
	jobCtx, cancelJobs := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelJobs()
	var wg sync.WaitGroup
	for range max(a.cfg.Workers, 1) {
		wg.Go(func() {
			for j := range a.jobs {
				a.results <- a.work(jobCtx, j)
			}
		})
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	beat := time.NewTicker(2 * time.Second)
	defer beat.Stop()
	offers, done := a.offers, ctx.Done()
	for offers != nil || a.inflight > 0 {
		select {
		case esc, ok := <-offers:
			if !ok {
				offers = nil
				continue
			}
			a.handle(ctx, esc)
		case d := <-a.results:
			a.inflight--
			a.finish(ctx, d)
		case <-ticker.C:
			a.expire()
		case <-beat.C:
			if a.o.Alive != nil {
				a.o.Alive()
			}
		case <-done:
			done = nil
			cancelJobs()
		}
	}
	close(a.jobs)
	wg.Wait()
}

func within(ts, start time.Time, window time.Duration) bool {
	d := ts.Sub(start)
	return d < window && d > -window
}

// signature identifies groups that may share a cached verdict.
func signature(esc rules.Escalation) string {
	e := &esc.Event
	k := alert.KeyOf(e, esc.Result.RuleID)
	return fmt.Sprintf("%s|%d|%s|%s|%s|%s|%s|%s|%d", k.Rule, esc.Result.Version, k.Device, k.Destination, e.DstIP, e.Type, e.Direction, e.Proto, e.DstPort)
}

// marksOf is the event's indicator matches now, in a form to compare with
// those the model was shown, so that no verdict outlives a listing that
// touches it (D-135).
func (a *Agent) marksOf(e *event.Event) string { return encodeMarks(a.indicatorMatches(e)) }

func encodeMarks(m []map[string]any) string {
	if len(m) == 0 {
		return ""
	}
	b, _ := json.Marshal(m) // strings only, and map keys are sorted
	return string(b)
}

// handle is SPEC section 10's steps 1 and 2 for one escalation: attach it
// to its group, reuse a cached verdict, or start a job.
func (a *Agent) handle(ctx context.Context, esc rules.Escalation) {
	e := &esc.Event
	key := alert.KeyOf(e, esc.Result.RuleID)
	// A group asks whether a sync touched the event that was judged, not
	// whether this one matches alike: a scan from many listed sources would
	// otherwise be a job for each.
	if g := a.groups[key]; g != nil && within(e.TS, g.start, a.cfg.GroupWindow) && (!g.done || g.gen == a.gen.Load() && g.marks == a.marksOf(&g.judged)) {
		a.attached.Add(1)
		switch {
		case g.done:
			a.apply(ctx, g.result, []rules.Escalation{esc})
		case a.pendingTotal >= a.maxPending:
			a.apply(ctx, fallback("too many events waiting for Tier 2 verdicts"), []rules.Escalation{esc})
		default:
			g.pending = append(g.pending, esc)
			a.pendingTotal++
		}
		return
	}
	sig, marks := signature(esc), a.marksOf(e)
	if c, ok := a.cache[sig]; ok && c.gen == a.gen.Load() && c.marks == marks && within(e.TS, c.at, a.cfg.CacheTTL) {
		a.cacheHits.Add(1)
		if a.roomForGroup() {
			a.setGroup(key, &group{start: e.TS, gen: c.gen, done: true, judged: *e, marks: c.marks, result: c.out})
		}
		a.apply(ctx, c.out, []rules.Escalation{esc})
		return
	}
	if !a.roomForGroup() {
		a.apply(ctx, fallback("too many Tier 2 groups"), []rules.Escalation{esc})
		return
	}
	g := &group{start: e.TS, gen: a.gen.Load(), judged: *e}
	j := &job{id: a.o.IDs.NewID(a.o.Wall.Now()), sig: sig, first: esc, g: g, known: map[string]bool{}, marks: marks, queued: a.o.Wall.Now()}
	select {
	case a.jobs <- j:
		a.inflight++
		a.jobsStarted.Add(1)
		a.setGroup(key, g)
	default:
		a.queueFull.Add(1)
		a.apply(ctx, fallback("Tier 2 queue full"), []rules.Escalation{esc})
	}
}

func (a *Agent) setGroup(key alert.Key, g *group) {
	a.groups[key] = g
	a.groupCount.Store(int64(len(a.groups)))
}

// roomForGroup makes room for one more group if it can: expired groups go
// first, then the oldest finished one. Running groups always stay.
func (a *Agent) roomForGroup() bool {
	if len(a.groups) < a.maxGroups {
		return true
	}
	a.expire()
	if len(a.groups) < a.maxGroups {
		return true
	}
	var oldest alert.Key
	var at time.Time
	found := false
	for k, g := range a.groups {
		if g.done && (!found || g.start.Before(at)) {
			oldest, at, found = k, g.start, true
		}
	}
	if found {
		delete(a.groups, oldest)
		a.groupCount.Store(int64(len(a.groups)))
	}
	return found
}

// expire forgets finished groups whose window has passed.
func (a *Agent) expire() {
	now := a.o.Clock.Now()
	for k, g := range a.groups {
		if g.done && now.Sub(g.start) >= a.cfg.GroupWindow {
			delete(a.groups, k)
		}
	}
	a.groupCount.Store(int64(len(a.groups)))
}

// finish applies a job's outcome to its group's events and caches it.
func (a *Agent) finish(ctx context.Context, d jobDone) {
	g := d.job.g
	g.done, g.marks, g.result = true, d.job.marks, d.out
	evs := append([]rules.Escalation{d.job.first}, g.pending...)
	a.pendingTotal -= len(g.pending)
	g.pending = nil
	a.conclude(ctx, d.out, evs, true)
	if d.out.disposition != store.Fallback && g.gen == a.gen.Load() {
		a.cachePut(d.job.sig, d.job.first.Event.TS, d.job.marks, d.out)
	}
}

func (a *Agent) cachePut(sig string, at time.Time, marks string, out outcome) {
	if _, ok := a.cache[sig]; !ok {
		for len(a.cacheOrder) >= maxCache {
			delete(a.cache, a.cacheOrder[0])
			a.cacheOrder = a.cacheOrder[1:]
		}
		a.cacheOrder = append(a.cacheOrder, sig)
	}
	a.cache[sig] = cached{out: out, at: at, gen: a.gen.Load(), marks: marks}
}

// apply is conclude for events that share a verdict given before, or that
// take the fallback without a job.
func (a *Agent) apply(ctx context.Context, out outcome, escs []rules.Escalation) {
	a.conclude(ctx, out, escs, false)
}

// conclude hands an outcome's alerts to the dispatcher's input, which never
// blocks, then stores the results with their events. With reviewed, the
// outcome is a job's that just ended: a verdict goes along as a review, for
// the channels that ask for one (SPEC section 11).
func (a *Agent) conclude(ctx context.Context, out outcome, escs []rules.Escalation, reviewed bool) {
	now := a.o.Wall.Now()
	results := make([]store.AgentResult, 0, len(escs))
	var cands []alert.Candidate
	var review alert.Review
	for i, esc := range escs {
		e, r := esc.Event, esc.Result
		sev := alert.Severity(out.severity)
		if out.disposition == store.Fallback || sev.Rank() < r.Severity.Rank() {
			sev = r.Severity // never below the rule's (invariant I2), and the rule's for the fallback (I3)
		}
		c := alert.Candidate{Key: alert.KeyOf(&e, r.RuleID), RuleVersion: r.Version, Severity: sev, Tags: slices.Clone(r.Tags), Event: e}
		if i == 0 {
			review = alert.Review{Rule: c.Key.Rule, Device: c.Key.Device, Destination: c.Key.Destination,
				Events: len(escs), Agent: *out.agentVerdict(), Event: &e}
			if out.disposition == store.Alerted {
				review.Severity = sev
			}
		}
		switch out.disposition {
		case store.Alerted:
			c.Agent = out.agentVerdict()
			cands = append(cands, c)
			a.alerted.Add(1)
			a.count("alerted")
		case store.Fallback:
			c.AgentUnavailable, c.Reason = true, out.reason
			cands = append(cands, c)
			a.fallbacks.Add(1)
			a.count("fallback")
		default:
			a.dismissed.Add(1)
			a.count("dismissed")
		}
		data, err := json.Marshal(&e)
		if err != nil {
			a.log.Error("cannot encode event for the store", "id", e.ID, "err", err)
			continue
		}
		results = append(results, store.AgentResult{
			Event: store.EventRow{ID: e.ID, TS: e.TS, Type: string(e.Type), Direction: string(e.Direction), DeviceMAC: e.DeviceMAC, Data: data},
			JobID: out.jobID, TS: now, Disposition: out.disposition, Verdict: out.verdict, Severity: string(sev),
			Confidence: out.confidence, Summary: out.summary, Evidence: out.evidence, RecommendedAction: out.action,
			Reason: out.reason, Model: out.model, RuleID: r.RuleID, RuleVersion: r.Version,
		})
	}
	if reviewed && out.disposition == store.Alerted {
		a.o.Alerts.PutReviewed(cands, review)
	} else {
		for _, c := range cands {
			a.o.Alerts.Put(c)
		}
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeWait)
	defer cancel()
	if err := a.o.Store.SaveAgentResults(wctx, results); err != nil {
		a.storeErrors.Add(1)
		a.log.Error("Tier 2 results not stored", "events", len(results), "err", err)
		if out.disposition == store.DismissedByAgent {
			// A dismissal that is not stored would leave no trace of the
			// event (invariant I2): it alerts instead.
			a.apply(ctx, fallback("the dismissal could not be stored"), escs)
			return
		}
	}
	if reviewed && out.disposition == store.DismissedByAgent {
		a.o.Alerts.PutReviewed(nil, review) // only once the dismissal stands
	}
}

// agentVerdict is the part of the outcome an alert or a review carries.
func (o outcome) agentVerdict() *alert.AgentVerdict {
	return &alert.AgentVerdict{JobID: o.jobID, Verdict: o.verdict, Confidence: o.confidence, Summary: o.summary,
		Evidence: slices.Clone(o.evidence), RecommendedAction: o.action, Model: o.model}
}

func (a *Agent) count(key string) {
	if a.o.Metrics != nil {
		a.o.Metrics.Add(a.o.Wall.Now(), "agent", key, 1)
	}
}

// work runs one job within the job timeout.
func (a *Agent) work(ctx context.Context, j *job) jobDone {
	ctx, cancel := context.WithTimeout(ctx, a.cfg.JobTimeout)
	defer cancel()
	var out outcome
	if a.o.Wall.Now().Sub(j.queued) > a.cfg.JobTimeout {
		// A job that waited a whole job timeout for a worker alerts now
		// rather than later (invariant I3).
		out = fallback("the job waited too long for a worker")
	} else {
		out = a.runJob(ctx, j)
	}
	out.jobID = j.id
	return jobDone{job: j, out: out}
}

// runJob is SPEC section 10's steps 3 to 6: budget, context, calls with
// tool rounds, and validation, retried once.
func (a *Agent) runJob(ctx context.Context, j *job) outcome {
	ps := NewPseudonyms(a.o.Internal, a.o.LocalDomains)
	data, err := a.buildContext(ctx, j, ps)
	if err != nil {
		a.log.Error("Tier 2 context not built", "job", j.id, "err", err)
		return fallback("the context could not be built")
	}
	tb := &toolbox{a: a, ps: ps, known: j.known, ref: j.first.Event.TS}
	msgs := []Message{{Role: User, Text: userMessage(data)}}
	model := a.cfg.Model
	rounds, retried := 0, false
	for {
		if ctx.Err() != nil {
			return fallback("the job timed out")
		}
		if a.paused() {
			return fallback("the LLM failed repeatedly; Tier 2 is paused")
		}
		if !a.budget.take() {
			a.overBudget.Add(1)
			return fallback("over the daily LLM budget")
		}
		req := Request{System: systemPrompt, Messages: msgs, Tools: a.tools, NoTools: rounds >= a.cfg.MaxToolRounds, Output: a.schema}
		t0 := time.Now()
		resp, err := a.o.Provider.Complete(ctx, req)
		latency := time.Since(t0)
		a.calls.Add(1)
		a.budget.add(resp.Usage.InputTokens + resp.Usage.OutputTokens)
		if resp.Model != "" {
			model = resp.Model
		}
		a.recordUsage(ctx, j, resp, model, latency, err)
		a.callDone(err)
		if err != nil {
			if ctx.Err() != nil {
				return fallback("the job timed out")
			}
			a.log.Warn("Tier 2 call failed", "job", j.id, "err", intel.Clean(err.Error(), 300))
			return fallback("the LLM call failed")
		}
		switch resp.Stop {
		case StopToolUse:
			if len(resp.ToolCalls) == 0 {
				break
			}
			if rounds >= a.cfg.MaxToolRounds {
				return fallback("the model asked for more tool rounds than allowed")
			}
			rounds++
			msgs = append(msgs, Message{Role: Assistant, Turn: resp.Turn}, Message{Role: User, ToolResults: tb.run(ctx, resp.ToolCalls)})
			continue
		case StopRefusal:
			a.refusals.Add(1)
			return fallback("the model declined to answer")
		case StopOther:
			// Not a finished answer, whatever its text looks like (Claude
			// Sonnet 5.6's schema_enforcement_failed, for one). It is
			// discarded, not shown to the model, and the call made once more.
			a.rejected(j, model, "it stopped for an unknown reason", retried)
			if retried {
				return fallback("the answer was invalid twice")
			}
			retried = true
			continue
		}
		out, reason := ParseOutput(resp.Text)
		if resp.Stop == StopMaxTokens {
			reason = "the answer was cut off at max_tokens"
		}
		if reason != "" {
			a.rejected(j, model, reason, retried)
			if retried {
				return fallback("the answer was invalid twice")
			}
			retried = true
			msgs = append(msgs, Message{Role: Assistant, Turn: resp.Turn}, Message{Role: User, Text: retryMessage(reason)})
			continue
		}
		return a.accept(ctx, j, ps, out, model)
	}
}

// rejected counts and logs an answer that cannot be used. why is in fixed
// words, never the model's text (invariant I6).
func (a *Agent) rejected(j *job, model, why string, again bool) {
	a.invalid.Add(1)
	a.log.Info("Tier 2 answer rejected", "job", j.id, "model", intel.Clean(model, 80), "why", why, "second", again)
}

// accept applies the guardrails, stores a suggested rule as a proposal,
// and maps pseudonyms back in the text the owner will read.
func (a *Agent) accept(ctx context.Context, j *job, ps *Pseudonyms, out Output, model string) outcome {
	out, changed := Guard(out, j.first.Result.Severity)
	a.proposal(ctx, j, ps, out.SuggestedRule)
	restore := func(s string, n int) string { return intel.Clean(ps.Restore(s), n) }
	evidence := make([]string, 0, len(out.Evidence))
	for _, e := range out.Evidence {
		evidence = append(evidence, restore(e, 4*maxEvidenceLen))
	}
	o := outcome{
		disposition: store.Alerted, verdict: out.Verdict, severity: out.Severity, confidence: out.Confidence,
		summary: restore(out.Summary, 4*maxSummary), evidence: evidence, action: restore(out.RecommendedAction, 4*maxAction),
		reason: strings.Join(changed, "; "), model: intel.Clean(model, 100),
	}
	if out.Verdict == Benign {
		o.disposition = store.DismissedByAgent
	}
	return o
}

// proposal stores a suggested rule as a pending proposal, never as a rule
// (invariant I7). A proposal whose verdict is allow is discarded and
// counted: hostile input could steer the model into allowing its own
// infrastructure (SPEC section 10). So is one that does not parse.
func (a *Agent) proposal(ctx context.Context, j *job, ps *Pseudonyms, text *string) {
	if text == nil {
		return
	}
	body := stripControls(ps.Restore(*text))
	r, err := rules.ParseRule("proposal", []byte(body))
	if err == nil && r.Verdict == rules.Allow {
		a.proposalsAllow.Add(1)
		a.count("proposal_allow_discarded")
		a.log.Warn("Tier 2 proposed an allow rule; discarded", "job", j.id, "rule", intel.Clean(r.ID, 40))
		return
	}
	if err == nil {
		_, err = rules.Compile([]rules.Rule{r})
	}
	switch {
	case err != nil:
	case !r.Enabled || r.SeedVersion != 0:
		err = errors.New("a proposal must be enabled and carry no seed_version")
	case a.o.RuleName != nil && a.o.RuleName(r.ID) != "":
		// Approving it would replace a rule in use, a seed rule perhaps.
		err = errors.New("the rule ID is in use")
	}
	if err != nil {
		a.proposalsInvalid.Add(1)
		a.log.Info("Tier 2 proposed a rule that is not valid; discarded", "job", j.id, "why", intel.Clean(err.Error(), 200))
		return
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeWait)
	defer cancel()
	err = a.o.Store.SaveProposal(wctx, store.RuleProposal{TS: a.o.Wall.Now(), JobID: j.id, EventID: j.first.Event.ID, RuleID: r.ID, Body: body})
	if err != nil {
		a.storeErrors.Add(1)
		a.log.Error("rule proposal not stored", "job", j.id, "err", err)
		return
	}
	a.proposalsStored.Add(1)
}

// stripControls removes control and bidirectional formatting characters,
// keeping newlines and tabs (YAML needs them).
func stripControls(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e || r == 0x200f:
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
}

// recordUsage writes one llm_usage row (SPEC section 10).
func (a *Agent) recordUsage(ctx context.Context, j *job, resp Response, model string, latency time.Duration, callErr error) {
	outcome := string(resp.Stop)
	switch {
	case callErr != nil && ctx.Err() != nil:
		outcome = "timeout"
	case callErr != nil:
		outcome = "error"
	case resp.Stop == StopOther || resp.Stop == "":
		outcome = "answer"
	}
	u := store.LLMUsage{TS: a.o.Wall.Now(), JobID: j.id, Provider: a.o.ProviderName, Model: intel.Clean(model, 100),
		InputTokens: resp.Usage.InputTokens, OutputTokens: resp.Usage.OutputTokens, Latency: latency,
		ToolCalls: len(resp.ToolCalls), Outcome: outcome}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeWait)
	defer cancel()
	if err := a.o.Store.SaveLLMUsage(wctx, u); err != nil {
		a.storeErrors.Add(1)
		a.log.Error("LLM usage not stored", "job", j.id, "err", err)
	}
}

// Stats returns a snapshot of the counters.
func (a *Agent) Stats() Stats {
	return Stats{
		Offered: a.offered.Load(), NotEscalations: a.notEscalations.Load(), QueueFull: a.queueFull.Load(), Jobs: a.jobsStarted.Load(),
		Attached: a.attached.Load(), CacheHits: a.cacheHits.Load(), Alerted: a.alerted.Load(), Dismissed: a.dismissed.Load(),
		Fallbacks: a.fallbacks.Load(), Calls: a.calls.Load(), ToolCalls: a.toolCalls.Load(), Invalid: a.invalid.Load(),
		Refusals: a.refusals.Load(), OverBudget: a.overBudget.Load(), ProposalsStored: a.proposalsStored.Load(),
		ProposalsAllowDiscarded: a.proposalsAllow.Load(), ProposalsInvalid: a.proposalsInvalid.Load(),
		StoreErrors: a.storeErrors.Load(), Groups: int(a.groupCount.Load()),
	}
}

// Health returns a warning while the daily budget is used up.
func (a *Agent) Health() []string {
	calls, tokens, over := a.budget.state()
	if !over {
		return nil
	}
	return []string{fmt.Sprintf("Tier 2 is over its daily LLM budget (%d calls, %d tokens used); escalations alert at their rules' severity until 00:00 UTC", calls, tokens)}
}

// budget counts calls and tokens per UTC day (SPEC section 10, step 3).
// Calls running at once may take the token count a little past its
// ceiling; no call starts once it is reached.
type budget struct {
	mu        sync.Mutex
	wall      event.Clock
	maxCalls  int
	maxTokens int64
	day       time.Time
	calls     int
	tokens    int64
}

func utcDay(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

func (b *budget) roll() {
	if d := utcDay(b.wall.Now()); !d.Equal(b.day) {
		b.day, b.calls, b.tokens = d, 0, 0
	}
}

func (b *budget) set(calls int, tokens int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll()
	b.calls, b.tokens = calls, tokens
}

// take uses one call if the day's ceilings allow it.
func (b *budget) take() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll()
	if b.calls >= b.maxCalls || b.tokens >= b.maxTokens {
		return false
	}
	b.calls++
	return true
}

func (b *budget) add(tokens int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll()
	b.tokens += max(tokens, 0)
}

func (b *budget) state() (int, int64, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll()
	return b.calls, b.tokens, b.calls >= b.maxCalls || b.tokens >= b.maxTokens
}

// paused reports whether the breaker is open.
func (a *Agent) paused() bool {
	a.failMu.Lock()
	defer a.failMu.Unlock()
	return a.o.Wall.Now().Before(a.pausedUntil)
}

// callDone counts a call's failure, or resets the count on success.
func (a *Agent) callDone(err error) {
	a.failMu.Lock()
	defer a.failMu.Unlock()
	if err == nil {
		a.failures = 0
		return
	}
	a.failures++
	if a.failures >= breakerFailures {
		a.failures = 0
		a.pausedUntil = a.o.Wall.Now().Add(breakerPause)
		a.log.Warn("the LLM failed repeatedly; Tier 2 takes the fallback for a while", "pause", breakerPause)
	}
}
