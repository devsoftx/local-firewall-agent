package rules

import (
	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
)

// DryRunChange is an event whose verdict a rule change would change.
type DryRunChange struct {
	Event    event.Event
	Current  Result
	Proposed Result
}

// DryRunResult says what a rule change would have done to past events.
type DryRunResult struct {
	Events  int
	Changed []DryRunChange // at most the limit given; Differ counts them all
	Differ  int
	// Verdicts counts each set's verdicts over the events.
	Current, Proposed map[Verdict]int
}

// DryRun runs the current and the proposed rule sets over events, in
// order, each with fresh rate counters, and reports where their verdicts
// differ (SPEC section 13). Nothing is stored and nothing alerts: each set
// runs on an engine of its own whose alerts go nowhere.
func DryRun(current, proposed *RuleSet, sets intel.Sets, events []event.Event, limit int) DryRunResult {
	run := func(rs *RuleSet) *Engine {
		return NewEngine(rs, Options{Sets: sets, Alerts: alert.NewInbox(16)})
	}
	cur, next := run(current), run(proposed)
	out := DryRunResult{Events: len(events), Current: map[Verdict]int{}, Proposed: map[Verdict]int{}}
	for i := range events {
		a, b := events[i], events[i] // each engine may annotate its own copy
		ra, rb := cur.Process(&a), next.Process(&b)
		out.Current[ra.Verdict]++
		out.Proposed[rb.Verdict]++
		if ra.Verdict != rb.Verdict || ra.RuleID != rb.RuleID || ra.Severity != rb.Severity {
			out.Differ++
			if len(out.Changed) < limit {
				out.Changed = append(out.Changed, DryRunChange{Event: events[i], Current: ra, Proposed: rb})
			}
		}
		// Each engine's inbox is drained so it never holds old events.
		cur.o.Alerts.Take()
		next.o.Alerts.Take()
	}
	return out
}
