// Package rules is Tier 1, the deterministic rule engine (SPEC section 8):
// the rule model and its strict parser, the matchers, bounded rate
// counters, the engine that gives each event a verdict (first match wins,
// default allow) and hands alerts and escalations on without blocking, and
// the manager that keeps the stored rules (versions, seed upgrades, audit
// log) and Tier 1 in step.
package rules
