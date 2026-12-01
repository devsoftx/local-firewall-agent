// Package agent is Tier 2, the LLM agent (SPEC section 10): a bounded
// queue fed by Tier 1's escalations, grouping in event time, a verdict
// cache, the provider interface (adapters in subpackages), five read-only
// tools, per-job pseudonyms for internal identifiers, validation of the
// answer against the output schema and the guardrails, a daily budget, and
// the fallback to the rule's severity whenever no valid verdict comes.
package agent
