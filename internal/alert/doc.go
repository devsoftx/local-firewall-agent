// Package alert is the dispatcher's side of alerting (SPEC section 11). M3
// provides its input: the bounded inbox keyed by dedupe key that Tier 1 and
// the fallback path hand alerts to. The dispatcher itself (dedupe against
// stored alerts, states, digest, the overflow alert, the webhook and SMTP
// notifiers) comes in M6.
package alert
