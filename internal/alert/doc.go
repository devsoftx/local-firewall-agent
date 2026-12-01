// Package alert is alerting (SPEC section 11): the dispatcher's input, the
// dispatcher, and the notifiers.
//
//   - inbox.go: the bounded input keyed by (device, rule, destination) that
//     Tier 1, Tier 2 and the fallback path hand alerts to. It never blocks
//     and counts what it cannot hold (invariants I1, I8).
//   - dispatcher.go: stores every alert or adds to an existing one's count
//     within the dedupe window, raises the overflow alert, keeps states,
//     and routes notifications: at once, or in the hourly digest for
//     fallback alerts at or below the digest severity.
//   - deliver.go: one bounded queue and worker per channel, with retries
//     and backoff, so a failing channel never stalls the dispatcher.
//   - webhook.go and smtp.go: the two notifiers, which connect only through
//     the allowlisted dialer (invariant I4); render.go: the email's text.
package alert
