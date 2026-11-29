// Package intel is LFA's threat intelligence (SPEC section 9): the
// allowlisted dialer and HTTP client every outbound connection goes
// through (invariant I4), the connector registry, feed sync into indicator
// sets and the KEV and OUI data, and the lookups the agent will use (M5),
// with their argument checks (I5), cache and quotas. Indicator sets are
// what Tier 1 rules match with in_set.
package intel
