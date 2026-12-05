package rules

import (
	"cmp"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
)

// pred is a compiled condition.
type pred func(*event.Event, *env) bool

// env is what conditions read besides the event: the indicator sets.
type env struct {
	sets intel.Sets
}

// compiled is a rule ready to run.
type compiled struct {
	rule     *Rule
	types    uint8 // event types it can match (bit per type); 0 means all
	cond     pred  // every condition except rate
	rate     *rateSpec
	stateKey string   // rate state survives a reload while this is unchanged
	claims   []string // the fields it names that a device fills in itself
	repeats  bool     // it can match, or count, a repeated device_seen
}

// RuleSet is a validated, compiled, immutable set of rules. Tier 1 swaps a
// whole RuleSet at once (SPEC section 8).
type RuleSet struct {
	rules    []*compiled // enabled rules, in evaluation order
	all      []Rule      // every rule, sorted by priority then ID
	warnings []string
	setsUsed map[string][]string // set name -> IDs of enabled rules naming it
}

// Rules returns every rule in the set, enabled or not, in evaluation order.
func (rs *RuleSet) Rules() []Rule { return slices.Clone(rs.all) }

// Warnings returns the validator's warnings: problems that do not make the
// set invalid, such as an allow rule that runs before an alert rule.
func (rs *RuleSet) Warnings() []string { return slices.Clone(rs.warnings) }

// Len returns the number of enabled rules.
func (rs *RuleSet) Len() int { return len(rs.rules) }

// EmptySets returns a health warning for each feed set that an enabled rule
// names and that has not synced yet: valid, but empty (SPEC section 8). A
// set that synced empty raises none; the feed has nothing to list.
func (rs *RuleSet) EmptySets(sets intel.Sets) []string {
	var out []string
	for _, info := range intel.Catalog() {
		ids, ok := rs.setsUsed[info.Name]
		if !ok || !info.Feed || sets.Synced(info.Name) {
			continue
		}
		out = append(out, fmt.Sprintf("indicator set %s is empty (not synced yet); %s cannot match it", info.Name, strings.Join(ids, ", ")))
	}
	return out
}

// Compile validates rules as one set and compiles it. Any invalid rule
// makes the whole set invalid: the error lists every problem, and the
// caller keeps its previous set (SPEC section 8).
func Compile(rules []Rule) (*RuleSet, error) {
	if len(rules) > MaxRules {
		return nil, fmt.Errorf("more than %d rules", MaxRules)
	}
	rs := &RuleSet{all: slices.Clone(rules), setsUsed: map[string][]string{}}
	slices.SortStableFunc(rs.all, func(a, b Rule) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), strings.Compare(a.ID, b.ID))
	})
	var errs []error
	ids := map[string]string{}
	for i := range rs.all {
		r := &rs.all[i]
		if prev, dup := ids[r.ID]; dup && r.ID != "" {
			errs = append(errs, fmt.Errorf("%s: id %s is already used by %s", r.Where(), r.ID, prev))
			continue
		}
		ids[r.ID] = r.Where()
		c, used, err := compileRule(r)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if r.Enabled {
			rs.rules = append(rs.rules, c)
			for _, s := range used {
				if !slices.Contains(rs.setsUsed[s], r.ID) {
					rs.setsUsed[s] = append(rs.setsUsed[s], r.ID)
				}
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	rs.warnings = slices.Concat(shadowWarnings(rs.rules), claimWarnings(rs.rules), repeatWarnings(rs.rules))
	return rs, nil
}

// shadowWarnings warns when an allow or escalate rule runs before an alert
// rule: first match wins, so an event both match is not alerted (SPEC
// section 8 requires the allow case; escalate is the same risk, since Tier
// 2 may dismiss what the alert rule would have raised).
func shadowWarnings(rules []*compiled) []string {
	var out []string
	for i, a := range rules {
		if a.rule.Verdict == Alert {
			continue
		}
		var later []string
		for _, b := range rules[i+1:] {
			if b.rule.Verdict == Alert {
				later = append(later, fmt.Sprintf("%s (priority %d)", b.rule.ID, b.rule.Priority))
			}
		}
		if len(later) == 0 {
			continue
		}
		if len(later) > 3 {
			later = append(later[:3], fmt.Sprintf("%d more", len(later)-3))
		}
		out = append(out, fmt.Sprintf("%s (%s, priority %d) runs before alert rule %s: an event that both match gets %s, not alert",
			a.rule.Where(), a.rule.Verdict, a.rule.Priority, strings.Join(later, ", "), a.rule.Verdict))
	}
	return out
}

// claimWarnings warns when an allow rule relies on what a device, or a
// server, says about itself: a compromised device can say anything, so it
// could allow its own traffic (SPEC sections 6 and 7).
func claimWarnings(rules []*compiled) []string {
	var out []string
	for _, c := range rules {
		if c.rule.Verdict == Allow && len(c.claims) > 0 {
			out = append(out, fmt.Sprintf("%s (allow) matches %s, which the sender writes or shapes itself: any device or server can claim the same and be allowed",
				c.rule.Where(), strings.Join(c.claims, ", ")))
		}
	}
	return out
}

// compiler holds one rule's compile state.
type compiler struct {
	claims []string
	rule   *Rule
	types  []event.Type // from the top-level event condition; nil means all
	sets   []string
	errs   []error
}

func (c *compiler) fail(n *yaml.Node, path, format string, args ...any) {
	where := c.rule.Where()
	if n != nil && c.rule.src != "" {
		where = fmt.Sprintf("%s (%s:%d)", c.rule.ID, c.rule.src, n.Line)
	}
	if path != "" {
		path += ": "
	}
	c.errs = append(c.errs, fmt.Errorf("%s: when: %s%s", where, path, fmt.Sprintf(format, args...)))
}

func compileRule(r *Rule) (*compiled, []string, error) {
	if err := r.check(); err != nil {
		return nil, nil, err
	}
	c := &compiler{rule: r}
	if r.When.Kind != yaml.MappingNode {
		c.fail(r.When, "", "must be a mapping of conditions")
		return nil, nil, errors.Join(c.errs...)
	}
	c.types = c.eventTypes(r.When)
	out := &compiled{rule: r}
	for _, t := range c.types {
		out.types |= typeBit(t)
	}
	var rep outcome
	out.cond, out.rate, rep = c.mapping(r.When, 0, true)
	out.claims = c.claims
	if len(c.errs) > 0 {
		return nil, nil, errors.Join(c.errs...)
	}
	out.repeats = rep.yes && (out.rate == nil || !out.rate.skipsRepeats)
	if out.rate != nil {
		body, _ := yaml.Marshal(r.When)
		h := fnv.New64a()
		h.Write(body)
		out.stateKey = fmt.Sprintf("%s@%x", r.ID, h.Sum64())
	}
	return out, c.sets, nil
}

func typeBit(t event.Type) uint8 {
	i := slices.Index(eventTypes, string(t))
	if i < 0 {
		return 0
	}
	return 1 << i
}

// eventTypes reads a top-level event condition ("event: flow_end" or
// "event: { in: [...] }"); it limits the fields the rule may name.
func (c *compiler) eventTypes(when *yaml.Node) []event.Type {
	for i := 0; i+1 < len(when.Content); i += 2 {
		if when.Content[i].Value != "event" {
			continue
		}
		v := when.Content[i+1]
		var vals []*yaml.Node
		switch v.Kind {
		case yaml.ScalarNode:
			vals = []*yaml.Node{v}
		case yaml.MappingNode:
			if len(v.Content) == 2 && v.Content[0].Value == "in" && v.Content[1].Kind == yaml.SequenceNode {
				vals = v.Content[1].Content
			}
		}
		var out []event.Type
		for _, n := range vals {
			if !slices.Contains(eventTypes, n.Value) {
				return nil // reported by the matcher
			}
			out = append(out, event.Type(n.Value))
		}
		return out
	}
	return nil
}

// mapping compiles a mapping of conditions, all of which must hold. The
// outcome is theirs for a repeated device_seen.
func (c *compiler) mapping(n *yaml.Node, depth int, top bool) (pred, *rateSpec, outcome) {
	if depth > maxDepth {
		c.fail(n, "", "nested more than %d levels", maxDepth)
		return nil, nil, outcome{}
	}
	if len(n.Content) == 0 {
		c.fail(n, "", "an empty set of conditions")
		return nil, nil, outcome{}
	}
	if len(n.Content)/2 > maxConditions {
		c.fail(n, "", "more than %d conditions in one mapping", maxConditions)
		return nil, nil, outcome{}
	}
	var preds []pred
	var rate *rateSpec
	rep := outcome{yes: true}
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		key := k.Value
		if seen[key] {
			c.fail(k, key, "given twice")
			continue
		}
		seen[key] = true
		switch key {
		case "not":
			if v.Kind != yaml.MappingNode {
				c.fail(v, key, "expects a mapping of conditions")
				continue
			}
			if p, _, o := c.mapping(v, depth+1, false); p != nil {
				preds = append(preds, func(e *event.Event, en *env) bool { return !p(e, en) })
				rep = rep.and(o.not())
			}
		case "any":
			if v.Kind != yaml.SequenceNode || len(v.Content) == 0 || len(v.Content) > maxAnyBranch {
				c.fail(v, key, "expects a list of 1 to %d mappings of conditions", maxAnyBranch)
				continue
			}
			var alts []pred
			either := outcome{no: true}
			for _, b := range v.Content {
				if b.Kind != yaml.MappingNode {
					c.fail(b, key, "each entry must be a mapping of conditions")
					continue
				}
				if p, _, o := c.mapping(b, depth+1, false); p != nil {
					alts = append(alts, p)
					either = either.or(o)
				}
			}
			rep = rep.and(either)
			if len(alts) == len(v.Content) {
				preds = append(preds, func(e *event.Event, en *env) bool {
					for _, p := range alts {
						if p(e, en) {
							return true
						}
					}
					return false
				})
			}
		case "rate":
			if !top {
				c.fail(k, key, "allowed only at the top level of when")
				continue
			}
			rate = c.rate(v)
		default:
			if p := c.condition(key, v); p != nil {
				preds = append(preds, p)
				rep = rep.and(onRepeat(key, p))
			}
		}
	}
	if len(c.errs) > 0 {
		return nil, nil, outcome{}
	}
	if len(preds) == 1 {
		return preds[0], rate, rep
	}
	return func(e *event.Event, en *env) bool {
		for _, p := range preds {
			if !p(e, en) {
				return false
			}
		}
		return true
	}, rate, rep
}

// lookupField finds a field and checks that the rule's event types carry it.
func (c *compiler) lookupField(n *yaml.Node, path string) *field {
	f, ok := fieldTable[path]
	if !ok {
		c.fail(n, path, "unknown field (lfa rules fields lists them)")
		return nil
	}
	if c.types != nil && !slices.ContainsFunc(c.types, f.carriedBy) {
		names := make([]string, len(c.types))
		for i, t := range c.types {
			names[i] = string(t)
		}
		c.fail(n, path, "%s events do not carry this field", strings.Join(names, " and "))
		return nil
	}
	return f
}

// condition compiles "path: matcher".
func (c *compiler) condition(path string, v *yaml.Node) pred {
	f := c.lookupField(v, path)
	if f == nil {
		return nil
	}
	if claimed(path) && !slices.Contains(c.claims, path) {
		c.claims = append(c.claims, path)
	}
	switch v.Kind {
	case yaml.ScalarNode:
		want, ok := c.value(f, path, v)
		if !ok {
			return nil
		}
		return eqPred(f, want)
	case yaml.SequenceNode:
		c.fail(v, path, "a list needs a matcher: { in: [...] }")
		return nil
	case yaml.MappingNode:
	default:
		c.fail(v, path, "expected a value or a matcher")
		return nil
	}
	var preds []pred
	seen := map[string]bool{}
	for i := 0; i+1 < len(v.Content); i += 2 {
		k, arg := v.Content[i], v.Content[i+1]
		if seen[k.Value] {
			c.fail(k, path, "%s given twice", k.Value)
			continue
		}
		seen[k.Value] = true
		var p pred
		switch k.Value {
		case "in":
			p = c.in(f, path, arg)
		case "cidr":
			p = c.cidr(f, path, arg)
		case "gt", "lt":
			p = c.compare(f, path, k.Value, arg)
		case "in_set":
			p = c.inSet(f, path, arg)
		default:
			c.fail(k, path, "unknown matcher %q (expected in, cidr, gt, lt or in_set)", k.Value)
		}
		if p != nil {
			preds = append(preds, p)
		}
	}
	if len(preds) == 0 || len(preds)*2 != len(v.Content) {
		if len(v.Content) == 0 {
			c.fail(v, path, "an empty matcher")
		}
		return nil
	}
	return func(e *event.Event, en *env) bool {
		for _, p := range preds {
			if !p(e, en) {
				return false
			}
		}
		return true
	}
}

// value parses a rule value for field f.
func (c *compiler) value(f *field, path string, n *yaml.Node) (value, bool) {
	if n.Kind != yaml.ScalarNode || isNull(n) {
		c.fail(n, path, "expected a single %s", f.kind)
		return value{}, false
	}
	s := n.Value
	switch f.kind {
	case kInt:
		if n.ShortTag() != "!!int" {
			c.fail(n, path, "%q is not a whole number", s)
			return value{}, false
		}
		var v int64
		if err := n.Decode(&v); err != nil || v < 0 {
			c.fail(n, path, "%q is not a whole number of at least 0", s)
			return value{}, false
		}
		return value{n: v}, true
	case kBool:
		if n.ShortTag() != "!!bool" {
			c.fail(n, path, "%q is not true or false", s)
			return value{}, false
		}
		var b bool
		if err := n.Decode(&b); err != nil {
			c.fail(n, path, "%q is not true or false", s)
			return value{}, false
		}
		return value{b: b}, true
	case kIP:
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			c.fail(n, path, "%q is not an IP address without a zone (for a network, use { cidr: ... })", s)
			return value{}, false
		}
		return value{ip: a.Unmap()}, true
	case kMAC:
		hw, err := net.ParseMAC(s)
		if err != nil || len(hw) != 6 {
			c.fail(n, path, "%q is not a MAC address like 02:00:00:00:00:01", s)
			return value{}, false
		}
		return value{s: hw.String()}, true
	}
	if len(s) > maxStringLen {
		c.fail(n, path, "longer than %d bytes", maxStringLen)
		return value{}, false
	}
	switch f.kind {
	case kEnum:
		if !slices.Contains(f.enum, s) {
			c.fail(n, path, "%q is not one of %s", s, strings.Join(f.enum, ", "))
			return value{}, false
		}
	case kDomain:
		s = intel.LowerASCII(strings.TrimSuffix(s, "."))
	case kList:
		if f.lower {
			s = intel.LowerASCII(strings.TrimSuffix(s, "."))
		}
	case kString:
		if f.lower {
			s = intel.LowerASCII(s) // a media type, kept in lower case
		}
	case kCountry:
		u := strings.ToUpper(s)
		if len(u) != 2 || u[0] < 'A' || u[0] > 'Z' || u[1] < 'A' || u[1] > 'Z' {
			c.fail(n, path, "%q is not a two-letter country code like NL", s)
			return value{}, false
		}
		s = u
	}
	return value{s: s}, true
}

// fold lower-cases names and MACs, which match regardless of ASCII case.
// Only ASCII: DNS compares other bytes exactly (RFC 4343), as the sensor
// does.
func fold(f *field, s string) string {
	if f.kind == kDomain || f.kind == kMAC {
		return intel.LowerASCII(s)
	}
	return s
}

func eqPred(f *field, want value) pred {
	get := f.get
	switch f.kind {
	case kInt:
		return func(e *event.Event, _ *env) bool { v, ok := get(e); return ok && v.n == want.n }
	case kBool:
		return func(e *event.Event, _ *env) bool { v, ok := get(e); return ok && v.b == want.b }
	case kIP:
		return func(e *event.Event, _ *env) bool { v, ok := get(e); return ok && v.ip.Unmap().WithZone("") == want.ip }
	case kList:
		return func(e *event.Event, _ *env) bool { v, ok := get(e); return ok && slices.Contains(v.l, want.s) }
	case kDomain, kMAC:
		return func(e *event.Event, _ *env) bool { v, ok := get(e); return ok && intel.LowerASCII(v.s) == want.s }
	}
	return func(e *event.Event, _ *env) bool { v, ok := get(e); return ok && v.s == want.s }
}

func (c *compiler) list(f *field, path, matcher string, n *yaml.Node, max int) []*yaml.Node {
	if n.Kind != yaml.SequenceNode || len(n.Content) == 0 || len(n.Content) > max {
		c.fail(n, path, "%s expects a list of 1 to %d values", matcher, max)
		return nil
	}
	return n.Content
}

func (c *compiler) in(f *field, path string, n *yaml.Node) pred {
	items := c.list(f, path, "in", n, maxListLen)
	if items == nil {
		return nil
	}
	get := f.get
	switch f.kind {
	case kInt:
		set := map[int64]bool{}
		for _, it := range items {
			if v, ok := c.value(f, path, it); ok {
				set[v.n] = true
			}
		}
		return func(e *event.Event, _ *env) bool { v, ok := get(e); return ok && set[v.n] }
	case kBool:
		c.fail(n, path, "in does not apply to true/false fields")
		return nil
	case kIP:
		set := map[netip.Addr]bool{}
		for _, it := range items {
			if v, ok := c.value(f, path, it); ok {
				set[v.ip] = true
			}
		}
		return func(e *event.Event, _ *env) bool { v, ok := get(e); return ok && set[v.ip.Unmap().WithZone("")] }
	}
	set := map[string]bool{}
	for _, it := range items {
		if v, ok := c.value(f, path, it); ok {
			set[v.s] = true
		}
	}
	if f.kind == kList {
		return func(e *event.Event, _ *env) bool {
			v, ok := get(e)
			return ok && slices.ContainsFunc(v.l, func(s string) bool { return set[s] })
		}
	}
	return func(e *event.Event, _ *env) bool { v, ok := get(e); return ok && set[fold(f, v.s)] }
}

func (c *compiler) cidr(f *field, path string, n *yaml.Node) pred {
	if f.kind != kIP {
		c.fail(n, path, "cidr applies to IP address fields only, not %s", f.kind)
		return nil
	}
	items := []*yaml.Node{n}
	if n.Kind == yaml.SequenceNode {
		if items = c.list(f, path, "cidr", n, maxListLen); items == nil {
			return nil
		}
	}
	var prefixes []netip.Prefix
	for _, it := range items {
		p, err := netip.ParsePrefix(it.Value)
		q, ok := intel.CanonicalPrefix(p) // an IPv4-mapped prefix becomes the IPv4 one it covers
		if it.Kind != yaml.ScalarNode || err != nil || !ok {
			c.fail(it, path, "%q is not a network like 192.0.2.0/24 or 2001:db8::/32 (IPv4-mapped ones need /96 or longer)", it.Value)
			continue
		}
		prefixes = append(prefixes, q)
	}
	get := f.get
	return func(e *event.Event, _ *env) bool {
		v, ok := get(e)
		if !ok {
			return false
		}
		a := v.ip.Unmap().WithZone("")
		return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(a) })
	}
}

func (c *compiler) compare(f *field, path, op string, n *yaml.Node) pred {
	if f.kind != kInt {
		c.fail(n, path, "%s applies to number fields only, not %s", op, f.kind)
		return nil
	}
	want, ok := c.value(f, path, n)
	if !ok {
		return nil
	}
	get, lim := f.get, want.n
	if op == "gt" {
		return func(e *event.Event, _ *env) bool { v, ok := get(e); return ok && v.n > lim }
	}
	return func(e *event.Event, _ *env) bool { v, ok := get(e); return ok && v.n < lim }
}

func (c *compiler) inSet(f *field, path string, n *yaml.Node) pred {
	if f.kind != kIP && f.kind != kDomain {
		c.fail(n, path, "in_set applies to IP address and domain name fields only, not %s", f.kind)
		return nil
	}
	items := []*yaml.Node{n}
	if n.Kind == yaml.SequenceNode {
		if items = c.list(f, path, "in_set", n, maxSetNames); items == nil {
			return nil
		}
	}
	var names []string
	for _, it := range items {
		info, ok := intel.Known(it.Value)
		if it.Kind != yaml.ScalarNode || !ok {
			c.fail(it, path, "unknown indicator set %q (known: %s)", it.Value, knownSets())
			continue
		}
		switch {
		case f.kind == kIP && !info.Kind.Has(intel.KindIP),
			f.kind == kDomain && !info.Kind.Has(intel.KindDomain) && !(f.ipish && info.Kind.Has(intel.KindIP)):
			c.fail(it, path, "set %s holds %s; this field is a %s", info.Name, info.Kind, f.kind)
			continue
		}
		names = append(names, info.Name)
		if !slices.Contains(c.sets, info.Name) {
			c.sets = append(c.sets, info.Name)
		}
	}
	if len(names) != len(items) {
		return nil
	}
	get := f.get
	if f.kind == kIP {
		return func(e *event.Event, en *env) bool {
			v, ok := get(e)
			if !ok {
				return false
			}
			return slices.ContainsFunc(names, func(s string) bool { return en.sets.Get(s).ContainsAddr(v.ip) })
		}
	}
	return func(e *event.Event, en *env) bool {
		v, ok := get(e)
		if !ok {
			return false
		}
		// An IP literal (baseline destinations, some SNIs) is checked as an
		// address too. The name is always checked as a name: a label such as
		// "::1%x" makes "::1%x.payload.example" parse as an address with a
		// zone, and must not hide payload.example.
		if a, err := netip.ParseAddr(v.s); err == nil && a.Zone() == "" {
			if slices.ContainsFunc(names, func(s string) bool { return en.sets.Get(s).ContainsAddr(a) }) {
				return true
			}
		}
		return slices.ContainsFunc(names, func(s string) bool { return en.sets.Get(s).ContainsDomain(v.s) })
	}
}

func knownSets() string {
	var names []string
	for _, s := range intel.Catalog() {
		names = append(names, s.Name)
	}
	return strings.Join(names, ", ")
}

// rateSpec is a compiled rate matcher (SPEC section 8).
type rateSpec struct {
	count    int
	window   time.Duration
	by       *field // nil: one counter for the rule
	distinct *field // nil: count events

	skipsRepeats bool // repeated device_seen events lack by or distinct
}

// Rate bounds. count and window are checked per rule; the state as a whole
// is bounded in rate.go.
const (
	minRateCount  = 2
	maxRateCount  = 1000
	minRateWindow = time.Second
	maxRateWindow = 24 * time.Hour
)

func (c *compiler) rate(n *yaml.Node) *rateSpec {
	if n.Kind != yaml.MappingNode {
		c.fail(n, "rate", "expects { count: N, window: 60s, by: field, distinct: field }")
		return nil
	}
	spec := &rateSpec{}
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if seen[k.Value] {
			c.fail(k, "rate", "%s given twice", k.Value)
			continue
		}
		seen[k.Value] = true
		switch k.Value {
		case "count":
			cnt, err := strconv.Atoi(v.Value)
			if v.ShortTag() != "!!int" || err != nil || cnt < minRateCount || cnt > maxRateCount {
				c.fail(v, "rate.count", "must be a whole number from %d to %d", minRateCount, maxRateCount)
				continue
			}
			spec.count = cnt
		case "window":
			d, err := time.ParseDuration(v.Value)
			if v.ShortTag() != "!!str" || err != nil || d < minRateWindow || d > maxRateWindow {
				c.fail(v, "rate.window", "must be a duration like \"60s\" or \"5m\", from %s to %s", minRateWindow, maxRateWindow)
				continue
			}
			spec.window = d
		case "by", "distinct":
			f := c.lookupField(v, v.Value)
			if f == nil {
				continue
			}
			if f.kind == kList {
				c.fail(v, "rate."+k.Value, "%s is a list; rate needs a single value", v.Value)
				continue
			}
			if k.Value == "by" {
				spec.by = f
			} else {
				spec.distinct = f
			}
			if !onRepeat(v.Value, func(e *event.Event, _ *env) bool { _, ok := f.get(e); return ok }).yes {
				spec.skipsRepeats = true
			}
		default:
			c.fail(k, "rate", "unknown key %q (expected count, window, by, distinct)", k.Value)
		}
	}
	if spec.count == 0 || spec.window == 0 {
		if !seen["count"] || !seen["window"] {
			c.fail(n, "rate", "count and window are required")
		}
		return nil
	}
	return spec
}

// Result is a Tier 1 verdict for one event.
type Result struct {
	Verdict  Verdict
	RuleID   string // empty for the default allow
	Version  int    // the rule's stored version; 0 when read from a file
	Severity alert.Severity
	Tags     []string
}

// eval runs the rules in order; the first match wins, and no match gives
// the default verdict, allow.
func (rs *RuleSet) eval(e *event.Event, en *env, rates *rateTable) Result {
	bit := typeBit(e.Type)
	for _, c := range rs.rules {
		if c.types != 0 && c.types&bit == 0 {
			continue
		}
		if !c.cond(e, en) {
			continue
		}
		// Rate counts only events that match every other condition.
		if c.rate != nil && !rates.hit(c, e) {
			continue
		}
		r := c.rule
		return Result{Verdict: r.Verdict, RuleID: r.ID, Version: r.Version, Severity: r.Severity, Tags: r.Tags}
	}
	return Result{Verdict: Allow}
}
