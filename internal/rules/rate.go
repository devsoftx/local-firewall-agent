package rules

import (
	"container/list"
	"hash/maphash"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// Bounds on rate state, shared by every rate rule (invariant I8). A key is
// (rule, by value); a value is one distinct value seen in a key's window.
// At the limits about 10 MB.
const (
	maxRateKeys   = 4096
	maxRateValues = 1 << 18
)

// rateTable holds the rate matchers' counters: a tumbling window per key
// that starts with the key's first counted event, in event time (DECISIONS.md
// D-046). The least recently used key is evicted, and counted, to stay in
// bounds. It belongs to Tier 1's goroutine.
type rateTable struct {
	maxKeys, maxValues int
	ll                 *list.List // of *rateEntry, most recent first
	m                  map[string]*list.Element
	values             int
	evicted            uint64
	seed               maphash.Seed
}

type rateEntry struct {
	key, state string // state: the rule's stateKey
	start      time.Time
	count      int
	seen       map[uint64]struct{} // distinct values, while counting
	fired      bool                // reached count in this window
}

func newRateTable() *rateTable {
	return &rateTable{maxKeys: maxRateKeys, maxValues: maxRateValues, ll: list.New(), m: map[string]*list.Element{}, seed: maphash.MakeSeed()}
}

// hit counts e for rule c and reports whether this event brings the count
// to the threshold. It fires once per window: later events in the same
// window do not match through this rule. An event without the by or
// distinct field is not counted.
func (t *rateTable) hit(c *compiled, e *event.Event) bool {
	spec := c.rate
	by := ""
	if spec.by != nil {
		v, ok := spec.by.get(e)
		if !ok {
			return false
		}
		by = fold(spec.by, v.key(spec.by.kind))
	}
	var h uint64
	if spec.distinct != nil {
		v, ok := spec.distinct.get(e)
		if !ok {
			return false
		}
		h = maphash.String(t.seed, fold(spec.distinct, v.key(spec.distinct.kind)))
	}
	ent := t.entry(c.stateKey, by, e.TS)
	if e.TS.Sub(ent.start) >= spec.window {
		t.values -= len(ent.seen)
		ent.start, ent.count, ent.seen, ent.fired = e.TS, 0, nil, false
	}
	if ent.fired {
		return false
	}
	if spec.distinct != nil {
		if ent.seen == nil {
			ent.seen = map[uint64]struct{}{}
		}
		if _, dup := ent.seen[h]; dup {
			return false
		}
		ent.seen[h] = struct{}{}
		t.values++
		ent.count = len(ent.seen)
	} else {
		ent.count++
	}
	if ent.count >= spec.count {
		ent.fired = true
		t.values -= len(ent.seen)
		ent.seen = nil // not needed until the window ends
		return true
	}
	for t.values > t.maxValues && t.ll.Len() > 1 {
		t.evict(t.ll.Back())
	}
	return false
}

// entry returns the key's entry, creating it (and evicting) as needed.
func (t *rateTable) entry(state, by string, ts time.Time) *rateEntry {
	k := state + "\x00" + by
	if el, ok := t.m[k]; ok {
		t.ll.MoveToFront(el)
		return el.Value.(*rateEntry)
	}
	for t.ll.Len() >= t.maxKeys {
		t.evict(t.ll.Back())
	}
	ent := &rateEntry{key: k, state: state, start: ts}
	t.m[k] = t.ll.PushFront(ent)
	return ent
}

func (t *rateTable) evict(el *list.Element) {
	ent := el.Value.(*rateEntry)
	t.values -= len(ent.seen)
	delete(t.m, ent.key)
	t.ll.Remove(el)
	t.evicted++
}

// retain drops the state of rules that are not in rs, or whose conditions
// changed, after a reload. Rules that did not change keep their counters.
func (t *rateTable) retain(rs *RuleSet) {
	keep := map[string]bool{}
	for _, c := range rs.rules {
		if c.rate != nil {
			keep[c.stateKey] = true
		}
	}
	for el := t.ll.Front(); el != nil; {
		next := el.Next()
		if !keep[el.Value.(*rateEntry).state] {
			ent := el.Value.(*rateEntry)
			t.values -= len(ent.seen)
			delete(t.m, ent.key)
			t.ll.Remove(el)
		}
		el = next
	}
}

// size is for tests.
func (t *rateTable) size() (keys, values int) { return t.ll.Len(), t.values }
