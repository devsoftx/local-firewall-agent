package sensor

import "container/list"

// lru is a bounded map that evicts its least recently used entry. Every
// growing structure in the sensor is built on it or on the flow table, so
// memory stays bounded whatever the traffic (SPEC section 6, invariant I8).
// Not safe for concurrent use.
type lru[K comparable, V any] struct {
	cap       int
	m         map[K]*list.Element
	l         list.List // front = most recently used
	evictions uint64
}

type lruEntry[K comparable, V any] struct {
	k K
	v V
}

func newLRU[K comparable, V any](capacity int) *lru[K, V] {
	capacity = max(capacity, 1)
	return &lru[K, V]{cap: capacity, m: make(map[K]*list.Element, min(capacity, 1024))}
}

// get returns the value for k and marks it recently used.
func (c *lru[K, V]) get(k K) (V, bool) {
	if e, ok := c.m[k]; ok {
		c.l.MoveToFront(e)
		return e.Value.(*lruEntry[K, V]).v, true
	}
	var zero V
	return zero, false
}

// peek returns the value for k without changing its recency.
func (c *lru[K, V]) peek(k K) (V, bool) {
	if e, ok := c.m[k]; ok {
		return e.Value.(*lruEntry[K, V]).v, true
	}
	var zero V
	return zero, false
}

// put stores v under k, marks it recently used, and reports whether an
// older entry was evicted to make room.
func (c *lru[K, V]) put(k K, v V) (evicted bool) {
	if e, ok := c.m[k]; ok {
		e.Value.(*lruEntry[K, V]).v = v
		c.l.MoveToFront(e)
		return false
	}
	if len(c.m) >= c.cap {
		if old := c.l.Back(); old != nil {
			delete(c.m, old.Value.(*lruEntry[K, V]).k)
			c.l.Remove(old)
			c.evictions++
			evicted = true
		}
	}
	c.m[k] = c.l.PushFront(&lruEntry[K, V]{k: k, v: v})
	return evicted
}

func (c *lru[K, V]) remove(k K) {
	if e, ok := c.m[k]; ok {
		delete(c.m, k)
		c.l.Remove(e)
	}
}

func (c *lru[K, V]) len() int { return len(c.m) }
