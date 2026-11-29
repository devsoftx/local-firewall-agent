package sensor

import (
	"net/netip"
	"time"
)

// nameMap is the bounded, short-lived IP-to-name map of SPEC section 6,
// filled from DNS answers. Each answer is stored twice: under the client
// that asked, which disambiguates shared CDN addresses, and under the
// address alone, as a fallback for other clients.
type nameMap struct {
	maxAge time.Duration
	m      *lru[nameKey, nameEntry]
}

type nameKey struct {
	client netip.Addr // zero for the any-client entry
	server netip.Addr
}

type nameEntry struct {
	name    string
	expires time.Time
}

func newNameMap(maxEntries int, maxAge time.Duration) *nameMap {
	return &nameMap{maxAge: maxAge, m: newLRU[nameKey, nameEntry](maxEntries)}
}

func (n *nameMap) add(client, server netip.Addr, name string, now time.Time) {
	e := nameEntry{name: name, expires: now.Add(n.maxAge)}
	n.m.put(nameKey{server: server}, e)
	if client.IsValid() {
		n.m.put(nameKey{client: client, server: server}, e)
	}
}

// lookup returns the freshest name for server as seen by client.
func (n *nameMap) lookup(client, server netip.Addr, now time.Time) (string, bool) {
	if client.IsValid() {
		if name, ok := n.get(nameKey{client: client, server: server}, now); ok {
			return name, true
		}
	}
	return n.get(nameKey{server: server}, now)
}

func (n *nameMap) get(k nameKey, now time.Time) (string, bool) {
	e, ok := n.m.get(k)
	if !ok {
		return "", false
	}
	if !now.Before(e.expires) {
		n.m.remove(k)
		return "", false
	}
	return e.name, true
}
