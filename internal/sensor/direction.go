package sensor

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// MAC is an Ethernet address.
type MAC [6]byte

func macFrom(b []byte) (MAC, bool) {
	var m MAC
	if len(b) != 6 {
		return m, false
	}
	copy(m[:], b)
	return m, true
}

// MACFromHardwareAddr converts a 6-byte net.HardwareAddr.
func MACFromHardwareAddr(hw net.HardwareAddr) (MAC, bool) { return macFrom(hw) }

func (m MAC) String() string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

// isGroup reports a multicast or broadcast address (I/G bit set).
func (m MAC) isGroup() bool { return m[0]&1 == 1 }

func (m MAC) isZero() bool { return m == MAC{} }

// isStation reports an address that can belong to one device.
func (m MAC) isStation() bool { return !m.isGroup() && !m.isZero() }

// Bounds on learned state. A home network has a handful of routers and
// prefixes; anything beyond these is noise or an attack.
const (
	maxGateways      = 8
	maxRouterIPs     = 8
	maxARPEntries    = 1024
	maxLearnedPrefix = 16
	maxInternalAddrs = 4096
	minLearnedPrefix = 32 // shortest RA prefix accepted as internal
)

// dhcpGatewayLifetime is how long a gateway learned from DHCP and ARP stays
// without being seen again; routers ARP for their clients far more often.
const dhcpGatewayLifetime = 24 * time.Hour

// gateways tracks the router MACs that decide direction (SPEC section 6).
// When MACs are configured, learning is off: a rogue router advertisement or
// DHCP server cannot change how flows are classified. Learned gateways
// expire (an RA's router lifetime, or dhcpGatewayLifetime), so a stale or
// rogue entry cannot hold a slot forever.
type gateways struct {
	static    bool
	macs      map[MAC]gwEntry
	routerIPs map[netip.Addr]bool   // DHCP option 3 values
	arp       *lru[netip.Addr, MAC] // IPv4 to MAC, from ARP senders
	nextExp   time.Time             // earliest expiry; zero when none
}

type gwEntry struct {
	expires time.Time // zero for configured gateways: never
	viaRA   bool
}

func newGateways(configured []MAC) *gateways {
	g := &gateways{
		static:    len(configured) > 0,
		macs:      map[MAC]gwEntry{},
		routerIPs: map[netip.Addr]bool{},
		arp:       newLRU[netip.Addr, MAC](maxARPEntries),
	}
	for _, m := range configured {
		g.macs[m] = gwEntry{}
	}
	return g
}

func (g *gateways) known() bool { return len(g.macs) > 0 }

func (g *gateways) isGateway(m MAC) bool {
	_, ok := g.macs[m]
	return ok
}

// learn adds or refreshes a learned gateway until expires and reports
// whether it is new.
func (g *gateways) learn(m MAC, expires time.Time, viaRA bool, now time.Time) bool {
	if g.static || !m.isStation() {
		return false
	}
	if e, ok := g.macs[m]; ok {
		if expires.After(e.expires) {
			e.expires = expires
		}
		e.viaRA = e.viaRA || viaRA
		g.macs[m] = e
		g.recompute()
		return false
	}
	g.prune(now)
	if len(g.macs) >= maxGateways {
		return false
	}
	g.macs[m] = gwEntry{expires: expires, viaRA: viaRA}
	g.recompute()
	return true
}

// withdraw removes a gateway learned from router advertisements, when its
// router sends one with lifetime 0 ("not a default router").
func (g *gateways) withdraw(m MAC) bool {
	if e, ok := g.macs[m]; ok && !g.static && e.viaRA {
		delete(g.macs, m)
		g.recompute()
		return true
	}
	return false
}

// prune removes expired gateways and returns them.
func (g *gateways) prune(now time.Time) []MAC {
	if g.nextExp.IsZero() || now.Before(g.nextExp) {
		return nil
	}
	var gone []MAC
	for m, e := range g.macs {
		if !e.expires.IsZero() && !now.Before(e.expires) {
			delete(g.macs, m)
			gone = append(gone, m)
		}
	}
	slices.SortFunc(gone, func(a, b MAC) int { return bytes.Compare(a[:], b[:]) })
	g.recompute()
	return gone
}

func (g *gateways) recompute() {
	g.nextExp = time.Time{}
	for _, e := range g.macs {
		if !e.expires.IsZero() && (g.nextExp.IsZero() || e.expires.Before(g.nextExp)) {
			g.nextExp = e.expires
		}
	}
}

// routersFromDHCP records the router option of a DHCP offer or ack and
// returns the gateway MACs that ARP already resolved.
func (g *gateways) routersFromDHCP(routers []netip.Addr, now time.Time) []MAC {
	var learned []MAC
	for _, ip := range routers {
		if len(g.routerIPs) < maxRouterIPs {
			g.routerIPs[ip] = true
		}
		if m, ok := g.arp.peek(ip); ok && g.learn(m, now.Add(dhcpGatewayLifetime), false, now) {
			learned = append(learned, m)
		}
	}
	return learned
}

// fromARP records an ARP sender. When the sender is a DHCP router it is
// learned or refreshed as a gateway; the result reports a new gateway.
func (g *gateways) fromARP(ip netip.Addr, m MAC, now time.Time) bool {
	if !m.isStation() || !ip.IsValid() || ip.IsUnspecified() {
		return false
	}
	g.arp.put(ip, m)
	return g.routerIPs[ip] && g.learn(m, now.Add(dhcpGatewayLifetime), false, now)
}

// isLAN reports a station MAC that is not a gateway.
func (g *gateways) isLAN(m MAC) bool { return m.isStation() && !g.isGateway(m) }

// direction classifies a flow by its initiating frame's MACs: from a gateway
// is ingress, to a gateway is egress, between two other LAN stations is
// lateral, and anything else (no gateway known yet, group destinations, both
// sides gateways) is unknown. It also returns the device and peer MACs.
func (g *gateways) direction(initiator, responder MAC) (dir event.Direction, device, peer string) {
	if !g.known() {
		return event.Unknown, "", ""
	}
	iGW, rGW := g.isGateway(initiator), g.isGateway(responder)
	iLAN, rLAN := g.isLAN(initiator), g.isLAN(responder)
	switch {
	case iGW && rLAN:
		return event.Ingress, responder.String(), ""
	case iLAN && rGW:
		return event.Egress, initiator.String(), ""
	case iLAN && rLAN:
		return event.Lateral, initiator.String(), responder.String()
	}
	return event.Unknown, "", ""
}

// InternalSet holds the internal addresses of SPEC section 6: the configured
// networks, IPv6 prefixes learned from router advertisements, and addresses
// seen as the source of a non-gateway LAN MAC. Later stages use it for
// pseudonymization and lookup argument checks (invariant I5). The sensor
// writes it; anything may read it concurrently.
type InternalSet struct {
	mu      sync.RWMutex
	static  []netip.Prefix
	learned []learnedPrefix
	addrs   *lru[netip.Addr, struct{}]
}

type learnedPrefix struct {
	p       netip.Prefix
	expires time.Time // zero: infinite valid lifetime
}

// NewInternalSet starts from the configured internal networks.
func NewInternalSet(networks []netip.Prefix) *InternalSet {
	s := &InternalSet{addrs: newLRU[netip.Addr, struct{}](maxInternalAddrs)}
	for _, p := range networks {
		s.static = append(s.static, p.Masked())
	}
	return s
}

// Contains reports whether a is internal.
func (s *InternalSet) Contains(a netip.Addr) bool {
	a = a.Unmap()
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.static {
		if p.Contains(a) {
			return true
		}
	}
	for _, l := range s.learned {
		if l.p.Contains(a) {
			return true
		}
	}
	_, ok := s.addrs.peek(a)
	return ok
}

// LearnedPrefixes returns the prefixes learned from router advertisements.
func (s *InternalSet) LearnedPrefixes() []netip.Prefix {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]netip.Prefix, len(s.learned))
	for i, l := range s.learned {
		out[i] = l.p
	}
	return out
}

// learnPrefix applies an RA prefix with its valid lifetime: a new prefix is
// added (reported true), a known one refreshed, and a zero lifetime
// withdraws it. A negative lifetime means infinite. It returns the earliest
// expiry left, zero if none.
func (s *InternalSet) learnPrefix(p netip.Prefix, valid time.Duration, now time.Time) (added bool, next time.Time) {
	p = p.Masked()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !p.Addr().Is6() || p.Bits() < minLearnedPrefix {
		return false, s.nextExpiryLocked()
	}
	var expires time.Time
	if valid > 0 {
		expires = now.Add(valid)
	}
	i := slices.IndexFunc(s.learned, func(l learnedPrefix) bool { return l.p == p })
	switch {
	case valid == 0:
		if i >= 0 {
			s.learned = slices.Delete(s.learned, i, i+1)
		}
	case i >= 0:
		s.learned[i].expires = expires
	default:
		s.pruneLocked(now)
		if len(s.learned) < maxLearnedPrefix {
			s.learned = append(s.learned, learnedPrefix{p: p, expires: expires})
			added = true
		}
	}
	return added, s.nextExpiryLocked()
}

// prunePrefixes drops expired prefixes and returns them and the earliest
// expiry left.
func (s *InternalSet) prunePrefixes(now time.Time) (gone []netip.Prefix, next time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pruneLocked(now), s.nextExpiryLocked()
}

func (s *InternalSet) pruneLocked(now time.Time) []netip.Prefix {
	var gone []netip.Prefix
	s.learned = slices.DeleteFunc(s.learned, func(l learnedPrefix) bool {
		if !l.expires.IsZero() && !now.Before(l.expires) {
			gone = append(gone, l.p)
			return true
		}
		return false
	})
	return gone
}

func (s *InternalSet) nextExpiryLocked() time.Time {
	var next time.Time
	for _, l := range s.learned {
		if !l.expires.IsZero() && (next.IsZero() || l.expires.Before(next)) {
			next = l.expires
		}
	}
	return next
}

// addAddr records a LAN device's source address. Eviction is in insertion
// order: a hit does not refresh it, so the common case takes only a read lock.
func (s *InternalSet) addAddr(a netip.Addr) {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return
	}
	s.mu.RLock()
	_, ok := s.addrs.peek(a)
	s.mu.RUnlock()
	if ok {
		return
	}
	s.mu.Lock()
	s.addrs.put(a, struct{}{})
	s.mu.Unlock()
}
