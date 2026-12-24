// Package netclass classifies IP addresses for what LFA may do with them:
// connect to them, look them up, or name their network. The dialer, the
// lookups, the sensor and the inventory share its rules. What is internal
// differs on purpose: the dialer passes the configured networks only
// (Networks), the others the sensor's set, with what it learned (D-130).
package netclass

import "net/netip"

// Internal reports whether an address is internal (SPEC section 6): the
// configured networks, learned IPv6 prefixes and LAN source addresses.
// *sensor.InternalSet implements it.
type Internal interface {
	Contains(netip.Addr) bool
}

// Networks is an Internal of fixed networks: the configured ones, without
// anything learned from traffic.
type Networks []netip.Prefix

// Contains reports whether one of the networks holds a.
func (n Networks) Contains(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range n {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Address classes: why an address must not be reached, looked up or
// named, or OK.
const (
	OK           = ""
	Invalid      = "invalid"
	Zoned        = "scoped to an interface"
	Unspecified  = "unspecified"
	Loopback     = "loopback"
	Private      = "private"
	LinkLocal    = "link-local"
	Multicast    = "multicast or broadcast"
	Reserved     = "reserved, shared or non-routable"
	InternalAddr = "internal"
)

var (
	// IPv4 ranges that are neither private nor loopback but must not be
	// reached or looked up: "this network", shared address space (carrier
	// NAT), IETF protocol assignments, benchmarking, reserved, broadcast.
	reserved4 = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	// IPv6 ranges that are not global: IPv4-compatible (deprecated),
	// discard-only, site-local (which predates ULAs), the local-use NAT64
	// prefix (RFC 8215), whose translators are on the local network,
	// benchmarking (as 198.18.0.0/15 for IPv4), and ORCHID identifiers.
	reserved6 = []netip.Prefix{
		netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("fec0::/10"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("2001:2::/48"),
		netip.MustParsePrefix("2001:10::/28"),
		netip.MustParsePrefix("2001:20::/28"),
	}
	nat64   = netip.MustParsePrefix("64:ff9b::/96") // RFC 6052: the IPv4 address is the last 32 bits
	sixTo4  = netip.MustParsePrefix("2002::/16")    // RFC 3056: the IPv4 address follows the prefix
	global6 = netip.MustParsePrefix("2000::/3")
)

// Class says why a must not be reached, looked up or named, or OK when
// it is a public unicast address outside internal. IPv4-mapped addresses count
// as their IPv4 form, and IPv6 forms that embed an IPv4 address (NAT64,
// 6to4) as that address too, so a private network cannot be reached
// through a translator.
//
// The documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
// 2001:db8::/32) count as public: nothing routes them, so reaching one
// leaks nothing, and the tests use them as internet addresses.
func Class(a netip.Addr, internal Internal) string {
	if !a.IsValid() {
		return Invalid
	}
	if a.Zone() != "" {
		return Zoned
	}
	a = a.Unmap()
	switch {
	case a.IsUnspecified():
		return Unspecified
	case a.IsLoopback():
		return Loopback
	case a.IsPrivate():
		return Private
	case a.IsLinkLocalUnicast():
		return LinkLocal
	case a.IsMulticast(), a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return Multicast
	}
	if a.Is4() {
		for _, p := range reserved4 {
			if p.Contains(a) {
				return Reserved
			}
		}
	} else {
		for _, p := range reserved6 {
			if p.Contains(a) {
				return Reserved
			}
		}
		if v4, ok := embedded4(a); ok {
			if c := Class(v4, internal); c != OK {
				return c
			}
		}
		if !global6.Contains(a) && !nat64.Contains(a) {
			return Reserved // outside the global unicast space IANA allocates
		}
	}
	if internal != nil && internal.Contains(a) {
		return InternalAddr
	}
	return OK
}

// embedded4 returns the IPv4 address a NAT64 (well-known prefix) or 6to4
// address carries.
func embedded4(a netip.Addr) (netip.Addr, bool) {
	b := a.As16()
	switch {
	case nat64.Contains(a):
		return netip.AddrFrom4([4]byte(b[12:16])), true
	case sixTo4.Contains(a):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return netip.Addr{}, false
}

// Translated reports whether a is an IPv6 address that stands for an IPv4
// one (NAT64, 6to4). Packets to it go to a translator or a relay, which may
// be outside the home whatever the IPv4 address is.
func Translated(a netip.Addr) bool {
	_, ok := embedded4(a)
	return ok
}

// IsPublic reports whether a is a public unicast address that is not
// internal: what a connection may reach, a lookup may send (invariants I4
// and I5), and an event may name the network of (SPEC section 6).
func IsPublic(a netip.Addr, internal Internal) bool { return Class(a, internal) == OK }
