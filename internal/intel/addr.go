package intel

import "net/netip"

// Internal reports whether an address is internal (SPEC section 6): the
// configured networks, learned IPv6 prefixes and LAN source addresses.
// *sensor.InternalSet implements it.
type Internal interface {
	Contains(netip.Addr) bool
}

// Address classes a connection or a lookup may refuse.
const (
	addrOK          = ""
	addrInvalid     = "invalid"
	addrZoned       = "scoped to an interface"
	addrUnspecified = "unspecified"
	addrLoopback    = "loopback"
	addrPrivate     = "private"
	addrLinkLocal   = "link-local"
	addrMulticast   = "multicast or broadcast"
	addrReserved    = "reserved, shared or non-routable"
	addrInternal    = "internal"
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

// addrClass says why a must not be reached or looked up, or "" when it is
// a public unicast address outside internal. IPv4-mapped addresses count
// as their IPv4 form, and IPv6 forms that embed an IPv4 address (NAT64,
// 6to4) as that address too, so a private network cannot be reached
// through a translator.
//
// The documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
// 2001:db8::/32) count as public: nothing routes them, so reaching one
// leaks nothing, and the tests use them as internet addresses.
func addrClass(a netip.Addr, internal Internal) string {
	if !a.IsValid() {
		return addrInvalid
	}
	if a.Zone() != "" {
		return addrZoned
	}
	a = a.Unmap()
	switch {
	case a.IsUnspecified():
		return addrUnspecified
	case a.IsLoopback():
		return addrLoopback
	case a.IsPrivate():
		return addrPrivate
	case a.IsLinkLocalUnicast():
		return addrLinkLocal
	case a.IsMulticast(), a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return addrMulticast
	}
	if a.Is4() {
		for _, p := range reserved4 {
			if p.Contains(a) {
				return addrReserved
			}
		}
	} else {
		for _, p := range reserved6 {
			if p.Contains(a) {
				return addrReserved
			}
		}
		if v4, ok := embedded4(a); ok {
			if c := addrClass(v4, internal); c != addrOK {
				return c
			}
		}
		if !global6.Contains(a) && !nat64.Contains(a) {
			return addrReserved // outside the global unicast space IANA allocates
		}
	}
	if internal != nil && internal.Contains(a) {
		return addrInternal
	}
	return addrOK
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

// IsPublic reports whether a is a public unicast address that is not
// internal: what a connection may reach and a lookup may send (invariants
// I4 and I5).
func IsPublic(a netip.Addr, internal Internal) bool { return addrClass(a, internal) == addrOK }
