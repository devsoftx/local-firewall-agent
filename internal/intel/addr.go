package intel

import (
	"net/netip"

	"github.com/devsoftx/local-firewall-agent/internal/netclass"
)

// Internal reports whether an address is internal (SPEC section 6).
// *sensor.InternalSet implements it.
type Internal = netclass.Internal

// Address classes a connection or a lookup may refuse (package netclass).
const (
	addrOK          = netclass.OK
	addrInvalid     = netclass.Invalid
	addrZoned       = netclass.Zoned
	addrUnspecified = netclass.Unspecified
	addrLoopback    = netclass.Loopback
	addrPrivate     = netclass.Private
	addrLinkLocal   = netclass.LinkLocal
	addrMulticast   = netclass.Multicast
	addrReserved    = netclass.Reserved
	addrInternal    = netclass.InternalAddr
)

func addrClass(a netip.Addr, internal Internal) string { return netclass.Class(a, internal) }

// IsPublic reports whether a is a public unicast address that is not
// internal: what a connection may reach and a lookup may send (invariants
// I4 and I5).
func IsPublic(a netip.Addr, internal Internal) bool { return netclass.IsPublic(a, internal) }
