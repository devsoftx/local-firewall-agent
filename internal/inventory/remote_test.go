package inventory

import (
	"net/netip"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/sensor"
)

// TestRemote: events name the network of the public address on the other
// side, and never the home's own (SPEC section 6, C39).
func TestRemote(t *testing.T) {
	internal := sensor.NewInternalSet([]netip.Prefix{netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("2001:db8:1::/48")})
	inv := New(defaultConfig(), Options{Clock: event.NewManualClock(t0), Store: &fakeStore{}, Networks: testNetworks(t), Internal: internal})
	nl := &event.Remote{ASN: 64498, Owner: "Example Hosting", Country: "DE"}
	v6 := &event.Remote{ASN: 64496, Owner: "Example Networks", Country: "NL"}
	cloud := &event.Remote{ASN: 64497, Owner: "Example Cloud, Inc.", Country: "US"}
	for _, c := range []struct {
		name     string
		dir      event.Direction
		src, dst string
		want     *event.Remote
	}{
		{"egress: the destination", event.Egress, "192.168.1.10", "203.0.113.7", nl},
		{"ingress: the source", event.Ingress, "198.51.100.9", "192.168.1.10", cloud},
		{"unknown direction: the destination", event.Unknown, "192.168.1.10", "198.51.100.9", cloud},
		{"lateral: none", event.Lateral, "192.168.1.10", "203.0.113.7", nil},
		{"a private destination", event.Egress, "203.0.113.7", "192.168.1.1", nil},
		{"the home's own public IPv6 address", event.Ingress, "2001:db8:1::5", "2001:db8:1::6", nil},
		{"an IPv6 destination", event.Egress, "2001:db8:1::5", "2001:db8::80", v6},
		{"IPv4-mapped", event.Egress, "192.168.1.10", "::ffff:198.51.100.9", cloud},
		{"not in the database", event.Egress, "192.168.1.10", "203.0.112.1", nil},
		{"multicast", event.Egress, "192.168.1.10", "224.0.0.251", nil},
	} {
		e := event.Event{TS: t0, Type: event.FlowStart, Direction: c.dir, SrcIP: netip.MustParseAddr(c.src), DstIP: netip.MustParseAddr(c.dst),
			Proto: "tcp", Fields: &event.FlowStartFields{}}
		inv.Process(&e)
		if (e.Remote == nil) != (c.want == nil) || e.Remote != nil && *e.Remote != *c.want {
			t.Errorf("%s: %+v, want %+v", c.name, e.Remote, c.want)
		}
	}
	// Without databases, and with new ones handed over at run time.
	bare := New(defaultConfig(), Options{Clock: event.NewManualClock(t0), Store: &fakeStore{}, Internal: internal})
	e := event.Event{TS: t0.Add(time.Second), Type: event.FlowStart, Direction: event.Egress, DstIP: netip.MustParseAddr("203.0.113.7"), Fields: &event.FlowStartFields{}}
	if bare.Process(&e); e.Remote != nil {
		t.Errorf("without databases: %+v", e.Remote)
	}
	bare.SetNetworks(nil) // ignored
	bare.SetNetworks(testNetworks(t))
	if bare.Process(&e); e.Remote == nil || *e.Remote != *nl {
		t.Errorf("after SetNetworks: %+v", e.Remote)
	}
	if got := bare.Network(netip.MustParseAddr("192.168.1.1")); got != nil {
		t.Errorf("Network of a private address: %+v", got)
	}
}
