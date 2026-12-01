package intel

import (
	"context"
	"testing"
)

// TestOwnerSwitch: a connector the owner turns off is not used for feeds
// or lookups, and says why.
func TestOwnerSwitch(t *testing.T) {
	n := newFakeNet(t)
	reg := n.registry(nil)
	if err := reg.SetEnabled("nope", false); err == nil {
		t.Error("an unknown connector was switched")
	}
	if err := reg.SetEnabled("abuseipdb", false); err != nil {
		t.Fatal(err)
	}
	c, _ := reg.Get("abuseipdb")
	if c.Enabled() || c.Why() != "turned off in the dashboard" {
		t.Fatalf("abuseipdb %v %q", c.Enabled(), c.Why())
	}
	lk := NewLookups(reg, LookupOptions{Store: openStore(t), Logger: discardLogger()})
	if r := lk.IP(context.Background(), "198.51.100.77"); r.Status != StatusUnavailable || n.totalHits() != 0 {
		t.Errorf("a lookup through a connector turned off: %+v, %d requests", r.Outcome, n.totalHits())
	}
	if err := reg.SetEnabled("abuseipdb", true); err != nil || !c.Enabled() {
		t.Errorf("turned back on: %v %v", c.Enabled(), err)
	}
}
