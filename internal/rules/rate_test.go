package rules

import (
	"fmt"
	"testing"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

func rateRule(rate string) string {
	return rule("R-RATE", 10, "event: flow_start\nproto: tcp\nrate: "+rate)
}

// run processes events and returns, per event, whether the rate rule matched.
func run(t *testing.T, en *Engine, evs ...event.Event) []bool {
	t.Helper()
	out := make([]bool, len(evs))
	for i := range evs {
		out[i] = en.Process(&evs[i]).RuleID == "R-RATE"
	}
	return out
}

func conn(sec int, mac string, port uint16) event.Event {
	return at(egress(fmt.Sprintf("e%d", sec), event.FlowStart, mac, iot, "203.0.113.9", port), sec)
}

func TestRateCountsEventsOncePerWindow(t *testing.T) {
	en := newEngine(t, compileSrc(t, rateRule("{ count: 3, window: 60s, by: device_mac }")), Options{})
	got := run(t, en,
		conn(0, camMAC, 1), conn(1, camMAC, 2), conn(2, pcMAC, 3), // pc has its own counter
		conn(3, camMAC, 4), // third from the camera: fires
		conn(4, camMAC, 5), // same window: fired already
		conn(59, camMAC, 6),
		conn(60, camMAC, 7), conn(61, camMAC, 8), conn(62, camMAC, 9), // a new window from 60 s
	)
	want := []bool{false, false, false, true, false, false, false, false, true}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("matches = %v\nwant      %v", got, want)
	}
}

func TestRateCountsDistinctValues(t *testing.T) {
	en := newEngine(t, compileSrc(t, rateRule("{ count: 3, window: 60s, distinct: dst_port, by: device_mac }")), Options{})
	got := run(t, en, conn(0, camMAC, 22), conn(1, camMAC, 22), conn(2, camMAC, 23), conn(3, camMAC, 23), conn(4, camMAC, 80))
	want := []bool{false, false, false, false, true}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("matches = %v, want %v", got, want)
	}
}

// TestRateCountsOnlyMatchingEvents: SPEC section 8, rate matchers count
// only events that match the rule's other conditions.
func TestRateCountsOnlyMatchingEvents(t *testing.T) {
	en := newEngine(t, compileSrc(t, rateRule("{ count: 2, window: 60s }")), Options{})
	udp := conn(1, camMAC, 53)
	udp.Proto = "udp"
	end := at(egress("end", event.FlowEnd, camMAC, iot, "203.0.113.9", 80), 2)
	got := run(t, en, conn(0, camMAC, 1), udp, end, udp, conn(3, camMAC, 2))
	want := []bool{false, false, false, false, true}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("matches = %v, want %v", got, want)
	}
}

func TestRateWithoutByFieldIsNotCounted(t *testing.T) {
	en := newEngine(t, compileSrc(t, rateRule("{ count: 2, window: 60s, by: fields.peer_mac }")), Options{})
	if got := run(t, en, conn(0, camMAC, 1), conn(1, camMAC, 2), conn(2, camMAC, 3)); fmt.Sprint(got) != "[false false false]" {
		t.Errorf("events without peer_mac were counted: %v", got)
	}
	if k, _ := en.rates.size(); k != 0 {
		t.Errorf("%d rate keys for uncounted events", k)
	}
}

func TestRateStateAcrossReload(t *testing.T) {
	src := rateRule("{ count: 3, window: 60s, by: device_mac }")
	en := newEngine(t, compileSrc(t, src), Options{})
	run(t, en, conn(0, camMAC, 1), conn(1, camMAC, 2))
	// The same rule, reloaded with another rule added: the count carries on.
	en.Swap(compileSrc(t, src+rule("R-OTHER", 50, "proto: udp")))
	if got := run(t, en, conn(2, camMAC, 3)); !got[0] {
		t.Error("the count was lost on a reload that did not change the rule")
	}
	// A changed rule starts over.
	en.Swap(compileSrc(t, rateRule("{ count: 3, window: 120s, by: device_mac }")))
	if got := run(t, en, conn(70, camMAC, 4), conn(71, camMAC, 5), conn(72, camMAC, 6)); fmt.Sprint(got) != "[false false true]" {
		t.Errorf("after changing the rule: %v", got)
	}
	en.Swap(compileSrc(t, rule("R-OTHER", 50, "proto: udp")))
	e := conn(80, camMAC, 7)
	en.Process(&e)
	if k, _ := en.rates.size(); k != 0 {
		t.Errorf("%d keys kept for a removed rule", k)
	}
}

// TestRateIsBounded is part of invariant I8: rate state stays within its
// key and value limits whatever the traffic, evicting the least recently
// used key and counting it.
func TestRateIsBounded(t *testing.T) {
	en := newEngine(t, compileSrc(t, rateRule("{ count: 1000, window: 1h, distinct: dst_port, by: src_port }")), Options{})
	en.rates.maxKeys, en.rates.maxValues = 64, 500
	for i := range 5000 {
		e := conn(i, camMAC, uint16(i))
		e.SrcPort = uint16(i % 200) // 200 keys for 64 slots
		en.Process(&e)
		if k, v := en.rates.size(); k > 64 || v > 500 {
			t.Fatalf("after %d events: %d keys, %d values", i+1, k, v)
		}
	}
	if en.Stats().RateEvicted == 0 {
		t.Error("evictions were not counted")
	}
	// The defaults hold the documented worst case.
	if maxRateKeys != 4096 || maxRateValues != 1<<18 {
		t.Error("rate bounds changed; update DECISIONS.md D-046")
	}
}
