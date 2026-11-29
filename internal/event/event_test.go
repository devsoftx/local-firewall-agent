package event

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 28, 23, 41, 7, 123456789, time.UTC)

func TestEventJSONLayout(t *testing.T) {
	e := Event{
		ID: "01JD0000000000000000000000", TS: t0, Type: FlowStart, Direction: Egress,
		DeviceMAC: "02:00:00:00:00:10",
		SrcIP:     netip.MustParseAddr("192.0.2.40"), SrcPort: 51544,
		DstIP: netip.MustParseAddr("203.0.113.9"), DstPort: 23, Proto: "tcp",
		Fields: &FlowStartFields{NameSource: NameNone},
	}
	got, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"id":"01JD0000000000000000000000","ts":"2026-11-28T23:41:07.123Z","type":"flow_start","direction":"egress",` +
		`"device_mac":"02:00:00:00:00:10","src_ip":"192.0.2.40","src_port":51544,"dst_ip":"203.0.113.9","dst_port":23,` +
		`"proto":"tcp","fields":{"name_source":"none","midstream":false}}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestEventJSONPorts(t *testing.T) {
	zero, _ := json.Marshal(Event{ID: "x", TS: t0, Type: FlowStart, Proto: "udp", SrcIP: netip.MustParseAddr("192.0.2.1"),
		DstIP: netip.MustParseAddr("203.0.113.1"), SrcPort: 40000, Fields: &FlowStartFields{NameSource: NameNone}})
	if !bytes.Contains(zero, []byte(`"dst_port":0`)) {
		t.Errorf("port 0 of a UDP flow must be shown: %s", zero)
	}
	icmp, _ := json.Marshal(Event{ID: "x", TS: t0, Type: FlowStart, Proto: "icmp", Fields: &FlowStartFields{NameSource: NameNone}})
	if bytes.Contains(icmp, []byte(`_port"`)) {
		t.Errorf("ICMP has no ports: %s", icmp)
	}
}

func TestEventJSONEnrichment(t *testing.T) {
	e := Event{ID: "x", TS: t0, Type: DNSQuery, Direction: Egress, Proto: "udp",
		Fields:   &DNSQueryFields{QName: "a.example", QType: "A"},
		Device:   &DeviceSnapshot{Class: "iot", ClassSource: "auto"},
		Baseline: &BaselineResult{Destination: "192.0.2.1", Learning: true}}
	got, _ := json.Marshal(e)
	want := `"device":{"class":"iot","class_source":"auto","kev":false},"baseline":{"destination":"192.0.2.1","learning":true,"new_destination":false}}`
	if !bytes.HasSuffix(got, []byte(want)) {
		t.Errorf("got %s", got)
	}
	e.Device, e.Baseline = nil, nil
	if got, _ := json.Marshal(e); bytes.Contains(got, []byte(`"device":`)) || bytes.Contains(got, []byte(`"baseline":`)) {
		t.Errorf("sensor events carry no enrichment: %s", got)
	}
}

func TestEventJSONOmitsAbsentAddresses(t *testing.T) {
	e := Event{ID: "x", TS: t0, Type: DeviceSeen, Direction: Unknown, DeviceMAC: "02:00:00:00:00:10",
		Fields: &DeviceSeenFields{Source: SourceFrame}}
	got, _ := json.Marshal(e)
	for _, k := range []string{"src_ip", "src_port", "dst_ip", "dst_port", "proto", "new_device"} {
		if bytes.Contains(got, []byte(`"`+k+`"`)) {
			t.Errorf("%s should be omitted: %s", k, got)
		}
	}
	if !bytes.Contains(got, []byte(`"device_mac":"02:00:00:00:00:10"`)) || !bytes.Contains(got, []byte(`"details":{}`)) {
		t.Errorf("unexpected encoding: %s", got)
	}
}

func TestEventJSONRoundTrip(t *testing.T) {
	events := []Event{
		{Type: FlowStart, Fields: &FlowStartFields{DstName: "www.example.com", NameSource: NameDNS, Midstream: true}},
		{Type: FlowEnd, Fields: &FlowEndFields{BytesOut: 1, BytesIn: 2, Packets: 3, DurationMS: 4, EndReason: EndActiveTimeout, NameSource: NameSNI, DstName: "a.example"}},
		{Type: DNSQuery, Fields: &DNSQueryFields{QName: "example.com", QType: "AAAA", ResolverIP: netip.MustParseAddr("2001:db8::53")}},
		{Type: DNSAnswer, Fields: &DNSAnswerFields{QName: "example.com", RCode: "NOERROR", Answers: []DNSRecord{{Name: "example.com", Type: "A", TTL: 60, Data: "203.0.113.9"}}}},
		{Type: TLSHello, Fields: &TLSHelloFields{SNI: "example.com", ALPN: []string{"h2"}, JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1"}},
		{Type: DeviceSeen, Fields: &DeviceSeenFields{Source: SourceDHCP, NewDevice: true, Details: DeviceDetails{Hostname: "cam", DHCPFingerprint: "1,3,6"}}},
		{Type: ScanSuspected, Direction: Lateral, Fields: &ScanFields{DistinctPorts: 100, DistinctHosts: 1, WindowS: 60, PeerMAC: "02:00:00:00:00:11"}},
		{Type: FlowStart, Proto: "udp", SrcPort: 0, DstPort: 53, Fields: &FlowStartFields{NameSource: NameNone}},
		{Type: FlowEnd, Proto: "tcp", DstPort: 443, Fields: &FlowEndFields{EndReason: EndFIN, NameSource: NameDNS},
			Device:   &DeviceSnapshot{Class: "iot", ClassSource: "auto", Vendor: "Example Corp", KEV: true},
			Baseline: &BaselineResult{Destination: "example.com", NewDestination: true}},
	}
	for _, e := range events {
		e.ID, e.TS = "01ARYZ6S41TSV4RRFFQ69G5FAV", t0.Truncate(time.Millisecond)
		if e.Direction == "" {
			e.Direction = Unknown
		}
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatalf("%s: %v", e.Type, err)
		}
		var back Event
		if err := json.Unmarshal(data, &back); err != nil {
			t.Fatalf("%s: %v", e.Type, err)
		}
		if !back.TS.Equal(e.TS) {
			t.Errorf("%s: ts %v != %v", e.Type, back.TS, e.TS)
		}
		back.TS = e.TS
		if !reflect.DeepEqual(back, e) {
			t.Errorf("%s: round trip changed the event:\n got %#v\nwant %#v", e.Type, back, e)
		}
	}
}

func TestEventJSONRejectsMismatchedFields(t *testing.T) {
	_, err := json.Marshal(Event{Type: FlowEnd, Fields: &FlowStartFields{}})
	if err == nil {
		t.Fatal("fields of the wrong type must not encode")
	}
	var e Event
	if err := json.Unmarshal([]byte(`{"id":"x","ts":"2026-11-28T23:41:07.123Z","type":"bogus","fields":{}}`), &e); err == nil {
		t.Fatal("unknown type must not decode")
	}
}

func TestULIDKnownTimestamp(t *testing.T) {
	// The example from the ULID spec: 1469918176385 ms encodes as 01ARYZ6S41.
	g := NewULIDGenerator(bytes.NewReader(make([]byte, 64)))
	id := g.NewID(time.UnixMilli(1469918176385))
	if !strings.HasPrefix(id, "01ARYZ6S41") || id != "01ARYZ6S410000000000000000" {
		t.Fatalf("got %s", id)
	}
	if max := encodeULID(maxULIDTime, [10]byte{255, 255, 255, 255, 255, 255, 255, 255, 255, 255}); max != "7ZZZZZZZZZZZZZZZZZZZZZZZZZ" {
		t.Fatalf("max ULID: got %s", max)
	}
}

func TestULIDMonotonicIncrement(t *testing.T) {
	// Spec example: ...VRZ then ...VS0 within one millisecond.
	g := NewULIDGenerator(bytes.NewReader(make([]byte, 64)))
	g.lastMS, g.started = 1, true
	// Random part that encodes as ACTAV9WEVGEMMVRZ.
	g.last = decodeRandom(t, "ACTAV9WEVGEMMVRZ")
	if id := g.NewID(time.UnixMilli(1)); id[10:] != "ACTAV9WEVGEMMVS0" {
		t.Fatalf("got %s", id)
	}
}

func decodeRandom(t *testing.T, s string) [10]byte {
	t.Helper()
	var acc [10]byte
	// 16 chars * 5 bits = 80 bits, big-endian.
	for _, c := range s {
		v := strings.IndexRune(crockford, c)
		if v < 0 {
			t.Fatalf("bad char %c", c)
		}
		carry := byte(v)
		for i := len(acc) - 1; i >= 0; i-- {
			n := uint16(acc[i])<<5 | uint16(carry)
			acc[i] = byte(n)
			carry = byte(n >> 8)
		}
	}
	return acc
}

func TestULIDSortsInGenerationOrder(t *testing.T) {
	g := NewDeterministicIDs(1)
	base := time.UnixMilli(1_700_000_000_000)
	var ids []string
	for i := range 2000 {
		// Same millisecond, later, and earlier timestamps all stay ordered.
		ts := base.Add(time.Duration(i%7-2) * time.Millisecond)
		ids = append(ids, g.NewID(ts))
	}
	if !sort.StringsAreSorted(ids) {
		t.Fatal("IDs are not monotonic")
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if len(id) != 26 || seen[id] {
			t.Fatalf("bad or duplicate ID %q", id)
		}
		seen[id] = true
	}
}

func TestDeterministicIDsRepeat(t *testing.T) {
	a, b := NewDeterministicIDs(42), NewDeterministicIDs(42)
	for i := range 10 {
		ts := t0.Add(time.Duration(i) * time.Second)
		if x, y := a.NewID(ts), b.NewID(ts); x != y {
			t.Fatalf("same seed gave %s and %s", x, y)
		}
	}
	if NewDeterministicIDs(1).NewID(t0) == NewDeterministicIDs(2).NewID(t0) {
		t.Fatal("different seeds should differ")
	}
}

func TestULIDOverflowMovesToNextMillisecond(t *testing.T) {
	g := NewULIDGenerator(bytes.NewReader(make([]byte, 64)))
	g.lastMS, g.started = 5, true
	g.last = [10]byte{255, 255, 255, 255, 255, 255, 255, 255, 255, 255}
	id := g.NewID(time.UnixMilli(5))
	if id[:10] != encodeULID(6, [10]byte{})[:10] {
		t.Fatalf("overflow should bump the timestamp, got %s", id)
	}
}

func TestManualClockNeverGoesBack(t *testing.T) {
	c := NewManualClock(t0)
	if c.Set(t0.Add(-time.Second)) || !c.Now().Equal(t0) {
		t.Fatal("clock went backwards")
	}
	if !c.Set(t0.Add(time.Second)) || !c.Now().Equal(t0.Add(time.Second)) {
		t.Fatal("clock did not move forward")
	}
	c.Advance(time.Minute)
	c.Advance(-time.Hour)
	if !c.Now().Equal(t0.Add(61 * time.Second)) {
		t.Fatalf("advance: got %v", c.Now())
	}
}
