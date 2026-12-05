package traffic

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// fakeStore keeps what it is given, or refuses it while full.
type fakeStore struct {
	mu     sync.Mutex
	full   bool
	hosts  []store.TrafficHost
	totals []store.TrafficTotal
	keys   []store.TrafficKey
}

func (s *fakeStore) AddTraffic(hosts []store.TrafficHost, totals []store.TrafficTotal) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.full {
		return false
	}
	s.hosts = append(s.hosts, hosts...)
	s.totals = append(s.totals, totals...)
	return true
}

func (s *fakeStore) TrafficKeys(context.Context, time.Time) ([]store.TrafficKey, error) {
	return s.keys, nil
}

// rows sums what was written per row, as the store's upsert would.
func (s *fakeStore) rows() map[string]store.TrafficHost {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]store.TrafficHost{}
	for _, h := range s.hosts {
		k := fmt.Sprintf("%s %s %s %s %s/%d", h.Hour.Format("15:04"), h.DeviceMAC, h.Direction, h.Remote, h.Proto, h.Port)
		r, ok := out[k]
		if !ok {
			r = h
		} else {
			r.BytesIn += h.BytesIn
			r.BytesOut += h.BytesOut
			r.Connections += h.Connections
		}
		out[k] = r
	}
	return out
}

func (s *fakeStore) totalsBy() map[string][2]int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string][2]int64{}
	for _, t := range s.totals {
		k := t.Bucket.Format("15:04") + " " + t.DeviceMAC
		v := out[k]
		out[k] = [2]int64{v[0] + t.BytesIn, v[1] + t.BytesOut}
	}
	return out
}

var t0 = time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

const (
	tv     = "02:00:00:00:00:0e"
	laptop = "02:00:00:00:00:0b"
)

// flowEnd builds a flow_end whose window ends at end and lasts d.
func flowEnd(dir event.Direction, dev, peer, src, dst string, port uint16, name string, out, in uint64, end time.Time, d time.Duration, first bool) *event.Event {
	return &event.Event{TS: end.Add(time.Minute), Type: event.FlowEnd, Direction: dir, DeviceMAC: dev,
		SrcIP: netip.MustParseAddr(src), DstIP: netip.MustParseAddr(dst), SrcPort: 50000, DstPort: port, Proto: "tcp",
		Fields: &event.FlowEndFields{BytesOut: out, BytesIn: in, DurationMS: d.Milliseconds(), DstName: name, PeerMAC: peer,
			App: event.AppTLS, Kind: event.KindVideo, KindFrom: event.KindFromShape, WindowEnd: end, FirstReport: first}}
}

func newTest(s *fakeStore) *Accountant {
	return New(Options{Store: s, MaxDevices: 4})
}

func TestSpread(t *testing.T) {
	type part struct {
		span    string
		in, out uint64
	}
	collect := func(start, end time.Time, step time.Duration, in, out uint64) []part {
		var ps []part
		spread(start, end, step, in, out, func(span, from, to time.Time, i, o uint64) {
			if from.Before(span) || to.After(span.Add(step)) || to.Before(from) {
				t.Errorf("part %s to %s outside its span %s", from, to, span)
			}
			ps = append(ps, part{span.Format("15:04"), i, o})
		})
		return ps
	}
	// 4 minutes across an hour: 2 minutes each side.
	got := collect(t0.Add(-2*time.Minute), t0.Add(2*time.Minute), Hour, 1001, 3)
	if !slices.Equal(got, []part{{"09:00", 500, 1}, {"10:00", 501, 2}}) {
		t.Errorf("across the hour: %v", got)
	}
	// Twelve minutes over 5-minute buckets; the parts add up.
	got = collect(t0.Add(time.Minute), t0.Add(13*time.Minute), Bucket, 1200, 0)
	if !slices.Equal(got, []part{{"10:00", 400, 0}, {"10:05", 500, 0}, {"10:10", 300, 0}}) {
		t.Errorf("buckets: %v", got)
	}
	// No length: one span, the end's.
	got = collect(t0.Add(5*time.Minute), t0.Add(5*time.Minute), Bucket, 7, 7)
	if !slices.Equal(got, []part{{"10:05", 7, 7}}) {
		t.Errorf("no length: %v", got)
	}
	// Ending exactly on a boundary does not touch the next span.
	got = collect(t0.Add(-time.Hour), t0, Hour, 10, 10)
	if !slices.Equal(got, []part{{"09:00", 10, 10}}) {
		t.Errorf("on the boundary: %v", got)
	}
}

// TestSides: each device counts the window from its own side, under the
// remote host's name when it began the flow (SPEC section 12).
func TestSides(t *testing.T) {
	s := &fakeStore{}
	a := newTest(s)
	end := t0.Add(30 * time.Minute)
	a.Add(flowEnd(event.Egress, tv, "", "192.0.2.14", "203.0.113.9", 443, "stream.example.com", 10, 1000, end, time.Minute, true))
	a.Add(flowEnd(event.Egress, tv, "", "192.0.2.14", "203.0.113.9", 443, "", 1, 2, end, time.Minute, true))
	a.Add(flowEnd(event.Ingress, laptop, "", "198.51.100.66", "192.0.2.11", 8443, "", 5000, 50, end, time.Minute, true))
	a.Add(flowEnd(event.Lateral, tv, laptop, "192.0.2.14", "192.0.2.11", 8009, "laptop.lan", 300, 20, end, time.Minute, true))
	// Unknown direction and other events count for no one.
	a.Add(flowEnd(event.Unknown, "", "", "192.0.2.14", "203.0.113.9", 443, "", 1, 1, end, time.Minute, true))
	a.Add(&event.Event{TS: end, Type: event.FlowStart, Direction: event.Egress, DeviceMAC: tv, Fields: &event.FlowStartFields{}})
	a.Flush()
	got := s.rows()
	want := map[string][3]int64{ // in, out, connections
		"10:00 " + tv + " egress stream.example.com tcp/443":  {1000, 10, 1},
		"10:00 " + tv + " egress 203.0.113.9 tcp/443":         {2, 1, 1},
		"10:00 " + laptop + " ingress 198.51.100.66 tcp/8443": {5000, 50, 1},
		"10:00 " + tv + " lateral laptop.lan tcp/8009":        {20, 300, 1},
		"10:00 " + laptop + " lateral 192.0.2.14 tcp/8009":    {300, 20, 1},
	}
	if len(got) != len(want) {
		t.Errorf("rows: %v", keysOf(got))
	}
	for k, w := range want {
		r, ok := got[k]
		if !ok || r.BytesIn != w[0] || r.BytesOut != w[1] || r.Connections != w[2] {
			t.Errorf("%s: %+v", k, r)
		}
	}
	if r := got["10:00 "+tv+" lateral laptop.lan tcp/8009"]; r.PeerMAC != laptop || r.RemoteIP != "192.0.2.11" {
		t.Errorf("lateral: %+v", r)
	}
	if r := got["10:00 "+laptop+" lateral 192.0.2.14 tcp/8009"]; r.PeerMAC != tv {
		t.Errorf("lateral, other side: %+v", r)
	}
	if r := got["10:00 "+tv+" egress stream.example.com tcp/443"]; r.App != "tls" || r.Kind != "video" || r.KindFrom != "shape" ||
		!r.FirstSeen.Equal(end.Add(-time.Minute)) || !r.LastSeen.Equal(end) {
		t.Errorf("egress row: %+v", r)
	}
	tot := s.totalsBy()
	if tot["10:25 "+tv] != [2]int64{1000 + 2 + 20, 10 + 1 + 300} || tot["10:25 "+laptop] != [2]int64{5000 + 300, 50 + 20} {
		t.Errorf("totals: %v", tot)
	}
	if st := a.Stats(); st.Windows != 4 || st.Rows != uint64(len(s.hosts)+len(s.totals)) {
		t.Errorf("stats: %+v", st)
	}
}

func keysOf[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// TestWindowsSpreadAndConnections: a window across an hour adds to both
// hours, its connection only to the first; a later window of the same
// flow adds bytes and no connection.
func TestWindowsSpreadAndConnections(t *testing.T) {
	s := &fakeStore{}
	a := newTest(s)
	a.Add(flowEnd(event.Egress, tv, "", "192.0.2.14", "203.0.113.9", 443, "stream.example.com", 40, 4000, t0.Add(2*time.Minute), 4*time.Minute, true))
	a.Add(flowEnd(event.Egress, tv, "", "192.0.2.14", "203.0.113.9", 443, "stream.example.com", 10, 1000, t0.Add(7*time.Minute), 5*time.Minute, false))
	a.Flush()
	got := s.rows()
	before, after := got["09:00 "+tv+" egress stream.example.com tcp/443"], got["10:00 "+tv+" egress stream.example.com tcp/443"]
	if before.BytesIn != 2000 || before.Connections != 1 || after.BytesIn != 3000 || after.Connections != 0 || after.BytesOut != 30 {
		t.Errorf("rows: %+v / %+v", before, after)
	}
	tot := s.totalsBy()
	// 09:58 to 10:02, then 10:02 to 10:07.
	if tot["09:55 "+tv][0] != 2000 || tot["10:00 "+tv][0] != 2000+600 || tot["10:05 "+tv][0] != 400 || len(tot) != 3 {
		t.Errorf("totals: %v", tot)
	}
}

// TestBounds: at most MaxHostsPerDevice rows per device and hour, the
// rest in its other row, and at most MaxDevices devices per hour, in both
// tables; the next hour starts again.
func TestBounds(t *testing.T) {
	s := &fakeStore{}
	a := newTest(s)
	end := t0.Add(10 * time.Minute)
	for i := range MaxHostsPerDevice + 100 {
		a.Add(flowEnd(event.Egress, tv, "", "192.0.2.14", "203.0.113.9", 443, fmt.Sprintf("h%d.example.com", i), 1, 1, end, 0, true))
	}
	for i := range 5 {
		a.Add(flowEnd(event.Egress, fmt.Sprintf("02:00:00:00:01:%02x", i), "", "192.0.2.20", "203.0.113.9", 443, "x.example.com", 1, 1, end, 0, true))
	}
	a.Add(flowEnd(event.Egress, tv, "", "192.0.2.14", "203.0.113.9", 443, "h0.example.com", 1, 1, end, 0, true)) // a known row
	a.Add(flowEnd(event.Egress, tv, "", "192.0.2.14", "203.0.113.9", 443, "late.example.com", 1, 1, end.Add(time.Hour), 0, true))
	a.Flush()
	rows := s.rows()
	n, other := 0, store.TrafficHost{}
	for k, r := range rows {
		if r.DeviceMAC == tv && strings.HasPrefix(k, "10:00") {
			n++
			if r.Remote == "" {
				other = r
			}
		}
	}
	if n != MaxHostsPerDevice+1 || other.Connections != 100 || other.BytesIn != 100 || other.Direction != "" || other.Proto != "" {
		t.Errorf("%d rows of the TV, other row %+v", n, other)
	}
	if r := rows["10:00 "+tv+" egress h0.example.com tcp/443"]; r.Connections != 2 {
		t.Errorf("known row: %+v", r)
	}
	if _, ok := rows["11:00 "+tv+" egress late.example.com tcp/443"]; !ok {
		t.Error("the next hour has rows of its own")
	}
	// The TV and three more devices fit in max_devices (4); two do not,
	// in either table.
	devices := map[string]bool{}
	for _, tt := range s.totals {
		devices[tt.DeviceMAC] = true
	}
	for _, r := range rows {
		devices[r.DeviceMAC] = true
	}
	if len(devices) != 4 {
		t.Errorf("%d devices counted: %v", len(devices), devices)
	}
	if st := a.Stats(); st.DevicesDropped != 4 || st.Other != 100 {
		t.Errorf("stats: %+v", st)
	}
}

// TestHourSlots: the hours a window may cover are remembered, the oldest
// forgotten for a newer one. A part of a window older than every hour
// remembered is dropped and counted; an hour a wrong clock put far ahead
// does not send the hours in use into the other row (D-124).
func TestHourSlots(t *testing.T) {
	s := &fakeStore{}
	a := newTest(s) // 5 minutes of active timeout: 3 hours
	at := func(h int, name string) {
		a.Add(flowEnd(event.Egress, tv, "", "192.0.2.14", "203.0.113.9", 443, name, 1, 1, t0.Add(time.Duration(h)*time.Hour+10*time.Minute), 0, true))
	}
	at(0, "a.example.com") // 10:00
	at(1, "b.example.com") // 11:00
	at(2, "c.example.com") // 12:00
	at(3, "d.example.com") // 13:00: 10:00 is forgotten
	at(0, "old.example.com")
	at(240, "future.example.com") // a clock four days ahead
	at(3, "e.example.com")
	at(2, "f.example.com")
	a.Flush()
	rows := s.rows()
	for _, k := range []string{"13:00 " + tv + " egress e.example.com tcp/443", "12:00 " + tv + " egress f.example.com tcp/443",
		"10:00 " + tv + " egress future.example.com tcp/443"} {
		if _, ok := rows[k]; !ok {
			t.Errorf("no row %s: %v", k, keysOf(rows))
		}
	}
	for k := range rows {
		if strings.Contains(k, "old.example.com") || strings.HasSuffix(k, "   /0") {
			t.Errorf("row %s", k)
		}
	}
	if st := a.Stats(); st.Stale != 2 || st.Other != 0 { // the old window's host and total
		t.Errorf("stats: %+v", st)
	}
	if len(a.hours) != a.slots {
		t.Errorf("%d hours remembered, %d slots", len(a.hours), a.slots)
	}
	if long := New(Options{Store: s, ActiveTimeout: 24 * time.Hour}); long.slots != 26 || long.perHour*long.slots > maxKeys {
		t.Errorf("a day's active timeout: %d slots of %d", long.slots, long.perHour)
	}
}

// TestLoadCountsStoredRows: after a restart, the rows stored for the hour
// count toward the device's bound; rows of hours after now do not.
func TestLoadCountsStoredRows(t *testing.T) {
	s := &fakeStore{}
	for i := range MaxHostsPerDevice {
		s.keys = append(s.keys, store.TrafficKey{Hour: t0, DeviceMAC: tv, Direction: "egress", Remote: fmt.Sprintf("h%d.example.com", i), Proto: "tcp", Port: 443})
	}
	s.keys = append(s.keys, store.TrafficKey{Hour: t0.Add(48 * time.Hour), DeviceMAC: laptop, Direction: "egress", Remote: "x.example.com", Proto: "tcp", Port: 443})
	a := newTest(s)
	if err := a.Load(context.Background(), t0.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(a.hours) != 1 {
		t.Errorf("hours loaded: %d", len(a.hours))
	}
	a.Add(flowEnd(event.Egress, tv, "", "192.0.2.14", "203.0.113.9", 443, "h1.example.com", 1, 1, t0.Add(40*time.Minute), 0, true))
	a.Add(flowEnd(event.Egress, tv, "", "192.0.2.14", "203.0.113.9", 443, "new.example.com", 1, 1, t0.Add(40*time.Minute), 0, true))
	a.Flush()
	rows := s.rows()
	if _, ok := rows["10:00 "+tv+" egress h1.example.com tcp/443"]; !ok {
		t.Errorf("a stored row: %v", keysOf(rows))
	}
	if _, ok := rows["10:00 "+tv+"   /0"]; !ok {
		t.Errorf("a new row past the bound: %v", keysOf(rows))
	}
}

// TestPendingIsBounded: past maxPending rows, the accountant writes at
// once instead of waiting for the minute.
func TestPendingIsBounded(t *testing.T) {
	s := &fakeStore{}
	a := New(Options{Store: s, MaxDevices: 100})
	for d := range maxPending/MaxHostsPerDevice + 1 {
		for i := range MaxHostsPerDevice {
			a.Add(flowEnd(event.Egress, fmt.Sprintf("02:00:00:00:%02x:00", d), "", "192.0.2.14", "203.0.113.9", 443,
				fmt.Sprintf("h%d.example.com", i), 1, 1, t0.Add(10*time.Minute), 0, true))
		}
	}
	if len(s.hosts) == 0 || len(a.hosts)+len(a.totals) >= maxPending {
		t.Errorf("%d rows written, %d pending", len(s.hosts), len(a.hosts)+len(a.totals))
	}
}

// TestMemoryAtTheBounds: at every bound at once, with host names of 200
// bytes, the accountant holds a bounded amount of memory (SPEC section
// 15's target is 200 MB for the whole process).
func TestMemoryAtTheBounds(t *testing.T) {
	if testing.Short() {
		t.Skip("fills every bound")
	}
	s := &fakeStore{full: true}
	a := New(Options{Store: s, MaxDevices: 1024})
	pad := strings.Repeat("x", 180)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for h := range a.slots {
		end := t0.Add(time.Duration(h)*time.Hour + 10*time.Minute)
		for d := range 1024 {
			for i := range 100 {
				a.Add(flowEnd(event.Egress, fmt.Sprintf("02:00:00:%02x:%02x:00", d>>8, d&0xff), "", "192.0.2.14", "203.0.113.9", 443,
					fmt.Sprintf("%s%d-%d.example.com", pad, d, i), 1, 1, end, 0, true))
			}
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	kept := 0
	for _, hk := range a.hours {
		kept += hk.n
	}
	grew := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("%d keys remembered, %d pending rows, heap grew %d MB", kept, len(a.hosts)+len(a.totals), grew>>20)
	if kept > maxKeys || grew > 48<<20 {
		t.Errorf("%d keys, heap grew %d MB", kept, grew>>20)
	}
	runtime.KeepAlive(a)
}

// TestInvariant_I8_Traffic: a store that falls behind never makes the
// accountant wait; what it refuses is dropped, counted, and not kept.
func TestInvariant_I8_Traffic(t *testing.T) {
	s := &fakeStore{full: true}
	a := newTest(s)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 10_000 {
			a.Add(flowEnd(event.Egress, tv, "", "192.0.2.14", "203.0.113.9", 443, fmt.Sprintf("h%d.example.com", i%50), 1, 1, t0.Add(time.Duration(i)*time.Second), time.Second, true))
			if i%1000 == 0 {
				a.Flush()
			}
		}
		a.Flush()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Add or Flush waited on a full store")
	}
	st := a.Stats()
	if st.RowsDropped == 0 || st.Rows != 0 || len(a.hosts) != 0 || len(a.totals) != 0 {
		t.Errorf("stats %+v, %d hosts and %d totals pending", st, len(a.hosts), len(a.totals))
	}
}

// TestRunFlushesOnStop: Run writes every interval and once more when it
// stops.
func TestRunFlushesOnStop(t *testing.T) {
	s := &fakeStore{}
	a := New(Options{Store: s, MaxDevices: 4, Interval: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { a.Run(ctx); close(stopped) }()
	a.Add(flowEnd(event.Egress, tv, "", "192.0.2.14", "203.0.113.9", 443, "x.example.com", 1, 1, t0, 0, true))
	cancel()
	<-stopped
	if len(s.hosts) != 1 || len(s.totals) != 1 {
		t.Errorf("%d hosts, %d totals", len(s.hosts), len(s.totals))
	}
}

// TestLateralPeerKind: the sensor guesses a lateral flow's kind from the
// side that began it; for its peer, a download is an upload, and the
// other kinds say what the flow carried.
func TestLateralPeerKind(t *testing.T) {
	s := &fakeStore{}
	a := newTest(s)
	for kind, peer := range map[event.Kind]string{event.KindDownload: "upload", event.KindUpload: "download", event.KindVideo: "video"} {
		e := flowEnd(event.Lateral, laptop, tv, "192.0.2.11", "192.0.2.14", 445, "", 100_000, 50_000_000, t0.Add(10*time.Minute), time.Minute, true)
		e.DstPort = map[event.Kind]uint16{event.KindDownload: 445, event.KindUpload: 446, event.KindVideo: 8009}[kind]
		e.Fields.(*event.FlowEndFields).Kind = kind
		a.Add(e)
		a.Flush()
		rows := s.rows()
		k := fmt.Sprintf("10:00 %s lateral 192.0.2.11 tcp/%d", tv, e.DstPort)
		if r := rows[k]; r.Kind != peer || r.KindFrom != "shape" || r.BytesOut != 50_000_000 {
			t.Errorf("%s: the peer's row %+v", kind, r)
		}
		if r := rows[fmt.Sprintf("10:00 %s lateral 192.0.2.14 tcp/%d", laptop, e.DstPort)]; r.Kind != string(kind) {
			t.Errorf("%s: the initiator's row %+v", kind, r)
		}
	}
}
