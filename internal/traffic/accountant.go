// Package traffic is the traffic accountant (SPEC section 12): it counts
// every flow_end's window per device and remote host, in memory, and
// writes the counts through the store's bulk channel about once a minute.
// Allowed events are not stored, so this is the only per-device record of
// traffic. Nothing here blocks the pipeline, and nothing reaches the agent.
package traffic

import (
	"context"
	"hash/maphash"
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// Bounds (SPEC section 12, D-124).
const (
	// MaxHostsPerDevice is how many rows a device has per hour; the rest
	// of its hour goes into its other row.
	MaxHostsPerDevice = 500
	// maxKeys bounds the rows remembered, over every hour remembered, to
	// apply MaxHostsPerDevice: a 64-bit hash each, a few MB at most.
	maxKeys = 200_000
	// maxPending is how many rows may wait for the next write; past it,
	// they are written at once.
	maxPending = 20_000
	// Hour and Bucket are the spans of the two tables.
	Hour   = time.Hour
	Bucket = 5 * time.Minute
	// maxRowsPerWrite is the most rows in one bulk write, as in a batch.
	maxRowsPerWrite = 500
)

// Store is what the accountant needs of the store.
type Store interface {
	AddTraffic(hosts []store.TrafficHost, totals []store.TrafficTotal) bool
	TrafficKeys(ctx context.Context, since time.Time) ([]store.TrafficKey, error)
}

// Options configures an Accountant.
type Options struct {
	Store      Store
	MaxDevices int           // devices counted per hour (inventory.max_devices)
	Interval   time.Duration // between writes; 0 means a minute
	// ActiveTimeout is the longest window of a flow (flow.active_timeout):
	// the hours it may cover are remembered. 0 means 5 minutes.
	ActiveTimeout time.Duration
	Logger        *slog.Logger
}

// Stats are the accountant's counters.
type Stats struct {
	Windows        uint64 `json:"windows"`         // flow_end windows counted
	Other          uint64 `json:"other"`           // window parts counted into an other row
	DevicesDropped uint64 `json:"devices_dropped"` // window parts not counted: max_devices reached that hour
	Stale          uint64 `json:"stale"`           // window parts not counted: their hour is older than every hour remembered
	Rows           uint64 `json:"rows"`            // rows handed to the store
	RowsDropped    uint64 `json:"rows_dropped"`    // rows the store's full bulk channel refused
}

// hostKey is a traffic_hosts row.
type hostKey struct {
	hour      int64 // Unix ms
	device    string
	direction string
	remote    string
	proto     string
	port      uint16
}

type totalKey struct {
	bucket int64
	device string
}

// hourKeys are the rows of one hour, per device, for the bounds: a hash of
// each row's direction, remote host, protocol and port. Two rows whose
// hashes collide count once, which only lets a device have one more.
type hourKeys struct {
	n       int
	devices map[string]map[uint64]struct{}
}

// Accountant counts windows. Add may be called from any goroutine; it
// takes a mutex and touches a few maps, and never waits on the store.
type Accountant struct {
	o       Options
	log     *slog.Logger
	seed    maphash.Seed
	slots   int // hours remembered
	perHour int // rows remembered per hour

	mu     sync.Mutex
	hosts  map[hostKey]*store.TrafficHost
	totals map[totalKey]*store.TrafficTotal
	hours  map[int64]*hourKeys // by hour, Unix ms

	windows, other, devicesDropped, stale, rows, rowsDropped atomic.Uint64
}

// New returns an accountant.
func New(o Options) *Accountant {
	if o.Interval <= 0 {
		o.Interval = time.Minute
	}
	if o.ActiveTimeout <= 0 {
		o.ActiveTimeout = 5 * time.Minute
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	o.MaxDevices = max(o.MaxDevices, 1)
	// A window covers at most ceil(ActiveTimeout) + 1 hours; one more
	// slot keeps an hour a wrong clock put far ahead from pushing out the
	// hour in use.
	slots := int((o.ActiveTimeout+Hour-1)/Hour) + 2
	return &Accountant{o: o, log: o.Logger, seed: maphash.MakeSeed(), slots: slots, perHour: maxKeys / slots,
		hosts: map[hostKey]*store.TrafficHost{}, totals: map[totalKey]*store.TrafficTotal{}, hours: map[int64]*hourKeys{}}
}

// Load counts the rows already stored for the hours a window may still
// cover toward the bounds, so a restart does not give a device 500 more.
// now is the wall clock: rows of hours after it, which a wrong clock
// wrote, are left out. A replay does not call it.
func (a *Accountant) Load(ctx context.Context, now time.Time) error {
	from := now.Truncate(Hour).Add(-time.Duration(a.slots-2) * Hour)
	keys, err := a.o.Store.TrafficKeys(ctx, from)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, k := range keys {
		if k.Remote == "" || k.Hour.After(now) {
			continue // an other row, or a row from the future
		}
		hk := a.hour(k.Hour.UnixMilli())
		if hk == nil {
			continue
		}
		if set, ok := a.admit(hk, k.DeviceMAC); ok {
			if _, known := set[a.hash(k.Direction, k.Remote, k.Proto, k.Port)]; !known {
				set[a.hash(k.Direction, k.Remote, k.Proto, k.Port)] = struct{}{}
				hk.n++
			}
		}
	}
	return nil
}

func (a *Accountant) hash(direction, remote, proto string, port uint16) uint64 {
	var h maphash.Hash
	h.SetSeed(a.seed)
	h.WriteString(direction)
	h.WriteByte(0)
	h.WriteString(remote)
	h.WriteByte(0)
	h.WriteString(proto)
	h.WriteByte(byte(port >> 8))
	h.WriteByte(byte(port))
	return h.Sum64()
}

// hour returns the rows remembered for an hour, starting them if there is
// a slot. When every slot is taken, the oldest hour is forgotten for a
// newer one; an hour older than all of them gets nil.
func (a *Accountant) hour(h int64) *hourKeys {
	if hk := a.hours[h]; hk != nil {
		return hk
	}
	if len(a.hours) >= a.slots {
		oldest := int64(math.MaxInt64)
		for k := range a.hours {
			oldest = min(oldest, k)
		}
		if h < oldest {
			return nil
		}
		delete(a.hours, oldest)
	}
	hk := &hourKeys{devices: map[string]map[uint64]struct{}{}}
	a.hours[h] = hk
	return hk
}

// admit returns a device's rows in an hour, taking the device in if the
// hour has room for it (inventory.max_devices).
func (a *Accountant) admit(hk *hourKeys, device string) (map[uint64]struct{}, bool) {
	set, ok := hk.devices[device]
	if !ok {
		if len(hk.devices) >= a.o.MaxDevices {
			return nil, false
		}
		set = map[uint64]struct{}{}
		hk.devices[device] = set
	}
	return set, true
}

// Stats returns a snapshot of the counters.
func (a *Accountant) Stats() Stats {
	return Stats{Windows: a.windows.Load(), Other: a.other.Load(), DevicesDropped: a.devicesDropped.Load(),
		Stale: a.stale.Load(), Rows: a.rows.Load(), RowsDropped: a.rowsDropped.Load()}
}

// side is a window seen from one device.
type side struct {
	device, direction, remote, peer, remoteIP string
	in, out                                   uint64
	kind                                      event.Kind
}

// sides returns the devices a flow_end counts for (SPEC section 12): the
// one that began it, or the one it reached from outside, and for a
// lateral flow both. The sensor guessed the kind from the first device's
// side; for the peer, a download is an upload and the other way round.
func sides(e *event.Event, f *event.FlowEndFields) []side {
	switch e.Direction {
	case event.Egress, event.Lateral:
		remote := f.DstName
		if remote == "" {
			remote = e.DstIP.String()
		}
		out := []side{{device: e.DeviceMAC, direction: string(e.Direction), remote: remote, peer: f.PeerMAC,
			remoteIP: e.DstIP.String(), in: f.BytesIn, out: f.BytesOut, kind: f.Kind}}
		if e.Direction == event.Lateral && f.PeerMAC != "" {
			kind := f.Kind
			switch kind {
			case event.KindDownload:
				kind = event.KindUpload
			case event.KindUpload:
				kind = event.KindDownload
			}
			out = append(out, side{device: f.PeerMAC, direction: string(event.Lateral), remote: e.SrcIP.String(), peer: e.DeviceMAC,
				remoteIP: e.SrcIP.String(), in: f.BytesOut, out: f.BytesIn, kind: kind})
		}
		return out
	case event.Ingress:
		return []side{{device: e.DeviceMAC, direction: string(event.Ingress), remote: e.SrcIP.String(),
			remoteIP: e.SrcIP.String(), in: f.BytesOut, out: f.BytesIn, kind: f.Kind}}
	}
	return nil
}

// Add counts a flow_end; other events are ignored.
func (a *Accountant) Add(e *event.Event) {
	f, ok := e.Fields.(*event.FlowEndFields)
	if !ok || e.DeviceMAC == "" || f.BytesIn == 0 && f.BytesOut == 0 && !f.FirstReport {
		return
	}
	ss := sides(e, f)
	if len(ss) == 0 {
		return
	}
	end := f.WindowEnd
	if end.IsZero() {
		end = e.TS
	}
	start := end.Add(-time.Duration(f.DurationMS) * time.Millisecond)
	conns := int64(0)
	if f.FirstReport {
		conns = 1
	}
	a.windows.Add(1)
	a.mu.Lock()
	for _, s := range ss {
		row := store.TrafficHost{DeviceMAC: s.device, Direction: s.direction, Remote: s.remote, Proto: e.Proto, Port: e.DstPort,
			PeerMAC: s.peer, RemoteIP: s.remoteIP, App: string(f.App), ContentType: f.ContentType, TLSVersion: string(f.TLSVersion)}
		if s.kind != "" {
			row.Kind, row.KindFrom = string(s.kind), string(f.KindFrom)
		}
		first := true
		spread(start, end, Hour, s.in, s.out, func(span, from, to time.Time, in, out uint64) {
			c := int64(0)
			if first {
				c, first = conns, false // a connection counts in the hour it began
			}
			a.addHost(span, row, from, to, int64(in), int64(out), c)
		})
		spread(start, end, Bucket, s.in, s.out, func(span, _, _ time.Time, in, out uint64) {
			if in == 0 && out == 0 {
				return
			}
			// The device must have been counted in this hour (max_devices).
			hk := a.hour(span.Truncate(Hour).UnixMilli())
			if hk == nil {
				a.stale.Add(1)
				return
			}
			if _, ok := a.admit(hk, s.device); !ok {
				a.devicesDropped.Add(1)
				return
			}
			k := totalKey{span.UnixMilli(), s.device}
			t := a.totals[k]
			if t == nil {
				t = &store.TrafficTotal{Bucket: span, DeviceMAC: s.device}
				a.totals[k] = t
			}
			t.BytesIn += int64(in)
			t.BytesOut += int64(out)
		})
	}
	full := len(a.hosts)+len(a.totals) >= maxPending
	a.mu.Unlock()
	if full {
		a.Flush()
	}
}

// addHost adds one hour's part of a window to its row, or to the device's
// other row past the bounds.
func (a *Accountant) addHost(hour time.Time, row store.TrafficHost, from, to time.Time, in, out, conns int64) {
	h := hour.UnixMilli()
	hk := a.hour(h)
	if hk == nil {
		a.stale.Add(1)
		return
	}
	set, ok := a.admit(hk, row.DeviceMAC)
	if !ok {
		a.devicesDropped.Add(1)
		return
	}
	id := a.hash(row.Direction, row.Remote, row.Proto, row.Port)
	if _, known := set[id]; !known {
		if len(set) >= MaxHostsPerDevice || hk.n >= a.perHour {
			a.other.Add(1)
			row = store.TrafficHost{DeviceMAC: row.DeviceMAC}
		} else {
			set[id] = struct{}{}
			hk.n++
		}
	}
	k := hostKey{h, row.DeviceMAC, row.Direction, row.Remote, row.Proto, row.Port}
	r := a.hosts[k]
	if r == nil {
		r = &store.TrafficHost{Hour: hour, DeviceMAC: row.DeviceMAC, Direction: row.Direction, Remote: row.Remote, Proto: row.Proto,
			Port: row.Port, FirstSeen: from, LastSeen: to}
		a.hosts[k] = r
	}
	r.BytesIn += in
	r.BytesOut += out
	r.Connections += conns
	if from.Before(r.FirstSeen) {
		r.FirstSeen = from
	}
	if to.After(r.LastSeen) {
		r.LastSeen = to
	}
	for _, p := range []struct {
		dst *string
		v   string
	}{
		{&r.PeerMAC, row.PeerMAC}, {&r.RemoteIP, row.RemoteIP}, {&r.App, row.App}, {&r.ContentType, row.ContentType},
		{&r.TLSVersion, row.TLSVersion},
	} {
		if p.v != "" {
			*p.dst = p.v
		}
	}
	if row.Kind != "" {
		r.Kind, r.KindFrom = row.Kind, row.KindFrom
	}
}

// Flush hands what was counted since the last flush to the store. A write
// the store refuses is dropped and counted: nothing is kept for later, so
// memory stays bounded.
func (a *Accountant) Flush() {
	a.mu.Lock()
	hosts, totals := a.hosts, a.totals
	a.hosts, a.totals = map[hostKey]*store.TrafficHost{}, map[totalKey]*store.TrafficTotal{}
	a.mu.Unlock()
	var hs []store.TrafficHost
	var ts []store.TrafficTotal
	write := func() {
		n := uint64(len(hs) + len(ts))
		if n == 0 {
			return
		}
		if a.o.Store.AddTraffic(hs, ts) {
			a.rows.Add(n)
		} else {
			a.rowsDropped.Add(n)
			a.log.Debug("traffic rows dropped: store bulk queue full", "rows", n)
		}
		hs, ts = nil, nil
	}
	for _, h := range hosts {
		hs = append(hs, *h)
		if len(hs) >= maxRowsPerWrite {
			write()
		}
	}
	for _, t := range totals {
		ts = append(ts, *t)
		if len(hs)+len(ts) >= maxRowsPerWrite {
			write()
		}
	}
	write()
}

// Run flushes every interval until ctx ends, then once more.
func (a *Accountant) Run(ctx context.Context) {
	t := time.NewTicker(a.o.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			a.Flush()
			return
		case <-t.C:
			a.Flush()
		}
	}
}

// spread splits in and out bytes over the spans of size step that [start,
// end] covers, in proportion to time, and calls f for each span with its
// start, the part of [start, end] in it, and its bytes. The last span
// takes what rounding leaves, so the parts add up. A window of no length
// is one span.
func spread(start, end time.Time, step time.Duration, in, out uint64, f func(span, from, to time.Time, in, out uint64)) {
	if !end.After(start) {
		f(end.Truncate(step), end, end, in, out)
		return
	}
	total := float64(end.Sub(start))
	var doneIn, doneOut uint64
	for span := start.Truncate(step); span.Before(end); span = span.Add(step) {
		from, to := maxTime(span, start), minTime(span.Add(step), end)
		partIn, partOut := in-doneIn, out-doneOut
		if to.Before(end) {
			share := float64(to.Sub(from)) / total
			partIn, partOut = min(uint64(float64(in)*share), in-doneIn), min(uint64(float64(out)*share), out-doneOut)
		}
		doneIn, doneOut = doneIn+partIn, doneOut+partOut
		f(span, from, to, partIn, partOut)
	}
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
