// Package inventory keeps the device inventory in memory between the sensor
// and Tier 1 (SPEC sections 3 and 7): it learns devices from device_seen,
// classifies them, keeps their addresses and destination baselines, and
// attaches a device snapshot, a baseline result and the network of the
// other side to every event. Changes
// reach the store in batches, at most once a minute, except new devices,
// which are written at once.
package inventory

import (
	"container/list"
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/identity"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
	"github.com/devsoftx/local-firewall-agent/internal/ipinfo"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// Limits from SPEC section 7, and the inventory's own bounds.
const (
	maxIPs          = 32                 // addresses kept per device
	ipMaxAge        = 7 * 24 * time.Hour // addresses older than this are dropped
	maxServices     = 32                 // announced services kept per device
	maxBaselineAll  = 1 << 17            // baseline entries across all devices (about 60 MB at worst)
	maxDestLen      = 253                // longest destination kept (a DNS name's length)
	maxUntracked    = 4096               // MACs remembered that did not fit: this many of the first, and of the latest
	FlushInterval   = time.Minute        // last_seen and baseline updates (SPEC section 12)
	flushQueueDepth = 4
	flushRetry      = 5 * time.Second // after the flusher could not take a batch
)

// Config is the inventory's part of the daemon configuration.
type Config struct {
	MaxDevices     int
	LearningWindow time.Duration
	BaselineMax    int // per device
}

// ConfigFrom builds a Config from a validated daemon config.
func ConfigFrom(c *config.Config) Config {
	return Config{MaxDevices: c.Inventory.MaxDevices, LearningWindow: c.Inventory.LearningWindow, BaselineMax: c.Inventory.BaselineMaxPerDevice}
}

// Persister is the part of the store the inventory writes to.
type Persister interface {
	SaveDevices(ctx context.Context, devs []store.Device, now bool) error
	AddBaseline(ctx context.Context, entries []store.BaselineEntry, now bool) error
}

// Loader is the part of the store the inventory starts from.
type Loader interface {
	Devices(ctx context.Context) ([]store.Device, error)
	Baseline(ctx context.Context) ([]store.BaselineEntry, error)
}

// Options are the inventory's injected dependencies.
type Options struct {
	Clock      event.Clock
	Store      Persister
	OUI        *OUITable     // nil: no vendors
	Classifier *Classifier   // nil: the embedded table
	Metrics    *store.Rollup // nil: no rollups
	Logger     *slog.Logger
	// Networks names the networks of public addresses; nil: none are named.
	// Internal is the home's addresses, which are never looked up there.
	Networks *ipinfo.DB
	Internal intel.Internal
	// WaitForRoom makes Run wait for room in its output instead of dropping
	// (replay). Live pipelines leave it false (invariant I8).
	WaitForRoom bool
	// Alive, when set, is called from a ticker in the main loop: the
	// watchdog's liveness mark (SPEC section 15).
	Alive func()
	// ClockUnsynced says the system clock was not synchronized at start
	// (the Pi has no real-time clock). Devices first seen before
	// ClockSynced is called get a new learning window then (D-037).
	ClockUnsynced bool
}

// Stats are the inventory's counters.
type Stats struct {
	Events        uint64 `json:"events"`
	Devices       int    `json:"devices"`
	NewDevices    uint64 `json:"new_devices"`
	Untracked     uint64 `json:"devices_untracked"` // reported as new but not kept, at max_devices
	BaselineFull  uint64 `json:"baseline_full"`     // entries not learned for lack of room
	Dropped       uint64 `json:"events_dropped"`    // output queue full
	Flushes       uint64 `json:"flushes"`
	FlushDeferred uint64 `json:"flushes_deferred"` // the flusher was still busy
	FlushErrors   uint64 `json:"flush_errors"`
}

type baseKey struct {
	dest  string
	port  uint16
	proto string
}

type device struct {
	rec store.Device
	// KEV matches, worked out again when the catalog or what they are
	// matched by changes (SPEC section 7).
	kev      []string
	kevGen   uint64
	kevFor   kevSubject
	baseline map[baseKey]struct{}
	newBase  []store.BaselineEntry // learned since the last flush
	dirty    bool                  // rec changed since the last flush
	created  bool                  // not yet written to the store
}

// Inventory is single-goroutine state: call Process (or Run) from one
// goroutine. Flushes run on a separate flusher goroutine started by Run.
type Inventory struct {
	cfg        Config
	clock      event.Clock
	log        *slog.Logger
	store      Persister
	oui        *OUITable
	classifier *Classifier
	metrics    *store.Rollup
	wait       bool

	// A new OUI table or KEV catalog from feed sync, taken up by the
	// inventory goroutine before its next event.
	ouiNext atomic.Pointer[OUITable]
	kevNext atomic.Pointer[KEVMatcher]
	kev     *KEVMatcher
	kevGen  uint64

	networks atomic.Pointer[ipinfo.DB]
	internal intel.Internal

	devices    map[string]*device
	untracked  untracked
	baselineN  int
	lastFlush  time.Time
	retryAt    time.Time // no flush attempt before this, after a full flush queue
	flushQ     chan flushBatch
	newPending bool
	stats      Stats

	flushes, flushErrors atomic.Uint64 // updated by the flusher goroutine

	// Batches the store refused, handed back by the flusher and taken up
	// again by the inventory goroutine, so a store error loses nothing.
	failedMu sync.Mutex
	failed   []flushBatch

	edits    chan editReq // the owner's changes, applied by Run
	snapshot atomic.Pointer[Stats]
	alive    func()
	unsynced bool // the clock is not synchronized yet
}

type flushBatch struct {
	devices  []store.Device
	created  []string // devices in this batch not yet in the store
	baseline []store.BaselineEntry
	now      bool
}

// New returns an empty inventory; call Load to start from the store.
func New(cfg Config, o Options) *Inventory {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Classifier == nil {
		o.Classifier = DefaultClassifier()
	}
	inv := &Inventory{
		cfg: cfg, clock: o.Clock, log: o.Logger, store: o.Store, oui: o.OUI, classifier: o.Classifier,
		metrics: o.Metrics, wait: o.WaitForRoom, alive: o.Alive, unsynced: o.ClockUnsynced,
		devices: map[string]*device{}, edits: make(chan editReq),
		untracked: untracked{first: map[string]struct{}{}, latest: map[string]*list.Element{}},
		internal:  o.Internal,
	}
	inv.networks.Store(o.Networks)
	return inv
}

// Load reads every device and baseline entry from the store. A device's
// vendor and automatic class are worked out again, so a newer OUI table or
// rule set applies to devices already known.
func (inv *Inventory) Load(ctx context.Context, l Loader) error {
	devs, err := l.Devices(ctx)
	if err != nil {
		return err
	}
	for _, rec := range devs {
		d := &device{rec: rec, baseline: map[baseKey]struct{}{}}
		inv.updateVendor(d)
		// What an older version, or an older table, did not read from the
		// DHCP data it stored. Without any, the host name came from mDNS,
		// where older versions took the names routers repeat.
		if rec.DHCPFingerprint != "" || rec.DHCPVendorClass != "" {
			if d.rec.Detected.Apply(identity.Claims(event.SourceDHCP, &event.DeviceDetails{
				Hostname: rec.Hostname, DHCPVendorClass: rec.DHCPVendorClass,
			})) {
				d.dirty = true
			}
		}
		if v := identity.CleanVendorClass(rec.DHCPVendorClass); v != rec.DHCPVendorClass {
			d.rec.DHCPVendorClass, d.dirty = v, true
		}
		if n := len(d.rec.Services); n > 0 {
			if d.rec.Services = slices.DeleteFunc(d.rec.Services, isUUID); len(d.rec.Services) != n {
				d.dirty = true
			}
		}
		if inv.reclassify(d) {
			d.dirty = true
		}
		inv.devices[rec.MAC] = d
	}
	entries, err := l.Baseline(ctx)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if d := inv.devices[e.MAC]; d != nil {
			d.baseline[baseKey{e.Destination, e.Port, e.Proto}] = struct{}{}
			inv.baselineN++
		}
	}
	inv.lastFlush = inv.clock.Now()
	if !inv.unsynced {
		// The clock is right now, but an earlier run saw these devices
		// before it was, and stopped before it synchronized (D-100).
		inv.resetPreSync()
	}
	return nil
}

// Snapshot returns the counters as Run last published them, about once a
// second; it may be called from any goroutine (the dashboard).
func (inv *Inventory) Snapshot() Stats {
	if s := inv.snapshot.Load(); s != nil {
		return *s
	}
	return Stats{}
}

func (inv *Inventory) publish() {
	s := inv.Stats()
	inv.snapshot.Store(&s)
}

// Stats returns a snapshot of the counters. Call it from the inventory's goroutine.
func (inv *Inventory) Stats() Stats {
	st := inv.stats
	st.Devices = len(inv.devices)
	st.Flushes, st.FlushErrors = inv.flushes.Load(), inv.flushErrors.Load()
	return st
}

// SetOUI replaces the OUI table (a newly downloaded registry). Known
// devices get their vendor and automatic class worked out again before the
// next event. Safe to call from any goroutine.
func (inv *Inventory) SetOUI(t *OUITable) {
	if t != nil {
		inv.ouiNext.Store(t)
	}
}

// SetKEV replaces the KEV catalog. Safe to call from any goroutine.
func (inv *Inventory) SetKEV(m *KEVMatcher) {
	if m != nil {
		inv.kevNext.Store(m)
	}
}

// SetNetworks replaces the IP databases. Safe to call from any goroutine.
func (inv *Inventory) SetNetworks(d *ipinfo.DB) {
	if d != nil {
		inv.networks.Store(d)
	}
}

// Network returns what is known about the network of a public address, or
// nil. The home's own addresses have none: their network is the owner's
// provider, which nothing needs to know. Safe to call from any goroutine.
func (inv *Inventory) Network(a netip.Addr) *event.Remote {
	d := inv.networks.Load()
	if d == nil || !intel.IsPublic(a, inv.internal) {
		return nil
	}
	return d.Lookup(a)
}

// takeUpdates applies what SetOUI and SetKEV handed over.
func (inv *Inventory) takeUpdates() {
	if t := inv.ouiNext.Swap(nil); t != nil {
		inv.oui = t
		changed := 0
		for _, d := range inv.devices {
			if inv.updateVendor(d) {
				changed++
			}
			if inv.reclassify(d) {
				d.dirty = true
			}
		}
		inv.log.Info("OUI table applied", "prefixes", t.Len(), "devices_updated", changed)
	}
	if m := inv.kevNext.Swap(nil); m != nil {
		inv.kev = m
		inv.kevGen++
		inv.log.Info("KEV catalog applied", "entries", m.Len())
	}
}

// updateVendor looks the device's vendor up again and reports whether it
// changed. A vendor that a partial registry no longer lists is kept.
func (inv *Inventory) updateVendor(d *device) bool {
	v := inv.oui.Vendor(d.rec.MAC)
	if v == d.rec.Vendor || v == "" && !noVendor(d.rec.Vendor) {
		return false
	}
	d.rec.Vendor, d.dirty = v, true
	return true
}

// kevSubject is what a device is matched against the KEV catalog by.
type kevSubject struct{ vendor, maker, model, announced string }

// kevMatches returns d's possible KEV matches, working them out again when
// the catalog, a vendor or a model changed. The owner's model counts for
// the MAC address's vendor and for the maker the device announces. Without
// one, the announced model counts for the announced maker, or for the
// vendor when the device names no maker: a TP-Link plug that says it is an
// Apple TV is not a TP-Link router.
func (inv *Inventory) kevMatches(d *device) []string {
	k := kevSubject{vendor: d.rec.Vendor, maker: d.rec.Detected.Maker.Value, model: d.rec.Model, announced: d.rec.Detected.Model.Value}
	if d.kevGen == inv.kevGen && d.kevFor == k {
		return d.kev
	}
	d.kevGen, d.kevFor = inv.kevGen, k
	switch {
	case k.model != "":
		d.kev = append(inv.kev.Match(k.vendor, k.model), inv.kev.Match(k.maker, k.model)...)
		slices.Sort(d.kev)
		d.kev = slices.Compact(d.kev)
	case k.maker != "":
		d.kev = inv.kev.MatchAnnounced(k.maker, k.announced)
	default:
		d.kev = inv.kev.MatchAnnounced(k.vendor, k.announced)
	}
	return d.kev
}

// KEVMatches returns the possible KEV matches of the device with mac.
// Call it from the inventory's goroutine.
func (inv *Inventory) KEVMatches(mac string) []string {
	if d := inv.devices[mac]; d != nil {
		return slices.Clone(inv.kevMatches(d))
	}
	return nil
}

// Process updates the inventory from e and enriches e in place: the other
// side's network, device snapshot, baseline result, and new_device on
// device_seen.
func (inv *Inventory) Process(e *event.Event) {
	inv.takeUpdates()
	inv.stats.Events++
	if inv.metrics != nil {
		inv.metrics.Add(e.TS, "events", string(e.Type), 1)
		if f, ok := e.Fields.(*event.FlowEndFields); ok {
			inv.metrics.Add(e.TS, "bytes", "", int64(f.BytesOut+f.BytesIn))
		}
	}
	e.Remote = inv.Network(e.RemoteAddr())
	if e.DeviceMAC == "" {
		return
	}
	d := inv.devices[e.DeviceMAC]
	if e.Type == event.DeviceSeen {
		f := e.Fields.(*event.DeviceSeenFields)
		if d == nil {
			d = inv.create(e.DeviceMAC, e.TS)
			// Absent from the store: a new device (R-0001). A MAC seen while
			// the inventory is full is reported once, not with each of the
			// sensor's repeats.
			switch {
			case d != nil:
				f.NewDevice = true
			case inv.untracked.add(e.DeviceMAC):
				f.NewDevice = true
				inv.stats.Untracked++
			}
		}
		if d != nil {
			inv.fingerprint(d, e, f)
		}
	}
	if d == nil {
		return // only device_seen creates devices, so R-0001 always sees them first
	}
	// An idle flow_end is stamped at its deadline, minutes after the device
	// was last on the wire, so it does not move last_seen.
	// last_seen is written with the next flush, at most once a minute.
	if f, ok := e.Fields.(*event.FlowEndFields); (!ok || f.EndReason != event.EndIdle) && e.TS.After(d.rec.LastSeen) {
		d.rec.LastSeen, d.dirty = e.TS, true
	}
	inv.noteIP(d, deviceIP(e), e.TS)
	e.Device = &event.DeviceSnapshot{
		Class: d.rec.Class, ClassSource: d.rec.ClassSource, Vendor: d.rec.Vendor,
		Label: d.rec.Label, Model: d.rec.Model, Detected: detected(&d.rec.Detected), KEV: len(inv.kevMatches(d)) > 0,
	}
	inv.baselineCheck(d, e)
}

// detected is the event's form of an identity: no sources, and not the
// friendly name, which is personal.
func detected(id *identity.Identity) *event.Detected {
	d := event.Detected{Maker: id.Maker.Value, Model: id.Model.Value, OS: id.OS.Value, Firmware: id.Firmware.Value}
	if d == (event.Detected{}) {
		return nil
	}
	return &d
}

// untracked remembers MACs that did not fit in the inventory and were
// reported as new: the first maxUntracked for good, and after those the
// maxUntracked seen last. The sensor reports a MAC again every few minutes
// while it is in use, and one that is not remembered is new each time.
type untracked struct {
	first  map[string]struct{}
	latest map[string]*list.Element
	order  list.List // of the MACs in latest, the last seen in front
}

// add remembers mac and reports whether it was not remembered yet.
func (u *untracked) add(mac string) bool {
	if _, ok := u.first[mac]; ok {
		return false
	}
	if e, ok := u.latest[mac]; ok {
		u.order.MoveToFront(e)
		return false
	}
	if len(u.first) < maxUntracked {
		u.first[mac] = struct{}{}
		return true
	}
	if len(u.latest) >= maxUntracked {
		oldest := u.order.Back()
		delete(u.latest, oldest.Value.(string))
		u.order.Remove(oldest)
	}
	u.latest[mac] = u.order.PushFront(mac)
	return true
}

func (inv *Inventory) create(mac string, ts time.Time) *device {
	if len(inv.devices) >= inv.cfg.MaxDevices {
		if inv.stats.Untracked == 0 {
			inv.log.Warn("inventory is full; new devices are reported but not tracked", "max_devices", inv.cfg.MaxDevices)
		}
		return nil
	}
	d := &device{
		rec: store.Device{
			MAC: mac, Vendor: inv.oui.Vendor(mac), Class: ClassUnknown, ClassSource: "auto",
			FirstSeen: ts, LastSeen: ts, LearningUntil: ts.Add(inv.cfg.LearningWindow),
		},
		baseline: map[baseKey]struct{}{}, dirty: true, created: true,
	}
	d.rec.PreSync = inv.unsynced
	inv.reclassify(d)
	inv.devices[mac] = d
	inv.stats.NewDevices++
	inv.newPending = true
	return d
}

// fingerprint applies what a device_seen reveals (SPEC section 7: DHCP
// options 12, 55, 60; mDNS and SSDP services; the device's announced
// identity). The DHCP host name wins; an mDNS host name is used while there
// is none.
func (inv *Inventory) fingerprint(d *device, e *event.Event, f *event.DeviceSeenFields) {
	r, det := &d.rec, f.Details
	changed := false
	set := func(dst *string, v string) {
		if v != "" && *dst != v {
			*dst, changed = v, true
		}
	}
	switch f.Source {
	case event.SourceDHCP:
		set(&r.Hostname, det.Hostname)
		set(&r.DHCPFingerprint, det.DHCPFingerprint)
		set(&r.DHCPVendorClass, det.DHCPVendorClass)
	case event.SourceMDNS:
		if r.Hostname == "" {
			set(&r.Hostname, strings.TrimSuffix(det.Hostname, ".local"))
		}
		for _, s := range det.Services {
			changed = inv.addService(d, s) || changed
		}
	case event.SourceSSDP:
		if !isUUID(det.NT) {
			changed = inv.addService(d, det.NT) || changed
		}
	}
	changed = r.Detected.Apply(identity.Claims(f.Source, &det)) || changed
	if changed {
		d.dirty = true
		inv.reclassify(d)
	}
}

// isUUID reports an SSDP notification type that names the device itself
// ("uuid:..."), not a service. Every device sends one, and a device that
// made up more would fill its list of services with them.
func isUUID(nt string) bool { return len(nt) >= 5 && strings.EqualFold(nt[:5], "uuid:") }

func (inv *Inventory) addService(d *device, s string) bool {
	if s == "" || slices.Contains(d.rec.Services, s) || len(d.rec.Services) >= maxServices {
		return false
	}
	d.rec.Services = append(d.rec.Services, s)
	slices.Sort(d.rec.Services)
	return true
}

// reclassify sets the automatic class and reports whether it changed. An
// owner's class is left alone (class_source: user always wins).
func (inv *Inventory) reclassify(d *device) bool {
	if d.rec.ClassSource == "user" {
		return false
	}
	c := inv.classifier.Classify(Facts{
		Vendor: d.rec.Vendor, DHCPVendorClass: d.rec.DHCPVendorClass,
		DHCPFingerprint: d.rec.DHCPFingerprint, Services: d.rec.Services,
		Maker: d.rec.Detected.Maker.Value, Model: d.rec.Detected.Model.Value, Hostname: d.rec.Hostname,
	})
	if c == d.rec.Class && d.rec.ClassSource == "auto" {
		return false
	}
	d.rec.Class, d.rec.ClassSource = c, "auto"
	return true
}

// deviceIP is the device's own address in e: the source when it initiated
// or announced, the destination when it was reached from outside.
func deviceIP(e *event.Event) netip.Addr {
	switch {
	case e.Type == event.DeviceSeen:
		return e.SrcIP
	case e.Type == event.ScanSuspected:
		if e.Direction == event.Egress || e.Direction == event.Lateral {
			return e.SrcIP
		}
		return netip.Addr{}
	case e.Direction == event.Ingress:
		return e.DstIP
	case e.Direction == event.Egress || e.Direction == event.Lateral:
		return e.SrcIP
	}
	return netip.Addr{}
}

// noteIP records an address the device used: the last 7 days, at most 32,
// oldest dropped first (SPEC section 7).
func (inv *Inventory) noteIP(d *device, a netip.Addr, ts time.Time) {
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() {
		return
	}
	ips := d.rec.IPs
	if i := slices.IndexFunc(ips, func(s store.IPSeen) bool { return s.IP == a }); i >= 0 {
		if ts.After(ips[i].LastSeen) {
			ips[i].LastSeen, d.dirty = ts, true
		}
		return
	}
	ips = slices.DeleteFunc(ips, func(s store.IPSeen) bool { return ts.Sub(s.LastSeen) > ipMaxAge })
	if len(ips) >= maxIPs {
		oldest := 0
		for i := range ips {
			if ips[i].LastSeen.Before(ips[oldest].LastSeen) {
				oldest = i
			}
		}
		ips = slices.Delete(ips, oldest, oldest+1)
	}
	d.rec.IPs = append(ips, store.IPSeen{IP: a, LastSeen: ts})
	d.dirty = true
}

// baselineCheck learns and checks the device's destinations (SPEC section
// 7) for events the device initiated: flow_start, flow_end and dns_query.
// Learning uses flow_end and dns_query inside the learning window, which
// runs in event time from first_seen; after it, a destination outside the
// baseline is new.
func (inv *Inventory) baselineCheck(d *device, e *event.Event) {
	if e.Direction != event.Egress && e.Direction != event.Lateral {
		return
	}
	var k baseKey
	learnable := false
	switch f := e.Fields.(type) {
	case *event.FlowStartFields:
		k = baseKey{destination(f.DstName, e.DstIP), e.DstPort, e.Proto}
	case *event.FlowEndFields:
		k = baseKey{destination(f.DstName, e.DstIP), e.DstPort, e.Proto}
		learnable = true
	case *event.DNSQueryFields:
		k = baseKey{f.ResolverIP.String(), 53, e.Proto}
		learnable = true
	default:
		return
	}
	learning := e.TS.Before(d.rec.LearningUntil)
	_, known := d.baseline[k]
	if learning && learnable && !known {
		if len(d.baseline) >= inv.cfg.BaselineMax || inv.baselineN >= maxBaselineAll {
			inv.stats.BaselineFull++
		} else {
			d.baseline[k] = struct{}{}
			d.newBase = append(d.newBase, store.BaselineEntry{
				MAC: d.rec.MAC, Destination: k.dest, Port: k.port, Proto: k.proto, FirstSeen: e.TS, Source: "learned",
			})
			inv.baselineN++
		}
	}
	e.Baseline = &event.BaselineResult{Destination: k.dest, Learning: learning, NewDestination: !learning && !known}
}

// destination is the baseline key of SPEC section 7: the registrable
// domain of the name when there is one, otherwise the address. It is cut
// to 253 bytes and copied, so a long hostile name neither inflates the
// baseline nor keeps its whole event string alive.
func destination(name string, ip netip.Addr) string {
	if name == "" {
		return ip.String()
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		d = name // a public suffix itself, or a single label
	}
	if len(d) > maxDestLen {
		d = d[:maxDestLen]
	}
	return strings.Clone(d)
}

// takeBatch collects what changed since the last flush. With newOnly it
// takes only devices not yet in the store. Addresses older than 7 days
// (by the device's last_seen) are dropped on the way.
func (inv *Inventory) takeBatch(newOnly bool) flushBatch {
	b := flushBatch{now: newOnly}
	macs := make([]string, 0, len(inv.devices))
	for mac, d := range inv.devices {
		if d.created || (!newOnly && (d.dirty || len(d.newBase) > 0)) {
			macs = append(macs, mac)
		}
	}
	slices.Sort(macs)
	for _, mac := range macs {
		d := inv.devices[mac]
		if d.created || d.dirty {
			d.rec.IPs = slices.DeleteFunc(d.rec.IPs, func(s store.IPSeen) bool { return d.rec.LastSeen.Sub(s.LastSeen) > ipMaxAge })
			b.devices = append(b.devices, cloneDevice(d.rec))
			if d.created {
				b.created = append(b.created, mac)
			}
			d.dirty, d.created = false, false
		}
		if !newOnly {
			b.baseline = append(b.baseline, d.newBase...)
			d.newBase = nil
		}
	}
	return b
}

func (b flushBatch) empty() bool { return len(b.devices) == 0 && len(b.baseline) == 0 }

// requeue puts a batch that was not written back into the pending state:
// its devices dirty again, new devices still new, baseline entries pending.
func (inv *Inventory) requeue(b flushBatch) {
	for _, rec := range b.devices {
		if d := inv.devices[rec.MAC]; d != nil {
			d.dirty = true
		}
	}
	for _, mac := range b.created {
		if d := inv.devices[mac]; d != nil {
			d.created = true
			inv.newPending = true
		}
	}
	for _, e := range b.baseline {
		if d := inv.devices[e.MAC]; d != nil {
			d.newBase = append(d.newBase, e)
		}
	}
}

// takeFailed requeues the batches the flusher could not write.
func (inv *Inventory) takeFailed() {
	inv.failedMu.Lock()
	failed := inv.failed
	inv.failed = nil
	inv.failedMu.Unlock()
	for _, b := range failed {
		inv.requeue(b)
	}
}

func cloneDevice(r store.Device) store.Device {
	r.Services = slices.Clone(r.Services)
	r.IPs = slices.Clone(r.IPs)
	return r
}

// Flush writes every change to the store at once and waits for it, for
// shutdown and tests. What could not be written stays pending.
func (inv *Inventory) Flush(ctx context.Context) error {
	inv.takeFailed()
	b := inv.takeBatch(false)
	b.now = true
	inv.newPending = false
	inv.lastFlush = inv.clock.Now()
	if err := inv.write(ctx, b); err != nil {
		inv.requeue(b)
		return err
	}
	return nil
}

// write saves a batch's devices, then its baseline entries (whose rows
// need the devices').
func (inv *Inventory) write(ctx context.Context, b flushBatch) error {
	if inv.store == nil || b.empty() {
		return nil
	}
	inv.flushes.Add(1)
	if err := inv.store.SaveDevices(ctx, b.devices, b.now); err != nil {
		inv.flushErrors.Add(1)
		return err
	}
	if err := inv.store.AddBaseline(ctx, b.baseline, b.now); err != nil {
		inv.flushErrors.Add(1)
		return err
	}
	return nil
}

// Run is the inventory stage: it enriches each event from in and passes it
// to out, until in is closed; then it writes what is left and closes out.
// It never blocks on out unless WaitForRoom is set: a full queue drops the
// event and counts it (invariant I8). Store writes happen on a flusher
// goroutine, so a slow store never holds up events; a batch the flusher
// cannot take, or the store refuses, stays pending for a later flush.
func (inv *Inventory) Run(ctx context.Context, in <-chan event.Event, out chan<- event.Event) error {
	defer close(out)
	inv.flushQ = make(chan flushBatch, flushQueueDepth)
	flusherDone := make(chan struct{})
	go func() {
		defer close(flusherDone)
		for b := range inv.flushQ {
			if err := inv.write(context.Background(), b); err != nil {
				inv.log.Error("inventory flush failed; kept for the next one", "err", err, "devices", len(b.devices), "baseline", len(b.baseline))
				inv.failedMu.Lock()
				inv.failed = append(inv.failed, b)
				inv.failedMu.Unlock()
			}
		}
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
loop:
	for {
		select {
		case e, ok := <-in:
			if !ok {
				break loop
			}
			inv.Process(&e)
			inv.maybeFlush(e.TS)
			inv.forward(ctx, out, e)
		case <-tick.C:
			inv.maybeFlush(inv.clock.Now()) // an idle network still gets its updates written
			inv.publish()
			if inv.alive != nil {
				inv.alive()
			}
		case r := <-inv.edits:
			if r.sync {
				r.reply <- inv.applySync()
			} else {
				r.reply <- inv.applyEdit(r.e)
			}
			inv.publish()
		}
	}
	defer inv.publish()
	close(inv.flushQ)
	<-flusherDone
	inv.flushQ = nil
	return inv.Flush(context.Background())
}

func (inv *Inventory) forward(ctx context.Context, out chan<- event.Event, e event.Event) {
	if inv.wait {
		select {
		case out <- e:
		case <-ctx.Done():
			inv.stats.Dropped++
		}
		return
	}
	select {
	case out <- e:
	default:
		inv.stats.Dropped++
		if inv.metrics != nil {
			inv.metrics.Add(e.TS, "drops", "inventory", 1)
		}
	}
}

// maybeFlush hands new devices to the flusher at once and everything else
// once FlushInterval has passed since the last flush. When the flusher is
// still busy, nothing is tried again for flushRetry, so a slow store does
// not make every event rebuild a batch.
func (inv *Inventory) maybeFlush(now time.Time) {
	inv.takeFailed()
	if now.Before(inv.retryAt) {
		return
	}
	if inv.newPending {
		if !inv.send(inv.takeBatch(true)) {
			inv.retryAt = now.Add(flushRetry)
			return
		}
		inv.newPending = false
	}
	if now.Sub(inv.lastFlush) < FlushInterval {
		return
	}
	if !inv.send(inv.takeBatch(false)) {
		inv.stats.FlushDeferred++
		inv.retryAt = now.Add(flushRetry)
		return
	}
	inv.lastFlush = now
}

// send gives b to the flusher without waiting, or puts it back.
func (inv *Inventory) send(b flushBatch) bool {
	if b.empty() {
		return true
	}
	select {
	case inv.flushQ <- b:
		return true
	default:
		inv.requeue(b)
		return false
	}
}
