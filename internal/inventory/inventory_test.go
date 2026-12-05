package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/ipinfo"
	"github.com/devsoftx/local-firewall-agent/internal/ipinfo/ipinfotest"
	"github.com/devsoftx/local-firewall-agent/internal/sensor"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata/inventory")

var (
	sensorFixtures = filepath.Join("..", "..", "testdata", "sensor")
	goldenDir      = filepath.Join("..", "..", "testdata", "inventory")
	t0             = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
)

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(m.Run())
}

func mustMAC(s string) sensor.MAC {
	hw, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	m, _ := sensor.MACFromHardwareAddr(hw)
	return m
}

const (
	routerMAC = "02:00:00:00:00:01"
	camMAC    = "02:00:00:00:00:0a"
	piMAC     = "02:00:00:00:00:99"
)

// sensorConfig matches the sensor fixtures' configuration: the daemon
// defaults, the Pi's own MAC, and optionally the router as a configured
// gateway.
func sensorConfig(staticGateway bool) sensor.Config {
	c, err := config.Parse(nil)
	if err != nil {
		panic(err)
	}
	sc := sensor.ConfigFrom(c, []sensor.MAC{mustMAC(piMAC)})
	if staticGateway {
		sc.GatewayMACs = []sensor.MAC{mustMAC(routerMAC)}
	}
	return sc
}

func defaultConfig() Config {
	c, _ := config.Parse(nil)
	return ConfigFrom(c)
}

func openStore(t *testing.T, path string) *store.Store {
	t.Helper()
	s, err := store.Open(context.Background(), path, store.Options{PriorityQueue: 64, BulkQueue: 64, BatchWait: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// pipeline is a sensor replay feeding an inventory backed by a real store,
// as in lfa run --pcap.
type pipeline struct {
	t        *testing.T
	store    *store.Store
	inv      *Inventory
	clock    *event.ManualClock
	internal *sensor.InternalSet
}

// testNetworks is the made-up database of networks the replays use: it
// names the documentation ranges, which the fixtures use as the Internet.
func testNetworks(t testing.TB) *ipinfo.DB {
	d, err := ipinfo.Open(ipinfotest.Databases(ipinfotest.Networks))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func newPipeline(t *testing.T, dbPath string, cfg Config, oui *OUITable) *pipeline {
	t.Helper()
	if dbPath == "" {
		dbPath = filepath.Join(t.TempDir(), store.FileName)
	}
	st := openStore(t, dbPath)
	clock := event.NewManualClock(time.Time{})
	c, _ := config.Parse(nil)
	internal := sensor.NewInternalSet(c.InternalPrefixes())
	inv := New(cfg, Options{Clock: clock, Store: st, OUI: oui, WaitForRoom: true, Networks: testNetworks(t), Internal: internal})
	if err := inv.Load(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	return &pipeline{t: t, store: st, inv: inv, clock: clock, internal: internal}
}

// replay runs one sensor fixture through the sensor and the inventory and
// returns the enriched events.
func (p *pipeline) replay(name string, staticGateway bool) []event.Event {
	t := p.t
	t.Helper()
	f, err := os.Open(filepath.Join(sensorFixtures, name+".pcap"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	return p.replayFrom(f, staticGateway)
}

func (p *pipeline) replayFrom(r io.Reader, staticGateway bool) []event.Event {
	t := p.t
	t.Helper()
	src := &sensor.Replay{Reader: r, Config: sensorConfig(staticGateway), IDs: event.NewDeterministicIDs(1), Clock: p.clock, Internal: p.internal}
	in, out := make(chan event.Event, 16), make(chan event.Event, 16)
	runDone := make(chan error, 1)
	go func() { runDone <- p.inv.Run(context.Background(), in, out) }()
	var evs []event.Event
	collected := make(chan struct{})
	go func() {
		for e := range out {
			evs = append(evs, e)
		}
		close(collected)
	}()
	if err := src.Run(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	close(in)
	<-collected
	if err := <-runDone; err != nil {
		t.Fatal(err)
	}
	if err := p.store.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	return evs
}

func encodeJSONL(t *testing.T, evs []event.Event) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, e := range evs {
		line, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join(goldenDir, name)
	if *update {
		if err := os.MkdirAll(goldenDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/inventory -update)", err)
	}
	if !bytes.Equal(got, want) {
		gl, wl := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
		for i := range max(len(gl), len(wl)) {
			var g, w string
			if i < len(gl) {
				g = gl[i]
			}
			if i < len(wl) {
				w = wl[i]
			}
			if g != w {
				t.Fatalf("%s differs at line %d:\n  want %s\n  got  %s", path, i+1, w, g)
			}
		}
	}
}

// testOUI gives two fixture devices a vendor: the camera's prefix, and one
// device that says nothing but its vendor.
func testOUI(t *testing.T) *OUITable {
	t.Helper()
	o, err := OUIFromMap(map[string]string{"02:aa:01": "Espressif Inc.", "02:aa:08": "Sonos, Inc."})
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// devicesJSON is the stored inventory as stable, readable JSON.
func devicesJSON(t *testing.T, st *store.Store) []byte {
	t.Helper()
	devs, err := st.Devices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(devs, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

// TestReplayProducesDevicesAndClasses is the first M2 acceptance criterion.
func TestReplayProducesDevicesAndClasses(t *testing.T) {
	p := newPipeline(t, "", defaultConfig(), testOUI(t))
	p.replay("home_devices", true)
	devs, _ := p.store.Devices(context.Background())
	want := map[string]string{
		routerMAC:           ClassNetwork,  // SSDP InternetGatewayDevice
		"02:aa:01:00:00:01": ClassIoT,      // udhcp DHCP client (and an Espressif OUI)
		"02:aa:02:00:00:02": ClassPhone,    // android-dhcp vendor class
		"02:aa:03:00:00:03": ClassComputer, // MSFT 5.0 vendor class
		"02:aa:04:00:00:04": ClassIoT,      // _googlecast receiver
		"02:aa:05:00:00:05": ClassPhone,    // _apple-mobdev2
		"02:aa:06:00:00:06": ClassIoT,      // SSDP DIAL device
		"02:aa:07:00:00:07": ClassComputer, // _workstation, _ssh
		"02:aa:08:00:00:08": ClassIoT,      // vendor only: Sonos
		"02:aa:09:00:00:09": ClassIoT,      // Android TV: the cast receiver outranks the android vendor class
	}
	got := map[string]string{}
	for _, d := range devs {
		got[d.MAC] = d.Class
	}
	for mac, class := range want {
		if got[mac] != class {
			t.Errorf("%s: class %q, want %q", mac, got[mac], class)
		}
	}
	if len(devs) != len(want) {
		t.Errorf("%d devices, want %d", len(devs), len(want))
	}
	checkGolden(t, "home_devices.devices.json", devicesJSON(t, p.store))

	// Without a vendor table the vendor-only device stays unknown.
	p = newPipeline(t, "", defaultConfig(), nil)
	p.replay("home_devices", true)
	for _, d := range must(p.store.Devices(context.Background())) {
		if d.MAC == "02:aa:08:00:00:08" && d.Class != ClassUnknown {
			t.Errorf("vendor-less device classed %q", d.Class)
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// TestEnrichedEventsGolden replays sensor fixtures through the inventory
// with the production classifier and no vendor table, as lfa run --pcap
// does, and compares the enriched event streams.
func TestEnrichedEventsGolden(t *testing.T) {
	for _, fx := range []struct {
		name   string
		static bool
	}{{"ipv4_home", false}, {"ipv6_public", false}, {"home_devices", true}, {"identity", true}, {"baseline_week", true}, {"quiet_hour", true}, {"connections", true}, {"traffic", true}} {
		t.Run(fx.name, func(t *testing.T) {
			p := newPipeline(t, "", defaultConfig(), nil)
			checkGolden(t, fx.name+".events.jsonl", encodeJSONL(t, p.replay(fx.name, fx.static)))
		})
	}
}

// find returns the first event of typ to dst that satisfies more.
func find(t *testing.T, evs []event.Event, typ event.Type, dst netip.AddrPort, more func(event.Event) bool) event.Event {
	t.Helper()
	for _, e := range evs {
		if e.Type == typ && e.DstIP == dst.Addr() && e.DstPort == dst.Port() && (more == nil || more(e)) {
			return e
		}
	}
	t.Fatalf("no %s to %s", typ, dst)
	return event.Event{}
}

func after(day int) func(event.Event) bool {
	return func(e event.Event) bool { return e.TS.Sub(t0) >= time.Duration(day)*24*time.Hour }
}

// TestBaselineLearnsThenFlags is the second M2 acceptance criterion: the
// baseline learns during the 7-day window and flags a new destination
// after it, measured in event time (the whole replay takes milliseconds).
func TestBaselineLearnsThenFlags(t *testing.T) {
	started := time.Now()
	p := newPipeline(t, "", defaultConfig(), nil)
	evs := p.replay("baseline_week", true)
	if time.Since(started) > time.Minute {
		t.Fatal("replay should take far less than a minute of wall time")
	}
	ap := netip.AddrPortFrom
	type check struct {
		about    string
		e        event.Event
		dest     string
		learning bool
		isNew    bool
	}
	checks := []check{
		{"day 0 DNS to the router: learned", find(t, evs, event.DNSQuery, ap(netip.MustParseAddr("192.0.2.1"), 53), nil), "192.0.2.1", true, false},
		{"day 0 NTP, named by DNS", find(t, evs, event.FlowEnd, ap(netip.MustParseAddr("198.51.100.20"), 123), nil), "example.net", true, false},
		{"day 1 HTTPS to the API", find(t, evs, event.FlowEnd, ap(netip.MustParseAddr("203.0.113.9"), 443), nil), "example.com", true, false},
		{"day 8 DNS to the same resolver", find(t, evs, event.DNSQuery, ap(netip.MustParseAddr("192.0.2.1"), 53), after(8)), "192.0.2.1", false, false},
		{"day 8 another host of a known domain", find(t, evs, event.FlowStart, ap(netip.MustParseAddr("203.0.113.10"), 443), nil), "example.com", false, false},
		{"day 8 flow_end too", find(t, evs, event.FlowEnd, ap(netip.MustParseAddr("203.0.113.10"), 443), nil), "example.com", false, false},
		{"day 8 an address never seen", find(t, evs, event.FlowStart, ap(netip.MustParseAddr("198.51.100.66"), 443), nil), "198.51.100.66", false, true},
		{"day 8 its flow_end", find(t, evs, event.FlowEnd, ap(netip.MustParseAddr("198.51.100.66"), 443), nil), "198.51.100.66", false, true},
		{"day 8 a new resolver", find(t, evs, event.DNSQuery, ap(netip.MustParseAddr("198.51.100.53"), 53), nil), "198.51.100.53", false, true},
	}
	for _, c := range checks {
		b := c.e.Baseline
		if b == nil {
			t.Errorf("%s: no baseline result", c.about)
			continue
		}
		if b.Destination != c.dest || b.Learning != c.learning || b.NewDestination != c.isNew {
			t.Errorf("%s: got %+v, want destination %s learning %v new %v", c.about, *b, c.dest, c.learning, c.isNew)
		}
	}
	// Ingress and device_seen events carry no baseline result.
	for _, e := range evs {
		if e.Baseline != nil && e.Direction == event.Ingress {
			t.Errorf("baseline on an ingress event: %+v", e)
		}
	}
	// The store holds what was learned, and only that.
	entries, _ := p.store.Baseline(context.Background())
	var got []string
	for _, e := range entries {
		got = append(got, e.Destination+":"+strconv.Itoa(int(e.Port))+"/"+e.Proto)
	}
	want := []string{"192.0.2.1:53/udp", "example.com:443/tcp", "example.net:123/udp"}
	if !slices.Equal(got, want) {
		t.Errorf("stored baseline %v, want %v", got, want)
	}
}

// TestNewDeviceOnlyWhenAbsentFromStore is the third M2 acceptance
// criterion: new_device is set for MACs absent from the store, and a
// restart (a new inventory and sensor on the same database) does not set
// it again.
func TestNewDeviceOnlyWhenAbsentFromStore(t *testing.T) {
	db := filepath.Join(t.TempDir(), store.FileName)
	newDevices := func(evs []event.Event) []string {
		var out []string
		for _, e := range evs {
			if f, ok := e.Fields.(*event.DeviceSeenFields); ok && f.NewDevice {
				out = append(out, e.DeviceMAC)
			}
		}
		slices.Sort(out)
		return out
	}

	p := newPipeline(t, db, defaultConfig(), nil)
	first := newDevices(p.replay("ipv4_home", false))
	if want := []string{routerMAC, camMAC, "02:00:00:00:00:0b"}; !slices.Equal(first, want) {
		t.Fatalf("first run new devices %v, want %v (once each)", first, want)
	}
	p.store.Close()

	// Restart: same database, fresh inventory and sensor.
	p = newPipeline(t, db, defaultConfig(), nil)
	if again := newDevices(p.replay("ipv4_home", false)); len(again) != 0 {
		t.Fatalf("after a restart, known devices were new again: %v", again)
	}
	// A different capture on the same database: only its unknown MACs are new.
	got := newDevices(p.replay("home_devices", true))
	if len(got) != 9 || slices.Contains(got, routerMAC) {
		t.Fatalf("home_devices new devices %v, want the 9 devices other than the known router", got)
	}
}

// fakeStore records writes, for flush timing tests. The flusher calls it
// from its own goroutine, so it locks; failN makes that many SaveDevices
// calls fail first.
type fakeStore struct {
	mu    sync.Mutex
	saves []fakeSave
	base  []store.BaselineEntry
	failN int
}

func (f *fakeStore) snapshot() ([]fakeSave, []store.BaselineEntry) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.saves), slices.Clone(f.base)
}

type fakeSave struct {
	macs []string
	now  bool
}

func (f *fakeStore) SaveDevices(_ context.Context, devs []store.Device, now bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failN > 0 {
		f.failN--
		return errors.New("disk full")
	}
	var macs []string
	for _, d := range devs {
		macs = append(macs, d.MAC)
	}
	f.saves = append(f.saves, fakeSave{macs, now})
	return nil
}

func (f *fakeStore) AddBaseline(_ context.Context, e []store.BaselineEntry, _ bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.base = append(f.base, e...)
	return nil
}

func seen(mac string, ts time.Time) event.Event {
	return event.Event{TS: ts, Type: event.DeviceSeen, Direction: event.Unknown, DeviceMAC: mac, Fields: &event.DeviceSeenFields{Source: event.SourceFrame}}
}

func egress(mac string, ts time.Time, typ event.Type, name string, dst netip.AddrPort) event.Event {
	e := event.Event{TS: ts, Type: typ, Direction: event.Egress, DeviceMAC: mac, Proto: "tcp",
		SrcIP: netip.MustParseAddr("192.0.2.10"), SrcPort: 50000, DstIP: dst.Addr(), DstPort: dst.Port()}
	switch typ {
	case event.FlowStart:
		e.Fields = &event.FlowStartFields{DstName: name, NameSource: event.NameDNS}
	case event.FlowEnd:
		e.Fields = &event.FlowEndFields{DstName: name, NameSource: event.NameDNS, EndReason: event.EndFIN}
	}
	return e
}

// TestFlushCadence checks SPEC section 12: a new device is written at once;
// last_seen and baseline updates at most once a minute (in event time).
func TestFlushCadence(t *testing.T) {
	fs := &fakeStore{}
	clock := event.NewManualClock(t0)
	inv := New(defaultConfig(), Options{Clock: clock, Store: fs, WaitForRoom: true})
	if err := inv.Load(context.Background(), emptyLoader{}); err != nil {
		t.Fatal(err)
	}
	in, out := make(chan event.Event), make(chan event.Event, 100)
	done := make(chan error)
	go func() { done <- inv.Run(context.Background(), in, out) }()
	web := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.9"), 443)
	in <- seen(camMAC, t0)
	for i := 1; i <= 50; i++ { // 50 s of traffic
		in <- egress(camMAC, t0.Add(time.Duration(i)*time.Second), event.FlowEnd, "a.example.com", web)
	}
	in <- seen(camMAC, t0.Add(51*time.Second)) // a sync point: the inventory has handled all before it
	saves := waitSaves(fs, 1)
	if len(saves) != 1 || !saves[0].now {
		t.Fatalf("within the first minute: saves %+v, want only the immediate new-device write", saves)
	}
	in <- egress(camMAC, t0.Add(61*time.Second), event.FlowEnd, "a.example.com", web)
	saves = waitSaves(fs, 2)
	if len(saves) != 2 || saves[1].now {
		t.Fatalf("after a minute: saves %+v, want the periodic flush", saves)
	}
	close(in)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, base := fs.snapshot(); len(base) != 1 {
		t.Fatalf("baseline %v", base)
	}
}

// waitSaves waits (up to a second) for at least n saves, then a moment
// more in case others follow, and returns what was saved.
func waitSaves(fs *fakeStore, n int) []fakeSave {
	for range 1000 {
		if saves, _ := fs.snapshot(); len(saves) >= n {
			break
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	saves, _ := fs.snapshot()
	return saves
}

// TestLastSeenIsPersisted: last_seen and an address's last-seen time move
// with traffic and reach the store with the next flush.
func TestLastSeenIsPersisted(t *testing.T) {
	st := openStore(t, filepath.Join(t.TempDir(), store.FileName))
	inv := New(defaultConfig(), Options{Clock: event.NewManualClock(t0), Store: st})
	web := netip.MustParseAddrPort("203.0.113.9:443")
	for _, e := range []event.Event{seen(camMAC, t0), egress(camMAC, t0.Add(time.Second), event.FlowStart, "", web)} {
		inv.Process(&e)
	}
	if err := inv.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	later := egress(camMAC, t0.Add(2*time.Hour), event.FlowStart, "", web)
	inv.Process(&later)
	if err := inv.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	devs, _ := st.Devices(context.Background())
	if len(devs) != 1 || !devs[0].LastSeen.Equal(t0.Add(2*time.Hour)) || len(devs[0].IPs) != 1 || !devs[0].IPs[0].LastSeen.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("stored device %+v", devs)
	}
}

// TestFailedFlushIsRetried: a write the store refuses is kept and written
// later, baseline entries included.
func TestFailedFlushIsRetried(t *testing.T) {
	fs := &fakeStore{failN: 2}
	clock := event.NewManualClock(t0)
	inv := New(defaultConfig(), Options{Clock: clock, Store: fs, WaitForRoom: true})
	in, out := make(chan event.Event), make(chan event.Event, 100)
	done := make(chan error)
	go func() { done <- inv.Run(context.Background(), in, out) }()
	in <- seen(camMAC, t0)
	in <- egress(camMAC, t0.Add(time.Second), event.FlowEnd, "a.example.com", netip.MustParseAddrPort("203.0.113.9:443"))
	in <- egress(camMAC, t0.Add(2*time.Minute), event.FlowEnd, "b.example.org", netip.MustParseAddrPort("203.0.113.10:443"))
	close(in)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	saves, base := fs.snapshot()
	if len(saves) == 0 || len(base) != 2 {
		t.Fatalf("after two refused writes: saves %+v, baseline %v; want everything written", saves, base)
	}
}

func TestRequeueKeepsNewDeviceUrgent(t *testing.T) {
	inv := New(defaultConfig(), Options{Clock: event.NewManualClock(t0)})
	e := seen(camMAC, t0)
	inv.Process(&e)
	inv.newPending = false
	b := inv.takeBatch(false) // an interval flush that took the new device
	if len(b.created) != 1 {
		t.Fatalf("batch %+v", b)
	}
	inv.requeue(b)
	if d := inv.devices[camMAC]; !d.created || !inv.newPending {
		t.Fatal("a requeued new device must still be written at once")
	}
}

func TestDestinationIsBounded(t *testing.T) {
	long := strings.Repeat(`\255`, 300) + ".example"
	if d := destination(long, netip.Addr{}); len(d) > maxDestLen {
		t.Fatalf("destination of %d bytes", len(d))
	}
}

type emptyLoader struct{}

func (emptyLoader) Devices(context.Context) ([]store.Device, error)         { return nil, nil }
func (emptyLoader) Baseline(context.Context) ([]store.BaselineEntry, error) { return nil, nil }

// TestInvariant_I8 covers the inventory's part of I8: its output queue
// never blocks the pipeline, and its state is bounded.
func TestInvariant_I8(t *testing.T) {
	t.Run("full output drops and counts", func(t *testing.T) {
		clock := event.NewManualClock(t0)
		inv := New(defaultConfig(), Options{Clock: clock})
		in, out := make(chan event.Event, 10), make(chan event.Event, 2)
		for i := range 10 {
			in <- seen(camMAC, t0.Add(time.Duration(i)*time.Second))
		}
		close(in)
		done := make(chan error)
		go func() { done <- inv.Run(context.Background(), in, out) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the inventory blocked on a full output queue")
		}
		if st := inv.Stats(); st.Dropped != 8 {
			t.Fatalf("dropped %d, want 8", st.Dropped)
		}
	})
	t.Run("devices and baselines are bounded", func(t *testing.T) {
		cfg := defaultConfig()
		cfg.MaxDevices, cfg.BaselineMax = 16, 20
		inv := New(cfg, Options{Clock: event.NewManualClock(t0)})
		newCount := 0
		for i := range 100 {
			mac := net.HardwareAddr{2, 0x10, 0, 0, 0, byte(i)}.String()
			for range 2 { // seen twice: an untracked MAC is new, and counted, only once
				e := seen(mac, t0)
				inv.Process(&e)
				if e.Fields.(*event.DeviceSeenFields).NewDevice {
					newCount++
				}
			}
			for j := range 50 {
				e := egress(mac, t0.Add(time.Second), event.FlowEnd, "", netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(j)}), 443))
				inv.Process(&e)
			}
		}
		st := inv.Stats()
		if st.Devices != 16 || newCount != 100 || st.Untracked != 84 {
			t.Errorf("devices %d, new %d, untracked %d", st.Devices, newCount, st.Untracked)
		}
		for mac, d := range inv.devices {
			if len(d.baseline) > cfg.BaselineMax {
				t.Errorf("%s: %d baseline entries, limit %d", mac, len(d.baseline), cfg.BaselineMax)
			}
		}
		if st.BaselineFull == 0 {
			t.Error("baseline overflow not counted")
		}
	})
	t.Run("addresses are bounded and age out", func(t *testing.T) {
		inv := New(defaultConfig(), Options{Clock: event.NewManualClock(t0)})
		e := seen(camMAC, t0)
		inv.Process(&e)
		d := inv.devices[camMAC]
		for i := range 40 {
			inv.noteIP(d, netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), t0.Add(time.Duration(i)*time.Second))
		}
		if len(d.rec.IPs) != maxIPs || d.rec.IPs[0].IP != netip.AddrFrom4([4]byte{192, 0, 2, 8}) {
			t.Fatalf("addresses: %d, first %v", len(d.rec.IPs), d.rec.IPs[0])
		}
		inv.noteIP(d, netip.MustParseAddr("2001:db8::1"), t0.Add(8*24*time.Hour))
		if len(d.rec.IPs) != 1 {
			t.Fatalf("addresses older than 7 days kept: %v", d.rec.IPs)
		}
	})
}

func TestOwnerClassIsKept(t *testing.T) {
	fs := &fakeStore{}
	inv := New(defaultConfig(), Options{Clock: event.NewManualClock(t0), Store: fs})
	l := fixedLoader{devs: []store.Device{{MAC: camMAC, Class: ClassComputer, ClassSource: "user", DHCPVendorClass: "udhcp 1.36.1",
		FirstSeen: t0, LastSeen: t0, LearningUntil: t0.Add(time.Hour)}}}
	if err := inv.Load(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	e := event.Event{TS: t0, Type: event.DeviceSeen, DeviceMAC: camMAC, Direction: event.Unknown,
		Fields: &event.DeviceSeenFields{Source: event.SourceMDNS, Details: event.DeviceDetails{Services: []string{"_googlecast._tcp"}}}}
	inv.Process(&e)
	if e.Device == nil || e.Device.Class != ClassComputer || e.Device.ClassSource != "user" {
		t.Fatalf("owner's class overwritten: %+v", e.Device)
	}
	if e.Fields.(*event.DeviceSeenFields).NewDevice {
		t.Fatal("a stored device is not new")
	}
}

type fixedLoader struct{ devs []store.Device }

func (f fixedLoader) Devices(context.Context) ([]store.Device, error)         { return f.devs, nil }
func (f fixedLoader) Baseline(context.Context) ([]store.BaselineEntry, error) { return nil, nil }

func TestUnknownDevicesGetNoSnapshot(t *testing.T) {
	inv := New(defaultConfig(), Options{Clock: event.NewManualClock(t0)})
	e := egress(camMAC, t0, event.FlowStart, "", netip.MustParseAddrPort("203.0.113.9:443"))
	inv.Process(&e)
	if e.Device != nil || e.Baseline != nil || len(inv.devices) != 0 {
		t.Fatal("only device_seen creates devices, so R-0001 sees each one first")
	}
}

func TestDestination(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.9")
	for name, want := range map[string]string{
		"":                  "203.0.113.9",
		"www.example.com":   "example.com",
		"a.b.example.co.uk": "example.co.uk",
		"example.com":       "example.com",
		"co.uk":             "co.uk", // a public suffix itself
		"printer.lan":       "printer.lan",
		"localhost":         "localhost",
		"user.github.io":    "user.github.io", // github.io is a public suffix
	} {
		if got := destination(name, ip); got != want {
			t.Errorf("%q: got %q, want %q", name, got, want)
		}
	}
}
