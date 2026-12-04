package store

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/identity"
)

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(m.Run())
}

var t0 = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

func openTest(t *testing.T, path string) *Store {
	t.Helper()
	if path == "" {
		path = filepath.Join(t.TempDir(), FileName)
	}
	s, err := Open(context.Background(), path, Options{PriorityQueue: 8, BulkQueue: 4, BatchWait: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestMigrationsApplyOnceAndRefuseNewer(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	s := openTest(t, path)
	ctx := context.Background()
	const latest = 8 // 0008_detected.sql
	v, err := s.SchemaVersion(ctx)
	if err != nil || v != latest {
		t.Fatalf("version %d, %v", v, err)
	}
	s.Close()
	s = openTest(t, path) // reopening applies nothing again
	if v, _ := s.SchemaVersion(ctx); v != latest {
		t.Fatalf("version after reopen %d", v)
	}
	s.Close()

	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO schema_migrations VALUES (99, 'future.sql', 0)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := Open(ctx, path, Options{}); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("a newer schema should be refused, got %v", err)
	}
}

func TestMigrationFilesAreNumbered(t *testing.T) {
	ms, err := migrations()
	if err != nil || len(ms) == 0 {
		t.Fatalf("%v %v", ms, err)
	}
}

func device(mac string) Device {
	return Device{
		MAC: mac, Vendor: "Example Corp", Hostname: "cam-01", DHCPFingerprint: "1,3,6", DHCPVendorClass: "udhcp 1.36.1",
		Services: []string{"_googlecast._tcp"}, Class: "iot", ClassSource: "auto",
		Detected:  identity.Identity{Model: identity.Value{Value: "Chromecast Ultra", Source: "mdns _googlecast._tcp"}, Name: identity.Value{Value: "Bedroom", Source: "mdns _googlecast._tcp"}},
		FirstSeen: t0, LastSeen: t0.Add(time.Hour), LearningUntil: t0.Add(7 * 24 * time.Hour),
		IPs: []IPSeen{{IP: netip.MustParseAddr("192.0.2.10"), LastSeen: t0}, {IP: netip.MustParseAddr("2001:db8:1::a"), LastSeen: t0.Add(time.Minute)}},
	}
}

func TestDevicesRoundTrip(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	a, b := device("02:00:00:00:00:0a"), device("02:00:00:00:00:0b")
	b.Services, b.IPs, b.Class, b.Detected = nil, nil, "unknown", identity.Identity{}
	if err := s.SaveDevices(ctx, []Device{b, a}, true); err != nil {
		t.Fatal(err)
	}
	a.Label, a.LastSeen = "kitchen camera", t0.Add(2*time.Hour)
	if err := s.SaveDevices(ctx, []Device{a}, false); err != nil {
		t.Fatal(err)
	}
	got, err := s.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b.Services = []string{}
	if !reflect.DeepEqual(got, []Device{a, b}) {
		t.Fatalf("got  %+v\nwant %+v", got, []Device{a, b})
	}
}

func TestBaselineKeepsFirstEntry(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	if err := s.SaveDevices(ctx, []Device{device("02:00:00:00:00:0a")}, true); err != nil {
		t.Fatal(err)
	}
	e := BaselineEntry{MAC: "02:00:00:00:00:0a", Destination: "example.com", Port: 443, Proto: "tcp", FirstSeen: t0, Source: "learned"}
	later := e
	later.FirstSeen = t0.Add(time.Hour)
	if err := s.AddBaseline(ctx, []BaselineEntry{e, later}, false); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Baseline(ctx)
	if len(got) != 1 || !got[0].FirstSeen.Equal(t0) {
		t.Fatalf("got %+v", got)
	}
	// A baseline row needs its device.
	if err := s.AddBaseline(ctx, []BaselineEntry{{MAC: "02:00:00:00:00:99", Destination: "x", Port: 1, Proto: "udp", FirstSeen: t0, Source: "learned"}}, true); err == nil {
		t.Fatal("orphan baseline entry accepted")
	}
}

func TestFailedOpDoesNotLoseTheBatch(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	bad := device("02:00:00:00:00:0c")
	bad.Class = "toaster" // violates the CHECK constraint
	var wg sync.WaitGroup
	errs := make([]error, 3)
	for i, d := range []Device{device("02:00:00:00:00:0a"), bad, device("02:00:00:00:00:0b")} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = s.SaveDevices(ctx, []Device{d}, false)
		}()
	}
	wg.Wait()
	if errs[0] != nil || errs[1] == nil || errs[2] != nil {
		t.Fatalf("errors %v", errs)
	}
	got, _ := s.Devices(ctx)
	if len(got) != 2 {
		t.Fatalf("%d devices saved, want the 2 valid ones", len(got))
	}
	if s.Stats().WriteErrors != 1 {
		t.Errorf("write errors %d", s.Stats().WriteErrors)
	}
}

// blockWriter occupies the writer until the returned func is called.
func blockWriter(t *testing.T, s *Store) func() {
	t.Helper()
	started, release := make(chan struct{}), make(chan struct{})
	if err := s.submit(context.Background(), op{now: true, apply: func(context.Context, *sql.Tx) error {
		close(started)
		<-release
		return nil
	}}, false); err != nil {
		t.Fatal(err)
	}
	<-started
	return func() { close(release) }
}

// TestInvariant_I8 covers the store's part of I8: the bulk channel is
// bounded and a full one drops writes with a counter instead of blocking.
func TestInvariant_I8(t *testing.T) {
	s := openTest(t, "")
	release := blockWriter(t, s)
	row := []RollupRow{{Minute: t0, Metric: "events", Key: "flow_start", Value: 1}}
	accepted := 0
	done := make(chan struct{})
	go func() {
		for range 10 {
			if s.addRollups(row) {
				accepted++
			}
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a bulk write blocked on a full queue")
	}
	if accepted != 4 || s.Stats().BulkDropped != 6 {
		t.Fatalf("accepted %d dropped %d, want 4 and 6 (queue of 4)", accepted, s.Stats().BulkDropped)
	}
	release()
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Rollups(context.Background(), t0, t0.Add(time.Minute))
	if len(got) != 1 || got[0].Value != 4 {
		t.Fatalf("rollups %+v", got)
	}
}

func TestPriorityBeforeBulk(t *testing.T) {
	s := openTest(t, "")
	release := blockWriter(t, s)
	var mu sync.Mutex
	var order []string
	record := func(name string) func(context.Context, *sql.Tx) error {
		return func(context.Context, *sql.Tx) error {
			mu.Lock()
			order = append(order, name)
			mu.Unlock()
			return nil
		}
	}
	s.submitBulk(op{apply: record("bulk")})
	if err := s.submit(context.Background(), op{apply: record("priority")}, false); err != nil {
		t.Fatal(err)
	}
	release()
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "priority,bulk" {
		t.Fatalf("order %v", order)
	}
}

func TestWritesAreBatched(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	release := blockWriter(t, s)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := device("02:00:00:00:01:0" + string(rune('0'+i)))
			if err := s.SaveDevices(ctx, []Device{d}, false); err != nil {
				t.Error(err)
			}
		}()
	}
	for len(s.prio) < 8 {
		time.Sleep(time.Millisecond)
	}
	before := s.Stats().Batches
	release()
	wg.Wait()
	if n := s.Stats().Batches - before; n > 2 {
		t.Errorf("8 queued writes took %d transactions", n)
	}
}

func TestTransactionsHoldAtMost500Rows(t *testing.T) {
	s := openTest(t, "")
	var devs []Device
	for i := range 1200 {
		devs = append(devs, device(netip.AddrFrom4([4]byte{2, 0, byte(i >> 8), byte(i)}).String()))
	}
	for i := range devs {
		devs[i].MAC = "02:00:00:00:" + hex2(i>>8) + ":" + hex2(i)
	}
	before := s.Stats().Batches
	if err := s.SaveDevices(context.Background(), devs, true); err != nil {
		t.Fatal(err)
	}
	if n := s.Stats().Batches - before; n < 3 {
		t.Fatalf("1,200 rows in %d transactions; want at least 3 of at most 500", n)
	}
	got, _ := s.Devices(context.Background())
	if len(got) != 1200 {
		t.Fatalf("%d devices stored", len(got))
	}
}

func hex2(v int) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[(v>>4)&15], digits[v&15]})
}

func TestRollupAccumulatesByMinute(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	r := s.NewRollup()
	r.Add(t0.Add(5*time.Second), "events", "flow_start", 2)
	r.Add(t0.Add(50*time.Second), "events", "flow_start", 1)
	r.Add(t0.Add(70*time.Second), "bytes", "", 1500) // a new minute hands the first one over
	if keys := r.pendingKeys(); len(keys) != 1 {
		t.Fatalf("pending after the minute changed: %v", keys)
	}
	r.Add(t0.Add(10*time.Second), "events", "flow_start", 4) // late count for the closed minute
	r.Flush()
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Rollups(ctx, t0, t0.Add(time.Hour))
	want := []RollupRow{
		{Minute: t0, Metric: "events", Key: "flow_start", Value: 7},
		{Minute: t0.Add(time.Minute), Metric: "bytes", Key: "", Value: 1500},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestPruneInBatches(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	var rows []RollupRow
	for i := range 2500 {
		rows = append(rows, RollupRow{Minute: t0.Add(time.Duration(i) * time.Minute), Metric: "events", Value: 1})
	}
	for chunk := range 5 {
		if !s.addRollups(rows[chunk*500 : (chunk+1)*500]) {
			if err := s.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			if !s.addRollups(rows[chunk*500 : (chunk+1)*500]) {
				t.Fatal("bulk queue stayed full")
			}
		}
	}
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	n, err := s.Prune(ctx, t0.Add(2100*time.Minute))
	if err != nil || n != 2100 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	left, _ := s.Rollups(ctx, t0, t0.Add(10000*time.Minute))
	if len(left) != 400 {
		t.Fatalf("%d rows left", len(left))
	}
}

func TestClosedStoreRefusesWrites(t *testing.T) {
	s := openTest(t, "")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveDevices(context.Background(), []Device{device("02:00:00:00:00:0a")}, true); !errors.Is(err, ErrClosed) {
		t.Fatalf("got %v", err)
	}
	if s.addRollups([]RollupRow{{Minute: t0, Metric: "x", Value: 1}}) {
		t.Fatal("bulk write accepted after close")
	}
}

func TestCloseCommitsQueuedWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	s := openTest(t, path)
	r := s.NewRollup()
	r.Add(t0, "events", "dns_query", 3)
	r.Flush()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, path)
	got, _ := s.Rollups(context.Background(), t0, t0.Add(time.Minute))
	if len(got) != 1 || got[0].Value != 3 {
		t.Fatalf("queued write lost on close: %+v", got)
	}
}
