package inventory

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

func ptr[T any](v T) *T { return &v }

// TestEdit: the owner's changes are applied on the inventory's goroutine,
// written at once, and used for the next events.
func TestEdit(t *testing.T) {
	fs := &fakeStore{}
	clock := event.NewManualClock(t0)
	inv := New(defaultConfig(), Options{Clock: clock, Store: fs, WaitForRoom: true})
	if err := inv.Load(context.Background(), emptyLoader{}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	quick, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := inv.Edit(quick, DeviceEdit{MAC: camMAC, Label: ptr("x")}); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("an edit before Run: %v", err)
	}
	in, out := make(chan event.Event), make(chan event.Event, 100)
	done := make(chan error)
	go func() { done <- inv.Run(ctx, in, out) }()
	in <- seen(camMAC, t0)
	waitSaves(fs, 1)

	if _, err := inv.Edit(ctx, DeviceEdit{MAC: "02:00:00:00:00:99", Label: ptr("x")}); !errors.Is(err, ErrNoDevice) {
		t.Errorf("an unknown device: %v", err)
	}
	for _, bad := range []DeviceEdit{
		{MAC: camMAC, Label: ptr("a\nb")}, {MAC: camMAC, Label: ptr("x\u202ey")}, {MAC: camMAC, Model: ptr(string(make([]byte, 65)))},
		{MAC: camMAC, Class: ptr("toaster")}, {MAC: camMAC, Baseline: &BaselineAdd{Destination: "a b", Port: 1, Proto: "tcp"}},
		{MAC: camMAC, Baseline: &BaselineAdd{Destination: "a.example", Port: 1, Proto: "TCP!"}},
	} {
		if _, err := inv.Edit(ctx, bad); err == nil {
			t.Errorf("edit %+v was accepted", bad)
		}
	}

	v, err := inv.Edit(ctx, DeviceEdit{MAC: camMAC, Label: ptr("Kitchen camera"), Model: ptr("C200"), Class: ptr("phone")})
	rec := v.Device
	if err != nil || rec.Label != "Kitchen camera" || rec.Model != "C200" || rec.Class != "phone" || rec.ClassSource != "user" || len(v.Changed) != 3 {
		t.Fatalf("edit: %+v %v", v, err)
	}
	if saves := waitSaves(fs, 2); len(saves) != 2 || !saves[1].now {
		t.Errorf("the edit was not written at once: %+v", saves)
	}
	// The same edit again changes nothing.
	if v, _ := inv.Edit(ctx, DeviceEdit{MAC: camMAC, Label: ptr("Kitchen camera")}); len(v.Changed) != 0 {
		t.Errorf("a repeated edit changed %v", v.Changed)
	}
	if v, _ := inv.Edit(ctx, DeviceEdit{MAC: camMAC, Class: ptr("auto")}); v.Device.ClassSource != "auto" {
		t.Errorf("auto: %+v", v)
	}

	// An owner's baseline entry (keyed by the registrable domain, as the
	// baseline is): after the learning window, the destination is not new.
	web := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.9"), 443)
	if v, err := inv.Edit(ctx, DeviceEdit{MAC: camMAC, Baseline: &BaselineAdd{Destination: "example.com", Port: 443, Proto: "tcp"}}); err != nil || len(v.Changed) != 1 || v.BaselineSize != 1 {
		t.Fatalf("baseline: %+v %v", v, err)
	}
	in <- egress(camMAC, t0.Add(8*24*time.Hour), event.FlowStart, "a.example.com", web)
	e := <-out
	for e.Type != event.FlowStart {
		e = <-out
	}
	if e.Baseline == nil || e.Baseline.NewDestination || e.Device == nil || e.Device.Label != "Kitchen camera" {
		t.Errorf("event after the edits: %+v %+v", e.Baseline, e.Device)
	}
	// The flusher writes on its own goroutine.
	var base []store.BaselineEntry
	for range 500 {
		if _, base = fs.snapshot(); len(base) > 0 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if len(base) != 1 || base[0].Source != "owner" || base[0].Destination != "example.com" {
		t.Errorf("stored baseline %+v", base)
	}
	if s := inv.Snapshot(); s.Devices != 1 {
		t.Errorf("snapshot %+v", s)
	}
	close(in)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestEditWithFullFlushQueue: when the flusher cannot take the edit's
// batch, the changes stay pending once (they were queued twice before the
// review fix, doubling with every edit).
func TestEditWithFullFlushQueue(t *testing.T) {
	inv := New(defaultConfig(), Options{Clock: event.NewManualClock(t0), Store: &fakeStore{}})
	if err := inv.Load(context.Background(), emptyLoader{}); err != nil {
		t.Fatal(err)
	}
	e := seen(camMAC, t0)
	inv.Process(&e)
	inv.flushQ = make(chan flushBatch) // nobody reads it: every send fails
	add := &BaselineAdd{Destination: "example.com", Port: 443, Proto: "tcp"}
	if rep := inv.applyEdit(DeviceEdit{MAC: camMAC, Baseline: add}); rep.err != nil {
		t.Fatal(rep.err)
	}
	for _, label := range []string{"a", "b", "c"} {
		inv.applyEdit(DeviceEdit{MAC: camMAC, Label: ptr(label)})
	}
	if n := len(inv.devices[camMAC].newBase); n != 1 {
		t.Errorf("%d pending baseline entries, want 1", n)
	}
	if !inv.devices[camMAC].dirty {
		t.Error("the device is not pending a write")
	}
}

// TestClockSyncRestartsLearning: a device first seen before the clock
// was synchronized (the clock days behind) learns for a full window from
// the moment it is (D-037).
func TestClockSyncRestartsLearning(t *testing.T) {
	behind := t0.Add(-30 * 24 * time.Hour) // the Pi booted with a stale clock
	clock := event.NewManualClock(behind)
	inv := New(defaultConfig(), Options{Clock: clock, Store: &fakeStore{}, WaitForRoom: true, ClockUnsynced: true})
	if err := inv.Load(context.Background(), emptyLoader{}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	in, out := make(chan event.Event), make(chan event.Event, 100)
	done := make(chan error)
	go func() { done <- inv.Run(ctx, in, out) }()
	in <- seen(camMAC, behind)
	clock.Set(t0) // NTP corrects the clock
	n, err := inv.ClockSynced(ctx)
	if err != nil || n != 1 {
		t.Fatalf("reset %d devices: %v", n, err)
	}
	in <- seen("02:00:00:00:00:0b", t0.Add(time.Minute)) // after the sync: not reset
	v, err := inv.Edit(ctx, DeviceEdit{MAC: camMAC})
	if err != nil || !v.Device.FirstSeen.Equal(t0) || !v.Device.LearningUntil.Equal(t0.Add(defaultConfig().LearningWindow)) {
		t.Errorf("after the sync: %+v %v", v.Device, err)
	}
	if n, _ := inv.ClockSynced(ctx); n != 0 {
		t.Errorf("a second sync reset %d devices", n)
	}
	close(in)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestPreSyncSurvivesRestart: a device first seen before the clock
// synchronized keeps that mark in the store, so a restart before the sync
// does not lose its reset (M8 review).
func TestPreSyncSurvivesRestart(t *testing.T) {
	st := openStore(t, filepath.Join(t.TempDir(), store.FileName))
	behind := t0.Add(-30 * 24 * time.Hour)
	ctx := context.Background()
	run := func(clock *event.ManualClock, unsynced bool, events ...event.Event) *Inventory {
		inv := New(defaultConfig(), Options{Clock: clock, Store: st, WaitForRoom: true, ClockUnsynced: unsynced})
		if err := inv.Load(ctx, st); err != nil {
			t.Fatal(err)
		}
		for i := range events {
			inv.Process(&events[i])
		}
		if err := inv.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		return inv
	}
	run(event.NewManualClock(behind), true, seen(camMAC, behind))
	if d, _, _ := st.Device(ctx, camMAC); !d.PreSync {
		t.Fatalf("stored without the mark: %+v", d)
	}
	// LFA restarts with the clock right: the device is reset at load.
	run(event.NewManualClock(t0), false)
	d, _, _ := st.Device(ctx, camMAC)
	if d.PreSync || !d.FirstSeen.Equal(t0) || !d.LearningUntil.Equal(t0.Add(defaultConfig().LearningWindow)) {
		t.Errorf("after a restart with the clock right: %+v", d)
	}
}
