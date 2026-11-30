package inventory

import (
	"context"
	"slices"
	"testing"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

var testKEV = []store.KEVRow{
	{CVE: "CVE-2026-10001", VendorProject: "Hikvision", Product: "Multiple Products"},
	{CVE: "CVE-2026-10002", VendorProject: "TP-Link", Product: "Archer AX21"},
	{CVE: "CVE-2026-10003", VendorProject: "TP-Link", Product: "TL-WR841N"},
	{CVE: "CVE-2026-10004", VendorProject: "D-Link", Product: "DIR-600 Router"},
	{CVE: "CVE-2026-10005", VendorProject: "D-Link and TRENDnet", Product: "Multiple Devices"},
	{CVE: "CVE-2026-10006", VendorProject: "Apple", Product: "Multiple Products"},
}

func TestKEVMatching(t *testing.T) {
	m, err := NewKEVMatcher(testKEV)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		vendor, model string
		want          []string
	}{
		{"Hangzhou Hikvision Digital Technology Co.,Ltd.", "DS-2CD2043G2", []string{"CVE-2026-10001"}}, // "Multiple Products": any model
		{"TP-LINK TECHNOLOGIES CO.,LTD.", "Archer AX21", []string{"CVE-2026-10002"}},
		{"TP-Link Systems Inc", "archer-ax21", []string{"CVE-2026-10002"}}, // case and punctuation do not matter
		{"TP-LINK TECHNOLOGIES CO.,LTD.", "TL-WR841N", []string{"CVE-2026-10003"}},
		{"TP-LINK TECHNOLOGIES CO.,LTD.", "Archer AX2", nil}, // whole words only: AX2 is not AX21
		{"TP-LINK TECHNOLOGIES CO.,LTD.", "Deco M5", nil},
		{"D-Link International", "DIR-600", []string{"CVE-2026-10004", "CVE-2026-10005"}},
		{"TRENDnet, Inc.", "TEW-827DRU", []string{"CVE-2026-10005"}},
		{"Hangzhou Hikvision Digital Technology Co.,Ltd.", "", nil}, // no model, no match
		{"Apple, Inc.", "Apple TV", nil},                            // not in the alias table
		{"", "Archer AX21", nil},
		{"Example Devices 0001", "Archer AX21", nil},
	} {
		if got := m.Match(tc.vendor, tc.model); !slices.Equal(got, tc.want) {
			t.Errorf("Match(%q, %q) = %v, want %v", tc.vendor, tc.model, got, tc.want)
		}
	}
	var nilM *KEVMatcher
	if nilM.Match("TP-LINK TECHNOLOGIES CO.,LTD.", "Archer AX21") != nil || nilM.Len() != 0 {
		t.Error("a nil matcher matched")
	}
	if _, err := newKEVMatcher(nil, []byte("- kev: X\n")); err == nil {
		t.Error("an alias entry without oui was accepted")
	}
	if _, err := newKEVMatcher(nil, []byte("- kev: X\n  oui: [x]\n  extra: 1\n")); err == nil {
		t.Error("an unknown alias key was accepted")
	}
}

func TestNormalizeName(t *testing.T) {
	for in, want := range map[string]string{
		"TP-LINK TECHNOLOGIES CO.,LTD.": "tp link technologies co ltd",
		"  D-Link (Shanghai) Limited ":  "d link shanghai limited",
		"Routerboard.com":               "routerboard com",
		"Ünïcode GmbH":                  "n code gmbh",
		"":                              "",
	} {
		if got := normalizeName(in); got != want {
			t.Errorf("normalizeName(%q) = %q, want %q", in, got, want)
		}
	}
}

// devLoader is a Loader with fixed devices.
type devLoader []store.Device

func (l devLoader) Devices(context.Context) ([]store.Device, error)       { return l, nil }
func (devLoader) Baseline(context.Context) ([]store.BaselineEntry, error) { return nil, nil }

// TestKEVReachesTheSnapshot: a device whose vendor and model match a KEV
// entry carries device.kev = true from the next event after the catalog
// arrives, and an OUI table that arrives later can make it match (SPEC
// section 7; R-0110).
func TestKEVReachesTheSnapshot(t *testing.T) {
	const camera, router = "02:aa:01:00:00:01", "02:aa:02:00:00:02"
	inv := New(defaultConfig(), Options{Clock: event.NewManualClock(t0)})
	err := inv.Load(context.Background(), devLoader{
		{MAC: camera, Vendor: "Hangzhou Hikvision Digital Technology Co.,Ltd.", Model: "DS-2CD2043G2", Class: ClassIoT, ClassSource: "user"},
		{MAC: router, Model: "Archer AX21", Class: ClassNetwork, ClassSource: "user"},
	})
	if err != nil {
		t.Fatal(err)
	}
	snap := func(mac string) *event.DeviceSnapshot {
		e := seen(mac, t0)
		inv.Process(&e)
		return e.Device
	}
	if snap(camera).KEV {
		t.Fatal("kev before any catalog")
	}
	m, _ := NewKEVMatcher(testKEV)
	inv.SetKEV(m)
	if !snap(camera).KEV {
		t.Error("the camera does not match after the catalog arrived")
	}
	if snap(router).KEV {
		t.Error("a device without a vendor matched")
	}
	o, _ := OUIFromMap(map[string]string{"02:aa:02": "TP-LINK TECHNOLOGIES CO.,LTD."})
	inv.SetOUI(o)
	if s := snap(router); !s.KEV || s.Vendor != "TP-LINK TECHNOLOGIES CO.,LTD." {
		t.Errorf("after the OUI table: %+v", s)
	}
	if got := inv.KEVMatches(router); !slices.Equal(got, []string{"CVE-2026-10002"}) {
		t.Errorf("KEVMatches = %v", got)
	}
	// A catalog without the entry clears it.
	m2, _ := NewKEVMatcher(testKEV[:1])
	inv.SetKEV(m2)
	if snap(router).KEV || !snap(camera).KEV {
		t.Error("a new catalog was not applied")
	}
}
