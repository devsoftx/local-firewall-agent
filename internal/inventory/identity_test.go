package inventory

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/identity"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

func describe(d store.Device) string {
	i := d.Detected
	return strings.Join([]string{d.Class, i.Maker.Value, i.Model.Value, i.OS.Value, i.Firmware.Value, i.Name.Value}, "|")
}

// TestDetectedIdentity is the first M9 acceptance criterion: replaying a
// home whose devices announce themselves gives each its identity and class.
func TestDetectedIdentity(t *testing.T) {
	oui, err := OUIFromMap(map[string]string{"02:aa:08": "Hangzhou Hikvision Digital Technology Co.,Ltd."})
	if err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), store.FileName)
	p := newPipeline(t, db, defaultConfig(), oui)
	p.replay("identity", true)
	want := map[string]string{
		"02:aa:01:00:00:01": "iot|Apple|AppleTV6,2|tvOS 17.1||Den",
		"02:aa:02:00:00:02": "computer|Apple|MacBookPro18,3|macOS 15.2||Anna's MacBook Pro", // not iot, though it receives AirPlay
		"02:aa:03:00:00:03": "phone|Samsung|Galaxy S23|Android 14||",
		"02:aa:04:00:00:04": "unknown|Apple||macOS, iOS or tvOS||", // its SYNs alone
		"02:aa:05:00:00:05": "iot|Samsung|UNU7090||20.0.2|Living Room TV",
		"02:aa:06:00:00:06": "iot|HP|LaserJet 400 M401dn|||HP LaserJet 400 M401dn",
		"02:aa:08:00:00:08": "iot|Apple|MacBookPro18,3|macOS 15.2||Office", // its claim is kept, its class is not
		"02:aa:09:00:00:09": "iot|Roku|||9.2.0|",
		"02:aa:0a:00:00:0a": "iot|Microsoft|Xbox|||",
		routerMAC:           "unknown|||||", // the announcement it repeated says nothing about it
		// A laptop that shares a printer is classed by the printing service
		// it announces, as before M9; it does not take the printer's
		// identity.
		"02:aa:07:00:00:07": "iot|||Windows||",
		// Formats first seen on real devices (D-114).
		"02:aa:0b:00:00:0b": "phone|||Android||",
		"02:aa:0c:00:00:0c": "iot|Roku|Hisense Roku TV|Roku OS||Hisense Roku TV - 000",
		"02:aa:0d:00:00:0d": "iot|ecobee|ecobee3 lite|||Hallway",
		"02:aa:0e:00:00:0e": "computer|Apple|Mac16,1|macOS 27||Ben\u2019s MacBook Pro",
		"02:aa:0f:00:00:0f": "phone|Apple|iPad|iPadOS||Carla\u2019s iPad",
		"02:aa:10:00:00:10": "network|||Linux 5.15.0||",
	}
	devs := must(p.store.Devices(context.Background()))
	for _, d := range devs {
		if got := describe(d); got != want[d.MAC] {
			t.Errorf("%s: got %s, want %s", d.MAC, got, want[d.MAC])
		}
		delete(want, d.MAC)
	}
	if len(want) != 0 {
		t.Errorf("missing: %v", want)
	}
	checkGolden(t, "identity.devices.json", devicesJSON(t, p.store))

	// A restart keeps it all, and a lower-ranked source still cannot
	// replace a higher one.
	again := newPipeline(t, db, defaultConfig(), oui)
	e := seen("02:aa:01:00:00:01", t0)
	e.Fields = &event.DeviceSeenFields{Source: event.SourceDHCP, Details: event.DeviceDetails{Hostname: "Annas-iPhone", DHCPVendorClass: "MSFT 5.0"}}
	again.inv.Process(&e)
	if d := e.Device.Detected; d == nil || *d != (event.Detected{Maker: "Apple", Model: "AppleTV6,2", OS: "tvOS 17.1"}) {
		t.Errorf("after a restart: %+v", d)
	}
}

// TestDetectedNeverReplacesTheOwner: what a device says fills neither
// vendor nor model, and the owner's model is the one matched against KEV.
func TestDetectedNeverReplacesTheOwner(t *testing.T) {
	const mac = "02:aa:01:00:00:01"
	inv := New(defaultConfig(), Options{Clock: event.NewManualClock(t0)})
	announce := func(maker, model string) *event.DeviceSnapshot {
		t.Helper()
		a, ok := identity.Announce("_airplay._tcp", "x", []string{"manufacturer=" + maker, "model=" + model})
		if !ok {
			t.Fatal("not announced")
		}
		e := seen(mac, t0)
		e.Fields = &event.DeviceSeenFields{Source: event.SourceMDNS, Details: event.DeviceDetails{Announced: []event.Announcement{a}}}
		inv.Process(&e)
		return e.Device
	}
	m, err := NewKEVMatcher(testKEV)
	if err != nil {
		t.Fatal(err)
	}
	inv.SetKEV(m)
	// testKEV lists TP-Link's Archer AX21: a device that says it is one is
	// a possible match, without a vendor from its MAC address.
	s := announce("TP-Link", "Archer AX21")
	if s.Vendor != "" || s.Model != "" || s.Detected.Maker != "TP-Link" || !s.KEV {
		t.Errorf("%+v, %+v", s, s.Detected)
	}
	if got := inv.KEVMatches(mac); !slices.Equal(got, []string{"CVE-2026-10002"}) {
		t.Errorf("KEV %v", got)
	}
	// A generic word is not a model, though a product name contains it.
	if s := announce("TP-Link", "Archer"); s.KEV {
		t.Error("a model without a digit matched")
	}
	// An entry about a vendor's "Multiple Products" needs the owner's model.
	if s := announce("Hikvision", "DS-1"); s.KEV {
		t.Error("an announced model matched multiple products")
	}
	// The MAC address's vendor does not lend its entries to a model of
	// another maker, but does when the device names none.
	o, err := OUIFromMap(map[string]string{"02:aa:01": "TP-LINK TECHNOLOGIES CO.,LTD."})
	if err != nil {
		t.Fatal(err)
	}
	inv.SetOUI(o)
	if s := announce("Example", "Archer AX21"); s.KEV {
		t.Error("a model of another maker matched the vendor's entry")
	}
	inv.devices[mac].rec.Detected.Maker = identity.Value{}
	if s := announce("", "Archer AX21"); !s.KEV {
		t.Errorf("the vendor's own model: %+v", s)
	}
	inv.oui = nil
	inv.devices[mac].rec.Vendor = ""
	announce("TP-Link", "Archer AX21")
	// The owner says otherwise.
	model := "Deco X50"
	inv.applyEdit(DeviceEdit{MAC: mac, Model: &model})
	if s := announce("TP-Link", "Archer AX21"); s.KEV || s.Model != model || s.Detected.Model != "Archer AX21" {
		t.Errorf("after the owner's edit: %+v, %+v", s, s.Detected)
	}
}

// TestLoadReadsOldDevices: devices stored before M9 get what their stored
// DHCP data says, without the serial number some of it held, and lose a
// vendor that was only the IEEE's placeholder.
func TestLoadReadsOldDevices(t *testing.T) {
	inv := New(defaultConfig(), Options{Clock: event.NewManualClock(t0)})
	err := inv.Load(context.Background(), devLoader{
		{MAC: "02:aa:01:00:00:01", DHCPVendorClass: "Mfg=HP;Mod=HP LaserJet 400;Ser=PRIVATE;", Class: ClassUnknown, ClassSource: "auto"},
		{MAC: "02:aa:02:00:00:02", Hostname: "Annas-iPhone", DHCPFingerprint: "1,121,3,6", Class: ClassUnknown, ClassSource: "auto", Vendor: ieeeItself},
		{MAC: "02:aa:04:00:00:04", Hostname: "Guests-iPhone", Class: ClassUnknown, ClassSource: "auto"}, // by mDNS
		{MAC: "02:aa:03:00:00:03", Vendor: "Example Corp", Class: ClassUnknown, ClassSource: "auto"},
	})
	if err != nil {
		t.Fatal(err)
	}
	printer, phone := inv.devices["02:aa:01:00:00:01"], inv.devices["02:aa:02:00:00:02"]
	if r := printer.rec; r.Detected.Model.Value != "LaserJet 400" || strings.Contains(r.DHCPVendorClass, "PRIVATE") || !printer.dirty {
		t.Errorf("printer: %+v", r)
	}
	if r := phone.rec; r.Detected.Model.Value != "iPhone" || r.Class != ClassPhone || r.Vendor != "" || !phone.dirty {
		t.Errorf("phone: %+v", r)
	}
	if d := inv.devices["02:aa:04:00:00:04"]; !d.rec.Detected.IsZero() || d.dirty {
		t.Errorf("a host name from mDNS: %+v", d.rec)
	}
	if d := inv.devices["02:aa:03:00:00:03"]; d.rec.Vendor != "Example Corp" || d.dirty {
		t.Errorf("untouched: %+v", d.rec)
	}
}

// TestUUIDsAreNoServices: every UPnP device announces its own UUID beside its
// services. It is not listed as one, and those stored before are dropped.
func TestUUIDsAreNoServices(t *testing.T) {
	const mac = "02:aa:01:00:00:01"
	inv := New(defaultConfig(), Options{Clock: event.NewManualClock(t0)})
	for _, nt := range []string{"uuid:00000000-0000-0000-0000-000000000001", "UUID:2", "upnp:rootdevice"} {
		e := seen(mac, t0)
		e.Fields = &event.DeviceSeenFields{Source: event.SourceSSDP, Details: event.DeviceDetails{NT: nt}}
		inv.Process(&e)
	}
	if got := inv.devices[mac].rec.Services; !slices.Equal(got, []string{"upnp:rootdevice"}) {
		t.Errorf("services %v", got)
	}
	st := must(store.Open(context.Background(), filepath.Join(t.TempDir(), store.FileName), store.Options{}))
	defer st.Close()
	old := store.Device{MAC: mac, Class: ClassUnknown, ClassSource: "auto", FirstSeen: t0, LastSeen: t0, Services: []string{"upnp:rootdevice", "uuid:1"}}
	if err := st.SaveDevices(context.Background(), []store.Device{old}, true); err != nil {
		t.Fatal(err)
	}
	inv = New(defaultConfig(), Options{Clock: event.NewManualClock(t0), Store: st})
	if err := inv.Load(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if d := inv.devices[mac]; !slices.Equal(d.rec.Services, []string{"upnp:rootdevice"}) || !d.dirty {
		t.Errorf("after a restart: %v, %v", d.rec.Services, d.dirty)
	}
}

// TestSmallBlocks: MA-M and MA-S assignments are found by their longer
// prefixes, in any load order, and the IEEE is nobody's maker.
func TestSmallBlocks(t *testing.T) {
	const head = "Registry,Assignment,Organization Name,Organization Address\n"
	files := []string{
		head + "MA-L,0055DA,IEEE Registration Authority,\nMA-L,0055DB,Large Co,\n",
		head + "MA-M,0055DA1,Medium Co,\n",
		head + "MA-S,0055DA2F0,Small Co,\nMA-S,0055DB123,Inside Large Co,\n",
	}
	for _, order := range [][]int{{0, 1, 2}, {2, 1, 0}} {
		o := &OUITable{}
		for _, i := range order {
			if err := o.AddCSV(strings.NewReader(files[i])); err != nil {
				t.Fatal(err)
			}
		}
		for mac, want := range map[string]string{
			"00:55:da:1f:ff:ff": "Medium Co",
			"00:55:da:2f:0f:ff": "Small Co",
			"00:55:da:2f:10:00": "", // in the divided block, not assigned
			"00:55:db:12:3f:ff": "Inside Large Co",
			"00:55:db:12:40:00": "Large Co",
			"00:55:dc:00:00:00": "",
		} {
			if got := o.Vendor(mac); got != want {
				t.Errorf("%s: %q, want %q", mac, got, want)
			}
		}
	}
	// A block whose holder is undisclosed has no vendor either, and a device
	// that an older version gave that vendor loses it.
	o, err := LoadOUICSV(strings.NewReader(head + "MA-L,0055DD,Private,\n"))
	if err != nil || o.Vendor("00:55:dd:00:00:01") != "" {
		t.Errorf("undisclosed: %v, %q", err, o.Vendor("00:55:dd:00:00:01"))
	}
	inv := New(defaultConfig(), Options{Clock: event.NewManualClock(t0), OUI: o})
	d := &device{rec: store.Device{MAC: "00:55:dd:00:00:01", Vendor: "Private"}}
	if !inv.updateVendor(d) || d.rec.Vendor != "" || !d.dirty {
		t.Errorf("a stored placeholder: %+v", d.rec)
	}
	// A bad file leaves the table as it was.
	o, _ = LoadOUICSV(strings.NewReader(files[0]))
	if err := o.AddCSV(strings.NewReader("<html>")); err == nil || o.Len() != 2 {
		t.Errorf("after a bad file: %v, %d", err, o.Len())
	}
}
