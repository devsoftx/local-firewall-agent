package inventory

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// maxLag is how far last_seen may be behind the wire (SPEC section 7).
const maxLag = 5 * time.Minute

// quietHours is a capture in which the devices of the quiet_hour fixture go
// on from hour from to hour to, and when each MAC sent its last frame.
func quietHours(t *testing.T, from, to int) (io.Reader, map[string]time.Time) {
	t.Helper()
	f, err := os.Open(filepath.Join(sensorFixtures, "quiet_hour.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	type packet struct {
		ci   gopacket.CaptureInfo
		data []byte
	}
	var hour []packet
	for {
		data, ci, err := r.ReadPacketData()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		hour = append(hour, packet{ci, data})
	}
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	last := map[string]time.Time{}
	for h := from; h < to; h++ {
		for _, p := range hour {
			p.ci.Timestamp = p.ci.Timestamp.Add(time.Duration(h) * time.Hour)
			if err := w.WritePacket(p.ci, p.data); err != nil {
				t.Fatal(err)
			}
			last[net.HardwareAddr(p.data[6:12]).String()] = p.ci.Timestamp
		}
	}
	return &buf, last
}

// TestLastSeenFollowsRepeats: devices without flows that only repeat the
// same ARP, mDNS or SSDP for an hour, across a restart, and for a week
// more. One only asks, so its address is never known. What is stored for each device, and for its address, stays within
// minutes of its latest frame. Each device is new once, and what it said
// about itself the first time stays.
func TestLastSeenFollowsRepeats(t *testing.T) {
	db := filepath.Join(t.TempDir(), store.FileName)
	const speaker, phone = "02:00:00:00:00:0d", "02:00:00:00:00:0c"
	for _, run := range []struct {
		name     string
		from, to int
		newOnes  int
	}{
		{"the first hour", 0, 1, 5},
		{"an hour after a restart", 1, 2, 0},
		// Long enough that an address whose own time stood still would be
		// dropped as unused.
		{"eight days after another", 2, 2 + 8*24, 0},
	} {
		p := newPipeline(t, db, defaultConfig(), nil)
		capture, last := quietHours(t, run.from, run.to)
		newOnes := 0
		for _, e := range p.replayFrom(capture, true) {
			if f, ok := e.Fields.(*event.DeviceSeenFields); ok && f.NewDevice {
				newOnes++
			}
		}
		if newOnes != run.newOnes {
			t.Errorf("%s: %d new devices, want %d", run.name, newOnes, run.newOnes)
		}
		devs, err := p.store.Devices(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(devs) != len(last) {
			t.Errorf("%s: %d devices stored, %d sent", run.name, len(devs), len(last))
		}
		for _, d := range devs {
			if lag := last[d.MAC].Sub(d.LastSeen); lag < 0 || lag >= maxLag {
				t.Errorf("%s: last_seen of %s is %s behind its latest frame", run.name, d.MAC, lag)
			}
			if d.MAC == phone {
				if len(d.IPs) != 0 {
					t.Errorf("%s: the phone announced no address, and has %v", run.name, d.IPs)
				}
				continue
			}
			if len(d.IPs) != 1 {
				t.Errorf("%s: %s has addresses %v, want the one it uses", run.name, d.MAC, d.IPs)
			} else if lag := last[d.MAC].Sub(d.IPs[0].LastSeen); lag < 0 || lag >= maxLag {
				t.Errorf("%s: the address of %s was last seen %s before its latest frame", run.name, d.MAC, lag)
			}
			if d.MAC == speaker && (d.Class != ClassIoT || d.Hostname != "Kitchen-Speaker" || d.Detected.Model.Value != "Speaker Mini") {
				t.Errorf("%s: the speaker is now %+v", run.name, d)
			}
		}
		p.store.Close()
	}
}

// TestRepeatsAreFlushedOnceAMinute: 20 devices whose repeats fall in
// different minutes cost the SD card one write a minute, as flows do (SPEC
// section 12).
func TestRepeatsAreFlushedOnceAMinute(t *testing.T) {
	fs := &fakeStore{}
	inv := New(defaultConfig(), Options{Clock: event.NewManualClock(t0), Store: fs, WaitForRoom: true})
	if err := inv.Load(context.Background(), emptyLoader{}); err != nil {
		t.Fatal(err)
	}
	in, out := make(chan event.Event), make(chan event.Event, 1000)
	done := make(chan error)
	go func() { done <- inv.Run(context.Background(), in, out) }()
	for s := 0; s < 3600; s += 15 { // each of the 20 every 5 minutes
		in <- seen(net.HardwareAddr{2, 0x10, 0, 0, 0, byte(s / 15 % 20)}.String(), t0.Add(time.Duration(s)*time.Second))
	}
	close(in)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	saves, _ := fs.snapshot()
	created, periodic := 0, 0
	for _, s := range saves {
		if !s.now {
			periodic++
		} else {
			created += len(s.macs)
		}
	}
	// The 20 new devices are written at once, and what the last minute left
	// with them at the end.
	if periodic == 0 || periodic > 60 || created < 20 || created > 40 {
		t.Errorf("%d periodic flushes in an hour, %d devices written at once", periodic, created)
	}
}

// TestUntrackedDeviceIsNewOnce: when the inventory is full, a device that
// keeps being reported is new once, however many others came before it and
// keep coming. MACs that come around again are new no more often than when
// only the first maxUntracked were remembered.
func TestUntrackedDeviceIsNewOnce(t *testing.T) {
	cfg := defaultConfig()
	cfg.MaxDevices = 1
	inv := New(cfg, Options{Clock: event.NewManualClock(t0)})
	report := func(mac string) int {
		e := seen(mac, t0)
		inv.Process(&e)
		if e.Fields.(*event.DeviceSeenFields).NewDevice {
			return 1
		}
		return 0
	}
	mac := func(i int) string {
		return net.HardwareAddr{2, 0x10, byte(i >> 24), byte(i >> 16), byte(i >> 8), byte(i)}.String()
	}
	const cycle = 1 + 2*maxUntracked // as many as are remembered
	for round := range 3 {
		n := 0
		for i := range cycle {
			n += report(mac(i))
		}
		if want := map[bool]int{true: cycle, false: 0}[round == 0]; n != want {
			t.Errorf("round %d: %d of %d MACs were new, want %d", round, n, cycle, want)
		}
	}
	n, others := 0, cycle
	for range 50 { // repeats, with 300 new MACs between them
		n += report(camMAC)
		for range 300 {
			if report(mac(others)) != 1 {
				t.Fatalf("MAC %d was not new", others)
			}
			others++
		}
	}
	if n != 1 {
		t.Errorf("a device that keeps being reported was new %d times", n)
	}
	if u := &inv.untracked; len(u.first) != maxUntracked || len(u.latest) != maxUntracked || u.order.Len() != maxUntracked {
		t.Errorf("remembered %d first and %d latest MACs (%d in order), limit %d each", len(u.first), len(u.latest), u.order.Len(), maxUntracked)
	}
}
