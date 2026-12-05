package main

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

var trafficPcap = filepath.Join("..", "..", "testdata", "sensor", "traffic.pcap")

// expectedTraffic sums the traffic fixture's flow_end events per device,
// from each device's side, as SPEC section 12 counts them.
func expectedTraffic(t *testing.T) map[string][2]int64 {
	f, err := os.Open(filepath.Join("..", "..", "testdata", "sensor", "traffic.golden.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	want := map[string][2]int64{}
	add := func(dev string, in, out uint64) {
		v := want[dev]
		want[dev] = [2]int64{v[0] + int64(in), v[1] + int64(out)}
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e event.Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		fe, ok := e.Fields.(*event.FlowEndFields)
		if !ok || e.DeviceMAC == "" {
			continue
		}
		switch e.Direction {
		case event.Egress:
			add(e.DeviceMAC, fe.BytesIn, fe.BytesOut)
		case event.Ingress:
			add(e.DeviceMAC, fe.BytesOut, fe.BytesIn)
		case event.Lateral:
			add(e.DeviceMAC, fe.BytesIn, fe.BytesOut)
			add(fe.PeerMAC, fe.BytesOut, fe.BytesIn)
		}
	}
	return want
}

// TestRunPcapCountsTraffic: a replay fills both tables of the traffic
// history with every flow_end's bytes, allowed or not, from each device's
// side; with traffic.enabled false it writes nothing (SPEC section 12).
func TestRunPcapCountsTraffic(t *testing.T) {
	ctx := context.Background()
	all := func(db string) (*store.Store, []store.TrafficTotal) {
		st, err := store.Open(ctx, db, store.Options{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		ranked, err := st.TrafficDevices(ctx, time.Time{}, time.Now().Add(100*365*24*time.Hour), 100)
		if err != nil {
			t.Fatal(err)
		}
		return st, ranked
	}
	base := "log: {level: info}\ndata_dir: " + t.TempDir() + "\ncapture: {gateway_macs: [\"02:00:00:00:00:01\"]}\n"

	db := filepath.Join(t.TempDir(), "replay.db")
	cfg := writeConfig(t, base+"traffic: {services: {video: [video.example.net]}}\n")
	if code, out, errOut := runCLI(t, ctx, "run", "--config", cfg, "--pcap", trafficPcap, "--db", db); code != 0 {
		t.Fatalf("exit %d: %s %s", code, errOut, out)
	}
	st, ranked := all(db)
	want := expectedTraffic(t)
	if len(ranked) != len(want) {
		t.Errorf("%d devices, want %d: %+v", len(ranked), len(want), ranked)
	}
	for _, r := range ranked {
		if w := want[r.DeviceMAC]; r.BytesIn != w[0] || r.BytesOut != w[1] {
			t.Errorf("%s: in %d out %d, want %v", r.DeviceMAC, r.BytesIn, r.BytesOut, w)
		}
	}
	if len(ranked) > 0 && ranked[0].DeviceMAC != "02:00:00:00:00:0e" {
		t.Errorf("the TV streams the most, not %s", ranked[0].DeviceMAC)
	}
	far := time.Now().Add(100 * 365 * 24 * time.Hour)
	hosts, err := st.TrafficHosts(ctx, "02:00:00:00:00:0e", time.Time{}, far, store.SortBytes, 100)
	if err != nil {
		t.Fatal(err)
	}
	var sumIn int64
	byRemote := map[string]store.TrafficHost{}
	for _, h := range hosts {
		sumIn += h.BytesIn
		byRemote[h.Remote] = h
	}
	if sumIn != want["02:00:00:00:00:0e"][0] {
		t.Errorf("the TV's hosts add up to %d bytes in, want %d", sumIn, want["02:00:00:00:00:0e"][0])
	}
	if h := byRemote["stream.example.com"]; h.Kind != "video" || h.App != "tls" || h.Connections != 1 || h.BytesIn != 42_000_080 {
		t.Errorf("stream.example.com: %+v", h)
	}
	if h := byRemote["edge7.video.example.net"]; h.Kind != "video" || h.KindFrom != "name" {
		t.Errorf("a name of the table: %+v", h)
	}
	devs, err := st.TrafficHostDevices(ctx, "198.51.100.66", time.Time{}, far)
	if err != nil || len(devs) == 0 {
		t.Errorf("devices of a remote host: %v, %+v", err, devs)
	}

	// Turned off, nothing is written.
	off := filepath.Join(t.TempDir(), "off.db")
	cfg = writeConfig(t, base+"traffic: {enabled: false}\n")
	if code, out, errOut := runCLI(t, ctx, "run", "--config", cfg, "--pcap", trafficPcap, "--db", off); code != 0 {
		t.Fatalf("exit %d: %s %s", code, errOut, out)
	}
	if _, ranked := all(off); len(ranked) != 0 {
		t.Errorf("traffic off, but %+v", ranked)
	}
}
