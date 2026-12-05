package main

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/identity"
	"github.com/devsoftx/local-firewall-agent/internal/sensor"
)

// TestFramesDecode: the generator's frames are what the soak needs them to
// be, as the sensor sees them: DNS answers, flows with TLS hellos and
// names, devices, and the scan and Telnet attempts the seed rules act on.
func TestFramesDecode(t *testing.T) {
	cfg, err := config.Parse([]byte("capture: {gateway_macs: [\"02:00:00:00:00:01\"]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	clock := event.NewManualClock(t0)
	counts := map[event.Type]int{}
	var telnet, egress int
	var certs uint64
	ids := map[string]*identity.Identity{}
	s := sensor.New(sensor.ConfigFrom(cfg, nil), sensor.Options{Clock: clock, IDs: event.NewSecureIDs(),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, func(e event.Event) {
		counts[e.Type]++
		if e.Type == event.FlowStart && e.DstPort == 23 {
			telnet++
		}
		if e.Direction == event.Egress {
			egress++
		}
		if f, ok := e.Fields.(*event.FlowEndFields); ok && f.Certificate != nil {
			certs++
		}
		if f, ok := e.Fields.(*event.DeviceSeenFields); ok {
			if ids[e.DeviceMAC] == nil {
				ids[e.DeviceMAC] = &identity.Identity{}
			}
			ids[e.DeviceMAC].Apply(identity.Claims(f.Source, &f.Details))
		}
	})
	g := newGen(7, len(personas), func(b []byte) error { s.HandleFrame(b); return nil })
	for i := range 3000 {
		clock.Set(t0.Add(time.Duration(i) * 20 * time.Millisecond))
		if err := g.step(clock.Now(), 30_000); err != nil {
			t.Fatal(err)
		}
		if i%50 == 0 {
			s.Advance()
		}
	}
	clock.Set(t0.Add(time.Hour))
	s.Advance()
	st := s.Stats()
	if st.DecodeErrors != 0 || st.TLSErrors != 0 || st.DNSErrors != 0 || st.TLSServerErrors != 0 || st.CertErrors != 0 {
		t.Errorf("errors: %+v", st)
	}
	// Servers say their version, some send their certificate, and some
	// clients speak plain HTTP (M10).
	if st.TLSServerHellos < uint64(counts[event.TLSHello])*9/10 || st.UserAgents == 0 || certs == 0 || certs > st.TLSServerHellos/2 {
		t.Errorf("server hellos %d of %d hellos, %d certificates, %d user agents", st.TLSServerHellos, counts[event.TLSHello], certs, st.UserAgents)
	}
	for _, typ := range []event.Type{event.FlowStart, event.FlowEnd, event.DNSQuery, event.DNSAnswer, event.TLSHello, event.DeviceSeen, event.ScanSuspected} {
		if counts[typ] == 0 {
			t.Errorf("no %s events (%v)", typ, counts)
		}
	}
	if telnet == 0 || egress < counts[event.FlowStart]/2 {
		t.Errorf("telnet %d, egress %d of %v", telnet, egress, counts)
	}
	// The devices are ones LFA can tell apart. The camera, which says
	// almost nothing, is there on purpose.
	var makers, models, systems int
	for _, d := range g.devices[:len(personas)] {
		id := ids[d.mac.String()]
		if id == nil {
			t.Errorf("%s was never seen", d.mac)
			continue
		}
		if id.Maker.Value != "" {
			makers++
		}
		if id.Model.Value != "" {
			models++
		}
		if id.OS.Value != "" {
			systems++
		}
	}
	if makers < 12 || models < 11 || systems != len(personas) {
		t.Errorf("of %d devices, %d have a maker, %d a model, %d a system", len(personas), makers, models, systems)
	}
	if g.sent < 50_000_000 {
		t.Errorf("only %d bytes", g.sent)
	}
	t.Logf("%d frames, %d bytes: %v; sensor %+v", g.frames, g.sent, counts, st)
}

func TestBurstSchedule(t *testing.T) {
	h := time.Hour
	for _, tc := range []struct {
		at   time.Duration
		want bool
	}{{0, false}, {49 * time.Minute, false}, {50 * time.Minute, true}, {59 * time.Minute, true}, {60 * time.Minute, false}, {110 * time.Minute, true}} {
		if got := burst(tc.at, h, 10*time.Minute); got != tc.want {
			t.Errorf("at %s: burst %v, want %v", tc.at, got, tc.want)
		}
	}
	if burst(5*time.Minute, 0, time.Minute) {
		t.Error("a burst with burst-every 0")
	}
}
