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
	g := newGen(7, len(personas), 12, func(b []byte) error { s.HandleFrame(b); return nil })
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

// TestTrafficKinds: in ten minutes at the demo's rate and at the soak's
// typical rate, what M11 reads from flows is all there, as the sensor sees
// it: every app, the media types of plain HTTP responses, video, audio and
// calls guessed from their shape, and SSH on the LAN and to the Internet.
// The run is paced as trafficgen paces it, by the generator's own clock,
// and the streams stay within their share of the rate.
func TestTrafficKinds(t *testing.T) {
	for _, tc := range []struct {
		name string
		mbps float64
	}{{"demo", 2}, {"soak", 8}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			trafficKinds(t, tc.mbps, 10*time.Minute)
		})
	}
}

func trafficKinds(t *testing.T, mbps float64, span time.Duration) {
	cfg, err := config.Parse([]byte("capture: {gateway_macs: [\"02:00:00:00:00:01\"]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	clock := event.NewManualClock(t0)
	apps := map[event.App]int{}
	types := map[string]int{}
	kinds := map[string]int{} // kind, kind_from and app
	ssh := map[event.Direction]int{}
	s := sensor.New(sensor.ConfigFrom(cfg, nil), sensor.Options{Clock: clock, IDs: event.NewSecureIDs(),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, func(e event.Event) {
		f, ok := e.Fields.(*event.FlowEndFields)
		if !ok {
			return
		}
		apps[f.App]++
		if f.ContentType != "" {
			types[f.ContentType]++
		}
		if f.Kind != "" {
			kinds[string(f.Kind)+"/"+string(f.KindFrom)+"/"+string(f.App)]++
		}
		if f.App == event.AppSSH {
			ssh[e.Direction]++
		}
	})
	const tick = 50 * time.Millisecond
	g := newGen(7, len(personas), mbps, func(b []byte) error { s.HandleFrame(b); return nil })
	p := pacer{prev: t0}
	for i := 1; i <= int(span/tick); i++ {
		clock.Set(t0.Add(time.Duration(i) * tick))
		if err := p.tick(g, clock.Now(), mbps); err != nil {
			t.Fatal(err)
		}
		if i%20 == 0 {
			s.Advance()
		}
	}
	clock.Set(t0.Add(span + time.Hour)) // every flow ends, and says what its last window was
	s.Advance()

	st := s.Stats()
	if st.DecodeErrors != 0 || st.TLSErrors != 0 || st.DNSErrors != 0 || st.TLSServerErrors != 0 || st.TLSIncomplete != 0 {
		t.Errorf("errors: %+v", st)
	}
	for _, a := range []event.App{event.AppTLS, event.AppHTTP, event.AppWebSocket, event.AppQUIC, event.AppSTUN, event.AppSSH, event.AppDNS} {
		if apps[a] == 0 {
			t.Errorf("no flow carries %s: %v", a, apps)
		}
	}
	for _, ct := range []string{"application/json", "text/html", "video/mp4", "text/event-stream"} {
		if types[ct] == 0 {
			t.Errorf("no response of %s: %v", ct, types)
		}
	}
	for _, k := range []string{"video/shape/tls", "video/shape/quic", "audio/shape/tls", "call/shape/stun",
		"video/content_type/http", "text_stream/content_type/http"} {
		if kinds[k] == 0 {
			t.Errorf("no %s: %v", k, kinds)
		}
	}
	if ssh[event.Lateral] == 0 || ssh[event.Egress] == 0 {
		t.Errorf("SSH sessions by direction: %v", ssh)
	}
	// The rate is the one asked for, and the streams take their share of
	// it, not more.
	want := mbps * 1e6 / 8 * span.Seconds()
	if got := float64(g.sent); got < 0.97*want || got > 1.03*want {
		t.Errorf("sent %.0f bytes, want %.0f", got, want)
	}
	if share := float64(g.streamBytes) / float64(g.sent); share < 0.25 || share > mediaShare+0.05 {
		t.Errorf("streams sent %.2f of the bytes", share)
	}
	t.Logf("%d frames, %d bytes, %d by streams; apps %v; types %v; kinds %v; ssh %v", g.frames, g.sent, g.streamBytes, apps, types, kinds, ssh)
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
