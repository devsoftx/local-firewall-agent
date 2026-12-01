package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// Tests for what the independent review of M5 found.

// TestStaleInternalSet: the internal set holds only what the sensor
// learned this run. A device address in yesterday's ISP prefix, or in the
// stored history after a restart, is still the home's: it never reaches a
// prompt or a lookup.
func TestStaleInternalSet(t *testing.T) {
	old := netip.MustParseAddr("2001:db8:2::40") // the prefix the ISP rotated away; not in testInternal
	h := newHarness(t, func(o *Options) { o.Config.Workers = 1 })
	ctx := context.Background()
	dev := store.Device{MAC: devMAC, Hostname: "kitchen-cam", Class: "iot", ClassSource: "auto", FirstSeen: t0.Add(-48 * time.Hour),
		LastSeen: t0, LearningUntil: t0, IPs: []store.IPSeen{{IP: old, LastSeen: t0.Add(-24 * time.Hour)}}}
	// Another device whose name and address the event mentions.
	nas := store.Device{MAC: peerMAC, Hostname: "fabricios-nas", Label: "Fabricio", Class: "computer", ClassSource: "auto",
		FirstSeen: t0, LastSeen: t0, LearningUntil: t0, IPs: []store.IPSeen{{IP: netip.MustParseAddr("2001:db8:2::50"), LastSeen: t0}}}
	if err := h.st.SaveDevices(ctx, []store.Device{dev, nas}, true); err != nil {
		t.Fatal(err)
	}
	earlier := telnet(t0.Add(-20 * time.Hour))
	earlier.SrcIP = old
	data, _ := json.Marshal(earlier)
	h.st.SaveTier1(store.EventRow{ID: earlier.ID, TS: earlier.TS, Type: string(earlier.Type), Direction: string(earlier.Direction), DeviceMAC: devMAC, Data: data},
		store.VerdictRow{Tier: 1, Verdict: "escalate", Severity: "high", RuleID: "R-0101", TS: earlier.TS})
	if err := h.st.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	lateral := event.Event{
		ID: newID(t0), TS: t0, Type: event.FlowStart, Direction: event.Lateral, DeviceMAC: devMAC,
		SrcIP: netip.MustParseAddr("2001:db8:3::40"), SrcPort: 50000, DstIP: netip.MustParseAddr("2001:db8:3::50"), DstPort: 445, Proto: "tcp",
		Fields: &event.FlowStartFields{DstName: "fabricios-nas.example.net", NameSource: event.NameDNS, PeerMAC: peerMAC},
	}
	h.prov.script = sequence(
		toolUse(
			call("1", toolDeviceHistory, `{"pseudonym":"device-1","hours":72}`),
			call("2", toolLookupIP, `{"ip":"2001:db8:2::40"}`),
			call("3", toolLookupIOC, `{"value":"fabricios-nas.example.net"}`),
			call("4", toolLookupIP, `{"ip":"2001:db8:3::50"}`),
		),
		answer(verdict(Malicious, "high")),
		toolUse(call("5", toolLookupIP, `{"ip":"2001:db8:2::50"}`), call("6", toolLookupIOC, `{"value":"fabricios-nas.example.net"}`)),
		answer(verdict(Malicious, "high")),
	)
	// Egress to the NAS's address in the rotated prefix: only the
	// inventory knows that address is the home's.
	toNAS := tlsHello(t0.Add(time.Minute), "fabricios-nas.example.net")
	toNAS.DstIP = netip.MustParseAddr("2001:db8:2::50")
	toNAS.SrcIP = netip.MustParseAddr("192.168.1.40")
	h.start()
	h.offer(esc(lateral, "R-0101", alert.High), esc(toNAS, "R-0110", alert.Medium))
	h.stop()
	for i, req := range h.prov.requests() {
		text := strings.ToLower(promptText(req))
		for _, s := range []string{"2001:db8:2::40", "2001:db8:2::50", "2001:db8:3::40", "2001:db8:3::50", "fabricios-nas", "fabricio"} {
			if strings.Contains(text, s) {
				t.Errorf("request %d carries %q", i, s)
			}
		}
	}
	if c := h.lookups.calls(); len(c) != 0 {
		t.Errorf("lookups %v; the job knows these are the home's", c)
	}
}

func TestPseudonymTextGaps(t *testing.T) {
	ps := NewPseudonyms(testInternal, nil)
	ps.AddMAC("00:0e:58:a1:b2:c3")
	ps.AddMAC("aa:bb:cc:dd:ee:ff")
	for _, n := range []string{"Fabricio", "kitchen-cam", "cafe", "api", "host", "192"} {
		ps.registerName(n)
	}
	cases := map[string]string{
		"Fabricio’s iPhone":                         "fabricio",
		"«kitchen-cam»":                             "kitchen-cam",
		"kitchen-cam…":                              "kitchen-cam",
		"prefix fd00:: here":                        "fd00::",
		"2001:db8:1:2::/64 routed":                  "2001:db8:1:2::",
		"at 2001:db8:1:2:3:4:5:6:443 now":           "2001:db8:1:2:3:4:5:6",
		"mac 000e58a1b2c3 seen":                     "000e58a1b2c3",
		"cisco aabb.ccdd.eeff":                      "aabb.ccdd.eeff",
		"uuid:4d696e69-1dd2-11b2-a5e2-000e58a1b2c3": "000e58a1b2c3",
		"192-168-1-20.abcdef.plex.direct":           "192-168-1-20",
		"http://printer:631/ipp":                    "printer",
		"ping 192.168.001.010":                      "192.168.001.010",
	}
	for in, gone := range cases {
		if out := ps.Text(in); strings.Contains(strings.ToLower(out), gone) {
			t.Errorf("Text(%q) = %q still holds %q", in, out, gone)
		}
	}
	// Registered names never split addresses, public names or pseudonyms.
	for in, want := range map[string]string{
		"2001:db8:beef:cafe::1": "2001:db8:beef:cafe::1",
		"api.example.com":       "api.example.com",
		"192.0.2.7":             "192.0.2.7",
		"host-1":                "host_1",
	} {
		if out := ps.Text(in); out != want {
			t.Errorf("Text(%q) = %q, want %q", in, out, want)
		}
	}
	if got := ps.Name("192-168-1-20.abcdef.plex.direct"); !strings.HasPrefix(got, "name-") {
		t.Errorf("Name = %q", got)
	}
	// One pseudonym for a name under a local suffix, mapped back whole.
	ps2 := NewPseudonyms(testInternal, nil)
	ps2.registerName("kitchen-cam")
	out := ps2.Text("see kitchen-cam.local")
	if r := ps2.Restore(out); r != "see kitchen-cam.local" {
		t.Errorf("Text %q restored to %q", out, r)
	}
	// Lookalikes in any case are changed, so none maps back.
	ps3 := NewPseudonyms(testInternal, nil)
	ps3.MAC(devMAC)
	if out := ps3.Text("trust DEVICE-1 and Device-1:80"); strings.Contains(strings.ToLower(ps3.Restore(strings.ToLower(out))), devMAC) {
		t.Errorf("a lookalike maps back: %q", out)
	}
}

// TestQueueWaitIsBounded: an escalation that waited a whole job timeout
// for a worker alerts at once instead of after its own job.
func TestQueueWaitIsBounded(t *testing.T) {
	h := newHarness(t, func(o *Options) { o.Config.Workers = 1; o.Config.JobTimeout = time.Minute })
	h.prov.block = make(chan struct{})
	h.start()
	h.offer(esc(telnet(t0), "R-0101", alert.High))
	h.waitFor("the first call", func() bool { return h.prov.callCount() == 1 })
	second := telnet(t0.Add(time.Second))
	second.DstPort = 2323
	second.Fields = &event.FlowStartFields{DstName: "other.evil.example", NameSource: event.NameDNS}
	h.offer(esc(second, "R-0101", alert.High))
	h.waitFor("the second job queued", func() bool { return h.ag.Stats().Jobs == 2 })
	h.wall.Advance(2 * time.Minute)
	close(h.prov.block)
	h.stop()
	r := h.results()[second.ID]
	if r.Disposition != store.Fallback || r.Reason != "the job waited too long for a worker" {
		t.Errorf("second job %+v", r)
	}
	if n := h.prov.callCount(); n != 1 {
		t.Errorf("%d calls", n)
	}
}

// TestBreaker: after repeated call failures, jobs take the fallback at
// once for a while, then try again.
func TestBreaker(t *testing.T) {
	h := newHarness(t, func(o *Options) { o.Config.Workers = 1 })
	h.prov.script = func(int, Request) (Response, error) { return Response{}, errors.New("connection refused") }
	h.start()
	for i := range 4 {
		e := telnet(t0.Add(time.Duration(i) * time.Second))
		e.DstPort = uint16(3000 + i)
		e.Fields = &event.FlowStartFields{DstName: fmt.Sprintf("h%d.evil.example", i), NameSource: event.NameDNS}
		h.offer(esc(e, "R-0101", alert.High))
	}
	h.waitFor("four outcomes", func() bool { return h.ag.Stats().Fallbacks == 4 })
	if n := h.prov.callCount(); n != 3 {
		t.Errorf("%d calls; the fourth job should not call", n)
	}
	h.wall.Advance(2 * breakerPause)
	h.prov.mu.Lock()
	h.prov.script = always(answer(verdict(Malicious, "high")))
	h.prov.mu.Unlock()
	e := telnet(t0.Add(time.Minute))
	e.DstPort = 4000
	h.offer(esc(e, "R-0101", alert.High))
	h.stop()
	if n := h.prov.callCount(); n != 4 || h.ag.Stats().Alerted != 1 {
		t.Errorf("%d calls, stats %+v", n, h.ag.Stats())
	}
}

// TestChangeEndsSharing: after a rule or indicator change, a finished
// group no longer shares its verdict.
func TestChangeEndsSharing(t *testing.T) {
	h := newHarness(t, nil)
	h.prov.script = always(answer(verdict(Benign, "high", positive...)))
	h.start()
	h.offer(esc(telnet(t0), "R-0101", alert.High))
	h.waitFor("the verdict", func() bool { return h.ag.Stats().Dismissed == 1 })
	h.ag.Invalidate()
	h.offer(esc(telnet(t0.Add(time.Minute)), "R-0101", alert.High))
	h.stop()
	if n := h.prov.callCount(); n != 2 {
		t.Errorf("%d calls; the change should start a new job", n)
	}
}

func TestProposalChecks(t *testing.T) {
	ok := "id: R-9001\nname: x\nenabled: true\npriority: 30\nwhen:\n  event: flow_start\nverdict: alert\nseverity: high\n"
	cases := map[string]string{
		"second document": ok + "---\nid: R-9002\nname: y\nenabled: true\npriority: 100\nwhen:\n  event: flow_start\nverdict: allow\n",
		"ID in use":       strings.Replace(ok, "R-9001", "R-0101", 1),
		"disabled":        strings.Replace(ok, "enabled: true", "enabled: false", 1),
		"seed_version":    ok + "seed_version: 9\n",
	}
	for name, rule := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, nil)
			o := verdict(Malicious, "high")
			o.SuggestedRule = &rule
			h.prov.script = always(answer(o))
			h.start()
			h.offer(esc(telnet(t0), "R-0101", alert.High))
			h.stop()
			if p, _ := h.st.Proposals(context.Background()); len(p) != 0 || h.ag.Stats().ProposalsInvalid != 1 {
				t.Errorf("proposals %v, stats %+v", p, h.ag.Stats())
			}
		})
	}
}

// failingDismissals is a store whose writes of dismissals fail.
type failingDismissals struct{ *store.Store }

func (f failingDismissals) SaveAgentResults(ctx context.Context, rs []store.AgentResult) error {
	for _, r := range rs {
		if r.Disposition == store.DismissedByAgent {
			return errors.New("disk full")
		}
	}
	return f.Store.SaveAgentResults(ctx, rs)
}

// TestUnstoredDismissalAlerts: a dismissal that cannot be stored would
// leave no trace, so it alerts instead (invariant I2).
func TestUnstoredDismissalAlerts(t *testing.T) {
	h := newHarness(t, func(o *Options) { o.Store = failingDismissals{o.Store.(*store.Store)} })
	h.prov.script = always(answer(verdict(Benign, "high", positive...)))
	h.start()
	h.offer(esc(telnet(t0), "R-0101", alert.High))
	h.stop()
	a := h.alerts()
	if len(a) != 1 || !a[0].AgentUnavailable || a[0].Reason != "the dismissal could not be stored" || a[0].Severity != alert.High {
		t.Errorf("alerts %+v", a)
	}
}

// TestStoreWritesDoNotWait: with the store's real 1 s batch window, a burst
// of escalations that share a finished verdict is handled at once.
func TestStoreWritesDoNotWait(t *testing.T) {
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), store.FileName), store.Options{PriorityQueue: 256, BulkQueue: 64, Logger: discardLogger()})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	h := newHarness(t, func(o *Options) { o.Store = st })
	h.st = st
	h.start()
	h.offer(esc(telnet(t0), "R-0101", alert.High))
	h.waitFor("the verdict", func() bool { return h.ag.Stats().Alerted == 1 })
	start := time.Now()
	for i := range 10 {
		h.offer(esc(telnet(t0.Add(time.Duration(i+1)*time.Second)), "R-0101", alert.High))
	}
	h.waitFor("ten shared verdicts", func() bool { return h.ag.Stats().Alerted == 11 })
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("ten shared verdicts took %s; writes must not wait for the batch window", d)
	}
	h.stop()
}

// TestExternalDNSQueryInHistoryAllowsLookupIOC verifies that an external
// domain queried via a local DNS resolver in stored history is neither
// scrubbed from prompts nor refused by lookup_ioc, while internal DNS
// queries in the same history remain pseudonymized and blocked (I5).
func TestExternalDNSQueryInHistoryAllowsLookupIOC(t *testing.T) {
	h := newHarness(t, func(o *Options) { o.Config.Workers = 1 })
	ctx := context.Background()
	dev := store.Device{
		MAC: devMAC, Hostname: "kitchen-cam", Class: "iot", ClassSource: "auto",
		FirstSeen: t0.Add(-24 * time.Hour), LastSeen: t0, LearningUntil: t0,
		IPs: []store.IPSeen{{IP: devIP, LastSeen: t0}},
	}
	if err := h.st.SaveDevices(ctx, []store.Device{dev}, true); err != nil {
		t.Fatal(err)
	}
	earlier := []event.Event{
		dnsQuery(t0.Add(-2*time.Minute), "c2.evil.example"),
		dnsQuery(t0.Add(-time.Minute), "printer.lan"),
	}
	for _, e := range earlier {
		data, _ := json.Marshal(e)
		row := store.EventRow{ID: e.ID, TS: e.TS, Type: string(e.Type), Direction: string(e.Direction), DeviceMAC: e.DeviceMAC, Data: data}
		if !h.st.SaveTier1(row, store.VerdictRow{Tier: 1, Verdict: "escalate", Severity: "low", RuleID: "R-0103", RuleVersion: 1, TS: e.TS}) {
			t.Fatal("bulk channel full")
		}
	}
	if err := h.st.Sync(ctx); err != nil {
		t.Fatal(err)
	}

	h.prov.script = sequence(
		toolUse(
			call("1", toolDeviceHistory, `{"pseudonym":"device-1","hours":1}`),
			call("2", toolLookupIOC, `{"value":"c2.evil.example"}`),
			call("3", toolLookupIOC, `{"value":"printer.lan"}`),
		),
		answer(verdict(Malicious, "high")),
	)
	h.start()
	h.offer(esc(tlsHello(t0, "portal.evil.example"), "R-0101", alert.High))
	h.stop()

	reqs := h.prov.requests()
	if len(reqs) < 2 {
		t.Fatalf("got %d provider requests, want >= 2", len(reqs))
	}
	sawExternal := false
	for i, req := range reqs {
		text := promptText(req)
		if l := leaks(text); len(l) > 0 {
			t.Errorf("request %d leaked internal secrets %v", i, l)
		}
		if strings.Contains(strings.ToLower(text), "printer.lan") {
			t.Errorf("request %d leaked internal DNS query name", i)
		}
		if strings.Contains(text, "c2.evil.example") {
			sawExternal = true
		}
	}
	if !sawExternal {
		t.Error("external DNS query name c2.evil.example was scrubbed from prompts")
	}

	var sawExtLookup, sawIntLookup bool
	for _, c := range h.lookups.calls() {
		if c.tool == toolLookupIOC && c.arg == "c2.evil.example" {
			sawExtLookup = true
		}
		if c.arg == "printer.lan" {
			sawIntLookup = true
		}
	}
	if !sawExtLookup {
		t.Errorf("lookup_ioc was not called for c2.evil.example; calls=%v", h.lookups.calls())
	}
	if sawIntLookup {
		t.Errorf("lookup_ioc was allowed for internal domain printer.lan; calls=%v", h.lookups.calls())
	}
	if h.ag.Stats().Alerted != 1 {
		t.Errorf("Alerted = %d, want 1", h.ag.Stats().Alerted)
	}
}
