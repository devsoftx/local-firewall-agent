package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/identity"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
	"github.com/devsoftx/local-firewall-agent/internal/rules"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// Made-up identifiers. Addresses are private or documentation ranges; the
// home's public IPv6 prefix is 2001:db8:1::/48; MACs are locally
// administered.
var (
	t0       = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	devMAC   = "02:00:00:00:00:01"
	peerMAC  = "02:00:00:00:00:02"
	devIP    = netip.MustParseAddr("192.168.1.40")
	devIPv6  = netip.MustParseAddr("2001:db8:1::40")
	resolver = netip.MustParseAddr("192.168.1.1")
	peerIP   = netip.MustParseAddr("192.168.1.50")
	extIP    = netip.MustParseAddr("203.0.113.9")
)

// secrets are the internal identifiers the test events and the stored
// device carry. None may reach a prompt or a lookup (invariant I5).
var secrets = []string{
	"02:00:00:00:00:01", "02-00-00-00-00-01", "020000000001", "02:00:00:00:00:02",
	"192.168.1.40", "192.168.1.1\"", "192.168.1.50", "2001:db8:1::40", "fe80::1",
	"kitchen-cam", "kitchen cam", "front door camera",
	"printer.lan", "40.1.168.192.in-addr.arpa", "nas.home.arpa", "media.local", "corp-box",
	"anna's hallway camera", "anna's tablet",
}

type staticInternal []netip.Prefix

func (s staticInternal) Contains(a netip.Addr) bool {
	for _, p := range s {
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

var testInternal = staticInternal{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("2001:db8:1::/48"),
}

var testLocalDomains = []string{"lan", "local", "home.arpa", "internal"}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func testConfig() config.LLM {
	return config.LLM{
		Provider: "anthropic", Model: "test-model", MaxTokens: 1000, Effort: "medium", JobTimeout: 5 * time.Second,
		MaxToolRounds: 4, Workers: 2, Queue: 16, GroupWindow: 5 * time.Minute, CacheTTL: time.Hour, ContextEvents: 10,
		Budget: config.LLMBudget{CallsPerDay: 100, TokensPerDay: 1_000_000}, MaxResponseBytes: 1 << 20,
	}
}

// fakeProvider answers from a script and records every request.
type fakeProvider struct {
	mu     sync.Mutex
	reqs   []Request
	script func(n int, req Request) (Response, error) // n counts calls across jobs
	calls  int
	block  chan struct{} // when set, Complete waits for it to close, or for ctx
}

func (p *fakeProvider) Complete(ctx context.Context, req Request) (Response, error) {
	p.mu.Lock()
	n := p.calls
	p.calls++
	req.Messages = slices.Clone(req.Messages)
	p.reqs = append(p.reqs, req)
	script, block := p.script, p.block
	p.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return Response{}, ctx.Err()
		}
	}
	return script(n, req)
}

func (p *fakeProvider) requests() []Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.reqs)
}

func (p *fakeProvider) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

// always answers every call with r.
func always(r Response) func(int, Request) (Response, error) {
	return func(int, Request) (Response, error) { return r, nil }
}

// sequence answers the calls in order, repeating the last.
func sequence(rs ...Response) func(int, Request) (Response, error) {
	return func(n int, _ Request) (Response, error) { return rs[min(n, len(rs)-1)], nil }
}

func answer(o Output) Response {
	b, _ := json.Marshal(o)
	return Response{Text: string(b), Stop: StopAnswer, Usage: Usage{InputTokens: 100, OutputTokens: 20}, Model: "test-model", Turn: "answer turn"}
}

func verdict(v, sev string, evidence ...string) Output {
	if evidence == nil {
		evidence = []string{}
	}
	return Output{Verdict: v, Severity: sev, Confidence: 0.8, Summary: "The device talks to a known botnet host.", Evidence: evidence,
		RecommendedAction: "Isolate the device."}
}

func toolUse(calls ...ToolCall) Response {
	return Response{ToolCalls: calls, Stop: StopToolUse, Usage: Usage{InputTokens: 50, OutputTokens: 10}, Model: "test-model", Turn: "tool turn"}
}

func call(id, name, input string) ToolCall {
	return ToolCall{ID: id, Name: name, Input: json.RawMessage(input)}
}

// recordingLookups runs the real lookups, whose argument checks refuse
// internal values (M4), and records every argument they got. Their
// connectors have no keys, and the resolver fails, so nothing leaves the
// test.
type recordingLookups struct {
	mu   sync.Mutex
	real *intel.Lookups
	got  []lookupCall
}

type lookupCall struct {
	tool, arg string
	status    intel.Status
}

func newLookups(t *testing.T, st *store.Store) *recordingLookups {
	t.Helper()
	reg, err := intel.NewRegistry(config.DefaultConnectors(), intel.RegistryOptions{
		Getenv: func(string) string { return "" },
		Dialer: intel.DialerConfig{Resolver: failingResolver{}, Synced: func() (bool, error) { return true, nil }, Logger: discardLogger()},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &recordingLookups{real: intel.NewLookups(reg, intel.LookupOptions{
		Store: st, Clock: event.NewManualClock(t0), Internal: testInternal, LocalDomains: testLocalDomains, Logger: discardLogger(),
	})}
}

type failingResolver struct{}

func (failingResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errors.New("no network in tests")
}

func (l *recordingLookups) record(tool, arg string, s intel.Status) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.got = append(l.got, lookupCall{tool, arg, s})
}

func (l *recordingLookups) calls() []lookupCall {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.got)
}

func (l *recordingLookups) IP(ctx context.Context, arg string) intel.IPResult {
	r := l.real.IP(ctx, arg)
	l.record("lookup_ip", arg, r.Status)
	return r
}

func (l *recordingLookups) IOC(ctx context.Context, arg string) intel.IOCResult {
	r := l.real.IOC(ctx, arg)
	l.record("lookup_ioc", arg, r.Status)
	return r
}

func (l *recordingLookups) CVE(ctx context.Context, arg string) intel.CVEResult {
	r := l.real.CVE(ctx, arg)
	l.record("lookup_cve", arg, r.Status)
	return r
}

// harness runs an agent against a real store and a fake provider.
type harness struct {
	t       *testing.T
	ag      *Agent
	st      *store.Store
	inbox   *alert.Inbox
	prov    *fakeProvider
	lookups *recordingLookups
	clock   *event.ManualClock // event time
	wall    *event.ManualClock
	sets    intel.Sets
	done    chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), store.FileName), store.Options{
		PriorityQueue: 64, BulkQueue: 64, BatchWait: 2 * time.Millisecond, Logger: discardLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func newHarness(t *testing.T, edit func(*Options)) *harness {
	t.Helper()
	st := openStore(t)
	h := &harness{t: t, st: st, inbox: alert.NewInbox(1024), prov: &fakeProvider{script: always(answer(verdict(Malicious, "high")))},
		clock: event.NewManualClock(t0), wall: event.NewManualClock(t0), done: make(chan struct{})}
	h.lookups = newLookups(t, st)
	sets, err := intel.NewSets(map[string]*intel.Set{"dns_resolvers": mustSet(t, "192.168.1.1")})
	if err != nil {
		t.Fatal(err)
	}
	h.sets = sets
	o := Options{
		Config: testConfig(), Provider: h.prov, ProviderName: "fake", Lookups: h.lookups, Store: st, Alerts: h.inbox,
		Internal: testInternal, LocalDomains: testLocalDomains, Sets: func() intel.Sets { return h.sets },
		RuleName: func(id string) string { return ruleNames[id] },
		Clock:    h.clock, Wall: h.wall, IDs: event.NewDeterministicIDs(7), Logger: discardLogger(),
	}
	if edit != nil {
		edit(&o)
	}
	ag, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	h.ag = ag
	h.ctx, h.cancel = context.WithCancel(context.Background())
	t.Cleanup(h.cancel)
	return h
}

// ruleNames are the rules in use, as Tier 1 would name them.
var ruleNames = map[string]string{
	"R-0011": "DNS query for a malware domain", "R-0101": "Outbound Telnet from IoT device",
	"R-0103": "IoT DNS to an unknown resolver", "R-0110": "Ingress to a device with a KEV match",
}

func mustSet(t *testing.T, values ...string) *intel.Set {
	t.Helper()
	s, err := intel.NewSet(values...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (h *harness) start() {
	h.t.Helper()
	if err := h.ag.Start(h.ctx); err != nil {
		h.t.Fatal(err)
	}
	go func() {
		defer close(h.done)
		h.ag.Run(h.ctx)
	}()
}

// stop closes the agent and waits for Run to return: every job done and
// every outcome handed over and stored.
func (h *harness) stop() {
	h.t.Helper()
	h.ag.Close()
	select {
	case <-h.done:
	case <-time.After(20 * time.Second):
		h.t.Fatal("the agent did not stop")
	}
	// Tier 2's writes are queued, not waited for.
	if err := h.st.Sync(context.Background()); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) offer(escs ...rules.Escalation) {
	h.t.Helper()
	for _, e := range escs {
		if !h.ag.Offer(e) {
			h.t.Fatalf("offer of %s refused", e.Event.ID)
		}
	}
}

// waitFor polls cond (agent state is updated by other goroutines).
func (h *harness) waitFor(what string, cond func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			h.t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (h *harness) alerts() []alert.Pending {
	items, _ := h.inbox.Take()
	return items
}

func (h *harness) results() map[string]store.AgentResult {
	h.t.Helper()
	if err := h.st.Sync(context.Background()); err != nil {
		h.t.Fatal(err)
	}
	list, err := h.st.AgentResults(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	out := map[string]store.AgentResult{}
	for _, r := range list {
		out[r.Event.ID] = r
	}
	return out
}

var ids = event.NewDeterministicIDs(1)

func newID(ts time.Time) string { return ids.NewID(ts) }

func snapshot() *event.DeviceSnapshot {
	return &event.DeviceSnapshot{Class: "iot", ClassSource: "auto", Vendor: "Example Cameras", Label: "Front door camera", Model: "X1", KEV: true,
		Detected: &event.Detected{Maker: "Announced Corp", Model: "AC-7", OS: "Linux", Firmware: "1.2.3"}}
}

// telnet is an egress flow_start from the test device to an external
// address on port 23.
func telnet(ts time.Time) event.Event {
	return event.Event{
		ID: newID(ts), TS: ts, Type: event.FlowStart, Direction: event.Egress, DeviceMAC: devMAC,
		SrcIP: devIP, SrcPort: 51544, DstIP: extIP, DstPort: 23, Proto: "tcp",
		Fields: &event.FlowStartFields{DstName: "c2.evil.example", NameSource: event.NameDNS},
		Device: snapshot(),
	}
}

func dnsQuery(ts time.Time, qname string) event.Event {
	return event.Event{
		ID: newID(ts), TS: ts, Type: event.DNSQuery, Direction: event.Egress, DeviceMAC: devMAC,
		SrcIP: devIP, SrcPort: 40000, DstIP: resolver, DstPort: 53, Proto: "udp",
		Fields: &event.DNSQueryFields{QName: qname, QType: "A", ResolverIP: resolver}, Device: snapshot(),
		Baseline: &event.BaselineResult{Destination: resolver.String(), NewDestination: true},
	}
}

func tlsHello(ts time.Time, sni string) event.Event {
	return event.Event{
		ID: newID(ts), TS: ts, Type: event.TLSHello, Direction: event.Egress, DeviceMAC: devMAC,
		SrcIP: devIPv6, SrcPort: 40001, DstIP: netip.MustParseAddr("2001:db8:beef::9"), DstPort: 443, Proto: "tcp",
		Fields: &event.TLSHelloFields{SNI: sni, ALPN: []string{"h2"}}, Device: snapshot(),
	}
}

func esc(e event.Event, rule string, sev alert.Severity) rules.Escalation {
	return rules.Escalation{Event: e, Result: rules.Result{Verdict: rules.Escalate, RuleID: rule, Version: 1, Severity: sev, Tags: []string{"iot"}}}
}

// seedDevice stores the test device and a few earlier events of it, rich
// in internal identifiers.
func (h *harness) seedDevice() {
	h.t.Helper()
	ctx := context.Background()
	dev := store.Device{
		MAC: devMAC, Vendor: "Example Cameras", Hostname: "kitchen-cam", DHCPVendorClass: "udhcp 1.36", DHCPFingerprint: "1,3,6,12,15,28,42",
		Services: []string{"Kitchen Cam._googlecast._tcp.local"}, Class: "iot", ClassSource: "auto", Label: "Front door camera", Model: "X1",
		FirstSeen: t0.Add(-30 * 24 * time.Hour), LastSeen: t0, LearningUntil: t0.Add(-23 * 24 * time.Hour),
		IPs: []store.IPSeen{{IP: devIP, LastSeen: t0}, {IP: devIPv6, LastSeen: t0}},
		// The friendly name is personal; the rest describes a product.
		Detected: identity.Identity{Name: identity.Value{Value: "Anna's Hallway Camera", Source: "mdns _hap._tcp"}, Maker: identity.Value{Value: "Announced Corp", Source: "mdns _hap._tcp"}},
	}
	if err := h.st.SaveDevices(ctx, []store.Device{dev}, true); err != nil {
		h.t.Fatal(err)
	}
	earlier := []event.Event{
		dnsQuery(t0.Add(-3*time.Hour), "printer.lan"),
		dnsQuery(t0.Add(-2*time.Hour), "40.1.168.192.in-addr.arpa"),
		tlsHello(t0.Add(-time.Hour), "nas.home.arpa"),
		{
			ID: newID(t0.Add(-30 * time.Minute)), TS: t0.Add(-30 * time.Minute), Type: event.FlowStart, Direction: event.Lateral, DeviceMAC: devMAC,
			SrcIP: devIP, SrcPort: 50000, DstIP: peerIP, DstPort: 445, Proto: "tcp",
			Fields: &event.FlowStartFields{DstName: "corp-box", NameSource: event.NameDNS, PeerMAC: peerMAC},
		},
		{
			ID: newID(t0.Add(-20 * time.Minute)), TS: t0.Add(-20 * time.Minute), Type: event.DeviceSeen, Direction: event.Unknown, DeviceMAC: devMAC,
			Fields: &event.DeviceSeenFields{Source: event.SourceMDNS, Details: event.DeviceDetails{Announced: []event.Announcement{
				{Service: "_airplay._tcp", FriendlyName: "Anna's Tablet", TXT: map[string]string{"model": "Copy of Anna's Hallway Camera"}},
			}}},
		},
	}
	for _, e := range earlier {
		data, _ := json.Marshal(e)
		row := store.EventRow{ID: e.ID, TS: e.TS, Type: string(e.Type), Direction: string(e.Direction), DeviceMAC: e.DeviceMAC, Data: data}
		if !h.st.SaveTier1(row, store.VerdictRow{Tier: 1, Verdict: "escalate", Severity: "low", RuleID: "R-0103", RuleVersion: 1, TS: e.TS}) {
			h.t.Fatal("bulk channel full")
		}
	}
	if err := h.st.Sync(ctx); err != nil {
		h.t.Fatal(err)
	}
}

// promptText is everything a request sent to the provider: the system
// prompt, every user text and every tool result.
func promptText(req Request) string {
	var b strings.Builder
	b.WriteString(req.System)
	for _, m := range req.Messages {
		b.WriteString("\n")
		b.WriteString(m.Text)
		for _, r := range m.ToolResults {
			b.WriteString("\n")
			b.WriteString(r.Content)
		}
	}
	return b.String()
}

// leaks returns the secrets found in s, case-insensitively.
func leaks(s string) []string {
	low := strings.ToLower(s)
	var out []string
	for _, sec := range secrets {
		if strings.Contains(low, strings.ToLower(sec)) {
			out = append(out, sec)
		}
	}
	return out
}

// dataBlock returns the JSON in a user message's data block.
func dataBlock(t *testing.T, text string) map[string]any {
	t.Helper()
	_, rest, ok := strings.Cut(text, "\n<data>\n")
	if !ok {
		t.Fatalf("no data block in %q", text)
	}
	body, tail, ok := strings.Cut(rest, "\n</data>")
	if !ok || tail != "" {
		t.Fatalf("data block not closed at the end: %q", rest)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("data block is not JSON: %v", err)
	}
	return v
}
