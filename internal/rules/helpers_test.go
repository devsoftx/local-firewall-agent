package rules

import (
	"io"
	"log/slog"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/deploy"
	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
)

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	os.Exit(m.Run())
}

// Fixture addresses: documentation ranges and locally administered MACs
// only (the repository is public).
var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

const (
	camMAC = "02:00:00:00:00:0a" // an IoT camera
	pcMAC  = "02:00:00:00:00:0b" // a computer
	newMAC = "02:00:00:00:00:0c"
	camIP  = "192.0.2.10"
	pcIP   = "192.0.2.11"
)

var (
	iot      = &event.DeviceSnapshot{Class: "iot", ClassSource: "auto"}
	computer = &event.DeviceSnapshot{Class: "computer", ClassSource: "auto"}
	kevCam   = &event.DeviceSnapshot{Class: "iot", ClassSource: "auto", KEV: true}
)

// fixtureSets are the indicator sets the verdict tests run with.
func fixtureSets(t testing.TB) intel.Sets {
	t.Helper()
	m := map[string][]string{
		"threatfox_ip":        {"203.0.113.66"},
		"feodo_ip":            {"198.51.100.77"},
		"threatfox_domain":    {"malware.example"},
		"urlhaus_domain":      {"payload.example"},
		"abuseipdb_blacklist": {"198.51.100.99"},
		"owner_allow":         {"allowed.example", "203.0.113.200", "203.0.113.66", "192.0.2.12"}, // 192.0.2.12: a LAN NAS
		"dns_resolvers":       {"192.0.2.1"},
	}
	sets := map[string]*intel.Set{}
	for name, vals := range m {
		s, err := intel.NewSet(vals...)
		if err != nil {
			t.Fatal(err)
		}
		sets[name] = s
	}
	out, err := intel.NewSets(sets)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func seedRules(t testing.TB) []Rule {
	t.Helper()
	seeds, err := LoadFS(deploy.SeedRules, deploy.SeedDir)
	if err != nil {
		t.Fatal(err)
	}
	return seeds
}

func seedSet(t testing.TB) *RuleSet {
	t.Helper()
	rs, err := CheckSeeds(seedRules(t))
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func parse(t testing.TB, src string) []Rule {
	t.Helper()
	rs, err := ParseFile("test.yaml", []byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return rs
}

func compileSrc(t testing.TB, src string) *RuleSet {
	t.Helper()
	rs, err := Compile(parse(t, src))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return rs
}

// newEngine returns an engine for rs with the fixture sets and, unless o
// has one, a large inbox.
func newEngine(t testing.TB, rs *RuleSet, o Options) *Engine {
	t.Helper()
	if o.Alerts == nil {
		o.Alerts = alert.NewInbox(1 << 12)
	}
	o.Sets = fixtureSets(t)
	return NewEngine(rs, o)
}

// Event builders. Each takes the event's ID first, so a test or golden
// line names its case.

func ts(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }

func flow(id string, typ event.Type, dir event.Direction, mac string, dev *event.DeviceSnapshot, src, dst string, sport, dport uint16, proto string) event.Event {
	e := event.Event{
		ID: id, TS: t0, Type: typ, Direction: dir, DeviceMAC: mac, Proto: proto, Device: dev,
		SrcIP: netip.MustParseAddr(src), DstIP: netip.MustParseAddr(dst), SrcPort: sport, DstPort: dport,
	}
	switch typ {
	case event.FlowStart:
		e.Fields = &event.FlowStartFields{NameSource: event.NameNone}
	case event.FlowEnd:
		e.Fields = &event.FlowEndFields{NameSource: event.NameNone, EndReason: event.EndFIN, Packets: 10, BytesOut: 1200, BytesIn: 5400, DurationMS: 800}
	case event.TLSHello:
		e.Fields = &event.TLSHelloFields{JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1"}
	}
	return e
}

func egress(id string, typ event.Type, mac string, dev *event.DeviceSnapshot, dst string, port uint16) event.Event {
	src := camIP
	if mac == pcMAC {
		src = pcIP
	}
	return flow(id, typ, event.Egress, mac, dev, src, dst, 50000, port, "tcp")
}

func ingress(id string, mac string, dev *event.DeviceSnapshot, src string, port uint16) event.Event {
	dst := camIP
	if mac == pcMAC {
		dst = pcIP
	}
	return flow(id, event.FlowStart, event.Ingress, mac, dev, src, dst, 40000, port, "tcp")
}

func dnsQuery(id, mac string, dev *event.DeviceSnapshot, resolver, qname string) event.Event {
	return event.Event{
		ID: id, TS: t0, Type: event.DNSQuery, Direction: event.Egress, DeviceMAC: mac, Device: dev, Proto: "udp",
		SrcIP: netip.MustParseAddr(camIP), SrcPort: 40000, DstIP: netip.MustParseAddr(resolver), DstPort: 53,
		Fields: &event.DNSQueryFields{QName: qname, QType: "A", ResolverIP: netip.MustParseAddr(resolver)},
	}
}

func deviceSeen(id, mac string, isNew bool) event.Event {
	return event.Event{
		ID: id, TS: t0, Type: event.DeviceSeen, Direction: event.Unknown, DeviceMAC: mac,
		Device: &event.DeviceSnapshot{Class: "unknown", ClassSource: "auto"},
		Fields: &event.DeviceSeenFields{Source: event.SourceDHCP, NewDevice: isNew, Details: event.DeviceDetails{Hostname: "cam"}},
	}
}

func scan(id string, dir event.Direction, mac string, dev *event.DeviceSnapshot) event.Event {
	return event.Event{
		ID: id, TS: t0, Type: event.ScanSuspected, Direction: dir, DeviceMAC: mac, Device: dev, SrcIP: netip.MustParseAddr(camIP),
		Fields: &event.ScanFields{DistinctPorts: 120, DistinctHosts: 1, WindowS: 60},
	}
}

// Modifiers.

func withBaseline(e event.Event, learning, isNew bool) event.Event {
	dest := e.DstIP.String()
	if f, ok := e.Fields.(*event.FlowEndFields); ok && f.DstName != "" {
		dest = f.DstName
	}
	e.Baseline = &event.BaselineResult{Destination: dest, Learning: learning, NewDestination: isNew}
	return e
}

func withName(e event.Event, name string) event.Event {
	switch f := e.Fields.(type) {
	case *event.FlowStartFields:
		c := *f
		c.DstName, c.NameSource = name, event.NameDNS
		e.Fields = &c
	case *event.FlowEndFields:
		c := *f
		c.DstName, c.NameSource = name, event.NameSNI
		e.Fields = &c
	case *event.TLSHelloFields:
		c := *f
		c.SNI = name
		e.Fields = &c
	}
	return e
}

func withBytesOut(e event.Event, n uint64) event.Event {
	f := *e.Fields.(*event.FlowEndFields)
	f.BytesOut = n
	e.Fields = &f
	return e
}

func midstream(e event.Event) event.Event {
	f := *e.Fields.(*event.FlowStartFields)
	f.Midstream = true
	e.Fields = &f
	return e
}

func at(e event.Event, sec int) event.Event {
	e.TS = ts(sec)
	return e
}
