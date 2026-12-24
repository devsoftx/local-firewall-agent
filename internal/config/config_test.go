package config

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLoadExampleConfig(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "deploy", "config.example.yaml"))
	if err != nil {
		t.Fatalf("example config must load: %v", err)
	}
	if cfg.Capture.Interface != "" {
		t.Errorf("example config must not name a capture interface (SPEC section 15), got %q", cfg.Capture.Interface)
	}
	if cfg.Dashboard.Bind != "" {
		t.Errorf("example config should leave the dashboard disabled, got %q", cfg.Dashboard.Bind)
	}
}

func TestEmptyConfigGetsDefaults(t *testing.T) {
	cfg, err := Parse(nil)
	if err != nil {
		t.Fatalf("empty config: %v", err)
	}
	if cfg.Log.Level != "info" || cfg.SlogLevel() != slog.LevelInfo {
		t.Errorf("log level default: got %q", cfg.Log.Level)
	}
	if !slices.Equal(cfg.InternalNetworks, DefaultInternalNetworks) {
		t.Errorf("internal networks default: got %v", cfg.InternalNetworks)
	}
	if !slices.Equal(cfg.LocalDomains, DefaultLocalDomains) {
		t.Errorf("local domains default: got %v", cfg.LocalDomains)
	}
	if cfg.DataDir != "/var/lib/lfa" {
		t.Errorf("data dir default: got %q", cfg.DataDir)
	}
	if cfg.Flow != DefaultFlow || cfg.Names != DefaultNames || cfg.Scan != DefaultScan || cfg.Queues != DefaultQueues {
		t.Errorf("sensor defaults: got %+v %+v %+v %+v", cfg.Flow, cfg.Names, cfg.Scan, cfg.Queues)
	}
	if cfg.Inventory != DefaultInventory || cfg.Retention != DefaultRetention {
		t.Errorf("inventory defaults: got %+v %+v", cfg.Inventory, cfg.Retention)
	}
	if cfg.Inventory.LearningWindow != 7*24*time.Hour {
		t.Errorf("learning window default must be 7 days (SPEC section 7), got %s", cfg.Inventory.LearningWindow)
	}
	if cfg.Flow.ActiveTimeout != 5*time.Minute {
		t.Errorf("flow.active_timeout default must be 5m (SPEC section 6), got %s", cfg.Flow.ActiveTimeout)
	}
	if cfg.Retention.EventsDays != 30 || cfg.Retention.MetricsDays != 180 || cfg.Retention.TrafficHostsDays != 30 || cfg.Retention.TrafficDays != 180 {
		t.Errorf("retention defaults must be events 30 days, rollups 180, traffic per host 30 and per device 180 (SPEC section 12), got %+v", cfg.Retention)
	}
	if !cfg.Traffic.On() || !reflect.DeepEqual(cfg.Traffic.Services, DefaultServices) {
		t.Errorf("traffic defaults: on, with the default services; got %v %v", cfg.Traffic.On(), cfg.Traffic.Services)
	}
	if len(cfg.DNSResolvers) != 0 || len(cfg.DNSResolverAddrs()) != 0 {
		t.Errorf("dns_resolvers default: got %v", cfg.DNSResolvers)
	}
}

func TestDNSResolvers(t *testing.T) {
	cfg, err := Parse([]byte("dns_resolvers: [192.0.2.53, '2001:db8::53', '::ffff:198.51.100.53']\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.DNSResolverAddrs()
	if len(got) != 3 || got[0].String() != "192.0.2.53" || got[1].String() != "2001:db8::53" || got[2].String() != "198.51.100.53" {
		t.Errorf("resolvers = %v", got)
	}
}

func TestExampleConfigMatchesDefaults(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "deploy", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Flow != DefaultFlow || cfg.Names != DefaultNames || cfg.Scan != DefaultScan || cfg.Queues != DefaultQueues ||
		cfg.Inventory != DefaultInventory || cfg.Retention != DefaultRetention || !cfg.Traffic.On() || !reflect.DeepEqual(cfg.Traffic.Services, DefaultServices) {
		t.Errorf("example config should show the defaults, got %+v %+v %+v %+v %+v %+v", cfg.Flow, cfg.Names, cfg.Scan, cfg.Queues, cfg.Inventory, cfg.Retention)
	}
}

func TestSensorSettings(t *testing.T) {
	cfg, err := Parse([]byte(`
flow: {max_entries: 1024, idle_timeout_tcp: 90s, idle_timeout_udp: 30s, active_timeout: 2m}
names: {max_entries: 100, max_age: 10m}
scan: {window: 30s, distinct_ports: 20, distinct_hosts: 10}
queues: {sensor_events: 128}
`))
	if err != nil {
		t.Fatal(err)
	}
	want := Flow{MaxEntries: 1024, IdleTimeoutTCP: 90 * time.Second, IdleTimeoutUDP: 30 * time.Second, ActiveTimeout: 2 * time.Minute}
	if cfg.Flow != want {
		t.Errorf("flow: got %+v", cfg.Flow)
	}
	if cfg.Names != (Names{100, 10 * time.Minute}) || cfg.Scan != (Scan{30 * time.Second, 20, 10}) || cfg.Queues.SensorEvents != 128 {
		t.Errorf("got %+v %+v %+v", cfg.Names, cfg.Scan, cfg.Queues)
	}
}

func TestGatewayHardwareAddrs(t *testing.T) {
	cfg, err := Parse([]byte(`capture: {gateway_macs: ["02:00:00:00:00:01", "02-00-00-00-00-02"]}`))
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.GatewayHardwareAddrs()
	if len(got) != 2 || got[0].String() != "02:00:00:00:00:01" || got[1].String() != "02:00:00:00:00:02" {
		t.Fatalf("got %v", got)
	}
}

func TestDefaultsAreNotShared(t *testing.T) {
	a, _ := Parse(nil)
	a.InternalNetworks[0] = "changed"
	b, _ := Parse(nil)
	if b.InternalNetworks[0] == "changed" {
		t.Fatal("defaults slice was aliased between configs")
	}
}

func TestValidConfig(t *testing.T) {
	cfg, err := Parse([]byte(`
log: {level: debug}
capture:
  interface: eth0
  gateway_macs: ["AA:BB:CC:DD:EE:01"]
internal_networks: [10.0.0.0/24, "2001:db8:1::/64"]
local_domains: [".Lan.", home.arpa]
data_dir: /tmp/lfa
dashboard: {bind: "10.0.0.2:8443"}
`))
	if err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if cfg.SlogLevel() != slog.LevelDebug {
		t.Errorf("level: got %v", cfg.SlogLevel())
	}
	if !slices.Equal(cfg.LocalDomains, []string{"lan", "home.arpa"}) {
		t.Errorf("local domains not normalized: %v", cfg.LocalDomains)
	}
	want := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}
	if !slices.Equal(cfg.InternalPrefixes(), want) {
		t.Errorf("prefixes: got %v", cfg.InternalPrefixes())
	}
}

func TestDashboardBindAddresses(t *testing.T) {
	ok := []string{"10.0.0.2:8443", "192.168.1.2:443", "172.16.5.5:8443", "[fd12:3456::1]:8443"}
	for _, b := range ok {
		if _, err := Parse([]byte("dashboard: {bind: \"" + b + "\"}")); err != nil {
			t.Errorf("%s should be accepted: %v", b, err)
		}
	}
	refused := []string{"0.0.0.0:8443", "[::]:8443", "203.0.113.5:8443", "[2001:db8::616]:8443", "127.0.0.1:8443", "10.0.0.2:0", "10.0.0.2", "localhost:8443"}
	for _, b := range refused {
		_, err := Parse([]byte("dashboard: {bind: \"" + b + "\"}"))
		if err == nil || !strings.Contains(err.Error(), "dashboard.bind") {
			t.Errorf("%s should be refused with a dashboard.bind error, got %v", b, err)
		}
	}
}

func TestDashboardHosts(t *testing.T) {
	cfg, err := Parse([]byte(`dashboard: {hosts: ["LFA.Example.com.", "pi"]}`))
	if err != nil || !slices.Equal(cfg.Dashboard.Hosts, []string{"lfa.example.com", "pi"}) {
		t.Errorf("hosts not normalized: %v, %v", cfg, err)
	}
	for _, h := range []string{"", ".", "*.example.com", "https://lfa.example.com", "lfa.example.com:8443", "192.0.2.1", "2001:db8::1",
		"1.2.3.0x4", "a..b", "-a.example", "a-.example", "lf a", "caf\u00e9.example", strings.Repeat("a", 64) + ".example"} {
		_, err := Parse([]byte("dashboard: {hosts: [\"" + h + "\"]}"))
		if err == nil || !strings.Contains(err.Error(), "dashboard.hosts") {
			t.Errorf("%q should be refused with a dashboard.hosts error, got %v", h, err)
		}
	}
	if _, err := Parse([]byte("dashboard: {hosts: [a, b, c, d, e, f, g, h, i]}")); err == nil {
		t.Error("nine names accepted")
	}
}

func TestInvalidValuesNameTheirKey(t *testing.T) {
	cases := map[string]string{
		"log: {level: verbose}":                      "log.level",
		"capture: {interface: \"eth0/1\"}":           "capture.interface",
		"capture: {interface: averyveryverylongif0}": "capture.interface",
		"capture: {gateway_macs: [not-a-mac]}":       "capture.gateway_macs[0]",
		"capture: {gateway_macs: [\"00:00:00:00:fe:80:00:00:00:00:00:00:00:00:00:00:00:00:00:01\"]}": "capture.gateway_macs[0]",
		"internal_networks: [10.0.0/8]":                                  "internal_networks[0]",
		"local_domains: [lan, \"bad_name\"]":                             "local_domains[1]",
		"data_dir: var/lib/lfa":                                          "data_dir",
		"flow: {max_entries: 10}":                                        "flow.max_entries",
		"flow: {max_entries: -1}":                                        "flow.max_entries",
		"flow: {idle_timeout_tcp: 500ms}":                                "flow.idle_timeout_tcp",
		"flow: {idle_timeout_udp: -1m}":                                  "flow.idle_timeout_udp",
		"flow: {active_timeout: 48h}":                                    "flow.active_timeout",
		"names: {max_entries: 2}":                                        "names.max_entries",
		"names: {max_age: 25h}":                                          "names.max_age",
		"scan: {window: 2h}":                                             "scan.window",
		"scan: {distinct_ports: 1}":                                      "scan.distinct_ports",
		"scan: {distinct_hosts: 1001}":                                   "scan.distinct_hosts",
		"flow: {max_entries: 262145}":                                    "flow.max_entries",
		"queues: {sensor_events: 1}":                                     "queues.sensor_events",
		"queues: {inventory_events: 1}":                                  "queues.inventory_events",
		"queues: {store_bulk: -1}":                                       "queues.store_bulk",
		"inventory: {max_devices: 8}":                                    "inventory.max_devices",
		"inventory: {learning_window: 10m}":                              "inventory.learning_window",
		"inventory: {learning_window: 2400h}":                            "inventory.learning_window",
		"inventory: {baseline_max_per_device: 9000}":                     "inventory.baseline_max_per_device",
		"retention: {metrics_days: 5000}":                                "retention.metrics_days",
		"retention: {events_days: 4000}":                                 "retention.events_days",
		"retention: {traffic_hosts_days: -1}":                            "retention.traffic_hosts_days",
		"retention: {traffic_days: 4000}":                                "retention.traffic_days",
		"traffic: {services: {films: [a.example]}}":                      "traffic.services.films",
		"traffic: {services: {video: [example]}}":                        "traffic.services.video",
		"traffic: {services: {video: [\"a b.example\"]}}":                "traffic.services.video",
		"traffic: {services: {video: [a.example], audio: [A.Example.]}}": "traffic.services.video",
		"queues: {alerts: 8}":                                            "queues.alerts",
		"dns_resolvers: [192.0.2.1, router]":                             "dns_resolvers[1]",
		"dns_resolvers: [\"fe80::1%eth0\"]":                              "dns_resolvers[0]",
	}
	for input, key := range cases {
		_, err := Parse([]byte(input))
		if err == nil {
			t.Errorf("%q: expected an error", input)
			continue
		}
		if !strings.Contains(err.Error(), key+":") {
			t.Errorf("%q: error should name %s, got: %v", input, key, err)
		}
	}
}

func TestAllErrorsReportedTogether(t *testing.T) {
	_, err := Parse([]byte("log: {level: loud}\ndata_dir: relative\ninternal_networks: [nope]\n"))
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, key := range []string{"log.level", "data_dir", "internal_networks[0]"} {
		if !strings.Contains(err.Error(), key) {
			t.Errorf("missing %s in: %v", key, err)
		}
	}
}

func TestDurationsMustBeStrings(t *testing.T) {
	// A bare number is ambiguous (seconds? nanoseconds?), so it is refused.
	if _, err := Parse([]byte("flow: {active_timeout: 300}\n")); err == nil {
		t.Fatal("an integer duration should be rejected")
	}
}

func TestUnknownKeyRejected(t *testing.T) {
	_, err := Parse([]byte("log:\n  level: info\nlogg:\n  level: debug\n"))
	if err == nil || !strings.Contains(err.Error(), "logg") || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("unknown key should be rejected with its name and line, got %v", err)
	}
}

func TestMultipleDocumentsRejected(t *testing.T) {
	_, err := Parse([]byte("log: {level: info}\n---\nlog: {level: debug}\n"))
	if err == nil || !strings.Contains(err.Error(), "more than one YAML document") {
		t.Fatalf("expected multiple-document error, got %v", err)
	}
}

func TestLoadNamesTheFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.yaml")
	if _, err := Load(missing); err == nil || !strings.Contains(err.Error(), missing) {
		t.Fatalf("missing file error should name the path, got %v", err)
	}

	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("log: {level: loud}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bad); err == nil || !strings.Contains(err.Error(), bad) || !strings.Contains(err.Error(), "log.level") {
		t.Fatalf("invalid file error should name path and key, got %v", err)
	}
}

// TestTrafficSettings: the switch, and names cleaned like local domains;
// an empty map means no names.
func TestTrafficSettings(t *testing.T) {
	cfg, err := Parse([]byte("traffic: {enabled: false, services: {audio: [\" Radio.Example. \"], call: []}}"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Traffic.On() || !reflect.DeepEqual(cfg.Traffic.Services, map[string][]string{"audio": {"radio.example"}, "call": {}}) {
		t.Errorf("%v %v", cfg.Traffic.On(), cfg.Traffic.Services)
	}
	if cfg, err = Parse([]byte("traffic: {services: {}}")); err != nil || len(cfg.Traffic.Services) != 0 {
		t.Errorf("an empty map: %v %v", cfg.Traffic.Services, err)
	}
	var many strings.Builder
	many.WriteString("traffic: {services: {video: [")
	for i := range maxServices + 1 {
		fmt.Fprintf(&many, "h%d.example,", i)
	}
	many.WriteString("]}}")
	if _, err := Parse([]byte(many.String())); err == nil || !strings.Contains(err.Error(), "traffic.services:") {
		t.Errorf("too many names: %v", err)
	}
}

// TestDefaultServices: the shipped names pass the checks an owner's do, and
// none lies below another, where the shorter name would be enough or the
// two could disagree.
func TestDefaultServices(t *testing.T) {
	validateTraffic(Traffic{Services: DefaultServices}, func(key, format string, args ...any) {
		t.Errorf("%s: %s", key, fmt.Sprintf(format, args...))
	})
	kinds := map[string]string{}
	for kind, names := range DefaultServices {
		for _, n := range names {
			if n != strings.ToLower(strings.Trim(n, ". ")) {
				t.Errorf("%q is not in the form it is matched in", n)
			}
			kinds[n] = kind
		}
	}
	for n, kind := range kinds {
		for _, parent, ok := strings.Cut(n, "."); ok; _, parent, ok = strings.Cut(parent, ".") {
			if k := kinds[parent]; k != "" {
				t.Errorf("%s (%s) lies below %s (%s)", n, kind, parent, k)
			}
		}
	}
	// Domains that serve more than one kind, found while choosing these.
	for _, n := range []string{"akamaized.net", "aiv-cdn.net", "apple.com", "dssott.com", "gvt1.com", "itunes.apple.com",
		"scdn.co", "sndcdn.com", "spotifycdn.com", "twimg.com", "vimeocdn.com", "xboxlive.com", "zoom.us"} {
		if k := kinds[n]; k != "" {
			t.Errorf("%s serves more than %s", n, k)
		}
	}
}
