// Package config loads and validates the LFA configuration file (SPEC section 14).
//
// Sections are added as milestones need them. Unknown keys are rejected, so a
// typo stops the daemon instead of being silently ignored. Secrets never live
// here: they come from the environment (/etc/lfa/secrets.env via systemd).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// DefaultPath is where the daemon looks for its configuration file.
const DefaultPath = "/etc/lfa/config.yaml"

// Defaults applied when a key is absent or empty.
var (
	DefaultLogLevel         = "info"
	DefaultInternalNetworks = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"}
	DefaultLocalDomains     = []string{"local", "lan", "home.arpa", "internal"}
	DefaultDataDir          = "/var/lib/lfa"

	DefaultFlow = Flow{
		MaxEntries:     65536,
		IdleTimeoutTCP: 5 * time.Minute,
		IdleTimeoutUDP: time.Minute,
		ActiveTimeout:  5 * time.Minute,
	}
	DefaultNames     = Names{MaxEntries: 8192, MaxAge: 30 * time.Minute}
	DefaultScan      = Scan{Window: time.Minute, DistinctPorts: 100, DistinctHosts: 100}
	DefaultQueues    = Queues{SensorEvents: 4096, InventoryEvents: 4096, StorePriority: 256, StoreBulk: 256, Alerts: 1024}
	DefaultInventory = Inventory{MaxDevices: 1024, LearningWindow: 7 * 24 * time.Hour, BaselineMaxPerDevice: 1024}
	DefaultRetention = Retention{MetricsDays: 180, EventsDays: 30, TrafficHostsDays: 30, TrafficDays: 180}
)

// Config is the parsed contents of config.yaml.
type Config struct {
	Log              Log       `yaml:"log"`
	Capture          Capture   `yaml:"capture"`
	InternalNetworks []string  `yaml:"internal_networks"`
	LocalDomains     []string  `yaml:"local_domains"`
	DNSResolvers     []string  `yaml:"dns_resolvers"`
	DataDir          string    `yaml:"data_dir"`
	Dashboard        Dashboard `yaml:"dashboard"`
	Flow             Flow      `yaml:"flow"`
	Names            Names     `yaml:"names"`
	Scan             Scan      `yaml:"scan"`
	Queues           Queues    `yaml:"queues"`
	Inventory        Inventory `yaml:"inventory"`
	Retention        Retention `yaml:"retention"`
	Traffic          Traffic   `yaml:"traffic"`
	// Connectors is the connector registry (SPEC section 9). Absent means
	// every connector LFA implements, with its defaults; an empty list
	// means none.
	Connectors []Connector `yaml:"connectors"`
	// LLM configures Tier 2 (SPEC section 10). Absent: Tier 2 is off.
	LLM LLM `yaml:"llm"`
	// Alerts configures the dispatcher's dedupe and digest (SPEC section 11).
	Alerts Alerts `yaml:"alerts"`
	// Notifiers are the notification channels. None: alerts are stored and
	// logged only.
	Notifiers []Notifier `yaml:"notifiers"`
}

// Log configures the slog JSON logger.
type Log struct {
	Level string `yaml:"level"` // debug | info | warn | error
}

// Capture configures the capture interface (SPEC sections 6 and 15).
type Capture struct {
	// Interface wired to the switch mirror port. Empty means capture is not
	// configured yet, and the daemon must not capture.
	Interface string `yaml:"interface"`
	// GatewayMACs are the router's MAC addresses. Optional: learned otherwise.
	GatewayMACs []string `yaml:"gateway_macs"`
}

// Flow configures the sensor's flow table (SPEC section 6). Durations are
// YAML strings such as "90s" or "5m".
type Flow struct {
	// MaxEntries bounds the table; the least recently used flow is evicted
	// (and counted) to make room.
	MaxEntries int `yaml:"max_entries"`
	// IdleTimeoutTCP and IdleTimeoutUDP end a flow that has seen no packet
	// for that long. UDP's also applies to flows of other protocols.
	IdleTimeoutTCP time.Duration `yaml:"idle_timeout_tcp"`
	IdleTimeoutUDP time.Duration `yaml:"idle_timeout_udp"`
	// ActiveTimeout makes a long flow report a flow_end with end_reason
	// active_timeout, reset its counters, and continue.
	ActiveTimeout time.Duration `yaml:"active_timeout"`
}

// Names configures the sensor's IP-to-name map built from DNS answers.
type Names struct {
	MaxEntries int           `yaml:"max_entries"`
	MaxAge     time.Duration `yaml:"max_age"` // an entry lives this long after its last answer
}

// Scan configures scan_suspected: an initiator that starts flows to at least
// DistinctPorts ports or DistinctHosts hosts within Window.
type Scan struct {
	Window        time.Duration `yaml:"window"`
	DistinctPorts int           `yaml:"distinct_ports"`
	DistinctHosts int           `yaml:"distinct_hosts"`
}

// Queues sizes the bounded channels between pipeline stages (invariant I8).
type Queues struct {
	// SensorEvents is the sensor's output queue. When it is full, live
	// capture drops events and counts them.
	SensorEvents int `yaml:"sensor_events"`
	// InventoryEvents is the inventory's output queue (to Tier 1); dropping
	// and counting when full, like the sensor's.
	InventoryEvents int `yaml:"inventory_events"`
	// StorePriority and StoreBulk are the store writer's two channels (SPEC
	// section 12). Priority producers wait when it is full; bulk writes are
	// dropped and counted.
	StorePriority int `yaml:"store_priority"`
	StoreBulk     int `yaml:"store_bulk"`
	// Alerts is the dispatcher's input: how many distinct alert keys
	// (device, rule, destination) it holds. A repeated key adds to its
	// count; a new key that does not fit is counted as lost (SPEC section 11).
	Alerts int `yaml:"alerts"`
}

// Inventory configures the device inventory (SPEC section 7).
type Inventory struct {
	// MaxDevices bounds the devices tracked; beyond it a new MAC is
	// reported (new_device) but not kept.
	MaxDevices int `yaml:"max_devices"`
	// LearningWindow runs from a device's first_seen, in event time.
	LearningWindow time.Duration `yaml:"learning_window"`
	// BaselineMaxPerDevice bounds a device's (destination, port, proto) set.
	BaselineMaxPerDevice int `yaml:"baseline_max_per_device"`
}

// Retention configures how long stored rows are kept (SPEC section 12).
type Retention struct {
	MetricsDays int `yaml:"metrics_days"` // metrics_rollup
	EventsDays  int `yaml:"events_days"`  // events and their verdicts
	// TrafficHostsDays and TrafficDays keep the traffic history (SPEC
	// section 12): per remote host and hour, and per device and 5 minutes.
	TrafficHostsDays int `yaml:"traffic_hosts_days"`
	TrafficDays      int `yaml:"traffic_days"`
}

// Dashboard configures the HTTPS dashboard (SPEC section 13).
type Dashboard struct {
	// Bind is host:port on the management interface. Empty disables the dashboard.
	Bind string `yaml:"bind"`
	// Hosts are names the dashboard may be opened by, beside the bind
	// address. Requests for any other name are refused.
	Hosts []string `yaml:"hosts"`
	// TLSCert and TLSKey name a certificate and key in PEM. Empty: a
	// self-signed one is made in data_dir/tls (SPEC section 13).
	TLSCert string `yaml:"tls_cert"`
	TLSKey  string `yaml:"tls_key"`
	// SessionIdle ends a session unused for this long; SessionMax ends any
	// session this long after sign-in.
	SessionIdle time.Duration `yaml:"session_idle"`
	SessionMax  time.Duration `yaml:"session_max"`
}

// DefaultDashboard holds the dashboard's defaults.
var DefaultDashboard = Dashboard{SessionIdle: 30 * time.Minute, SessionMax: 12 * time.Hour}

const maxDashboardHosts = 8

// isHostName reports whether h is a lower-case DNS host name. A name whose
// last label is a number is refused: browsers read it as an IPv4 address.
func isHostName(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' ||
			strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	last := labels[len(labels)-1]
	return strings.Trim(last, "0123456789") != "" && !strings.HasPrefix(last, "0x")
}

var logLevels = map[string]slog.Level{
	"debug": slog.LevelDebug,
	"info":  slog.LevelInfo,
	"warn":  slog.LevelWarn,
	"error": slog.LevelError,
}

// Load reads, decodes, applies defaults to, and validates the file at path.
// The returned error names the file and every problem found.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes YAML strictly, applies defaults, and validates the result.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("more than one YAML document; expected exactly one")
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaults() {
	if c.Log.Level == "" {
		c.Log.Level = DefaultLogLevel
	}
	if len(c.InternalNetworks) == 0 {
		c.InternalNetworks = append([]string(nil), DefaultInternalNetworks...)
	}
	if len(c.LocalDomains) == 0 {
		c.LocalDomains = append([]string(nil), DefaultLocalDomains...)
	}
	for i, d := range c.LocalDomains {
		c.LocalDomains[i] = strings.Trim(strings.ToLower(strings.TrimSpace(d)), ".")
	}
	if c.DataDir == "" {
		c.DataDir = DefaultDataDir
	}
	setDefault(&c.Flow.MaxEntries, DefaultFlow.MaxEntries)
	setDefault(&c.Flow.IdleTimeoutTCP, DefaultFlow.IdleTimeoutTCP)
	setDefault(&c.Flow.IdleTimeoutUDP, DefaultFlow.IdleTimeoutUDP)
	setDefault(&c.Flow.ActiveTimeout, DefaultFlow.ActiveTimeout)
	setDefault(&c.Names.MaxEntries, DefaultNames.MaxEntries)
	setDefault(&c.Names.MaxAge, DefaultNames.MaxAge)
	setDefault(&c.Scan.Window, DefaultScan.Window)
	setDefault(&c.Scan.DistinctPorts, DefaultScan.DistinctPorts)
	setDefault(&c.Scan.DistinctHosts, DefaultScan.DistinctHosts)
	setDefault(&c.Queues.SensorEvents, DefaultQueues.SensorEvents)
	setDefault(&c.Queues.InventoryEvents, DefaultQueues.InventoryEvents)
	setDefault(&c.Queues.StorePriority, DefaultQueues.StorePriority)
	setDefault(&c.Queues.StoreBulk, DefaultQueues.StoreBulk)
	setDefault(&c.Queues.Alerts, DefaultQueues.Alerts)
	setDefault(&c.Inventory.MaxDevices, DefaultInventory.MaxDevices)
	setDefault(&c.Inventory.LearningWindow, DefaultInventory.LearningWindow)
	setDefault(&c.Inventory.BaselineMaxPerDevice, DefaultInventory.BaselineMaxPerDevice)
	setDefault(&c.Retention.MetricsDays, DefaultRetention.MetricsDays)
	setDefault(&c.Retention.EventsDays, DefaultRetention.EventsDays)
	setDefault(&c.Retention.TrafficHostsDays, DefaultRetention.TrafficHostsDays)
	setDefault(&c.Retention.TrafficDays, DefaultRetention.TrafficDays)
	c.Traffic.applyDefaults()
	if c.Connectors == nil {
		c.Connectors = DefaultConnectors()
	}
	for i := range c.Connectors {
		c.Connectors[i] = c.Connectors[i].withDefaults()
	}
	c.LLM.applyDefaults()
	c.Alerts.applyDefaults()
	setDefault(&c.Dashboard.SessionIdle, DefaultDashboard.SessionIdle)
	setDefault(&c.Dashboard.SessionMax, DefaultDashboard.SessionMax)
	for i := range c.Notifiers {
		c.Notifiers[i].applyDefaults()
	}
}

// setDefault replaces a zero value (absent key) with def.
func setDefault[T int | time.Duration](v *T, def T) {
	if *v == 0 {
		*v = def
	}
}

// Validate reports every invalid value at once, each prefixed with its key.
func (c *Config) Validate() error {
	var errs []error
	bad := func(key, format string, args ...any) {
		errs = append(errs, fmt.Errorf("%s: %s", key, fmt.Sprintf(format, args...)))
	}

	if _, ok := logLevels[c.Log.Level]; !ok {
		bad("log.level", "%q is not one of debug, info, warn, error", c.Log.Level)
	}

	if name := c.Capture.Interface; name != "" && !validInterfaceName(name) {
		bad("capture.interface", "%q is not a valid interface name (1 to 15 characters, no '/' or spaces)", name)
	}
	for i, m := range c.Capture.GatewayMACs {
		if hw, err := net.ParseMAC(m); err != nil || len(hw) != 6 {
			bad(fmt.Sprintf("capture.gateway_macs[%d]", i), "%q is not a MAC address like aa:bb:cc:dd:ee:ff", m)
		}
	}

	for i, n := range c.InternalNetworks {
		if _, err := netip.ParsePrefix(n); err != nil {
			bad(fmt.Sprintf("internal_networks[%d]", i), "%q is not a CIDR prefix like 192.168.0.0/16", n)
		}
	}

	for i, d := range c.LocalDomains {
		if !validDomain(d) {
			bad(fmt.Sprintf("local_domains[%d]", i), "%q is not a domain name like lan or home.arpa", d)
		}
	}

	for i, r := range c.DNSResolvers {
		if a, err := netip.ParseAddr(r); err != nil || a.Zone() != "" {
			bad(fmt.Sprintf("dns_resolvers[%d]", i), "%q is not an IP address like 192.0.2.53", r)
		}
	}
	if len(c.DNSResolvers) > 64 {
		bad("dns_resolvers", "at most 64 resolvers")
	}

	if !filepath.IsAbs(c.DataDir) {
		bad("data_dir", "%q must be an absolute path", c.DataDir)
	}

	if b := c.Dashboard.Bind; b != "" {
		ap, err := netip.ParseAddrPort(b)
		switch {
		case err != nil:
			bad("dashboard.bind", "%q is not an address and port like 10.0.0.2:8443 or [fd00::2]:8443", b)
		case ap.Port() == 0:
			bad("dashboard.bind", "%q needs a non-zero port", b)
		case !ap.Addr().Unmap().IsPrivate():
			bad("dashboard.bind", "%q must be an RFC 1918 or IPv6 ULA address; LFA refuses public and unspecified addresses (SPEC section 13)", b)
		}
	}

	if len(c.Dashboard.Hosts) > maxDashboardHosts {
		bad("dashboard.hosts", "at most %d names", maxDashboardHosts)
	}
	for i, h := range c.Dashboard.Hosts {
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		if !isHostName(h) {
			bad("dashboard.hosts", "%q is not a host name like lfa.example.com, without a scheme, port or wildcard", c.Dashboard.Hosts[i])
		}
		c.Dashboard.Hosts[i] = h
	}

	if (c.Dashboard.TLSCert == "") != (c.Dashboard.TLSKey == "") {
		bad("dashboard.tls_cert", "tls_cert and tls_key go together")
	}
	for k, p := range map[string]string{"dashboard.tls_cert": c.Dashboard.TLSCert, "dashboard.tls_key": c.Dashboard.TLSKey} {
		if p != "" && !filepath.IsAbs(p) {
			bad(k, "%q must be an absolute path", p)
		}
	}

	intRange := func(key string, v, lo, hi int) {
		if v < lo || v > hi {
			bad(key, "%d is out of range [%d, %d]", v, lo, hi)
		}
	}
	durRange := func(key string, v, lo, hi time.Duration) {
		if v < lo || v > hi {
			bad(key, "%s is out of range [%s, %s]", v, lo, hi)
		}
	}
	durRange("dashboard.session_idle", c.Dashboard.SessionIdle, time.Minute, 24*time.Hour)
	durRange("dashboard.session_max", c.Dashboard.SessionMax, time.Minute, 30*24*time.Hour)
	if c.Dashboard.SessionIdle > c.Dashboard.SessionMax {
		bad("dashboard.session_idle", "%s is longer than session_max %s", c.Dashboard.SessionIdle, c.Dashboard.SessionMax)
	}
	// Upper bounds keep the worst case inside the unit's MemoryMax=400M:
	// about 400 bytes per flow, and per scan source up to both thresholds
	// of ports and hosts (DECISIONS.md D-019, D-024).
	intRange("flow.max_entries", c.Flow.MaxEntries, 64, 1<<18)
	durRange("flow.idle_timeout_tcp", c.Flow.IdleTimeoutTCP, time.Second, 24*time.Hour)
	durRange("flow.idle_timeout_udp", c.Flow.IdleTimeoutUDP, time.Second, 24*time.Hour)
	durRange("flow.active_timeout", c.Flow.ActiveTimeout, 10*time.Second, 24*time.Hour)
	intRange("names.max_entries", c.Names.MaxEntries, 16, 1<<20)
	durRange("names.max_age", c.Names.MaxAge, time.Second, 24*time.Hour)
	durRange("scan.window", c.Scan.Window, time.Second, time.Hour)
	intRange("scan.distinct_ports", c.Scan.DistinctPorts, 2, 1000)
	intRange("scan.distinct_hosts", c.Scan.DistinctHosts, 2, 1000)
	intRange("queues.sensor_events", c.Queues.SensorEvents, 16, 1<<20)
	intRange("queues.inventory_events", c.Queues.InventoryEvents, 16, 1<<20)
	intRange("queues.store_priority", c.Queues.StorePriority, 1, 1<<16)
	intRange("queues.store_bulk", c.Queues.StoreBulk, 1, 1<<16)
	intRange("queues.alerts", c.Queues.Alerts, 16, 1<<16)
	intRange("inventory.max_devices", c.Inventory.MaxDevices, 16, 1<<16)
	durRange("inventory.learning_window", c.Inventory.LearningWindow, time.Hour, 90*24*time.Hour)
	intRange("inventory.baseline_max_per_device", c.Inventory.BaselineMaxPerDevice, 16, 1<<13)
	intRange("retention.metrics_days", c.Retention.MetricsDays, 1, 3650)
	intRange("retention.events_days", c.Retention.EventsDays, 1, 3650)
	intRange("retention.traffic_hosts_days", c.Retention.TrafficHostsDays, 1, 3650)
	intRange("retention.traffic_days", c.Retention.TrafficDays, 1, 3650)
	validateTraffic(c.Traffic, bad)
	validateConnectors(c.Connectors, bad)
	validateLLM(c.LLM, bad)
	validateAlerts(c.Alerts, c.Notifiers, bad)

	return errors.Join(errs...)
}

// SlogLevel returns the configured log level. Call it only on a validated Config.
func (c *Config) SlogLevel() slog.Level {
	return logLevels[c.Log.Level]
}

// GatewayHardwareAddrs returns the parsed gateway MACs. Call it only on a validated Config.
func (c *Config) GatewayHardwareAddrs() []net.HardwareAddr {
	out := make([]net.HardwareAddr, 0, len(c.Capture.GatewayMACs))
	for _, m := range c.Capture.GatewayMACs {
		if hw, err := net.ParseMAC(m); err == nil {
			out = append(out, hw)
		}
	}
	return out
}

// DNSResolverAddrs returns the parsed DNS resolvers. Call it only on a validated Config.
func (c *Config) DNSResolverAddrs() []netip.Addr {
	out := make([]netip.Addr, 0, len(c.DNSResolvers))
	for _, r := range c.DNSResolvers {
		if a, err := netip.ParseAddr(r); err == nil {
			out = append(out, a.Unmap())
		}
	}
	return out
}

// InternalPrefixes returns the parsed internal networks. Call it only on a validated Config.
func (c *Config) InternalPrefixes() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(c.InternalNetworks))
	for _, n := range c.InternalNetworks {
		if p, err := netip.ParsePrefix(n); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}

func validInterfaceName(name string) bool {
	if len(name) == 0 || len(name) > 15 || name == "." || name == ".." {
		return false
	}
	return !strings.ContainsAny(name, "/ \t\n\r:")
}

func validDomain(d string) bool {
	if d == "" || len(d) > 253 {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
