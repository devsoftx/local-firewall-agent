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
)

// Config is the parsed contents of config.yaml.
type Config struct {
	Log              Log       `yaml:"log"`
	Capture          Capture   `yaml:"capture"`
	InternalNetworks []string  `yaml:"internal_networks"`
	LocalDomains     []string  `yaml:"local_domains"`
	DataDir          string    `yaml:"data_dir"`
	Dashboard        Dashboard `yaml:"dashboard"`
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

// Dashboard configures the HTTPS dashboard (SPEC section 13).
type Dashboard struct {
	// Bind is host:port on the management interface. Empty disables the dashboard.
	Bind string `yaml:"bind"`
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

	return errors.Join(errs...)
}

// SlogLevel returns the configured log level. Call it only on a validated Config.
func (c *Config) SlogLevel() slog.Level {
	return logLevels[c.Log.Level]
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
