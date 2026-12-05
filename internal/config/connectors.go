package config

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Connector kinds (SPEC section 9).
const (
	KindFeed   = "feed"
	KindLookup = "lookup"
)

// Connector is one entry of the connector registry: a source and kind.
// Nothing outside the registry is reachable (invariant I4).
type Connector struct {
	ID               string        `yaml:"id"`
	Kind             string        `yaml:"kind"`     // feed | lookup
	Hosts            []string      `yaml:"hosts"`    // the only hosts it may reach
	Schedule         time.Duration `yaml:"schedule"` // feeds: how often to sync
	Auth             Auth          `yaml:"auth"`
	MaxResponseBytes ByteSize      `yaml:"max_response_bytes"`
	Timeout          time.Duration `yaml:"timeout"`   // per request
	Quota            Quota         `yaml:"quota"`     // lookups
	CacheTTL         time.Duration `yaml:"cache_ttl"` // lookups

	set map[string]bool // keys given in the file, for defaults
}

// Auth says how a connector authenticates: not at all ("none"), or with
// a request header whose value is the environment variable Secret (from
// /etc/lfa/secrets.env). Optional auth sends the header only when the
// secret is set (NVD works without a key, at a lower rate).
type Auth struct {
	None     bool
	Header   string
	Secret   string
	Optional bool
}

// UnmarshalYAML takes "none" or {header, secret, optional}.
func (a *Auth) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Value != "none" {
			return fmt.Errorf("line %d: auth is none or {header, secret}", n.Line)
		}
		*a = Auth{None: true}
		return nil
	case yaml.MappingNode:
		*a = Auth{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if v.Kind != yaml.ScalarNode {
				return fmt.Errorf("line %d: auth.%s must be a scalar", v.Line, k.Value)
			}
			switch k.Value {
			case "header":
				a.Header = v.Value
			case "secret":
				a.Secret = v.Value
			case "optional":
				b, err := strconv.ParseBool(v.Value)
				if err != nil {
					return fmt.Errorf("line %d: auth.optional must be true or false", v.Line)
				}
				a.Optional = b
			default:
				return fmt.Errorf("line %d: unknown key auth.%s", k.Line, k.Value)
			}
		}
		return nil
	}
	return fmt.Errorf("line %d: auth is none or {header, secret}", n.Line)
}

// Quota bounds a lookup connector's calls: PerDay per UTC day, and, when
// set, PerWindow within any Window (NVD's 5 requests per 30 s).
type Quota struct {
	PerDay    int           `yaml:"per_day"`
	PerWindow int           `yaml:"per_window"`
	Window    time.Duration `yaml:"window"`
}

// ByteSize is a size such as "2MB" (10^6 bytes), "512KiB" (2^10), or a
// plain number of bytes.
type ByteSize int64

var sizeUnits = map[string]int64{"": 1, "B": 1, "KB": 1e3, "MB": 1e6, "GB": 1e9, "KIB": 1 << 10, "MIB": 1 << 20, "GIB": 1 << 30}

// UnmarshalYAML parses a size.
func (b *ByteSize) UnmarshalYAML(n *yaml.Node) error {
	v, err := ParseByteSize(n.Value)
	if n.Kind != yaml.ScalarNode || err != nil {
		return fmt.Errorf("line %d: %q is not a size like 2MB", n.Line, n.Value)
	}
	*b = v
	return nil
}

// ParseByteSize parses "2MB", "512KiB", "1000".
func ParseByteSize(s string) (ByteSize, error) {
	s = strings.TrimSpace(s)
	i := strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' })
	num, unit := s, ""
	if i >= 0 {
		num, unit = s[:i], strings.ToUpper(strings.TrimSpace(s[i:]))
	}
	mult, ok := sizeUnits[unit]
	n, err := strconv.ParseInt(num, 10, 64)
	if !ok || err != nil || n < 0 || n > (1<<40)/mult {
		return 0, errors.New("bad size")
	}
	return ByteSize(n * mult), nil
}

// DefaultMaxResponseBytes caps a connector's responses when its entry sets
// no max_response_bytes (SPEC section 9).
const DefaultMaxResponseBytes ByteSize = 2e6

// connectorDefaults is every connector LFA implements, with the defaults
// an entry naming it starts from. When config.yaml has no connectors key,
// the registry is all of them (SPEC section 2, A8); connectors whose
// secret is not set stay off, with a health warning.
var connectorDefaults = []Connector{
	{ID: "threatfox", Kind: KindFeed, Hosts: []string{"threatfox-api.abuse.ch"}, Schedule: time.Hour,
		Auth: Auth{Header: "Auth-Key", Secret: "ABUSECH_AUTH_KEY"}, MaxResponseBytes: 32e6, Timeout: 2 * time.Minute},
	{ID: "urlhaus", Kind: KindFeed, Hosts: []string{"urlhaus-api.abuse.ch"}, Schedule: time.Hour,
		Auth: Auth{Header: "Auth-Key", Secret: "ABUSECH_AUTH_KEY"}, MaxResponseBytes: 8e6, Timeout: time.Minute},
	{ID: "feodo", Kind: KindFeed, Hosts: []string{"feodotracker.abuse.ch"}, Schedule: time.Hour,
		Auth: Auth{None: true}, MaxResponseBytes: 2e6, Timeout: time.Minute},
	{ID: "abuseipdb_blacklist", Kind: KindFeed, Hosts: []string{"api.abuseipdb.com"}, Schedule: 24 * time.Hour,
		Auth: Auth{Header: "Key", Secret: "ABUSEIPDB_KEY"}, MaxResponseBytes: 4e6, Timeout: time.Minute},
	{ID: "cisa_kev", Kind: KindFeed, Hosts: []string{"www.cisa.gov"}, Schedule: 24 * time.Hour,
		Auth: Auth{None: true}, MaxResponseBytes: 10e6, Timeout: time.Minute},
	{ID: "ieee_oui", Kind: KindFeed, Hosts: []string{"standards-oui.ieee.org"}, Schedule: 7 * 24 * time.Hour,
		Auth: Auth{None: true}, MaxResponseBytes: 16e6, Timeout: 2 * time.Minute},
	// GitHub redirects release files to its second host.
	{ID: "ip_location_db", Kind: KindFeed, Hosts: []string{"github.com", "release-assets.githubusercontent.com"}, Schedule: 7 * 24 * time.Hour,
		Auth: Auth{None: true}, MaxResponseBytes: 32e6, Timeout: 5 * time.Minute},
	{ID: "abuseipdb", Kind: KindLookup, Hosts: []string{"api.abuseipdb.com"},
		Auth: Auth{Header: "Key", Secret: "ABUSEIPDB_KEY"}, MaxResponseBytes: 1e6, Timeout: 15 * time.Second,
		Quota: Quota{PerDay: 900}, CacheTTL: 24 * time.Hour},
	{ID: "abusech", Kind: KindLookup, Hosts: []string{"threatfox-api.abuse.ch", "mb-api.abuse.ch"},
		Auth: Auth{Header: "Auth-Key", Secret: "ABUSECH_AUTH_KEY"}, MaxResponseBytes: 2e6, Timeout: 15 * time.Second,
		Quota: Quota{PerDay: 1000}, CacheTTL: 24 * time.Hour},
	{ID: "nvd", Kind: KindLookup, Hosts: []string{"services.nvd.nist.gov"},
		Auth: Auth{Header: "apiKey", Secret: "NVD_API_KEY", Optional: true}, MaxResponseBytes: 2e6, Timeout: 15 * time.Second,
		Quota: Quota{PerDay: 2000, PerWindow: 5, Window: 30 * time.Second}, CacheTTL: 7 * 24 * time.Hour},
}

// ConnectorIDs returns the IDs of the connectors LFA implements.
func ConnectorIDs() []string {
	out := make([]string, len(connectorDefaults))
	for i, c := range connectorDefaults {
		out[i] = c.ID
	}
	return out
}

// DefaultConnectors returns the registry used when config.yaml has no
// connectors key.
func DefaultConnectors() []Connector {
	out := make([]Connector, len(connectorDefaults))
	for i, c := range connectorDefaults {
		out[i] = c
		out[i].Hosts = slices.Clone(c.Hosts)
	}
	return out
}

func connectorDefault(id string) (Connector, bool) {
	for _, c := range connectorDefaults {
		if c.ID == id {
			c.Hosts = slices.Clone(c.Hosts)
			return c, true
		}
	}
	return Connector{}, false
}

// UnmarshalYAML decodes an entry strictly and records which keys it set,
// so the rest come from that connector's defaults.
func (c *Connector) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: a connector is a mapping", n.Line)
	}
	type plain Connector
	var p plain
	set := map[string]bool{}
	known := map[string]bool{"id": true, "kind": true, "hosts": true, "schedule": true, "auth": true,
		"max_response_bytes": true, "timeout": true, "quota": true, "cache_ttl": true}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if !known[k.Value] {
			return fmt.Errorf("line %d: unknown connector key %q", k.Line, k.Value)
		}
		if set[k.Value] {
			return fmt.Errorf("line %d: connector key %q given twice", k.Line, k.Value)
		}
		set[k.Value] = true
		if k.Value == "quota" {
			if err := checkKeys(n.Content[i+1], "quota", "per_day", "per_window", "window"); err != nil {
				return err
			}
		}
	}
	if err := n.Decode(&p); err != nil {
		return err
	}
	*c = Connector(p)
	c.set = set
	return nil
}

func checkKeys(n *yaml.Node, what string, keys ...string) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: %s is a mapping", n.Line, what)
	}
	for i := 0; i < len(n.Content); i += 2 {
		if !slices.Contains(keys, n.Content[i].Value) {
			return fmt.Errorf("line %d: unknown key %s.%s", n.Content[i].Line, what, n.Content[i].Value)
		}
	}
	return nil
}

// withDefaults fills the keys an entry did not set from its connector's
// defaults, then the generic ones.
func (c Connector) withDefaults() Connector {
	d, ok := connectorDefault(c.ID)
	if ok && c.set != nil {
		if !c.set["kind"] {
			c.Kind = d.Kind
		}
		if !c.set["hosts"] {
			c.Hosts = d.Hosts
		}
		if !c.set["schedule"] {
			c.Schedule = d.Schedule
		}
		if !c.set["auth"] {
			c.Auth = d.Auth
		}
		if !c.set["max_response_bytes"] {
			c.MaxResponseBytes = d.MaxResponseBytes
		}
		if !c.set["timeout"] {
			c.Timeout = d.Timeout
		}
		if !c.set["quota"] {
			c.Quota = d.Quota
		}
		if !c.set["cache_ttl"] {
			c.CacheTTL = d.CacheTTL
		}
	}
	for i, h := range c.Hosts {
		c.Hosts[i] = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	}
	if c.MaxResponseBytes == 0 {
		c.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if c.Timeout == 0 {
		c.Timeout = time.Minute
		if c.Kind == KindLookup {
			c.Timeout = 15 * time.Second
		}
	}
	if c.Kind == KindLookup && c.CacheTTL == 0 {
		c.CacheTTL = 24 * time.Hour
	}
	return c
}

var (
	envName    = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	headerName = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
)

// validateConnectors checks the registry, reporting through bad.
func validateConnectors(cs []Connector, bad func(key, format string, args ...any)) {
	seen := map[string]bool{}
	for i, c := range cs {
		key := fmt.Sprintf("connectors[%d]", i)
		d, known := connectorDefault(c.ID)
		switch {
		case c.ID == "":
			bad(key+".id", "missing")
			continue
		case !known:
			bad(key+".id", "%q is not a connector LFA implements (%s)", c.ID, strings.Join(ConnectorIDs(), ", "))
			continue
		case seen[c.ID]:
			bad(key+".id", "%q is listed twice", c.ID)
		}
		seen[c.ID] = true
		if c.Kind != d.Kind {
			bad(key+".kind", "%s is a %s connector, not %q", c.ID, d.Kind, c.Kind)
		}
		if len(c.Hosts) == 0 || len(c.Hosts) > 8 {
			bad(key+".hosts", "1 to 8 host names")
		}
		for j, h := range c.Hosts {
			if !validDomain(h) || !strings.Contains(h, ".") {
				bad(fmt.Sprintf("%s.hosts[%d]", key, j), "%q is not a host name like api.example.com", h)
			}
		}
		if c.Kind == KindFeed {
			if c.Schedule < 5*time.Minute || c.Schedule > 30*24*time.Hour {
				bad(key+".schedule", "%s is out of range [5m, 720h]", c.Schedule)
			}
			if c.Quota != (Quota{}) || c.set["cache_ttl"] {
				bad(key, "quota and cache_ttl apply to lookups only")
			}
		} else {
			if c.set["schedule"] {
				bad(key+".schedule", "applies to feeds only")
			}
			if c.Quota.PerDay < 1 || c.Quota.PerDay > 1_000_000 {
				bad(key+".quota.per_day", "%d is out of range [1, 1000000]", c.Quota.PerDay)
			}
			if (c.Quota.PerWindow == 0) != (c.Quota.Window == 0) {
				bad(key+".quota", "per_window and window go together")
			} else if c.Quota.PerWindow != 0 && (c.Quota.PerWindow < 1 || c.Quota.PerWindow > 10_000 || c.Quota.Window < time.Second || c.Quota.Window > time.Hour) {
				bad(key+".quota", "per_window must be 1 to 10000 within a window of 1s to 1h")
			}
			if c.CacheTTL < time.Minute || c.CacheTTL > 30*24*time.Hour {
				bad(key+".cache_ttl", "%s is out of range [1m, 720h]", c.CacheTTL)
			}
		}
		a := c.Auth
		switch {
		case a.None && (a.Header != "" || a.Secret != ""):
			bad(key+".auth", "none or {header, secret}, not both")
		case !a.None && (a.Header == "" || a.Secret == ""):
			bad(key+".auth", "none, or both header and secret")
		case !a.None && !headerName.MatchString(a.Header):
			bad(key+".auth.header", "%q is not an HTTP header name", a.Header)
		case !a.None && !envName.MatchString(a.Secret):
			bad(key+".auth.secret", "%q is not an environment variable name like ABUSEIPDB_KEY", a.Secret)
		}
		if c.MaxResponseBytes < 1e3 || c.MaxResponseBytes > 256e6 {
			bad(key+".max_response_bytes", "%d is out of range [1KB, 256MB]", int64(c.MaxResponseBytes))
		}
		if c.Timeout < time.Second || c.Timeout > 10*time.Minute {
			bad(key+".timeout", "%s is out of range [1s, 10m]", c.Timeout)
		}
	}
}

// ConnectorByID returns the registry entry with id.
func (c *Config) ConnectorByID(id string) (Connector, bool) {
	for _, x := range c.Connectors {
		if x.ID == id {
			return x, true
		}
	}
	return Connector{}, false
}
