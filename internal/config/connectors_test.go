package config

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDefaultConnectors(t *testing.T) {
	cfg, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, c := range cfg.Connectors {
		ids = append(ids, c.ID)
	}
	// SPEC section 2, A8: feeds from abuse.ch, AbuseIPDB, CISA KEV, IEEE
	// OUI and ip-location-db; lookups from AbuseIPDB, abuse.ch and NVD.
	want := []string{"threatfox", "urlhaus", "feodo", "abuseipdb_blacklist", "cisa_kev", "ieee_oui", "ip_location_db", "abuseipdb", "abusech", "nvd"}
	if !slices.Equal(ids, want) {
		t.Fatalf("default connectors = %v", ids)
	}
	kev, _ := cfg.ConnectorByID("cisa_kev")
	if kev.Kind != KindFeed || !slices.Equal(kev.Hosts, []string{"www.cisa.gov"}) || kev.Schedule != 24*time.Hour || !kev.Auth.None || kev.MaxResponseBytes != 10e6 {
		t.Errorf("cisa_kev = %+v", kev)
	}
	ip, _ := cfg.ConnectorByID("abuseipdb")
	if ip.Kind != KindLookup || ip.Auth.Header != "Key" || ip.Auth.Secret != "ABUSEIPDB_KEY" || ip.Quota.PerDay != 900 || ip.CacheTTL != 24*time.Hour {
		t.Errorf("abuseipdb = %+v", ip)
	}
	// The defaults are copies: editing one config does not change another.
	cfg.Connectors[0].Hosts[0] = "changed.example"
	if DefaultConnectors()[0].Hosts[0] == "changed.example" {
		t.Error("the defaults are shared")
	}
}

func TestExampleConfigListsTheDefaultConnectors(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "deploy", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	def, _ := Parse(nil)
	for i := range def.Connectors {
		def.Connectors[i].set = nil
	}
	for i := range cfg.Connectors {
		cfg.Connectors[i].set = nil
	}
	if !reflect.DeepEqual(cfg.Connectors, def.Connectors) {
		t.Errorf("the example's connectors differ from the defaults:\n%+v\n%+v", cfg.Connectors, def.Connectors)
	}
}

func TestConnectorEntriesStartFromTheirDefaults(t *testing.T) {
	cfg, err := Parse([]byte(`
connectors:
  - id: cisa_kev
  - id: abuseipdb
    quota: { per_day: 100 }
    cache_ttl: 12h
  - id: nvd
    auth: { header: apiKey, secret: NVD_API_KEY }
    quota: { per_day: 5000, per_window: 50, window: 30s }
  - id: feodo
    hosts: [FeodoTracker.abuse.ch.]
    schedule: 6h
    max_response_bytes: 512KiB
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Connectors) != 4 {
		t.Fatalf("an explicit list replaces the defaults: %d connectors", len(cfg.Connectors))
	}
	kev, _ := cfg.ConnectorByID("cisa_kev")
	if kev.Kind != KindFeed || kev.Hosts[0] != "www.cisa.gov" || kev.Schedule != 24*time.Hour {
		t.Errorf("cisa_kev = %+v", kev)
	}
	ip, _ := cfg.ConnectorByID("abuseipdb")
	if ip.Quota.PerDay != 100 || ip.CacheTTL != 12*time.Hour || ip.Auth.Secret != "ABUSEIPDB_KEY" {
		t.Errorf("abuseipdb = %+v", ip)
	}
	nvd, _ := cfg.ConnectorByID("nvd")
	if nvd.Auth.Optional || nvd.Quota.PerWindow != 50 {
		t.Errorf("nvd = %+v", nvd)
	}
	f, _ := cfg.ConnectorByID("feodo")
	if f.Hosts[0] != "feodotracker.abuse.ch" || f.Schedule != 6*time.Hour || f.MaxResponseBytes != 512<<10 || f.Timeout != time.Minute {
		t.Errorf("feodo = %+v", f)
	}
	none, err := Parse([]byte("connectors: []\n"))
	if err != nil || len(none.Connectors) != 0 {
		t.Errorf("an empty list means no connectors: %v, %v", none.Connectors, err)
	}
}

func TestInvalidConnectors(t *testing.T) {
	for input, want := range map[string]string{
		"connectors: [{id: virustotal}]":                                         "connectors[0].id",
		"connectors: [{kind: feed}]":                                             "connectors[0].id: missing",
		"connectors: [{id: feodo}, {id: feodo}]":                                 "listed twice",
		"connectors: [{id: feodo, kind: lookup}]":                                "connectors[0].kind",
		"connectors: [{id: feodo, hosts: []}]":                                   "connectors[0].hosts",
		"connectors: [{id: feodo, hosts: [\"bad host\"]}]":                       "connectors[0].hosts[0]",
		"connectors: [{id: feodo, hosts: [localhost]}]":                          "connectors[0].hosts[0]",
		"connectors: [{id: feodo, schedule: 1m}]":                                "connectors[0].schedule",
		"connectors: [{id: feodo, quota: {per_day: 5}}]":                         "lookups only",
		"connectors: [{id: nvd, schedule: 1h}]":                                  "feeds only",
		"connectors: [{id: nvd, quota: {per_day: 0}}]":                           "connectors[0].quota.per_day",
		"connectors: [{id: nvd, quota: {per_day: 9, per_window: 5}}]":            "go together",
		"connectors: [{id: nvd, quota: {per_day: 9, perday: 5}}]":                "unknown key quota.perday",
		"connectors: [{id: nvd, cache_ttl: 10s}]":                                "connectors[0].cache_ttl",
		"connectors: [{id: feodo, auth: {header: Key}}]":                         "both header and secret",
		"connectors: [{id: feodo, auth: {header: \"Bad Header\", secret: KEY}}]": "connectors[0].auth.header",
		"connectors: [{id: feodo, auth: {header: Key, secret: lower}}]":          "connectors[0].auth.secret",
		"connectors: [{id: feodo, auth: {header: Key, secret: KEY, extra: 1}}]":  "unknown key auth.extra",
		"connectors: [{id: feodo, auth: basic}]":                                 "auth is none",
		"connectors: [{id: feodo, max_response_bytes: 1GB}]":                     "max_response_bytes",
		"connectors: [{id: feodo, max_response_bytes: lots}]":                    "not a size",
		"connectors: [{id: feodo, timeout: 1h}]":                                 "connectors[0].timeout",
		"connectors: [{id: feodo, url: \"https://example.com\"}]":                "unknown connector key \"url\"",
		"connectors: [{id: feodo, schedule: 1h, schedule: 2h}]":                  "given twice",
		"connectors: [threatfox]":                                                "a connector is a mapping",
	} {
		_, err := Parse([]byte(input))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", input, err, want)
		}
	}
}

func TestParseByteSize(t *testing.T) {
	for in, want := range map[string]ByteSize{"2MB": 2e6, "512KiB": 512 << 10, "1000": 1000, "10 MB": 10e6, "1gib": 1 << 30} {
		if got, err := ParseByteSize(in); err != nil || got != want {
			t.Errorf("%q = %d, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "MB", "-1MB", "2TB", "1.5MB", "99999999999999GB"} {
		if _, err := ParseByteSize(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}
