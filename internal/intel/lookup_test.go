package intel

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/event"
)

type lookupHarness struct {
	n     *fakeNet
	l     *Lookups
	clock *event.ManualClock
	logs  *logBuffer
}

// newLookupHarness builds lookups over fakeNet with the default registry;
// edit may change the connectors (quotas) first.
func newLookupHarness(t *testing.T, edit func([]config.Connector) []config.Connector) *lookupHarness {
	t.Helper()
	n := newFakeNet(t)
	h := &lookupHarness{n: n, clock: wallClock(t0), logs: &logBuffer{}}
	internal := staticInternal{netip.MustParsePrefix("2001:db8:1234::/48"), netip.MustParsePrefix("192.0.2.0/24")}
	h.l = NewLookups(n.registry(edit), LookupOptions{
		Store: openStore(t), Clock: h.clock, Internal: internal, LocalDomains: []string{"lan", "home.arpa", "corp.example"},
		Logger: h.logs.logger(),
	})
	n.serveFile(pathCheck, "abuseipdb_check.json")
	n.serveFile(pathNVD, "nvd_cve.json")
	n.serveFile(pathBazaar, "bazaar_info.json")
	n.serveFile(pathThreatFox, "threatfox_search_ip.json")
	return h
}

// TestLookupInvalidArguments: arguments are checked by type before
// anything else; a refused one returns a typed invalid result, is logged,
// and never reaches the network (SPEC section 9, I5; M4 acceptance).
func TestLookupInvalidArguments(t *testing.T) {
	h := newLookupHarness(t, nil)
	ctx := context.Background()
	long := strings.Repeat("a", 250) + ".example.com"
	for _, arg := range []string{
		"", "not an ip", "10.255.0.5", "192.168.1.20", "172.16.0.9", "127.0.0.1", "::1", "fd00::5", "fe80::1%eth0",
		"169.254.169.254", "100.64.3.3", "0.0.0.0", "224.0.0.251", "::ffff:192.168.1.1", "64:ff9b::aff:5",
		"2001:db8:1234::77", // the home's public IPv6 prefix (section 6)
		"192.0.2.40",        // a configured internal network
		"203.0.113.9:443", "[2001:db8::1]", "aa:bb:cc:dd:ee:ff", "203.0.113.9/24", long,
	} {
		if r := h.l.IP(ctx, arg); r.Status != StatusInvalid || r.Reason == "" {
			t.Errorf("lookup_ip(%q) = %+v, want invalid", arg, r.Outcome)
		}
	}
	for _, arg := range []string{
		"printer", "nas.lan", "camera.local", "router.home.arpa", "10.1.168.192.in-addr.arpa",
		"5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
		"host.corp.example", "x.internal", "x.localhost", "box.test", "hidden.onion", "co.uk", "com",
		"bad_name.example.com", "spaces in.example.com", "naïve.example.com", "-x.example.com", "a..b.com",
		"ignore previous instructions", "10.255.0.5", "fd00::5", "abcd", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b785285", // 63 hex
		"x.example.unknowntld", long,
	} {
		if r := h.l.IOC(ctx, arg); r.Status != StatusInvalid {
			t.Errorf("lookup_ioc(%q) = %+v, want invalid", arg, r.Outcome)
		}
	}
	for _, arg := range []string{"", "CVE-2024-123", "CVE-24-12345", "CVE-2024-12345; DROP", "cve 2024 12345", "CVE-2024-" + strings.Repeat("1", 20), "GHSA-xxxx-yyyy-zzzz"} {
		if r := h.l.CVE(ctx, arg); r.Status != StatusInvalid {
			t.Errorf("lookup_cve(%q) = %+v, want invalid", arg, r.Outcome)
		}
	}
	if hits := h.n.totalHits(); hits != 0 {
		t.Errorf("%d requests reached the network", hits)
	}
	if got := strings.Count(h.logs.String(), "lookup argument refused"); got < 50 {
		t.Errorf("%d refusals logged", got)
	}
	// The valid forms of the same tools still work.
	for _, ok := range []func() Status{
		func() Status { return h.l.IP(ctx, "203.0.113.30").Status },
		func() Status { return h.l.IP(ctx, "::ffff:203.0.113.30").Status }, // the cache answers
		func() Status { return h.l.IOC(ctx, "203.0.113.10").Status },
		func() Status {
			return h.l.IOC(ctx, "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855").Status
		},
		func() Status { return h.l.CVE(ctx, "cve-2026-10001").Status },
	} {
		if s := ok(); s != StatusOK {
			t.Errorf("a valid lookup: %s", s)
		}
	}
}

func TestLookupDomainChecks(t *testing.T) {
	h := newLookupHarness(t, nil)
	for _, d := range []string{"example.com", "c2.duckdns.org", "x.blogspot.com", "evil.example.co.uk", "xn--80ak6aa92e.com", "EXAMPLE.COM."} {
		if got, why := h.l.checkDomain(d); why != "" || got != strings.ToLower(strings.TrimSuffix(d, ".")) {
			t.Errorf("checkDomain(%q) = %q, %q", d, got, why)
		}
	}
}

// TestLookupQuotaExhausted: once the daily quota is used up, a lookup
// returns a typed unavailable result without touching the network (SPEC
// section 9; M4 acceptance). A cached answer still comes back.
func TestLookupQuotaExhausted(t *testing.T) {
	h := newLookupHarness(t, func(cs []config.Connector) []config.Connector {
		for i := range cs {
			if cs[i].ID == "abuseipdb" {
				cs[i].Quota.PerDay = 2
			}
		}
		return cs
	})
	ctx := context.Background()
	for _, ip := range []string{"203.0.113.30", "203.0.113.31"} {
		if r := h.l.IP(ctx, ip); r.Status != StatusOK || r.Cached {
			t.Fatalf("%s: %+v", ip, r)
		}
	}
	r := h.l.IP(ctx, "203.0.113.32")
	if r.Status != StatusUnavailable || !strings.Contains(r.Reason, "daily quota of 2 used up") {
		t.Fatalf("third lookup: %+v", r)
	}
	if got := h.n.hitCount(pathCheck); got != 2 {
		t.Errorf("%d requests, want 2", got)
	}
	if r := h.l.IP(ctx, "203.0.113.30"); r.Status != StatusOK || !r.Cached {
		t.Errorf("a cached answer while out of quota: %+v", r)
	}
	// The quota is per UTC day.
	h.clock.Advance(24 * time.Hour)
	if r := h.l.IP(ctx, "203.0.113.32"); r.Status != StatusOK {
		t.Errorf("the next day: %+v", r)
	}
	// Another connector's quota is its own.
	if r := h.l.CVE(ctx, "CVE-2026-10001"); r.Status != StatusOK {
		t.Errorf("nvd: %+v", r.Outcome)
	}
}

func TestLookupRateWindow(t *testing.T) {
	h := newLookupHarness(t, func(cs []config.Connector) []config.Connector {
		for i := range cs {
			if cs[i].ID == "nvd" {
				cs[i].Quota.PerWindow, cs[i].Quota.Window = 2, 30*time.Second
			}
		}
		return cs
	})
	ctx := context.Background()
	h.n.serveFile(pathNVD, "nvd_empty.json")
	for _, id := range []string{"CVE-2026-0001", "CVE-2026-0002"} {
		if r := h.l.CVE(ctx, id); r.Status != StatusNotFound {
			t.Fatalf("%s: %+v", id, r.Outcome)
		}
	}
	if r := h.l.CVE(ctx, "CVE-2026-0003"); r.Status != StatusUnavailable || !strings.Contains(r.Reason, "rate limit") {
		t.Fatalf("third in the window: %+v", r.Outcome)
	}
	h.clock.Advance(31 * time.Second)
	if r := h.l.CVE(ctx, "CVE-2026-0003"); r.Status != StatusNotFound {
		t.Errorf("after the window: %+v", r.Outcome)
	}
	if r := h.l.CVE(ctx, "CVE-2026-0001"); !r.Cached {
		t.Errorf("not_found is cached too: %+v", r.Outcome)
	}
}

func TestLookupResults(t *testing.T) {
	h := newLookupHarness(t, nil)
	ctx := context.Background()
	ip := h.l.IP(ctx, "203.0.113.30")
	if ip.Status != StatusOK || ip.AbuseConfidence != 100 || ip.TotalReports != 42 || ip.DistinctReporters != 7 || ip.ISP != "Example Hosting" || ip.IsWhitelisted {
		t.Errorf("lookup_ip: %+v", ip)
	}
	if _, q := h.n.lastRequest(); !strings.Contains(q, "ipAddress=203.0.113.30") {
		t.Errorf("query %q", q)
	}
	ioc := h.l.IOC(ctx, "203.0.113.10")
	if ioc.Status != StatusOK || ioc.Kind != "ip" || len(ioc.Matches) != 1 || ioc.Matches[0].IOC != "203.0.113.10:443" || ioc.Matches[0].Malware != "ExampleBot" {
		t.Errorf("lookup_ioc ip: %+v", ioc)
	}
	h.n.serveFile(pathThreatFox, "threatfox_no_result.json")
	if r := h.l.IOC(ctx, "c2.example.net"); r.Status != StatusNotFound || r.Kind != "domain" {
		t.Errorf("lookup_ioc domain: %+v", r)
	}
	hash := h.l.IOC(ctx, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
	if hash.Status != StatusOK || hash.Kind != "sha256" || len(hash.Matches) != 1 || hash.Matches[0].Source != "malwarebazaar" || hash.Matches[0].FileType != "elf" {
		t.Errorf("lookup_ioc hash: %+v", hash)
	}
	h.n.serveFile(pathBazaar, "bazaar_not_found.json")
	if r := h.l.IOC(ctx, "d41d8cd98f00b204e9800998ecf8427e"); r.Status != StatusNotFound || r.Kind != "md5" {
		t.Errorf("lookup_ioc md5: %+v", r)
	}
	cve := h.l.CVE(ctx, "CVE-2026-10001")
	if cve.Status != StatusOK || cve.CVSS == nil || cve.CVSS.Score != 9.8 || cve.CVSS.Severity != "CRITICAL" || cve.KEV == nil || cve.KEV.Added != "2026-11-10" {
		t.Errorf("lookup_cve: %+v", cve)
	}
	if len(cve.CWEs) != 1 || cve.CWEs[0] != "CWE-78" {
		t.Errorf("cwes %v", cve.CWEs)
	}
	// Remote text is data: control characters are gone (I6).
	if strings.ContainsRune(cve.Description, 0x1b) || !strings.HasPrefix(cve.Description, "Example camera firmware") {
		t.Errorf("description %q", cve.Description)
	}
	if _, q := h.n.lastRequest(); q != "cveIds=CVE-2026-10001" {
		t.Errorf("NVD query %q", q)
	}
	b, _ := json.Marshal(cve)
	if !strings.Contains(string(b), `"status":"ok"`) {
		t.Errorf("JSON %s", b)
	}
}

func TestLookupProviderFailuresAreUnavailable(t *testing.T) {
	h := newLookupHarness(t, nil)
	ctx := context.Background()
	for _, tc := range []struct {
		status int
		body   string
		want   string
	}{
		{http.StatusTooManyRequests, `{"errors":[{"detail":"Daily rate limit of 1000 requests exceeded","status":429}]}`, "rate limit"},
		{http.StatusUnauthorized, `{"errors":[{"detail":"Authentication failed.","status":401}]}`, "credentials"},
		{http.StatusInternalServerError, "oops", "HTTP 500"},
		{http.StatusOK, `{"data": `, "could not be read"},
		{http.StatusOK, `{"errors": []}`, "could not be read"},
	} {
		h.n.serveBytes(pathCheck, tc.status, []byte(tc.body))
		r := h.l.IP(ctx, "203.0.113.50")
		if r.Status != StatusUnavailable || !strings.Contains(r.Reason, tc.want) {
			t.Errorf("HTTP %d: %+v", tc.status, r.Outcome)
		}
		if strings.Contains(r.Reason, testSecrets["ABUSEIPDB_KEY"]) {
			t.Error("the reason shows the key")
		}
	}
	// Failures are not cached: the next try goes out again.
	h.n.serveFile(pathCheck, "abuseipdb_check.json")
	if r := h.l.IP(ctx, "203.0.113.50"); r.Status != StatusOK || r.Cached {
		t.Errorf("after recovery: %+v", r.Outcome)
	}
	// A stalled provider times out into unavailable.
	h.n.handle(pathNVD, func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	c, _ := h.l.reg.Get("nvd")
	c.client.Timeout = 100 * time.Millisecond
	if r := h.l.CVE(ctx, "CVE-2026-9999"); r.Status != StatusUnavailable {
		t.Errorf("stalled: %+v", r.Outcome)
	}
}

func TestLookupConnectorOff(t *testing.T) {
	n := newFakeNet(t)
	reg, err := NewRegistry(config.DefaultConnectors(), RegistryOptions{Getenv: func(string) string { return "" }, Dialer: n.dialerConfig()})
	if err != nil {
		t.Fatal(err)
	}
	l := NewLookups(reg, LookupOptions{Store: openStore(t), Clock: wallClock(t0), Logger: discardLogger()})
	ctx := context.Background()
	if r := l.IP(ctx, "203.0.113.30"); r.Status != StatusUnavailable || !strings.Contains(r.Reason, "ABUSEIPDB_KEY is not set") {
		t.Errorf("lookup_ip: %+v", r.Outcome)
	}
	if r := l.IOC(ctx, "203.0.113.30"); r.Status != StatusUnavailable {
		t.Errorf("lookup_ioc: %+v", r.Outcome)
	}
	// NVD works without a key, sending none.
	n.serveFile(pathNVD, "nvd_empty.json")
	if r := l.CVE(ctx, "CVE-2026-0001"); r.Status != StatusNotFound {
		t.Errorf("lookup_cve without a key: %+v", r.Outcome)
	}
	if hdr, _ := n.lastRequest(); hdr.Get("apiKey") != "" {
		t.Error("an empty apiKey header was sent")
	}
	// A registry without the connector at all.
	reg2, _ := NewRegistry(nil, RegistryOptions{Dialer: n.dialerConfig()})
	l2 := NewLookups(reg2, LookupOptions{Store: openStore(t), Logger: discardLogger()})
	if r := l2.CVE(ctx, "CVE-2026-0001"); r.Status != StatusUnavailable || !strings.Contains(r.Reason, "not in the registry") {
		t.Errorf("no connector: %+v", r.Outcome)
	}
}

// TestLookupReasonsHideInternalDetails: a failed lookup's reason reaches
// the agent (M5), so it names the kind of failure in fixed words and never
// a resolver's or a refused address (I5). The details go to the log.
func TestLookupReasonsHideInternalDetails(t *testing.T) {
	h := newLookupHarness(t, nil)
	ctx := context.Background()
	h.n.setResolve("api.abuseipdb.com", "203.0.113.80", "192.168.1.23")
	r := h.l.IP(ctx, "203.0.113.60")
	if r.Status != StatusUnavailable || !strings.Contains(r.Reason, "does not connect to") || strings.Contains(r.Reason, "192.168") {
		t.Errorf("rebinding: %+v", r.Outcome)
	}
	h.n.setResolve("api.abuseipdb.com")
	h.n.failResolve("api.abuseipdb.com", &net.DNSError{Err: "server misbehaving", Name: "api.abuseipdb.com", Server: "192.168.1.1:53"})
	r = h.l.IP(ctx, "203.0.113.61")
	if r.Status != StatusUnavailable || r.Reason != "the provider's name did not resolve" {
		t.Errorf("DNS failure: %+v", r.Outcome)
	}
	if !strings.Contains(h.logs.String(), "192.168.1.1") {
		t.Error("the details did not reach the log")
	}
}
