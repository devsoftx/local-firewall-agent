package intel

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/ipinfo/ipinfotest"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// Fixture routes: the provider paths each feed and lookup uses.
const (
	pathThreatFox = "threatfox-api.abuse.ch/api/v1/"
	pathFeodo     = "feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"
	pathAbuseList = "api.abuseipdb.com/api/v2/blacklist"
	pathKEV       = "www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	pathOUI       = "standards-oui.ieee.org/oui/oui.csv"
	pathOUI28     = "standards-oui.ieee.org/oui28/mam.csv"
	pathOUI36     = "standards-oui.ieee.org/oui36/oui36.csv"
	pathASN       = "github.com/sapics/ip-location-db/releases/download/latest/origin-asn.mmdb"
	pathCountry   = "github.com/sapics/ip-location-db/releases/download/latest/server-country.mmdb"
	pathASNFile   = "release-assets.githubusercontent.com/made-up/1"
	pathCntryFile = "release-assets.githubusercontent.com/made-up/2"
	pathCheck     = "api.abuseipdb.com/api/v2/check"
	pathBazaar    = "mb-api.abuse.ch/api/v1/"
	pathNVD       = "services.nvd.nist.gov/rest/json/cves/2.0"
)

var pathURLhaus = "urlhaus-api.abuse.ch/v2/files/exports/" + testSecrets["ABUSECH_AUTH_KEY"] + "/hostfile.txt"

// serveFeeds serves every feed's fixture.
func serveFeeds(n *fakeNet) {
	n.serveFile(pathThreatFox, "threatfox_iocs.json")
	n.serveFile(pathURLhaus, "urlhaus_hostfile.txt")
	n.serveFile(pathFeodo, "feodo_recommended.json")
	n.serveFile(pathAbuseList, "abuseipdb_blacklist.json")
	n.serveFile(pathKEV, "kev.json")
	n.serveFile(pathOUI, "oui.csv")
	n.serveFile(pathOUI28, "mam.csv")
	n.serveFile(pathOUI36, "oui36.csv")
	// GitHub redirects a release's file to another host, with a signature
	// in the query.
	asn, country := ipinfotest.Databases(ipinfotest.Networks)
	for from, to := range map[string]string{pathASN: pathASNFile, pathCountry: pathCntryFile} {
		n.handle(from, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://"+to+"?sig=made-up", http.StatusFound)
		})
	}
	n.serveBytes(pathASNFile, http.StatusOK, asn)
	n.serveBytes(pathCntryFile, http.StatusOK, country)
}

// syncHarness is a syncer on fakeNet and a real store, recording what it
// publishes.
type syncHarness struct {
	n     *fakeNet
	st    *store.Store
	clock interface {
		Now() time.Time
		Advance(time.Duration)
	}
	s    *Syncer
	dir  string
	logs *logBuffer

	mu      sync.Mutex
	sets    []Sets
	kev     [][]store.KEVRow
	ouiSeen int
	ipSeen  [][][]byte
}

func newSyncHarness(t *testing.T, n *fakeNet, st *store.Store, base Sets) *syncHarness {
	t.Helper()
	h := &syncHarness{n: n, st: st, clock: wallClock(t0), logs: &logBuffer{}, dir: t.TempDir()}
	h.s = NewSyncer(n.registry(nil), SyncOptions{
		Store: st, Clock: h.clock, Logger: h.logs.logger(), Base: base,
		OnSets: func(s Sets) { h.mu.Lock(); h.sets = append(h.sets, s); h.mu.Unlock() },
		OnKEV:  func(r []store.KEVRow) { h.mu.Lock(); h.kev = append(h.kev, r); h.mu.Unlock() },
		Dir:    h.dir,
		Files: map[string]FileFeed{
			"ieee_oui": {
				Check: func(_ int, b []byte) (int, error) {
					if !bytes.HasPrefix(b, []byte("Registry,Assignment,")) {
						return 0, errString("not the IEEE format")
					}
					return bytes.Count(b, []byte("\nMA-")), nil
				},
				Least:    1000,
				Replaced: func([][]byte) { h.mu.Lock(); h.ouiSeen++; h.mu.Unlock() },
			},
			"ip_location_db": {
				Check: func(i int, b []byte) (int, error) {
					if !bytes.Contains(b, []byte("MaxMind.com")) || !bytes.Contains(b, []byte([]string{"ASN", "Country"}[i])) {
						return 0, errString("not the database")
					}
					return bytes.Count(b, []byte("Example")) + i, nil
				},
				Least:    1,
				Replaced: func(f [][]byte) { h.mu.Lock(); h.ipSeen = append(h.ipSeen, f); h.mu.Unlock() },
			},
		},
	})
	if err := h.s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return h
}

type errString string

func (e errString) Error() string { return string(e) }

// ouiFiles is the content of the registry files, one after the other.
func (h *syncHarness) ouiFiles() []byte {
	var all []byte
	for _, name := range OUIFiles {
		b, _ := os.ReadFile(filepath.Join(h.dir, name))
		all = append(all, b...)
	}
	return all
}

// ipFiles is the content of the IP databases.
func (h *syncHarness) ipFiles() [][]byte {
	var all [][]byte
	for _, name := range IPFiles {
		b, _ := os.ReadFile(filepath.Join(h.dir, name))
		all = append(all, b)
	}
	return all
}

func (h *syncHarness) last() Sets {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.sets) == 0 {
		return Sets{}
	}
	return h.sets[len(h.sets)-1]
}

func (h *syncHarness) published() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.sets)
}

func TestSyncPublishesEveryFeed(t *testing.T) {
	n := newFakeNet(t)
	serveFeeds(n)
	h := newSyncHarness(t, n, openStore(t), Sets{})
	ctx := context.Background()
	if s := h.last(); s.Synced("threatfox_ip") || s.Synced("feodo_ip") {
		t.Fatal("feed sets published before any sync")
	}
	for _, id := range []string{"threatfox", "urlhaus", "feodo", "abuseipdb_blacklist", "cisa_kev", "ieee_oui", "ip_location_db"} {
		if err := h.s.SyncNow(ctx, id); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
	}
	s := h.last()
	for set, in := range map[string][]string{
		"threatfox_ip":        {"203.0.113.10", "2001:db8:c2::1"},
		"threatfox_domain":    {"c2.evil.example", "mixed.case.example"},
		"urlhaus_domain":      {"malware-host.example", "download.evil.example", "cdn.bad.example", "bare.bad.example"},
		"feodo_ip":            {"203.0.113.20", "198.51.100.21"},
		"abuseipdb_blacklist": {"203.0.113.30", "2001:db8:bad::30"},
	} {
		if !s.Synced(set) {
			t.Errorf("%s did not sync", set)
		}
		for _, v := range in {
			if a, err := netip.ParseAddr(v); err == nil {
				if !s.Get(set).ContainsAddr(a) {
					t.Errorf("%s lacks %s", set, v)
				}
			} else if !s.Get(set).ContainsDomain(v) {
				t.Errorf("%s lacks %s", set, v)
			}
		}
	}
	// Refused: below the confidence floor, private, not host names, IP hosts.
	for set, out := range map[string][]string{
		"threatfox_ip":        {"203.0.113.11", "10.255.0.5", "203.0.113.12"},
		"urlhaus_domain":      {"203.0.113.40", "garbage"},
		"abuseipdb_blacklist": {"192.168.1.1"},
	} {
		for _, v := range out {
			if a, err := netip.ParseAddr(v); err == nil && s.Get(set).ContainsAddr(a) || err != nil && s.Get(set).ContainsDomain(v) {
				t.Errorf("%s holds %s", set, v)
			}
		}
	}
	if s.Get("threatfox_ip").Len() != 2 || s.Get("threatfox_domain").Len() != 2 || s.Get("urlhaus_domain").Len() != 4 {
		t.Errorf("set sizes: %d, %d, %d", s.Get("threatfox_ip").Len(), s.Get("threatfox_domain").Len(), s.Get("urlhaus_domain").Len())
	}
	// The KEV catalog went to the store and the inventory hook, the bad
	// entry dropped and the control character cleaned.
	kev, _ := h.st.KEV(ctx)
	if len(kev) != 3 || len(h.kev) != 1 || len(h.kev[0]) != 3 {
		t.Fatalf("kev: stored %d, published %v", len(kev), h.kev)
	}
	for _, r := range kev {
		if strings.ContainsRune(r.Product, '\a') {
			t.Errorf("unclean product %q", r.Product)
		}
	}
	// The OUI registries replaced the files, applied once.
	if want := slices.Concat(fixture(t, "oui.csv"), fixture(t, "mam.csv"), fixture(t, "oui36.csv")); !bytes.Equal(h.ouiFiles(), want) || h.ouiSeen != 1 {
		t.Errorf("oui files: %d bytes, want %d; applied %d", len(h.ouiFiles()), len(want), h.ouiSeen)
	}
	// So did the IP databases, through GitHub's redirect, and the hook got
	// their contents.
	asn, country := ipinfotest.Databases(ipinfotest.Networks)
	want := [][]byte{asn, country}
	if len(h.ipSeen) != 1 || !slices.EqualFunc(h.ipSeen[0], want, bytes.Equal) || !slices.EqualFunc(h.ipFiles(), want, bytes.Equal) {
		t.Errorf("IP databases: %d applied", len(h.ipSeen))
	}
	// Every request carried the right credentials, and no URL query or log
	// line carried a secret.
	for _, hdr := range n.allHeaders() {
		if hdr.Get("User-Agent") != UserAgent {
			t.Errorf("user agent %q", hdr.Get("User-Agent"))
		}
	}
	if logs := h.logs.String(); strings.Contains(logs, testSecrets["ABUSECH_AUTH_KEY"]) || strings.Contains(logs, testSecrets["ABUSEIPDB_KEY"]) {
		t.Errorf("a secret reached the log:\n%s", logs)
	}
	states, _ := h.st.ConnectorStates(ctx)
	if len(states) != 7 {
		t.Errorf("states = %+v", states)
	}
	for _, st := range states {
		if st.LastError != "" || st.LastSuccess != t0 {
			t.Errorf("state %+v", st)
		}
	}
	if h := h.s.Health(); slices.ContainsFunc(h, func(s string) bool { return !strings.Contains(s, "is off") }) {
		t.Errorf("health after good syncs: %q", h)
	}
}

func TestFeedRequestsAuthenticate(t *testing.T) {
	n := newFakeNet(t)
	var mu sync.Mutex
	var got http.Header
	var body []byte
	n.handle(pathThreatFox, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got, body = r.Header.Clone(), b
		mu.Unlock()
		w.Write(fixture(t, "threatfox_iocs.json"))
	})
	last := func() (http.Header, string) { mu.Lock(); defer mu.Unlock(); return got, string(body) }
	n.handle(pathAbuseList, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Key") != testSecrets["ABUSEIPDB_KEY"] || r.Header.Get("Accept") != "application/json" {
			http.Error(w, `{"errors":[{"detail":"Authentication failed.","status":401}]}`, http.StatusUnauthorized)
			return
		}
		w.Write(fixture(t, "abuseipdb_blacklist.json"))
	})
	h := newSyncHarness(t, n, openStore(t), Sets{})
	ctx := context.Background()
	if err := h.s.SyncNow(ctx, "threatfox"); err != nil {
		t.Fatal(err)
	}
	if hdr, b := last(); hdr.Get("Auth-Key") != testSecrets["ABUSECH_AUTH_KEY"] || !strings.Contains(b, `"days":7`) {
		t.Errorf("threatfox request: Auth-Key %q, body %s", hdr.Get("Auth-Key"), b)
	}
	// The next sync, a day later, asks for one day.
	h.clock.Advance(20 * time.Hour)
	if err := h.s.SyncNow(ctx, "threatfox"); err != nil {
		t.Fatal(err)
	}
	if _, b := last(); !strings.Contains(b, `"days":1`) {
		t.Errorf("second request body %s", b)
	}
	if err := h.s.SyncNow(ctx, "abuseipdb_blacklist"); err != nil {
		t.Fatal(err)
	}
}

// TestFailedSyncKeepsOldSet: whatever goes wrong, a failed sync leaves the
// previous set in Tier 1 and in the store, and raises a health warning
// (SPEC section 9; M4 acceptance).
func TestFailedSyncKeepsOldSet(t *testing.T) {
	n := newFakeNet(t)
	serveFeeds(n)
	st := openStore(t)
	h := newSyncHarness(t, n, st, Sets{})
	ctx := context.Background()
	for _, id := range []string{"feodo", "urlhaus", "abuseipdb_blacklist", "threatfox", "cisa_kev", "ieee_oui", "ip_location_db"} {
		if err := h.s.SyncNow(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	good := h.last()
	goodRows, _ := st.Indicators(ctx, t0)
	goodKEV, _ := st.KEV(ctx)
	goodOUI, goodIP := h.ouiFiles(), h.ipFiles()

	slow := func(w http.ResponseWriter, r *http.Request) {
		// The server notices a closed connection only once the body is read.
		io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}
	huge := bytes.Repeat([]byte("["), 9e6)
	cases := []struct {
		name, feed, path string
		h                http.HandlerFunc
	}{
		{"server error", "abuseipdb_blacklist", pathAbuseList, status(http.StatusServiceUnavailable, `{"errors":[{"detail":"try later","status":503}]}`)},
		{"rate limited", "abuseipdb_blacklist", pathAbuseList, status(http.StatusTooManyRequests, `{"errors":[{"detail":"Daily rate limit of 5 requests exceeded","status":429}]}`)},
		{"malformed JSON", "abuseipdb_blacklist", pathAbuseList, status(http.StatusOK, `{"data": [ {"ipAddress": `)},
		{"no data", "abuseipdb_blacklist", pathAbuseList, status(http.StatusOK, `{"meta": {}}`)},
		{"empty list", "abuseipdb_blacklist", pathAbuseList, status(http.StatusOK, `{"data": []}`)},
		{"wrong shape", "feodo", pathFeodo, status(http.StatusOK, `{"ip_address": "203.0.113.20"}`)},
		{"oversized", "urlhaus", pathURLhaus, func(w http.ResponseWriter, _ *http.Request) { w.Write(huge) }},
		{"hosts file of garbage", "urlhaus", pathURLhaus, status(http.StatusOK, "<html><body>login</body></html>\n")},
		{"binary", "urlhaus", pathURLhaus, status(http.StatusOK, "\xff\xfe\x00\x01")},
		{"not found", "urlhaus", pathURLhaus, status(http.StatusNotFound, "no such file")},
		{"bad key", "threatfox", pathThreatFox, status(http.StatusForbidden, `{"query_status":"unknown_auth_key"}`)},
		{"query refused", "threatfox", pathThreatFox, status(http.StatusOK, `{"query_status":"illegal_days","data":"x"}`)},
		{"stalled", "threatfox", pathThreatFox, slow},
		{"kev cut short", "cisa_kev", pathKEV, status(http.StatusOK, `{"count": 1500, "vulnerabilities": [{"cveID":"CVE-2026-10001","vendorProject":"x","product":"y"}]}`)},
		{"kev empty", "cisa_kev", pathKEV, status(http.StatusOK, `{"count": 0, "vulnerabilities": []}`)},
		{"oui not csv", "ieee_oui", pathOUI, status(http.StatusOK, "<html>maintenance</html>")},
		{"one registry missing", "ieee_oui", pathOUI36, status(http.StatusNotFound, "no such file")},
		{"one registry not csv", "ieee_oui", pathOUI28, status(http.StatusOK, "<html>maintenance</html>")},
		{"oui too small", "ieee_oui", pathOUI, status(http.StatusOK, "Registry,Assignment,Organization Name,Organization Address\r\nMA-L,AC0000,X,Y\r\n")},
		{"no IP database", "ip_location_db", pathASN, status(http.StatusNotFound, "Not Found")},
		{"redirected elsewhere", "ip_location_db", pathASN, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example/origin-asn.mmdb", http.StatusFound)
		}},
		{"redirected to plain HTTP", "ip_location_db", pathCountry, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://"+pathCntryFile, http.StatusFound)
		}},
		{"one IP database is not one", "ip_location_db", pathCntryFile, status(http.StatusOK, "<html>maintenance</html>")},
		{"IP database about nothing", "ip_location_db", pathASNFile, status(http.StatusOK, "ASN MaxMind.com")},
		{"IP database cut short", "ip_location_db", pathCntryFile, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100000")
			w.Write([]byte("Country MaxMind.com"))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n.handle(tc.path, tc.h)
			before := h.published()
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if tc.name == "stalled" {
				// A connector timeout ends the request, not the caller.
				c, _ := h.s.reg.Get("threatfox")
				c.client.Timeout = 200 * time.Millisecond
				defer func() { c.client.Timeout = c.Timeout }()
			}
			if err := h.s.SyncNow(ctx, tc.feed); err == nil {
				t.Fatal("the sync succeeded")
			}
			if h.published() != before {
				t.Error("a failed sync published new sets")
			}
			if !sameSets(h.last(), good) {
				t.Error("the sets changed")
			}
			rows, _ := st.Indicators(ctx, t0)
			if len(rows) != len(goodRows) {
				t.Errorf("stored indicators: %d, want %d", len(rows), len(goodRows))
			}
			if kev, _ := st.KEV(ctx); len(kev) != len(goodKEV) {
				t.Errorf("stored KEV: %d entries", len(kev))
			}
			if !bytes.Equal(h.ouiFiles(), goodOUI) {
				t.Error("an OUI file changed")
			}
			if !slices.EqualFunc(h.ipFiles(), goodIP, bytes.Equal) || len(h.ipSeen) != 1 {
				t.Error("an IP database changed")
			}
			health := strings.Join(h.s.Health(), "\n")
			if !strings.Contains(health, "feed "+tc.feed+": the last sync failed") || !strings.Contains(health, "using data from") {
				t.Errorf("health: %s", health)
			}
			if strings.Contains(health, testSecrets["ABUSECH_AUTH_KEY"]) {
				t.Errorf("health shows the secret: %s", health)
			}
			states, _ := st.ConnectorStates(ctx)
			for _, s := range states {
				if s.ID == tc.feed && (s.LastError == "" || s.LastSuccess != t0) {
					t.Errorf("state %+v", s)
				}
			}
			serveFeeds(n)
		})
	}
	// The feed recovers on its next good sync.
	if err := h.s.SyncNow(ctx, "abuseipdb_blacklist"); err != nil {
		t.Fatal(err)
	}
	for _, s := range h.s.Status() {
		if s.ID == "abuseipdb_blacklist" && s.LastError != "" {
			t.Errorf("still failing: %+v", s)
		}
	}
}

func status(code int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		w.Write([]byte(body))
	}
}

// sameSets compares two snapshots' sets by name and size; the syncer
// builds new sets only on success, so a failed sync leaves the very same
// pointers.
func sameSets(a, b Sets) bool {
	if !slices.Equal(a.Names(), b.Names()) {
		return false
	}
	for _, n := range a.Names() {
		if a.Get(n) != b.Get(n) {
			return false
		}
	}
	return true
}

func TestFailuresBackOff(t *testing.T) {
	n := newFakeNet(t)
	n.serveBytes(pathFeodo, http.StatusServiceUnavailable, nil)
	h := newSyncHarness(t, n, openStore(t), Sets{})
	ctx := context.Background()
	var waits []time.Duration
	for range 6 {
		_ = h.s.SyncNow(ctx, "feodo")
		for _, s := range h.s.Status() {
			if s.ID == "feodo" {
				waits = append(waits, s.Next.Sub(h.clock.Now()))
			}
		}
	}
	want := []time.Duration{5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute, time.Hour, time.Hour}
	if !slices.Equal(waits, want) {
		t.Errorf("retry waits = %v, want %v (doubling, capped at the 1h schedule)", waits, want)
	}
	if health := strings.Join(h.s.Health(), "\n"); !strings.Contains(health, "it has never synced") {
		t.Errorf("health: %s", health)
	}
}

func TestRestartUsesStoredIndicators(t *testing.T) {
	n := newFakeNet(t)
	serveFeeds(n)
	st := openStore(t)
	h := newSyncHarness(t, n, st, Sets{})
	ctx := context.Background()
	for _, id := range []string{"feodo", "threatfox", "cisa_kev"} {
		if err := h.s.SyncNow(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	hits := n.totalHits()
	h2 := newSyncHarness(t, n, st, Sets{})
	s := h2.last()
	if !s.Get("feodo_ip").ContainsAddr(netip.MustParseAddr("203.0.113.20")) || !s.Get("threatfox_domain").ContainsDomain("c2.evil.example") {
		t.Error("stored indicators were not loaded at start")
	}
	if s.Synced("abuseipdb_blacklist") {
		t.Error("a feed that never synced counts as synced")
	}
	if len(h2.kev) != 1 || len(h2.kev[0]) != 3 {
		t.Errorf("the stored KEV catalog was not handed over: %v", h2.kev)
	}
	if n.totalHits() != hits {
		t.Error("start went to the network")
	}
	// Feeds synced within their schedule are not due yet.
	for _, st := range h2.s.Status() {
		if st.ID == "feodo" && !st.Next.Equal(t0.Add(time.Hour)) {
			t.Errorf("feodo next = %v", st.Next)
		}
	}
}

func TestAccumulatingFeedExpires(t *testing.T) {
	n := newFakeNet(t)
	serveFeeds(n)
	h := newSyncHarness(t, n, openStore(t), Sets{})
	ctx := context.Background()
	if err := h.s.SyncNow(ctx, "threatfox"); err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(24 * time.Hour)
	n.serveFile(pathThreatFox, "threatfox_iocs_day2.json")
	if err := h.s.SyncNow(ctx, "threatfox"); err != nil {
		t.Fatal(err)
	}
	s := h.last()
	if !s.Get("threatfox_domain").ContainsDomain("c2.evil.example") || !s.Get("threatfox_domain").ContainsDomain("beacon.evil.example") {
		t.Fatal("an accumulating feed dropped what the new sync did not list")
	}
	// 30 days after it was last listed, an indicator expires.
	h.clock.Advance(29*24*time.Hour + time.Minute)
	h.s.expire(h.clock.Now())
	s = h.last()
	if s.Get("threatfox_domain").ContainsDomain("c2.evil.example") || !s.Get("threatfox_domain").ContainsDomain("beacon.evil.example") {
		t.Error("expiry removed the wrong indicators")
	}
	if !s.Synced("threatfox_domain") {
		t.Error("the set stopped being synced")
	}
}

func TestEmptyFeodoIsASync(t *testing.T) {
	n := newFakeNet(t)
	n.serveFile(pathFeodo, "feodo_empty.json")
	h := newSyncHarness(t, n, openStore(t), Sets{})
	if err := h.s.SyncNow(context.Background(), "feodo"); err != nil {
		t.Fatal(err)
	}
	if s := h.last(); !s.Synced("feodo_ip") || s.Get("feodo_ip").Len() != 0 {
		t.Error("an empty Feodo list is not a synced, empty set")
	}
}

func TestOwnerAllowAndFalsePositivesAreExcluded(t *testing.T) {
	n := newFakeNet(t)
	serveFeeds(n)
	base, err := NewSets(map[string]*Set{
		"owner_allow": must(NewSet("203.0.113.20", "evil.example")),
		"abusech_fp":  must(NewSet("2001:db8:c2::/48")),
	})
	if err != nil {
		t.Fatal(err)
	}
	h := newSyncHarness(t, n, openStore(t), base)
	ctx := context.Background()
	for _, id := range []string{"feodo", "threatfox"} {
		if err := h.s.SyncNow(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	s := h.last()
	if s.Get("feodo_ip").ContainsAddr(netip.MustParseAddr("203.0.113.20")) || !s.Get("feodo_ip").ContainsAddr(netip.MustParseAddr("198.51.100.21")) {
		t.Error("owner_allow did not exclude its address")
	}
	if s.Get("threatfox_domain").ContainsDomain("c2.evil.example") || !s.Get("threatfox_domain").ContainsDomain("mixed.case.example") {
		t.Error("owner_allow did not exclude names under its domain")
	}
	if s.Get("threatfox_ip").ContainsAddr(netip.MustParseAddr("2001:db8:c2::1")) {
		t.Error("abusech_fp did not exclude its prefix")
	}
	if s.Get("owner_allow").Len() != 2 {
		t.Error("the base sets were not kept")
	}
	health := strings.Join(h.s.Health(), "\n")
	if !strings.Contains(health, "feed feodo lists 1 destinations in owner_allow") || !strings.Contains(health, "203.0.113.20") ||
		!strings.Contains(health, "feed threatfox lists 1 destinations in owner_allow") {
		t.Errorf("health: %s", health)
	}
	// The warning names only what a sync newly lists.
	if err := h.s.SyncNow(ctx, "feodo"); err != nil {
		t.Fatal(err)
	}
	if health := strings.Join(h.s.Health(), "\n"); strings.Contains(health, "feed feodo lists") {
		t.Errorf("a repeat sync warned again: %s", health)
	}
}

func TestFeedsWithoutSecretsStayOff(t *testing.T) {
	n := newFakeNet(t)
	reg, err := NewRegistry(config.DefaultConnectors(), RegistryOptions{Getenv: func(string) string { return "" }, Dialer: n.dialerConfig()})
	if err != nil {
		t.Fatal(err)
	}
	s := NewSyncer(reg, SyncOptions{Store: openStore(t), Clock: wallClock(t0), Logger: discardLogger()})
	if err := s.SyncNow(context.Background(), "threatfox"); err == nil {
		t.Error("a connector without its secret synced")
	}
	health := strings.Join(s.Health(), "\n")
	for _, want := range []string{"feed threatfox is off: its secret ABUSECH_AUTH_KEY is not set", "feed abuseipdb_blacklist is off"} {
		if !strings.Contains(health, want) {
			t.Errorf("health lacks %q:\n%s", want, health)
		}
	}
	if strings.Contains(health, "feed feodo is off") || strings.Contains(health, "cisa_kev is off") {
		t.Errorf("keyless feeds are off:\n%s", health)
	}
	if n.totalHits() != 0 {
		t.Error("an off connector reached the network")
	}
	// A malformed secret is refused, and not shown.
	reg2, _ := NewRegistry(config.DefaultConnectors(), RegistryOptions{
		Getenv: func(k string) string { return "bad key\r\nX-Injected: 1" }, Dialer: n.dialerConfig(),
	})
	if h := strings.Join(reg2.Health(), "\n"); !strings.Contains(h, "is malformed") || strings.Contains(h, "Injected") {
		t.Errorf("health: %s", h)
	}
}

func TestRunSyncsDueFeeds(t *testing.T) {
	n := newFakeNet(t)
	serveFeeds(n)
	st := openStore(t)
	reg := n.registry(func(cs []config.Connector) []config.Connector {
		var out []config.Connector
		for _, c := range cs {
			if c.ID == "feodo" || c.ID == "cisa_kev" {
				out = append(out, c)
			}
		}
		return out
	})
	published := make(chan Sets, 16)
	gotKEV := make(chan int, 4)
	s := NewSyncer(reg, SyncOptions{Store: st, Logger: discardLogger(), OnSets: func(x Sets) { published <- x },
		OnKEV: func(r []store.KEVRow) { gotKEV <- len(r) }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	<-published // the start snapshot
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	deadline := time.After(10 * time.Second)
	feodo, kev := false, false
	for !feodo || !kev {
		select {
		case x := <-published:
			feodo = feodo || x.Synced("feodo_ip")
		case <-gotKEV:
			kev = true
		case <-deadline:
			t.Fatal("Run did not sync the due feeds")
		}
	}
	cancel()
	<-done
	if n.hitCount(pathKEV) != 1 || n.hitCount(pathFeodo) != 1 {
		t.Errorf("hits: kev %d, feodo %d; each feed is due once", n.hitCount(pathKEV), n.hitCount(pathFeodo))
	}
}

// TestFeedWithAllEntriesRefusedFails: a feed that may list nothing
// (Feodo) still fails when it lists only entries LFA refuses, or is not a
// list at all: the format changed, and the old set stays.
func TestFeedWithAllEntriesRefusedFails(t *testing.T) {
	n := newFakeNet(t)
	n.serveFile(pathFeodo, "feodo_recommended.json")
	h := newSyncHarness(t, n, openStore(t), Sets{})
	ctx := context.Background()
	if err := h.s.SyncNow(ctx, "feodo"); err != nil {
		t.Fatal(err)
	}
	good := h.last()
	for _, body := range []string{`[{"ip": "203.0.113.20"}]`, `null`, `[{"ip_address": "192.168.1.5"}]`, `{"ip_address": "203.0.113.20"}`, ``} {
		n.serveBytes(pathFeodo, http.StatusOK, []byte(body))
		if err := h.s.SyncNow(ctx, "feodo"); err == nil {
			t.Errorf("%q: the sync succeeded", body)
		}
		if !sameSets(h.last(), good) || h.last().Get("feodo_ip").Len() != 2 {
			t.Errorf("%q: the set changed", body)
		}
	}
}

// TestSyncErrorsAreCleaned: a sync error can quote remote data (a
// certificate's names, a resolver's message); what is stored and shown is
// cleaned and cut (I6).
func TestSyncErrorsAreCleaned(t *testing.T) {
	n := newFakeNet(t)
	st := openStore(t)
	h := newSyncHarness(t, n, st, Sets{})
	n.failResolve("feodotracker.abuse.ch", &net.DNSError{Err: "\x1b[2J\x1b]0;owned\a" + strings.Repeat("x", 8000), Name: "feodotracker.abuse.ch"})
	if err := h.s.SyncNow(context.Background(), "feodo"); err == nil {
		t.Fatal("the sync succeeded")
	}
	states, _ := st.ConnectorStates(context.Background())
	for _, s := range states {
		if s.ID == "feodo" && (len(s.LastError) > maxErrLen || strings.ContainsAny(s.LastError, "\x1b\a") || s.LastError == "") {
			t.Errorf("stored error (%d bytes): %q", len(s.LastError), s.LastError[:min(len(s.LastError), 80)])
		}
	}
	for _, w := range h.s.Health() {
		if strings.ContainsAny(w, "\x1b\a") || len(w) > maxErrLen+200 {
			t.Errorf("health (%d bytes) is not clean", len(w))
		}
	}
}

// TestExpiryRunsWithoutSyncs: indicators expire on time even when no feed
// can sync (the clock never synchronizes, or every feed is off).
func TestExpiryRunsWithoutSyncs(t *testing.T) {
	n := newFakeNet(t)
	serveFeeds(n)
	st := openStore(t)
	h := newSyncHarness(t, n, st, Sets{})
	if err := h.s.SyncNow(context.Background(), "feodo"); err != nil {
		t.Fatal(err)
	}
	// A registry whose every feed is off, on the same store, with a clock
	// past the indicators' expiry once it has loaded them.
	reg, _ := NewRegistry(nil, RegistryOptions{Dialer: n.dialerConfig()})
	clock := wallClock(t0)
	published := make(chan Sets, 8)
	s := NewSyncer(reg, SyncOptions{Store: st, Clock: clock, Logger: discardLogger(), OnSets: func(x Sets) { published <- x }})
	s.fs["feodo"] = &feedState{id: "feodo", impl: feeds["feodo"], conn: &Connector{Off: "test"}}
	s.ids = []string{"feodo"}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if x := <-published; x.Get("feodo_ip").Len() != 2 {
		t.Fatalf("loaded %d", x.Get("feodo_ip").Len())
	}
	clock.Advance(8 * 24 * time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.expireLoop(ctx, 5*time.Millisecond); close(done) }()
	select {
	case x := <-published:
		if x.Get("feodo_ip").Len() != 0 {
			t.Errorf("after expiry: %d", x.Get("feodo_ip").Len())
		}
	case <-time.After(5 * time.Second):
		t.Error("nothing expired")
	}
	cancel()
	<-done
}

func TestCapIndicators(t *testing.T) {
	m := map[store.IndicatorKey]time.Time{
		{Set: "s", Value: "a.example"}: t0.Add(3 * time.Hour),
		{Set: "s", Value: "b.example"}: t0.Add(time.Hour),
		{Set: "s", Value: "c.example"}: t0.Add(2 * time.Hour),
	}
	capIndicators(m, 2)
	if len(m) != 2 {
		t.Fatalf("len %d", len(m))
	}
	if _, ok := m[store.IndicatorKey{Set: "s", Value: "b.example"}]; ok {
		t.Error("the indicator expiring first was kept")
	}
}

// TestMissingRegistryIsDueAtOnce: after an upgrade from a version that
// downloaded one registry, or when a file was deleted, the feed does not
// wait out its week (D-112).
func TestMissingRegistryIsDueAtOnce(t *testing.T) {
	n := newFakeNet(t)
	serveFeeds(n)
	st := openStore(t)
	h := newSyncHarness(t, n, st, Sets{})
	if err := h.s.SyncNow(context.Background(), "ieee_oui"); err != nil {
		t.Fatal(err)
	}
	next := func() time.Time {
		t.Helper()
		// A restart: a new syncer over the same store and files.
		s := NewSyncer(n.registry(nil), SyncOptions{Store: st, Clock: h.clock, Logger: h.logs.logger(), Dir: h.dir})
		if err := s.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		for _, f := range s.Status() {
			if f.ID == "ieee_oui" {
				return f.Next
			}
		}
		t.Fatal("no ieee_oui")
		return time.Time{}
	}
	if got := next(); got.Sub(t0) < 24*time.Hour {
		t.Errorf("with every file, due at %s", got)
	}
	if err := os.Remove(filepath.Join(h.dir, "oui36.csv")); err != nil {
		t.Fatal(err)
	}
	if got := next(); got.Sub(t0) > 10*time.Minute {
		t.Errorf("with a file missing, due at %s", got)
	}
}

// TestUnusableFilesAreDueAtOnce: files that are there but could not be
// used at start are replaced without waiting out the week (M10).
func TestUnusableFilesAreDueAtOnce(t *testing.T) {
	n := newFakeNet(t)
	serveFeeds(n)
	st := openStore(t)
	h := newSyncHarness(t, n, st, Sets{})
	if err := h.s.SyncNow(context.Background(), "ip_location_db"); err != nil {
		t.Fatal(err)
	}
	for _, broken := range []bool{false, true} {
		s := NewSyncer(n.registry(nil), SyncOptions{Store: st, Clock: h.clock, Logger: h.logs.logger(), Dir: h.dir,
			Files: map[string]FileFeed{"ip_location_db": {Unusable: func() bool { return broken }}}})
		if err := s.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		for _, f := range s.Status() {
			if f.ID != "ip_location_db" {
				continue
			}
			if soon := f.Next.Sub(t0) < 10*time.Minute; soon != broken {
				t.Errorf("unusable %v: due at %s", broken, f.Next)
			}
		}
	}
}
