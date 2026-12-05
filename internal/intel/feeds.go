package intel

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// Feed endpoints (DECISIONS.md D-058), checked against each provider's
// documentation on 2026-11-29.
const (
	threatfoxAPI     = "https://threatfox-api.abuse.ch/api/v1/"
	urlhausExportFmt = "https://urlhaus-api.abuse.ch/v2/files/exports/%s/hostfile.txt"
	feodoURL         = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"
	abuseipdbList    = "https://api.abuseipdb.com/api/v2/blacklist?limit=10000"
	kevURL           = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	ouiBaseURL       = "https://standards-oui.ieee.org/"
	ipBaseURL        = "https://github.com/sapics/ip-location-db/releases/download/latest/" // D-117
)

// feedMode says how a feed's result replaces what it gave before.
type feedMode uint8

const (
	// modeReplace: each sync is the whole list; indicators it no longer
	// lists go.
	modeReplace feedMode = iota
	// modeAccumulate: each sync lists recent additions; indicators stay
	// until their expiry.
	modeAccumulate
	modeKEV   // the KEV catalog
	modeFiles // files in data_dir: the IEEE registries, the IP databases
)

// maxIndicatorsPerFeed bounds one feed's indicators in memory and in the
// store (invariant I8). The largest feed, the AbuseIPDB free list, holds
// 10,000. At the cap, all four indicator feeds take about 70 MiB of heap,
// inside the unit's GOMEMLIMIT of 300 MiB.
const maxIndicatorsPerFeed = 100_000

// feedOutput is one sync's parsed result.
type feedOutput struct {
	indicators []store.IndicatorKey
	skipped    int // entries refused: malformed, internal, or below a confidence floor
	kev        []store.KEVRow
	files      [][]byte // in the order of the feed's file names
	inFiles    int      // entries in them, once checked
}

func (o *feedOutput) entries() int {
	switch {
	case o.kev != nil:
		return len(o.kev)
	case o.files != nil:
		return o.inFiles
	}
	return len(o.indicators)
}

// feedInput is what a fetch may use besides its connector.
type feedInput struct {
	now         time.Time
	lastSuccess time.Time // zero: never synced
}

// feedImpl is a feed LFA implements.
type feedImpl struct {
	mode feedMode
	// ttl is how long an indicator lives after the last sync that listed
	// it, so a feed that stops syncing does not leave stale data matching.
	ttl time.Duration
	// allowEmpty accepts a sync that lists nothing. Otherwise an empty
	// result is a failure, and the previous set stays.
	allowEmpty bool
	sets       []string
	files      []string // modeFiles: their names in data_dir
	fetch      func(context.Context, *Connector, feedInput) (*feedOutput, error)
}

var feeds = map[string]feedImpl{
	"threatfox": {mode: modeAccumulate, ttl: 30 * 24 * time.Hour, sets: []string{"threatfox_ip", "threatfox_domain"}, fetch: fetchThreatFox},
	"urlhaus":   {mode: modeReplace, ttl: 7 * 24 * time.Hour, sets: []string{"urlhaus_domain"}, fetch: fetchURLhaus},
	// Feodo Tracker's lists are empty since the botnet takedowns; an empty
	// list is its normal answer (DECISIONS.md D-058).
	"feodo":               {mode: modeReplace, ttl: 7 * 24 * time.Hour, allowEmpty: true, sets: []string{"feodo_ip"}, fetch: fetchFeodo},
	"abuseipdb_blacklist": {mode: modeReplace, ttl: 7 * 24 * time.Hour, sets: []string{"abuseipdb_blacklist"}, fetch: fetchAbuseIPDBList},
	"cisa_kev":            {mode: modeKEV, fetch: fetchKEV},
	"ieee_oui":            {mode: modeFiles, files: OUIFiles, fetch: fetchFiles("text/csv", ouiBaseURL, "oui/oui.csv", "oui28/mam.csv", "oui36/oui36.csv")},
	"ip_location_db":      {mode: modeFiles, files: IPFiles, fetch: fetchFiles("application/octet-stream", ipBaseURL, "origin-asn.mmdb", "server-country.mmdb")},
}

// errFeed is a feed answer LFA could not use.
func errFeed(format string, args ...any) error { return fmt.Errorf(format, args...) }

// get sends a GET and requires 200.
func (c *Connector) get(ctx context.Context, rawURL, accept string) ([]byte, error) {
	req, err := c.request(ctx, http.MethodGet, rawURL, nil, accept)
	if err != nil {
		return nil, err
	}
	resp, err := c.do(req)
	if err != nil {
		return nil, err
	}
	if resp.status != http.StatusOK {
		return nil, errFeed("%s: HTTP %d%s", req.URL.Host, resp.status, apiDetail(resp.body))
	}
	return resp.body, nil
}

// postJSON sends a JSON body and requires 200.
func (c *Connector) postJSON(ctx context.Context, rawURL string, body any) ([]byte, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := c.request(ctx, http.MethodPost, rawURL, bytes.NewReader(b), "")
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.do(req)
	if err != nil {
		return nil, err
	}
	if resp.status != http.StatusOK {
		return nil, errFeed("%s: HTTP %d%s", req.URL.Host, resp.status, apiDetail(resp.body))
	}
	return resp.body, nil
}

// apiDetail extracts a short, printable reason from an error body: an
// abuse.ch query_status or an AbuseIPDB error detail. The text is remote
// data (I6), so it is cleaned and cut.
func apiDetail(body []byte) string {
	var v struct {
		QueryStatus string `json:"query_status"`
		Error       string `json:"error"`
		Message     string `json:"message"`
		Errors      []struct {
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	if json.Unmarshal(body, &v) != nil {
		return ""
	}
	d := v.QueryStatus
	for _, s := range []string{v.Error, v.Message} {
		if d == "" {
			d = s
		}
	}
	if d == "" && len(v.Errors) > 0 {
		d = v.Errors[0].Detail
	}
	if d = Clean(d, 120); d != "" {
		return " (" + d + ")"
	}
	return ""
}

// Clean makes remote text safe to keep and show (invariant I6): control
// and other unprintable characters are dropped, invalid UTF-8 is replaced,
// spaces are collapsed, and the result is cut to max bytes at a character
// boundary.
func Clean(s string, max int) string {
	var b strings.Builder
	space := false
	for _, r := range strings.ToValidUTF8(s, "�") {
		if unicode.IsSpace(r) {
			space = b.Len() > 0
			continue
		}
		if !unicode.IsPrint(r) {
			continue
		}
		need := utf8.RuneLen(r)
		if space {
			need++ // a space is written only with the character after it
		}
		if b.Len()+need > max {
			break
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	return b.String()
}

// abusechResponse is the envelope of abuse.ch API answers. data is a list
// when query_status is "ok", and may be a string otherwise.
type abusechResponse struct {
	QueryStatus string          `json:"query_status"`
	Data        json.RawMessage `json:"data"`
}

// threatfoxIOC is the part of a ThreatFox IOC the feed uses.
type threatfoxIOC struct {
	IOC        string `json:"ioc"`
	IOCType    string `json:"ioc_type"`
	Confidence int    `json:"confidence_level"`
}

// threatfoxMinConfidence drops IOCs ThreatFox's reporters rate below
// "high": shared hosting and CDN addresses reported as C2 would otherwise
// alert on ordinary traffic (DECISIONS.md D-058).
const threatfoxMinConfidence = 75

// fetchThreatFox asks the ThreatFox API for the IOCs of the days since the
// last success (1 to 7, its maximum) and keeps C2 addresses (ip:port) and
// domains.
func fetchThreatFox(ctx context.Context, c *Connector, in feedInput) (*feedOutput, error) {
	days := 7
	if !in.lastSuccess.IsZero() {
		gap := in.now.Sub(in.lastSuccess)
		days = min(max(int((gap+24*time.Hour-1)/(24*time.Hour)), 1), 7)
	}
	body, err := c.postJSON(ctx, threatfoxAPI, map[string]any{"query": "get_iocs", "days": days})
	if err != nil {
		return nil, err
	}
	return parseThreatFox(body)
}

func parseThreatFox(body []byte) (*feedOutput, error) {
	// The status first: data is a string when it is not "ok". Decoding
	// twice keeps a large answer from being held twice (as a RawMessage).
	var st struct {
		QueryStatus string `json:"query_status"`
	}
	if err := json.Unmarshal(body, &st); err != nil {
		return nil, errFeed("threatfox: %v", err)
	}
	if st.QueryStatus != "ok" {
		return nil, errFeed("threatfox: query_status %q", Clean(st.QueryStatus, 40))
	}
	var v struct {
		Data []threatfoxIOC `json:"data"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return nil, errFeed("threatfox: data: %v", err)
	}
	iocs := v.Data
	out := &feedOutput{}
	for _, ioc := range iocs {
		if ioc.Confidence < threatfoxMinConfidence {
			out.skipped++
			continue
		}
		switch ioc.IOCType {
		case "ip:port":
			host, _, err := net.SplitHostPort(ioc.IOC)
			if err != nil {
				host = ioc.IOC
			}
			out.addIP("threatfox_ip", host)
		case "domain":
			out.addDomain("threatfox_domain", ioc.IOC)
		default: // URLs and hashes do not match flows or DNS
		}
	}
	return out, nil
}

// addIP adds a public address to set; anything else is counted as skipped.
func (o *feedOutput) addIP(set, v string) {
	a, err := netip.ParseAddr(strings.TrimSpace(v))
	if err != nil || !IsPublic(a, nil) {
		o.skipped++
		return
	}
	o.add(set, a.Unmap().String())
}

// addDomain adds a host name to set. IP literals, single labels and
// anything that is not a host name are skipped.
func (o *feedOutput) addDomain(set, v string) {
	d := LowerASCII(strings.TrimSuffix(strings.TrimSpace(v), "."))
	if !feedHostName(d) {
		o.skipped++
		return
	}
	o.add(set, d)
}

// feedHostName accepts a lower-case host name of at least two labels of
// letters, digits, hyphens and underscores (malware hosts use them), that
// is not an IP literal.
func feedHostName(d string) bool {
	if len(d) == 0 || len(d) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}
	for _, lb := range labels {
		if lb == "" || len(lb) > 63 || lb[0] == '-' || lb[len(lb)-1] == '-' {
			return false
		}
		for i := 0; i < len(lb); i++ {
			if c := lb[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func (o *feedOutput) add(set, v string) {
	if len(o.indicators) >= maxIndicatorsPerFeed {
		o.skipped++
		return
	}
	o.indicators = append(o.indicators, store.IndicatorKey{Set: set, Value: v})
}

// fetchURLhaus downloads URLhaus's hosts file: the hosts of malware URLs
// that are online or were added in the last 48 hours, without the Tranco
// top million domains, so a malware file on a popular site does not put
// that site's domain in the set. abuse.ch file exports take the key in
// the URL path.
func fetchURLhaus(ctx context.Context, c *Connector, _ feedInput) (*feedOutput, error) {
	if c.secret == "" {
		return nil, errors.New("urlhaus: no Auth-Key")
	}
	body, err := c.get(ctx, fmt.Sprintf(urlhausExportFmt, c.secretPath()), "text/plain")
	if err != nil {
		return nil, err
	}
	return parseHostsFile(body, "urlhaus_domain")
}

// parseHostsFile reads a hosts file ("127.0.0.1 domain" lines, or bare
// domains, with # comments).
func parseHostsFile(body []byte, set string) (*feedOutput, error) {
	if !utf8.Valid(body) {
		return nil, errFeed("%s: the hosts file is not UTF-8 text", set)
	}
	out := &feedOutput{}
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 4096), 4096)
	lines := 0
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		switch len(f) {
		case 0:
			continue
		case 1:
			out.addDomain(set, f[0])
		default:
			if _, err := netip.ParseAddr(f[0]); err != nil {
				out.skipped++
				continue
			}
			for _, d := range f[1:] {
				out.addDomain(set, d)
			}
		}
		lines++
	}
	if err := sc.Err(); err != nil {
		return nil, errFeed("%s: %v", set, err)
	}
	if lines > 0 && len(out.indicators) == 0 {
		return nil, errFeed("%s: no usable entries in %d lines", set, lines)
	}
	return out, nil
}

// fetchFeodo downloads Feodo Tracker's recommended botnet C2 blocklist.
func fetchFeodo(ctx context.Context, c *Connector, _ feedInput) (*feedOutput, error) {
	body, err := c.get(ctx, feodoURL, "")
	if err != nil {
		return nil, err
	}
	return parseFeodo(body)
}

func parseFeodo(body []byte) (*feedOutput, error) {
	if b := bytes.TrimSpace(body); len(b) == 0 || b[0] != '[' {
		return nil, errFeed("feodo: not a JSON list")
	}
	var list []struct {
		IP string `json:"ip_address"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, errFeed("feodo: %v", err)
	}
	out := &feedOutput{indicators: []store.IndicatorKey{}}
	for _, e := range list {
		out.addIP("feodo_ip", e.IP)
	}
	return out, nil
}

// fetchAbuseIPDBList downloads the AbuseIPDB blacklist. The free plan
// gets the 10,000 addresses with a confidence of 100, five times a day.
func fetchAbuseIPDBList(ctx context.Context, c *Connector, _ feedInput) (*feedOutput, error) {
	body, err := c.get(ctx, abuseipdbList, "")
	if err != nil {
		return nil, err
	}
	return parseAbuseIPDBList(body)
}

func parseAbuseIPDBList(body []byte) (*feedOutput, error) {
	var v struct {
		Data []struct {
			IP string `json:"ipAddress"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return nil, errFeed("abuseipdb blacklist: %v", err)
	}
	if v.Data == nil {
		return nil, errFeed("abuseipdb blacklist: no data")
	}
	out := &feedOutput{}
	for _, e := range v.Data {
		out.addIP("abuseipdb_blacklist", e.IP)
	}
	return out, nil
}

var cvePattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

// fetchKEV downloads the CISA KEV catalog.
func fetchKEV(ctx context.Context, c *Connector, _ feedInput) (*feedOutput, error) {
	body, err := c.get(ctx, kevURL, "")
	if err != nil {
		return nil, err
	}
	return parseKEV(body)
}

func parseKEV(body []byte) (*feedOutput, error) {
	var v struct {
		Count           *int `json:"count"`
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			Vendor     string `json:"vendorProject"`
			Product    string `json:"product"`
			Name       string `json:"vulnerabilityName"`
			DateAdded  string `json:"dateAdded"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return nil, errFeed("kev: %v", err)
	}
	if v.Count == nil || *v.Count != len(v.Vulnerabilities) {
		return nil, errFeed("kev: count does not match the entries; the catalog may be cut short")
	}
	out := &feedOutput{kev: []store.KEVRow{}}
	seen := map[string]bool{}
	for _, e := range v.Vulnerabilities {
		if !cvePattern.MatchString(e.CVE) || seen[e.CVE] || e.Vendor == "" || e.Product == "" {
			out.skipped++
			continue
		}
		seen[e.CVE] = true
		out.kev = append(out.kev, store.KEVRow{
			CVE: e.CVE, VendorProject: Clean(e.Vendor, 128), Product: Clean(e.Product, 128),
			Name: Clean(e.Name, 255), DateAdded: Clean(e.DateAdded, 10), Ransomware: Clean(e.Ransomware, 16),
		})
	}
	return out, nil
}

// OUIFiles are the IEEE registries of MAC address blocks, as files in
// data_dir: MA-L (24-bit prefixes), MA-M (28 bits) and MA-S (36 bits). The
// MA-L listing gives the blocks the other two divide to the IEEE itself.
var OUIFiles = []string{"oui.csv", "mam.csv", "oui36.csv"}

// IPFiles are the databases of network owners and of countries, as files
// in data_dir (package ipinfo reads them).
var IPFiles = []string{"ip-asn.mmdb", "ip-country.mmdb"}

// fetchFiles returns a fetch that downloads each path under base. The
// syncer checks them all before replacing any file in data_dir.
func fetchFiles(accept, base string, paths ...string) func(context.Context, *Connector, feedInput) (*feedOutput, error) {
	return func(ctx context.Context, c *Connector, _ feedInput) (*feedOutput, error) {
		out := &feedOutput{}
		for _, p := range paths {
			body, err := c.get(ctx, base+p, accept)
			if err != nil {
				return nil, err
			}
			out.files = append(out.files, body)
		}
		return out, nil
	}
}
