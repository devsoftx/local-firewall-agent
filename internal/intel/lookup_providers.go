package intel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Lookup endpoints (DECISIONS.md D-059), checked against each provider's
// documentation on 2026-11-29.
const (
	abuseipdbCheck  = "https://api.abuseipdb.com/api/v2/check"
	threatfoxLookup = "https://threatfox-api.abuse.ch/api/v1/"
	bazaarLookup    = "https://mb-api.abuse.ch/api/v1/"
	nvdCVE          = "https://services.nvd.nist.gov/rest/json/cves/2.0"
)

// The connectors each tool uses (SPEC section 9).
const (
	connAbuseIPDB = "abuseipdb"
	connAbuseCH   = "abusech"
	connNVD       = "nvd"
)

// IPResult is lookup_ip's answer, from AbuseIPDB. Every string is remote
// data, cleaned (invariant I6).
type IPResult struct {
	Outcome
	IP                string `json:"ip,omitempty"`
	AbuseConfidence   int    `json:"abuse_confidence"`
	TotalReports      int    `json:"total_reports"`
	DistinctReporters int    `json:"distinct_reporters"`
	LastReported      string `json:"last_reported,omitempty"`
	CountryCode       string `json:"country_code,omitempty"`
	UsageType         string `json:"usage_type,omitempty"`
	ISP               string `json:"isp,omitempty"`
	Domain            string `json:"domain,omitempty"`
	IsTor             bool   `json:"is_tor"`
	IsWhitelisted     bool   `json:"is_whitelisted"`
}

// IP looks up a public address on AbuseIPDB (lookup_ip).
func (l *Lookups) IP(ctx context.Context, arg string) IPResult {
	arg = strings.TrimSpace(arg)
	if len(arg) > maxArgLen {
		return IPResult{Outcome: l.refuse("lookup_ip", arg, "argument too long")}
	}
	a, why := l.checkIP(arg)
	if why != "" {
		return IPResult{Outcome: l.refuse("lookup_ip", arg, why)}
	}
	ip := a.String()
	return run(ctx, l, connAbuseIPDB, ip, func(ctx context.Context, c *Connector) (IPResult, error) {
		q := url.Values{"ipAddress": {ip}, "maxAgeInDays": {"90"}}
		req, err := c.request(ctx, http.MethodGet, abuseipdbCheck+"?"+q.Encode(), nil, "")
		if err != nil {
			return IPResult{}, err
		}
		resp, err := c.do(req)
		if err != nil {
			return IPResult{}, err
		}
		if resp.status == http.StatusUnprocessableEntity {
			return IPResult{Outcome: Outcome{Status: StatusInvalid, Reason: "the provider refused the address" + apiDetail(resp.body)}}, nil
		}
		if resp.status != http.StatusOK {
			return IPResult{}, &providerError{status: resp.status, detail: apiDetail(resp.body)}
		}
		return parseAbuseIPDBCheck(resp.body, ip)
	})
}

func parseAbuseIPDBCheck(body []byte, ip string) (IPResult, error) {
	var v struct {
		Data *struct {
			Score         int     `json:"abuseConfidenceScore"`
			Country       string  `json:"countryCode"`
			Usage         string  `json:"usageType"`
			ISP           string  `json:"isp"`
			Domain        string  `json:"domain"`
			IsTor         bool    `json:"isTor"`
			IsWhitelisted *bool   `json:"isWhitelisted"`
			Total         int     `json:"totalReports"`
			Distinct      int     `json:"numDistinctUsers"`
			LastReported  *string `json:"lastReportedAt"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return IPResult{}, err
	}
	if v.Data == nil {
		return IPResult{}, errNoData
	}
	d := v.Data
	r := IPResult{Outcome: Outcome{Status: StatusOK}, IP: ip, AbuseConfidence: min(max(d.Score, 0), 100),
		TotalReports: max(d.Total, 0), DistinctReporters: max(d.Distinct, 0),
		CountryCode: Clean(d.Country, 8), UsageType: Clean(d.Usage, 64), ISP: Clean(d.ISP, 128), Domain: Clean(d.Domain, 128),
		IsTor: d.IsTor, IsWhitelisted: d.IsWhitelisted != nil && *d.IsWhitelisted}
	if d.LastReported != nil {
		r.LastReported = Clean(*d.LastReported, 40)
	}
	return r, nil
}

// IOCMatch is one record about an indicator.
type IOCMatch struct {
	Source     string   `json:"source"` // threatfox | malwarebazaar
	IOC        string   `json:"ioc,omitempty"`
	ThreatType string   `json:"threat_type,omitempty"`
	Malware    string   `json:"malware,omitempty"`
	Confidence int      `json:"confidence,omitempty"`
	FirstSeen  string   `json:"first_seen,omitempty"`
	LastSeen   string   `json:"last_seen,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	FileType   string   `json:"file_type,omitempty"`
}

// IOCResult is lookup_ioc's answer, from abuse.ch.
type IOCResult struct {
	Outcome
	Value   string     `json:"value,omitempty"`
	Kind    string     `json:"kind,omitempty"` // ip | domain | md5 | sha1 | sha256
	Matches []IOCMatch `json:"matches,omitempty"`
}

// maxIOCMatches bounds the records a lookup returns.
const maxIOCMatches = 10

// IOC looks up a public IP or domain on ThreatFox, or a file hash on
// MalwareBazaar (lookup_ioc).
func (l *Lookups) IOC(ctx context.Context, arg string) IOCResult {
	arg = strings.TrimSpace(arg)
	if len(arg) > maxArgLen {
		return IOCResult{Outcome: l.refuse("lookup_ioc", arg, "argument too long")}
	}
	var value, kind string
	if k := hashKind(arg); k != "" {
		value, kind = strings.ToLower(arg), k
	} else if _, err := netip.ParseAddr(arg); err == nil || strings.ContainsRune(arg, ':') {
		a, why := l.checkIP(arg)
		if why != "" {
			return IOCResult{Outcome: l.refuse("lookup_ioc", arg, why)}
		}
		value, kind = a.String(), "ip"
	} else {
		d, why := l.checkDomain(arg)
		if why != "" {
			return IOCResult{Outcome: l.refuse("lookup_ioc", arg, why)}
		}
		value, kind = d, "domain"
	}
	return run(ctx, l, connAbuseCH, kind+":"+value, func(ctx context.Context, c *Connector) (IOCResult, error) {
		if kind == "md5" || kind == "sha1" || kind == "sha256" {
			return bazaarInfo(ctx, c, value, kind)
		}
		return threatfoxSearch(ctx, c, value, kind)
	})
}

func threatfoxSearch(ctx context.Context, c *Connector, value, kind string) (IOCResult, error) {
	// IP indicators are stored as ip:port, so an IP is searched loosely
	// and the answers filtered to that exact address.
	body, err := c.postJSON(ctx, threatfoxLookup, map[string]any{"query": "search_ioc", "search_term": value, "exact_match": kind == "domain"})
	if err != nil {
		return IOCResult{}, err
	}
	return parseThreatFoxSearch(body, value, kind)
}

func parseThreatFoxSearch(body []byte, value, kind string) (IOCResult, error) {
	var env abusechResponse
	if err := json.Unmarshal(body, &env); err != nil {
		return IOCResult{}, err
	}
	r := IOCResult{Value: value, Kind: kind}
	switch env.QueryStatus {
	case "ok":
	case "no_result", "no_results":
		r.Status = StatusNotFound
		return r, nil
	case "illegal_search_term":
		r.Outcome = Outcome{Status: StatusInvalid, Reason: "the provider refused the search term"}
		return r, nil
	default:
		return IOCResult{}, &providerError{status: http.StatusOK, detail: " (query_status " + Clean(env.QueryStatus, 40) + ")"}
	}
	var recs []struct {
		IOC        string   `json:"ioc"`
		ThreatType string   `json:"threat_type"`
		Malware    string   `json:"malware_printable"`
		Confidence int      `json:"confidence_level"`
		FirstSeen  string   `json:"first_seen"`
		LastSeen   *string  `json:"last_seen"`
		Tags       []string `json:"tags"`
	}
	if err := json.Unmarshal(env.Data, &recs); err != nil {
		return IOCResult{}, err
	}
	for _, x := range recs {
		ioc := strings.ToLower(x.IOC)
		host := ioc
		if kind == "ip" {
			if i := strings.LastIndexByte(ioc, ':'); i > 0 && !strings.HasSuffix(ioc, "]") {
				host = strings.Trim(ioc[:i], "[]")
			}
			if a, err := netip.ParseAddr(host); err != nil || a.Unmap().String() != value {
				continue
			}
		} else if host != value {
			continue
		}
		m := IOCMatch{Source: "threatfox", IOC: Clean(x.IOC, 255), ThreatType: Clean(x.ThreatType, 64), Malware: Clean(x.Malware, 128),
			Confidence: min(max(x.Confidence, 0), 100), FirstSeen: Clean(x.FirstSeen, 40), Tags: cleanList(x.Tags, 10, 64)}
		if x.LastSeen != nil {
			m.LastSeen = Clean(*x.LastSeen, 40)
		}
		r.Matches = append(r.Matches, m)
		if len(r.Matches) == maxIOCMatches {
			break
		}
	}
	r.Status = StatusOK
	if len(r.Matches) == 0 {
		r.Status = StatusNotFound
	}
	return r, nil
}

func bazaarInfo(ctx context.Context, c *Connector, hash, kind string) (IOCResult, error) {
	form := url.Values{"query": {"get_info"}, "hash": {hash}}
	req, err := c.request(ctx, http.MethodPost, bazaarLookup, strings.NewReader(form.Encode()), "")
	if err != nil {
		return IOCResult{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.do(req)
	if err != nil {
		return IOCResult{}, err
	}
	if resp.status != http.StatusOK {
		return IOCResult{}, &providerError{status: resp.status, detail: apiDetail(resp.body)}
	}
	return parseBazaar(resp.body, hash, kind)
}

func parseBazaar(body []byte, hash, kind string) (IOCResult, error) {
	var env abusechResponse
	if err := json.Unmarshal(body, &env); err != nil {
		return IOCResult{}, err
	}
	r := IOCResult{Value: hash, Kind: kind}
	switch env.QueryStatus {
	case "ok":
	case "hash_not_found":
		r.Status = StatusNotFound
		return r, nil
	case "illegal_hash", "no_hash_provided":
		r.Outcome = Outcome{Status: StatusInvalid, Reason: "the provider refused the hash"}
		return r, nil
	default:
		return IOCResult{}, &providerError{status: http.StatusOK, detail: " (query_status " + Clean(env.QueryStatus, 40) + ")"}
	}
	var recs []struct {
		SHA256    string   `json:"sha256_hash"`
		FileType  string   `json:"file_type"`
		Signature *string  `json:"signature"`
		FirstSeen string   `json:"first_seen"`
		LastSeen  *string  `json:"last_seen"`
		Tags      []string `json:"tags"`
	}
	if err := json.Unmarshal(env.Data, &recs); err != nil {
		return IOCResult{}, err
	}
	for _, x := range recs[:min(len(recs), maxIOCMatches)] {
		m := IOCMatch{Source: "malwarebazaar", IOC: Clean(x.SHA256, 64), FileType: Clean(x.FileType, 32),
			FirstSeen: Clean(x.FirstSeen, 40), Tags: cleanList(x.Tags, 10, 64)}
		if x.Signature != nil {
			m.Malware = Clean(*x.Signature, 128)
		}
		if x.LastSeen != nil {
			m.LastSeen = Clean(*x.LastSeen, 40)
		}
		r.Matches = append(r.Matches, m)
	}
	r.Status = StatusOK
	if len(r.Matches) == 0 {
		r.Status = StatusNotFound
	}
	return r, nil
}

func cleanList(in []string, n, size int) []string {
	var out []string
	for _, s := range in {
		if s = Clean(s, size); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
		if len(out) == n {
			break
		}
	}
	return out
}

// CVSS is a CVE's score.
type CVSS struct {
	Version  string  `json:"version"`
	Score    float64 `json:"score"`
	Severity string  `json:"severity,omitempty"`
	Vector   string  `json:"vector,omitempty"`
}

// CVEKEV is the CISA KEV data NVD carries for a CVE.
type CVEKEV struct {
	Added  string `json:"added"`
	Due    string `json:"due,omitempty"`
	Name   string `json:"name,omitempty"`
	Action string `json:"action,omitempty"`
}

// CVEResult is lookup_cve's answer, from NVD.
type CVEResult struct {
	Outcome
	ID           string   `json:"id,omitempty"`
	Published    string   `json:"published,omitempty"`
	LastModified string   `json:"last_modified,omitempty"`
	VulnStatus   string   `json:"vuln_status,omitempty"`
	Description  string   `json:"description,omitempty"`
	CVSS         *CVSS    `json:"cvss,omitempty"`
	CWEs         []string `json:"cwes,omitempty"`
	KEV          *CVEKEV  `json:"kev,omitempty"`
}

var (
	cveArg     = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)
	cwePattern = regexp.MustCompile(`^CWE-[0-9]{1,6}$`)
)

// CVE looks up a CVE on NVD (lookup_cve).
func (l *Lookups) CVE(ctx context.Context, arg string) CVEResult {
	arg = strings.TrimSpace(arg)
	if len(arg) > maxArgLen {
		return CVEResult{Outcome: l.refuse("lookup_cve", arg, "argument too long")}
	}
	id := strings.ToUpper(arg)
	if !cveArg.MatchString(id) {
		return CVEResult{Outcome: l.refuse("lookup_cve", arg, "not a CVE ID like CVE-2024-12345")}
	}
	return run(ctx, l, connNVD, id, func(ctx context.Context, c *Connector) (CVEResult, error) {
		req, err := c.request(ctx, http.MethodGet, nvdCVE+"?"+url.Values{"cveIds": {id}}.Encode(), nil, "")
		if err != nil {
			return CVEResult{}, err
		}
		resp, err := c.do(req)
		if err != nil {
			return CVEResult{}, err
		}
		if resp.status == http.StatusNotFound {
			// NVD answers 404 with a message header for an ID it refuses.
			return CVEResult{Outcome: Outcome{Status: StatusInvalid, Reason: "NVD refused the ID"}, ID: id}, nil
		}
		if resp.status != http.StatusOK {
			return CVEResult{}, &providerError{status: resp.status}
		}
		return parseNVD(resp.body, id)
	})
}

type nvdMetric struct {
	Type     string `json:"type"`
	Severity string `json:"baseSeverity"` // CVSS 2 keeps it here
	Data     struct {
		Version  string  `json:"version"`
		Vector   string  `json:"vectorString"`
		Score    float64 `json:"baseScore"`
		Severity string  `json:"baseSeverity"`
	} `json:"cvssData"`
}

// nvdRecord is the part of an NVD CVE record LFA uses.
type nvdRecord struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	LastModified string `json:"lastModified"`
	VulnStatus   string `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V40 []nvdMetric `json:"cvssMetricV40"`
		V31 []nvdMetric `json:"cvssMetricV31"`
		V30 []nvdMetric `json:"cvssMetricV30"`
		V2  []nvdMetric `json:"cvssMetricV2"`
	} `json:"metrics"`
	Weaknesses []struct {
		Description []struct {
			Value string `json:"value"`
		} `json:"description"`
	} `json:"weaknesses"`
	KEVAdded  string `json:"cisaExploitAdd"`
	KEVDue    string `json:"cisaActionDue"`
	KEVAction string `json:"cisaRequiredAction"`
	KEVName   string `json:"cisaVulnerabilityName"`
}

func parseNVD(body []byte, id string) (CVEResult, error) {
	var v struct {
		TotalResults    *int `json:"totalResults"`
		Vulnerabilities []struct {
			CVE nvdRecord `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return CVEResult{}, err
	}
	if v.TotalResults == nil {
		return CVEResult{}, errNoData
	}
	r := CVEResult{ID: id}
	var cve *nvdRecord
	for i := range v.Vulnerabilities {
		if strings.EqualFold(v.Vulnerabilities[i].CVE.ID, id) {
			cve = &v.Vulnerabilities[i].CVE
			break
		}
	}
	if cve == nil {
		r.Status = StatusNotFound
		return r, nil
	}
	r.Status = StatusOK
	r.Published, r.LastModified, r.VulnStatus = Clean(cve.Published, 32), Clean(cve.LastModified, 32), Clean(cve.VulnStatus, 32)
	for _, d := range cve.Descriptions {
		if d.Lang == "en" {
			r.Description = Clean(d.Value, 1000)
			break
		}
	}
	for _, ms := range [][]nvdMetric{cve.Metrics.V40, cve.Metrics.V31, cve.Metrics.V30, cve.Metrics.V2} {
		if len(ms) == 0 {
			continue
		}
		m := ms[0]
		for _, x := range ms {
			if x.Type == "Primary" {
				m = x
				break
			}
		}
		sev := m.Data.Severity
		if sev == "" {
			sev = m.Severity
		}
		r.CVSS = &CVSS{Version: Clean(m.Data.Version, 8), Score: min(max(m.Data.Score, 0), 10), Severity: Clean(sev, 16), Vector: Clean(m.Data.Vector, 160)}
		break
	}
	for _, w := range cve.Weaknesses {
		for _, d := range w.Description {
			if cwePattern.MatchString(d.Value) && !slices.Contains(r.CWEs, d.Value) && len(r.CWEs) < 10 {
				r.CWEs = append(r.CWEs, d.Value)
			}
		}
	}
	if cve.KEVAdded != "" {
		r.KEV = &CVEKEV{Added: Clean(cve.KEVAdded, 10), Due: Clean(cve.KEVDue, 10), Name: Clean(cve.KEVName, 255), Action: Clean(cve.KEVAction, 500)}
	}
	return r, nil
}
