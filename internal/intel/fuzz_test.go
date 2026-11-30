package intel

import (
	"net/netip"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// FuzzFeedParsers feeds arbitrary bodies to every feed parser (feed data
// is remote and untrusted, I6). Whatever the input, a parser never panics,
// and every indicator it returns is a public address or a host name.
func FuzzFeedParsers(f *testing.F) {
	for _, name := range []string{"threatfox_iocs.json", "urlhaus_hostfile.txt", "feodo_recommended.json", "abuseipdb_blacklist.json", "kev.json"} {
		f.Add(uint8(0), fixtureBytes(name))
	}
	f.Add(uint8(1), []byte("127.0.0.1 a.example\n#x\n0.0.0.0 \t b.example c.example"))
	f.Add(uint8(0), []byte(`{"query_status":"ok","data":[{"ioc":"[::ffff:10.255.0.1]:80","ioc_type":"ip:port","confidence_level":100}]}`))
	f.Fuzz(func(t *testing.T, which uint8, body []byte) {
		var out *feedOutput
		var err error
		switch which % 5 {
		case 0:
			out, err = parseThreatFox(body)
		case 1:
			out, err = parseHostsFile(body, "urlhaus_domain")
		case 2:
			out, err = parseFeodo(body)
		case 3:
			out, err = parseAbuseIPDBList(body)
		case 4:
			out, err = parseKEV(body)
		}
		if err != nil {
			return
		}
		for _, k := range out.indicators {
			if a, err := netip.ParseAddr(k.Value); err == nil {
				if !IsPublic(a, nil) || a.String() != k.Value {
					t.Fatalf("%s holds %q", k.Set, k.Value)
				}
			} else if !feedHostName(k.Value) {
				t.Fatalf("%s holds %q", k.Set, k.Value)
			}
		}
		for _, r := range out.kev {
			if !cvePattern.MatchString(r.CVE) || !clean(r.VendorProject) || !clean(r.Product) || !clean(r.Name) {
				t.Fatalf("kev row %+v", r)
			}
		}
	})
}

// FuzzLookupArgs: an argument the checks accept is never internal (I5).
func FuzzLookupArgs(f *testing.F) {
	for _, s := range []string{"203.0.113.9", "10.255.0.1", "::ffff:192.168.0.1", "example.com", "nas.lan", "x.in-addr.arpa", "CVE-2024-12345", "e3b0c442", "1.2.3.4:80", "fe80::1%eth0"} {
		f.Add(s)
	}
	internal := staticInternal{netip.MustParsePrefix("2001:db8:1234::/48")}
	l := NewLookups(&Registry{byID: map[string]*Connector{}}, LookupOptions{Internal: internal, LocalDomains: []string{"lan", "corp.example"}, Logger: discardLogger()})
	f.Fuzz(func(t *testing.T, arg string) {
		if a, why := l.checkIP(arg); why == "" {
			if !IsPublic(a, internal) || a.Zone() != "" || a.Is4In6() {
				t.Fatalf("checkIP accepted %q as %v", arg, a)
			}
		}
		if d, why := l.checkDomain(arg); why == "" {
			if strings.Count(d, ".") < 1 || d != strings.ToLower(d) || strings.HasSuffix(d, ".lan") || strings.HasSuffix(d, ".arpa") ||
				strings.HasSuffix(d, ".corp.example") || strings.HasSuffix(d, ".local") {
				t.Fatalf("checkDomain accepted %q as %q", arg, d)
			}
			if _, err := netip.ParseAddr(d); err == nil {
				t.Fatalf("checkDomain accepted an address %q", d)
			}
		}
	})
}

// FuzzLookupParsers: provider answers never panic the parsers, and what
// they return is clean text.
func FuzzLookupParsers(f *testing.F) {
	for _, name := range []string{"abuseipdb_check.json", "threatfox_search_ip.json", "threatfox_no_result.json", "bazaar_info.json", "nvd_cve.json", "nvd_empty.json"} {
		f.Add(uint8(0), fixtureBytes(name))
	}
	f.Fuzz(func(t *testing.T, which uint8, body []byte) {
		var texts []string
		switch which % 4 {
		case 0:
			r, err := parseAbuseIPDBCheck(body, "203.0.113.9")
			if err == nil {
				texts = append(texts, r.ISP, r.Domain, r.UsageType, r.CountryCode, r.LastReported)
				if r.AbuseConfidence < 0 || r.AbuseConfidence > 100 {
					t.Fatalf("confidence %d", r.AbuseConfidence)
				}
			}
		case 1:
			r, err := parseThreatFoxSearch(body, "203.0.113.10", "ip")
			if err == nil {
				for _, m := range r.Matches {
					texts = append(texts, m.IOC, m.Malware, m.ThreatType, m.FirstSeen, m.LastSeen)
					texts = append(texts, m.Tags...)
				}
				if len(r.Matches) > maxIOCMatches {
					t.Fatalf("%d matches", len(r.Matches))
				}
			}
		case 2:
			r, err := parseBazaar(body, "d41d8cd98f00b204e9800998ecf8427e", "md5")
			if err == nil {
				for _, m := range r.Matches {
					texts = append(texts, m.IOC, m.Malware, m.FileType, m.FirstSeen, m.LastSeen)
				}
			}
		case 3:
			r, err := parseNVD(body, "CVE-2026-10001")
			if err == nil {
				texts = append(texts, r.Description, r.VulnStatus, r.Published)
				if r.CVSS != nil && (r.CVSS.Score < 0 || r.CVSS.Score > 10) {
					t.Fatalf("score %v", r.CVSS.Score)
				}
			}
		}
		for _, s := range texts {
			if !clean(s) {
				t.Fatalf("unclean text %q", s)
			}
		}
	})
}

// clean reports whether s is what Clean produces: valid UTF-8, printable,
// no leading or doubled spaces.
func clean(s string) bool {
	if !utf8.ValidString(s) || strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ") || strings.Contains(s, "  ") {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func FuzzClean(f *testing.F) {
	f.Add("hello\x1b[31m world\u202e", 20)
	f.Fuzz(func(t *testing.T, s string, max int) {
		max = max%300 + 1
		if max < 1 {
			max = -max + 1
		}
		got := Clean(s, max)
		if len(got) > max || !clean(got) {
			t.Fatalf("Clean(%q, %d) = %q", s, max, got)
		}
	})
}

// fixtureBytes reads a fixture for a fuzz seed; missing fixtures seed
// nothing.
func fixtureBytes(name string) []byte {
	b, _ := readFixture(name)
	return b
}
