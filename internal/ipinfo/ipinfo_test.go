package ipinfo

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/ipinfo/ipinfotest"
)

func testDB(t testing.TB, list []ipinfotest.Network) *DB {
	t.Helper()
	d, err := Open(ipinfotest.Databases(list))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestLookup(t *testing.T) {
	d := testDB(t, ipinfotest.Networks)
	for addr, want := range map[string]event.Remote{
		"192.0.2.1":            {},
		"198.51.100.255":       {ASN: 64497, Owner: "Example Cloud, Inc.", Country: "US"},
		"203.0.113.127":        {ASN: 64498, Owner: "Example Hosting", Country: "DE"},
		"203.0.113.128":        {ASN: 64499, Owner: "Example Telecom"},
		"::ffff:198.51.100.1":  {ASN: 64497, Owner: "Example Cloud, Inc.", Country: "US"},
		"2001:db8::1":          {ASN: 64496, Owner: "Example Networks", Country: "NL"},
		"2001:db8:8000::1":     {Country: "JP"},
		"8.8.8.8":              {},
		"2606:4700:4700::1111": {},
	} {
		got := d.Lookup(netip.MustParseAddr(addr))
		if want == (event.Remote{}) {
			if got != nil {
				t.Errorf("%s: %+v, want nothing", addr, got)
			}
			continue
		}
		if got == nil || *got != want {
			t.Errorf("%s: %+v, want %+v", addr, got, want)
		}
	}
	if got := d.Lookup(netip.Addr{}); got != nil {
		t.Errorf("no address: %+v", got)
	}
	if got := (*DB)(nil).Lookup(netip.MustParseAddr("198.51.100.1")); got != nil {
		t.Errorf("no database: %+v", got)
	}
}

// TestLookupCleansRemoteData: names come from a remote file (I6).
func TestLookupCleansRemoteData(t *testing.T) {
	d := testDB(t, []ipinfotest.Network{
		{Prefix: "192.0.2.0/24", ASN: 64496, Owner: "  Evil\x1b[2J\r\nNetworks\u202e ", Country: "nl"},
		{Prefix: "198.51.100.0/24", ASN: 64497, Owner: strings.Repeat("é", 200), Country: "ZZ"},
		{Prefix: "203.0.113.0/24", ASN: 64498, Owner: "", Country: "<b>"},
	})
	if got := d.Lookup(netip.MustParseAddr("192.0.2.1")); *got != (event.Remote{ASN: 64496, Owner: "Evil[2J Networks"}) {
		t.Errorf("%+v", got)
	}
	if got := d.Lookup(netip.MustParseAddr("198.51.100.1")); len(got.Owner) > maxOwner || !utf8.ValidString(got.Owner) || got.Country != "" {
		t.Errorf("%+v", got)
	}
	if got := d.Lookup(netip.MustParseAddr("203.0.113.1")); *got != (event.Remote{ASN: 64498}) {
		t.Errorf("%+v", got)
	}
}

func TestOpenRefuses(t *testing.T) {
	asn, country := ipinfotest.Databases(ipinfotest.Networks)
	v4 := ipinfotest.BuildIP("ASN", 4, map[netip.Prefix]any{netip.MustParsePrefix("192.0.2.0/24"): map[string]any{"autonomous_system_number": uint32(1)}})
	for name, b := range map[string][]byte{
		"empty": nil, "html": []byte("<html>Not found</html>"), "cut short": asn[:len(asn)/2], "IPv4 only": v4,
	} {
		if _, err := Open(b, country); err == nil || !strings.Contains(err.Error(), "network owners") {
			t.Errorf("%s as owners: %v", name, err)
		}
		if _, err := Open(asn, b); err == nil || !strings.Contains(err.Error(), "countries") {
			t.Errorf("%s as countries: %v", name, err)
		}
	}
}

// TestCheck: what a download must be before it replaces the files.
func TestCheck(t *testing.T) {
	asn, country := ipinfotest.Databases(ipinfotest.Networks)
	wrongType := ipinfotest.Build("ASN", map[netip.Prefix]any{netip.MustParsePrefix("192.0.2.0/24"): map[string]any{"autonomous_system_number": "1"}})
	for name, c := range map[string]struct {
		check func([]byte) (int, error)
		b     []byte
		n     int
		err   string
	}{
		"owners":            {CheckASN, asn, 4, ""},
		"countries":         {CheckCountry, country, 4, ""},
		"countries as ASN":  {CheckASN, country, 0, ""}, // valid, about something else: the caller asks for MinNetworks
		"ASN as countries":  {CheckCountry, asn, 0, ""},
		"without its start": {CheckASN, asn[100:], 0, "corrupt"},
		"a number as text":  {CheckASN, wrongType, 0, "cannot unmarshal"},
		"countless owners":  {CheckASN, manyNetworks(false), 0, "the search tree is not a tree"},
		"countless":         {CheckCountry, manyNetworks(false), 0, "the search tree is not a tree"},
		"countless, empty":  {CheckASN, manyNetworks(true), 0, "the search tree is not a tree"},
		"html":              {CheckCountry, []byte("<html>"), 0, "invalid MaxMind DB file"},
	} {
		n, err := c.check(c.b)
		if n != c.n || (err == nil) != (c.err == "") || err != nil && !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %d, %v; want %d, %q", name, n, err, c.n, c.err)
		}
	}
}

// TestDamagedName: bytes that are not text are only cleaned.
func TestDamagedName(t *testing.T) {
	asn, country := ipinfotest.Databases(ipinfotest.Networks)
	d, err := Open(bytes.Replace(asn, []byte("Example Cloud"), []byte("Ex\xff\xfe\x00le Cloud"), 1), country)
	if err != nil {
		t.Fatal(err)
	}
	if r := d.Lookup(netip.MustParseAddr("198.51.100.1")); r == nil || r.Owner != "Ex\ufffdle Cloud, Inc." {
		t.Errorf("%+v", r)
	}
}

// manyNetworks is a small file whose tree has 2^128 branches: both sides
// of each node lead to the next. The last node leads to the one record, or
// with empty to no record, which a walk that counts only records never
// counts.
func manyNetworks(empty bool) []byte {
	b := ipinfotest.Build("ASN", map[netip.Prefix]any{
		netip.MustParsePrefix("::1/128"): map[string]any{"autonomous_system_number": uint32(1), "country_code": "NL"},
	})
	nodes := 128
	for n := range nodes {
		right, left := b[6*n+3:6*n+6], b[6*n:6*n+3]
		switch {
		case n < nodes-1:
			copy(right, left)
		case empty:
			copy(right, []byte{0, 0, byte(nodes)}) // node_count: no record
			copy(left, right)
		default:
			copy(left, right) // the record is on the right of the last node
		}
	}
	return b
}

// FuzzOpen: any bytes either are refused or answer lookups without a
// panic, with clean text.
func FuzzOpen(f *testing.F) {
	asn, country := ipinfotest.Databases(ipinfotest.Networks)
	f.Add(asn)
	f.Add(country)
	f.Add(asn[:len(asn)-40])
	f.Add([]byte("\xab\xcd\xefMaxMind.com"))
	addrs := []netip.Addr{netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("255.255.255.255"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("::")}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, files := range [][2][]byte{{b, country}, {asn, b}} {
			d, err := Open(files[0], files[1])
			if err != nil {
				continue
			}
			for _, a := range addrs {
				if r := d.Lookup(a); r != nil {
					if len(r.Owner) > maxOwner || !utf8.ValidString(r.Owner) || strings.ContainsFunc(r.Owner, func(c rune) bool { return !unicode.IsPrint(c) }) {
						t.Fatalf("owner %q", r.Owner)
					}
					if r.Country != "" && !isCountry(r.Country) {
						t.Fatalf("country %q", r.Country)
					}
				}
			}
		}
	})
}

func BenchmarkLookup(b *testing.B) {
	d := testDB(b, ipinfotest.Networks)
	a := netip.MustParseAddr("203.0.113.9")
	b.ReportAllocs()
	for b.Loop() {
		if d.Lookup(a) == nil {
			b.Fatal("nothing")
		}
	}
}
