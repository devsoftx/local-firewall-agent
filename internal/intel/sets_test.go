package intel

import (
	"net/netip"
	"testing"
)

func TestSetAddresses(t *testing.T) {
	s, err := NewSet("203.0.113.9", "198.51.100.0/24", "2001:db8:1::/48", "2001:db8::5", "::ffff:192.0.2.0/120")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"203.0.113.9", true},
		{"203.0.113.10", false},
		{"198.51.100.200", true},
		{"::ffff:198.51.100.1", true}, // mapped matches its IPv4 form
		{"192.0.2.77", true},          // from the mapped prefix
		{"2001:db8:1:ffff::1", true},
		{"2001:db8:2::1", false},
		{"2001:db8::5", true},
		{"fe80::1%eth0", false},
	} {
		if got := s.ContainsAddr(netip.MustParseAddr(tc.addr)); got != tc.want {
			t.Errorf("ContainsAddr(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}
	if s.Len() != 5 {
		t.Errorf("Len = %d, want 5", s.Len())
	}
	if s.ContainsAddr(netip.Addr{}) {
		t.Error("the zero address matched")
	}
}

func TestSetDomains(t *testing.T) {
	s, err := NewSet("Example.COM.", "evil.example", "duckdns.org")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"example.com", true},
		{"www.EXAMPLE.com", true},
		{"a.b.example.com.", true},
		{"notexample.com", false}, // a label boundary, not a string suffix
		{"example.com.evil", false},
		{"x.evil.example", true},
		{`a\.evil.example`, false}, // labels "a.evil" and "example": not under evil.example
		{`a\046evil.example`, false},
		{`x\\.evil.example`, true}, // an escaped backslash, then a real dot
		{"com", false},
		{"", false},
		{"foo.duckdns.org", true},
	} {
		if got := s.ContainsDomain(tc.name); got != tc.want {
			t.Errorf("ContainsDomain(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestMappedAddressesStayExact: an IPv4-mapped address is that one IPv4
// address, never a prefix of every address.
func TestMappedAddressesStayExact(t *testing.T) {
	s := must(NewSet("::ffff:192.0.2.1", "::ffff:198.51.100.0/120"))
	for addr, want := range map[string]bool{
		"192.0.2.1": true, "::ffff:192.0.2.1": true, "192.0.2.2": false, "203.0.113.77": false,
		"198.51.100.9": true, "198.51.101.9": false,
	} {
		if got := s.ContainsAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("ContainsAddr(%s) = %v, want %v", addr, got, want)
		}
	}
	var b Builder
	b.AddPrefix(netip.PrefixFrom(netip.MustParseAddr("::ffff:192.0.2.1"), 32)) // a mapped address with an IPv4-sized length
	if b.Build().ContainsAddr(netip.MustParseAddr("203.0.113.77")) {
		t.Error("AddPrefix turned a short mapped prefix into 0.0.0.0/0")
	}
	if p, ok := CanonicalPrefix(netip.MustParsePrefix("::ffff:192.0.2.0/120")); !ok || p.String() != "192.0.2.0/24" {
		t.Errorf("CanonicalPrefix = %v, %v", p, ok)
	}
}

func TestDomainsFoldASCIIOnly(t *testing.T) {
	s := must(NewSet("ÉXAMPLE.COM", "kelvin.example"))
	if !s.ContainsDomain("Éxample.com") || !s.ContainsDomain("www.ÉXAMPLE.com") {
		t.Error("an entry with a non-ASCII letter does not match its own name")
	}
	if s.ContainsDomain("éxample.com") {
		t.Error("non-ASCII letters were case-folded; DNS compares them as bytes")
	}
	if s.ContainsDomain("\u212Aelvin.example") || s.ContainsDomain("Kelvin.example") {
		t.Error("the Kelvin sign matched k")
	}
	if LowerASCII("AbC-É") != "abc-É" {
		t.Errorf("LowerASCII = %q", LowerASCII("AbC-É"))
	}
}

func TestNilAndZeroSetsAreEmpty(t *testing.T) {
	var s *Set
	if s.Len() != 0 || s.ContainsAddr(netip.MustParseAddr("192.0.2.1")) || s.ContainsDomain("example.com") {
		t.Error("nil set is not empty")
	}
	var all Sets
	if all.Get("threatfox_ip").Len() != 0 {
		t.Error("zero Sets is not empty")
	}
}

func TestBuilderRejectsGarbage(t *testing.T) {
	for _, v := range []string{"", " ", "a b", "http://example.com/x", ".example.com", "a..b", "fe80::1%eth0", "::ffff:0:0/80"} {
		var b Builder
		if err := b.Add(v); err == nil {
			t.Errorf("Add(%q) accepted", v)
		}
	}
}

func TestSetsRefuseUnknownNames(t *testing.T) {
	if _, err := NewSets(map[string]*Set{"threatfox_ipp": nil}); err == nil {
		t.Error("an unknown set name was accepted")
	}
	s, err := NewSets(map[string]*Set{"owner_allow": must(NewSet("example.com"))})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := s.With("feodo_ip", must(NewSet("203.0.113.9")))
	if err != nil {
		t.Fatal(err)
	}
	if s.Get("feodo_ip") != nil || s2.Get("feodo_ip").Len() != 1 || s2.Get("owner_allow").Len() != 1 {
		t.Error("With changed the original or lost a set")
	}
}

func TestCatalog(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range Catalog() {
		if seen[s.Name] {
			t.Errorf("duplicate set %s", s.Name)
		}
		seen[s.Name] = true
		if s.Kind == 0 || s.About == "" {
			t.Errorf("%s: incomplete entry", s.Name)
		}
	}
	// SPEC section 9's sets, plus the owner allowlist and the resolvers.
	for _, n := range []string{"threatfox_ip", "threatfox_domain", "urlhaus_domain", "feodo_ip", "abusech_fp", "abuseipdb_blacklist", "owner_allow", "dns_resolvers"} {
		if !seen[n] {
			t.Errorf("catalog lacks %s", n)
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func FuzzContainsDomain(f *testing.F) {
	for _, s := range []string{"example.com", `a\.b.example.com`, `\\\.`, `\`, ".", "a..b", `x\065.example.com`} {
		f.Add(s)
	}
	set := must(NewSet("example.com", "b.example.com"))
	f.Fuzz(func(t *testing.T, name string) {
		got := set.ContainsDomain(name)
		// Whatever the input, a match means the name is example.com or
		// ends in ".example.com" (at a real boundary, so the suffix check is
		// necessary, not sufficient).
		n := normalizeDomain(name)
		if got && n != "example.com" && n != "b.example.com" && !hasSuffix(n, ".example.com") {
			t.Fatalf("%q matched", name)
		}
	})
}

func hasSuffix(s, suf string) bool { return len(s) >= len(suf) && s[len(s)-len(suf):] == suf }
