package intel

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Kind says what a set holds: addresses (and prefixes), domain names, or
// both.
type Kind uint8

// Set kinds.
const (
	KindIP Kind = 1 << iota
	KindDomain
)

// Has reports whether k includes all of o.
func (k Kind) Has(o Kind) bool { return k&o == o }

func (k Kind) String() string {
	switch k {
	case KindIP:
		return "IP addresses"
	case KindDomain:
		return "domain names"
	case KindIP | KindDomain:
		return "IP addresses and domain names"
	}
	return fmt.Sprintf("Kind(%d)", uint8(k))
}

// SetInfo describes an indicator set that rules may name with in_set.
type SetInfo struct {
	Name  string
	Kind  Kind
	Feed  bool   // filled by feed sync (M4); empty means not synced yet
	About string // one line, for messages
}

// catalog lists the known sets (SPEC sections 8 and 9). An in_set naming
// any other set is invalid.
var catalog = []SetInfo{
	{Name: "threatfox_ip", Kind: KindIP, Feed: true, About: "abuse.ch ThreatFox IP indicators"},
	{Name: "threatfox_domain", Kind: KindDomain, Feed: true, About: "abuse.ch ThreatFox domain indicators"},
	{Name: "urlhaus_domain", Kind: KindDomain, Feed: true, About: "abuse.ch URLhaus malware hosts"},
	{Name: "feodo_ip", Kind: KindIP, Feed: true, About: "abuse.ch Feodo Tracker botnet C2 IPs"},
	{Name: "abuseipdb_blacklist", Kind: KindIP, Feed: true, About: "AbuseIPDB blacklist"},
	{Name: "abusech_fp", Kind: KindIP | KindDomain, Feed: true, About: "abuse.ch false-positive list"},
	{Name: "owner_allow", Kind: KindIP | KindDomain, About: "the owner's allowlist"},
	{Name: "dns_resolvers", Kind: KindIP, About: "the configured DNS resolvers (dns_resolvers in config)"},
}

// Catalog returns the known sets, in a fixed order.
func Catalog() []SetInfo { return slices.Clone(catalog) }

// Known returns the catalog entry for name.
func Known(name string) (SetInfo, bool) {
	for _, s := range catalog {
		if s.Name == name {
			return s, true
		}
	}
	return SetInfo{}, false
}

// Set is an immutable set of addresses, prefixes and domain names. A nil
// *Set is empty. Safe for concurrent reads.
type Set struct {
	prefixes map[netip.Prefix]struct{} // masked; an address is a /32 or /128
	bits4    []int                     // prefix lengths present, IPv4
	bits6    []int                     // and IPv6
	domains  map[string]struct{}       // lower case, no trailing dot
}

// Len returns the number of entries.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.prefixes) + len(s.domains)
}

// ContainsAddr reports whether a is in the set, as an address or inside a
// prefix. IPv4-mapped IPv6 addresses match their IPv4 form.
func (s *Set) ContainsAddr(a netip.Addr) bool {
	if s == nil || len(s.prefixes) == 0 || !a.IsValid() {
		return false
	}
	a = a.Unmap().WithZone("")
	bits := s.bits6
	if a.Is4() {
		bits = s.bits4
	}
	for _, b := range bits {
		p, err := a.Prefix(b)
		if err == nil {
			if _, ok := s.prefixes[p]; ok {
				return true
			}
		}
	}
	return false
}

// ContainsDomain reports whether name, or a domain it is under, is in the
// set: an entry example.com matches example.com and www.example.com. name
// is in DNS presentation format (DECISIONS.md D-016), so an escaped dot
// inside a label ("a\.example.com" is the two labels "a.example" and "com")
// is not a boundary. Comparison ignores ASCII case.
func (s *Set) ContainsDomain(name string) bool {
	if s == nil || len(s.domains) == 0 {
		return false
	}
	name = normalizeDomain(name)
	for name != "" {
		if _, ok := s.domains[name]; ok {
			return true
		}
		name = parentDomain(name)
	}
	return false
}

// parentDomain strips the first label of a presentation-format name, or
// returns "" for a single label.
func parentDomain(name string) string {
	for i := 0; i < len(name); i++ {
		switch name[i] {
		case '\\':
			i++ // the escaped byte; a \DDD escape's digits are never dots
		case '.':
			return name[i+1:]
		}
	}
	return ""
}

func normalizeDomain(name string) string { return LowerASCII(strings.TrimSuffix(name, ".")) }

// LowerASCII lower-cases ASCII letters only. DNS names compare that way
// (RFC 4343), and the sensor folds them the same way; full Unicode folding
// would make the Kelvin sign match "k".
func LowerASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if c := b[j]; c >= 'A' && c <= 'Z' {
					b[j] = c + 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// CanonicalPrefix returns p in the form sets and rules compare: an
// IPv4-mapped prefix of /96 or longer becomes the IPv4 prefix it covers,
// with the host bits cleared and no zone. A mapped prefix shorter than /96
// covers more than mapped addresses and is refused (ok false).
func CanonicalPrefix(p netip.Prefix) (netip.Prefix, bool) {
	if !p.IsValid() || p.Addr().Zone() != "" {
		return netip.Prefix{}, false
	}
	a, bits := p.Addr(), p.Bits()
	if a.Is4In6() {
		if bits < 96 {
			return netip.Prefix{}, false
		}
		a, bits = a.Unmap(), bits-96
	}
	q, err := a.Prefix(bits)
	return q, err == nil
}

// Builder collects a set's entries. The zero value is ready to use.
type Builder struct {
	prefixes map[netip.Prefix]struct{}
	domains  map[string]struct{}
}

// maxDomainLen is the longest name accepted, in presentation format: 255
// bytes, as the sensor cuts names (DECISIONS.md D-016).
const maxDomainLen = 255

// Add adds an address ("203.0.113.9"), a prefix ("198.51.100.0/24"), or a
// domain name ("example.com"). Addresses with a zone and IPv4-mapped
// prefixes shorter than /96 are refused.
func (b *Builder) Add(v string) error {
	v = strings.TrimSpace(v)
	if a, err := netip.ParseAddr(v); err == nil {
		if a.Zone() != "" {
			return fmt.Errorf("%q: an address with a zone cannot be an indicator", v)
		}
		b.AddPrefix(netip.PrefixFrom(a, a.BitLen()))
		return nil
	}
	if p, err := netip.ParsePrefix(v); err == nil {
		if _, ok := CanonicalPrefix(p); !ok {
			return fmt.Errorf("%q: an IPv4-mapped prefix must be /96 or longer", v)
		}
		b.AddPrefix(p)
		return nil
	}
	d := normalizeDomain(v)
	if d == "" || len(d) > maxDomainLen || strings.ContainsAny(d, " \t\r\n/") || strings.HasPrefix(d, ".") || strings.Contains(d, "..") {
		return fmt.Errorf("%q is not an address, a prefix or a domain name", v)
	}
	if b.domains == nil {
		b.domains = map[string]struct{}{}
	}
	b.domains[d] = struct{}{}
	return nil
}

// Canonical returns v in the form a set stores it, and its kind: an
// address ("203.0.113.9"), a prefix ("198.51.100.0/24") or a domain name
// ("example.com"), with the same checks as Add.
func Canonical(v string) (string, Kind, error) {
	var b Builder
	if err := b.Add(v); err != nil {
		return "", 0, err
	}
	for p := range b.prefixes {
		if p.IsSingleIP() {
			return p.Addr().String(), KindIP, nil
		}
		return p.String(), KindIP, nil
	}
	for d := range b.domains {
		return d, KindDomain, nil
	}
	return "", 0, fmt.Errorf("%q is not an address, a prefix or a domain name", v)
}

// AddPrefix adds a prefix; an address is a prefix of full length. A prefix
// CanonicalPrefix refuses is ignored.
func (b *Builder) AddPrefix(p netip.Prefix) {
	q, ok := CanonicalPrefix(p)
	if !ok {
		return
	}
	if b.prefixes == nil {
		b.prefixes = map[netip.Prefix]struct{}{}
	}
	b.prefixes[q] = struct{}{}
}

// Build returns the set. The builder may be reused; the set is not affected.
func (b *Builder) Build() *Set {
	s := &Set{prefixes: map[netip.Prefix]struct{}{}, domains: map[string]struct{}{}}
	seen4, seen6 := map[int]bool{}, map[int]bool{}
	for p := range b.prefixes {
		s.prefixes[p] = struct{}{}
		if p.Addr().Is4() {
			if !seen4[p.Bits()] {
				seen4[p.Bits()] = true
				s.bits4 = append(s.bits4, p.Bits())
			}
		} else if !seen6[p.Bits()] {
			seen6[p.Bits()] = true
			s.bits6 = append(s.bits6, p.Bits())
		}
	}
	// Longest first, so the common case (an exact address) is tried first.
	slices.SortFunc(s.bits4, func(a, b int) int { return b - a })
	slices.SortFunc(s.bits6, func(a, b int) int { return b - a })
	for d := range b.domains {
		s.domains[d] = struct{}{}
	}
	return s
}

// NewSet builds a set from values (see Builder.Add).
func NewSet(values ...string) (*Set, error) {
	var b Builder
	for _, v := range values {
		if err := b.Add(v); err != nil {
			return nil, err
		}
	}
	return b.Build(), nil
}

// Sets is an immutable snapshot of named sets, swapped whole when a feed
// syncs (SPEC section 9). The zero value has every set empty.
type Sets struct {
	m map[string]*Set
}

// NewSets returns a snapshot holding m's sets. Names outside the catalog
// are an error, so a typo cannot hide a set from the rules.
func NewSets(m map[string]*Set) (Sets, error) {
	out := Sets{m: make(map[string]*Set, len(m))}
	for name, s := range m {
		if _, ok := Known(name); !ok {
			return Sets{}, fmt.Errorf("unknown indicator set %q", name)
		}
		out.m[name] = s
	}
	return out, nil
}

// Get returns the named set; nil (empty) when absent.
func (s Sets) Get(name string) *Set { return s.m[name] }

// Synced reports whether the snapshot holds the named set, even an empty
// one: a feed that synced and listed nothing (Feodo Tracker, for one) is
// not the same as a feed that never synced.
func (s Sets) Synced(name string) bool {
	_, ok := s.m[name]
	return ok
}

// Names returns the names of the sets the snapshot holds, sorted.
func (s Sets) Names() []string {
	out := make([]string, 0, len(s.m))
	for n := range s.m {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// With returns a copy of s with name set to set.
func (s Sets) With(name string, set *Set) (Sets, error) {
	m := make(map[string]*Set, len(s.m)+1)
	for k, v := range s.m {
		m[k] = v
	}
	m[name] = set
	return NewSets(m)
}
