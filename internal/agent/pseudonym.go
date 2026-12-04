package agent

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"

	"github.com/devsoftx/local-firewall-agent/internal/identity"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
)

// Pseudonym kinds (SPEC section 10).
const (
	kindDevice = "device" // a MAC: a device on the home network
	kindHost   = "host"   // an internal address
	kindName   = "name"   // an internal name: hostname, label, mDNS or SSDP name, local-domain or reverse name
)

// maxPseudonyms bounds one job's table (invariant I8). Past it, internal
// identifiers become redacted, with no way back.
const maxPseudonyms = 2048

// redacted stands for an internal identifier past maxPseudonyms.
const redacted = "internal-redacted"

// internalSuffixes are names that never leave the home, besides the
// configured local domains: special-use and common local suffixes, and
// home routers' default domains.
var internalSuffixes = []string{
	"local", "localhost", "localdomain", "internal", "lan", "home", "home.arpa", "corp", "intranet", "private",
	"localnet", "workgroup", "fritz.box",
}

// Pseudonyms replaces one job's internal identifiers with stable
// pseudonyms (device-7, host-3, name-12) before anything reaches a prompt,
// and maps them back in the answer (SPEC section 10, invariant I5).
// Internal identifiers are internal addresses, MACs, DHCP hostnames, mDNS
// and SSDP names, owner-set labels, and internal names: names under local
// domains, names of internal addresses, and reverse-lookup names of
// internal addresses. Vendor, class and model appear as they are. Not safe
// for concurrent use.
type Pseudonyms struct {
	internal intel.Internal
	suffixes []string // lower case, longest first
	toPseudo map[string]string
	toReal   map[string]string
	n        map[string]int

	// What the job knows is the home's, beyond the internal set: the
	// addresses and MACs of the inventory's devices and of the LAN side of
	// events, and the exact names of devices. The internal set holds only
	// what the sensor learned since it started, and a rotated ISP prefix
	// leaves it (D-069).
	lanAddrs map[netip.Addr]bool
	macs     map[string]string // 12 hex digits -> canonical MAC
	names    map[string]bool   // lower case
	nameRE   *regexp.Regexp
	stale    bool
	suffixRE *regexp.Regexp
}

// maxKnown bounds the registered names, addresses and MACs of a job.
const maxKnown = 1 << 16

// NewPseudonyms returns an empty table. internal is the home's internal
// address set (nil: the fixed private ranges only); localDomains are the
// configured local_domains.
func NewPseudonyms(internal intel.Internal, localDomains []string) *Pseudonyms {
	suffixes := slices.Clone(internalSuffixes)
	for _, d := range localDomains {
		if d = strings.Trim(intel.LowerASCII(strings.TrimSpace(d)), "."); d != "" && !slices.Contains(suffixes, d) {
			suffixes = append(suffixes, d)
		}
	}
	slices.SortFunc(suffixes, func(a, b string) int { return len(b) - len(a) })
	alt := make([]string, 0, len(suffixes)+2)
	for _, s := range suffixes {
		alt = append(alt, regexp.QuoteMeta(s))
	}
	alt = append(alt, `in-addr\.arpa`, `ip6\.arpa`)
	return &Pseudonyms{
		internal: internal, suffixes: suffixes,
		toPseudo: map[string]string{}, toReal: map[string]string{}, n: map[string]int{},
		lanAddrs: map[netip.Addr]bool{}, macs: map[string]string{}, names: map[string]bool{},
		suffixRE: regexp.MustCompile(`(?i)\b(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:` + strings.Join(alt, "|") + `)\b\.?`),
	}
}

// Len is the number of pseudonyms handed out.
func (p *Pseudonyms) Len() int { return len(p.toReal) }

func (p *Pseudonyms) known() int { return len(p.lanAddrs) + len(p.macs) + len(p.names) }

func (p *Pseudonyms) pseudo(kind, canonical, real string) string {
	key := kind + "\x00" + canonical
	if v, ok := p.toPseudo[key]; ok {
		return v
	}
	if len(p.toPseudo) >= maxPseudonyms {
		return redacted
	}
	p.n[kind]++
	v := kind + "-" + strconv.Itoa(p.n[kind])
	p.toPseudo[key] = v
	p.toReal[v] = real
	return v
}

// Real returns what a pseudonym of kind stands for.
func (p *Pseudonyms) Real(pseudonym, kind string) (string, bool) {
	if !strings.HasPrefix(pseudonym, kind+"-") {
		return "", false
	}
	v, ok := p.toReal[pseudonym]
	return v, ok
}

// AddLANAddr registers an address as the home's, whatever the internal set
// says: a device's address, or the LAN side of an event.
func (p *Pseudonyms) AddLANAddr(a netip.Addr) {
	a = a.Unmap().WithZone("")
	if a.IsValid() && !a.IsMulticast() && !a.IsLoopback() && !a.IsUnspecified() && p.known() < maxKnown {
		p.lanAddrs[a] = true
	}
}

// AddMAC registers a device's MAC, so that Text finds it also written
// without separators or in dotted form.
func (p *Pseudonyms) AddMAC(s string) {
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 || p.known() >= maxKnown {
		return
	}
	p.macs[strings.ReplaceAll(hw.String(), ":", "")] = hw.String()
}

// MAC returns the pseudonym of a MAC address. Text that is not a MAC is
// treated as an internal name.
func (p *Pseudonyms) MAC(s string) string {
	if s == "" {
		return ""
	}
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return p.pseudo(kindName, intel.LowerASCII(s), s)
	}
	return p.pseudo(kindDevice, hw.String(), hw.String())
}

// internalAddr reports addresses that identify the home: the registered
// LAN addresses, internal ones (SPEC section 6), and any other unicast
// address that is not public, such as private, link-local and carrier-NAT
// addresses. Multicast, broadcast, loopback and unspecified addresses say
// nothing about the home and stay.
func (p *Pseudonyms) internalAddr(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if !a.IsValid() || a.IsMulticast() || a.IsLoopback() || a.IsUnspecified() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	return p.lanAddrs[a] || !intel.IsPublic(a, p.internal)
}

// Addr returns the pseudonym of an internal address, or the address.
func (p *Pseudonyms) Addr(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	a = a.Unmap().WithZone("")
	if p.internalAddr(a) {
		return p.pseudo(kindHost, a.String(), a.String())
	}
	return a.String()
}

// Name returns the pseudonym of an internal DNS name, or the name with
// any internal identifier in it replaced.
func (p *Pseudonyms) Name(s string) string {
	d := strings.TrimSuffix(intel.LowerASCII(strings.TrimSpace(s)), ".")
	if d == "" {
		return p.Text(s)
	}
	if a, ok := parseAddr(d); ok {
		return p.Addr(a)
	}
	if p.internalName(d) {
		return p.pseudo(kindName, d, s)
	}
	return p.Text(s)
}

// internalName reports single-label names, registered names, names under
// a local or special-use suffix, names that spell an internal IPv4 address
// with dashes (192-168-1-20.example.direct), and reverse-lookup names that
// are not of a public address.
func (p *Pseudonyms) internalName(d string) bool {
	if !strings.Contains(d, ".") || p.names[d] {
		return true
	}
	for _, s := range p.suffixes {
		if d == s || strings.HasSuffix(d, "."+s) {
			return true
		}
	}
	if strings.HasSuffix(d, ".in-addr.arpa") || strings.HasSuffix(d, ".ip6.arpa") || d == "in-addr.arpa" || d == "ip6.arpa" {
		a, ok := reverseAddr(d)
		return !ok || p.internalAddr(a) || !intel.IsPublic(a, p.internal)
	}
	for _, m := range dashedV4.FindAllString(d, -1) {
		if a, ok := parseAddr(strings.ReplaceAll(m, "-", ".")); ok && p.internalAddr(a) {
			return true
		}
	}
	return false
}

// IsInternal reports whether a lookup argument is, or holds, what this job
// treats as internal: a pseudonym, an internal address, or an internal
// name. Lookups check their own arguments too (M4); this also covers what
// only the job knows, such as a device's address in a prefix the ISP has
// since rotated.
func (p *Pseudonyms) IsInternal(s string) bool {
	s = strings.TrimSpace(s)
	if pseudoArg.MatchString(s) || strings.Contains(s, redacted) {
		return true
	}
	d := strings.TrimSuffix(intel.LowerASCII(s), ".")
	if a, ok := parseAddr(d); ok {
		return p.internalAddr(a)
	}
	return d != "" && p.internalName(d)
}

var pseudoArg = regexp.MustCompile(`(?i)\b(device|host|name)[-_][0-9]+\b`)

// parseAddr parses an address, also with leading zeros in IPv4 octets
// (192.168.001.010), which netip refuses.
func parseAddr(s string) (netip.Addr, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().WithZone(""), true
	}
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return netip.Addr{}, false
	}
	var b [4]byte
	for i, part := range parts {
		v, err := strconv.ParseUint(part, 10, 8)
		if err != nil || part == "" || len(part) > 3 {
			return netip.Addr{}, false
		}
		b[i] = byte(v)
	}
	return netip.AddrFrom4(b), true
}

// reverseAddr decodes a full reverse-lookup name.
func reverseAddr(d string) (netip.Addr, bool) {
	if v4, ok := strings.CutSuffix(d, ".in-addr.arpa"); ok {
		parts := strings.Split(v4, ".")
		if len(parts) != 4 {
			return netip.Addr{}, false
		}
		slices.Reverse(parts)
		return parseAddr(strings.Join(parts, "."))
	}
	if v6, ok := strings.CutSuffix(d, ".ip6.arpa"); ok {
		parts := strings.Split(v6, ".")
		if len(parts) != 32 {
			return netip.Addr{}, false
		}
		var b [16]byte
		for i, n := range parts {
			if len(n) != 1 {
				return netip.Addr{}, false
			}
			v, err := strconv.ParseUint(n, 16, 8)
			if err != nil {
				return netip.Addr{}, false
			}
			pos := 31 - i // nibbles come least significant first
			if pos%2 == 0 {
				b[pos/2] |= byte(v) << 4
			} else {
				b[pos/2] |= byte(v)
			}
		}
		return netip.AddrFrom16(b), true
	}
	return netip.Addr{}, false
}

// registerName adds an exact internal string, such as a DHCP hostname or
// an owner's label, for Text to replace wherever it stands alone. It hands
// out no pseudonym until one is needed. Names shorter than three
// characters, or made of digits and punctuation only, are too common to
// look for in text.
func (p *Pseudonyms) registerName(s string) {
	low := strings.ToLower(strings.TrimSpace(s))
	if utf8.RuneCountInString(low) < 3 || !strings.ContainsFunc(low, unicode.IsLetter) || p.names[low] || p.known() >= maxKnown {
		return
	}
	// "iPhone", the default name of every iPhone, says nothing about the
	// home, and replacing it would hide the product from the agent.
	if identity.ProductName(low) {
		return
	}
	p.names[low] = true
	p.stale = true
	// Text changes pseudonym-shaped parts before it looks for names, so the
	// changed form is registered too.
	if alt := neutralize(low); alt != low {
		p.names[alt] = true
	}
}

// registerFriendly registers the friendly name a device announces. One that
// is also a public domain name is not looked for elsewhere: any device on
// the LAN could otherwise name itself after a destination, and hide it from
// the agent and its lookups.
func (p *Pseudonyms) registerFriendly(s string) {
	if !publicDomain(s) {
		p.registerName(s)
	}
}

func publicDomain(s string) bool {
	d := strings.TrimSuffix(intel.LowerASCII(strings.TrimSpace(s)), ".")
	if !strings.Contains(d, ".") || strings.ContainsFunc(d, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return false
	}
	_, icann := publicsuffix.PublicSuffix(d)
	return icann
}

// AddFriendly returns the pseudonym of a friendly name.
func (p *Pseudonyms) AddFriendly(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	p.registerFriendly(s)
	return p.pseudo(kindName, strings.ToLower(s), s)
}

// AddName registers an exact internal string and returns its pseudonym.
func (p *Pseudonyms) AddName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	p.registerName(s)
	return p.pseudo(kindName, strings.ToLower(s), s)
}

var (
	// lookalike finds text shaped like a pseudonym, in any case.
	lookalike = regexp.MustCompile(`(?i)(?:device|host|name)-[0-9]+`)
	// ours finds the pseudonyms this table hands out.
	ours     = regexp.MustCompile(`(?:device|host|name)-[0-9]+`)
	macRE    = regexp.MustCompile(`(?i)\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b`)
	macDots  = regexp.MustCompile(`(?i)\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b`)
	macBare  = regexp.MustCompile(`(?i)\b[0-9a-f]{12}\b`)
	ipv6RE   = regexp.MustCompile(`(?i)[0-9a-f]*(?::[0-9a-f]*){2,9}(?:(?:\.[0-9]{1,3}){3})?(?:%[0-9a-z]+)?`)
	ipv4RE   = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)
	dashedV4 = regexp.MustCompile(`\b[0-9]{1,3}(?:-[0-9]{1,3}){3}\b`)
	urlHost  = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]{0,15}://)([a-z0-9_-]{1,63})([:/?#]|$)`)
)

func neutralize(s string) string {
	return replaceBounded(s, lookalike, pseudoEdge, func(m string) string { return strings.Replace(m, "-", "_", 1) })
}

// Text replaces the internal identifiers in free text. Text that merely
// looks like a pseudonym is changed first (device-7 becomes device_7), so
// hostile input cannot pose as one and be mapped back to a real
// identifier. Then come, in order: single-label hosts in URLs, internal
// IPv6 and IPv4 addresses, MACs, internal names, and last the registered
// names, so a name can never split an address or a longer name.
func (p *Pseudonyms) Text(s string) string {
	if s == "" {
		return s
	}
	s = neutralize(s)
	s = urlHost.ReplaceAllStringFunc(s, func(m string) string {
		sub := urlHost.FindStringSubmatch(m)
		return sub[1] + p.pseudo(kindName, intel.LowerASCII(sub[2]), sub[2]) + sub[3]
	})
	s = ipv6RE.ReplaceAllStringFunc(s, p.ipv6Token)
	s = ipv4RE.ReplaceAllStringFunc(s, func(m string) string {
		if a, ok := parseAddr(m); ok && p.internalAddr(a) {
			return p.Addr(a)
		}
		return m
	})
	s = dashedV4.ReplaceAllStringFunc(s, func(m string) string {
		if a, ok := parseAddr(strings.ReplaceAll(m, "-", ".")); ok && p.internalAddr(a) {
			return p.Addr(a)
		}
		return m
	})
	s = macRE.ReplaceAllStringFunc(s, p.MAC)
	if len(p.macs) > 0 {
		known := func(m string) string {
			if mac, ok := p.macs[strings.ToLower(strings.ReplaceAll(m, ".", ""))]; ok {
				return p.MAC(mac)
			}
			return m
		}
		s = macDots.ReplaceAllStringFunc(s, known)
		s = macBare.ReplaceAllStringFunc(s, known)
	}
	s = p.suffixRE.ReplaceAllStringFunc(s, func(m string) string {
		d := strings.TrimSuffix(intel.LowerASCII(m), ".")
		if !p.internalName(d) {
			return m
		}
		return p.pseudo(kindName, d, strings.TrimSuffix(m, "."))
	})
	if len(p.names) > 0 {
		s = p.replaceNames(s)
	}
	return s
}

// ipv6Token replaces an IPv6-looking token when it holds an internal
// address: as it is, without trailing colons or dots, with a /prefix
// left to follow, or with a port glued on without brackets.
func (p *Pseudonyms) ipv6Token(m string) string {
	try := func(core string) (string, bool) {
		a, err := netip.ParseAddr(strings.Trim(core, "[]"))
		if err != nil || !p.internalAddr(a) {
			return "", false
		}
		return p.Addr(a), true
	}
	for core := m; len(core) > 1; core = core[:len(core)-1] {
		if v, ok := try(core); ok {
			return v + m[len(core):]
		}
		if last := core[len(core)-1]; last != ':' && last != '.' {
			break
		}
	}
	if i := strings.LastIndexByte(m, ':'); strings.Count(m, ":") > 7 && i > 0 {
		if v, ok := try(m[:i]); ok {
			return v + m[i:]
		}
	}
	return m
}

// replaceNames replaces registered names found in s, case-insensitively,
// where they stand alone.
func (p *Pseudonyms) replaceNames(s string) string {
	if p.stale {
		names := slices.Collect(maps.Keys(p.names))
		slices.SortFunc(names, func(a, b string) int {
			if len(a) != len(b) {
				return len(b) - len(a)
			}
			return strings.Compare(a, b)
		})
		alt := make([]string, len(names))
		for i, n := range names {
			alt[i] = regexp.QuoteMeta(n)
		}
		p.nameRE = regexp.MustCompile(`(?i)` + strings.Join(alt, "|"))
		p.stale = false
	}
	var b strings.Builder
	last := 0
	for _, m := range p.nameRE.FindAllStringIndex(s, -1) {
		if !nameEdge(s, m[0], m[1]) {
			continue
		}
		b.WriteString(s[last:m[0]])
		b.WriteString(p.pseudo(kindName, strings.ToLower(s[m[0]:m[1]]), s[m[0]:m[1]]))
		last = m[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// replaceBounded applies f to each match of re that edge says stands
// alone.
func replaceBounded(s string, re *regexp.Regexp, edge func(string, int, int) bool, f func(string) string) string {
	var b strings.Builder
	last := 0
	for _, m := range re.FindAllStringIndex(s, -1) {
		if !edge(s, m[0], m[1]) {
			continue
		}
		b.WriteString(s[last:m[0]])
		b.WriteString(f(s[m[0]:m[1]]))
		last = m[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// tokenRune reports runes that continue a word, a name or an address.
func tokenRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-'
}

// pseudoEdge reports whether a pseudonym at s[i:j] stands alone: no
// letter, digit, '_', '-' or '.' before it, none of the first four after
// it, and no '.' after it that starts another label. A port may follow.
func pseudoEdge(s string, i, j int) bool { return edge(s, i, j, false) }

// nameEdge is stricter, for registered names: neither ':' nor '@' may
// touch the name either, so a name never splits an address or an email.
func nameEdge(s string, i, j int) bool { return edge(s, i, j, true) }

func edge(s string, i, j int, strict bool) bool {
	if i > 0 {
		r, _ := utf8.DecodeLastRuneInString(s[:i])
		if tokenRune(r) || r == '.' || strict && (r == ':' || r == '@') {
			return false
		}
	}
	if j < len(s) {
		r, n := utf8.DecodeRuneInString(s[j:])
		if tokenRune(r) || strict && (r == ':' || r == '@') {
			return false
		}
		if r == '.' && j+n < len(s) {
			if next, _ := utf8.DecodeRuneInString(s[j+n:]); tokenRune(next) {
				return false
			}
		}
	}
	return true
}

// Restore maps the pseudonyms in a model's text back to what they stand
// for. Only standalone pseudonyms this table handed out are replaced.
func (p *Pseudonyms) Restore(s string) string {
	return replaceBounded(s, ours, pseudoEdge, func(m string) string {
		if v, ok := p.toReal[m]; ok {
			return v
		}
		return m
	})
}

// Scrub returns a copy of a decoded JSON value (from encoding/json into
// any) with every internal identifier replaced, choosing by object key how
// to read each string: as a MAC, an address, a DNS name, an exact internal
// name, or free text. Call Register on the value first.
func (p *Pseudonyms) Scrub(v any) any { return p.scrub("", v) }

func (p *Pseudonyms) scrub(key string, v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		// Sorted, so a job's pseudonyms are numbered the same every time.
		for _, k := range slices.Sorted(maps.Keys(x)) {
			val := x[k]
			if k == "txt" {
				if list, ok := val.([]any); ok {
					// Events stored before M9 kept whole TXT records, with
					// device names and serial numbers in free form; they stay
					// out of prompts. Since then "txt" is a mapping of the
					// keys that identify a product.
					out[k] = fmt.Sprintf("%d TXT strings omitted", len(list))
					continue
				}
			}
			if k == "data" {
				out[k] = p.answerData(val)
				continue
			}
			out[k] = p.scrub(k, val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = p.scrub(key, val)
		}
		return out
	case string:
		return p.field(key, x)
	}
	return v
}

// answerData reads a DNS answer's data: an address or a name.
func (p *Pseudonyms) answerData(v any) any {
	s, ok := v.(string)
	if !ok {
		return p.scrub("data", v)
	}
	return p.Name(s)
}

func (p *Pseudonyms) field(key, s string) string {
	switch key {
	case "device_mac", "peer_mac", "mac":
		return p.MAC(s)
	case "src_ip", "dst_ip", "resolver_ip", "requested_ip", "ip", "addresses":
		if a, ok := parseAddr(s); ok {
			return p.Addr(a)
		}
		return p.Text(s)
	case "dst_name", "qname", "sni", "name", "destination", "dst":
		return p.Name(s)
	case "hostname", "label", "usn":
		return p.AddName(s)
	case "friendly_name":
		return p.AddFriendly(s)
	case "services":
		// An mDNS service: the instance name is the device's; the service
		// type, such as _googlecast._tcp.local, says what it offers.
		if serviceType.MatchString(s) {
			return s
		}
		if inst, rest, ok := strings.Cut(s, "._"); ok {
			if serviceType.MatchString("_" + rest) {
				return p.AddName(inst) + "._" + rest
			}
			return p.AddName(inst) + "._" + p.Text(rest)
		}
		return p.Name(s)
	}
	return p.Text(s)
}

var serviceType = regexp.MustCompile(`(?i)^_[a-z0-9-]{1,63}\._(?:tcp|udp)\.local\.?$`)

// Register learns, from a decoded JSON value about to be scrubbed, what is
// the home's beyond the internal set, so that Scrub treats it so wherever
// it appears and whatever order it visits the value in:
//   - device names: hostnames, labels, SSDP USNs, mDNS instance names and
//     the friendly names devices announce;
//   - the LAN side of an event or a stored event (by its direction), a
//     device's addresses and a DHCP requested address;
//   - the names of addresses that turn out internal: a flow's dst_name, a
//     TLS hello's SNI, or a DNS answer's names.
func (p *Pseudonyms) Register(v any) {
	p.register("", v)
	p.registerNames(v)
}

func (p *Pseudonyms) register(key string, v any) {
	switch x := v.(type) {
	case map[string]any:
		if dir, ok := x["direction"].(string); ok {
			lan := map[string][]string{"egress": {"src_ip"}, "ingress": {"dst_ip"}, "lateral": {"src_ip", "dst_ip"}}[dir]
			for _, k := range lan {
				if s, ok := x[k].(string); ok {
					if a, ok := parseAddr(s); ok {
						p.AddLANAddr(a)
					}
				}
			}
		}
		for _, k := range slices.Sorted(maps.Keys(x)) {
			p.register(k, x[k])
		}
	case []any:
		for _, val := range x {
			p.register(key, val)
		}
	case string:
		switch key {
		case "hostname", "label", "usn":
			p.registerName(x)
		case "friendly_name":
			p.registerFriendly(x)
		case "services":
			if inst, _, ok := strings.Cut(x, "._"); ok {
				p.registerName(inst)
			}
		case "addresses", "requested_ip":
			if a, ok := parseAddr(x); ok {
				p.AddLANAddr(a)
			}
		case "device_mac", "peer_mac", "mac":
			p.AddMAC(x)
		}
	}
}

// registerNames registers the names that go with internal addresses. It
// runs after register, which learns the LAN addresses.
func (p *Pseudonyms) registerNames(v any) {
	switch x := v.(type) {
	case map[string]any:
		internal := func(k string) bool {
			s, ok := x[k].(string)
			if !ok {
				return false
			}
			a, ok := parseAddr(s)
			return ok && p.internalAddr(a)
		}
		if internal("dst_ip") {
			typ, _ := x["type"].(string)
			if typ != "dns_query" && typ != "dns_answer" {
				if s, ok := x["dst"].(string); ok {
					p.registerName(s)
				}
			}
			if f, ok := x["fields"].(map[string]any); ok {
				for _, k := range []string{"dst_name", "sni"} {
					if s, ok := f[k].(string); ok {
						p.registerName(s)
					}
				}
			}
		}
		if answers, ok := x["answers"].([]any); ok {
			for _, ans := range answers {
				m, ok := ans.(map[string]any)
				if !ok {
					continue
				}
				if s, ok := m["data"].(string); ok {
					if a, ok := parseAddr(s); ok && p.internalAddr(a) {
						if q, ok := x["qname"].(string); ok {
							p.registerName(strings.TrimSuffix(q, "."))
						}
						if n, ok := m["name"].(string); ok {
							p.registerName(strings.TrimSuffix(n, "."))
						}
					}
				}
			}
		}
		for _, k := range slices.Sorted(maps.Keys(x)) {
			p.registerNames(x[k])
		}
	case []any:
		for _, val := range x {
			p.registerNames(val)
		}
	}
}
