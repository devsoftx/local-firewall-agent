package inventory

import (
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/devsoftx/local-firewall-agent/internal/store"
)

//go:embed kev_aliases.yaml
var kevAliasesYAML []byte

// kevAlias maps OUI organization names to one KEV vendor.
type kevAlias struct {
	KEV string   `yaml:"kev"`
	OUI []string `yaml:"oui"`
}

// KEVMatcher matches devices against the CISA KEV catalog locally (SPEC
// section 7): the device's OUI vendor, through the alias table, to an
// entry's vendorProject, and the device's model to its product. Firmware
// is rarely visible, so a match is only ever "possible". Immutable, so
// safe for concurrent use.
type KEVMatcher struct {
	aliases  []kevAlias          // normalized
	byVendor map[string][]kevRef // normalized KEV vendor -> entries
	entries  int
}

type kevRef struct {
	cve      string
	product  string // normalized
	multiple bool   // "Multiple Products", "Multiple Routers": any model of the vendor
}

// NewKEVMatcher builds a matcher for the catalog with the embedded alias
// table.
func NewKEVMatcher(rows []store.KEVRow) (*KEVMatcher, error) {
	return newKEVMatcher(rows, kevAliasesYAML)
}

func newKEVMatcher(rows []store.KEVRow, aliasYAML []byte) (*KEVMatcher, error) {
	var aliases []kevAlias
	dec := yaml.NewDecoder(strings.NewReader(string(aliasYAML)))
	dec.KnownFields(true)
	if err := dec.Decode(&aliases); err != nil {
		return nil, fmt.Errorf("kev aliases: %w", err)
	}
	m := &KEVMatcher{byVendor: map[string][]kevRef{}, entries: len(rows)}
	for _, a := range aliases {
		if a.KEV == "" || len(a.OUI) == 0 {
			return nil, errors.New("kev aliases: each entry needs kev and oui")
		}
		n := kevAlias{KEV: normalizeName(a.KEV)}
		for _, o := range a.OUI {
			n.OUI = append(n.OUI, normalizeName(o))
		}
		m.aliases = append(m.aliases, n)
	}
	for _, r := range rows {
		v := normalizeName(r.VendorProject)
		p := normalizeName(r.Product)
		m.byVendor[v] = append(m.byVendor[v], kevRef{cve: r.CVE, product: p, multiple: strings.HasPrefix(p, "multiple ")})
	}
	return m, nil
}

// Len returns the number of catalog entries.
func (m *KEVMatcher) Len() int {
	if m == nil {
		return 0
	}
	return m.entries
}

// kevVendors returns the KEV vendors an OUI organization name maps to.
func (m *KEVMatcher) kevVendors(vendor string) []string {
	n := " " + normalizeName(vendor) + " "
	var out []string
	for _, a := range m.aliases {
		for _, o := range a.OUI {
			if strings.Contains(n, " "+o+" ") {
				out = append(out, a.KEV)
				break
			}
		}
	}
	return out
}

// Match returns the CVE IDs a device with this OUI vendor and model may be
// affected by, sorted. Without a model nothing matches: the vendor alone
// says too little (DECISIONS.md D-061).
func (m *KEVMatcher) Match(vendor, model string) []string { return m.match(vendor, model, true) }

// MatchAnnounced is Match for a model the device announces. Unlike one the
// owner typed in, it needs a digit (a generic word such as "Router" is part
// of many product names), and it does not match an entry for a vendor's
// "Multiple Products": most devices of a vendor announce some model, and
// those entries are mostly about its routers.
func (m *KEVMatcher) MatchAnnounced(vendor, model string) []string {
	if !strings.ContainsAny(model, "0123456789") {
		return nil
	}
	return m.match(vendor, model, false)
}

func (m *KEVMatcher) match(vendor, model string, multiple bool) []string {
	if m == nil || vendor == "" || strings.TrimSpace(model) == "" {
		return nil
	}
	mod := " " + normalizeName(model) + " "
	if strings.TrimSpace(mod) == "" {
		return nil
	}
	var out []string
	for _, kv := range m.kevVendors(vendor) {
		for _, ref := range m.byVendor[kv] {
			if ref.multiple && multiple || strings.Contains(" "+ref.product+" ", mod) {
				out = append(out, ref.cve)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// normalizeName lower-cases ASCII letters and turns every run of other
// characters than letters and digits into one space.
func normalizeName(s string) string {
	var b strings.Builder
	space := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
			fallthrough
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			if space && b.Len() > 0 {
				b.WriteByte(' ')
			}
			space = false
			b.WriteByte(c)
		default:
			space = true
		}
	}
	return b.String()
}
