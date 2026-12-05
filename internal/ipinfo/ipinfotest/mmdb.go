// Package ipinfotest writes small databases in MaxMind's MMDB format, with
// made-up networks, for tests and for the soak's traffic generator. The
// real databases are never copied into the repository.
package ipinfotest

import (
	"encoding/binary"
	"fmt"
	"maps"
	"net/netip"
	"slices"
)

// Network is one made-up network.
type Network struct {
	Prefix  string
	ASN     uint32 // 0: not in the owners' database
	Owner   string
	Country string // "": not in the countries' database
}

// Networks covers the documentation ranges that the tests use as Internet
// addresses. 192.0.2.0/24 is left out: the sensor's fixtures use it for the
// home network, as 2001:db8:1::/64.
var Networks = []Network{
	{"198.51.100.0/24", 64497, "Example Cloud, Inc.", "US"},
	{"203.0.113.0/25", 64498, "Example Hosting", "DE"},
	{"203.0.113.128/25", 64499, "Example Telecom", ""},
	{"2001:db8::/33", 64496, "Example Networks", "NL"},
	{"2001:db8:8000::/33", 0, "", "JP"},
}

// Generator is Networks with 192.0.2.0/24, for the traffic generator,
// whose home network is 192.168.77.0/24.
var Generator = append([]Network{{"192.0.2.0/24", 64500, "Example Transit", "FR"}}, Networks...)

// Databases returns the owners' and the countries' database for list.
func Databases(list []Network) (asn, country []byte) {
	a, c := map[netip.Prefix]any{}, map[netip.Prefix]any{}
	for _, n := range list {
		p := netip.MustParsePrefix(n.Prefix)
		if n.ASN != 0 {
			a[p] = map[string]any{"autonomous_system_number": n.ASN, "autonomous_system_organization": n.Owner}
		}
		if n.Country != "" {
			c[p] = map[string]any{"country": map[string]any{"iso_code": n.Country}, "country_code": n.Country}
		}
	}
	return Build("ASN", a), Build("Country", c)
}

// Build writes a database that holds a record for each prefix. Records are
// maps, strings, uint16, uint32 and uint64. Prefixes must not overlap.
func Build(kind string, records map[netip.Prefix]any) []byte {
	return BuildIP(kind, 6, records)
}

// BuildIP is Build for a given IP version: 6 for both, 4 for IPv4 only.
func BuildIP(kind string, version uint16, records map[netip.Prefix]any) []byte {
	// A node is two records, for the next bit 0 and 1: another node, or
	// -1-offset of a data record.
	const empty = 1 << 30
	nodes := [][2]int{{empty, empty}}
	var data []byte
	for _, p := range slices.SortedFunc(maps.Keys(records), func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) }) {
		off := len(data)
		data = encode(data, records[p])
		addr, bits := p.Masked().Addr().AsSlice(), p.Bits()
		if p.Addr().Is4() && version == 6 {
			addr, bits = append(make([]byte, 12), addr...), bits+96
		}
		n := 0
		for i := range bits {
			b := addr[i/8] >> (7 - i%8) & 1
			if i == bits-1 {
				nodes[n][b] = -1 - off
				break
			}
			if nodes[n][b] == empty {
				nodes = append(nodes, [2]int{empty, empty})
				nodes[n][b] = len(nodes) - 1
			}
			n = nodes[n][b]
		}
	}
	var out []byte
	for _, nd := range nodes {
		for _, r := range nd {
			v := r
			switch {
			case r == empty:
				v = len(nodes)
			case r < 0:
				v = len(nodes) + 16 + (-1 - r)
			}
			out = append(out, byte(v>>16), byte(v>>8), byte(v)) // record_size 24
		}
	}
	out = append(out, make([]byte, 16)...) // separates the tree from the data
	out = append(out, data...)
	out = append(out, "\xab\xcd\xefMaxMind.com"...)
	return encode(out, map[string]any{
		"binary_format_major_version": uint16(2), "binary_format_minor_version": uint16(0), "build_epoch": uint64(1796342400),
		"database_type": kind + " (made up)", "description": map[string]any{"en": "made up for tests"}, "ip_version": version,
		"languages": []string{"en"}, "node_count": uint32(len(nodes)), "record_size": uint16(24),
	})
}

// encode appends v in the format's data encoding.
func encode(b []byte, v any) []byte {
	head := func(typ, size int) []byte {
		ext := typ > 7
		t := typ << 5
		if ext {
			t = 0
		}
		var tail []byte
		switch {
		case size < 29:
			t |= size
		case size < 29+256:
			t, tail = t|29, []byte{byte(size - 29)}
		default:
			t, tail = t|30, binary.BigEndian.AppendUint16(nil, uint16(size-285))
		}
		b = append(b, byte(t))
		if ext {
			b = append(b, byte(typ-7))
		}
		return append(b, tail...)
	}
	num := func(typ, width int, n uint64) []byte {
		raw := binary.BigEndian.AppendUint64(nil, n)[8-width:]
		return append(head(typ, width), raw...)
	}
	switch x := v.(type) {
	case string:
		return append(head(2, len(x)), x...)
	case uint16:
		return num(5, 2, uint64(x))
	case uint32:
		return num(6, 4, uint64(x))
	case uint64:
		return num(9, 8, x)
	case []string:
		b = head(11, len(x))
		for _, s := range x {
			b = encode(b, s)
		}
		return b
	case map[string]any:
		b = head(7, len(x))
		for _, k := range slices.Sorted(maps.Keys(x)) {
			b = encode(encode(b, k), x[k])
		}
		return b
	}
	panic(fmt.Sprintf("ipinfotest: no encoding for %T", v))
}
