package inventory

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"unicode"
)

// OUITable maps MAC address prefixes to the organization the IEEE assigned
// them to: 24 bits (MA-L), 28 (MA-M) and 36 (MA-S). A nil table, or the
// zero value, knows no vendors.
type OUITable struct {
	m map[ouiPrefix]string
}

// ouiPrefix is the first bits of a MAC address, in the low bits of v.
type ouiPrefix struct {
	v    uint64
	bits uint8
}

// ouiRegistries maps a registry to its prefix length in bits.
var ouiRegistries = map[string]uint8{"MA-L": 24, "MA-M": 28, "MA-S": 36}

// maxVendorLen caps a vendor name; the registry is remote data (I6).
const maxVendorLen = 128

// Names in the registries that are nobody's: ieeeItself is what the MA-L
// listing gives the blocks that MA-M and MA-S divide further, and
// undisclosed what it gives those whose holder pays to stay unnamed.
const (
	ieeeItself  = "IEEE Registration Authority"
	undisclosed = "Private"
)

func noVendor(name string) bool { return name == ieeeItself || name == undisclosed }

// OUIFromMap builds a table from "aa:bb:cc" prefixes, for tests and small
// hand-made tables.
func OUIFromMap(prefixes map[string]string) (*OUITable, error) {
	t := &OUITable{m: map[ouiPrefix]string{}}
	for p, name := range prefixes {
		hw, err := net.ParseMAC(p + ":00:00:00")
		if err != nil {
			return nil, fmt.Errorf("oui prefix %q: %w", p, err)
		}
		t.m[prefixOf(hw, 24)] = cleanVendor(name)
	}
	return t, nil
}

// LoadOUICSV reads one IEEE registry listing.
func LoadOUICSV(r io.Reader) (*OUITable, error) {
	t := &OUITable{}
	if err := t.AddCSV(r); err != nil {
		return nil, err
	}
	return t, nil
}

// AddCSV adds one of the IEEE Registration Authority's MA-L, MA-M or MA-S
// listings in CSV form (Registry, Assignment, Organization Name,
// Organization Address). Rows of other registries (CID) are skipped. On an
// error the table keeps what it had.
func (t *OUITable) AddCSV(r io.Reader) error {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cr.ReuseRecord = true
	add := map[ouiPrefix]string{}
	names := map[string]string{} // one copy per organization
	header := true
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("oui csv: %w", err)
		}
		if header {
			header = false
			if len(rec) < 3 || !strings.EqualFold(strings.TrimSpace(rec[1]), "Assignment") {
				return errors.New("oui csv: not the IEEE format (Registry,Assignment,Organization Name,...)")
			}
			continue
		}
		if len(rec) < 3 {
			continue
		}
		bits, a := ouiRegistries[strings.TrimSpace(rec[0])], strings.TrimSpace(rec[1])
		if bits == 0 || len(a) != int(bits/4) {
			continue
		}
		v, err := strconv.ParseUint(a, 16, 64)
		if err != nil {
			continue
		}
		name := cleanVendor(rec[2])
		if n, ok := names[name]; ok {
			name = n
		} else {
			name = strings.Clone(name) // not the whole CSV record
			names[name] = name
		}
		add[ouiPrefix{v, bits}] = name
	}
	if len(add) == 0 {
		return errors.New("oui csv: no MA-L, MA-M or MA-S assignments")
	}
	if t.m == nil {
		t.m = add
		return nil
	}
	for p, name := range add {
		t.m[p] = name
	}
	return nil
}

// Len is the number of prefixes.
func (t *OUITable) Len() int {
	if t == nil {
		return 0
	}
	return len(t.m)
}

// Vendor returns the organization for mac ("aa:bb:cc:dd:ee:ff"), or "". The
// longest prefix wins. A block that is listed only as the IEEE's own, to be
// divided, or with its holder undisclosed has no vendor. Locally administered addresses (randomized
// phones, the test fixtures) are never in the registries either.
func (t *OUITable) Vendor(mac string) string {
	if t == nil {
		return ""
	}
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return ""
	}
	for _, bits := range []uint8{36, 28, 24} {
		if v := t.m[prefixOf(hw, bits)]; v != "" && !noVendor(v) {
			return v
		}
	}
	return ""
}

// prefixOf returns the first bits of a 48-bit MAC address.
func prefixOf(hw net.HardwareAddr, bits uint8) ouiPrefix {
	var v uint64
	for _, b := range hw[:6] {
		v = v<<8 | uint64(b)
	}
	return ouiPrefix{v >> (48 - bits), bits}
}

func cleanVendor(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > maxVendorLen {
		s = string(r[:maxVendorLen])
	}
	return s
}
