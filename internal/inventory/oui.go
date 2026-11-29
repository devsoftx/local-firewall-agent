package inventory

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"unicode"
)

// OUITable maps the first three bytes of a MAC address (an IEEE MA-L
// assignment) to the organization's name. A nil table knows no vendors.
type OUITable struct {
	m map[[3]byte]string
}

// maxVendorLen caps a vendor name; the registry is remote data (I6).
const maxVendorLen = 128

// OUIFromMap builds a table from "aa:bb:cc" prefixes, for tests and small
// hand-made tables.
func OUIFromMap(prefixes map[string]string) (*OUITable, error) {
	t := &OUITable{m: map[[3]byte]string{}}
	for p, name := range prefixes {
		hw, err := net.ParseMAC(p + ":00:00:00")
		if err != nil {
			return nil, fmt.Errorf("oui prefix %q: %w", p, err)
		}
		t.m[[3]byte(hw[:3])] = cleanVendor(name)
	}
	return t, nil
}

// LoadOUICSV reads the IEEE Registration Authority's MA-L listing in CSV
// form (oui.csv: Registry, Assignment, Organization Name, Organization
// Address). Other registries (MA-M, MA-S, CID) are skipped.
func LoadOUICSV(r io.Reader) (*OUITable, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	t := &OUITable{m: map[[3]byte]string{}}
	header := true
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("oui csv: %w", err)
		}
		if header {
			header = false
			if len(rec) < 3 || !strings.EqualFold(strings.TrimSpace(rec[1]), "Assignment") {
				return nil, errors.New("oui csv: not the IEEE format (Registry,Assignment,Organization Name,...)")
			}
			continue
		}
		if len(rec) < 3 || strings.TrimSpace(rec[0]) != "MA-L" {
			continue
		}
		a := strings.TrimSpace(rec[1])
		if len(a) != 6 {
			continue
		}
		hw, err := net.ParseMAC(a[0:2] + ":" + a[2:4] + ":" + a[4:6] + ":00:00:00")
		if err != nil {
			continue
		}
		t.m[[3]byte(hw[:3])] = cleanVendor(rec[2])
	}
	if len(t.m) == 0 {
		return nil, errors.New("oui csv: no MA-L assignments")
	}
	return t, nil
}

// Len is the number of prefixes.
func (t *OUITable) Len() int {
	if t == nil {
		return 0
	}
	return len(t.m)
}

// Vendor returns the organization for mac ("aa:bb:cc:dd:ee:ff"), or "".
// Locally administered addresses (randomized phones, the test fixtures)
// are never in the IEEE registry, so they have no vendor.
func (t *OUITable) Vendor(mac string) string {
	if t == nil {
		return ""
	}
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) < 3 {
		return ""
	}
	return t.m[[3]byte(hw[:3])]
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
