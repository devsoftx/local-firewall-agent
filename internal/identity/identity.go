// Package identity reads what a device's own announcements say about it:
// its maker, model, operating system, firmware and friendly name (SPEC
// section 7). It is pure functions over text that the sensor already
// extracted; nothing here sends anything.
//
// Two halves share its tables. The sensor calls Announce, CleanVendorClass
// and CleanUSN, which keep only what is needed and drop serial numbers, so
// they never reach an event. The inventory calls Claims, which interprets
// what was kept, and merges the result into the device's Identity.
//
// Every value is the device's own claim. Nothing is authenticated: any host
// on the LAN can say anything (invariant I6).
package identity

import (
	"strings"
	"unicode/utf8"
)

// MaxValue caps a detected value, in characters.
const MaxValue = 64

// Field names one part of an identity.
type Field int

// The parts of an identity.
const (
	Maker Field = iota
	Model
	OS
	Firmware
	Name // the friendly name; personal, an internal name under I5
)

// Claim is one thing a device says about itself.
type Claim struct {
	Field  Field
	Value  string
	Source string // a key of ranks
}

// Value is a detected value and where it came from.
type Value struct {
	Value  string `json:"value"`
	Source string `json:"source"`
}

// Identity is what a device's announcements add up to. The zero value knows
// nothing.
type Identity struct {
	Maker    Value `json:"maker,omitzero"`
	Model    Value `json:"model,omitzero"`
	OS       Value `json:"os,omitzero"`
	Firmware Value `json:"firmware,omitzero"`
	Name     Value `json:"name,omitzero"`
}

// IsZero reports whether nothing is known.
func (id Identity) IsZero() bool { return id == Identity{} }

func (id *Identity) slot(f Field) *Value {
	switch f {
	case Maker:
		return &id.Maker
	case Model:
		return &id.Model
	case OS:
		return &id.OS
	case Firmware:
		return &id.Firmware
	case Name:
		return &id.Name
	}
	return nil
}

// Sources outside mDNS. mDNS sources are "mdns " and the service type.
const (
	SourceVendorClass = "dhcp vendor class"
	SourceDHCPClient  = "dhcp client" // the DHCP client program, which only hints at the OS
	SourceSSDP        = "ssdp server"
	SourceSSDPType    = "ssdp service"
	SourceDHCPHost    = "dhcp host name"
	SourceMDNSHost    = "mdns host name"
	SourceMDNSName    = "mdns device name"
	SourceMacOS       = "mdns macOS release" // osxvers in _device-info, which only macOS sends
	SourceSYN         = "tcp syn"
)

// ranks orders the sources by how directly they state a fact. No two are
// equal, so which of two sources wins never depends on which spoke last.
var ranks = map[string]int{
	SourceMacOS: 101,
	// A protocol whose purpose is to name the device's model.
	"mdns _airplay._tcp":          100,
	"mdns _raop._tcp":             95,
	"mdns _companion-link._tcp":   90,
	"mdns _googlecast._tcp":       85,
	"mdns _hue._tcp":              84,
	"mdns _sonos._tcp":            83,
	"mdns _shelly._tcp":           82,
	"mdns _esphomelib._tcp":       81,
	"mdns _miio._udp":             80,
	"mdns _ecobee._tcp":           79,
	"mdns _ipp._tcp":              78,
	"mdns _ipps._tcp":             77,
	"mdns _pdl-datastream._tcp":   76,
	"mdns _printer._tcp":          75,
	SourceVendorClass:             70,
	SourceSSDP:                    60,
	"mdns _amzn-wplay._tcp":       55,
	"mdns _androidtvremote2._tcp": 54,
	// The accessory, which may be software on some other device.
	"mdns _hap._tcp":     50,
	"mdns _hap._udp":     49,
	"mdns _display._tcp": 45,
	// File servers announce a made-up Mac here, to choose their icon.
	"mdns _device-info._tcp": 40,
	// A default name, which the owner may have changed.
	SourceMDNSName: 22,
	SourceDHCPHost: 21,
	SourceMDNSHost: 20,
	// Programs that stand in for a Roku send its service type too.
	SourceSSDPType:   19,
	SourceDHCPClient: 15,
	SourceSYN:        10,
}

// Rank is the source's rank; an unknown source (one that an older version
// knew) has the lowest, 0.
func Rank(source string) int { return ranks[source] }

// Apply merges claims into the identity and reports whether it changed. A
// value gives way to one from the same or a higher-ranked source, never to
// one from a lower. Of several claims that one source makes about one field
// at once, the first counts; of several over time, the latest.
func (id *Identity) Apply(claims []Claim) bool {
	changed := false
	for i, c := range claims {
		slot := id.slot(c.Field)
		if slot == nil || c.Value == "" || Rank(c.Source) < Rank(slot.Source) || repeated(claims[:i], c) {
			continue
		}
		if v := (Value{Value: c.Value, Source: c.Source}); *slot != v {
			*slot = v
			changed = true
		}
	}
	return changed
}

func repeated(earlier []Claim, c Claim) bool {
	for _, e := range earlier {
		if e.Field == c.Field && e.Source == c.Source && e.Value != "" {
			return true
		}
	}
	return false
}

// trim removes surrounding space and cuts s to MaxValue characters. The
// copy does not keep a larger string alive.
func trim(s string) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > MaxValue {
		s = strings.TrimSpace(string([]rune(s)[:MaxValue]))
	}
	return strings.Clone(s)
}
