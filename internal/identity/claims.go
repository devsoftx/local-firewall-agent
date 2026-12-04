package identity

import (
	"regexp"
	"strings"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// Claims interprets a device_seen event's details.
func Claims(src event.DeviceSource, d *event.DeviceDetails) []Claim {
	var cs []Claim
	switch src {
	case event.SourceDHCP:
		cs = append(cs, vendorClass(d.DHCPVendorClass)...)
		cs = append(cs, hostname(d.Hostname)...)
	case event.SourceMDNS:
		for _, a := range d.Announced {
			cs = append(cs, announced(a)...)
		}
		cs = append(cs, hostname(strings.TrimSuffix(d.Hostname, ".local"))...)
	case event.SourceSSDP:
		cs = append(cs, ssdpServer(d.Server)...)
	case event.SourceTCP:
		cs = append(cs, syn(d.TCPSignature)...)
	}
	out := cs[:0]
	for _, c := range cs {
		if c.Value = trim(c.Value); c.Value != "" {
			out = append(out, c)
		}
	}
	return out
}

func from(source string, cs ...Claim) []Claim {
	for i := range cs {
		cs[i].Source = source
	}
	return cs
}

// --- DHCP option 60 ---

var (
	androidDHCP = regexp.MustCompile(`^android-dhcp-([0-9]+(?:\.[0-9]+)*)`)
	dhcpcdLinux = regexp.MustCompile(`^dhcpcd[^:]*:Linux-([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
)

// vendorClass reads DHCP option 60. Besides the well-known client names,
// printers send "Mfg=HP;Typ=Printer;Mod=HP LaserJet 400 M401dn;Ser=...".
func vendorClass(v string) []Claim {
	switch {
	case v == "":
		return nil
	case strings.HasPrefix(v, "MSFT 5.0 XBOX"):
		return from(SourceVendorClass, Claim{Field: Maker, Value: "Microsoft"}, Claim{Field: Model, Value: "Xbox"})
	case strings.HasPrefix(v, "MSFT "):
		return from(SourceVendorClass, Claim{Field: OS, Value: "Windows"})
	case strings.HasPrefix(v, "Hewlett-Packard"):
		return from(SourceVendorClass, Claim{Field: Maker, Value: "HP"})
	case v == "ubnt":
		return from(SourceVendorClass, Claim{Field: Maker, Value: "Ubiquiti"})
	case strings.HasPrefix(v, "udhcp"): // BusyBox
		return from(SourceDHCPClient, Claim{Field: OS, Value: "Linux"})
	}
	if m := androidDHCP.FindStringSubmatch(v); m != nil {
		return from(SourceVendorClass, Claim{Field: OS, Value: "Android " + m[1]})
	}
	if m := dhcpcdLinux.FindStringSubmatch(v); m != nil {
		return from(SourceVendorClass, Claim{Field: OS, Value: "Linux " + m[1]})
	}
	var maker, model string
	for part := range strings.SplitSeq(v, ";") {
		k, val, _ := strings.Cut(part, "=")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "mfg":
			maker = strings.TrimSpace(val)
		case "mod":
			model = strings.TrimSpace(val)
		}
	}
	if maker == "" && model == "" {
		return nil
	}
	return from(SourceVendorClass, makerModel(maker, model)...)
}

// CleanVendorClass removes the serial number some printers put in DHCP
// option 60.
func CleanVendorClass(v string) string {
	if !strings.Contains(v, "=") {
		return v
	}
	parts := strings.Split(v, ";")
	kept := parts[:0]
	for _, p := range parts {
		k, _, ok := strings.Cut(p, "=")
		if k = strings.ToLower(strings.TrimSpace(k)); ok && (k == "ser" || k == "sern" || k == "sn" || strings.HasPrefix(k, "serial")) {
			continue
		}
		kept = append(kept, p)
	}
	return strings.Join(kept, ";")
}

// --- Host names ---

// hostRule recognizes a default host name. A submatch, with its dashes as
// spaces, goes where %s stands in the model.
type hostRule struct {
	re               *regexp.Regexp
	maker, model, os string
}

var hostRules = []hostRule{
	{regexp.MustCompile(`(?i)(?:^|[^a-z])iphone(?:[^a-z]|$)`), "Apple", "iPhone", "iOS"},
	{regexp.MustCompile(`(?i)(?:^|[^a-z])ipad(?:[^a-z]|$)`), "Apple", "iPad", "iPadOS"},
	{regexp.MustCompile(`(?i)(?:^|[^a-z])macbook-?pro(?:[^a-z]|$)`), "Apple", "MacBook Pro", "macOS"},
	{regexp.MustCompile(`(?i)(?:^|[^a-z])macbook-?air(?:[^a-z]|$)`), "Apple", "MacBook Air", "macOS"},
	{regexp.MustCompile(`(?i)(?:^|[^a-z])imac(?:[^a-z]|$)`), "Apple", "iMac", "macOS"},
	{regexp.MustCompile(`(?i)(?:^|[^a-z])mac-?mini(?:[^a-z]|$)`), "Apple", "Mac mini", "macOS"},
	{regexp.MustCompile(`(?i)(?:^|-)galaxy-([a-z0-9+]{1,8}(?:-(?:ultra|plus|fe|5g|lite)){0,2})$`), "Samsung", "Galaxy %s", "Android"},
	{regexp.MustCompile(`(?i)^pixel-([0-9]{1,2}a?(?:-(?:pro|xl|fold)){0,3})$`), "Google", "Pixel %s", "Android"},
	{regexp.MustCompile(`(?i)^android-[0-9a-f]{12,16}$`), "", "", "Android"},
	{regexp.MustCompile(`(?i)^(?:desktop|laptop)-[a-z0-9]{7}$`), "", "", "Windows"},
	{regexp.MustCompile(`(?i)^xbox(?:-?systemos|-?one)?$`), "Microsoft", "Xbox", ""},
	{regexp.MustCompile(`(?i)^ps([45])-[0-9a-f]+$`), "Sony", "PlayStation %s", ""},
	{regexp.MustCompile(`(?i)^lgwebostv$`), "LG", "", "webOS"},
	{regexp.MustCompile(`(?i)^raspberrypi$`), "Raspberry Pi", "", "Linux"},
	{regexp.MustCompile(`(?i)^br[nw][0-9a-f]{12}$`), "Brother", "", ""},
	{regexp.MustCompile(`(?i)^epson[0-9a-f]{6}$`), "Epson", "", ""},
	{regexp.MustCompile(`(?i)^npi[0-9a-f]{6}$`), "HP", "", ""},
}

// hostname reads the default host names that say what a device is. Phones
// that announce nothing else often still send one.
func hostname(h string) []Claim {
	if h == "" {
		return nil
	}
	for _, r := range hostRules {
		m := r.re.FindStringSubmatch(h)
		if m == nil {
			continue
		}
		model := r.model
		if len(m) > 1 {
			model = strings.ReplaceAll(model, "%s", strings.ReplaceAll(m[1], "-", " "))
		}
		return from(SourceHostname, Claim{Field: Maker, Value: r.maker}, Claim{Field: Model, Value: model}, Claim{Field: OS, Value: r.os})
	}
	return nil
}

// --- SSDP ---

var (
	ssdpWindows = regexp.MustCompile(`(?i)^Microsoft-Windows/([0-9]+\.[0-9]+)`)
	ssdpLinux   = regexp.MustCompile(`(?i)^Linux/([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	ssdpAndroid = regexp.MustCompile(`(?i)^Android/([0-9]+(?:\.[0-9]+)*)`)
	ssdpWebOS   = regexp.MustCompile(`(?i)\bwebOS(?:/([0-9]+(?:\.[0-9]+)*))?`)
	ssdpSonos   = regexp.MustCompile(`\bSonos/([0-9][0-9.-]*) \(([A-Za-z0-9]{2,8})\)`)
	ssdpHue     = regexp.MustCompile(`\bIpBridge/([0-9]+(?:\.[0-9]+)*)`)
	ssdpRoku    = regexp.MustCompile(`\bRoku/([0-9]+(?:\.[0-9]+)*)`)
)

var windowsByNT = map[string]string{"6.1": "Windows 7", "6.2": "Windows 8", "6.3": "Windows 8.1", "10.0": "Windows 10 or later"}

// ssdpServer reads the SERVER header: "OS/version UPnP/version
// product/version" (UPnP Device Architecture 2.0). Many devices name only
// the library they were built with, so only known products give a maker.
func ssdpServer(s string) []Claim {
	var cs []Claim
	switch {
	case s == "":
		return nil
	case ssdpSonos.MatchString(s):
		m := ssdpSonos.FindStringSubmatch(s)
		cs = append(cs, Claim{Field: Maker, Value: "Sonos"}, Claim{Field: Model, Value: m[2]}, Claim{Field: Firmware, Value: m[1]})
	case ssdpHue.MatchString(s):
		cs = append(cs, Claim{Field: Maker, Value: "Philips Hue"}, Claim{Field: Firmware, Value: ssdpHue.FindStringSubmatch(s)[1]})
	case ssdpRoku.MatchString(s):
		cs = append(cs, Claim{Field: Maker, Value: "Roku"}, Claim{Field: Firmware, Value: ssdpRoku.FindStringSubmatch(s)[1]})
	case strings.Contains(s, "Samsung"):
		cs = append(cs, Claim{Field: Maker, Value: "Samsung"})
	case ssdpWebOS.MatchString(s):
		cs = append(cs, Claim{Field: Maker, Value: "LG"}, Claim{Field: OS, Value: "webOS " + ssdpWebOS.FindStringSubmatch(s)[1]})
	case strings.HasPrefix(s, "Synology"):
		cs = append(cs, Claim{Field: Maker, Value: "Synology"})
	}
	if m := ssdpWindows.FindStringSubmatch(s); m != nil {
		os := windowsByNT[m[1]]
		if os == "" {
			os = "Windows"
		}
		cs = append(cs, Claim{Field: OS, Value: os})
	} else if m := ssdpLinux.FindStringSubmatch(s); m != nil {
		cs = append(cs, Claim{Field: OS, Value: "Linux " + m[1]})
	} else if m := ssdpAndroid.FindStringSubmatch(s); m != nil {
		cs = append(cs, Claim{Field: OS, Value: "Android " + m[1]})
	}
	return from(SourceSSDP, cs...)
}

// CleanUSN removes the serial number from a Roku's USN
// ("uuid:roku:ecp:P0A070000007").
func CleanUSN(usn string) string {
	const roku = "uuid:roku:ecp:"
	if len(usn) > len(roku) && strings.EqualFold(usn[:len(roku)], roku) {
		return usn[:len(roku)]
	}
	return usn
}

// --- TCP SYN ---

// synRules map the start of a SYN signature (SYNSignature) to an operating
// system family. Only the stacks whose option order is distinctive are
// listed; later options vary (TCP Fast Open, Multipath TCP).
var synRules = []struct{ prefix, maker, os string }{
	{"128:mss,nop,ws,nop,nop,sok", "", "Windows"},
	{"128:mss,nop,ws,sok,ts", "", "Windows"},
	{"64:mss,sok,ts,nop,ws", "", "Linux or Android"},
	{"64:mss,nop,ws,nop,nop,ts,sok", "Apple", "macOS, iOS or tvOS"},
}

func syn(sig string) []Claim {
	for _, r := range synRules {
		if strings.HasPrefix(sig, r.prefix) {
			return from(SourceSYN, Claim{Field: Maker, Value: r.maker}, Claim{Field: OS, Value: r.os})
		}
	}
	return nil
}
