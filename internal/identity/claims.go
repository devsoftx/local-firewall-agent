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
		cs = append(cs, hostname(SourceDHCPHost, d.Hostname)...)
	case event.SourceMDNS:
		for _, a := range d.Announced {
			cs = append(cs, announced(a)...)
		}
		cs = append(cs, hostname(SourceMDNSName, hostForm(ownName(d.Announced)))...)
		cs = append(cs, hostname(SourceMDNSHost, strings.TrimSuffix(d.Hostname, ".local"))...)
	case event.SourceSSDP:
		cs = append(cs, ssdpServer(d.Server)...)
		// A Roku's announcements have no SERVER header; only its answers do.
		if strings.EqualFold(d.NT, "roku:ecp") {
			cs = append(cs, from(SourceSSDPType, Claim{Field: Maker, Value: "Roku"}, Claim{Field: OS, Value: "Roku OS"})...)
		}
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

// CleanVendorClass keeps only what identifies a product of a DHCP option 60
// written as "Mfg=HP;Typ=Printer;Mod=...;Ser=...;Loc=...": printers add
// their serial number and the place the owner typed in.
func CleanVendorClass(v string) string {
	if !strings.Contains(v, "=") {
		return v
	}
	parts := strings.Split(v, ";")
	kept := parts[:0]
	for _, p := range parts {
		if k, _, ok := strings.Cut(p, "="); ok {
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "mfg", "typ", "mod":
			default:
				continue
			}
		}
		kept = append(kept, p)
	}
	return strings.Join(kept, ";")
}

// --- Host names ---

// hostRule recognizes a default host name. A submatch, with its dashes as
// spaces, goes where %s stands in the model; the patterns allow only model
// names there, never a word of the owner's.
type hostRule struct {
	re               *regexp.Regexp
	maker, model, os string
}

// appleName matches Apple's default names: "iPhone", "Annas-iPhone",
// "Annas-iPhone-2", "iPhone-von-Anna".
func appleName(product string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)^(?:.*-)?` + product + `(?:-[0-9]{1,2}|-(?:von|van|de|di|da|av|af|od)-.+)?$`)
}

// rokuTV matches a Roku TV's default name, "Hisense Roku TV - 000", as a
// host name. The brands are listed, so that no word of the owner's is taken
// for one. The last part comes from the serial number.
var rokuTV = regexp.MustCompile(`(?i)^(tcl|hisense|onn|sharp|philips|rca|westinghouse|element|jvc|sanyo|hitachi|insignia|magnavox|haier|infocus|polaroid)-roku-tv(-[0-9a-z]{3})?$`)

var hostRules = []hostRule{
	{appleName("iphone"), "Apple", "iPhone", "iOS"},
	{appleName("ipad"), "Apple", "iPad", "iPadOS"},
	{appleName("macbook-pro"), "Apple", "MacBook Pro", "macOS"},
	{appleName("macbook-air"), "Apple", "MacBook Air", "macOS"},
	{appleName("imac"), "Apple", "iMac", "macOS"},
	{appleName("mac-mini"), "Apple", "Mac mini", "macOS"},
	{appleName("mac-studio"), "Apple", "Mac Studio", "macOS"},
	{regexp.MustCompile(`(?i)(?:^|-)galaxy-((?:[asmf]|note|z-?fold|z-?flip|tab-?[as])-?[0-9]{1,3}[se]?(?:-(?:ultra|plus|fe|5g|lite)){0,3})$`), "Samsung", "Galaxy %s", "Android"},
	{regexp.MustCompile(`(?i)^pixel-([0-9]{1,2}a?(?:-(?:pro|xl|fold)){0,3}|fold|tablet)$`), "Google", "Pixel %s", "Android"},
	{regexp.MustCompile(`(?i)^android-[0-9a-f]{12,16}$`), "", "", "Android"},
	// Android's mDNS host name: random each time it connects, and in older
	// versions the same for all (MdnsAdvertiser.generateHostname in AOSP).
	{regexp.MustCompile(`^Android_(?:[0-9A-Z]{8}|[0-9a-f]{32})$`), "", "", "Android"},
	{regexp.MustCompile(`(?i)^android(?:-[0-9]{1,3})?$`), "", "", "Android"},
	{rokuTV, "Roku", "%s Roku TV", "Roku OS"},
	{regexp.MustCompile(`(?i)^xbox(?:-?systemos|-?one)?$`), "Microsoft", "Xbox", ""},
	{regexp.MustCompile(`(?i)^ps([45])-[0-9a-f]+$`), "Sony", "PlayStation %s", ""},
	{regexp.MustCompile(`(?i)^lgwebostv$`), "LG", "", "webOS"},
	{regexp.MustCompile(`(?i)^raspberrypi$`), "Raspberry Pi", "", "Linux"},
	{regexp.MustCompile(`(?i)^br[nw][0-9a-f]{12}$`), "Brother", "", ""},
	{regexp.MustCompile(`(?i)^epson[0-9a-f]{6}$`), "Epson", "", ""},
	{regexp.MustCompile(`(?i)^npi[0-9a-f]{6}$`), "HP", "", ""},
}

// windowsName is a name Windows made up: 15 characters, the last 7 or 8
// random. A digit among them tells "DESKTOP-AB12CD3" from "desktop-kitchen";
// one name in ten has none and is missed.
var windowsName = regexp.MustCompile(`(?i)^(?:desktop-[a-z0-9]{7}|laptop-[a-z0-9]{8})$`)

// hostname reads the default host names that say what a device is. Phones
// that announce nothing else often still send one.
func hostname(source, h string) []Claim {
	if h == "" {
		return nil
	}
	if windowsName.MatchString(h) && strings.ContainsAny(h, "0123456789") {
		return from(source, Claim{Field: OS, Value: "Windows"})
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
		return from(source, Claim{Field: Maker, Value: r.maker}, Claim{Field: Model, Value: model}, Claim{Field: OS, Value: r.os})
	}
	return nil
}

// productNames are default names that say nothing about the owner.
var productNames = map[string]bool{
	"iphone": true, "ipad": true, "imac": true, "macbook pro": true, "macbook-pro": true, "macbook air": true, "macbook-air": true,
	"mac mini": true, "mac-mini": true, "mac studio": true, "mac-studio": true, "apple tv": true, "homepod": true,
	"chromecast": true, "google home": true, "google-home": true, "xbox": true, "xboxone": true, "raspberrypi": true, "android": true,
}

// ProductName reports whether a device's name is only the name of a
// product, such as "iPhone", and so not a personal one.
func ProductName(s string) bool {
	if productNames[strings.ToLower(strings.TrimSpace(s))] {
		return true
	}
	m := rokuTV.FindStringSubmatch(hostForm(s))
	return m != nil && m[2] == ""
}

// --- SSDP ---

var (
	ssdpWindows = regexp.MustCompile(`(?i)^Microsoft-Windows/([0-9]+\.[0-9]+)`)
	ssdpLinux   = regexp.MustCompile(`(?i)^Linux/([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	ssdpAndroid = regexp.MustCompile(`(?i)^Android/([0-9]+(?:\.[0-9]+)*)`)
	ssdpWebOS   = regexp.MustCompile(`(?i)\bwebOS(?:/([0-9]+(?:\.[0-9]+)*))?`)
	ssdpSonos   = regexp.MustCompile(`\bSonos/([0-9][0-9.-]*) \(([A-Za-z0-9]{2,8})\)`)
	ssdpRoku    = regexp.MustCompile(`\bRoku/([0-9]+(?:\.[0-9]+)*)`)
)

var windowsByNT = map[string]string{"6.1": "Windows 7", "6.2": "Windows 8", "6.3": "Windows 8.1", "10.0": "Windows 10 or later"}

// ssdpServer reads the SERVER header: "OS/version UPnP/version
// product/version" (UPnP Device Architecture 2.0). Many devices name only
// the library they were built with, so only known products give a maker.
// "IpBridge", a Hue bridge's, is not one of them: smart plugs, lamps and
// Home Assistant send it to be found by voice assistants. A real bridge
// also announces itself by mDNS.
func ssdpServer(s string) []Claim {
	var cs []Claim
	switch {
	case s == "":
		return nil
	case ssdpSonos.MatchString(s):
		m := ssdpSonos.FindStringSubmatch(s)
		cs = append(cs, Claim{Field: Maker, Value: "Sonos"}, Claim{Field: Model, Value: m[2]}, Claim{Field: Firmware, Value: m[1]})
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

// CleanUSN removes the serial number from a Roku's USN or NT, such as
// "uuid:roku:ecp:P0A070000007" and "uuid:roku:rtvaccel-1000000000:P0A070000007".
// Of these only the letters after "roku:" are kept.
func CleanUSN(usn string) string {
	for _, roku := range []string{"uuid:roku:", "roku:"} {
		if len(usn) < len(roku) || !strings.EqualFold(usn[:len(roku)], roku) {
			continue
		}
		end := len(roku)
		for end < len(usn) && (usn[end]|0x20 >= 'a' && usn[end]|0x20 <= 'z') {
			end++
		}
		if end < len(usn) && usn[end] == ':' {
			end++
		}
		return usn[:end]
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
