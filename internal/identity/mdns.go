package identity

import (
	"regexp"
	"strings"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// service says what one announced service type tells about its device.
type service struct {
	// keys are the TXT keys kept. Every other key is dropped, since devices
	// also announce serial numbers, MAC addresses and account data there.
	keys []string
	// nameKey is the TXT key of the friendly name. It is moved to the
	// announcement's FriendlyName.
	nameKey string
	// name takes the friendly name from the service instance name.
	name func(instance string) string
	// model takes the model from the service instance name.
	model func(instance string) string
	// claims interprets the kept keys.
	claims func(txt map[string]string) []Claim
}

func whole(instance string) string { return instance }

// after returns what follows the first '@': _raop instances are
// "MAC@Name", and _sonos instances "Sonos-ID@Room".
func after(instance string) string {
	_, name, _ := strings.Cut(instance, "@")
	return name
}

var services = map[string]service{
	"_airplay._tcp":          {keys: []string{"manufacturer", "model", "fv", "osvers"}, name: whole, claims: airplay},
	"_raop._tcp":             {keys: []string{"am", "ov"}, name: after, claims: raop},
	"_companion-link._tcp":   {keys: []string{"rpMd"}, name: whole, claims: companion},
	"_device-info._tcp":      {keys: []string{"model", "osxvers"}, name: whole, claims: deviceInfo},
	"_googlecast._tcp":       {keys: []string{"md"}, nameKey: "fn", claims: googlecast},
	"_androidtvremote2._tcp": {name: whole, claims: func(map[string]string) []Claim { return []Claim{{Field: OS, Value: "Android TV"}} }},
	"_amzn-wplay._tcp":       {nameKey: "n", claims: func(map[string]string) []Claim { return []Claim{{Field: Maker, Value: "Amazon"}} }},
	"_hap._tcp":              {keys: []string{"md"}, name: whole, claims: hap},
	"_hap._udp":              {keys: []string{"md"}, name: whole, claims: hap},
	"_hue._tcp":              {keys: []string{"modelid"}, claims: hue},
	"_sonos._tcp":            {name: after, claims: func(map[string]string) []Claim { return []Claim{{Field: Maker, Value: "Sonos"}} }},
	"_shelly._tcp":           {keys: []string{"app", "ver"}, claims: shelly},
	"_esphomelib._tcp":       {keys: []string{"board", "version", "project_name", "project_version"}, nameKey: "friendly_name", claims: esphome},
	"_miio._udp":             {keys: []string{"model"}, model: miioModel, claims: miio},
	"_ipp._tcp":              printer,
	"_ipps._tcp":             printer,
	"_pdl-datastream._tcp":   printer,
	"_printer._tcp":          printer,
}

var printer = service{keys: []string{"ty", "usb_MFG", "usb_MDL", "product"}, name: whole, claims: printerClaims}

// Known reports whether a service type, in any case, says anything about its
// device.
func Known(serviceType string) bool {
	_, ok := services[strings.ToLower(serviceType)]
	return ok
}

// Announce reduces one announced mDNS service instance to what identifies
// the device. It reports false when the service says nothing about that.
// serviceType is like "_airplay._tcp", instance is the instance name
// without its DNS escapes, and txt holds the TXT strings as "key=value".
func Announce(serviceType, instance string, txt []string) (event.Announcement, bool) {
	serviceType = strings.ToLower(serviceType)
	s, ok := services[serviceType]
	if !ok {
		return event.Announcement{}, false
	}
	a := event.Announcement{Service: serviceType}
	if s.name != nil {
		a.FriendlyName = trim(s.name(instance))
		// An AirPlay receiver for PCs, which says it is an Apple TV.
		if strings.HasPrefix(a.FriendlyName, "UxPlay") {
			return event.Announcement{}, false
		}
	}
	if s.model != nil {
		if m := trim(s.model(instance)); m != "" {
			a.TXT = map[string]string{"model": m}
		}
	}
	for _, kv := range txt {
		k, v, _ := strings.Cut(kv, "=")
		if v = trim(v); v == "" {
			continue
		}
		// A computer sharing a printer (CUPS) announces the printer's
		// model as its own service; its queues are under printers/ and
		// classes/. A printer's own path is ipp/print or the like.
		if strings.EqualFold(k, "rp") && isPrinter(serviceType) &&
			(strings.HasPrefix(v, "printers/") || strings.HasPrefix(v, "classes/")) {
			return event.Announcement{}, false
		}
		if s.nameKey != "" && strings.EqualFold(k, s.nameKey) {
			if a.FriendlyName == "" {
				a.FriendlyName = v
			}
			continue
		}
		// A group of speakers, announced by one of them beside its own name.
		if serviceType == "_googlecast._tcp" && strings.EqualFold(k, "md") && v == "Google Cast Group" {
			return event.Announcement{}, false
		}
		for _, want := range s.keys {
			if !strings.EqualFold(k, want) {
				continue
			}
			// The first occurrence of a key counts (RFC 6763 section 6.4).
			if _, dup := a.TXT[want]; !dup {
				if a.TXT == nil {
					a.TXT = map[string]string{}
				}
				a.TXT[want] = v
			}
		}
	}
	return a, true
}

func isPrinter(serviceType string) bool {
	switch serviceType {
	case "_ipp._tcp", "_ipps._tcp", "_pdl-datastream._tcp", "_printer._tcp":
		return true
	}
	return false
}

// announced interprets one announcement.
func announced(a event.Announcement) []Claim {
	s, ok := services[a.Service]
	if !ok {
		return nil
	}
	cs := s.claims(a.TXT)
	cs = append(cs, Claim{Field: Name, Value: a.FriendlyName})
	for i := range cs {
		cs[i].Source = "mdns " + a.Service
	}
	return cs
}

// --- Apple ---

// appleCode is an Apple model identifier, such as MacBookPro18,3.
var appleCode = regexp.MustCompile(`^(iPhone|iPad|iPod|Mac|iMac|AppleTV|AudioAccessory|Watch|RealityDevice|AirPort)[A-Za-z]*[0-9]{1,3},[0-9]{1,3}$`)

// appleOS names the operating system by the identifier's family.
var appleOS = map[string]string{
	"iPhone": "iOS", "iPod": "iOS", "iPad": "iPadOS", "Mac": "macOS", "iMac": "macOS",
	"AppleTV": "tvOS", "AudioAccessory": "HomePod software", "Watch": "watchOS", "RealityDevice": "visionOS",
}

var versionRE = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,5}){0,4}$`)

// apple interprets a model field that Apple devices fill with their
// identifier. version is the OS version, or "".
func apple(model, version string) []Claim {
	m := appleCode.FindStringSubmatch(model)
	if m == nil {
		return nil
	}
	cs := []Claim{{Field: Maker, Value: "Apple"}, {Field: Model, Value: model}}
	if os := appleOS[m[1]]; os != "" {
		if versionRE.MatchString(version) {
			os += " " + version
		}
		cs = append(cs, Claim{Field: OS, Value: os})
	}
	return cs
}

func airplay(t map[string]string) []Claim {
	if t["manufacturer"] == "" || strings.HasPrefix(strings.ToLower(t["manufacturer"]), "apple") {
		if cs := apple(t["model"], t["osvers"]); cs != nil {
			return cs
		}
	}
	fv := t["fv"]
	// Receivers write "p20.0.1".
	if len(fv) > 1 && fv[0] == 'p' && fv[1] >= '0' && fv[1] <= '9' {
		fv = fv[1:]
	}
	return []Claim{{Field: Maker, Value: t["manufacturer"]}, {Field: Model, Value: t["model"]}, {Field: Firmware, Value: fv}}
}

func raop(t map[string]string) []Claim {
	if cs := apple(t["am"], t["ov"]); cs != nil {
		return cs
	}
	return []Claim{{Field: Model, Value: t["am"]}}
}

func companion(t map[string]string) []Claim { return apple(t["rpMd"], "") }

// macOSByDarwin maps osxvers, the major version of the Darwin kernel, to
// the macOS release.
var macOSByDarwin = map[string]string{
	"17": "10.13", "18": "10.14", "19": "10.15", "20": "11", "21": "12", "22": "13", "23": "14", "24": "15", "25": "26",
}

func deviceInfo(t map[string]string) []Claim {
	// Samba, netatalk and Avahi announce a made-up Mac here, to get the
	// icon of a server. Only macOS itself adds its version.
	if t["osxvers"] == "" {
		return nil
	}
	return apple(t["model"], macOSByDarwin[t["osxvers"]])
}

// --- Others ---

func googlecast(t map[string]string) []Claim {
	cs := []Claim{{Field: Model, Value: t["md"]}}
	for _, p := range []string{"Chromecast", "Google ", "Nest "} {
		if strings.HasPrefix(t["md"], p) {
			return append(cs, Claim{Field: Maker, Value: "Google"})
		}
	}
	return cs
}

func hap(t map[string]string) []Claim { return []Claim{{Field: Model, Value: t["md"]}} }

func hue(t map[string]string) []Claim {
	return []Claim{{Field: Maker, Value: "Philips Hue"}, {Field: Model, Value: t["modelid"]}}
}

func shelly(t map[string]string) []Claim {
	return []Claim{{Field: Maker, Value: "Shelly"}, {Field: Model, Value: t["app"]}, {Field: Firmware, Value: t["ver"]}}
}

// esphome reads ESPHome's records. A commercial device names its project
// as "maker.product"; a home-made one has only its board.
func esphome(t map[string]string) []Claim {
	maker, product, ok := strings.Cut(t["project_name"], ".")
	if !ok {
		maker, product = "", t["project_name"]
	}
	if product == "" {
		product = t["board"]
	}
	fw := t["project_version"]
	if fw == "" && t["version"] != "" {
		fw = "ESPHome " + t["version"]
	}
	return []Claim{{Field: Maker, Value: maker}, {Field: Model, Value: product}, {Field: Firmware, Value: fw}}
}

// miioInstance is like "lumi-gateway-v3_miio12345678": the model with its
// dots as dashes, then the device's ID, which is dropped.
var miioInstance = regexp.MustCompile(`^([a-z0-9]+(?:-[a-z0-9]+)+)_mi(?:io|ap)[0-9A-Fa-f]+$`)

func miioModel(instance string) string {
	m := miioInstance.FindStringSubmatch(instance)
	if m == nil {
		return ""
	}
	return strings.ReplaceAll(m[1], "-", ".")
}

func miio(t map[string]string) []Claim {
	return []Claim{{Field: Maker, Value: "Xiaomi"}, {Field: Model, Value: t["model"]}}
}

// printerMakers are the names printers start their model with, in lower
// case, and the makers' usual names. Longer names come first.
var printerMakers = []struct{ prefix, name string }{
	{"hewlett-packard", "HP"}, {"hewlett packard", "HP"}, {"konica minolta", "Konica Minolta"}, {"brother", "Brother"},
	{"toshiba", "Toshiba"}, {"samsung", "Samsung"}, {"lexmark", "Lexmark"}, {"kyocera", "Kyocera"}, {"pantum", "Pantum"},
	{"canon", "Canon"}, {"epson", "Epson"}, {"xerox", "Xerox"}, {"ricoh", "Ricoh"}, {"sharp", "Sharp"}, {"zebra", "Zebra"},
	{"dell", "Dell"}, {"oki", "OKI"}, {"hp", "HP"},
}

func printerClaims(t map[string]string) []Claim {
	model := t["ty"]
	if model == "" {
		model = t["usb_MDL"]
	}
	if model == "" { // "(HP LaserJet Pro MFP M428fdw)"
		model = strings.TrimSuffix(strings.TrimPrefix(t["product"], "("), ")")
	}
	return makerModel(t["usb_MFG"], model)
}

// makerModel gives the maker its usual name and drops it from the front of
// the model, so that "Hewlett Packard" and "HP LaserJet 400" become "HP" and
// "LaserJet 400".
func makerModel(maker, model string) []Claim {
	maker = strings.TrimSpace(maker)
	for _, m := range printerMakers {
		if strings.EqualFold(maker, m.prefix) {
			maker = m.name
			break
		}
	}
	for _, m := range printerMakers {
		if len(model) > len(m.prefix) && model[len(m.prefix)] == ' ' && strings.EqualFold(model[:len(m.prefix)], m.prefix) {
			if maker == "" {
				maker = m.name
			}
			if maker == m.name {
				model = strings.TrimSpace(model[len(m.prefix):])
			}
			break
		}
	}
	return []Claim{{Field: Maker, Value: maker}, {Field: Model, Value: model}}
}
