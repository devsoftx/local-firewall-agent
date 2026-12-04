package sensor

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/identity"
)

// mdnsInfo is what a multicast DNS response announces about its sender.
type mdnsInfo struct {
	hostname string
	services []string // service types such as "_googlecast._tcp"
	// announced are the service instances that say what the device is,
	// reduced to the text keys that do (package identity).
	announced []event.Announcement
}

const (
	mdnsMaxServices  = 16
	mdnsMaxAnnounced = 16
)

var errNoMDNS = errors.New("mdns: not a response")

// parseMDNS decodes an mDNS message (RFC 6762) and collects, from responses
// only, the announced host name, service types and what the services' TXT
// records say about the device. Names keep their case.
//
// src is the sender's address. Some devices answer for others: an Apple TV
// for a sleeping Mac, a Thread border router for the bulbs behind it, a
// router for another network. What they announce then belongs to a host
// whose address records do not name src, and is left out.
func parseMDNS(p []byte, src netip.Addr) (mdnsInfo, error) {
	var info mdnsInfo
	// Most messages are queries. They are not parsed at all: a Mac asks 19
	// questions at once, more than a DNS query is allowed here, and that is
	// not an error to count.
	if len(p) > 2 && p[2]&0x80 == 0 {
		return info, errNoMDNS
	}
	m, err := parseDNS(p, false, true)
	if err != nil {
		return info, err
	}
	rrs := append(m.answers, m.extra...)
	who := attribute(rrs, src)
	if who.allOthers {
		return info, errNoMDNS
	}
	addService := func(name string) {
		if t, ok := serviceType(name); ok && !slices.Contains(info.services, t) && len(info.services) < mdnsMaxServices {
			info.services = append(info.services, t)
		}
	}
	var srvTarget, ptrHost string
	for _, rr := range rrs {
		switch rr.rtype {
		case dnsTypePTR:
			switch {
			case strings.EqualFold(rr.name, "_services._dns-sd._udp.local"):
				addService(rr.target)
			case hasSuffixFold(rr.name, ".in-addr.arpa") || hasSuffixFold(rr.name, ".ip6.arpa"):
				if ptrHost == "" {
					ptrHost = rr.target
				}
			case !who.otherInstance(rr.target):
				addService(rr.name)
			}
		case dnsTypeSRV:
			if who.otherInstance(rr.name) {
				continue
			}
			addService(rr.name)
			if srvTarget == "" {
				srvTarget = rr.target
			}
		case dnsTypeA, dnsTypeAAAA:
			if info.hostname == "" && rr.name != "." && !who.otherHost(rr.name) {
				info.hostname = rr.name
			}
		}
	}
	info.announced = announced(rrs, who)
	if info.hostname == "" {
		info.hostname = srvTarget
	}
	if info.hostname == "" {
		info.hostname = ptrHost
	}
	slices.Sort(info.services)
	return info, nil
}

// attribution says which records of an mDNS message are about the sender.
type attribution struct {
	hosts     map[string]bool // host name, lower case -> one of its addresses is the sender's
	others    map[string]bool // service instances, lower case, on other devices' hosts
	anyOther  bool            // some host in the message is another device
	allOthers bool            // every host in it is
}

// attribute reads the address and SRV records. Without address records the
// sender's word is taken.
func attribute(rrs []dnsRR, src netip.Addr) attribution {
	a := attribution{hosts: map[string]bool{}, others: map[string]bool{}}
	for _, rr := range rrs {
		if (rr.rtype == dnsTypeA || rr.rtype == dnsTypeAAAA) && rr.addr.IsValid() {
			host := strings.ToLower(rr.name)
			a.hosts[host] = a.hosts[host] || rr.addr == src
		}
	}
	anyOwn := false
	for _, own := range a.hosts {
		anyOwn, a.anyOther = anyOwn || own, a.anyOther || !own
	}
	a.allOthers = a.anyOther && !anyOwn
	if a.anyOther {
		for _, rr := range rrs {
			if rr.rtype == dnsTypeSRV && a.otherHost(rr.target) {
				a.others[strings.ToLower(rr.name)] = true
			}
		}
	}
	return a
}

func (a attribution) otherHost(name string) bool {
	if !a.anyOther {
		return false
	}
	own, known := a.hosts[strings.ToLower(name)]
	return known && !own
}

func (a attribution) otherInstance(name string) bool {
	return len(a.others) > 0 && a.others[strings.ToLower(name)]
}

// announced collects the service instances that say what the sender is. A
// TXT record belongs to the instance it is named after: the same key means
// different things in different services.
func announced(rrs []dnsRR, who attribution) []event.Announcement {
	type instance struct {
		label, service string
		txt            []string
		srv            bool
		skip           bool
	}
	var list []*instance
	byName := map[string]*instance{}
	for _, rr := range rrs {
		if rr.rtype != dnsTypeSRV && rr.rtype != dnsTypeTXT {
			continue
		}
		// Most names are dropped here, before any of them is stored: a
		// message can hold a hundred long ones.
		label, service, ok := splitInstance(rr.name)
		if !ok || !identity.Known(service) || who.otherInstance(rr.name) {
			continue
		}
		key := strings.ToLower(label) + "." + service
		in := byName[key]
		if in == nil {
			in = &instance{label: label, service: service}
			byName[key] = in
			list = append(list, in)
		}
		if rr.rtype == dnsTypeSRV {
			in.srv = true
			// Port 0 only reserves the name: a computer that shares a
			// printer registers _printer._tcp so (Bonjour Printing
			// Specification, flagship naming).
			in.skip = in.skip || rr.port == 0
		} else if in.txt == nil {
			in.txt = rr.txt
		}
	}
	var out []event.Announcement
	for _, in := range list {
		// Without an SRV record (_device-info has none) nothing ties the
		// instance to a host, so it counts only if the message is about no
		// other device.
		if in.skip || !in.srv && who.anyOther || len(out) >= mdnsMaxAnnounced {
			continue
		}
		if a, ok := identity.Announce(in.service, in.label, in.txt); ok {
			out = append(out, a)
		}
	}
	return out
}

// serviceType extracts "_service._tcp" from a DNS-SD name such as
// "Kitchen._googlecast._tcp.local" or "_googlecast._tcp.local". The
// enumeration name "_services._dns-sd._udp.local" is not a service.
func serviceType(name string) (string, bool) {
	for {
		label, rest, ok := strings.Cut(name, ".")
		if !ok {
			return "", false
		}
		if strings.HasPrefix(label, "_") {
			proto, _, _ := strings.Cut(rest, ".")
			if strings.EqualFold(proto, "_tcp") || strings.EqualFold(proto, "_udp") {
				if strings.EqualFold(label, "_dns-sd") {
					return "", false // the DNS-SD meta-service, not a service
				}
				return label + "." + strings.ToLower(proto), true
			}
		}
		name = rest
	}
}

// nbsp is a no-break space as a DNS name's escapes write it. Names that
// people read may hold one, and it means a space.
const nbsp = `\194\160`

// splitInstance splits the name of a service instance, such as
// "Kitchen 2\.0._hap._tcp.local", into the instance name without its
// escapes and the service type.
func splitInstance(name string) (instance, service string, ok bool) {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		switch c := name[i]; {
		case strings.HasPrefix(name[i:], nbsp):
			b.WriteByte(' ')
			i += len(nbsp) - 1
		case c == '\\' && i+1 < len(name) && (name[i+1] == '.' || name[i+1] == '\\'):
			i++
			b.WriteByte(name[i])
		case c == '.':
			labels := strings.SplitN(name[i+1:], ".", 3)
			if len(labels) < 2 || !strings.HasPrefix(labels[0], "_") {
				return "", "", false
			}
			proto := strings.ToLower(labels[1])
			return b.String(), labels[0] + "." + proto, proto == "_tcp" || proto == "_udp"
		default:
			b.WriteByte(c)
		}
	}
	return "", "", false
}

func hasSuffixFold(s, suffix string) bool {
	return len(s) >= len(suffix) && strings.EqualFold(s[len(s)-len(suffix):], suffix)
}

// ssdpInfo is what an SSDP announcement or search response says (UPnP
// Device Architecture 2.0, section 1).
type ssdpInfo struct {
	notify   bool // NOTIFY; otherwise a search response
	alive    bool // NTS ssdp:alive (always true for responses)
	server   string
	location string
	nt       string // NT, or ST in a response
	usn      string
}

const (
	ssdpMaxBytes   = 8 << 10
	ssdpMaxHeaders = 32
)

var errNoSSDP = errors.New("ssdp: not a NOTIFY or search response")

// parseSSDP decodes an SSDP NOTIFY or a 200 response to M-SEARCH. Requests
// (M-SEARCH) are rejected: they describe what a device looks for, not what
// it is.
func parseSSDP(p []byte) (ssdpInfo, error) {
	var s ssdpInfo
	if len(p) > ssdpMaxBytes {
		p = p[:ssdpMaxBytes]
	}
	line, rest, _ := bytes.Cut(p, []byte("\n"))
	line = bytes.TrimRight(line, "\r")
	switch {
	case bytes.HasPrefix(line, []byte("NOTIFY * HTTP/1.")):
		s.notify = true
	case bytes.HasPrefix(line, []byte("HTTP/1.")) && bytes.Contains(line, []byte(" 200")):
		s.alive = true
	default:
		return s, errNoSSDP
	}
	for i := 0; i < ssdpMaxHeaders && len(rest) > 0; i++ {
		line, rest, _ = bytes.Cut(rest, []byte("\n"))
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			break
		}
		k, v, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		v = bytes.TrimSpace(v)
		switch strings.ToUpper(string(bytes.TrimSpace(k))) {
		case "SERVER":
			s.server = escapeText(v)
		case "LOCATION":
			s.location = escapeText(v)
		case "NT", "ST":
			s.nt = identity.CleanUSN(escapeText(v))
		case "USN":
			s.usn = identity.CleanUSN(escapeText(v))
		case "NTS":
			s.alive = s.alive || bytes.EqualFold(v, []byte("ssdp:alive"))
		}
	}
	return s, nil
}
