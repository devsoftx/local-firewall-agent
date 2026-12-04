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
	m, err := parseDNS(p, false, true)
	if err != nil {
		return info, err
	}
	if !m.response {
		return info, errNoMDNS
	}
	rrs := append(m.answers, m.extra...)
	addrs := map[string]bool{} // host name, lower case -> one of its addresses is src
	anyAddr, anyOwn := false, false
	for _, rr := range rrs {
		if (rr.rtype == dnsTypeA || rr.rtype == dnsTypeAAAA) && rr.addr.IsValid() {
			own := rr.addr == src
			host := strings.ToLower(rr.name)
			addrs[host] = addrs[host] || own
			anyAddr, anyOwn = true, anyOwn || own
		}
	}
	if anyAddr && !anyOwn {
		return info, errNoMDNS // all of it is about other hosts
	}
	// others reports whether host is known to be another device. Without
	// address records, the sender's word is taken.
	others := func(host string) bool {
		own, known := addrs[strings.ToLower(host)]
		return known && !own
	}
	foreign := map[string]bool{} // service instances on other devices' hosts
	for _, rr := range rrs {
		if rr.rtype == dnsTypeSRV && others(rr.target) {
			foreign[strings.ToLower(rr.name)] = true
		}
	}
	isForeign := func(name string) bool { return foreign[strings.ToLower(name)] }
	addService := func(name string) {
		if t, ok := serviceType(name); ok && !slices.Contains(info.services, t) && len(info.services) < mdnsMaxServices {
			info.services = append(info.services, t)
		}
	}
	var srvTarget, ptrHost string
	// Service instances by name, in the order they appear. A TXT record
	// belongs to the instance it is named after: the same key means
	// different things in different services.
	type instance struct {
		name string
		txt  []string
	}
	var instances []instance
	addInstance := func(name string, txt []string) {
		if isForeign(name) {
			return
		}
		i := slices.IndexFunc(instances, func(x instance) bool { return strings.EqualFold(x.name, name) })
		if i < 0 {
			if len(instances) >= 2*dnsMaxRRs {
				return
			}
			i = len(instances)
			instances = append(instances, instance{name: name})
		}
		if instances[i].txt == nil {
			instances[i].txt = txt
		}
	}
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
			case !isForeign(rr.target):
				addService(rr.name)
			}
		case dnsTypeSRV:
			if isForeign(rr.name) {
				continue
			}
			addInstance(rr.name, nil)
			addService(rr.name)
			if srvTarget == "" {
				srvTarget = rr.target
			}
		case dnsTypeA, dnsTypeAAAA:
			if info.hostname == "" && rr.name != "." && !others(rr.name) {
				info.hostname = rr.name
			}
		case dnsTypeTXT:
			addInstance(rr.name, rr.txt)
		}
	}
	for _, in := range instances {
		label, service, ok := splitInstance(in.name)
		if !ok || len(info.announced) >= mdnsMaxAnnounced {
			continue
		}
		if a, ok := identity.Announce(service, label, in.txt); ok {
			info.announced = append(info.announced, a)
		}
	}
	if info.hostname == "" {
		info.hostname = srvTarget
	}
	if info.hostname == "" {
		info.hostname = ptrHost
	}
	slices.Sort(info.services)
	return info, nil
}

// serviceType extracts "_service._tcp" from a DNS-SD name such as
// "Kitchen._googlecast._tcp.local" or "_googlecast._tcp.local". The
// enumeration name "_services._dns-sd._udp.local" is not a service.
func serviceType(name string) (string, bool) {
	labels := strings.Split(name, ".")
	for i := 0; i+1 < len(labels); i++ {
		proto := strings.ToLower(labels[i+1])
		if strings.HasPrefix(labels[i], "_") && (proto == "_tcp" || proto == "_udp") {
			if strings.EqualFold(labels[i], "_dns-sd") {
				return "", false // the DNS-SD meta-service, not a service
			}
			return labels[i] + "." + proto, true
		}
	}
	return "", false
}

// splitInstance splits the name of a service instance, such as
// "Kitchen 2\.0._hap._tcp.local", into the instance name without its
// escapes and the service type.
func splitInstance(name string) (instance, service string, ok bool) {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		switch c := name[i]; {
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
			s.nt = escapeText(v)
		case "USN":
			s.usn = identity.CleanUSN(escapeText(v))
		case "NTS":
			s.alive = s.alive || bytes.EqualFold(v, []byte("ssdp:alive"))
		}
	}
	return s, nil
}
