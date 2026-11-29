package sensor

import (
	"bytes"
	"errors"
	"slices"
	"strings"
)

// mdnsInfo is what a multicast DNS response announces about its sender.
type mdnsInfo struct {
	hostname string
	services []string // service types such as "_googlecast._tcp"
	txt      []string
}

const (
	mdnsMaxServices = 16
	mdnsMaxTXT      = 16
)

var errNoMDNS = errors.New("mdns: not a response")

// parseMDNS decodes an mDNS message (RFC 6762) and collects, from responses
// only, the announced host name, service types and TXT strings. Names keep
// their case.
func parseMDNS(p []byte) (mdnsInfo, error) {
	var info mdnsInfo
	m, err := parseDNS(p, false, true)
	if err != nil {
		return info, err
	}
	if !m.response {
		return info, errNoMDNS
	}
	addService := func(name string) {
		if t, ok := serviceType(name); ok && !slices.Contains(info.services, t) && len(info.services) < mdnsMaxServices {
			info.services = append(info.services, t)
		}
	}
	var srvTarget, ptrHost string
	for _, rr := range append(m.answers, m.extra...) {
		switch rr.rtype {
		case dnsTypePTR:
			switch {
			case strings.EqualFold(rr.name, "_services._dns-sd._udp.local"):
				addService(rr.target)
			case hasSuffixFold(rr.name, ".in-addr.arpa") || hasSuffixFold(rr.name, ".ip6.arpa"):
				if ptrHost == "" {
					ptrHost = rr.target
				}
			default:
				addService(rr.name)
			}
		case dnsTypeSRV:
			addService(rr.name)
			if srvTarget == "" {
				srvTarget = rr.target
			}
		case dnsTypeA, dnsTypeAAAA:
			if info.hostname == "" && rr.name != "." {
				info.hostname = rr.name
			}
		case dnsTypeTXT:
			for _, s := range rr.txt {
				if len(info.txt) < mdnsMaxTXT && !slices.Contains(info.txt, s) {
					info.txt = append(info.txt, s)
				}
			}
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
			s.usn = escapeText(v)
		case "NTS":
			s.alive = s.alive || bytes.EqualFold(v, []byte("ssdp:alive"))
		}
	}
	return s, nil
}
