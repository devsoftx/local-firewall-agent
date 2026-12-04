package sensor

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"unicode"
	"unicode/utf8"
)

// DNS record types the sensor decodes or names.
const (
	dnsTypeA     = 1
	dnsTypeNS    = 2
	dnsTypeCNAME = 5
	dnsTypePTR   = 12
	dnsTypeTXT   = 16
	dnsTypeAAAA  = 28
	dnsTypeSRV   = 33
)

var dnsTypeNames = map[uint16]string{
	1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT",
	28: "AAAA", 33: "SRV", 35: "NAPTR", 39: "DNAME", 41: "OPT", 43: "DS", 46: "RRSIG",
	47: "NSEC", 48: "DNSKEY", 50: "NSEC3", 52: "TLSA", 64: "SVCB", 65: "HTTPS",
	99: "SPF", 251: "IXFR", 252: "AXFR", 255: "ANY", 256: "URI", 257: "CAA",
}

func dnsTypeName(t uint16) string {
	if n, ok := dnsTypeNames[t]; ok {
		return n
	}
	return "TYPE" + strconv.Itoa(int(t))
}

var dnsRCodes = []string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE"}

func dnsRCodeName(c uint8) string {
	if int(c) < len(dnsRCodes) {
		return dnsRCodes[c]
	}
	return "RCODE" + strconv.Itoa(int(c))
}

// Parser limits. Anything larger is truncated, not rejected, except where
// a count makes the message implausible.
const (
	dnsMaxQuestions = 16 // more than this and the message is rejected
	dnsKeepQuestion = 4  // questions kept for events
	dnsMaxRRs       = 64 // per section
	dnsMaxPointers  = 32 // compression pointers followed per name
	dnsMaxTXT       = 64 // TXT strings read per record; a HomePod announces 19
)

var (
	errDNSShort   = errors.New("dns: truncated message")
	errDNSLabel   = errors.New("dns: bad label")
	errDNSPointer = errors.New("dns: too many compression pointers")
	errDNSName    = errors.New("dns: name longer than 255 bytes")
	errDNSCount   = errors.New("dns: implausible question count")
)

type dnsMessage struct {
	id        uint16
	response  bool
	opcode    uint8
	rcode     uint8
	questions []dnsQuestion
	answers   []dnsRR
	extra     []dnsRR // authority and additional sections, when requested
}

type dnsQuestion struct {
	name  string
	qtype uint16
}

type dnsRR struct {
	name   string
	rtype  uint16
	ttl    uint32
	addr   netip.Addr // A, AAAA
	target string     // CNAME, PTR, NS, SRV
	port   uint16     // SRV
	txt    []string   // TXT
}

// parseDNS decodes a DNS message (RFC 1035). lower folds ASCII names to
// lower case, as for queries on port 53; mDNS keeps case. withExtra also
// decodes the authority and additional sections. Names are returned in
// presentation format with untrusted bytes escaped (see appendLabel). It
// never panics; malformed record data leaves that record's data empty.
func parseDNS(msg []byte, lower, withExtra bool) (dnsMessage, error) {
	var m dnsMessage
	if len(msg) < 12 {
		return m, errDNSShort
	}
	m.id = binary.BigEndian.Uint16(msg[0:2])
	flags := binary.BigEndian.Uint16(msg[2:4])
	m.response = flags&0x8000 != 0
	m.opcode = uint8(flags>>11) & 0xF
	m.rcode = uint8(flags & 0xF)
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))
	ar := int(binary.BigEndian.Uint16(msg[10:12]))
	if qd > dnsMaxQuestions {
		return m, errDNSCount
	}

	off := 12
	for i := range qd {
		name, next, err := readName(msg, off, lower)
		if err != nil {
			return m, err
		}
		if next+4 > len(msg) {
			return m, errDNSShort
		}
		if i < dnsKeepQuestion {
			m.questions = append(m.questions, dnsQuestion{name: name, qtype: binary.BigEndian.Uint16(msg[next:])})
		}
		off = next + 4
	}

	var err error
	if m.answers, off, err = readRRs(msg, off, an, lower); err != nil {
		return m, err
	}
	if withExtra {
		var auth, add []dnsRR
		if auth, off, err = readRRs(msg, off, ns, lower); err != nil {
			return m, err
		}
		if add, _, err = readRRs(msg, off, ar, lower); err != nil {
			return m, err
		}
		m.extra = append(auth, add...)
	}
	return m, nil
}

// readRRs reads up to dnsMaxRRs records of count, then stops: the rest of
// the message is ignored rather than walked.
func readRRs(msg []byte, off, count int, lower bool) ([]dnsRR, int, error) {
	count = min(count, dnsMaxRRs)
	var out []dnsRR
	for range count {
		name, next, err := readName(msg, off, lower)
		if err != nil {
			return out, off, err
		}
		if next+10 > len(msg) {
			return out, off, errDNSShort
		}
		rr := dnsRR{
			name:  name,
			rtype: binary.BigEndian.Uint16(msg[next:]),
			ttl:   binary.BigEndian.Uint32(msg[next+4:]),
		}
		rdlen := int(binary.BigEndian.Uint16(msg[next+8:]))
		start := next + 10
		end := start + rdlen
		if end > len(msg) {
			return out, off, errDNSShort
		}
		rdata := msg[start:end]
		switch rr.rtype {
		case dnsTypeA:
			if a, ok := netip.AddrFromSlice(rdata); ok && rdlen == 4 {
				rr.addr = a
			}
		case dnsTypeAAAA:
			if a, ok := netip.AddrFromSlice(rdata); ok && rdlen == 16 {
				rr.addr = a
			}
		case dnsTypeCNAME, dnsTypePTR, dnsTypeNS:
			if t, tnext, err := readName(msg, start, lower); err == nil && tnext <= end {
				rr.target = t
			}
		case dnsTypeSRV:
			if rdlen >= 7 {
				rr.port = binary.BigEndian.Uint16(rdata[4:6])
				if t, tnext, err := readName(msg, start+6, lower); err == nil && tnext <= end {
					rr.target = t
				}
			}
		case dnsTypeTXT:
			for p := 0; p < len(rdata) && len(rr.txt) < dnsMaxTXT; {
				n := int(rdata[p])
				if p+1+n > len(rdata) {
					break
				}
				if n > 0 {
					rr.txt = append(rr.txt, escapeText(rdata[p+1:p+1+n]))
				}
				p += 1 + n
			}
		}
		out = append(out, rr)
		off = end
	}
	return out, off, nil
}

// readName decodes a possibly compressed name at off and returns it with the
// offset just past it in the original (uncompressed) position.
func readName(msg []byte, off int, lower bool) (string, int, error) {
	var buf []byte
	next, pointers, wire := -1, 0, 1
	for {
		if off >= len(msg) {
			return "", 0, errDNSShort
		}
		l := int(msg[off])
		switch l & 0xC0 {
		case 0x00:
			if l == 0 {
				if next < 0 {
					next = off + 1
				}
				if len(buf) == 0 {
					return ".", next, nil
				}
				return string(buf), next, nil
			}
			if off+1+l > len(msg) {
				return "", 0, errDNSShort
			}
			if wire += l + 1; wire > 255 {
				return "", 0, errDNSName
			}
			if len(buf) > 0 {
				buf = append(buf, '.')
			}
			buf = appendLabel(buf, msg[off+1:off+1+l], lower)
			off += 1 + l
		case 0xC0:
			if off+1 >= len(msg) {
				return "", 0, errDNSShort
			}
			if next < 0 {
				next = off + 2
			}
			if pointers++; pointers > dnsMaxPointers {
				return "", 0, errDNSPointer
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
		default:
			return "", 0, errDNSLabel
		}
	}
}

// appendLabel writes one label in presentation format: printable UTF-8 is
// kept, '.' and '\' are backslash-escaped, and any other byte (control
// characters, invalid UTF-8) becomes \DDD as in RFC 1035 master files. So
// the result is unambiguous and safe to print, though still untrusted (I6).
func appendLabel(dst, label []byte, lower bool) []byte {
	for i := 0; i < len(label); {
		c := label[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '.' || c == '\\':
				dst = append(dst, '\\', c)
			case c >= 'A' && c <= 'Z' && lower:
				dst = append(dst, c+'a'-'A')
			case c >= 0x20 && c < 0x7F:
				dst = append(dst, c)
			default:
				dst = fmt.Appendf(dst, "\\%03d", c)
			}
			i++
			continue
		}
		r, n := utf8.DecodeRune(label[i:])
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			dst = fmt.Appendf(dst, "\\%03d", c)
			i++
			continue
		}
		dst = append(dst, label[i:i+n]...)
		i += n
	}
	return dst
}

// maxTextLen caps any single text value taken from the network.
const maxTextLen = 255

// escapeText makes an untrusted byte string printable: printable UTF-8 is
// kept, '\' is doubled, and other bytes become \xHH. Input past maxTextLen
// bytes is dropped.
func escapeText(b []byte) string {
	if len(b) > maxTextLen {
		b = b[:maxTextLen]
	}
	dst := make([]byte, 0, len(b))
	for i := 0; i < len(b); {
		c := b[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '\\':
				dst = append(dst, '\\', '\\')
			case c >= 0x20 && c < 0x7F:
				dst = append(dst, c)
			default:
				dst = fmt.Appendf(dst, "\\x%02x", c)
			}
			i++
			continue
		}
		r, n := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			dst = fmt.Appendf(dst, "\\x%02x", c)
			i++
			continue
		}
		dst = append(dst, b[i:i+n]...)
		i += n
	}
	return string(dst)
}
