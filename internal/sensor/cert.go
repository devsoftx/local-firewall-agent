package sensor

import (
	"bytes"
	"net/netip"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// Limits on what is kept of a certificate.
const (
	certMaxNames = 8   // names and addresses
	certMaxText  = 128 // bytes of a subject or an issuer
)

// Object identifiers of the name attributes and the extension read.
var (
	oidCommonName   = []byte{0x55, 0x04, 0x03}
	oidOrganization = []byte{0x55, 0x04, 0x0a}
	oidSubjectAlt   = []byte{0x55, 0x1d, 0x11}
)

// parseCertificate reads what event.Certificate keeps from a DER X.509
// certificate (RFC 5280): the subject's and the issuer's names, the
// validity and the subject alternative names. It reads nothing else, so
// unusual keys, signatures and extensions, which devices' own certificates
// often have, do not matter. ok is false when the structure is not a
// certificate. Nothing is verified.
func parseCertificate(der []byte) (*event.Certificate, bool) {
	in := cryptobyte.String(der)
	var cert, tbs cryptobyte.String
	if !in.ReadASN1(&cert, cbasn1.SEQUENCE) || !cert.ReadASN1(&tbs, cbasn1.SEQUENCE) {
		return nil, false
	}
	var serial, sigAlg, issuer, validity, subject, spki cryptobyte.String
	if !tbs.SkipOptionalASN1(cbasn1.Tag(0).Constructed().ContextSpecific()) || // version
		!tbs.ReadASN1Element(&serial, cbasn1.INTEGER) ||
		!tbs.ReadASN1(&sigAlg, cbasn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&issuer, cbasn1.SEQUENCE) ||
		!tbs.ReadASN1(&validity, cbasn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&subject, cbasn1.SEQUENCE) ||
		!tbs.ReadASN1(&spki, cbasn1.SEQUENCE) {
		return nil, false
	}
	c := &event.Certificate{SelfSigned: bytes.Equal(issuer, subject)}
	c.NotBefore, _ = readTime(&validity)
	c.NotAfter, _ = readTime(&validity)
	subjCN, subjO := readX501Name(subject)
	issCN, issO := readX501Name(issuer)
	c.Subject = subjCN
	if c.Subject == "" {
		c.Subject = subjO
	}
	switch {
	case issO != "" && issCN != "" && issO != issCN:
		c.Issuer = cutText(issO + ", " + issCN)
	case issCN != "":
		c.Issuer = issCN
	default:
		c.Issuer = issO
	}
	// Optional issuer and subject unique IDs, then the extensions.
	tbs.SkipOptionalASN1(cbasn1.Tag(1).ContextSpecific())
	tbs.SkipOptionalASN1(cbasn1.Tag(2).ContextSpecific())
	var exts cryptobyte.String
	var present bool
	if tbs.ReadOptionalASN1(&exts, &present, cbasn1.Tag(3).Constructed().ContextSpecific()) && present {
		var list cryptobyte.String
		if exts.ReadASN1(&list, cbasn1.SEQUENCE) {
			c.Names = readAltNames(list)
		}
	}
	return c, true
}

// readTime reads a UTCTime or a GeneralizedTime; zero when it is neither.
func readTime(s *cryptobyte.String) (time.Time, bool) {
	var t time.Time
	switch {
	case s.PeekASN1Tag(cbasn1.UTCTime):
		if s.ReadASN1UTCTime(&t) {
			return t.UTC(), true
		}
	case s.PeekASN1Tag(cbasn1.GeneralizedTime):
		if s.ReadASN1GeneralizedTime(&t) {
			return t.UTC(), true
		}
	}
	s.ReadAnyASN1(new(cryptobyte.String), new(cbasn1.Tag)) // skip it
	return time.Time{}, false
}

// readX501Name returns the first common name and organization of an X.501
// Name: a sequence of sets of (type, value) pairs.
func readX501Name(name cryptobyte.String) (cn, org string) {
	var rdns cryptobyte.String
	if !name.ReadASN1(&rdns, cbasn1.SEQUENCE) {
		return "", ""
	}
	for !rdns.Empty() {
		var set cryptobyte.String
		if !rdns.ReadASN1(&set, cbasn1.SET) {
			break
		}
		for !set.Empty() {
			var atv cryptobyte.String
			var oid, val cryptobyte.String
			var tag cbasn1.Tag
			if !set.ReadASN1(&atv, cbasn1.SEQUENCE) || !atv.ReadASN1(&oid, cbasn1.OBJECT_IDENTIFIER) || !atv.ReadAnyASN1(&val, &tag) {
				return cn, org
			}
			switch {
			case cn == "" && bytes.Equal(oid, oidCommonName):
				cn = asn1Text(val, tag)
			case org == "" && bytes.Equal(oid, oidOrganization):
				org = asn1Text(val, tag)
			}
		}
	}
	return cn, org
}

// asn1Text decodes the string types names use. Text that cannot be shown
// is escaped (invariant I6), and long text is cut.
func asn1Text(b []byte, tag cbasn1.Tag) string {
	switch tag {
	case cbasn1.UTF8String, cbasn1.PrintableString, cbasn1.IA5String, cbasn1.Tag(20): // 20: T61String
	case cbasn1.Tag(30): // BMPString: UTF-16, big-endian
		if len(b)%2 != 0 {
			return ""
		}
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		}
		b = []byte(string(utf16.Decode(u)))
	default:
		return ""
	}
	return cutText(escapeText(b))
}

func cutText(s string) string {
	if len(s) <= certMaxText {
		return s
	}
	s = s[:certMaxText]
	for len(s) > 0 && s[len(s)-1]&0xc0 == 0x80 { // a cut character
		s = s[:len(s)-1]
	}
	if len(s) > 0 && s[len(s)-1] >= 0xc0 {
		s = s[:len(s)-1]
	}
	return s
}

// readAltNames returns the DNS names and addresses of the subject
// alternative name extension, at most certMaxNames.
func readAltNames(exts cryptobyte.String) []string {
	for !exts.Empty() {
		var ext, oid, value cryptobyte.String
		if !exts.ReadASN1(&ext, cbasn1.SEQUENCE) || !ext.ReadASN1(&oid, cbasn1.OBJECT_IDENTIFIER) {
			return nil
		}
		if !bytes.Equal(oid, oidSubjectAlt) {
			continue
		}
		ext.SkipOptionalASN1(cbasn1.BOOLEAN) // critical
		var names cryptobyte.String
		if !ext.ReadASN1(&value, cbasn1.OCTET_STRING) || !value.ReadASN1(&names, cbasn1.SEQUENCE) {
			return nil
		}
		var out []string
		for !names.Empty() && len(out) < certMaxNames {
			var v cryptobyte.String
			var tag cbasn1.Tag
			if !names.ReadAnyASN1(&v, &tag) {
				break
			}
			switch tag {
			case cbasn1.Tag(2).ContextSpecific(): // dNSName
				if n := normalizeHostname(v); n != "" {
					out = append(out, n)
				}
			case cbasn1.Tag(7).ContextSpecific(): // iPAddress
				if a, ok := netip.AddrFromSlice(v); ok {
					out = append(out, a.Unmap().String())
				}
			}
		}
		return out
	}
	return nil
}
