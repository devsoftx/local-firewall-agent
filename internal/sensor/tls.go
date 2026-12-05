package sensor

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// TLS extension types used here.
const (
	extSNI               = 0x0000
	extSignatureAlgs     = 0x000d
	extALPN              = 0x0010
	extSupportedVersions = 0x002b
)

const (
	tlsMaxHello = 16 << 10 // largest ClientHello the sensor reassembles
	tlsMaxALPN  = 8        // ALPN values kept
)

var (
	errTLSShort     = errors.New("tls: truncated client hello")
	errTLSNotHello  = errors.New("tls: not a client hello")
	errTLSTooLarge  = errors.New("tls: client hello too large")
	errTLSNotRecord = errors.New("tls: not a handshake record")
)

// clientHello holds what the sensor reads from a ClientHello. Lists keep
// wire order, GREASE values included; JA4 filters them.
type clientHello struct {
	legacyVersion     uint16
	ciphers           []uint16
	extensions        []uint16
	sni               string
	hasSNI            bool
	alpn              []string // escaped for output
	alpnFirst         []byte   // first ALPN value, raw, for JA4
	supportedVersions []uint16
	sigAlgs           []uint16
}

// tlsReader is a bounds-checked cursor; every read reports success.
type tlsReader struct{ b []byte }

func (r *tlsReader) u8() (uint8, bool) {
	if len(r.b) < 1 {
		return 0, false
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v, true
}

func (r *tlsReader) u16() (uint16, bool) {
	if len(r.b) < 2 {
		return 0, false
	}
	v := binary.BigEndian.Uint16(r.b)
	r.b = r.b[2:]
	return v, true
}

func (r *tlsReader) bytes(n int) ([]byte, bool) {
	if n < 0 || len(r.b) < n {
		return nil, false
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v, true
}

// vec8 and vec16 read a length-prefixed vector.
func (r *tlsReader) vec8() ([]byte, bool) {
	n, ok := r.u8()
	if !ok {
		return nil, false
	}
	return r.bytes(int(n))
}

func (r *tlsReader) vec16() ([]byte, bool) {
	n, ok := r.u16()
	if !ok {
		return nil, false
	}
	return r.bytes(int(n))
}

func u16List(b []byte) []uint16 {
	out := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		out = append(out, binary.BigEndian.Uint16(b[i:]))
	}
	return out
}

// parseClientHello decodes a handshake message (type, 24-bit length, body)
// holding a ClientHello (RFC 8446 section 4.1.2). Malformed extensions are
// skipped; a malformed fixed part is an error.
func parseClientHello(msg []byte) (clientHello, error) {
	var h clientHello
	if len(msg) < 4 {
		return h, errTLSShort
	}
	if msg[0] != 1 {
		return h, errTLSNotHello
	}
	n := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
	if n > len(msg)-4 {
		return h, errTLSShort
	}
	r := tlsReader{msg[4 : 4+n]}
	var ok bool
	if h.legacyVersion, ok = r.u16(); !ok {
		return h, errTLSShort
	}
	if _, ok = r.bytes(32); !ok { // random
		return h, errTLSShort
	}
	if _, ok = r.vec8(); !ok { // legacy_session_id
		return h, errTLSShort
	}
	suites, ok := r.vec16()
	if !ok || len(suites)%2 != 0 {
		return h, errTLSShort
	}
	h.ciphers = u16List(suites)
	if _, ok = r.vec8(); !ok { // legacy_compression_methods
		return h, errTLSShort
	}
	if len(r.b) == 0 {
		return h, nil // no extensions (TLS 1.0-style hello)
	}
	exts, ok := r.vec16()
	if !ok {
		return h, errTLSShort
	}
	er := tlsReader{exts}
	for len(er.b) > 0 {
		typ, ok1 := er.u16()
		data, ok2 := er.vec16()
		if !ok1 || !ok2 {
			break
		}
		h.extensions = append(h.extensions, typ)
		d := tlsReader{data}
		switch typ {
		case extSNI:
			h.hasSNI = true
			list, ok := d.vec16()
			lr := tlsReader{list}
			for ok && len(lr.b) > 0 {
				kind, ok1 := lr.u8()
				name, ok2 := lr.vec16()
				if !ok1 || !ok2 {
					break
				}
				if kind == 0 && h.sni == "" {
					h.sni = normalizeHostname(name)
				}
			}
		case extALPN:
			list, ok := d.vec16()
			lr := tlsReader{list}
			for ok && len(lr.b) > 0 {
				p, ok1 := lr.vec8()
				if !ok1 {
					break
				}
				if h.alpnFirst == nil {
					h.alpnFirst = slices.Clone(p)
				}
				if len(h.alpn) < tlsMaxALPN {
					h.alpn = append(h.alpn, escapeText(p))
				}
			}
		case extSupportedVersions:
			if list, ok := d.vec8(); ok {
				h.supportedVersions = u16List(list)
			}
		case extSignatureAlgs:
			if list, ok := d.vec16(); ok {
				h.sigAlgs = u16List(list)
			}
		}
	}
	return h, nil
}

// normalizeHostname lower-cases ASCII, drops a trailing dot, and escapes
// anything unprintable, as for DNS names.
func normalizeHostname(b []byte) string {
	if len(b) > 0 && b[len(b)-1] == '.' {
		b = b[:len(b)-1]
	}
	if len(b) > maxTextLen {
		b = b[:maxTextLen]
	}
	var out []byte
	for _, label := range strings.Split(string(b), ".") {
		if len(out) > 0 {
			out = append(out, '.')
		}
		out = appendLabel(out, []byte(label), true)
	}
	return string(out)
}

// isGREASE reports RFC 8701 reserved values (0x0a0a, 0x1a1a, ..., 0xfafa).
func isGREASE(v uint16) bool { return v>>8 == v&0xFF && v&0x0F == 0x0A }

func withoutGREASE(vs []uint16) []uint16 {
	out := make([]uint16, 0, len(vs))
	for _, v := range vs {
		if !isGREASE(v) {
			out = append(out, v)
		}
	}
	return out
}

// ja4 computes the JA4 TLS client fingerprint for TLS over TCP, following
// FoxIO's published algorithm (technical_details/JA4.md). JA4 is BSD
// 3-Clause and not patented; the other JA4+ methods are under the FoxIO
// License and are deliberately not implemented. See DECISIONS.md.
func ja4(h clientHello) string {
	ciphers := withoutGREASE(h.ciphers)
	exts := withoutGREASE(h.extensions)

	version := h.legacyVersion
	if sv := withoutGREASE(h.supportedVersions); len(sv) > 0 {
		version = slices.Max(sv)
	}
	var a strings.Builder
	a.WriteByte('t')
	a.WriteString(tlsVersionCode(version))
	if h.hasSNI {
		a.WriteByte('d')
	} else {
		a.WriteByte('i')
	}
	a.WriteString(twoDigits(len(ciphers)))
	a.WriteString(twoDigits(len(exts)))
	a.WriteString(alpnCode(h.alpnFirst))

	slices.Sort(ciphers)
	b := truncatedHash(hexList(ciphers), len(ciphers) == 0)

	var sorted []uint16
	for _, e := range exts {
		if e != extSNI && e != extALPN {
			sorted = append(sorted, e)
		}
	}
	slices.Sort(sorted)
	c := hexList(sorted)
	if sig := withoutGREASE(h.sigAlgs); len(sig) > 0 {
		c += "_" + hexList(sig)
	}
	return a.String() + "_" + b + "_" + truncatedHash(c, len(sorted) == 0)
}

func tlsVersionCode(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	}
	return "00"
}

func twoDigits(n int) string {
	n = min(n, 99)
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// alpnCode is the first and last character of the first ALPN value, or of
// its hex form when either is not alphanumeric, or "00" when there is none.
func alpnCode(first []byte) string {
	if len(first) == 0 {
		return "00"
	}
	f, l := first[0], first[len(first)-1]
	if isAlnum(f) && isAlnum(l) {
		return string([]byte{f, l})
	}
	x := hex.EncodeToString(first)
	return string([]byte{x[0], x[len(x)-1]})
}

func hexList(vs []uint16) string {
	parts := make([]string, len(vs))
	for i, v := range vs {
		parts[i] = hex.EncodeToString([]byte{byte(v >> 8), byte(v)})
	}
	return strings.Join(parts, ",")
}

func truncatedHash(s string, empty bool) string {
	if empty {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

// looksLikeClientHello is a cheap check on the first client payload of a
// TCP flow: a handshake record of a known version, whose first message, if
// visible, is a ClientHello.
func looksLikeClientHello(p []byte) bool {
	if len(p) < 3 || p[0] != 0x16 || p[1] != 3 || p[2] > 4 {
		return false
	}
	return len(p) < 6 || p[5] == 1
}

// tlsFirstHandshake extracts the first handshake message from the start of a
// client byte stream, joining it across records if needed. needMore means
// the stream ends before the message does.
func tlsFirstHandshake(stream []byte) (msg []byte, needMore bool, err error) {
	var joined []byte
	for off, records := 0, 0; ; records++ {
		if records == tlsMaxRecords {
			return nil, false, errTLSNotRecord
		}
		if off+5 > len(stream) {
			return nil, true, nil
		}
		if stream[off] != 0x16 || stream[off+1] != 3 {
			return nil, false, errTLSNotRecord
		}
		rl := int(binary.BigEndian.Uint16(stream[off+3:]))
		if rl == 0 || rl > 1<<14+2048 {
			return nil, false, errTLSNotRecord
		}
		if off+5+rl > len(stream) {
			return nil, true, nil
		}
		frag := stream[off+5 : off+5+rl]
		off += 5 + rl
		hs := frag
		if joined != nil || len(frag) < 4 {
			joined = append(joined, frag...)
			hs = joined
		}
		if len(hs) < 4 {
			continue
		}
		if hs[0] != 1 {
			return nil, false, errTLSNotHello
		}
		n := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if n > tlsMaxHello {
			return nil, false, errTLSTooLarge
		}
		if len(hs) >= 4+n {
			return hs[:4+n], false, nil
		}
		if joined == nil {
			joined = append([]byte(nil), frag...)
		}
	}
}
