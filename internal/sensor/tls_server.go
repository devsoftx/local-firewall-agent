package sensor

import (
	"encoding/binary"
	"errors"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// TLS handshake message and record types read from a server.
const (
	hsServerHello = 2
	hsCertificate = 11

	recChangeCipherSpec = 20
	recAlert            = 21
	recHandshake        = 22
	recApplicationData  = 23
)

// tlsMaxLeaf is the largest server certificate the sensor reads. Most are
// 1 to 2 KB; one with hundreds of names is still far below.
const tlsMaxLeaf = 12 << 10

// tlsMaxRecords bounds the records joined into one handshake. Servers send
// one to a few; a peer that sends a byte per record only makes each parse
// dearer.
const tlsMaxRecords = 64

var (
	errTLSNotServerHello = errors.New("tls: the server's first message is not a ServerHello")
	errTLSServerShort    = errors.New("tls: truncated server hello")
)

// serverFlight is what the sensor reads from the start of a server's TLS
// stream: the version it chose and, up to TLS 1.2, its certificate.
type serverFlight struct {
	version uint16 // 0 when no ServerHello was read
	leaf    []byte // the first certificate of the Certificate message; nil if none
}

// parseServerFlight reads a server's first handshake messages from the
// start of its byte stream. more means the stream ends before they do,
// and that the version may already be known.
func parseServerFlight(stream []byte) (sf serverFlight, more bool, err error) {
	hs, open, err := serverHandshake(stream)
	if err != nil {
		return sf, false, err
	}
	r := tlsReader{hs}
	// The ServerHello.
	typ, body, complete := nextHandshake(&r)
	switch {
	case typ < 0:
		return sf, open, nil // not even a message header: an alert, or more to come
	case typ != hsServerHello:
		return sf, false, errTLSNotServerHello
	case !complete:
		if !open || len(body) > tlsMaxHello {
			return sf, false, errTLSServerShort
		}
		return sf, true, nil
	}
	if sf.version, err = serverHelloVersion(body); err != nil {
		return sf, false, err
	}
	if sf.version >= 0x0304 || sf.version == 0 {
		return sf, false, nil // TLS 1.3 encrypts the rest
	}
	// TLS 1.2 and earlier: a Certificate, unless the session was resumed.
	typ, body, _ = nextHandshake(&r)
	switch {
	case typ < 0:
		return sf, open, nil
	case typ != hsCertificate:
		return sf, false, nil
	}
	cr := tlsReader{body}
	if _, ok := cr.u24(); !ok { // the list's length
		return sf, open, nil
	}
	n, ok := cr.u24()
	switch {
	case !ok:
		return sf, open, nil
	case n == 0 || n > tlsMaxLeaf:
		return sf, false, nil
	case len(cr.b) < n:
		return sf, open, nil
	}
	sf.leaf = cr.b[:n]
	return sf, false, nil
}

func (r *tlsReader) u24() (int, bool) {
	if len(r.b) < 3 {
		return 0, false
	}
	n := int(r.b[0])<<16 | int(r.b[1])<<8 | int(r.b[2])
	r.b = r.b[3:]
	return n, true
}

// nextHandshake reads one handshake message. typ is -1 when not even its
// header is there; complete is false when its body is cut short, which
// body then holds the start of.
func nextHandshake(r *tlsReader) (typ int, body []byte, complete bool) {
	if len(r.b) < 4 {
		return -1, nil, false
	}
	typ = int(r.b[0])
	n := int(r.b[1])<<16 | int(r.b[2])<<8 | int(r.b[3])
	r.b = r.b[4:]
	if len(r.b) < n {
		body, r.b = r.b, nil
		return typ, body, false
	}
	body, r.b = r.b[:n], r.b[n:]
	return typ, body, true
}

// serverHandshake joins the handshake bytes at the start of a server's
// stream across records, including the start of a record not complete
// yet. open means more of the stream could add to them: they end with
// the stream, not with a record of another type.
func serverHandshake(stream []byte) (hs []byte, open bool, err error) {
	var joined []byte
	records := 0
	for off := 0; ; {
		if off+5 > len(stream) {
			break
		}
		if stream[off+1] != 3 {
			return nil, false, errTLSNotRecord
		}
		rl := int(binary.BigEndian.Uint16(stream[off+3:]))
		if rl == 0 || rl > 1<<14+2048 {
			return nil, false, errTLSNotRecord
		}
		switch stream[off] {
		case recHandshake:
		case recChangeCipherSpec, recAlert, recApplicationData:
			return joined, false, nil
		default:
			return nil, false, errTLSNotRecord
		}
		if records == tlsMaxRecords {
			return nil, false, errTLSNotRecord
		}
		frag := stream[off+5 : min(off+5+rl, len(stream))]
		if records == 0 {
			joined = frag // no copy for the common case of one record
		} else {
			if records == 1 {
				joined = append([]byte(nil), joined...)
			}
			joined = append(joined, frag...)
		}
		records++
		off += 5 + rl
		if off > len(stream) {
			break // a record cut short
		}
	}
	return joined, true, nil
}

// serverHelloVersion reads the version a ServerHello (or a
// HelloRetryRequest) chose: its supported_versions extension, else its
// legacy version.
func serverHelloVersion(body []byte) (uint16, error) {
	r := tlsReader{body}
	v, ok := r.u16()
	if !ok {
		return 0, errTLSServerShort
	}
	if _, ok := r.bytes(32); !ok { // random
		return 0, errTLSServerShort
	}
	if _, ok := r.vec8(); !ok { // legacy_session_id_echo
		return 0, errTLSServerShort
	}
	if _, ok := r.bytes(3); !ok { // cipher suite, compression method
		return 0, errTLSServerShort
	}
	if len(r.b) == 0 {
		return v, nil
	}
	exts, ok := r.vec16()
	if !ok {
		return 0, errTLSServerShort
	}
	er := tlsReader{exts}
	for len(er.b) > 0 {
		typ, ok1 := er.u16()
		data, ok2 := er.vec16()
		if !ok1 || !ok2 {
			break
		}
		if typ == extSupportedVersions && len(data) == 2 {
			v = binary.BigEndian.Uint16(data)
		}
	}
	return v, nil
}

// tlsVersionName names a version a server chose; "" for one it cannot
// have chosen. Drafts of TLS 1.3 count as TLS 1.3.
func tlsVersionName(v uint16) event.TLSVersion {
	switch {
	case v == 0x0300:
		return event.SSL3
	case v == 0x0301:
		return event.TLS10
	case v == 0x0302:
		return event.TLS11
	case v == 0x0303:
		return event.TLS12
	case v == 0x0304, v>>8 == 0x7f:
		return event.TLS13
	}
	return ""
}
