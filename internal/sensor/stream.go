package sensor

import (
	"bytes"
	"container/list"
	"encoding/binary"
	"hash/maphash"
	"math"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/netclass"
)

// Limits on TCP reassembly. Only the start of a stream is ever buffered: a
// ClientHello and the server's answer, the head of an HTTP request, or DNS
// messages over TCP. Everything else is metadata only.
const (
	maxAppStreams   = 512                 // flows buffering at once, per queue; the oldest is dropped for a new one
	streamMaxAge    = 10 * time.Second    // a stream start not complete by then is abandoned
	streamLimit     = tlsMaxHello + 4<<10 // bytes per direction
	maxStreamSegs   = 32                  // segments per direction
	dnsTCPMaxMsg    = 16 << 10            // larger DNS-over-TCP messages are skipped
	dnsTCPMaxPerDir = 8                   // messages parsed per direction
)

type appMode uint8

const (
	appTLS appMode = iota + 1
	appDNS
	appHTTP
	appTLSServer  // the server's ServerHello and certificate
	appHTTPServer // the head of the server's first response
)

// appState is the reassembly state of a flow whose payload is being parsed.
type appState struct {
	mode     appMode
	cli, srv streamBuf
	started  time.Time
	q        *list.List    // Sensor.streamQ, or serverQ for appTLSServer
	elem     *list.Element // in q
}

// streamBuf collects in-order bytes of one direction. A gap or overflow ends
// it; retransmitted bytes are skipped. Every segment counts toward
// maxStreamSegs, retransmissions too, so a peer that repeats one cannot
// keep a buffer busy.
type streamBuf struct {
	buf     []byte
	next    uint32
	started bool
	segs    int
	msgs    int
}

// add appends a segment. ok is false when the stream cannot be followed
// any more; grew says whether new bytes came, without which there is
// nothing new to parse.
func (b *streamBuf) add(seq uint32, data []byte) (ok, grew bool) {
	if !b.started {
		b.started, b.next = true, seq
	}
	if b.segs++; b.segs > maxStreamSegs {
		return false, false
	}
	if d := int32(seq - b.next); d > 0 || d == math.MinInt32 {
		return false, false // gap: a segment was lost or reordered (or 2^31 away)
	} else if d < 0 {
		skip := int(-d)
		if skip >= len(data) {
			return true, false // pure retransmission
		}
		data = data[skip:]
	}
	if len(b.buf)+len(data) > streamLimit {
		return false, false
	}
	b.buf = append(b.buf, data...)
	b.next += uint32(len(data))
	return true, len(data) > 0
}

// tcpPayload feeds a TCP segment to the parser the flow needs, deciding on
// the first client payload: a ClientHello on any port, DNS on port 53, or
// an HTTP/1 request on any port. After a ClientHello the server's first
// messages are read. Mid-stream flows are past their start, so they are
// not parsed.
func (s *Sensor) tcpPayload(f *flow, fromClient bool, seq uint32, data []byte) {
	if f.waitServer || f.waitHTTP {
		if !fromClient {
			s.serverPayload(f, seq, data)
		}
		return
	}
	if f.appDone {
		return
	}
	if f.midstream {
		f.appDone = true
		return
	}
	if f.app == nil {
		if !fromClient {
			return // wait for the client to speak first
		}
		var mode appMode
		switch {
		case looksLikeClientHello(data):
			mode = appTLS
			f.appProto = event.AppTLS
			if msg, needMore, err := tlsFirstHandshake(data); !needMore {
				// The common case: the whole hello in one segment.
				if err != nil {
					s.stats.TLSErrors++
				} else {
					s.handleHello(f, msg)
				}
				f.appDone = true
				return
			}
		case f.server.Port() == 53:
			mode = appDNS
		case looksLikeHTTP(data):
			mode = appHTTP
			if h, ok, more := httpRequest(data); !more {
				f.appDone = true
				s.requestDone(f, h, ok)
				return
			}
		case bytes.HasPrefix(data, sshPrefix):
			f.appProto = event.AppSSH
			f.appDone = true
			return
		default:
			f.appDone = true
			return
		}
		if s.streamQ.Len() >= maxAppStreams {
			// Drop the oldest rather than refuse the newest: a real
			// ClientHello completes within a round trip, so stalled starts
			// cannot hold every slot.
			s.stats.StreamsAbandoned++
			s.finishApp(s.streamQ.Front().Value.(*flow))
		}
		f.app = &appState{mode: mode, started: s.now, q: &s.streamQ}
		f.app.elem = s.streamQ.PushBack(f)
	}
	if s.now.Sub(f.app.started) > streamMaxAge {
		s.stats.StreamsAbandoned++
		s.finishApp(f)
		return
	}

	switch f.app.mode {
	case appTLS:
		if !fromClient {
			return
		}
		ok, grew := f.app.cli.add(seq, data)
		if !ok {
			s.stats.TLSIncomplete++
			s.finishApp(f)
			return
		}
		if !grew {
			return
		}
		msg, needMore, err := tlsFirstHandshake(f.app.cli.buf)
		if needMore {
			return
		}
		s.finishApp(f)
		if err != nil {
			s.stats.TLSErrors++
		} else {
			s.handleHello(f, msg)
		}
	case appHTTP:
		if !fromClient {
			return
		}
		ok, grew := f.app.cli.add(seq, data)
		if !ok {
			s.finishApp(f)
			return
		}
		if !grew {
			return
		}
		if h, ok, more := httpRequest(f.app.cli.buf); !more {
			s.finishApp(f)
			s.requestDone(f, h, ok)
		}
	case appDNS:
		sb, pktSrc, pktDst := &f.app.srv, f.server, f.client
		if fromClient {
			sb, pktSrc, pktDst = &f.app.cli, f.client, f.server
		}
		if ok, _ := sb.add(seq, data); !ok {
			s.finishApp(f)
			return
		}
		for len(sb.buf) >= 2 {
			n := int(binary.BigEndian.Uint16(sb.buf))
			if n > dnsTCPMaxMsg {
				s.stats.DNSErrors++
				s.finishApp(f)
				return
			}
			if len(sb.buf) < 2+n {
				return
			}
			s.handleDNS(f, sb.buf[2:2+n], pktSrc, pktDst)
			sb.buf = append(sb.buf[:0], sb.buf[2+n:]...)
			if sb.msgs++; sb.msgs >= dnsTCPMaxPerDir {
				s.finishApp(f)
				return
			}
		}
	}
}

// finishApp stops parsing a flow's payload and frees its buffers.
func (s *Sensor) finishApp(f *flow) {
	s.releaseApp(f)
	f.appDone, f.waitServer, f.waitHTTP = true, false, false
}

// sshPrefix starts an SSH identification string (RFC 4253 section 4.2).
var sshPrefix = []byte("SSH-")

// requestDone keeps what a request's head showed, and waits for the head
// of the server's response. ok is false for what only began with a method
// (RTSP, SIP): it is not HTTP, and nothing of it is kept.
func (s *Sensor) requestDone(f *flow, h httpRequestHead, ok bool) {
	if !ok {
		return
	}
	f.appProto = event.AppHTTP
	s.setUserAgent(f, h.ua)
	f.wsAsked, f.waitHTTP = h.websocket, true
}

// responseDone keeps what the head of the server's first response showed,
// and ends the flow's parsing. A head cut short still counts for what was
// read of it.
func (s *Sensor) responseDone(f *flow, h httpResponseHead) {
	s.finishApp(f)
	if h.status == 0 {
		return
	}
	s.stats.HTTPResponses++
	if h.status == 101 && h.websocket && f.wsAsked {
		f.appProto = event.AppWebSocket
	}
	if h.status >= 200 && h.contentType != nil {
		f.contentType = cleanContentType(h.contentType)
	}
}

func (s *Sensor) releaseApp(f *flow) {
	if f.app != nil {
		f.app.q.Remove(f.app.elem)
		f.app = nil
	}
}

// setUserAgent keeps a request's User-Agent, cleaned, through a small
// cache: a device sends the same one with every request, and cleaning
// takes about 25 µs.
func (s *Sensor) setUserAgent(f *flow, raw []byte) {
	if len(raw) == 0 {
		return
	}
	k := certKey{sum: maphash.Bytes(s.seed, raw), n: len(raw)}
	ua, ok := s.uas.get(k)
	if !ok {
		ua = cleanUserAgent(raw)
		s.uas.put(k, ua)
	}
	if ua != "" {
		f.userAgent = ua
		s.stats.UserAgents++
	}
}

// serverPayload reads the start of the server's stream once its client's
// first message was read: after a ClientHello, the version the server chose
// and, up to TLS 1.2, its certificate; after an HTTP request, the head of
// the response. Like the ClientHello, the common case needs no buffer: a
// TLS 1.3 ServerHello, or a response's head, fits in the server's first
// segment.
func (s *Sensor) serverPayload(f *flow, seq uint32, data []byte) {
	mode := appTLSServer
	if f.waitHTTP {
		mode = appHTTPServer
	}
	if f.app == nil {
		if next, known := f.seqNext(false); known && seq != next {
			// The start of the server's stream was missed.
			if mode == appTLSServer {
				s.stats.TLSIncomplete++
			}
			f.waitServer, f.waitHTTP = false, false
			return
		}
		if s.serverParse(f, mode, data, false) {
			return
		}
		if s.serverQ.Len() >= maxAppStreams {
			// As for client streams: a real server answers within a round
			// trip. This queue is apart, so servers that never finish
			// cannot cost a ClientHello its reassembly.
			s.stats.StreamsAbandoned++
			s.finishApp(s.serverQ.Front().Value.(*flow))
		}
		f.app = &appState{mode: mode, started: s.now, q: &s.serverQ}
		f.app.elem = s.serverQ.PushBack(f)
	}
	srv := &f.app.srv
	ok, grew := srv.add(seq, data)
	if !ok || s.now.Sub(f.app.started) > streamMaxAge {
		// Keep what was read: the version comes first, and so does the
		// status line.
		s.serverParse(f, mode, srv.buf, true)
		return
	}
	if grew {
		s.serverParse(f, mode, srv.buf, false)
	}
}

// serverParse parses the start of a server's stream, and reports whether
// that was enough. cut means nothing more will come.
func (s *Sensor) serverParse(f *flow, mode appMode, stream []byte, cut bool) (done bool) {
	if mode == appHTTPServer {
		h, _, more := httpResponse(stream)
		if more && !cut {
			return false
		}
		s.responseDone(f, h)
		return true
	}
	sf, more, err := parseServerFlight(stream)
	switch {
	case cut:
		s.stats.TLSIncomplete++
		sf.leaf = nil
		err = nil
	case more:
		return false
	}
	s.serverDone(f, sf, err)
	return true
}

// serverDone keeps what the server's first messages said, and ends the
// flow's parsing.
func (s *Sensor) serverDone(f *flow, sf serverFlight, err error) {
	s.finishApp(f)
	if err != nil {
		s.stats.TLSServerErrors++
	}
	if v := tlsVersionName(sf.version); v != "" {
		f.tlsVersion = v
		s.stats.TLSServerHellos++
	}
	if sf.leaf == nil {
		return
	}
	// A device's own certificate names it, often by its serial number:
	// only those of servers on the Internet are kept (SPEC section 6).
	// The address rules are the inventory's and the dialer's (package
	// netclass): private, shared, reserved and internal addresses, also
	// behind NAT64 or 6to4, are the home's or its provider's.
	if dir, _, _ := s.gw.direction(f.clientMAC, f.serverMAC); dir != event.Egress || !netclass.IsPublic(f.server.Addr(), s.internal) {
		return
	}
	f.cert = s.certificate(sf.leaf)
}

// certificate reads a certificate, through a small cache: the same server
// sends the same one to every connection.
func (s *Sensor) certificate(der []byte) *event.Certificate {
	k := certKey{sum: maphash.Bytes(s.seed, der), n: len(der)}
	if c, ok := s.certs.get(k); ok {
		return c
	}
	c, ok := parseCertificate(der)
	if !ok {
		s.stats.CertErrors++
	}
	s.certs.put(k, c)
	return c
}

type certKey struct {
	sum uint64
	n   int
}
