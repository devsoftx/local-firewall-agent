package sensor

import (
	"container/list"
	"encoding/binary"
	"math"
	"time"
)

// Limits on TCP reassembly. Only the start of a stream is ever buffered: a
// ClientHello, or DNS messages over TCP. Everything else is metadata only.
const (
	maxAppStreams   = 512                 // flows buffering at once; the oldest is dropped for a new one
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
)

// appState is the reassembly state of a flow whose payload is being parsed.
type appState struct {
	mode     appMode
	cli, srv streamBuf
	started  time.Time
	elem     *list.Element // in Sensor.streamQ
}

// streamBuf collects in-order bytes of one direction. A gap or overflow ends
// it; retransmitted bytes are skipped.
type streamBuf struct {
	buf     []byte
	next    uint32
	started bool
	segs    int
	msgs    int
}

func (b *streamBuf) add(seq uint32, data []byte) bool {
	if !b.started {
		b.started, b.next = true, seq
	}
	if d := int32(seq - b.next); d > 0 || d == math.MinInt32 {
		return false // gap: a segment was lost or reordered (or 2^31 away)
	} else if d < 0 {
		skip := int(-d)
		if skip >= len(data) {
			return true // pure retransmission
		}
		data = data[skip:]
	}
	if b.segs++; b.segs > maxStreamSegs || len(b.buf)+len(data) > streamLimit {
		return false
	}
	b.buf = append(b.buf, data...)
	b.next += uint32(len(data))
	return true
}

// tcpPayload feeds a TCP segment to the parser the flow needs, deciding on
// the first client payload: a ClientHello on any port, or DNS on port 53.
// Mid-stream flows are past their start, so they are not parsed.
func (s *Sensor) tcpPayload(f *flow, fromClient bool, seq uint32, data []byte) {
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
		f.app = &appState{mode: mode, started: s.now}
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
		if !f.app.cli.add(seq, data) {
			s.stats.TLSIncomplete++
			s.finishApp(f)
			return
		}
		msg, needMore, err := tlsFirstHandshake(f.app.cli.buf)
		if needMore {
			return
		}
		if err != nil {
			s.stats.TLSErrors++
		} else {
			s.handleHello(f, msg)
		}
		s.finishApp(f)
	case appDNS:
		sb, pktSrc, pktDst := &f.app.srv, f.server, f.client
		if fromClient {
			sb, pktSrc, pktDst = &f.app.cli, f.client, f.server
		}
		if !sb.add(seq, data) {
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
	f.appDone = true
}

func (s *Sensor) releaseApp(f *flow) {
	if f.app != nil {
		s.streamQ.Remove(f.app.elem)
		f.app = nil
	}
}
