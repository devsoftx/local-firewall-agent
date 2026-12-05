package sensor

import (
	"encoding/binary"
	"strings"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// udpChecksMax is how many datagrams of a UDP flow are looked at for QUIC
// and STUN.
const udpChecksMax = 4

// udpApp recognises QUIC and STUN in a UDP flow's first datagrams.
func (s *Sensor) udpApp(f *flow, payload []byte, fromClient bool) {
	if f.appProto != "" || f.udpChecks >= udpChecksMax || len(payload) == 0 {
		return
	}
	f.udpChecks++
	switch {
	case fromClient && looksLikeQUICInitial(payload):
		f.appProto = event.AppQUIC
	case looksLikeSTUN(payload):
		f.appProto = event.AppSTUN
	}
}

// QUIC versions whose Initial packets are recognised.
const (
	quicV1 = 0x00000001 // RFC 9000
	quicV2 = 0x6b3343cf // RFC 9369
)

// looksLikeQUICInitial reports a client's Initial packet: a long header
// with the fixed bit, the Initial type of QUIC version 1 or 2, connection
// IDs of at most 20 bytes, in a datagram of at least 1,200 bytes, as RFC
// 9000 section 14.1 requires of a client. Nothing past the header is read.
func looksLikeQUICInitial(p []byte) bool {
	if len(p) < 1200 || p[0]&0xc0 != 0xc0 {
		return false
	}
	typ := p[0] >> 4 & 3
	switch binary.BigEndian.Uint32(p[1:5]) {
	case quicV1:
		if typ != 0 {
			return false
		}
	case quicV2:
		if typ != 1 {
			return false
		}
	default:
		return false
	}
	dcid := int(p[5])
	return dcid <= 20 && int(p[6+dcid]) <= 20
}

// stunCookie is STUN's magic cookie (RFC 8489 section 5).
const stunCookie = 0x2112a442

// looksLikeSTUN reports a STUN message: its first two bits zero, the magic
// cookie, and a length that is a multiple of 4 and fills the datagram.
func looksLikeSTUN(p []byte) bool {
	if len(p) < 20 || p[0]&0xc0 != 0 || binary.BigEndian.Uint32(p[4:8]) != stunCookie {
		return false
	}
	n := int(binary.BigEndian.Uint16(p[2:4]))
	return n%4 == 0 && 20+n == len(p)
}

// Thresholds of the guess from a window's shape (SPEC section 6).
const (
	shapeCallMinSeconds   = 20
	shapeCallMinRate      = 16_000 // bit/s, each way
	shapeStreamMinSeconds = 60
	shapeVideoMinRate     = 500_000 // bit/s to the device
	shapeAudioMinRate     = 48_000
	shapeBursty           = 0.8 // at most this share of the window's seconds with packets in
	shapeTransferMinBytes = 10_000_000
	shapeOneWay           = 8 // one way at least this many times the other
)

// guessKind guesses what a flow's window was for, from the device's side
// (SPEC section 6): from the response's media type, from the owner's table
// of names, or from the window's sizes and times. dir is the flow's.
func (s *Sensor) guessKind(f *flow, dir event.Direction) (event.Kind, event.KindFrom) {
	switch ct := f.contentType; {
	case strings.HasPrefix(ct, "video/"):
		return event.KindVideo, event.KindFromContentType
	case strings.HasPrefix(ct, "audio/"):
		return event.KindAudio, event.KindFromContentType
	case ct == "text/event-stream":
		return event.KindTextStream, event.KindFromContentType
	}
	if dir == event.Egress && f.nameSrc != event.NameNone {
		if k, ok := serviceKind(s.cfg.Services, f.name); ok {
			return k, event.KindFromName
		}
	}
	if !f.winOpen {
		return "", ""
	}
	// From the device's side: it is the client unless the flow came in.
	down, up, secsDown := f.bytesIn, f.bytesOut, f.secsIn
	if dir == event.Ingress {
		down, up, secsDown = f.bytesOut, f.bytesIn, f.secsOut
	}
	d := f.winLast.Sub(f.winStart).Seconds()
	rateDown, rateUp := 0.0, 0.0
	if d > 0 {
		rateDown, rateUp = float64(down)*8/d, float64(up)*8/d
	}
	// The window's seconds, counted as count() counts them.
	secs := float64(f.winLast.Unix() - f.winStart.Unix() + 1)
	switch {
	case f.appProto == event.AppSTUN && f.key.proto == protoUDP && d >= shapeCallMinSeconds &&
		rateDown >= shapeCallMinRate && rateUp >= shapeCallMinRate && 4*min(up, down) >= max(up, down):
		return event.KindCall, event.KindFromShape
	case d >= shapeStreamMinSeconds && down >= shapeOneWay*up && rateDown >= shapeVideoMinRate &&
		float64(secsDown) <= shapeBursty*secs:
		return event.KindVideo, event.KindFromShape
	case d >= shapeStreamMinSeconds && down >= shapeOneWay*up && rateDown >= shapeAudioMinRate && rateDown < shapeVideoMinRate:
		return event.KindAudio, event.KindFromShape
	case down >= shapeTransferMinBytes && down >= shapeOneWay*up:
		return event.KindDownload, event.KindFromShape
	case up >= shapeTransferMinBytes && up >= shapeOneWay*down:
		return event.KindUpload, event.KindFromShape
	}
	return "", ""
}

// serviceKind looks a name and each of its parent domains up in the
// owner's table.
func serviceKind(services map[string]event.Kind, name string) (event.Kind, bool) {
	if len(services) == 0 {
		return "", false
	}
	for {
		if k, ok := services[name]; ok {
			return k, true
		}
		_, parent, found := strings.Cut(name, ".")
		if !found || parent == "" {
			return "", false
		}
		name = parent
	}
}
