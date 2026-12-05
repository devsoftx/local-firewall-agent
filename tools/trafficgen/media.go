package main

import (
	"encoding/binary"
	"hash/crc32"
	"math"
	"net/netip"
	"time"

	"github.com/gopacket/gopacket"
)

// Streams are long flows sent by the clock, as players and calls send them
// (M11): video in bursts, one segment every few seconds, over TLS or QUIC;
// audio at an even rate over TLS; calls that begin with STUN and then carry
// voice both ways. LFA guesses their kind from these shapes (SPEC section
// 6). They draw on the generator's rate, not on top of it: step sends them
// first and gives bulk flows what is left, and all of them together are
// held to mediaShare of the typical rate.

const (
	mediaShare  = 0.5             // of the typical rate, for all streams together
	streamTry   = 2 * time.Second // between attempts to start a stream, plus up to 6 s
	voiceTick   = 20 * time.Millisecond
	rtt         = 20 * time.Millisecond
	catchUp     = time.Second // a stream further behind than this skips ahead rather than flood
	quicSize    = 1252        // a full QUIC datagram's UDP payload
	udpOverhead = 20 + 8      // IPv4 and UDP headers
	videoMin    = 700_000     // bit/s; LFA's guess needs 500k
	videoMax    = 2_500_000
)

// audioRates are common music and radio bit rates (bit/s).
var audioRates = []float64{96_000, 128_000, 160_000, 256_000, 320_000}

type streamKind uint8

const (
	streamVideo streamKind = iota
	streamAudio
	streamCall
)

// streamPlan is the order in which streams are tried: in every eight,
// three videos, three audio streams and two calls. One that does not fit
// in what the others leave of mediaShare, or beyond streamMax, is skipped.
// Every third video, from the second on, goes over QUIC.
var streamPlan = []streamKind{streamVideo, streamAudio, streamCall, streamVideo, streamAudio, streamVideo, streamCall, streamAudio}

// streamMax is how many streams of a kind play at once, at most: a home
// watches a few videos, listens to a speaker or two, and makes a call or
// two. It bounds the streams to 8.
var streamMax = [...]int{streamVideo: 4, streamAudio: 2, streamCall: 2}

// mediaHosts are where streams go, at mediaAddr(i): documentation
// addresses that popular names in g.names do not use. Calls go to STUN's
// port or Google's; the others to 443.
var mediaHosts = []struct {
	kind streamKind
	name string
	port uint16
}{
	{streamVideo, "video.example.com", 443}, {streamVideo, "tv.example.net", 443}, {streamVideo, "clips.example.org", 443},
	{streamAudio, "music.example.com", 443}, {streamAudio, "radio.example.net", 443}, {streamAudio, "podcasts.example.org", 443},
	{streamCall, "stun.example.net", 3478}, {streamCall, "rtc.example.com", 19302},
}

func mediaAddr(i int) netip.Addr { return addrOf(740 + i) }

// stream is a flow sent by the clock. Its in template is a packet to the
// device; out is the device's request for a video segment, or a call's
// voice packet; ack is the device's acknowledgment.
type stream struct {
	flow
	kind    streamKind
	rate    float64 // bit/s to the device, or for a call both ways together
	end     time.Time
	next    time.Time     // the next packet to the device
	gap     time.Duration // between packets to the device
	nextUp  time.Time     // a call's next packet from the device
	period  time.Duration // video: one segment's length
	segs    int           // video: packets in a segment
	left    int           // video: packets of the current segment still to come
	nextSeg time.Time     // video: the next segment's request
	unacked int
	ack     []byte
}

// inLen is the IP length of a packet to the device.
func (s *stream) inLen() int { return len(s.in) - 14 }

// pace starts a stream now and then, and sends what the streams have due
// by now.
func (g *gen) pace(now time.Time) error {
	before := g.sent
	err := g.paceStreams(now)
	g.streamBytes += g.sent - before
	return err
}

func (g *gen) paceStreams(now time.Time) error {
	if !now.Before(g.nextStream) {
		g.nextStream = now.Add(streamTry + g.dur(6*time.Second))
		if err := g.startStream(now); err != nil {
			return err
		}
	}
	for i := 0; i < len(g.streams); {
		done, err := g.paceStream(g.streams[i], now)
		if err != nil {
			return err
		}
		if done {
			g.streams[i] = g.streams[len(g.streams)-1]
			g.streams = g.streams[:len(g.streams)-1]
			continue
		}
		i++
	}
	return nil
}

// startStream starts the next stream of streamPlan if it fits in what the
// others leave of mediaMax and a device plays it: a DNS lookup, the
// connection's start, then packets by the clock.
func (g *gen) startStream(now time.Time) error {
	kind := streamPlan[g.planAt%len(streamPlan)]
	g.planAt++
	free, other, same := g.mediaMax, 0.0, 0
	for _, s := range g.streams {
		free -= s.rate
		if s.kind != streamVideo {
			other += s.rate
		}
		if s.kind == kind {
			same++
		}
	}
	if same >= streamMax[kind] {
		return nil
	}
	if kind != streamVideo {
		// Audio and calls leave room for a video, which needs the most.
		free = min(free, g.mediaMax-videoMin-other)
	}
	s := &stream{kind: kind}
	var use uses
	var up, down int // a call's voice payloads
	switch kind {
	case streamVideo:
		use = usesVideo
		top := min(videoMax, max(videoMin, g.mediaMax/2))
		s.rate = videoMin + g.rng.Float64()*(top-videoMin)
		s.end = now.Add(90*time.Second + g.dur(270*time.Second))
	case streamAudio:
		use = usesAudio
		s.rate = audioRates[g.rng.IntN(len(audioRates))]
		s.end = now.Add(90*time.Second + g.dur(270*time.Second))
	case streamCall:
		use = usesCalls
		// 90 to 240 bytes an IP packet, 50 a second: 36 to 96 kbit/s each way.
		up, down = 62+g.rng.IntN(151), 62+g.rng.IntN(151)
		s.rate = float64(up+down+2*udpOverhead) * 8 * float64(time.Second/voiceTick)
		s.end = now.Add(time.Minute + g.dur(2*time.Minute))
	}
	if s.rate > free {
		return nil
	}
	d := g.pickUse(use)
	if d == nil {
		return nil
	}
	quic := false
	if kind == streamVideo {
		quic = g.videos%3 == 1
		g.videos++
	}
	hi := g.mediaHost(kind)
	h := mediaHosts[hi]
	s.flow = flow{dev: d, peer: gatewayMAC, dst: mediaAddr(hi), sport: g.port(d), dport: h.port,
		udp: quic || kind == streamCall, seqOut: g.rng.Uint32(), seqIn: g.rng.Uint32()}
	if err := g.dns(d, h.name, s.dst); err != nil {
		return err
	}
	switch {
	case kind == streamCall:
		if err := g.callConnect(s, up, down); err != nil {
			return err
		}
	case quic:
		cid, err := g.quicConnect(&s.flow)
		if err != nil {
			return err
		}
		s.out = g.udpTemplate(d.mac, s.peer, d.ip, s.dst, s.sport, s.dport, quicShort(cid, 120))
		s.ack = g.udpTemplate(d.mac, s.peer, d.ip, s.dst, s.sport, s.dport, quicShort(cid, 40))
	default:
		if err := g.connect(&s.flow, clientHello(h.name), serverHello13()); err != nil {
			return err
		}
		s.out = g.template(d.mac, s.peer, d.ip, s.dst, s.sport, s.dport, 420) // a request, in a TLS record
		s.ack = g.template(d.mac, s.peer, d.ip, s.dst, s.sport, s.dport, 0)
	}
	switch kind {
	case streamVideo:
		// A segment of 4 to 10 s, sent in a fifth of that: packets reach
		// the device in at most half of the seconds.
		s.period = time.Duration(4+g.rng.IntN(7)) * time.Second
		s.segs = int(math.Ceil(s.rate * s.period.Seconds() / 8 / float64(s.inLen())))
		s.gap = s.period / 5 / time.Duration(s.segs)
		s.nextSeg = now
	case streamAudio:
		s.gap = time.Duration(float64(s.inLen()*8) / s.rate * float64(time.Second))
		s.next = now.Add(rtt)
	case streamCall:
		s.gap = voiceTick
		s.next, s.nextUp = now.Add(rtt), now.Add(voiceTick)
	}
	g.streams = append(g.streams, s)
	return nil
}

// paceStream sends what s has due by now, and reports whether s ended.
func (g *gen) paceStream(s *stream, now time.Time) (bool, error) {
	switch s.kind {
	case streamCall:
		for range due(&s.nextUp, s.gap, now) {
			if err := g.emitCount(s.out); err != nil {
				return false, err
			}
		}
		for range due(&s.next, s.gap, now) {
			if err := g.emitCount(s.in); err != nil {
				return false, err
			}
		}
		return !now.Before(s.end), nil
	case streamAudio:
		for range due(&s.next, s.gap, now) {
			if err := g.toDevice(s); err != nil {
				return false, err
			}
		}
		if now.Before(s.end) {
			return false, nil
		}
		return true, g.closeStream(s)
	}
	// Video: the device asks for a segment every period, and the segment
	// comes in a burst.
	if s.left == 0 {
		if !now.Before(s.end) {
			return true, g.closeStream(s)
		}
		if now.Before(s.nextSeg) {
			return false, nil
		}
		if err := g.fromDevice(s, s.out); err != nil {
			return false, err
		}
		s.left, s.next = s.segs, now.Add(rtt)
		if s.nextSeg = s.nextSeg.Add(s.period); s.nextSeg.Before(now) {
			s.nextSeg = now.Add(s.period)
		}
	}
	for s.left > 0 && !s.next.After(now) {
		if err := g.toDevice(s); err != nil {
			return false, err
		}
		s.left--
		s.next = s.next.Add(s.gap)
	}
	return false, nil
}

// due counts the packets every gap from *next up to now, and moves *next
// past them. A stream more than catchUp behind (the generator was held up)
// skips ahead instead of sending it all at once.
func due(next *time.Time, gap time.Duration, now time.Time) int {
	if now.Sub(*next) > catchUp {
		*next = now
	}
	n := 0
	for !next.After(now) {
		n++
		*next = next.Add(gap)
	}
	return n
}

// toDevice sends s's next packet to the device; the device acknowledges
// every second one.
func (g *gen) toDevice(s *stream) error {
	var err error
	if s.udp {
		err = g.emitCount(s.in)
	} else {
		err = g.emitTCP(s.in, s.seqIn, s.seqOut)
		s.seqIn += mss
	}
	if err != nil {
		return err
	}
	if s.unacked++; s.unacked < 2 {
		return nil
	}
	s.unacked = 0
	if s.udp {
		return g.emitCount(s.ack)
	}
	return g.emitTCP(s.ack, s.seqOut, s.seqIn)
}

// fromDevice sends the device's request b, a template.
func (g *gen) fromDevice(s *stream, b []byte) error {
	if s.udp {
		return g.emitCount(b)
	}
	err := g.emitTCP(b, s.seqOut, s.seqIn)
	s.seqOut += uint32(len(b) - 14 - 20 - 20)
	return err
}

// closeStream ends s: FINs over TCP. QUIC and calls just stop, and LFA
// ends them when they go idle.
func (g *gen) closeStream(s *stream) error {
	if s.udp {
		return nil
	}
	return g.fins(&s.flow)
}

// pickUse picks a device that streams u, or nil.
func (g *gen) pickUse(u uses) *device {
	for range 100 {
		if d := g.devices[g.rng.IntN(len(g.devices))]; d.persona.uses&u != 0 {
			return d
		}
	}
	return nil
}

// mediaHost picks one of mediaHosts for k.
func (g *gen) mediaHost(k streamKind) int {
	var at []int
	for i, h := range mediaHosts {
		if h.kind == k {
			at = append(at, i)
		}
	}
	return at[g.rng.IntN(len(at))]
}

func (g *gen) dur(n time.Duration) time.Duration { return time.Duration(g.rng.Int64N(int64(n))) }

func (g *gen) bytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(g.rng.Uint32())
	}
	return b
}

// publicIP is the home's address on the Internet, as a STUN server sees it.
var publicIP = netip.MustParseAddr("192.0.2.254")

// callConnect starts a call: a STUN Binding request and its response,
// then voice packets of up and down bytes each way (RTP).
func (g *gen) callConnect(s *stream, up, down int) error {
	d, txid := s.dev, g.bytes(12)
	if err := g.udp(d.mac, s.peer, d.ip, s.dst, s.sport, s.dport, gopacket.Payload(stunRequest(txid))); err != nil {
		return err
	}
	if err := g.udp(s.peer, d.mac, s.dst, d.ip, s.dport, s.sport, gopacket.Payload(stunResponse(txid, publicIP, s.sport))); err != nil {
		return err
	}
	s.out = g.udpTemplate(d.mac, s.peer, d.ip, s.dst, s.sport, s.dport, rtp(up))
	s.in = g.udpTemplate(s.peer, d.mac, s.dst, d.ip, s.dport, s.sport, rtp(down))
	return nil
}

// quicConnect sends a QUIC handshake as browsers start it: the client's
// Initial, padded to 1,250 bytes, with an 8-byte destination connection ID
// and none of its own; the server's Initial and Handshake packets, which
// carry the server's ID; and the client's Handshake packet. f's templates
// are then full 1-RTT datagrams each way. It returns the server's ID.
func (g *gen) quicConnect(f *flow) ([]byte, error) {
	d := f.dev
	dcid, cid := g.bytes(8), g.bytes(8)
	for _, p := range []struct {
		up  bool
		pkt []byte
	}{
		{true, quicLong(0xc3, dcid, nil, 1250)},
		{false, quicLong(0xc1, nil, cid, 1200)},
		{false, quicLong(0xe1, nil, cid, 1100)},
		{true, quicLong(0xe1, cid, nil, 90)},
	} {
		var err error
		if p.up {
			err = g.udp(d.mac, f.peer, d.ip, f.dst, f.sport, f.dport, gopacket.Payload(p.pkt))
		} else {
			err = g.udp(f.peer, d.mac, f.dst, d.ip, f.dport, f.sport, gopacket.Payload(p.pkt))
		}
		if err != nil {
			return nil, err
		}
	}
	f.out = g.udpTemplate(d.mac, f.peer, d.ip, f.dst, f.sport, f.dport, quicShort(cid, quicSize))
	f.in = g.udpTemplate(f.peer, d.mac, f.dst, d.ip, f.dport, f.sport, quicShort(nil, quicSize))
	return cid, nil
}

// quicLong is a QUIC version 1 long-header packet (RFC 9000 section 17.2)
// of size bytes: its first byte (0xc0 Initial, 0xe0 Handshake, with the
// packet number's length), the connection IDs, an Initial's empty token,
// and its length. The packet number and what follows would be encrypted,
// so they are filler.
func quicLong(first byte, dcid, scid []byte, size int) []byte {
	p := []byte{first, 0, 0, 0, 1, byte(len(dcid))}
	p = append(p, dcid...)
	p = append(p, byte(len(scid)))
	p = append(p, scid...)
	if first&0x30 == 0 {
		p = append(p, 0)
	}
	rest := size - len(p) - 2
	p = binary.BigEndian.AppendUint16(p, 0x4000|uint16(rest))
	return append(p, filler(rest)...)
}

// quicShort is a short-header (1-RTT) packet of size bytes to the holder
// of dcid.
func quicShort(dcid []byte, size int) []byte {
	p := append([]byte{0x41}, dcid...)
	return append(p, filler(size-len(p))...)
}

// stunCookie is STUN's magic cookie.
const stunCookie = 0x2112a442

// stunMessage is a STUN message (RFC 8489) of type typ with attrs, ended
// by a FINGERPRINT as WebRTC sends it.
func stunMessage(typ uint16, txid, attrs []byte) []byte {
	m := binary.BigEndian.AppendUint16(nil, typ)
	m = binary.BigEndian.AppendUint16(m, uint16(len(attrs)+8))
	m = binary.BigEndian.AppendUint32(m, stunCookie)
	m = append(m, txid...)
	m = append(m, attrs...)
	crc := crc32.ChecksumIEEE(m) ^ 0x5354554e
	m = binary.BigEndian.AppendUint16(m, 0x8028)
	m = binary.BigEndian.AppendUint16(m, 4)
	return binary.BigEndian.AppendUint32(m, crc)
}

// stunRequest is a Binding request.
func stunRequest(txid []byte) []byte { return stunMessage(0x0001, txid, nil) }

// stunResponse is a Binding success response: the client's address and
// port as the server saw them, XOR-ed with the cookie (XOR-MAPPED-ADDRESS).
func stunResponse(txid []byte, addr netip.Addr, port uint16) []byte {
	a := []byte{0, 0x20, 0, 8, 0, 1}
	a = binary.BigEndian.AppendUint16(a, port^stunCookie>>16)
	a4 := addr.As4()
	a = binary.BigEndian.AppendUint32(a, binary.BigEndian.Uint32(a4[:])^stunCookie)
	return stunMessage(0x0101, txid, a)
}

// rtp is a voice packet of size bytes: an RTP header (version 2, Opus's
// usual dynamic payload type 111) and what would be encrypted.
func rtp(size int) []byte {
	p := filler(size)
	p[0], p[1] = 0x80, 111
	return p
}

// filler is n bytes that stand for encrypted data.
func filler(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*167 + 89)
	}
	return b
}
