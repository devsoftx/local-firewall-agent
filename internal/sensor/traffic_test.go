package sensor

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// claim rewrites an IPv4 frame's total length, as a capture cut short by
// its snap length shows a large packet: the sensor counts what the header
// says, and the fixture stays small. The Ethernet padding goes, or it would
// be read as payload.
func claim(frame []byte, ipLen int) []byte {
	frame = frame[:14+int(binary.BigEndian.Uint16(frame[14+2:]))]
	binary.BigEndian.PutUint16(frame[14+2:], uint16(ipLen))
	return frame
}

// httpConversation appends a TCP connection whose client sends request and
// whose server answers with the given segments.
func httpConversation(c *capture, clientMAC, serverMAC net.HardwareAddr, client, server netip.AddrPort, request string, response ...string) {
	t := c.t
	c.add(tcpFrame(t, clientMAC, serverMAC, client, server, "S", 1000, 0, nil))
	c.after(20 * time.Millisecond).add(tcpFrame(t, serverMAC, clientMAC, server, client, "SA", 5000, 1001, nil))
	seq := 1001 + uint32(len(request))
	c.after(time.Millisecond).add(tcpFrame(t, clientMAC, serverMAC, client, server, "PA", 1001, 5001, []byte(request)))
	sseq := uint32(5001)
	for _, seg := range response {
		c.after(10 * time.Millisecond).add(tcpFrame(t, serverMAC, clientMAC, server, client, "PA", sseq, seq, []byte(seg)))
		sseq += uint32(len(seg))
	}
	c.after(300 * time.Millisecond).add(tcpFrame(t, clientMAC, serverMAC, client, server, "FA", seq, sseq, nil))
	c.after(20 * time.Millisecond).add(tcpFrame(t, serverMAC, clientMAC, server, client, "FA", sseq, seq+1, nil))
}

// bulk is one second of a long flow: how many packets each way and how
// large the IP header says they are.
type bulk struct {
	second        int
	down, downLen int // server to client
	up, upLen     int // client to server
}

// tcpBulk appends a TCP connection that opens with first (the client's
// first payload, which may be nil) and then carries data in the given
// seconds, without payload bytes past the first: the IP lengths are
// claimed. It ends with a FIN unless open is set.
func tcpBulk(c *capture, clientMAC, serverMAC net.HardwareAddr, client, server netip.AddrPort, first []byte, secs []bulk, open bool) {
	t := c.t
	start := c.now
	c.add(tcpFrame(t, clientMAC, serverMAC, client, server, "S", 1000, 0, nil))
	c.after(20 * time.Millisecond).add(tcpFrame(t, serverMAC, clientMAC, server, client, "SA", 5000, 1001, nil))
	seq, sseq := uint32(1001), uint32(5001)
	if len(first) > 0 {
		c.after(time.Millisecond).add(tcpFrame(t, clientMAC, serverMAC, client, server, "PA", seq, sseq, first))
		seq += uint32(len(first))
	}
	for _, b := range secs {
		// A second after the start, so the handshake comes first.
		at := start.Add(time.Duration(b.second+1) * time.Second)
		for i := range b.down {
			c.now = at.Add(time.Duration(i) * time.Millisecond)
			c.add(claim(tcpFrame(t, serverMAC, clientMAC, server, client, "A", sseq, seq, nil), b.downLen))
		}
		for i := range b.up {
			c.now = at.Add(time.Duration(500+i) * time.Millisecond)
			c.add(claim(tcpFrame(t, clientMAC, serverMAC, client, server, "A", seq, sseq, nil), b.upLen))
		}
	}
	if open {
		return
	}
	c.after(time.Second).add(tcpFrame(t, clientMAC, serverMAC, client, server, "FA", seq, sseq, nil))
	c.after(20 * time.Millisecond).add(tcpFrame(t, serverMAC, clientMAC, server, client, "FA", sseq, seq+1, nil))
}

// udpBulk appends a UDP flow whose client sends first, then the given
// seconds of claimed datagrams.
func udpBulk(c *capture, clientMAC, serverMAC net.HardwareAddr, client, server netip.AddrPort, first, answer []byte, secs []bulk) {
	t := c.t
	start := c.now
	c.add(udpFrame(t, clientMAC, serverMAC, client, server, first))
	if answer != nil {
		c.after(20 * time.Millisecond).add(udpFrame(t, serverMAC, clientMAC, server, client, answer))
	}
	for _, b := range secs {
		at := start.Add(time.Duration(b.second) * time.Second)
		for i := range b.down {
			c.now = at.Add(time.Duration(100+i) * time.Millisecond)
			c.add(claim(udpFrame(t, serverMAC, clientMAC, server, client, []byte{0x40, 1, 2, 3}), b.downLen))
		}
		for i := range b.up {
			c.now = at.Add(time.Duration(600+i) * time.Millisecond)
			c.add(claim(udpFrame(t, clientMAC, serverMAC, client, server, []byte{0x40, 1, 2, 3}), b.upLen))
		}
	}
}

// every returns seconds from..to-1 with the same traffic, every step.
func every(from, to, step int, b bulk) []bulk {
	var out []bulk
	for s := from; s < to; s += step {
		b.second = s
		out = append(out, b)
	}
	return out
}

func quicInitial(version uint32, typ byte, size int) []byte {
	p := make([]byte, size)
	p[0] = 0xc0 | typ<<4 | 3
	binary.BigEndian.PutUint32(p[1:], version)
	p[5] = 8 // destination connection ID
	copy(p[6:], "\x83\x94\xc8\xf0\x3e\x51\x57\x08")
	p[14] = 0 // no source connection ID
	return p
}

func stunBinding(response bool) []byte {
	p := make([]byte, 20+8)
	if response {
		binary.BigEndian.PutUint16(p, 0x0101)
	} else {
		binary.BigEndian.PutUint16(p, 0x0001)
	}
	binary.BigEndian.PutUint16(p[2:], 8)
	binary.BigEndian.PutUint32(p[4:], stunCookie)
	copy(p[8:20], "transaction1")
	binary.BigEndian.PutUint16(p[20:], 0x0006) // USERNAME
	binary.BigEndian.PutUint16(p[22:], 4)
	copy(p[24:], "ab:c")
	return p
}

// trafficServices is the fixture's table of names (traffic.services).
var trafficServices = map[string]event.Kind{"video.example.net": event.KindVideo}

// buildTraffic is the M11 fixture: what a flow carries, and the kind
// guessed for each window.
func buildTraffic(c *capture) {
	// 1. What the first bytes say: SSH; QUIC versions 1 and 2, and a
	//    datagram to port 443 too short to be a client's Initial; STUN
	//    answered by the server; plain HTTP with its response.
	c.at(0)
	tcpSession(c, macLaptop, macRouter, ap(ipLaptop, 51001), ap(ipRemote, 22), []byte("SSH-2.0-Example_1.0\r\n"), []byte("SSH-2.0-Other_2.1\r\n"))
	c.at(time.Second)
	udpBulk(c, macPhone4, macRouter, ap(ipPhone4, 51002), ap(ipWeb, 443), quicInitial(quicV1, 0, 1250), []byte{0x40, 9, 9, 9}, nil)
	c.at(2 * time.Second)
	udpBulk(c, macPhone4, macRouter, ap(ipPhone4, 51003), ap(ipWeb, 443), quicInitial(quicV2, 1, 1200), nil, nil)
	c.at(3 * time.Second)
	// (Its server's answer looks like an Initial: only a client's counts.)
	udpBulk(c, macPhone4, macRouter, ap(ipPhone4, 51004), ap(ipWeb, 443), quicInitial(quicV1, 0, 1199), quicInitial(quicV1, 0, 1250), nil)
	c.at(4 * time.Second)
	udpBulk(c, macPhone4, macRouter, ap(ipPhone4, 51005), ap(ipRemote, 3478), []byte{1, 2, 3}, stunBinding(true), nil)

	// 2. HTTP responses: a WebSocket upgrade, refused and accepted; a
	//    stream of server-sent events; a video whose head comes in two
	//    segments after a 100 Continue; a media type that names a device,
	//    and one that is not a media type.
	c.at(5 * time.Second)
	httpConversation(c, macTV, macRouter, ap(ipTV, 51006), ap(ipWeb, 80),
		"GET /chat HTTP/1.1\r\nHost: ws.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\nConnection: Upgrade\r\n\r\n\x81\x05hello")
	c.at(6 * time.Second)
	httpConversation(c, macTV, macRouter, ap(ipTV, 51007), ap(ipWeb, 80),
		"GET /chat HTTP/1.1\r\nUpgrade: websocket\r\n\r\n", "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html; charset=utf-8\r\n\r\n")
	c.at(7 * time.Second)
	httpConversation(c, macLaptop, macRouter, ap(ipLaptop, 51008), ap(ipWeb, 8080),
		"GET /events HTTP/1.1\r\nAccept: text/event-stream\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n")
	c.at(8 * time.Second)
	httpConversation(c, macTV, macRouter, ap(ipTV, 51009), ap(ipWeb, 80),
		"POST /clip HTTP/1.1\r\nExpect: 100-continue\r\nUser-Agent: ExampleTV/4.2\r\n\r\n",
		"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Ty", "pe: Video/MP4; codecs=\"avc1\"\r\n\r\n")
	c.at(9 * time.Second)
	httpConversation(c, macCam, macRouter, ap(ipCam, 51010), ap(ipWeb, 80),
		"GET / HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Type: application/x-cam-02a1b2c3d4e5f6\r\n\r\n")
	c.at(10 * time.Second)
	httpConversation(c, macCam, macRouter, ap(ipCam, 51011), ap(ipWeb, 80),
		"GET / HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Type: <script>\r\n\r\n")

	// 3. A name in the owner's table, and a subdomain of one.
	c.at(11 * time.Second)
	tlsExchange(c, macTV, macRouter, ap(ipTV, 51012), ap(ipWeb, 443), "edge7.video.example.net",
		record(recHandshake, serverHelloMsg(0x0303, 0x0304)))

	// 3b. Not HTTP although they start with a method: RTSP to a camera, and
	//     SIP over TCP. A 101 the client did not ask for is no WebSocket.
	c.at(12 * time.Second)
	httpConversation(c, macLaptop, macCam, ap(ipLaptop, 51013), ap(ipCam, 554),
		"OPTIONS rtsp://192.0.2.10:554/stream1 RTSP/1.0\r\nCSeq: 1\r\n\r\n", "RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n")
	c.at(13 * time.Second)
	httpConversation(c, macLaptop, macRouter, ap(ipLaptop, 51014), ap(ipRemote, 5060),
		"OPTIONS sip:example.com SIP/2.0\r\nCSeq: 1 OPTIONS\r\n\r\n", "SIP/2.0 200 OK\r\n\r\n")
	c.at(14 * time.Second)
	httpConversation(c, macTV, macRouter, ap(ipTV, 51015), ap(ipWeb, 80),
		"GET /chat HTTP/1.1\r\n\r\n", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")

	// 4. Shapes. A video: 1 MB in one second of every ten, for two
	//    minutes, over QUIC.
	c.at(20 * time.Second)
	udpBulk(c, macTV, macRouter, ap(ipTV, 51020), ap(ipWeb, 443), quicInitial(quicV1, 0, 1250), nil,
		every(0, 120, 10, bulk{down: 20, downLen: 50_000, up: 2, upLen: 80}))
	//    The same bytes at a constant rate: a download.
	c.at(20 * time.Second)
	tcpBulk(c, macLaptop, macRouter, ap(ipLaptop, 51021), ap(ipWeb, 443), tlsRecord(clientHelloMsg("files.example.com", nil, 32)),
		every(0, 120, 1, bulk{down: 2, downLen: 50_000, up: 1, upLen: 60}), false)
	//    Audio: 16 KB a second for 90 s.
	c.at(30 * time.Second)
	tcpBulk(c, macCast, macRouter, ap(ipCast, 51022), ap(ipWeb, 443), tlsRecord(clientHelloMsg("music.example.com", nil, 32)),
		every(0, 90, 1, bulk{down: 1, downLen: 16_000, up: 1, upLen: 60}), false)
	//    A camera uploading 12 MB in a minute.
	c.at(40 * time.Second)
	tcpBulk(c, macCam, macRouter, ap(ipCam, 51023), ap(ipRemote, 443), tlsRecord(clientHelloMsg("upload.example.org", nil, 32)),
		every(0, 60, 1, bulk{down: 1, downLen: 60, up: 4, upLen: 50_000}), false)
	//    From outside, a client sending 12 MB to the laptop: a download,
	//    from the laptop's side.
	c.at(50 * time.Second)
	tcpBulk(c, macRouter, macLaptop, ap(ipRemote, 51024), ap(ipLaptop, 8443), nil,
		every(0, 30, 1, bulk{down: 1, downLen: 60, up: 8, upLen: 50_000}), false)
	//    A call: STUN, then 32 kbit/s each way for 25 s. The same shape
	//    without STUN (a VPN, a game) is no call.
	c.at(60 * time.Second)
	udpBulk(c, macPhone4, macRouter, ap(ipPhone4, 51025), ap(ipRemote, 19302), stunBinding(false), stunBinding(true),
		every(0, 25, 1, bulk{down: 10, downLen: 400, up: 10, upLen: 400}))
	c.at(60 * time.Second)
	udpBulk(c, macPhone4, macRouter, ap(ipPhone4, 51026), ap(ipRemote, 51820), []byte{1, 0, 0, 0}, []byte{2, 0, 0, 0},
		every(0, 25, 1, bulk{down: 10, downLen: 400, up: 10, upLen: 400}))
	//    A video of seven minutes: its first window, cut by the active
	//    timeout, and its last are both a video.
	c.at(100 * time.Second)
	tcpBulk(c, macTV, macRouter, ap(ipTV, 51027), ap(ipWeb, 443), tlsRecord(clientHelloMsg("stream.example.com", nil, 32)),
		every(0, 420, 10, bulk{down: 20, downLen: 50_000, up: 2, upLen: 60}), false)
	//    Too short to say anything, and too little.
	c.at(110 * time.Second)
	tcpBulk(c, macTV, macRouter, ap(ipTV, 51028), ap(ipWeb, 443), tlsRecord(clientHelloMsg("short.example.com", nil, 32)),
		every(0, 30, 10, bulk{down: 20, downLen: 50_000, up: 2, upLen: 60}), false)
	c.at(110 * time.Second)
	tcpBulk(c, macTV, macRouter, ap(ipTV, 51029), ap(ipWeb, 443), tlsRecord(clientHelloMsg("idle.example.com", nil, 32)),
		every(0, 120, 30, bulk{down: 1, downLen: 1000, up: 1, upLen: 60}), true)
}

// Devices of the traffic fixture that the other fixtures do not have.
var (
	macPhone4 = hw("02:00:00:00:00:10")
	ipPhone4  = ip("192.0.2.16")
)

func trafficConfig(c *Config) {
	staticGateway(c)
	c.Services = trafficServices
}

// TestTraffic checks the M11 fixture: app, content type and kind on each
// flow_end (SPEC section 6), and the fields only the accountant sees.
func TestTraffic(t *testing.T) {
	c := newCapture(t)
	buildTraffic(c)
	cfg := testConfig()
	trafficConfig(&cfg)
	evs, s := feed(t, cfg, c)
	type want struct {
		app      event.App
		ct       string
		kind     event.Kind
		from     event.KindFrom
		duration int64 // in whole seconds, when not 0
	}
	shape := event.KindFromShape
	wants := map[uint16][]want{
		51001: {{app: event.AppSSH}},
		51002: {{app: event.AppQUIC}},
		51003: {{app: event.AppQUIC}},
		51004: {{}},
		51005: {{app: event.AppSTUN}},
		51006: {{app: event.AppWebSocket}},
		51007: {{app: event.AppHTTP, ct: "text/html"}},
		51008: {{app: event.AppHTTP, ct: "text/event-stream", kind: event.KindTextStream, from: event.KindFromContentType}},
		51009: {{app: event.AppHTTP, ct: "video/mp4", kind: event.KindVideo, from: event.KindFromContentType}},
		51010: {{app: event.AppHTTP}},
		51011: {{app: event.AppHTTP}},
		51012: {{app: event.AppTLS, kind: event.KindVideo, from: event.KindFromName}},
		51013: {{}},
		51014: {{}},
		51015: {{app: event.AppHTTP}},
		51020: {{app: event.AppQUIC, kind: event.KindVideo, from: shape, duration: 110}},
		51021: {{app: event.AppTLS, kind: event.KindDownload, from: shape}},
		51022: {{app: event.AppTLS, kind: event.KindAudio, from: shape}},
		51023: {{app: event.AppTLS, kind: event.KindUpload, from: shape}},
		51024: {{kind: event.KindDownload, from: shape}},
		51025: {{app: event.AppSTUN, kind: event.KindCall, from: shape}},
		51026: {{}},
		51027: {{app: event.AppTLS, kind: event.KindVideo, from: shape, duration: 291}, {app: event.AppTLS, kind: event.KindVideo, from: shape}},
		51028: {{app: event.AppTLS}},
		51029: {{app: event.AppTLS}},
	}
	got := map[uint16][]*event.FlowEndFields{}
	for _, e := range evs {
		if f, ok := e.Fields.(*event.FlowEndFields); ok {
			got[e.SrcPort] = append(got[e.SrcPort], f)
			if f.WindowEnd.After(e.TS) || f.DurationMS > 0 && f.WindowEnd.Before(e.TS.Add(-s.cfg.IdleTimeoutTCP)) {
				t.Errorf("port %d: window ends at %s, event at %s", e.SrcPort, f.WindowEnd, e.TS)
			}
		}
	}
	for port, ws := range wants {
		fs := got[port]
		if len(fs) != len(ws) {
			t.Errorf("port %d: %d flow_end events, want %d", port, len(fs), len(ws))
			continue
		}
		for i, w := range ws {
			f := fs[i]
			if f.App != w.app || f.ContentType != w.ct || f.Kind != w.kind || f.KindFrom != w.from {
				t.Errorf("port %d window %d: app %q, content type %q, kind %q from %q; want %+v", port, i, f.App, f.ContentType, f.Kind, f.KindFrom, w)
			}
			if w.duration != 0 && f.DurationMS/1000 != w.duration {
				t.Errorf("port %d window %d: %d ms", port, i, f.DurationMS)
			}
			if f.FirstReport != (i == 0) {
				t.Errorf("port %d window %d: first report %v", port, i, f.FirstReport)
			}
		}
	}
	// The flow that went quiet ends idle, at its deadline, but its window
	// ends with its last packet.
	if f := got[51029]; len(f) == 1 && f[0].EndReason != event.EndIdle {
		t.Errorf("idle flow ended %s", f[0].EndReason)
	}
	st := s.Stats()
	if st.HTTPResponses != 7 || st.KindGuesses != 11 {
		t.Errorf("stats: %d responses, %d guesses", st.HTTPResponses, st.KindGuesses)
	}
}

// TestGuessKindThresholds checks each threshold of the shape guess on
// both sides of it (SPEC section 6).
func TestGuessKindThresholds(t *testing.T) {
	s := New(testConfig(), Options{Clock: event.NewManualClock(fixtureStart), IDs: event.NewDeterministicIDs(1)}, func(event.Event) {})
	start := fixtureStart
	win := func(proto uint8, app event.App, secs int, down, up uint64, secsDown uint32) *flow {
		f := &flow{key: flowKey{proto: proto}, winOpen: true, winStart: start, winLast: start.Add(time.Duration(secs) * time.Second),
			bytesIn: down, bytesOut: up, secsIn: secsDown, secsOut: uint32(secs), appProto: app}
		return f
	}
	rate := func(bps, secs int) uint64 { return uint64(bps * secs / 8) }
	for _, tc := range []struct {
		name string
		f    *flow
		dir  event.Direction
		want event.Kind
	}{
		{"call", win(protoUDP, event.AppSTUN, 20, rate(16_000, 20), rate(16_000, 20), 20), event.Egress, event.KindCall},
		{"call too short", win(protoUDP, event.AppSTUN, 19, rate(16_000, 19), rate(16_000, 19), 19), event.Egress, ""},
		{"call too slow", win(protoUDP, event.AppSTUN, 20, rate(15_000, 20), rate(16_000, 20), 20), event.Egress, ""},
		{"call one-sided", win(protoUDP, event.AppSTUN, 20, rate(16_000, 20)*5, rate(16_000, 20), 20), event.Egress, ""},
		{"call over TCP", win(protoTCP, event.AppSTUN, 20, rate(16_000, 20), rate(16_000, 20), 20), event.Egress, ""},
		{"video", win(protoTCP, "", 60, rate(500_000, 60), 1000, 48), event.Egress, event.KindVideo},
		{"video not bursty", win(protoTCP, "", 60, rate(500_000, 60), 1000, 50), event.Egress, ""},
		{"video too short", win(protoTCP, "", 59, rate(600_000, 59), 1000, 10), event.Egress, ""},
		{"video, the device sends too much", win(protoTCP, "", 60, rate(500_000, 60), rate(500_000, 60)/8+1, 10), event.Egress, ""},
		{"audio", win(protoTCP, "", 60, rate(48_000, 60), 1000, 60), event.Egress, event.KindAudio},
		{"audio too slow", win(protoTCP, "", 60, rate(47_000, 60), 1000, 60), event.Egress, ""},
		{"download", win(protoTCP, "", 5, 10_000_000, 10_000, 5), event.Egress, event.KindDownload},
		{"download too small", win(protoTCP, "", 5, 9_999_999, 10_000, 5), event.Egress, ""},
		{"upload", win(protoTCP, "", 5, 10_000, 10_000_000, 5), event.Egress, event.KindUpload},
		{"upload into the device is a download", win(protoTCP, "", 5, 10_000, 10_000_000, 5), event.Ingress, event.KindDownload},
	} {
		f := tc.f
		if tc.dir == event.Ingress {
			f.secsOut, f.secsIn = f.secsIn, f.secsOut
		}
		if got, _ := s.guessKind(f, tc.dir); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestNameGuessIsEgressOnly: a name of the owner's table says what a
// device fetched from a server on the Internet, not what came to it.
func TestNameGuessIsEgressOnly(t *testing.T) {
	cfg := testConfig()
	trafficConfig(&cfg)
	s := New(cfg, Options{Clock: event.NewManualClock(fixtureStart), IDs: event.NewDeterministicIDs(1)}, func(event.Event) {})
	f := &flow{key: flowKey{proto: protoTCP}, name: "edge7.video.example.net", nameSrc: event.NameSNI}
	if k, from := s.guessKind(f, event.Egress); k != event.KindVideo || from != event.KindFromName {
		t.Errorf("egress: %q from %q", k, from)
	}
	for _, dir := range []event.Direction{event.Ingress, event.Lateral, event.Unknown} {
		if k, _ := s.guessKind(f, dir); k != "" {
			t.Errorf("%s: %q", dir, k)
		}
	}
}

func TestServiceKind(t *testing.T) {
	services := map[string]event.Kind{"video.example.net": event.KindVideo, "example.org": event.KindAudio}
	for name, want := range map[string]event.Kind{
		"video.example.net": event.KindVideo, "a.b.video.example.net": event.KindVideo, "example.net": "",
		"othervideo.example.net": "", "x.example.org": event.KindAudio, "": "",
	} {
		if got, _ := serviceKind(services, name); got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
}

func TestContentType(t *testing.T) {
	for in, want := range map[string]string{
		"Video/MP4; codecs=avc1":           "video/mp4",
		" text/event-stream ":              "text/event-stream",
		"application/vnd.apple.mpegurl":    "application/vnd.apple.mpegurl",
		"application/x-cam-02a1b2c3d4e5f6": "",
		"application/x-serial-1234567890":  "",
		"text":                             "",
		"text/":                            "",
		"/html":                            "",
		"text/html/x":                      "",
		"text/<b>":                         "",
		"application/" + string(make([]byte, 60)): "",
		"application/deadbeefcafebabe":            "application/deadbeefcafebabe", // letters only: a word
	} {
		if got := cleanContentType([]byte(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestHTTPResponse(t *testing.T) {
	for in, want := range map[string]struct {
		status int
		ct     string
		ws     bool
		more   bool
	}{
		"HTTP/1.1 200 OK\r\nContent-Type: a/b\r\n\r\n":                          {200, "a/b", false, false},
		"HTTP/1.0 404\nContent-Type: a/b\ncontent-type: c/d\n\n":                {404, "a/b", false, false},
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n":        {101, "", true, false},
		"HTTP/1.1 100 Continue\r\n\r\n":                                         {0, "", false, true}, // the response is still to come
		"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n":          {204, "", false, false},
		"HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 OK\r\nContent": {200, "", false, true},
		"HTTP/1.1 200 OK\r\nContent-Type: a/b\r\n":                              {200, "a/b", false, true},
		"HTTP/1.1 2000 OK\r\n\r\n":                                              {0, "", false, false},
		"HTTP/2 200\r\n\r\n":                                                    {0, "", false, false},
		"HTTP/1.1 099 x\r\n\r\n":                                                {0, "", false, false},
		"HTTP/1.1 20":                                                           {0, "", false, true},
	} {
		h, _, more := httpResponse([]byte(in))
		if h.status != want.status || string(h.contentType) != want.ct || h.websocket != want.ws || more != want.more {
			t.Errorf("%q: %d %q %v more %v", in, h.status, h.contentType, h.websocket, more)
		}
	}
}

func TestLooksLikeQUICAndSTUN(t *testing.T) {
	if !looksLikeQUICInitial(quicInitial(quicV1, 0, 1200)) || !looksLikeQUICInitial(quicInitial(quicV2, 1, 1300)) {
		t.Error("Initial packets not recognised")
	}
	for name, p := range map[string][]byte{
		"short":           quicInitial(quicV1, 0, 1199),
		"v1 handshake":    quicInitial(quicV1, 2, 1200),
		"v2 with v1 type": quicInitial(quicV2, 0, 1200),
		"draft":           quicInitial(0xff00001d, 0, 1200),
		"negotiation":     quicInitial(0, 0, 1200),
		"short header":    append([]byte{0x40}, make([]byte, 1300)...),
	} {
		if looksLikeQUICInitial(p) {
			t.Errorf("%s: recognised", name)
		}
	}
	long := quicInitial(quicV1, 0, 1200)
	long[5] = 21
	if looksLikeQUICInitial(long) {
		t.Error("a connection ID of 21 bytes")
	}
	if !looksLikeSTUN(stunBinding(false)) || !looksLikeSTUN(stunBinding(true)) {
		t.Error("STUN not recognised")
	}
	bad := stunBinding(false)
	bad[7] ^= 1
	odd := stunBinding(false)
	binary.BigEndian.PutUint16(odd[2:], 6)
	for name, p := range map[string][]byte{"cookie": bad, "length": odd, "extra": append(stunBinding(false), 0, 0, 0, 0), "short": make([]byte, 19)} {
		if looksLikeSTUN(p) {
			t.Errorf("%s: recognised", name)
		}
	}
}
