package sensor

import (
	"crypto/x509/pkix"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// Fuzz tests for every parser (SPEC section 6: parsers must never panic on
// malformed input). `make fuzz` runs each for 60 s; `make check` runs each
// briefly, and plain `go test` runs the seed corpus.

func checkPrintable(t *testing.T, what, s string) {
	t.Helper()
	if !utf8.ValidString(s) {
		t.Fatalf("%s is not valid UTF-8: %q", what, s)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			t.Fatalf("%s contains a control character: %q", what, s)
		}
	}
}

func FuzzParseDNS(f *testing.F) {
	f.Add(dnsMsg(1, false, 0, "www.example.com", dnsTypeA, nil, nil))
	f.Add(dnsMsg(1, true, 3, "nx.example", dnsTypeAAAA, nil, nil))
	f.Add(dnsMsg(1, true, 0, "www.example.com", dnsTypeA,
		[]rr{rrCNAME("www.example.com", "edge.example.net"), rrA("edge.example.net", ipWeb, 300), rrA("edge.example.net", ip6Web, 300)},
		[]rr{rrSRV("x._tcp.local", 80, "h.local"), rrTXT("x._tcp.local", "a=b", "")}))
	f.Add([]byte{0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, lower := range []bool{true, false} {
			m, err := parseDNS(b, lower, true)
			if err != nil {
				continue
			}
			if len(m.questions) > dnsKeepQuestion || len(m.answers) > dnsMaxRRs || len(m.extra) > 2*dnsMaxRRs {
				t.Fatalf("limits exceeded: %d %d %d", len(m.questions), len(m.answers), len(m.extra))
			}
			for _, q := range m.questions {
				checkPrintable(t, "qname", q.name)
			}
			for _, r := range append(m.answers, m.extra...) {
				checkPrintable(t, "rr name", r.name)
				checkPrintable(t, "rr target", r.target)
				for _, s := range r.txt {
					checkPrintable(t, "txt", s)
				}
			}
		}
	})
}

func FuzzParseClientHello(f *testing.F) {
	f.Add(clientHelloMsg("example.com", []string{"h2", "http/1.1"}, 32))
	f.Add(clientHelloMsg("", nil, 0))
	f.Add([]byte{1, 0, 0, 38, 3, 3})
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := parseClientHello(b)
		if err != nil {
			return
		}
		checkPrintable(t, "sni", h.sni)
		for _, a := range h.alpn {
			checkPrintable(t, "alpn", a)
		}
		if len(h.alpn) > tlsMaxALPN {
			t.Fatalf("%d ALPN values kept", len(h.alpn))
		}
		if j := ja4(h); len(j) != 36 || j[10] != '_' || j[23] != '_' {
			t.Fatalf("malformed JA4 %q", j)
		}
	})
}

func FuzzTLSFirstHandshake(f *testing.F) {
	msg := clientHelloMsg("split.example", []string{"h2"}, 100)
	f.Add(tlsRecord(msg))
	f.Add(append(tlsRecord(msg[:3]), tlsRecord(msg[3:])...))
	f.Add([]byte{0x16, 3, 1, 0, 4, 1, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		got, needMore, err := tlsFirstHandshake(b)
		if got != nil && (needMore || err != nil || len(got) > 4+tlsMaxHello || got[0] != 1) {
			t.Fatalf("inconsistent result: %d bytes, needMore %v, err %v", len(got), needMore, err)
		}
	})
}

func FuzzParseDHCP(f *testing.F) {
	f.Add(dhcpMsg(1, 1, macCam, netipAddr{}, netipAddr{}, opt(53, 1), optS(12, "cam"), opt(55, 1, 3, 6), optS(60, "v")))
	f.Add(dhcpMsg(2, 1, macCam, netipAddr{}, ipCam, opt(53, 5), optIP(3, ipRouter)))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := parseDHCP(b)
		if err != nil {
			return
		}
		checkPrintable(t, "hostname", d.hostname)
		checkPrintable(t, "vendor class", d.vendorClass)
		if len(d.prl) > dhcpMaxPRL || len(d.routers) > maxRouterIPs {
			t.Fatalf("limits exceeded: %d %d", len(d.prl), len(d.routers))
		}
		_ = d.messageType()
		_ = d.fingerprint()
	})
}

func FuzzParseARP(f *testing.F) {
	f.Add(arpFrame(f, macRouter, macBcast, 1, ipRouter, ipCam, nil)[14:])
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = parseARP(b)
	})
}

func FuzzParseRA(f *testing.F) {
	f.Add(raBody(1800, macRouter, prefixLAN6))
	f.Add(append(raBody(0, nil), 3, 0))
	f.Fuzz(func(t *testing.T, b []byte) {
		ra, err := parseRA(b)
		if err == nil && len(ra.prefixes) > raMaxPrefixes {
			t.Fatalf("%d prefixes kept", len(ra.prefixes))
		}
	})
}

func FuzzParseMDNS(f *testing.F) {
	f.Add(dnsMsg(0, true, 0, "", 0,
		[]rr{rrPTR("_googlecast._tcp.local", "Kitchen._googlecast._tcp.local"), rrPTR("_services._dns-sd._udp.local", "_airplay._tcp.local")},
		[]rr{rrSRV("Kitchen._googlecast._tcp.local", 8009, "Kitchen-Speaker.local"), rrTXT("Kitchen._googlecast._tcp.local", "md=X"), rrA("Kitchen-Speaker.local", ipCast, 120),
			rrPTR("13.2.0.192.in-addr.arpa", "Kitchen-Speaker.local")}))
	f.Fuzz(func(t *testing.T, b []byte) {
		info, err := parseMDNS(b, ipCast)
		if err != nil {
			return
		}
		checkPrintable(t, "hostname", info.hostname)
		if len(info.services) > mdnsMaxServices || len(info.announced) > mdnsMaxAnnounced {
			t.Fatalf("limits exceeded: %d %d", len(info.services), len(info.announced))
		}
		for _, a := range info.announced {
			checkPrintable(t, "friendly name", a.FriendlyName)
			for k, v := range a.TXT {
				checkPrintable(t, k, v)
			}
		}
	})
}

func FuzzParseSSDP(f *testing.F) {
	f.Add([]byte("NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\nSERVER: X\r\nLOCATION: http://192.0.2.14/\r\nUSN: uuid:1\r\n\r\n"))
	f.Add([]byte("HTTP/1.1 200 OK\r\nST: ssdp:all\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := parseSSDP(b)
		if err != nil {
			return
		}
		for _, v := range []string{s.server, s.location, s.nt, s.usn} {
			checkPrintable(t, "header", v)
			if len(v) > 4*maxTextLen {
				t.Fatalf("value too long: %d", len(v))
			}
		}
	})
}

// FuzzSensorFrames drives the whole sensor, frame decoding included, with a
// sequence of frames so flow state and reassembly are exercised. Input is
// a list of 2-byte big-endian lengths, each followed by a frame. Panics are
// not recovered here, so the fuzzer sees them.
func FuzzSensorFrames(f *testing.F) {
	encode := func(frames [][]byte) []byte {
		var seed []byte
		for _, p := range frames {
			seed = binary.BigEndian.AppendUint16(seed, uint16(len(p)))
			seed = append(seed, p...)
		}
		return seed
	}
	for _, fx := range fixtures {
		c := newCapture(f)
		fx.build(c)
		var frames [][]byte
		for _, p := range c.sorted() {
			frames = append(frames, p.data)
		}
		f.Add(encode(frames))
	}
	// Fragments, IPv6 extension headers, a tunnel and ICMP, for the decoder.
	big := udpFrame(f, macCam, macRouter, ap(ipCam, 40000), ap(ipNTP, 9999), make([]byte, 3000))
	dgram := udpFrame(f, macPhone, macRouter, ap(ip6Phone, 40001), ap(ip6DNS, 53), dnsMsg(9, false, 0, "frag.example", dnsTypeA, nil, nil))
	inner := tcpFrame(f, macLaptop, macRouter, ap(ipLaptop, 50000), ap(ipWeb, 443), "S", 1, 0, nil)[14:]
	tunnel := serialize(f, &layers.Ethernet{SrcMAC: macLaptop, DstMAC: macRouter, EthernetType: layers.EthernetTypeIPv4},
		&layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolIPv4, SrcIP: ipLaptop.AsSlice(), DstIP: ipRemote.AsSlice()},
		gopacket.Payload(inner))
	odd := append(ipv4Fragments(f, big, 1480, 7),
		insertIPv6Ext(tcpFrame(f, macPhone, macRouter, ap(ip6Phone, 50000), ap(ip6Web, 443), "S", 1, 0, nil), ipv6DestOpts, []byte{0, 0, 1, 4, 0, 0, 0, 0}),
		insertIPv6Ext(dgram, ipv6Fragment, []byte{0, 0, 0, 1, 0, 0, 0, 42}),
		tunnel)
	f.Add(encode(odd))
	f.Fuzz(func(t *testing.T, b []byte) {
		cfg := testConfig()
		cfg.FlowMaxEntries, cfg.NamesMaxEntries, cfg.ScanDistinctPorts, cfg.ScanDistinctHosts = 8, 8, 3, 3
		clock := event.NewManualClock(fixtureStart)
		s := New(cfg, Options{Clock: clock, IDs: event.NewDeterministicIDs(1)}, func(e event.Event) {
			if e.Type == "" || e.Fields == nil {
				t.Fatalf("incomplete event %+v", e)
			}
			for _, v := range []string{e.DeviceMAC} {
				if strings.ContainsAny(v, "\x00\n") {
					t.Fatalf("bad MAC string %q", v)
				}
			}
		})
		s.panicsPropagate = true
		for len(b) >= 2 {
			n := int(binary.BigEndian.Uint16(b))
			b = b[2:]
			if n > len(b) {
				n = len(b)
			}
			clock.Advance(time.Duration(n) * time.Second)
			s.HandleFrame(b[:n])
			b = b[n:]
			if s.flows.len() > cfg.FlowMaxEntries || s.openStreams() > maxAppStreams || s.openStreams() < 0 {
				t.Fatalf("bounds broken: flows %d streams %d", s.flows.len(), s.openStreams())
			}
		}
		s.Drain()
		if s.flows.len() != 0 || s.openStreams() != 0 {
			t.Fatalf("drain left %d flows and %d streams", s.flows.len(), s.openStreams())
		}
	})
}

func FuzzParseServerFlight(f *testing.F) {
	cert := testCert(f, testCA(f), pkix.Name{CommonName: "www.example.com"}, []string{"www.example.com"}, nil)
	f.Add(record(recHandshake, append(serverHelloMsg(0x0303, 0), certificateMsg(cert)...)))
	f.Add(record(recHandshake, serverHelloMsg(0x0303, 0x0304)))
	f.Add(append(record(recHandshake, serverHelloMsg(0x0303, 0)[:20]), record(recHandshake, serverHelloMsg(0x0303, 0)[20:])...))
	f.Fuzz(func(t *testing.T, b []byte) {
		sf, _, _ := parseServerFlight(b)
		if len(sf.leaf) > tlsMaxLeaf {
			t.Fatalf("leaf of %d bytes", len(sf.leaf))
		}
	})
}

func FuzzParseCertificate(f *testing.F) {
	f.Add(testCert(f, testCA(f), pkix.Name{CommonName: "www.example.com", Organization: []string{"Example"}}, []string{"www.example.com"}, []netip.Addr{ip("198.51.100.1")}))
	f.Add(withRawSubject(f, asn1BMP("Ünïcode")))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, ok := parseCertificate(b)
		if !ok {
			return
		}
		checkPrintable(t, "subject", c.Subject)
		checkPrintable(t, "issuer", c.Issuer)
		if len(c.Subject) > certMaxText || len(c.Issuer) > certMaxText || len(c.Names) > certMaxNames {
			t.Fatalf("limits: %+v", c)
		}
		for _, n := range c.Names {
			checkPrintable(t, "name", n)
		}
	})
}

func FuzzHTTPUserAgent(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: Example/1.0 (sn 1234567890)\r\n\r\n"))
	f.Add([]byte("POST /x HTTP/1.0\nuser-agent: \xff\x00\n\n"))
	f.Add([]byte("GET /chat HTTP/1.1\r\nUpgrade: h2c, WebSocket\r\nUser-Agent: a\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		h, _, _ := httpRequest(b)
		ua := cleanUserAgent(h.ua)
		checkPrintable(t, "user agent", ua)
		if len(ua) > 4*maxTextLen {
			t.Fatalf("user agent of %d bytes", len(ua))
		}
	})
}

func FuzzHTTPResponse(f *testing.F) {
	f.Add([]byte("HTTP/1.1 200 OK\r\nContent-Type: video/MP4; codecs=avc1\r\n\r\nbody"))
	f.Add([]byte("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"))
	f.Add([]byte("HTTP/1.0 404\nContent-Type: text/event-stream\n\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		h, _, _ := httpResponse(b)
		if h.status != 0 && (h.status < 100 || h.status > 999) {
			t.Fatalf("status %d", h.status)
		}
		ct := cleanContentType(h.contentType)
		if len(ct) > contentTypeMax || ct != strings.ToLower(ct) || strings.Count(ct, "/") > 1 {
			t.Fatalf("content type %q", ct)
		}
		checkPrintable(t, "content type", ct)
	})
}

func FuzzUDPApps(f *testing.F) {
	f.Add(append([]byte{0xc3, 0, 0, 0, 1, 8}, make([]byte, 1200)...))
	f.Add([]byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	f.Fuzz(func(t *testing.T, b []byte) {
		looksLikeQUICInitial(b)
		looksLikeSTUN(b)
	})
}
