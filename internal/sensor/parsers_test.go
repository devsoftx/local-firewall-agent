package sensor

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestJA4ReferenceExample(t *testing.T) {
	h, err := parseClientHello(clientHelloMsg("example.com", []string{"h2", "http/1.1"}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if got := ja4(h); got != ja4Reference {
		t.Fatalf("JA4 %s, want FoxIO's reference %s", got, ja4Reference)
	}
	if h.sni != "example.com" || !slices.Equal(h.alpn, []string{"h2", "http/1.1"}) {
		t.Fatalf("sni %q alpn %q", h.sni, h.alpn)
	}
}

func TestJA4Parts(t *testing.T) {
	// No SNI: "i"; no ALPN: "00"; extension count drops by one.
	h, err := parseClientHello(clientHelloMsg("", nil, 32))
	if err != nil {
		t.Fatal(err)
	}
	if got := ja4(h); !strings.HasPrefix(got, "t13i151500_8daaf6152771_") {
		t.Errorf("got %s", got)
	}
	// TLS 1.2 without supported_versions, no extensions, no ciphers.
	if got := ja4(clientHello{legacyVersion: 0x0303}); got != "t12i000000_000000000000_000000000000" {
		t.Errorf("empty hello: %s", got)
	}
	// FoxIO's documented sorted-extension hash without signature algorithms.
	h = clientHello{legacyVersion: 0x0303, extensions: []uint16{0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015}}
	if got := ja4(h); !strings.HasSuffix(got, "_6d807ffa2a79") {
		t.Errorf("extension hash without sigalgs: %s", got)
	}
}

func TestJA4ALPNRules(t *testing.T) {
	// The examples in FoxIO's JA4.md.
	cases := map[string]string{
		"h2": "h2", "http/1.1": "h1", "h": "hh",
		"\xab": "ab", "\x20": "20", "\xab\xcd": "ad", "\x20\x61": "21", "\x30\xab": "3b",
		"\x61\x20": "60", "\x30\x31\xab\xcd": "3d", "\x30\xab\xcd\x31": "01",
	}
	for in, want := range cases {
		if got := alpnCode([]byte(in)); got != want {
			t.Errorf("alpn %q: got %s, want %s", in, got, want)
		}
	}
	if alpnCode(nil) != "00" {
		t.Error("no ALPN should be 00")
	}
}

func TestGREASE(t *testing.T) {
	for _, v := range []uint16{0x0a0a, 0x1a1a, 0x2a2a, 0xfafa} {
		if !isGREASE(v) {
			t.Errorf("%04x is GREASE", v)
		}
	}
	for _, v := range []uint16{0x0a1a, 0x1301, 0x0000, 0xffff} {
		if isGREASE(v) {
			t.Errorf("%04x is not GREASE", v)
		}
	}
}

func TestTLSFirstHandshakeAcrossRecords(t *testing.T) {
	msg := clientHelloMsg("split.example", []string{"h2"}, 100)
	// Handshake fragmented over three records, the first shorter than a header.
	stream := append(append(tlsRecord(msg[:3]), tlsRecord(msg[3:60])...), tlsRecord(msg[60:])...)
	got, needMore, err := tlsFirstHandshake(stream)
	if err != nil || needMore || string(got) != string(msg) {
		t.Fatalf("err %v needMore %v equal %v", err, needMore, string(got) == string(msg))
	}
	if _, needMore, _ := tlsFirstHandshake(stream[:len(stream)-1]); !needMore {
		t.Error("a short stream should ask for more")
	}
	if _, _, err := tlsFirstHandshake([]byte{0x17, 3, 3, 0, 1, 0}); err == nil {
		t.Error("application data is not a handshake")
	}
	huge := []byte{0x16, 3, 1, 0, 4, 1, 0xff, 0xff, 0xff}
	if _, _, err := tlsFirstHandshake(huge); err != errTLSTooLarge {
		t.Errorf("oversized hello: %v", err)
	}
}

func TestSNIIsNormalized(t *testing.T) {
	h, err := parseClientHello(clientHelloMsg("WWW.Example.COM.", nil, 0))
	if err != nil || h.sni != "www.example.com" {
		t.Fatalf("got %q, %v", h.sni, err)
	}
	h, _ = parseClientHello(clientHelloMsg("bad\x00name\xc3.example", nil, 0))
	if h.sni != `bad\000name\195.example` {
		t.Fatalf("escaping: %q", h.sni)
	}
}

func TestDNSCompression(t *testing.T) {
	// Answer name and CNAME target both point back into the question.
	msg := dnsMsg(1, true, 0, "www.example.com", dnsTypeA, nil, nil)
	binary.BigEndian.PutUint16(msg[6:], 2)
	msg = append(msg, 0xC0, 12) // name: pointer to the question
	msg = binary.BigEndian.AppendUint16(msg, dnsTypeCNAME)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	msg = binary.BigEndian.AppendUint32(msg, 60)
	msg = binary.BigEndian.AppendUint16(msg, 6)
	msg = append(msg, 3, 'c', 'd', 'n', 0xC0, 16) // "cdn" + pointer to "example.com"
	msg = append(msg, 0xC0, byte(len(msg)-6))     // owner: the CNAME target
	msg = binary.BigEndian.AppendUint16(msg, dnsTypeA)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	msg = binary.BigEndian.AppendUint32(msg, 60)
	msg = binary.BigEndian.AppendUint16(msg, 4)
	msg = append(msg, 203, 0, 113, 9)
	m, err := parseDNS(msg, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.answers) != 2 || m.answers[0].name != "www.example.com" || m.answers[0].target != "cdn.example.com" ||
		m.answers[1].name != "cdn.example.com" || m.answers[1].addr != netip.MustParseAddr("203.0.113.9") {
		t.Fatalf("got %+v", m.answers)
	}
}

func TestDNSRejectsLoopsAndGarbage(t *testing.T) {
	loop := []byte{0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1}
	if _, err := parseDNS(loop, true, false); err != errDNSPointer {
		t.Errorf("self-pointer: %v", err)
	}
	long := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for range 5 {
		long = append(long, 63)
		long = append(long, strings.Repeat("a", 63)...)
	}
	long = append(long, 0, 0, 1, 0, 1)
	if _, err := parseDNS(long, true, false); err != errDNSName {
		t.Errorf("name over 255 bytes: %v", err)
	}
	if _, err := parseDNS([]byte{0, 1, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0}, true, false); err != errDNSCount {
		t.Errorf("65535 questions: %v", err)
	}
	if _, err := parseDNS([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x40}, true, false); err != errDNSLabel {
		t.Errorf("reserved label type: %v", err)
	}
	if _, err := parseDNS([]byte{1, 2, 3}, true, false); err != errDNSShort {
		t.Errorf("short: %v", err)
	}
}

func TestDNSNamesAreEscaped(t *testing.T) {
	msg := dnsMsg(1, false, 0, "", 0, nil, nil)
	binary.BigEndian.PutUint16(msg[4:], 1)
	msg = append(msg, 7, 'a', '.', 'b', '\\', 0x07, 0xff, 'Z', 3, 'C', 'o', 'M', 0, 0, 1, 0, 1)
	m, err := parseDNS(msg, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := m.questions[0].name, `a\.b\\\007\255z.com`; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	m, _ = parseDNS(msg, false, false)
	if got := m.questions[0].name; got != `a\.b\\\007\255Z.CoM` {
		t.Fatalf("mDNS keeps case: %q", got)
	}
	if got := escapeText([]byte("ok\x1b[31m\\Küche\xff")); got != `ok\x1b[31m\\Küche\xff` {
		t.Fatalf("escapeText: %q", got)
	}
}

func TestParseDHCP(t *testing.T) {
	p := dhcpMsg(1, 9, macCam, netipAddr{}, netipAddr{}, opt(53, 3), optS(12, "cam"), optS(12, "-01"), opt(55, 1, 3, 6), optS(60, "vendor"), optIP(50, ipCam))
	d, err := parseDHCP(p)
	if err != nil {
		t.Fatal(err)
	}
	if d.op != 1 || d.messageType() != "REQUEST" || d.hostname != "cam-01" || d.fingerprint() != "1,3,6" ||
		d.vendorClass != "vendor" || d.requestedIP != ipCam || d.chaddr != mac(macCam) {
		t.Fatalf("got %+v", d)
	}
	if _, err := parseDHCP(p[:239]); err == nil {
		t.Error("short message accepted")
	}
	bad := append([]byte(nil), p...)
	bad[236] = 0
	if _, err := parseDHCP(bad); err == nil {
		t.Error("missing magic cookie accepted")
	}
	// An option whose length runs past the end is dropped, not read.
	trunc := append(p[:len(p)-1:len(p)-1], 12, 200, 'x')
	if d, err := parseDHCP(trunc); err != nil || d.hostname != "cam-01" {
		t.Errorf("truncated option: %+v %v", d, err)
	}
}

func TestParseRA(t *testing.T) {
	ra, err := parseRA(raBody(1800, macRouter, prefixLAN6, netip.MustParsePrefix("2001:db8:2::/64")))
	if err != nil || ra.lifetime != 1800 || len(ra.prefixes) != 2 || ra.prefixes[0].p != prefixLAN6 || ra.prefixes[0].valid != 86400 {
		t.Fatalf("got %+v %v", ra, err)
	}
	zero := append(raBody(0, nil), 3, 0)
	if _, err := parseRA(zero); err != errRA {
		t.Error("a zero-length option must be rejected")
	}
	// Prefix with neither the on-link nor the autonomous flag is ignored.
	body := raBody(0, nil, prefixLAN6)
	body[12+3] = 0
	if ra, _ := parseRA(body); len(ra.prefixes) != 0 {
		t.Error("flagless prefix accepted")
	}
	// A zero valid lifetime is kept: it withdraws the prefix.
	body = raBody(0, nil, prefixLAN6)
	binary.BigEndian.PutUint32(body[12+4:], 0)
	if ra, _ := parseRA(body); len(ra.prefixes) != 1 || ra.prefixes[0].valid != 0 {
		t.Errorf("withdrawal lost: %+v", ra.prefixes)
	}
}

func TestParseSSDP(t *testing.T) {
	s, err := parseSSDP([]byte("NOTIFY * HTTP/1.1\nnt: upnp:rootdevice\nNts: ssdp:byebye\nServer: X\n\n"))
	if err != nil || !s.notify || s.alive || s.nt != "upnp:rootdevice" || s.server != "X" {
		t.Fatalf("got %+v %v", s, err)
	}
	// A Roku's serial number, in either header that can carry it.
	s, err = parseSSDP([]byte("NOTIFY * HTTP/1.1\r\nNT: uuid:roku:ecp:PRIVATE\r\nUSN: uuid:roku:ecp:PRIVATE\r\nNTS: ssdp:alive\r\n\r\n"))
	if err != nil || s.nt != "uuid:roku:ecp:" || s.usn != "uuid:roku:ecp:" {
		t.Errorf("roku: %+v %v", s, err)
	}
	if _, err := parseSSDP([]byte("M-SEARCH * HTTP/1.1\r\n\r\n")); err != errNoSSDP {
		t.Errorf("M-SEARCH: %v", err)
	}
	if _, err := parseSSDP([]byte("HTTP/1.1 404 Not Found\r\n\r\n")); err != errNoSSDP {
		t.Errorf("404: %v", err)
	}
}

func TestParseARP(t *testing.T) {
	f := arpFrame(t, macRouter, macBcast, 1, ipRouter, ipCam, nil)
	a, err := parseARP(f[14:])
	if err != nil || a.op != 1 || a.senderMAC != mac(macRouter) || a.senderIP != ipRouter || a.targetIP != ipCam {
		t.Fatalf("got %+v %v", a, err)
	}
	if _, err := parseARP(f[14:30]); err == nil {
		t.Error("truncated ARP accepted")
	}
}

func TestServiceType(t *testing.T) {
	for in, want := range map[string]string{
		"Kitchen._googlecast._tcp.local":           "_googlecast._tcp",
		"_airplay._tcp.local":                      "_airplay._tcp",
		"_printer._sub._http._TCP.local":           "_http._tcp",
		"_services._dns-sd._udp.local":             "",
		"host.local":                               "",
		"My\\.Speaker._spotify-connect._tcp.local": "_spotify-connect._tcp",
	} {
		got, ok := serviceType(in)
		if got != want || ok != (want != "") {
			t.Errorf("%q: got %q %v", in, got, ok)
		}
	}
}
