package sensor

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// --- Server messages and certificates for tests (M10) ---

// serverHelloMsg is a ServerHello choosing legacy, with a
// supported_versions extension choosing supported unless it is 0.
func serverHelloMsg(legacy, supported uint16) []byte {
	u16 := func(b []byte, v uint16) []byte { return binary.BigEndian.AppendUint16(b, v) }
	body := u16(nil, legacy)
	body = append(body, bytes.Repeat([]byte{0x42}, 32)...) // random
	body = append(body, 0)                                 // session id
	body = append(body, 0x13, 0x01, 0)                     // cipher suite, compression
	if supported != 0 {
		ext := u16(u16(u16(nil, extSupportedVersions), 2), supported)
		body = append(u16(body, uint16(len(ext))), ext...)
	}
	return handshakeMsg(hsServerHello, body)
}

// certificateMsg is a TLS 1.2 Certificate message carrying ders.
func certificateMsg(ders ...[]byte) []byte {
	var list []byte
	for _, d := range ders {
		list = append(list, byte(len(d)>>16), byte(len(d)>>8), byte(len(d)))
		list = append(list, d...)
	}
	body := append([]byte{byte(len(list) >> 16), byte(len(list) >> 8), byte(len(list))}, list...)
	return handshakeMsg(hsCertificate, body)
}

func handshakeMsg(typ byte, body []byte) []byte {
	return append([]byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

// records splits payload into TLS records of at most 16 KB, as servers do.
func records(typ byte, payload []byte) []byte {
	var out []byte
	for len(payload) > 0 {
		n := min(len(payload), 1<<14)
		out = append(out, record(typ, payload[:n])...)
		payload = payload[n:]
	}
	return out
}

// record wraps payload in a TLS record of typ.
func record(typ byte, payload []byte) []byte {
	return append([]byte{typ, 3, 3, byte(len(payload) >> 8), byte(len(payload))}, payload...)
}

// testKey is a fixed Ed25519 key: Ed25519 signs without randomness, so the
// fixture certificates, and with them the pcaps, are the same every run.
// It is made up and signs nothing but test data.
func testKey(n byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)) }

var (
	certStart = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	certEnd   = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
)

// testCA is a made-up issuer.
func testCA(t testing.TB) *x509.Certificate {
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Issuing CA 1", Organization: []string{"Example Trust"}},
		NotBefore: certStart, NotAfter: certEnd, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, testKey(1).Public(), testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// testCert makes a server certificate; with ca nil it signs itself.
func testCert(t testing.TB, ca *x509.Certificate, subject pkix.Name, names []string, ips []netip.Addr) []byte {
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: subject, DNSNames: names, NotBefore: certStart, NotAfter: certEnd}
	for _, a := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.IP(a.AsSlice()))
	}
	parent, key := tmpl, testKey(2)
	if ca != nil {
		parent, key = ca, testKey(1)
	}
	der, err := x509.CreateCertificate(nil, tmpl, parent, testKey(2).Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// tlsExchange appends a TCP connection whose client sends a ClientHello in
// one segment and whose server answers with the given segments.
func tlsExchange(c *capture, clientMAC, serverMAC net.HardwareAddr, client, server netip.AddrPort, sni string, segments ...[]byte) {
	tlsExchangeFrom(c, clientMAC, serverMAC, client, server, sni, 0, segments...)
}

// tlsExchangeFrom is tlsExchange with the server's first skip bytes lost.
func tlsExchangeFrom(c *capture, clientMAC, serverMAC net.HardwareAddr, client, server netip.AddrPort, sni string, skip uint32, segments ...[]byte) {
	t := c.t
	c.add(tcpFrame(t, clientMAC, serverMAC, client, server, "S", 1000, 0, nil))
	c.after(20 * time.Millisecond).add(tcpFrame(t, serverMAC, clientMAC, server, client, "SA", 5000, 1001, nil))
	hello := tlsRecord(clientHelloMsg(sni, []string{"h2"}, 32))
	c.after(time.Millisecond).add(tcpFrame(t, clientMAC, serverMAC, client, server, "PA", 1001, 5001, hello))
	seq, sseq := 1001+uint32(len(hello)), 5001+skip
	for _, seg := range segments {
		c.after(10 * time.Millisecond).add(tcpFrame(t, serverMAC, clientMAC, server, client, "PA", sseq, seq, seg))
		sseq += uint32(len(seg))
	}
	c.after(300 * time.Millisecond).add(tcpFrame(t, clientMAC, serverMAC, client, server, "FA", seq, sseq, nil))
	c.after(20 * time.Millisecond).add(tcpFrame(t, serverMAC, clientMAC, server, client, "FA", sseq, seq+1, nil))
}

// httpExchange appends a TCP connection whose client sends the request in
// the given segments.
func httpExchange(c *capture, clientMAC, serverMAC net.HardwareAddr, client, server netip.AddrPort, segments ...string) {
	t := c.t
	c.add(tcpFrame(t, clientMAC, serverMAC, client, server, "S", 1000, 0, nil))
	c.after(20 * time.Millisecond).add(tcpFrame(t, serverMAC, clientMAC, server, client, "SA", 5000, 1001, nil))
	seq := uint32(1001)
	for _, seg := range segments {
		c.after(time.Millisecond).add(tcpFrame(t, clientMAC, serverMAC, client, server, "PA", seq, 5001, []byte(seg)))
		seq += uint32(len(seg))
	}
	answer := []byte("HTTP/1.1 204 No Content\r\n\r\n")
	sseq := 5001 + uint32(len(answer))
	c.after(50 * time.Millisecond).add(tcpFrame(t, serverMAC, clientMAC, server, client, "PA", 5001, seq, answer))
	c.after(300 * time.Millisecond).add(tcpFrame(t, clientMAC, serverMAC, client, server, "FA", seq, sseq, nil))
	c.after(20 * time.Millisecond).add(tcpFrame(t, serverMAC, clientMAC, server, client, "FA", sseq, seq+1, nil))
}

// buildConnections is the M10 fixture: what servers and clients show in
// clear at the start of a connection.
func buildConnections(c *capture) {
	t := c.t
	ca := testCA(t)
	web := testCert(t, ca, pkix.Name{CommonName: "www.example.com", Organization: []string{"Example Org"}},
		[]string{"www.example.com", "Example.COM.", "*.cdn.example.net"}, []netip.Addr{ip("203.0.113.9")})
	selfSigned := testCert(t, nil, pkix.Name{CommonName: "Major Example Strike"}, nil, nil)
	device := testCert(t, nil, pkix.Name{CommonName: "SN-0042-7731-9917", Organization: []string{"Example Cameras"}}, []string{"cam-7731.local"}, nil)

	// 1. TLS 1.3: the ServerHello says so; the rest is encrypted.
	c.at(0)
	tlsExchange(c, macCam, macRouter, ap(ipCam, 50001), ap(ipWeb, 443), "api.example.com",
		append(record(recHandshake, serverHelloMsg(0x0303, 0x0304)), record(recApplicationData, make([]byte, 300))...))
	// 2. TLS 1.2 with a certificate chain, in two records over three
	//    segments: the version comes with the first, the certificate with
	//    the last.
	c.at(time.Second)
	flight := append(record(recHandshake, serverHelloMsg(0x0303, 0)), record(recHandshake, certificateMsg(web, ca.Raw))...)
	tlsExchange(c, macCam, macRouter, ap(ipCam, 50002), ap(ipWeb, 8443), "www.example.com", flight[:60], flight[60:400], flight[400:])
	// 3. A resumed TLS 1.2 session: no certificate.
	c.at(2 * time.Second)
	tlsExchange(c, macCam, macRouter, ap(ipCam, 50003), ap(ipWeb, 443), "www.example.com",
		append(record(recHandshake, serverHelloMsg(0x0303, 0)), record(recChangeCipherSpec, []byte{1})...))
	// 4. TLS 1.0 and a certificate that names itself as its issuer, on an
	//    odd port.
	c.at(3 * time.Second)
	tlsExchange(c, macLaptop, macRouter, ap(ipLaptop, 50004), ap(ipRemote, 8080), "",
		record(recHandshake, append(serverHelloMsg(0x0301, 0), certificateMsg(selfSigned)...)))
	// 5. A device's own certificate, to another device and from outside:
	//    the version is kept, the certificate, with its serial number, not.
	c.at(4 * time.Second)
	tlsExchange(c, macLaptop, macCam, ap(ipLaptop, 50005), ap(ipCam, 443), "",
		record(recHandshake, append(serverHelloMsg(0x0303, 0), certificateMsg(device)...)))
	c.at(5 * time.Second)
	tlsExchange(c, macRouter, macCam, ap(ipRemote, 50006), ap(ipCam, 443), "",
		record(recHandshake, append(serverHelloMsg(0x0303, 0), certificateMsg(device)...)))
	// 6. A HelloRetryRequest is a TLS 1.3 ServerHello; a refusal (an alert)
	//    says nothing; a server whose first segment was lost neither.
	c.at(6 * time.Second)
	tlsExchange(c, macCam, macRouter, ap(ipCam, 50007), ap(ipWeb, 443), "api.example.com", record(recHandshake, serverHelloMsg(0x0303, 0x0304)))
	c.at(7 * time.Second)
	tlsExchange(c, macCam, macRouter, ap(ipCam, 50008), ap(ipWeb, 443), "old.example.com", record(recAlert, []byte{2, 70}))
	c.at(8 * time.Second)
	lost := record(recHandshake, append(serverHelloMsg(0x0303, 0), certificateMsg(web)...))
	tlsExchangeFrom(c, macCam, macRouter, ap(ipCam, 50009), ap(ipWeb, 443), "www.example.com", 100, lost[100:])

	// 7. Unencrypted HTTP: the User-Agent, with the device's MAC address,
	//    serial number and IMEI taken out; the headers split over two
	//    segments; no User-Agent; a header name in lower case.
	c.at(9 * time.Second)
	httpExchange(c, macTV, macRouter, ap(ipTV, 50010), ap(ipWeb, 80),
		"GET /firmware/check?serial=ZX81-0042&owner=anna HTTP/1.1\r\nHost: update.example.com\r\nUser-Agent: ExampleTV/4.2 (Linux; 02:00:00:00:00:0e; sn 8823004411; IMEI 490154203237518) Build/Q1A.240205.004\r\n\r\n")
	c.at(10 * time.Second)
	httpExchange(c, macCam, macRouter, ap(ipCam, 50011), ap(ipRemote, 8000),
		"POST /upload HTTP/1.1\r\nHost: 198.51.100.66:8000\r\nContent-Length: 0\r\nuser-agent:  ", "Example-Camera/1.0 \r\nAccept: */*\r\n\r\n")
	c.at(11 * time.Second)
	httpExchange(c, macLaptop, macRouter, ap(ipLaptop, 50012), ap(ipWeb, 80), "GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
	c.at(12 * time.Second)
	httpExchange(c, macLaptop, macRouter, ap(ipLaptop, 50013), ap(ipWeb, 80), "GET / HTTP/2.0\r\nUser-Agent: not http/1\r\n\r\n")

	// 8. Through the router to addresses that are not on the Internet: a
	//    private one, the provider's shared space, and a private one behind
	//    NAT64. The certificates are a device's, and not kept.
	for i, dst := range []netip.Addr{ip("10.1.2.3"), ip("100.64.1.1"), ip("64:ff9b::a01:203")} {
		c.at(13*time.Second + time.Duration(i)*time.Second)
		client, mac := ipLaptop, macLaptop
		if dst.Is6() {
			client, mac = ip6Phone, macPhone
		}
		tlsExchange(c, mac, macRouter, ap(client, uint16(50014+i)), ap(dst, 443), "",
			record(recHandshake, append(serverHelloMsg(0x0303, 0), certificateMsg(device)...)))
	}
}

// endFields returns the flow_end fields of each connection, by client port.
func endFields(evs []event.Event) map[uint16]*event.FlowEndFields {
	out := map[uint16]*event.FlowEndFields{}
	for _, e := range evs {
		if f, ok := e.Fields.(*event.FlowEndFields); ok {
			out[e.SrcPort] = f
		}
	}
	return out
}

// TestConnections checks the M10 fixture: version, certificate and
// User-Agent, and what is never kept (SPEC section 6).
func TestConnections(t *testing.T) {
	c := newCapture(t)
	buildConnections(c)
	cfg := testConfig()
	staticGateway(&cfg)
	evs, s := feed(t, cfg, c)
	got := endFields(evs)
	web := &event.Certificate{Subject: "www.example.com", Names: []string{"www.example.com", "example.com", "*.cdn.example.net", "203.0.113.9"},
		Issuer: "Example Trust, Example Issuing CA 1", NotBefore: certStart, NotAfter: certEnd}
	for port, want := range map[uint16]struct {
		version event.TLSVersion
		cert    *event.Certificate
		ua      string
	}{
		50001: {version: event.TLS13},
		50002: {version: event.TLS12, cert: web},
		50003: {version: event.TLS12},
		50004: {version: event.TLS10, cert: &event.Certificate{Subject: "Major Example Strike", Issuer: "Major Example Strike", NotBefore: certStart, NotAfter: certEnd, SelfSigned: true}},
		50005: {version: event.TLS12},
		50006: {version: event.TLS12},
		50007: {version: event.TLS13},
		50008: {},
		50009: {},
		50010: {ua: "ExampleTV/4.2 (Linux; …; sn …; IMEI …) Build/Q1A.240205.004"},
		50011: {ua: "Example-Camera/1.0"},
		50012: {},
		50013: {},
		50014: {version: event.TLS12},
		50015: {version: event.TLS12},
		50016: {version: event.TLS12},
	} {
		f := got[port]
		if f == nil {
			t.Errorf("%d: no flow_end", port)
			continue
		}
		if f.TLSVersion != want.version || f.UserAgent != want.ua {
			t.Errorf("%d: version %q, user agent %q; want %q, %q", port, f.TLSVersion, f.UserAgent, want.version, want.ua)
		}
		if (f.Certificate == nil) != (want.cert == nil) || f.Certificate != nil && !sameCert(*f.Certificate, *want.cert) {
			t.Errorf("%d: certificate %+v, want %+v", port, f.Certificate, want.cert)
		}
	}
	// Nothing of the device's certificate, the request's path or its
	// identifiers reaches an event.
	all := string(encodeEvents(t, evs))
	for _, secret := range []string{"SN-0042", "7731", "ZX81", "anna", "8823004411", "490154203237518", "Linux; 02:", "firmware"} {
		if strings.Contains(all, secret) {
			t.Errorf("%q reached an event", secret)
		}
	}
	st := s.Stats()
	if st.TLSServerHellos != 10 || st.UserAgents != 2 || st.TLSIncomplete != 1 || st.CertErrors != 0 || s.openStreams() != 0 {
		t.Errorf("stats: %+v, open streams %d", st, s.openStreams())
	}
}

func sameCert(a, b event.Certificate) bool {
	return a.Subject == b.Subject && a.Issuer == b.Issuer && slices.Equal(a.Names, b.Names) &&
		a.NotBefore.Equal(b.NotBefore) && a.NotAfter.Equal(b.NotAfter) && a.SelfSigned == b.SelfSigned
}

// TestParseCertificateAgreesWithX509 compares the sensor's reader with Go's
// on certificates of several kinds.
func TestParseCertificateAgreesWithX509(t *testing.T) {
	ca := testCA(t)
	long := strings.Repeat("a", 300)
	bmp := asn1BMP("Ünïcode Örg")
	cases := map[string][]byte{
		"issued":          testCert(t, ca, pkix.Name{CommonName: "www.example.com"}, []string{"www.example.com"}, nil),
		"self-signed":     testCert(t, nil, pkix.Name{CommonName: "Example"}, nil, nil),
		"no common name":  testCert(t, ca, pkix.Name{Organization: []string{"Example Org"}}, []string{"a.example"}, nil),
		"many names":      testCert(t, ca, pkix.Name{CommonName: "x"}, []string{"a.example", "b.example", "c.example", "d.example", "e.example", "f.example", "g.example", "h.example", "i.example"}, nil),
		"addresses":       testCert(t, ca, pkix.Name{CommonName: "x"}, nil, []netip.Addr{ip("198.51.100.1"), ip("2001:db8::1")}),
		"long name":       testCert(t, ca, pkix.Name{CommonName: long}, nil, nil),
		"unicode":         testCert(t, ca, pkix.Name{CommonName: "名前.example", Organization: []string{"Ëxample"}}, nil, nil),
		"after 2049":      testCertValid(t, time.Date(2049, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)),
		"control in name": testCert(t, ca, pkix.Name{CommonName: "evil\x1b[2J\nname"}, nil, nil),
		"BMPString org":   withRawSubject(t, bmp),
		"the CA itself":   ca.Raw,
	}
	for name, der := range cases {
		want, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, ok := parseCertificate(der)
		if !ok {
			t.Errorf("%s: not read", name)
			continue
		}
		cn, org := want.Subject.CommonName, ""
		if len(want.Subject.Organization) > 0 {
			org = want.Subject.Organization[0]
		}
		subject := cn
		if subject == "" {
			subject = org
		}
		if got.Subject != cutText(escapeText([]byte(subject))) {
			t.Errorf("%s: subject %q, x509 says %q", name, got.Subject, subject)
		}
		if !got.NotBefore.Equal(want.NotBefore) || !got.NotAfter.Equal(want.NotAfter) {
			t.Errorf("%s: validity %s to %s, x509 says %s to %s", name, got.NotBefore, got.NotAfter, want.NotBefore, want.NotAfter)
		}
		if got.SelfSigned != bytes.Equal(want.RawIssuer, want.RawSubject) {
			t.Errorf("%s: self_signed %v", name, got.SelfSigned)
		}
		var names []string
		for _, n := range want.DNSNames {
			names = append(names, strings.ToLower(strings.TrimSuffix(n, ".")))
		}
		for _, a := range want.IPAddresses {
			names = append(names, a.String())
		}
		if len(names) > certMaxNames {
			names = names[:certMaxNames]
		}
		if !slices.Equal(got.Names, names) {
			t.Errorf("%s: names %q, x509 says %q", name, got.Names, names)
		}
		checkPrintable(t, "subject", got.Subject)
		checkPrintable(t, "issuer", got.Issuer)
		if len(got.Subject) > certMaxText || len(got.Issuer) > certMaxText {
			t.Errorf("%s: text not cut", name)
		}
	}
	if c, ok := parseCertificate(cases["BMPString org"]); !ok || c.Subject != "Ünïcode Örg" {
		t.Errorf("BMPString: %+v", c)
	}
	for _, bad := range [][]byte{nil, {0x30}, {0x30, 0x03, 0x30, 0x01, 0x00}, []byte("not a certificate")} {
		if _, ok := parseCertificate(bad); ok {
			t.Errorf("%x read as a certificate", bad)
		}
	}
}

func testCertValid(t testing.TB, from, to time.Time) []byte {
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "far"}, NotBefore: from, NotAfter: to}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, testKey(2).Public(), testKey(2))
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// asn1BMP encodes s as an ASN.1 BMPString.
func asn1BMP(s string) []byte {
	var b []byte
	for _, r := range s {
		b = append(b, byte(r>>8), byte(r))
	}
	return append([]byte{30, byte(len(b))}, b...)
}

// withRawSubject is a self-signed certificate whose subject's organization
// is the raw ASN.1 value v.
func withRawSubject(t testing.TB, v []byte) []byte {
	atv := append([]byte{0x06, 0x03, 0x55, 0x04, 0x0a}, v...)
	atv = append([]byte{0x30, byte(len(atv))}, atv...)
	set := append([]byte{0x31, byte(len(atv))}, atv...)
	name := append([]byte{0x30, byte(len(set))}, set...)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), RawSubject: name, NotBefore: certStart, NotAfter: certEnd}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, testKey(2).Public(), testKey(2))
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestParseServerFlight(t *testing.T) {
	cert := testCert(t, nil, pkix.Name{CommonName: "x"}, nil, nil)
	big := testCert(t, nil, pkix.Name{CommonName: "x"}, func() (n []string) {
		for i := range 600 {
			n = append(n, "name"+strings.Repeat("x", 20)+string(rune('a'+i%26))+".example")
		}
		return n
	}(), nil)
	full12 := record(recHandshake, append(serverHelloMsg(0x0303, 0), certificateMsg(cert)...))
	for name, c := range map[string]struct {
		in      []byte
		version uint16
		leaf    bool
		more    bool
		err     error
	}{
		"TLS 1.3":                   {in: record(recHandshake, serverHelloMsg(0x0303, 0x0304)), version: 0x0304},
		"TLS 1.3 draft":             {in: record(recHandshake, serverHelloMsg(0x0303, 0x7f1c)), version: 0x7f1c},
		"TLS 1.2 with a cert":       {in: full12, version: 0x0303, leaf: true},
		"TLS 1.2 cut in the cert":   {in: full12[:len(full12)-10], version: 0x0303, more: true},
		"TLS 1.2 cut in the header": {in: full12[:3], more: true},
		"TLS 1.2 cut in the hello":  {in: full12[:30], more: true},
		"resumed":                   {in: append(record(recHandshake, serverHelloMsg(0x0303, 0)), record(recChangeCipherSpec, []byte{1})...), version: 0x0303},
		"hello alone, more to come": {in: record(recHandshake, serverHelloMsg(0x0303, 0)), version: 0x0303, more: true},
		"an alert":                  {in: record(recAlert, []byte{2, 40})},
		"not TLS":                   {in: []byte("HTTP/1.1 400 Bad Request\r\n\r\n"), err: errTLSNotRecord},
		"another message first":     {in: record(recHandshake, certificateMsg(cert)), err: errTLSNotServerHello},
		"a certificate too large":   {in: records(recHandshake, append(serverHelloMsg(0x0303, 0), certificateMsg(big)...)), version: 0x0303},
		"empty":                     {more: true},
	} {
		sf, more, err := parseServerFlight(c.in)
		if sf.version != c.version || (sf.leaf != nil) != c.leaf || more != c.more || err != c.err {
			t.Errorf("%s: version %x, leaf %d bytes, more %v, err %v", name, sf.version, len(sf.leaf), more, err)
		}
		if sf.leaf != nil && !bytes.Equal(sf.leaf, cert) {
			t.Errorf("%s: wrong leaf", name)
		}
	}
	if len(big) <= tlsMaxLeaf {
		t.Fatalf("the large certificate is only %d bytes", len(big))
	}
}

func TestUserAgent(t *testing.T) {
	for in, want := range map[string]string{
		"Mozilla/5.0 (X11; Linux aarch64; rv:128.0) Gecko/20100101 Firefox/128.0": "Mozilla/5.0 (X11; Linux aarch64; rv:128.0) Gecko/20100101 Firefox/128.0",
		"Dalvik/2.1.0 (Linux; U; Android 14; SM-S921B Build/UP1A.231005.007)":     "Dalvik/2.1.0 (Linux; U; Android 14; SM-S921B Build/UP1A.231005.007)",
		"Thing/1.0 mac=AA-BB-CC-00-11-22 id=3f2504e0-4f89-11d3-9a0c-0305e82c3301": "Thing/1.0 mac=… id=…",
		"Cam/2 serial 00a1b2c3d4e5f6 imei 356938035643809 build 20231005":         "Cam/2 serial … imei … build 20231005",
		"Box/1 (deadbeef0afe)":                "Box/1 (…)",
		"Box/1 (deadbeefcafe)":                "Box/1 (deadbeefcafe)", // no digit: a word, as far as anyone can tell
		"tab\there\x00and\xff":                "tab\\x09here\\x00and\\xff",
		"Roku/DVP-14.0 (14.0.4.5193-46)":      "Roku/DVP-14.0 (14.0.4.5193-46)",
		"CFNetwork/1568.200.51 Darwin/24.1.0": "CFNetwork/1568.200.51 Darwin/24.1.0",
		"x 1234567890":                        "x …",
		"x 123456789":                         "x 123456789",
		"IMEI356938035643809 SN12345678901234 id_0123456789abcdef": "IMEI… SN… id_…",
		"tab\t356938035643809": "tab\\x09…",
	} {
		if got := cleanUserAgent([]byte(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]struct {
		ua   string
		more bool
	}{
		"GET / HTTP/1.1\r\nUser-Agent: a/1\r\n\r\n":                 {"a/1", false},
		"GET / HTTP/1.0\nuser-agent:b/2\n\n":                        {"b/2", false},
		"GET / HTTP/1.1\r\nHost: x\r\n\r\nUser-Agent: late\r\n":     {"", false},
		"GET / HTTP/1.1\r\nHost: x\r\nUser-Ag":                      {"", true},
		"GET /very/long/path":                                       {"", true},
		"GET / HTTP/2\r\nUser-Agent: x\r\n\r\n":                     {"", false},
		"GET / HTTP/1.1\r\nX-User-Agent: no\r\nUser-Agent:\r\n\r\n": {"", false},
		"GET / HTTP/1.1\r\nUser-Agent: a/1\r\nHost: x":              {"a/1", true}, // read to the end of the head
	} {
		h, _, more := httpRequest([]byte(in))
		if ua := string(h.ua); ua != want.ua || more != want.more {
			t.Errorf("%q: %q, %v", in, ua, more)
		}
	}
	// An identifier where the text is cut is found before it is cut.
	for _, id := range []string{"aa:bb:cc:dd:ee:ff", "3f2504e0-4f89-11d3-9a0c-0305e82c3301", "356938035643809"} {
		for pad := 230; pad < 260; pad++ {
			got := cleanUserAgent([]byte(strings.Repeat("a", pad) + " " + id + " tail"))
			if strings.Contains(got, id[:6]) || strings.Contains(got, `\x`) || len(got) > maxTextLen {
				t.Fatalf("pad %d: %q", pad, got)
			}
		}
	}
	// A header block past httpMaxHead is not read on.
	huge := "GET / HTTP/1.1\r\nX: " + strings.Repeat("a", httpMaxHead) + "\r\nUser-Agent: x\r\n\r\n"
	if h, _, more := httpRequest([]byte(huge)); h.ua != nil || more {
		t.Errorf("huge headers: %q, %v", h.ua, more)
	}
}

// TestStalledServersDoNotBlindTLS: servers that never finish their first
// messages fill only their own queue. A ClientHello split across segments,
// with more such servers arriving between its halves than the queues hold,
// is still read, and nothing grows past its bound (invariant I8).
func TestStalledServersDoNotBlindTLS(t *testing.T) {
	cfg := testConfig()
	staticGateway(&cfg)
	c := newCapture(t)
	hello := tlsRecord(clientHelloMsg("late.example", []string{"h2"}, 1500))
	c.at(0)
	c.add(tcpFrame(t, macLaptop, macRouter, ap(ipLaptop, 40000), ap(ipWeb, 443), "S", 1, 0, nil))
	c.after(time.Millisecond).add(tcpFrame(t, macLaptop, macRouter, ap(ipLaptop, 40000), ap(ipWeb, 443), "PA", 2, 0, hello[:700]))
	half := record(recHandshake, serverHelloMsg(0x0303, 0))
	half = half[:len(half)-5]
	for i := range maxAppStreams + 50 {
		c.at(100*time.Millisecond + time.Duration(i)*time.Millisecond)
		tlsExchange(c, macCam, macRouter, ap(ipCam, uint16(20000+i)), ap(ipWeb, 443), "x.example", half)
		c.pkts = c.pkts[:len(c.pkts)-2] // no FINs: the exchange lingers
	}
	c.at(2 * time.Second).add(tcpFrame(t, macLaptop, macRouter, ap(ipLaptop, 40000), ap(ipWeb, 443), "PA", 702, 0, hello[700:]))
	evs, s := feed(t, cfg, c)
	found := false
	for _, e := range evs {
		if f, ok := e.Fields.(*event.TLSHelloFields); ok && f.SNI == "late.example" {
			found = true
		}
	}
	if !found {
		t.Error("the split ClientHello was not read")
	}
	if s.serverQ.Len() > maxAppStreams || s.Stats().StreamsAbandoned < 50 {
		t.Errorf("server queue %d, abandoned %d", s.serverQ.Len(), s.Stats().StreamsAbandoned)
	}
}

// TestServerCannotKeepTheSensorBusy: a server that sends its handshake a
// byte per record, or repeats a segment, costs at most a bounded number of
// parses (I8).
func TestServerCannotKeepTheSensorBusy(t *testing.T) {
	cfg := testConfig()
	staticGateway(&cfg)
	// A ServerHello that says it is 200 bytes long, and never ends.
	hello := append([]byte{hsServerHello, 0, 0, 200}, bytes.Repeat([]byte{3}, 100)...)
	var tiny []byte
	for _, b := range hello {
		tiny = append(tiny, record(recHandshake, []byte{b})...)
	}
	c := newCapture(t)
	tlsExchange(c, macCam, macRouter, ap(ipCam, 50100), ap(ipWeb, 443), "x.example", tiny[:6*10])
	c.pkts = c.pkts[:len(c.pkts)-2] // no FINs
	// The same last byte again and again.
	for range 200 {
		c.after(time.Millisecond).add(tcpFrame(t, macRouter, macCam, ap(ipWeb, 443), ap(ipCam, 50100), "PA", 5001+60-1, 2000, tiny[59:60]))
	}
	_, s := feed(t, cfg, c)
	if st := s.Stats(); st.TLSIncomplete != 1 || s.openStreams() != 0 {
		t.Errorf("repeated segment: stats %+v, open streams %d", st, s.openStreams())
	}
	// Past tlsMaxRecords records, the handshake is given up.
	c = newCapture(t)
	tlsExchange(c, macCam, macRouter, ap(ipCam, 50101), ap(ipWeb, 443), "x.example", tiny[:6*40], tiny[6*40:6*80])
	_, s = feed(t, cfg, c)
	if st := s.Stats(); st.TLSServerErrors != 1 || s.openStreams() != 0 {
		t.Errorf("tiny records: stats %+v, open streams %d", st, s.openStreams())
	}
}
