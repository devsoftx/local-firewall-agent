package alert

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/textproto"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/intel"
)

// testCertificate makes a CA and a server certificate for names.
func testCertificate(t *testing.T, names ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "LFA test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if a, err := netip.ParseAddr(n); err == nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, a.AsSlice())
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// fakeNet resolves names to the addresses a test sets and sends every
// connection the dialer allows to one local server.
type fakeNet struct {
	mu      sync.Mutex
	resolve map[string][]netip.Addr
	dialed  []string
	to      string // the local server's address
}

func (n *fakeNet) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if a, ok := n.resolve[strings.TrimSuffix(host, ".")]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (n *fakeNet) connect(ctx context.Context, _, addr string) (net.Conn, error) {
	n.mu.Lock()
	n.dialed = append(n.dialed, addr)
	to := n.to
	n.mu.Unlock()
	var d net.Dialer
	return d.DialContext(ctx, "tcp", to)
}

func (n *fakeNet) dials() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.dialed...)
}

// home is the home's public IPv6 prefix in these tests: internal, though
// public (SPEC section 6).
var home = netip.MustParsePrefix("2001:db8:1::/48")

type staticInternal []netip.Prefix

func (s staticInternal) Contains(a netip.Addr) bool {
	for _, p := range s {
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

func newDialer(t *testing.T, n *fakeNet, roots *x509.CertPool, hosts ...intel.Host) *intel.Dialer {
	t.Helper()
	d, err := intel.NewDialer(intel.DialerConfig{
		Hosts: hosts, Internal: staticInternal{home}, Resolver: n, Connect: n.connect, RootCAs: roots,
		Synced: func() (bool, error) { return true, nil }, Logger: discard(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// smtpServer is a minimal SMTP server: implicit TLS or STARTTLS (offered
// or not), AUTH PLAIN, one message per session.
type smtpServer struct {
	t        *testing.T
	ln       net.Listener
	tlsConf  *tls.Config
	implicit bool
	starttls bool // offer STARTTLS

	mu       sync.Mutex
	sessions []*smtpSession
}

type smtpSession struct {
	commands []string // verbs, in order
	authTLS  bool     // AUTH came over TLS
	auth     string   // the decoded AUTH PLAIN response
	from     string
	to       []string
	data     string
}

func newSMTPServer(t *testing.T, cert tls.Certificate, implicit, starttls bool) *smtpServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &smtpServer{t: t, ln: ln, tlsConf: &tls.Config{Certificates: []tls.Certificate{cert}}, implicit: implicit, starttls: starttls}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *smtpServer) serve(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	sess := &smtpSession{}
	s.mu.Lock()
	s.sessions = append(s.sessions, sess)
	s.mu.Unlock()
	on := s.implicit
	if on {
		tc := tls.Server(conn, s.tlsConf)
		if tc.Handshake() != nil {
			return
		}
		conn = tc
	}
	tp := textproto.NewConn(conn)
	_ = tp.PrintfLine("220 test ESMTP")
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		verb = strings.ToUpper(verb)
		s.mu.Lock()
		sess.commands = append(sess.commands, verb)
		s.mu.Unlock()
		switch verb {
		case "EHLO", "HELO":
			lines := []string{"250-test"}
			if s.starttls && !on {
				lines = append(lines, "250-STARTTLS")
			}
			lines = append(lines, "250 AUTH PLAIN")
			for _, l := range lines {
				_ = tp.PrintfLine("%s", l)
			}
		case "STARTTLS":
			_ = tp.PrintfLine("220 go ahead")
			tc := tls.Server(conn, s.tlsConf)
			if tc.Handshake() != nil {
				return
			}
			conn, on = tc, true
			tp = textproto.NewConn(conn)
		case "AUTH":
			_, b64, _ := strings.Cut(arg, " ")
			raw, _ := base64.StdEncoding.DecodeString(b64)
			s.mu.Lock()
			sess.auth, sess.authTLS = string(raw), on
			s.mu.Unlock()
			_ = tp.PrintfLine("235 ok")
		case "MAIL":
			s.mu.Lock()
			sess.from = arg
			s.mu.Unlock()
			_ = tp.PrintfLine("250 ok")
		case "RCPT":
			s.mu.Lock()
			sess.to = append(sess.to, arg)
			s.mu.Unlock()
			_ = tp.PrintfLine("250 ok")
		case "DATA":
			_ = tp.PrintfLine("354 go ahead")
			b, err := tp.ReadDotBytes()
			if err != nil {
				return
			}
			s.mu.Lock()
			sess.data = string(b)
			s.mu.Unlock()
			_ = tp.PrintfLine("250 queued")
		case "QUIT":
			_ = tp.PrintfLine("221 bye")
			return
		default:
			_ = tp.PrintfLine("502 not implemented")
		}
	}
}

func (s *smtpServer) all() []smtpSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]smtpSession, len(s.sessions))
	for i, p := range s.sessions {
		out[i] = *p
	}
	return out
}

const smtpPassword = "s3cret-smtp-pass"

func testNotification() Notification {
	c := candidate(cam, "R-0010", "203.0.113.9", 1, Critical)
	ev := c.Event
	return Notification{Kind: KindAlert, Sent: t0, Alerts: []Alert{{
		ID: "A0001", Created: t0, Updated: t0, First: t0, Last: t0, Severity: Critical, State: Open, Source: FromTier1,
		Count: 1, Rule: "R-0010", RuleName: "Known C2 address", Device: cam, Destination: "203.0.113.9", Event: &ev,
	}}}
}

// TestInvariant_I4_Notifiers extends I4 to the notifiers, SMTP included
// (SPEC section 16): they connect only through the allowlisted dialer, to
// their own host, over TLS, and to a LAN address only when marked lan.
func TestInvariant_I4_Notifiers(t *testing.T) {
	cert, roots := testCertificate(t, "mail.example.com", "hooks.example.com", "evil.example", "192.168.1.25")
	ctx := context.Background()

	smtpCase := func(t *testing.T, implicit, offer bool, cfg SMTPConfig, resolve map[string][]netip.Addr, hosts ...intel.Host) (*smtpServer, *fakeNet, error) {
		t.Helper()
		srv := newSMTPServer(t, cert, implicit, offer)
		n := &fakeNet{resolve: resolve, to: srv.ln.Addr().String()}
		cfg.Dialer = newDialer(t, n, roots, hosts...)
		if cfg.Name == "" {
			cfg.Name = "email"
		}
		if cfg.Port == 0 {
			cfg.Port = 465
		}
		cfg.From, cfg.To, cfg.Username, cfg.Password, cfg.Timeout = "lfa@example.com", []string{"owner@example.com"}, "lfa", smtpPassword, 5*time.Second
		m, err := NewSMTP(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return srv, n, m.Notify(ctx, testNotification())
	}
	public := map[string][]netip.Addr{"mail.example.com": {netip.MustParseAddr("192.0.2.25")}}
	mailHost := intel.Host{Name: "mail.example.com"}

	t.Run("smtp implicit TLS", func(t *testing.T) {
		srv, n, err := smtpCase(t, true, false, SMTPConfig{Host: "mail.example.com"}, public, mailHost)
		if err != nil {
			t.Fatal(err)
		}
		s := srv.all()
		if len(s) != 1 || !s[0].authTLS || s[0].auth != "\x00lfa\x00"+smtpPassword || s[0].from != "FROM:<lfa@example.com>" ||
			len(s[0].to) != 1 || !strings.Contains(s[0].data, "Subject: [LFA] critical: Known C2 address (R-0010)") {
			t.Errorf("session %+v", s)
		}
		if d := n.dials(); len(d) != 1 || d[0] != "192.0.2.25:465" {
			t.Errorf("dialed %v", d)
		}
	})
	t.Run("smtp STARTTLS", func(t *testing.T) {
		srv, _, err := smtpCase(t, false, true, SMTPConfig{Host: "mail.example.com", Port: 587, StartTLS: true}, public, mailHost)
		if err != nil {
			t.Fatal(err)
		}
		s := srv.all()
		if len(s) != 1 || !s[0].authTLS || s[0].data == "" || s[0].commands[1] != "STARTTLS" {
			t.Errorf("session %+v", s)
		}
	})
	t.Run("smtp without STARTTLS is refused", func(t *testing.T) {
		srv, _, err := smtpCase(t, false, false, SMTPConfig{Host: "mail.example.com", Port: 587, StartTLS: true}, public, mailHost)
		if err == nil || !IsPermanent(err) || !strings.Contains(err.Error(), "STARTTLS") || strings.Contains(err.Error(), smtpPassword) {
			t.Fatalf("err %v", err)
		}
		for _, s := range srv.all() {
			if s.auth != "" || s.from != "" || s.data != "" {
				t.Errorf("sent over plain text: %+v", s)
			}
		}
	})
	t.Run("smtp host not in the allowlist", func(t *testing.T) {
		_, n, err := smtpCase(t, true, false, SMTPConfig{Host: "mail.example.com"}, public, intel.Host{Name: "other.example.com"})
		if !errors.Is(err, intel.ErrHostNotAllowed) || !IsPermanent(err) || len(n.dials()) != 0 {
			t.Errorf("err %v, dialed %v", err, n.dials())
		}
	})
	for _, tc := range []struct{ name, addr string }{
		{"private", "192.168.1.25"}, {"loopback", "127.0.0.1"}, {"link-local", "169.254.1.1"},
		{"home prefix", "2001:db8:1::25"}, {"mapped private", "::ffff:172.16.9.25"},
	} {
		t.Run("smtp to a "+tc.name+" address", func(t *testing.T) {
			res := map[string][]netip.Addr{"mail.example.com": {netip.MustParseAddr(tc.addr)}}
			_, n, err := smtpCase(t, true, false, SMTPConfig{Host: "mail.example.com"}, res, mailHost)
			if !errors.Is(err, intel.ErrAddressForbidden) || len(n.dials()) != 0 {
				t.Errorf("err %v, dialed %v", err, n.dials())
			}
		})
	}
	t.Run("smtp lan relay", func(t *testing.T) {
		srv, n, err := smtpCase(t, true, false, SMTPConfig{Host: "192.168.1.25", LAN: true}, nil, intel.Host{Name: "192.168.1.25", LAN: true})
		if err != nil {
			t.Fatal(err)
		}
		if s := srv.all(); len(s) != 1 || !s[0].authTLS || s[0].data == "" {
			t.Errorf("session %+v", s)
		}
		if d := n.dials(); len(d) != 1 || d[0] != "192.168.1.25:465" {
			t.Errorf("dialed %v", d)
		}
	})
	t.Run("smtp lan notifier, host not lan in the allowlist", func(t *testing.T) {
		_, n, err := smtpCase(t, true, false, SMTPConfig{Host: "192.168.1.25", LAN: true}, nil, intel.Host{Name: "192.168.1.25"})
		if !errors.Is(err, intel.ErrAddressForbidden) || len(n.dials()) != 0 {
			t.Errorf("err %v, dialed %v", err, n.dials())
		}
	})
	t.Run("smtp certificate for another name", func(t *testing.T) {
		other, _ := testCertificate(t, "other.example")
		srv := newSMTPServer(t, other, true, false)
		n := &fakeNet{resolve: public, to: srv.ln.Addr().String()}
		m, _ := NewSMTP(SMTPConfig{Name: "email", Host: "mail.example.com", Port: 465, From: "lfa@example.com", To: []string{"owner@example.com"},
			Username: "lfa", Password: smtpPassword, Dialer: newDialer(t, n, roots, mailHost)})
		err := m.Notify(ctx, testNotification())
		var cv *tls.CertificateVerificationError
		if !errors.As(err, &cv) && !strings.Contains(err.Error(), "certificate") {
			t.Fatalf("err %v", err)
		}
		for _, s := range srv.all() {
			if s.auth != "" || len(s.commands) != 0 {
				t.Errorf("sent to an unverified server: %+v", s)
			}
		}
	})

	// Webhooks.
	type hit struct {
		host, path, token string
		body              []byte
	}
	var mu sync.Mutex
	var hits []hit
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		hits = append(hits, hit{r.Host, r.URL.Path, r.Header.Get("Authorization"), b})
		mu.Unlock()
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	tlsSrv := httptest.NewUnstartedServer(handler)
	tlsSrv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	tlsSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
	tlsSrv.StartTLS()
	t.Cleanup(tlsSrv.Close)
	plainSrv := httptest.NewServer(handler)
	t.Cleanup(plainSrv.Close)
	reset := func() []hit {
		mu.Lock()
		defer mu.Unlock()
		h := hits
		hits = nil
		return h
	}
	webhook := func(t *testing.T, url string, lan bool, to string, resolve map[string][]netip.Addr, hosts ...intel.Host) (*fakeNet, error) {
		t.Helper()
		reset()
		n := &fakeNet{resolve: resolve, to: to}
		w, err := NewWebhook(WebhookConfig{Name: "hook", URL: url, LAN: lan, Header: "Authorization", Secret: "Bearer tok-123",
			Timeout: 5 * time.Second, Dialer: newDialer(t, n, roots, hosts...)})
		if err != nil {
			t.Fatal(err)
		}
		return n, w.Notify(ctx, testNotification())
	}
	hooks := map[string][]netip.Addr{"hooks.example.com": {netip.MustParseAddr("192.0.2.80")}, "evil.example": {netip.MustParseAddr("192.0.2.66")}}
	hookHost := intel.Host{Name: "hooks.example.com"}
	tlsAddr := tlsSrv.Listener.Addr().String()

	t.Run("webhook https", func(t *testing.T) {
		_, err := webhook(t, "https://hooks.example.com/lfa/path-token-789", false, tlsAddr, hooks, hookHost)
		if err != nil {
			t.Fatal(err)
		}
		h := reset()
		var p WebhookPayload
		if len(h) != 1 || h[0].token != "Bearer tok-123" || json.Unmarshal(h[0].body, &p) != nil || p.Source != "lfa" ||
			p.Kind != KindAlert || len(p.Alerts) != 1 || p.Alerts[0].Rule != "R-0010" || p.Alerts[0].Event == nil {
			t.Errorf("hits %+v, payload %+v", h, p)
		}
	})
	for _, tc := range []struct {
		name, url string
		want      error
	}{
		{"plain http", "http://hooks.example.com/lfa/path-token-789", intel.ErrPlainHTTP},
		{"another port", "https://hooks.example.com:8443/lfa/path-token-789", nil},
	} {
		t.Run("webhook "+tc.name+" without lan", func(t *testing.T) {
			n, err := webhook(t, tc.url, false, tlsAddr, hooks, hookHost)
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) || len(n.dials()) != 0 || len(reset()) != 0 {
				t.Errorf("err %v, dialed %v", err, n.dials())
			}
			if strings.Contains(err.Error(), "path-token-789") || strings.Contains(err.Error(), "tok-123") {
				t.Errorf("the error shows a secret: %v", err)
			}
		})
	}
	t.Run("webhook to a private address without lan", func(t *testing.T) {
		res := map[string][]netip.Addr{"hooks.example.com": {netip.MustParseAddr("172.16.9.80")}}
		n, err := webhook(t, "https://hooks.example.com/lfa", false, tlsAddr, res, hookHost)
		if !errors.Is(err, intel.ErrAddressForbidden) || len(n.dials()) != 0 {
			t.Errorf("err %v, dialed %v", err, n.dials())
		}
	})
	t.Run("webhook lan over plain http", func(t *testing.T) {
		n, err := webhook(t, "http://192.168.1.10:8123/api/webhook/ha-id", true, plainSrv.Listener.Addr().String(), nil,
			intel.Host{Name: "192.168.1.10", LAN: true})
		if err != nil {
			t.Fatal(err)
		}
		if h := reset(); len(h) != 1 || h[0].path != "/api/webhook/ha-id" {
			t.Errorf("hits %+v", h)
		}
		if d := n.dials(); len(d) != 1 || d[0] != "192.168.1.10:8123" {
			t.Errorf("dialed %v", d)
		}
	})
	t.Run("webhook lan over plain http to a public address", func(t *testing.T) {
		res := map[string][]netip.Addr{"ha.example.com": {netip.MustParseAddr("192.0.2.80")}}
		n, err := webhook(t, "http://ha.example.com:8123/api/webhook/ha-id", true, plainSrv.Listener.Addr().String(), res,
			intel.Host{Name: "ha.example.com", LAN: true})
		if !errors.Is(err, intel.ErrPlainHTTP) || !IsPermanent(err) || len(n.dials()) != 0 || len(reset()) != 0 {
			t.Errorf("err %v, dialed %v", err, n.dials())
		}
	})
	t.Run("webhook lan over https to a public address", func(t *testing.T) {
		_, err := webhook(t, "https://hooks.example.com/lfa", true, tlsAddr, hooks, intel.Host{Name: "hooks.example.com", LAN: true})
		if err != nil || len(reset()) != 1 {
			t.Errorf("err %v", err)
		}
	})
	t.Run("webhook redirect to another host", func(t *testing.T) {
		hosts := []intel.Host{hookHost, {Name: "evil.example"}} // evil.example is allowlisted for something else
		n, err := webhook(t, "https://hooks.example.com/redirect", false, tlsAddr, hooks, hosts...)
		if err == nil || !errors.Is(err, intel.ErrHostNotAllowed) {
			t.Errorf("err %v", err)
		}
		for _, h := range reset() {
			if h.host == "evil.example" {
				t.Error("the redirect was followed")
			}
		}
		if d := n.dials(); len(d) != 1 {
			t.Errorf("dialed %v", d)
		}
	})
}

// TestEmailHeaders: nothing an alert carries can add or break a header.
func TestEmailHeaders(t *testing.T) {
	n := testNotification()
	a := &n.Alerts[0]
	a.Destination = "x.example\r\nBcc: victim@example.com"
	a.RuleName = "Bad\nX-Injected: yes"
	a.Agent = &AgentVerdict{Verdict: "malicious", Summary: "line1\r\n\r\nSubject: fake", Evidence: []string{"\u202eevil"}}
	a.Source = FromAgent
	msg := composeEmail("lfa@example.com", []string{"owner@example.com"}, n)
	m, err := readMessage(msg)
	if err != nil {
		t.Fatal(err)
	}
	for k := range m.header {
		switch k {
		case "From", "To", "Subject", "Date", "Mime-Version", "Content-Type", "Content-Transfer-Encoding", "X-Lfa-Kind":
		default:
			t.Errorf("unexpected header %q", k)
		}
	}
	if s := m.subject; strings.ContainsAny(s, "\r\n") || !strings.Contains(s, "Bad X-Injected: yes") {
		t.Errorf("subject %q", s)
	}
	if strings.Contains(m.body, "\u202e") || strings.Contains(m.body, "\nSubject: fake") {
		t.Errorf("body %q", m.body)
	}
}

// TestWebhookDoesNotRetryRefusals: a 4xx other than 408, 425 and 429 is
// permanent; 5xx and 429 are retried.
func TestWebhookStatus(t *testing.T) {
	cert, roots := testCertificate(t, "hooks.example.com")
	var status atomic.Int32 // read by the server's goroutine
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(int(status.Load())) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	n := &fakeNet{resolve: map[string][]netip.Addr{"hooks.example.com": {netip.MustParseAddr("192.0.2.80")}}, to: srv.Listener.Addr().String()}
	w, _ := NewWebhook(WebhookConfig{Name: "hook", URL: "https://hooks.example.com/x", Timeout: 5 * time.Second, Dialer: newDialer(t, n, roots, intel.Host{Name: "hooks.example.com"})})
	for _, tc := range []struct {
		code      int
		ok, retry bool
	}{{200, true, false}, {204, true, false}, {400, false, false}, {403, false, false}, {404, false, false},
		{408, false, true}, {429, false, true}, {500, false, true}, {503, false, true}} {
		status.Store(int32(tc.code))
		err := w.Notify(context.Background(), testNotification())
		if (err == nil) != tc.ok || err != nil && IsPermanent(err) == tc.retry {
			t.Errorf("HTTP %d: err %v (permanent %v)", tc.code, err, IsPermanent(err))
		}
	}
}

// message is a parsed email, for the tests.
type message struct {
	header  textproto.MIMEHeader
	subject string
	body    string
}

func readMessage(raw []byte) (message, error) {
	r := textproto.NewReader(bufio.NewReader(strings.NewReader(string(raw))))
	h, err := r.ReadMIMEHeader()
	if err != nil {
		return message{}, err
	}
	subj, err := decodeHeader(h.Get("Subject"))
	if err != nil {
		return message{}, err
	}
	body, err := decodeQP(r)
	return message{header: h, subject: subj, body: body}, err
}
