package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/identity"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// pages is every page, for the checks that apply to all of them.
func pages(h *harness) []string {
	return []string{"/", "/alerts", "/alerts/A1", "/devices", "/devices/" + cam, "/rules", "/rules/R-0101", "/rules/new",
		"/rules/new?from_alert=A1", "/connectors", "/agent", "/settings", "/traffic", "/traffic?period=1h", "/devices/" + cam + "?traffic=7d&sort=last",
		"/traffic/hosts/c2.example", "/traffic/hosts/203.0.113.9?period=30d"}
}

// TestSecurityHeaders: every response carries the strict CSP and the
// other headers of SPEC section 13; pages are never cached.
func TestSecurityHeaders(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	h.addDevice(cam)
	h.addAlert("A1", "c2.example")
	c := h.client("192.0.2.80")
	c.login(owner, password)
	for _, path := range append(pages(h), "/login", "/api/v1/health", "/static/app.js") {
		rec := c.get(path)
		if rec.Code != http.StatusOK {
			t.Errorf("%s: %d", path, rec.Code)
			continue
		}
		hd := rec.Header()
		if hd.Get("Content-Security-Policy") != csp || hd.Get("X-Content-Type-Options") != "nosniff" ||
			hd.Get("X-Frame-Options") != "DENY" || hd.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s: headers %v", path, hd)
		}
		if !strings.HasPrefix(path, "/static/") && hd.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control %q", path, hd.Get("Cache-Control"))
		}
	}
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe") {
		t.Errorf("csp %q", csp)
	}
}

var (
	inlineScript = regexp.MustCompile(`(?is)<script(?:\s[^>]*)?>`)
	eventAttr    = regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
)

// TestNoInlineScript: no page has inline script or style, event-handler
// attributes, hx-on, or javascript: URLs, and HTMX is configured as SPEC
// section 13 says.
func TestNoInlineScript(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	h.addDevice(cam)
	h.addAlert("A1", "c2.example")
	c := h.client("192.0.2.81")
	c.login(owner, password)
	for _, path := range append(pages(h), "/login") {
		body := c.get(path).Body.String()
		for _, tag := range inlineScript.FindAllString(body, -1) {
			if !strings.Contains(tag, `src="/static/`) {
				t.Errorf("%s: inline script %q", path, tag)
			}
		}
		for _, bad := range []string{"style=", "<style", "hx-on", "javascript:"} {
			if strings.Contains(strings.ToLower(body), bad) {
				t.Errorf("%s: contains %q", path, bad)
			}
		}
		if m := eventAttr.FindString(body); m != "" {
			t.Errorf("%s: event attribute %q", path, m)
		}
		m := regexp.MustCompile(`<meta name="htmx-config" content='([^']+)'>`).FindStringSubmatch(body)
		var cfg map[string]any
		if m == nil || json.Unmarshal([]byte(m[1]), &cfg) != nil || cfg["includeIndicatorStyles"] != false || cfg["allowEval"] != false ||
			cfg["allowScriptTags"] != false || cfg["historyCacheSize"] != float64(0) {
			t.Errorf("%s: htmx config %v", path, m)
		}
	}
	// The vendored files stay as fetched from npm (DECISIONS.md D-090).
	for name, sum := range map[string]string{
		"htmx.min.js":       "d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717",
		"uPlot.iife.min.js": "19c8d4c6ad88929a79f4ae49d6f7161566dfd0ba3d15cc495e974f787eb78f1f",
		"uPlot.min.css":     "df630c6a8d6f8eeaff264b50f73ce5b114f646ffd9a0bb74f049b0a00135fa04",
	} {
		b, err := staticFS.ReadFile("static/vendor/" + name)
		got := sha256.Sum256(b)
		if err != nil || hex.EncodeToString(got[:]) != sum {
			t.Errorf("vendored %s changed: %v", name, err)
		}
	}
}

// TestEscaping: text from the network is escaped on every page (SPEC
// section 13: never template.HTML).
func TestEscaping(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	evil := `<script>alert(1)</script><img src=x onerror=alert(2)>`
	h.addAlert("A1", evil)
	c := h.client("192.0.2.82")
	c.login(owner, password)
	for _, path := range []string{"/alerts", "/alerts/A1", "/", "/rules/new?from_alert=A1"} {
		body := c.get(path).Body.String()
		if strings.Contains(body, "<script>alert") || strings.Contains(body, "<img src=x") {
			t.Errorf("%s: network text unescaped", path)
		}
	}
	if body := c.get("/alerts/A1").Body.String(); !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Errorf("the destination is not shown escaped")
	}
}

// TestHostCheck: only the bind address and configured names are served (DNS rebinding).
func TestHostCheck(t *testing.T) {
	h := newHarness(t)
	req, _ := http.NewRequest(http.MethodGet, "https://evil.example/login", nil)
	req.Host = "evil.example"
	rec := newRecorder()
	h.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Errorf("another host: %d", rec.Code)
	}
	if h.s.hostOK("lfa.example.com") {
		t.Error("a name is accepted without being configured")
	}
	h.s.cfg.Hosts = []string{"lfa.example.com"}
	for host, want := range map[string]bool{
		"lfa.example.com": true, "lfa.example.com:8443": true, "lfa.example.com:443": true, "LFA.Example.com.": true, bind: true,
		"evil.example": false, "x.lfa.example.com": false, "lfa.example.com.evil.example": false, "example.com": false, "": false, ":8443": false,
		"172.16.9.2": false, "172.16.9.3:8443": false, "lfa.example.com:1:2": false,
	} {
		if h.s.hostOK(host) != want {
			t.Errorf("host %q: accepted %v", host, !want)
		}
	}
}

// certFiles writes certificates for lfa.example.com to files, as an ACME
// client does.
type certFiles struct {
	t      *testing.T
	cp, kp string
}

func (f certFiles) write(at time.Time) (cert, key []byte) {
	f.t.Helper()
	cert, key, err := selfSigned(netip.MustParseAddr("172.16.9.2"), []string{"lfa.example.com"}, at)
	if err != nil {
		f.t.Fatal(err)
	}
	f.put(cert, key)
	return cert, key
}

func (f certFiles) put(cert, key []byte) {
	f.t.Helper()
	if err := errors.Join(os.WriteFile(f.cp, cert, 0o600), os.WriteFile(f.kp, key, 0o600)); err != nil {
		f.t.Fatal(err)
	}
}

func newCertFiles(t *testing.T) certFiles {
	dir := t.TempDir()
	return certFiles{t, filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")}
}

// TestCertificateRenewal: over real connections, a renewed certificate is
// served without a restart, under a name from the config.
func TestCertificateRenewal(t *testing.T) {
	f := newCertFiles(t)
	f.write(t0)
	o := newHarness(t).s.o
	cfg := *o.Config
	cfg.Dashboard.Hosts, cfg.Dashboard.TLSCert, cfg.Dashboard.TLSKey = []string{"lfa.example.com"}, f.cp, f.kp
	o.Config = &cfg
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	s.cert.every = 10 * time.Millisecond
	cert, fp, err := LoadCertificate(f.cp, f.kp, "", netip.MustParseAddr("172.16.9.2"), nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx, ln, cert, fp) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	get := func() string {
		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}
		req, _ := http.NewRequest(http.MethodGet, "https://"+ln.Addr().String()+"/login", nil)
		req.Host = "lfa.example.com"
		res, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		return fingerprint(tls.Certificate{Certificate: [][]byte{res.TLS.PeerCertificates[0].Raw}})
	}
	if get() != fp {
		t.Fatal("another certificate at the start")
	}
	f.write(t0.Add(time.Hour))
	for end := time.Now().Add(10 * time.Second); get() == fp; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the renewed certificate is not served")
		}
	}
}

// TestCertificateCheck: a pair that does not match leaves the current one in
// place, a completed chain is taken, and the coming end is logged once a day.
func TestCertificateCheck(t *testing.T) {
	f := newCertFiles(t)
	_, oldKey := f.write(t0)
	first, fp, err := LoadCertificate(f.cp, f.kp, "", netip.MustParseAddr("172.16.9.2"), nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	c := &certSource{certPath: f.cp, keyPath: f.kp, hosts: []string{"other.example.com"}, log: slog.New(slog.NewTextHandler(&log, nil))}
	c.cur.Store(&first)
	if c.check(t0); log.Len() != 0 || c.cur.Load() != &first {
		t.Errorf("an unchanged certificate: %s", &log)
	}
	cert, key := f.write(t0.Add(time.Hour))
	f.put(cert, oldKey)
	c.check(t0)
	c.check(t0)
	if fingerprint(*c.cur.Load()) != fp || strings.Count(log.String(), "not read again") != 1 {
		t.Errorf("a certificate without its key: %s", &log)
	}
	f.put(cert, key)
	if c.check(t0); fingerprint(*c.cur.Load()) == fp || !strings.Contains(log.String(), "does not name this host") {
		t.Errorf("renewed: %s", &log)
	}
	issuer, _, _ := selfSigned(netip.MustParseAddr("172.16.9.2"), nil, t0)
	f.put(append(cert, issuer...), key)
	if c.check(t0); len(c.cur.Load().Certificate) != 2 {
		t.Error("a completed chain is not served")
	}
	log.Reset()
	end := t0.Add(time.Hour + certLifetime)
	for _, at := range []time.Duration{0, time.Hour, 25 * time.Hour} {
		c.check(end.Add(-10*24*time.Hour + at))
	}
	if n := strings.Count(log.String(), "ends on"); n != 2 {
		t.Errorf("%d warnings in 25 hours: %s", n, &log)
	}
}

// TestCertificateEndWarning: the Overview and the API warn in the last sixth
// of a configured certificate's life, not before.
func TestCertificateEndWarning(t *testing.T) {
	f := newCertFiles(t)
	f.write(t0)
	h := newHarness(t)
	h.addUser()
	cert, err := tls.LoadX509KeyPair(f.cp, f.kp)
	if err != nil {
		t.Fatal(err)
	}
	h.s.cert.cur.Store(&cert)
	h.s.cert.certPath = f.cp
	sixth := certLifetime / 6
	for _, c := range []struct {
		at   time.Duration
		want string
	}{
		{0, ""}, {certLifetime - sixth - 24*time.Hour, ""}, {certLifetime - sixth + 24*time.Hour, "certificate ends on"},
		{certLifetime + time.Hour, "certificate ended on"},
	} {
		h.clock.Set(t0.Add(c.at))
		cl := h.client("192.0.2.50")
		cl.login(owner, password)
		for _, page := range []string{"/", "/api/v1/health"} {
			body := cl.get(page).Body.String()
			if c.want == "" && strings.Contains(body, "dashboard certificate") || !strings.Contains(body, c.want) {
				t.Errorf("%s after %s: want %q", page, c.at, c.want)
			}
		}
	}
	h.s.cert.certPath = ""
	if w := h.s.health().Warnings; len(w) != 0 {
		t.Errorf("a certificate LFA makes itself: %q", w)
	}
}

// TestCertificateNamesHosts: LFA's own certificate is made again for new names.
func TestCertificateNamesHosts(t *testing.T) {
	dir, a := t.TempDir(), netip.MustParseAddr("172.16.9.2")
	_, fp, err := LoadCertificate("", "", dir, a, nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	c, fp2, err := LoadCertificate("", "", dir, a, []string{"lfa.example.com"}, t0)
	if err != nil || fp2 == fp {
		t.Fatalf("not made again: %v", err)
	}
	leaf, _ := x509.ParseCertificate(c.Certificate[0])
	if leaf.VerifyHostname("lfa.example.com") != nil || leaf.VerifyHostname("172.16.9.2") != nil {
		t.Errorf("names %v %v", leaf.DNSNames, leaf.IPAddresses)
	}
}

// TestCertificate: a self-signed certificate for the bind address is made
// once, kept with a private key file, and made again for a new address.
func TestCertificate(t *testing.T) {
	dir := t.TempDir()
	a := netip.MustParseAddr("172.16.9.2")
	c1, fp1, err := LoadCertificate("", "", dir, a, nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(c1.Certificate[0])
	if leaf.VerifyHostname("172.16.9.2") != nil || leaf.NotAfter.Sub(t0) < 4*365*24*time.Hour {
		t.Errorf("certificate %v until %v", leaf.IPAddresses, leaf.NotAfter)
	}
	if st, err := os.Stat(filepath.Join(dir, "tls", keyFile)); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("key file %v %v", st, err)
	}
	if _, fp2, _ := LoadCertificate("", "", dir, a, nil, t0.Add(time.Hour)); fp2 != fp1 {
		t.Error("the certificate was made again")
	}
	if _, fp3, _ := LoadCertificate("", "", dir, netip.MustParseAddr("172.16.9.3"), nil, t0); fp3 == fp1 {
		t.Error("a new address kept the old certificate")
	}
	if _, fp4, _ := LoadCertificate("", "", dir, netip.MustParseAddr("172.16.9.3"), nil, t0.Add(5*365*24*time.Hour-29*24*time.Hour)); fp4 == fp1 {
		t.Error("a certificate near its end was kept")
	}
}

// TestPagesAndAPI: every page renders, and the API answers in JSON.
func TestPagesAndAPI(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	h.addDevice(cam)
	h.addAlert("A1", "c2.example")
	c := h.client("192.0.2.83")
	c.login(owner, password)
	for _, path := range pages(h) {
		if rec := c.get(path); rec.Code != http.StatusOK {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
		}
	}
	if rec := c.get("/alerts/nope"); rec.Code != http.StatusNotFound {
		t.Errorf("an unknown alert: %d", rec.Code)
	}
	if body := c.get("/rules/new?from_alert=A1").Body.String(); !strings.Contains(body, "verdict: allow") || !strings.Contains(body, "fields.dst_name: &#34;c2.example&#34;") {
		t.Errorf("the allow rule a false positive offers: %s", body)
	}
	for _, api := range []string{"alerts", "devices", "rules", "connectors", "metrics?hours=24", "health", "traffic", "traffic/series?period=1h",
		"traffic/devices/" + cam, "traffic/devices/" + cam + "/series?period=30d", "traffic/hosts/c2.example"} {
		rec := c.get("/api/v1/" + api)
		var v map[string]any
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" || json.Unmarshal(rec.Body.Bytes(), &v) != nil {
			t.Errorf("api %s: %d %s", api, rec.Code, rec.Body)
		}
	}
	var al struct {
		Alerts []map[string]any `json:"alerts"`
	}
	_ = json.Unmarshal(c.get("/api/v1/alerts").Body.Bytes(), &al)
	if len(al.Alerts) != 1 || al.Alerts[0]["id"] != "A1" || al.Alerts[0]["event"] == nil {
		t.Errorf("api alerts %v", al)
	}
}

// TestDryRunPage: a rule's effect on stored events, as the page shows
// it.
func TestDryRunPage(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	h.addAlert("A1", "c2.example") // a stored flow_start to port 23
	c := h.client("192.0.2.84")
	c.login(owner, password)
	body := "id: R-1000\nname: telnet\nenabled: true\npriority: 5\nwhen:\n  event: flow_start\n  dst_port: 23\nverdict: alert\nseverity: critical\n"
	rec := c.do(http.MethodPost, "/dry-run", url.Values{"body": {body}, "hours": {"24"}, "csrf": {c.csrf}}, map[string]string{"HX-Request": "true"})
	out := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(out, "1 stored events") || !strings.Contains(out, "R-1000") || strings.Contains(out, "<html") {
		t.Errorf("dry run: %d %s", rec.Code, out)
	}
	// Problems come back as content: HTMX does not swap error answers in.
	rec = c.do(http.MethodPost, "/dry-run", url.Values{"body": {"id: broken\nwhen: ["}, "csrf": {c.csrf}}, map[string]string{"HX-Request": "true"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `class="error"`) {
		t.Errorf("a broken rule: %d %s", rec.Code, rec.Body)
	}
	if n := len(h.audit()); n == 0 {
		t.Fatal("no audit at all")
	}
	if a := h.audit()[0]; a.Action != store.ActionLogin {
		t.Errorf("the dry run wrote %+v", a)
	}
}

// TestRandomMACOnPages: a device that made up its MAC address has no vendor,
// and the pages say why; they say nothing of the kind about one that did not.
func TestRandomMACOnPages(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	c := h.client("192.0.2.84")
	c.login(owner, password)
	const real = "00:00:5e:00:53:01" // documentation range (RFC 7042)
	h.addDevice(real)
	if body := c.get("/devices").Body.String(); !strings.Contains(body, real) || strings.Contains(body, ">random MAC<") {
		t.Error("a device with a real MAC address is listed as having a random one, or not at all")
	}
	if body := c.get("/devices/" + real).Body.String(); strings.Contains(body, "made up this MAC") {
		t.Error("its page says it made up its MAC address")
	}
	h.addDevice(cam)
	if body := c.get("/devices").Body.String(); strings.Count(body, ">random MAC<") != 1 {
		t.Error("a random MAC address is not marked in the list")
	}
	if body := c.get("/devices/" + cam).Body.String(); !strings.Contains(body, "made up this MAC") {
		t.Error("nor on its page")
	}
}

// TestDetectedOnPages: what a device says about itself is shown with its
// source and as the device's claim, escaped, and in the API; the owner's
// values come first (SPEC sections 7 and 13, M9).
func TestDetectedOnPages(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	h.addDevice(cam)
	h.invIn <- event.Event{TS: h.clock.Now(), Type: event.DeviceSeen, Direction: event.Unknown, DeviceMAC: cam,
		Fields: &event.DeviceSeenFields{Source: event.SourceMDNS, Details: event.DeviceDetails{Announced: []event.Announcement{{
			Service: "_airplay._tcp", FriendlyName: "<b>Den</b>", TXT: map[string]string{"manufacturer": "<script>alert(1)</script>", "model": "EX-100", "fv": "4.1"},
		}}}}}
	c := h.client("192.0.2.84")
	c.login(owner, password)
	set := func(label, model string) {
		t.Helper()
		// An edit writes the device at once, with what it announced.
		if rec := c.post("/devices/"+cam, url.Values{"label": {label}, "model": {model}}); rec.Code != http.StatusSeeOther {
			t.Fatalf("edit: %d %s", rec.Code, rec.Body)
		}
		if err := h.st.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	has := func(path string, want ...string) {
		t.Helper()
		var body string
		for range 200 { // the inventory's write is asynchronous
			body = c.get(path).Body.String()
			ok := true
			for _, w := range want {
				ok = ok && strings.Contains(body, w)
			}
			if ok {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		for _, w := range want {
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %q", path, w)
			}
		}
		if strings.Contains(body, "<script>alert") || strings.Contains(body, "<b>Den") {
			t.Errorf("%s: announced text unescaped", path)
		}
	}
	set("", "x")
	set("", "")
	has("/devices", "EX-100", "&lt;b&gt;Den&lt;/b&gt;", "&lt;script&gt;", "says about itself")
	has("/devices/"+cam, "EX-100", "4.1", "mdns _airplay._tcp", "not verified")
	set("Den TV", "Own-1")
	has("/devices", "Den TV", "Own-1")
	if body := c.get("/devices").Body.String(); strings.Contains(body, "EX-100") {
		t.Error("the announced model is listed beside the owner's")
	}
	has("/devices/"+cam, "Own-1", "EX-100", "set by you")
	var api struct {
		Devices []struct {
			Model    string            `json:"model"`
			Detected identity.Identity `json:"detected"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(c.get("/api/v1/devices").Body.Bytes(), &api); err != nil || len(api.Devices) != 1 {
		t.Fatalf("api: %v, %+v", err, api)
	}
	if d := api.Devices[0]; d.Model != "Own-1" || d.Detected.Model != (identity.Value{Value: "EX-100", Source: "mdns _airplay._tcp"}) {
		t.Errorf("api device %+v", d)
	}
}
