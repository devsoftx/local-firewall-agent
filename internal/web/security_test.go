package web

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// pages is every page, for the checks that apply to all of them.
func pages(h *harness) []string {
	return []string{"/", "/alerts", "/alerts/A1", "/devices", "/devices/" + cam, "/rules", "/rules/R-0101", "/rules/new",
		"/rules/new?from_alert=A1", "/connectors", "/agent", "/settings"}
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

// TestHostCheck: only the bind address is served (DNS rebinding).
func TestHostCheck(t *testing.T) {
	h := newHarness(t)
	req, _ := http.NewRequest(http.MethodGet, "https://evil.example/login", nil)
	req.Host = "evil.example"
	rec := newRecorder()
	h.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Errorf("another host: %d", rec.Code)
	}
}

// TestCertificate: a self-signed certificate for the bind address is made
// once, kept with a private key file, and made again for a new address.
func TestCertificate(t *testing.T) {
	dir := t.TempDir()
	a := netip.MustParseAddr("172.16.9.2")
	c1, fp1, err := LoadCertificate("", "", dir, a, t0)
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
	if _, fp2, _ := LoadCertificate("", "", dir, a, t0.Add(time.Hour)); fp2 != fp1 {
		t.Error("the certificate was made again")
	}
	if _, fp3, _ := LoadCertificate("", "", dir, netip.MustParseAddr("172.16.9.3"), t0); fp3 == fp1 {
		t.Error("a new address kept the old certificate")
	}
	if _, fp4, _ := LoadCertificate("", "", dir, netip.MustParseAddr("172.16.9.3"), t0.Add(5*365*24*time.Hour-29*24*time.Hour)); fp4 == fp1 {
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
	for _, api := range []string{"alerts", "devices", "rules", "connectors", "metrics?hours=24", "health"} {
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
