package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// TestAuth is M7's auth test (SPEC section 13): no default password,
// argon2id, a server-side session in a Secure, HttpOnly, SameSite=Strict
// cookie, idle and absolute timeouts, logout, and a password change that
// signs out the other sessions.
func TestAuth(t *testing.T) {
	h := newHarness(t)
	c := h.client("192.0.2.50")

	// No user yet: nobody gets in.
	if rec := c.get("/login"); !strings.Contains(rec.Body.String(), "No user yet") {
		t.Error("the sign-in page does not say there is no user")
	}
	if rec := c.login(owner, password); rec.Code != http.StatusUnauthorized {
		t.Fatalf("sign-in with no user: %d", rec.Code)
	}
	h.addUser()

	// Signed out, pages send to the sign-in page and the API refuses.
	if rec := c.get("/alerts"); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Errorf("a page without a session: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec := c.get("/api/v1/alerts"); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "not signed in") {
		t.Errorf("the API without a session: %d %s", rec.Code, rec.Body)
	}
	if rec := c.do(http.MethodPost, "/alerts/x/state", url.Values{"state": {"muted"}}, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("a change without a session: %d", rec.Code)
	}

	// Wrong password and unknown user get the same answer.
	for _, try := range [][2]string{{owner, "wrong password!!"}, {"nobody", password}} {
		rec := c.login(try[0], try[1])
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), loginFailed) {
			t.Errorf("sign-in %q: %d", try[0], rec.Code)
		}
	}
	// The sign-in form's own token is required.
	if rec := c.do(http.MethodPost, "/login", url.Values{"user": {owner}, "password": {password}, "csrf": {"forged"}}, nil); rec.Code != http.StatusForbidden {
		t.Errorf("sign-in without the form's token: %d", rec.Code)
	}

	rec := c.login(owner, password)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("sign-in: %d %s", rec.Code, rec.Body)
	}
	var cookie *http.Cookie
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == sessionCookie {
			cookie = ck
		}
	}
	if cookie == nil || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" || cookie.Domain != "" {
		t.Fatalf("session cookie %+v", cookie)
	}
	// Only the token's hash is stored.
	if _, ok, _ := h.st.Session(context.Background(), cookie.Value); ok {
		t.Error("the session token is stored as it is")
	}
	if _, ok, _ := h.st.Session(context.Background(), tokenHash(cookie.Value)); !ok {
		t.Error("the session is not stored")
	}
	if rec := c.get("/"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Sign out "+owner) {
		t.Fatalf("the overview after sign-in: %d", rec.Code)
	}
	if u, _, _ := h.st.User(context.Background(), owner); !strings.HasPrefix(u.Hash, "$argon2id$v=19$") {
		t.Errorf("stored hash %q", u.Hash)
	}

	// Idle timeout: 30 minutes without a request.
	h.clock.Advance(31 * time.Minute)
	if rec := c.get("/"); rec.Code != http.StatusSeeOther {
		t.Errorf("after 31 idle minutes: %d", rec.Code)
	}
	if _, ok, _ := h.st.Session(context.Background(), tokenHash(cookie.Value)); ok {
		t.Error("the expired session was not deleted")
	}

	// Absolute timeout: 12 hours after sign-in, however busy. A request
	// every 20 minutes keeps the session from going idle; each touch is
	// committed before the clock moves on (the store writes it without
	// waiting), so the session lives exactly to its 12th hour.
	c.login(owner, password)
	for i := range 12 * 3 {
		h.clock.Advance(20 * time.Minute)
		if rec := c.get("/"); rec.Code != http.StatusOK {
			t.Fatalf("after %d minutes of use: %d", 20*(i+1), rec.Code)
		}
		if err := h.st.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	h.clock.Advance(time.Minute)
	if rec := c.get("/"); rec.Code != http.StatusSeeOther {
		t.Errorf("after 12 hours: %d", rec.Code)
	}

	// Logout ends the session for good.
	c.login(owner, password)
	sess := c.cookies[sessionCookie]
	if rec := c.post("/logout", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("logout: %d", rec.Code)
	}
	c.cookies[sessionCookie] = sess
	if rec := c.get("/"); rec.Code != http.StatusSeeOther {
		t.Errorf("the session works after logout: %d", rec.Code)
	}

	// A password change keeps this session and ends the others.
	other := h.client("192.0.2.51")
	other.login(owner, password)
	c.login(owner, password)
	if rec := c.post("/settings/password", url.Values{"current": {"not it at all"}, "new": {"a new password 1"}, "again": {"a new password 1"}}); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("a wrong current password: %d", rec.Code)
	}
	if rec := c.post("/settings/password", url.Values{"current": {password}, "new": {"short"}, "again": {"short"}}); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("a short password: %d", rec.Code)
	}
	if rec := c.post("/settings/password", url.Values{"current": {password}, "new": {"a new password 1"}, "again": {"a new password 1"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("password change: %d %s", rec.Code, rec.Body)
	}
	if rec := c.get("/"); rec.Code != http.StatusOK {
		t.Errorf("the changer's session ended: %d", rec.Code)
	}
	if rec := other.get("/"); rec.Code != http.StatusSeeOther {
		t.Errorf("another session survived the change: %d", rec.Code)
	}
	if rec := h.client("192.0.2.52").login(owner, "a new password 1"); rec.Code != http.StatusSeeOther {
		t.Errorf("the new password: %d", rec.Code)
	}
}

// TestCSRF is M7's CSRF test: every change needs the session's token, in
// the form or the X-CSRF-Token header, and a same-origin request; reads
// never change anything.
func TestCSRF(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	h.addAlert("A1", "c2.example")
	c := h.client("192.0.2.50")
	c.login(owner, password)
	other := h.client("192.0.2.51")
	other.login(owner, password)
	if c.csrf == "" || c.csrf == other.csrf {
		t.Fatalf("tokens %q %q", c.csrf, other.csrf)
	}
	mute := url.Values{"state": {"muted"}}
	cases := []struct {
		name string
		form url.Values
		hdr  map[string]string
		want int
	}{
		{"no token", mute, nil, http.StatusForbidden},
		{"wrong token", url.Values{"state": {"muted"}, "csrf": {"x" + c.csrf[1:]}}, nil, http.StatusForbidden},
		{"another session's token", url.Values{"state": {"muted"}, "csrf": {other.csrf}}, nil, http.StatusForbidden},
		{"cross-site, right token", url.Values{"state": {"muted"}, "csrf": {c.csrf}}, map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"other origin, right token", url.Values{"state": {"muted"}, "csrf": {c.csrf}}, map[string]string{"Origin": "https://evil.example"}, http.StatusForbidden},
	}
	for _, tc := range cases {
		if rec := c.do(http.MethodPost, "/alerts/A1/state", tc.form, tc.hdr); rec.Code != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, rec.Code, tc.want)
		}
	}
	if a, _, _ := h.st.Alert(context.Background(), "A1"); a.State != store.AlertOpen {
		t.Fatalf("a refused request changed the alert: %s", a.State)
	}
	// The header HTMX sends works; so does the form field.
	if rec := c.do(http.MethodPost, "/alerts/A1/state", mute, map[string]string{"X-CSRF-Token": c.csrf, "Sec-Fetch-Site": "same-origin"}); rec.Code != http.StatusSeeOther {
		t.Errorf("with the header: %d %s", rec.Code, rec.Body)
	}
	if rec := c.post("/alerts/A1/state", url.Values{"state": {"acknowledged"}}); rec.Code != http.StatusSeeOther {
		t.Errorf("with the form field: %d", rec.Code)
	}
	// Changes are POST only.
	for _, path := range []string{"/alerts/A1/state", "/logout", "/rules/R-0101/enabled", "/settings/password"} {
		if rec := c.get(path + "?state=closed&on=false"); rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: %d", path, rec.Code)
		}
	}
	if a, _, _ := h.st.Alert(context.Background(), "A1"); a.State != store.AlertAcknowledged {
		t.Errorf("state %s", a.State)
	}
}

// TestLoginRateLimit is M7's rate-limit test: five failures lock out the
// client and the user name for a minute, then twice as long each time,
// with no password check meanwhile; the lockout is audited.
func TestLoginRateLimit(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	c := h.client("192.0.2.60")
	for i := range 5 {
		if rec := c.login(owner, "wrong password!!"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d: %d", i+1, rec.Code)
		}
	}
	rec := c.login(owner, password)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("the right password while locked out: %d", rec.Code)
	}
	// The user name is locked from any address.
	if rec := h.client("192.0.2.61").login(owner, password); rec.Code != http.StatusTooManyRequests {
		t.Errorf("another address, same user: %d", rec.Code)
	}
	locks := 0
	for _, a := range h.audit() {
		if a.Action == store.ActionLockout {
			locks++
		}
	}
	if locks != 2 { // the address and the user name
		t.Errorf("%d lockouts audited, want 2", locks)
	}
	h.clock.Advance(61 * time.Second)
	if rec := c.login(owner, password); rec.Code != http.StatusSeeOther {
		t.Fatalf("after the lockout: %d", rec.Code)
	}
	// The same address and user name's next run of failures locks them
	// for two minutes.
	for range 5 {
		c.login(owner, "wrong password!!")
	}
	h.clock.Advance(61 * time.Second)
	if rec := c.login(owner, password); rec.Code != http.StatusTooManyRequests {
		t.Errorf("a second lockout lasted a minute only: %d", rec.Code)
	}
	h.clock.Advance(60 * time.Second)
	if rec := c.login(owner, password); rec.Code != http.StatusSeeOther {
		t.Errorf("after the second lockout: %d", rec.Code)
	}
}

func TestLimiterIsBounded(t *testing.T) {
	now := t0
	l := newLimiter(func() time.Time { return now })
	l.maxKeys = 8
	for i := range 100 {
		now = now.Add(time.Second)
		l.fail("ip:" + string(rune('a'+i%26)) + string(rune('a'+i/26)))
	}
	if len(l.keys) > 8 {
		t.Errorf("%d keys kept, want at most 8", len(l.keys))
	}
	// A locked key outlives unlocked ones when room is needed.
	for range 5 {
		l.fail("ip:locked")
	}
	for i := range 20 {
		now = now.Add(time.Second)
		l.fail("ip:x" + string(rune('a'+i)))
	}
	if l.locked("ip:locked") == 0 {
		t.Error("a locked key was evicted before unlocked ones")
	}
}

// TestRealHashParameters: the shipped argon2id setting is RFC 9106's
// second recommendation, and a hash made with it verifies.
func TestRealHashParameters(t *testing.T) {
	saved := [3]uint32{argonTime, argonMemory, uint32(argonThreads)}
	argonTime, argonMemory, argonThreads = 3, 64*1024, 4
	defer func() { argonTime, argonMemory, argonThreads = saved[0], saved[1], uint8(saved[2]) }()
	hash, err := HashPassword(context.Background(), password)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=3,p=4$") {
		t.Errorf("hash %q", hash)
	}
	if ok, err := verifyPassword(context.Background(), password, hash); !ok || err != nil {
		t.Errorf("verify: %v %v", ok, err)
	}
	if ok, _ := verifyPassword(context.Background(), password+"x", hash); ok {
		t.Error("a wrong password verified")
	}
	for _, bad := range []string{"", "$argon2i$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=99999999,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"} {
		if ok, err := verifyPassword(context.Background(), password, bad); ok || err == nil {
			t.Errorf("hash %q verified", bad)
		}
	}
}
