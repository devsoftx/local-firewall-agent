package web

// Tests for the problems an independent review of M7 found before the
// pull request (DECISIONS.md D-098).

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// A user name that cannot be a user is no limiter key, and is neither
// logged nor audited: a long one cannot grow memory or the audit log.
func TestLongUserNames(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	long := strings.Repeat("x", 3000)
	for i := range 5 {
		c := h.client("192.0.2.9" + string(rune('0'+i)))
		if rec := c.login(long, password); rec.Code != http.StatusUnauthorized {
			t.Fatalf("a long name: %d", rec.Code)
		}
	}
	h.s.lim.mu.Lock()
	for k := range h.s.lim.keys {
		if len(k) > 64 {
			t.Errorf("a limiter key of %d bytes", len(k))
		}
	}
	h.s.lim.mu.Unlock()
	for _, a := range h.audit() {
		if len(a.Target) > 64 {
			t.Errorf("an audit target of %d bytes", len(a.Target))
		}
	}
	// The client's own key still counts: five invalid names lock it out.
	c := h.client("192.0.2.99")
	for range 5 {
		c.login("Not A User", password)
	}
	if rec := c.login(owner, password); rec.Code != http.StatusTooManyRequests {
		t.Errorf("after five invalid names: %d", rec.Code)
	}
	// A sign-in form larger than a few kilobytes is refused.
	big := h.client("192.0.2.98")
	big.get("/login")
	if rec := big.post("/login", url.Values{"user": {owner}, "password": {strings.Repeat("p", 8000)}}); rec.Code == http.StatusSeeOther {
		t.Errorf("an 8 KB form signed in")
	}
}

// Concurrent sign-ins cannot get past the limit: at most freeFails
// passwords are checked for one user before the lockout.
func TestConcurrentSignIns(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for i := range 30 {
		c := h.client("192.0.2.10" + string(rune('0'+i%10)))
		c.get("/login")
		wg.Go(func() {
			rec := c.post("/login", url.Values{"user": {owner}, "password": {"wrong password!!"}})
			mu.Lock()
			codes[rec.Code]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if codes[http.StatusUnauthorized] > freeFails {
		t.Errorf("%d passwords checked for one user, want at most %d (codes %v)", codes[http.StatusUnauthorized], freeFails, codes)
	}
}

// The hash queue is bounded, and a check that never ran is not a failure.
func TestBusyHasher(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	for range cap(hashSlots) {
		hashSlots <- struct{}{}
	}
	c := h.client("192.0.2.110")
	for range freeFails + 2 {
		if rec := c.login(owner, password); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("a sign-in while the hasher is full: %d", rec.Code)
		}
	}
	for range cap(hashSlots) {
		<-hashSlots
	}
	if rec := c.login(owner, password); rec.Code != http.StatusSeeOther {
		t.Errorf("busy answers counted as failures: %d", rec.Code)
	}
	// A request that ends while waiting is not a failure either.
	hashing <- struct{}{}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	_, err := verifyPassword(ctx, password, h.s.dummy)
	cancel()
	<-hashing
	if !notChecked(err) {
		t.Errorf("a cancelled check: %v", err)
	}
}

// A new rule or an approved proposal never replaces a rule with its ID,
// and new IDs skip pending proposals'.
func TestRuleIDsAreNotReused(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	ctx := context.Background()
	prop := "id: R-1000\nname: proposed\nenabled: true\npriority: 250\nwhen:\n  event: flow_start\nverdict: escalate\nseverity: low\n"
	if err := h.st.SaveProposal(ctx, store.RuleProposal{TS: t0, JobID: "j", EventID: "e", RuleID: "R-1000", Body: prop}); err != nil {
		t.Fatal(err)
	}
	if err := h.st.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	c := h.client("192.0.2.120")
	c.login(owner, password)
	if body := c.get("/rules/new").Body.String(); !strings.Contains(body, "id: R-1001") {
		t.Errorf("the new rule's id is not past the proposal's")
	}
	mine := "id: R-1000\nname: mine\nenabled: true\npriority: 20\nwhen:\n  event: flow_start\n  dst_port: 4444\nverdict: alert\nseverity: critical\n"
	if rec := c.post("/rules/new", url.Values{"body": {mine}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("the owner's rule: %d", rec.Code)
	}
	props, _ := h.st.PendingProposals(ctx, 10)
	if rec := c.post(propPath(props[0].ID, "approve"), nil); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("approving a proposal over an existing rule: %d", rec.Code)
	}
	seed := "id: R-0101\nname: overwritten\nenabled: false\npriority: 10\nwhen:\n  event: flow_start\nverdict: alert\nseverity: low\n"
	if rec := c.post("/rules/new", url.Values{"body": {seed}}); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("a new rule over a seed rule: %d", rec.Code)
	}
	rules, _, _ := h.mgr.Rules(ctx)
	for _, r := range rules {
		if r.ID == "R-1000" && (r.Name != "mine" || r.Severity != "critical") {
			t.Errorf("R-1000 replaced: %+v", r)
		}
		if r.ID == "R-0101" && !r.Enabled {
			t.Errorf("R-0101 replaced: %+v", r)
		}
	}
}

// An alert without a destination gets no allow draft, and a draft names
// the event type.
func TestAllowDraftIsNarrow(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	h.addAlert("A1", "c2.example")
	now := h.clock.Now()
	if err := h.st.SaveAlerts(context.Background(), []store.AlertRow{{ID: "OV", Created: now, Updated: now, First: now, Last: now,
		RuleID: "lfa:overflow", Severity: "high", Source: store.SourceOverflow, Count: 3}}); err != nil {
		t.Fatal(err)
	}
	c := h.client("192.0.2.130")
	c.login(owner, password)
	body := c.get("/rules/new?from_alert=OV").Body.String()
	if strings.Contains(body, "verdict: allow") || !strings.Contains(body, "no allow rule is drafted") {
		t.Errorf("an alert without a destination got a draft")
	}
	body = c.get("/rules/new?from_alert=A1").Body.String()
	if !strings.Contains(body, "event: &#34;flow_start&#34;") || !strings.Contains(body, "verdict: allow") {
		t.Errorf("the draft does not name the event type")
	}
}

// Wrong current passwords count like failed sign-ins.
func TestPasswordChangeIsLimited(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	c := h.client("192.0.2.140")
	c.login(owner, password)
	for range freeFails {
		if rec := c.post("/settings/password", url.Values{"current": {"not the password"}, "new": {"x new password"}, "again": {"x new password"}}); rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("a wrong current password: %d", rec.Code)
		}
	}
	if rec := c.post("/settings/password", url.Values{"current": {password}, "new": {"x new password"}, "again": {"x new password"}}); rec.Code != http.StatusTooManyRequests {
		t.Errorf("after five wrong guesses: %d", rec.Code)
	}
}

// One dry run at a time.
func TestOneDryRunAtATime(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	c := h.client("192.0.2.150")
	c.login(owner, password)
	dryRunning <- struct{}{}
	rec := c.post("/dry-run", url.Values{"body": {"id: R-1000\nwhen: {event: flow_start}\nverdict: alert\nseverity: low\n"}})
	<-dryRunning
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Another dry run is under way") {
		t.Errorf("a second dry run: %d %s", rec.Code, rec.Body)
	}
}

// Unknown errors are internal, not the request's fault.
func TestErrStatus(t *testing.T) {
	if got := errStatus(errors.New("database is locked")); got != http.StatusInternalServerError {
		t.Errorf("an unknown error: %d", got)
	}
	if got := errStatus(store.ErrNoAlert); got != http.StatusNotFound {
		t.Errorf("no alert: %d", got)
	}
}

// The Host check compares addresses: port 443 may be left out, and IPv6
// written another way.
func TestHostForms(t *testing.T) {
	for _, tc := range []struct {
		bind  string
		hosts map[string]bool
	}{
		{"172.16.9.2:443", map[string]bool{"172.16.9.2": true, "172.16.9.2:443": true, "172.16.9.2:8443": false, "evil.example": false}},
		{"[FD00:0::2]:8443", map[string]bool{"[fd00::2]:8443": true, "[fd00:0:0:0:0:0:0:2]:8443": true, "[fd00::3]:8443": false, "[fd00::2]": false}},
	} {
		cfg, err := config.Parse([]byte("dashboard: {bind: \"" + tc.bind + "\"}\n"))
		if err != nil {
			t.Fatal(err)
		}
		s, err := New(Options{Config: cfg, Logger: quiet()})
		if err != nil {
			t.Fatal(err)
		}
		for host, want := range tc.hosts {
			req := httptest.NewRequest(http.MethodGet, "/static/app.css", nil)
			req.Host = host
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, req)
			if got := rec.Code != http.StatusMisdirectedRequest; got != want {
				t.Errorf("bind %s, Host %s: served %v, want %v", tc.bind, host, got, want)
			}
		}
	}
}
