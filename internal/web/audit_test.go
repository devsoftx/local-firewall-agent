package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/rules"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// TestEveryChangeIsAudited is M7's audit test (SPEC section 13): each
// state-changing request writes its audit entry, under the signed-in
// user. Every POST route must have a case here, so a new one cannot
// skip its audit entry unnoticed.
func TestEveryChangeIsAudited(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	h.addDevice(cam)
	h.addAlert("A1", "c2.example")
	h.addAlert("A2", "other.example")
	ctx := context.Background()
	if err := h.st.SaveProposal(ctx, store.RuleProposal{TS: t0, JobID: "j1", EventID: "e1", RuleID: "R-1500",
		Body: "id: R-1500\nname: proposed\nenabled: true\npriority: 60\nwhen:\n  event: flow_start\n  dst_port: 4444\nverdict: alert\nseverity: high\n"}); err != nil {
		t.Fatal(err)
	}
	if err := h.st.SaveProposal(ctx, store.RuleProposal{TS: t0, JobID: "j2", EventID: "e2", RuleID: "R-1501",
		Body: "id: R-1501\nname: proposed\nenabled: true\npriority: 61\nwhen:\n  event: flow_start\n  dst_port: 5555\nverdict: alert\nseverity: high\n"}); err != nil {
		t.Fatal(err)
	}
	if err := h.st.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	props, _ := h.st.Proposals(ctx)
	c := h.client("192.0.2.70")

	newRule := "id: R-1000\nname: owner rule\nenabled: true\npriority: 70\nwhen:\n  event: flow_start\n  dst_port: 6667\nverdict: alert\nseverity: medium\n"
	editRule := strings.Replace(newRule, "dst_port: 6667", "dst_port: 6668", 1)
	cases := []struct {
		pattern string
		do      func() *httpResult
		want    []string // audit actions the request adds, newest last; nil: none
		target  string
	}{
		{"/login", func() *httpResult { return res(c.login(owner, password)) }, []string{store.ActionLogin}, owner},
		{"/alerts/{id}/state", func() *httpResult { return res(c.post("/alerts/A1/state", url.Values{"state": {"muted"}})) }, []string{store.ActionAlertState}, "A1"},
		{"/alerts/{id}/false-positive", func() *httpResult { return res(c.post("/alerts/A2/false-positive", nil)) }, []string{store.ActionAlertFeedback}, "A2"},
		{"/alerts/{id}/baseline", func() *httpResult { return res(c.post("/alerts/A1/baseline", nil)) }, []string{actionBaseline}, cam},
		{"/devices/{mac}", func() *httpResult {
			return res(c.post("/devices/"+cam, url.Values{"label": {"Kitchen camera"}, "model": {"C200"}, "class": {"iot"}}))
		}, []string{actionDevice}, cam},
		{"/rules/new", func() *httpResult { return res(c.post("/rules/new", url.Values{"body": {newRule}})) }, []string{rules.ActionAdded}, "R-1000"},
		{"/rules/{id}", func() *httpResult { return res(c.post("/rules/R-1000", url.Values{"body": {editRule}})) }, []string{rules.ActionUpdated}, "R-1000"},
		{"/rules/{id}/enabled", func() *httpResult { return res(c.post("/rules/R-0101/enabled", url.Values{"on": {"false"}})) }, []string{rules.ActionUpdated}, "R-0101"},
		{"/rules/{id}/accept-seed", func() *httpResult { return res(c.post("/rules/R-0101/accept-seed", nil)) }, []string{rules.ActionSeedAccepted}, "R-0101"},
		{"/dry-run", func() *httpResult {
			return res(c.post("/dry-run", url.Values{"body": {newRule}, "hours": {"24"}}))
		}, nil, ""},
		{"/proposals/{id}/approve", func() *httpResult { return res(c.post(propPath(props[0].ID, "approve"), nil)) },
			[]string{rules.ActionAdded, store.ActionProposalStatus}, ""},
		{"/proposals/{id}/reject", func() *httpResult { return res(c.post(propPath(props[1].ID, "reject"), nil)) }, []string{store.ActionProposalStatus}, ""},
		{"/connectors/{id}/enabled", func() *httpResult { return res(c.post("/connectors/feodo/enabled", url.Values{"on": {"false"}})) },
			[]string{store.ActionConnectorEnabled}, "feodo"},
		{"/settings/notifier-test", func() *httpResult { return res(c.post("/settings/notifier-test", url.Values{"name": {"none"}})) }, nil, ""},
		{"/settings/password", func() *httpResult {
			return res(c.post("/settings/password", url.Values{"current": {password}, "new": {"another password"}, "again": {"another password"}}))
		}, []string{store.ActionPasswordSet}, owner},
		{"/logout", func() *httpResult { return res(c.post("/logout", nil)) }, []string{store.ActionLogout}, owner},
	}
	covered := map[string]bool{}
	for _, tc := range cases {
		covered[tc.pattern] = true
		before := len(h.audit())
		r := tc.do()
		if tc.want != nil && r.code >= 400 {
			t.Errorf("%s: %d %s", tc.pattern, r.code, r.body)
			continue
		}
		log := h.audit() // newest first
		added := log[:len(log)-before]
		var actions []string
		for i := len(added) - 1; i >= 0; i-- {
			actions = append(actions, added[i].Action)
		}
		if !slices.Equal(actions, tc.want) {
			t.Errorf("%s: audit %v, want %v", tc.pattern, actions, tc.want)
			continue
		}
		for _, a := range added {
			if a.Actor != owner {
				t.Errorf("%s: actor %q", tc.pattern, a.Actor)
			}
			if tc.target != "" && a.Action == tc.want[len(tc.want)-1] && a.Target != tc.target {
				t.Errorf("%s: target %q, want %q", tc.pattern, a.Target, tc.target)
			}
		}
	}
	for _, rt := range h.s.routes() {
		if rt.method != http.MethodPost {
			continue
		}
		if rt.audit == "" {
			t.Errorf("POST %s does not say what it audits", rt.pattern)
		}
		if !covered[rt.pattern] {
			t.Errorf("POST %s has no case in this test", rt.pattern)
		}
	}
	// What the changes did.
	if a, _, _ := h.st.Alert(ctx, "A1"); a.State != store.AlertMuted {
		t.Errorf("A1 %+v", a)
	}
	// The inventory's flusher writes devices on its own goroutine.
	var d store.Device
	var base []store.BaselineEntry
	for range 500 {
		d, _, _ = h.st.Device(ctx, cam)
		base, _ = h.st.DeviceBaseline(ctx, cam, 10)
		if d.Label != "" && len(base) > 0 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if d.Label != "Kitchen camera" || d.ClassSource != "user" {
		t.Errorf("device %+v", d)
	}
	if len(base) != 1 || base[0].Destination != "c2.example" || base[0].Source != "owner" {
		t.Errorf("baseline %+v", base)
	}
	c2, _ := h.reg.Get("feodo")
	if c2.Enabled() {
		t.Error("feodo is still on")
	}
	if p, _, _ := h.st.Proposal(ctx, props[0].ID); p.Status != "approved" {
		t.Errorf("proposal %+v", p)
	}
	// Tier 1 installs a swapped set before its next event.
	if stored, _, _ := h.mgr.Rules(ctx); !slices.ContainsFunc(stored, func(r rules.Rule) bool { return r.ID == "R-1500" }) {
		t.Error("the approved proposal is not in the rule set")
	}
}

type httpResult struct {
	code int
	body string
}

func res(rec interface {
	Result() *http.Response
}) *httpResult {
	r := rec.Result()
	var b strings.Builder
	buf := make([]byte, 4096)
	n, _ := r.Body.Read(buf)
	b.Write(buf[:n])
	return &httpResult{code: r.StatusCode, body: b.String()}
}

func propPath(id int64, action string) string {
	return "/proposals/" + strconv.FormatInt(id, 10) + "/" + action
}
