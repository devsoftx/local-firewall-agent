package web

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// TestAgentPageListsReviews: the Agent page shows what the agent concluded,
// dismissals included (SPEC section 10: visible in the dashboard), why a
// job gave no verdict, and all of it escaped.
func TestAgentPageListsReviews(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	c := h.client("192.0.2.83")
	c.login(owner, password)
	if body := c.get("/agent").Body.String(); !strings.Contains(body, "None yet.") {
		t.Error("the empty list does not say so")
	}
	evil := `<script>alert(1)</script>`
	result := func(id, job, dst, label string) store.AgentResult {
		e := h.flowEvent(id, dst, 443)
		e.Device = &event.DeviceSnapshot{Class: "iot", ClassSource: "auto", Label: label}
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		return store.AgentResult{Event: store.EventRow{ID: id, TS: e.TS, Type: string(e.Type), Direction: string(e.Direction), DeviceMAC: cam, Data: data},
			JobID: job, TS: e.TS, Severity: "medium", RuleID: "R-0100", RuleVersion: 1}
	}
	dismissed := result("ev-1", "J1", "updates.example", "Hall thermostat")
	dismissed.Disposition, dismissed.Verdict, dismissed.Confidence = store.DismissedByAgent, "benign", 0.85
	dismissed.Summary, dismissed.Evidence, dismissed.RecommendedAction = "A routine update check.", []string{"The vendor owns the network."}, "Nothing to do."
	failed := result("ev-2", "J2", "other.example", "")
	failed.Disposition, failed.Reason = store.Fallback, "the LLM call failed"
	hostile := result("ev-3", "J3", evil, evil)
	hostile.Disposition, hostile.Verdict, hostile.Summary, hostile.Evidence, hostile.RecommendedAction, hostile.Reason =
		store.Alerted, "malicious", evil, []string{evil}, evil, evil
	rows := []store.AgentResult{dismissed, hostile}
	for i := range 2 * maxReviewsShown { // an outage after them must not push them off the page
		f := failed
		f.Event.ID, f.JobID = fmt.Sprintf("ev-f%03d", i), fmt.Sprintf("K%03d", i)
		rows = append(rows, f)
	}
	if err := h.st.SaveAgentResults(context.Background(), rows); err != nil {
		t.Fatal(err)
	}
	if err := h.st.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	rec := c.get("/agent")
	body := rec.Body.String()
	for _, want := range []string{"A routine update check.", "The vendor owns the network.", "Nothing to do.", "(0.85)", "Hall thermostat", "updates.example",
		"the LLM call failed", "/devices/" + cam, "&lt;script&gt;alert(1)&lt;/script&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q on the page (HTTP %d)", want, rec.Code)
		}
	}
	if strings.Contains(body, "<script>alert") {
		t.Error("text from the network or the model is not escaped")
	}
	if n := strings.Count(body, "the LLM call failed"); n != maxFailedShown {
		t.Errorf("%d jobs without a verdict listed, want %d", n, maxFailedShown)
	}
	if strings.Index(body, "malicious") > strings.Index(body, "A routine update check.") {
		t.Error("the newest review is not first")
	}
}
