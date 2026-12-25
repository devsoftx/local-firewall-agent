package web

import (
	"context"
	"encoding/json"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// Every page that names a device uses the owner's label of now, in place
// of the MAC address, also for what happened before it was given.
func TestPagesNameDevicesByLabel(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	h.addDevice(cam)
	h.addDevice(tv)
	h.addAlert("A1", "updates.example")
	e := h.flowEvent("ev-J1", "updates.example", 443)
	e.Device = &event.DeviceSnapshot{Class: "iot", ClassSource: "auto", Label: "Old name"}
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.st.SaveAgentResults(context.Background(), []store.AgentResult{{
		Event: store.EventRow{ID: e.ID, TS: e.TS, Type: string(e.Type), Direction: string(e.Direction), DeviceMAC: cam, Data: data},
		JobID: "J1", TS: e.TS, Severity: "medium", RuleID: "R-0100", RuleVersion: 1,
		Disposition: store.DismissedByAgent, Verdict: "benign", Confidence: 0.9, Summary: "Fine."}}); err != nil {
		t.Fatal(err)
	}
	if err := h.st.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := h.client("192.0.2.84")
	c.login(owner, password)
	pages := []string{"/", "/alerts", "/alerts/A1", "/agent"}

	for _, p := range pages {
		if body := c.get(p).Body.String(); !strings.Contains(body, `<a href="/devices/`+cam+`">`+cam+`</a>`) {
			t.Errorf("%s: a device without a label is not shown by its MAC address", p)
		}
	}

	label := func(mac, l string) {
		t.Helper()
		if rec := c.post("/devices/"+mac, url.Values{"label": {l}, "model": {""}}); rec.Code != 303 {
			t.Fatalf("labelling: HTTP %d: %s", rec.Code, rec.Body)
		}
		if err := h.st.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	link := func(l string) string {
		return `<a href="/devices/` + cam + `" title="` + cam + `">` + l + `</a>`
	}
	label(cam, "Porch <b>cam")
	for _, p := range pages {
		body := c.get(p).Body.String()
		if !strings.Contains(body, link("Porch &lt;b&gt;cam")) {
			t.Errorf("%s: the label is missing, or not escaped", p)
		}
		if strings.Contains(body, ">"+cam+"</a>") || strings.Contains(body, "Old name") {
			t.Errorf("%s: the MAC address or an old label is still shown as the name", p)
		}
	}
	// The dry run names devices the same way.
	rule := "id: R-0101\nname: t\nenabled: true\npriority: 1\nwhen:\n  event: flow_start\nverdict: allow\n"
	if body := c.post("/dry-run", url.Values{"body": {rule}, "hours": {"24"}}).Body.String(); !strings.Contains(body, link("Porch &lt;b&gt;cam")) {
		t.Errorf("the dry run does not use the label: %s", body)
	}

	// The filter takes the label, in any case, or the MAC address.
	const none = "No alerts."
	for _, q := range []string{"porch <B>CAM", " Porch <b>cam ", cam, strings.ToUpper(cam)} {
		if body := c.get("/alerts?device=" + url.QueryEscape(q)).Body.String(); !strings.Contains(body, "/alerts/A1") {
			t.Errorf("filter %q does not find the alert", q)
		}
	}
	for q, msg := range map[string]string{"nobody": "No device has that label", tv: none} {
		if body := c.get("/alerts?device=" + url.QueryEscape(q)).Body.String(); !strings.Contains(body, msg) || !strings.Contains(body, none) {
			t.Errorf("filter %q: no %q, or alerts of other devices", q, msg)
		}
	}
	label(tv, "Porch <b>cam")
	if body := c.get("/alerts?device=" + url.QueryEscape("Porch <b>cam")).Body.String(); !strings.Contains(body, "More than one device") || !strings.Contains(body, none) {
		t.Error("a label two devices share picks one of them silently")
	}
}

// A destination that is a labelled home device is named by its label, from
// the MAC address in the event; every other destination stays as it was.
func TestPagesNameDestinationsByLabel(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	h.addDevice(cam)
	h.addDevice(tv)
	ctx := context.Background()
	ip := netip.MustParseAddr("192.0.2.20")
	add := func(id, dest string, change func(*event.Event)) {
		t.Helper()
		e := h.flowEvent("ev-"+id, "", 80)
		e.Direction, e.DstIP = event.Lateral, ip
		e.Fields = &event.FlowStartFields{NameSource: event.NameNone, PeerMAC: tv}
		change(&e)
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		row := store.EventRow{ID: e.ID, TS: e.TS, Type: string(e.Type), Direction: string(e.Direction), DeviceMAC: e.DeviceMAC, Data: data}
		h.st.SaveTier1(row, store.VerdictRow{EventID: e.ID, Tier: 1, Verdict: "escalate", Severity: "high", RuleID: "R-0101", RuleVersion: 1, TS: e.TS})
		if err := h.st.SaveAlerts(ctx, []store.AlertRow{{ID: id, Created: e.TS, Updated: e.TS, First: e.TS, Last: e.TS, DeviceMAC: e.DeviceMAC,
			RuleID: "R-0101", RuleVersion: 1, Destination: dest, Severity: "high", Source: store.SourceTier1, Count: 1,
			FirstEventID: e.ID, LastEventID: e.ID, Event: data}}); err != nil {
			t.Fatal(err)
		}
		if err := h.st.SaveAgentResults(ctx, []store.AgentResult{{Event: row, JobID: "J-" + id, TS: e.TS, Severity: "high", RuleID: "R-0101",
			RuleVersion: 1, Disposition: store.DismissedByAgent, Verdict: "benign", Confidence: 0.9, Summary: "Fine."}}); err != nil {
			t.Fatal(err)
		}
	}
	add("LATERAL", "192.0.2.20", func(*event.Event) {})
	add("INGRESS", "192.0.2.21", func(e *event.Event) {
		e.Direction, e.DeviceMAC, e.DstIP = event.Ingress, tv, netip.MustParseAddr("192.0.2.21")
		e.Fields = &event.FlowStartFields{NameSource: event.NameNone}
	})
	add("DNS", "asked.example", func(e *event.Event) {
		e.Type, e.Fields = event.DNSQuery, &event.DNSQueryFields{QName: "asked.example", QType: "A", ResolverIP: ip, PeerMAC: tv}
	})
	add("EGRESS", "203.0.113.9", func(e *event.Event) {
		e.Direction, e.DstIP = event.Egress, netip.MustParseAddr("203.0.113.9")
		e.Fields = &event.FlowStartFields{NameSource: event.NameNone}
	})
	if err := h.st.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	c := h.client("192.0.2.84")
	c.login(owner, password)
	lists := []string{"/", "/alerts", "/agent"}
	has := func(page, want string) {
		t.Helper()
		if body := c.get(page).Body.String(); !strings.Contains(body, want) {
			t.Errorf("%s: no %q", page, want)
		}
	}
	all := []string{"192.0.2.20", "192.0.2.21", "asked.example", "203.0.113.9"}
	for _, p := range lists {
		for _, d := range all {
			has(p, "<td>"+d+"</td>") // no labels yet
		}
	}

	if rec := c.post("/devices/"+tv, url.Values{"label": {"Den <b>TV"}, "model": {""}}); rec.Code != 303 {
		t.Fatalf("labelling: HTTP %d: %s", rec.Code, rec.Body)
	}
	if err := h.st.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	link := func(d string) string { return `<a href="/devices/` + tv + `" title="` + d + `">Den &lt;b&gt;TV</a>` }
	for _, p := range lists {
		has(p, "<td>"+link("192.0.2.20")+"</td>")
		has(p, "<td>"+link("192.0.2.21")+"</td>")
		has(p, "<td>asked.example</td>")
		has(p, "<td>203.0.113.9</td>")
	}
	has("/alerts/LATERAL", " to "+link("192.0.2.20")+"</h1>")
	has("/alerts/LATERAL", link("192.0.2.20")+` <code class="muted">192.0.2.20</code>`)
	has("/alerts/EGRESS", " to 203.0.113.9</h1>")
	has("/devices/"+cam, "<td>"+link("192.0.2.20")+"</td>")
	has("/devices/"+cam, "<td>asked.example</td>")
	has("/devices/"+tv, "<td>"+link("192.0.2.21")+"</td>")
}
