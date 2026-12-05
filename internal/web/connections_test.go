package web

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/inventory"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// TestConnectionsOnPages: the network of the other side and what the
// connection showed in clear appear on the alert, device and overview
// pages, as text the template escapes (SPEC section 13, M10).
func TestConnectionsOnPages(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	h.addDevice(cam)
	e := h.flowEvent("ev-c1", "evil<b>.example", 443)
	e.Type = event.FlowEnd
	e.Fields = &event.FlowEndFields{DstName: "evil<b>.example", NameSource: event.NameSNI, EndReason: event.EndFIN, TLSVersion: event.TLS10,
		UserAgent:   "<script>alert(1)</script>",
		Certificate: &event.Certificate{Subject: "<i>Major</i>", Issuer: "<i>Major</i>", Names: []string{"a.example"}, NotBefore: t0, NotAfter: t0.Add(24 * time.Hour), SelfSigned: true}}
	e.Remote = &event.Remote{ASN: 64498, Owner: "Example <Hosting>", Country: "DE"}
	data, _ := json.Marshal(e)
	now := h.clock.Now()
	h.st.SaveTier1(store.EventRow{ID: e.ID, TS: e.TS, Type: string(e.Type), Direction: string(e.Direction), DeviceMAC: cam, Data: data},
		store.VerdictRow{EventID: e.ID, Tier: 1, Verdict: "escalate", Severity: "medium", RuleID: "R-0100", RuleVersion: 1, TS: now})
	if err := h.st.SaveAlerts(context.Background(), []store.AlertRow{{ID: "AC1", Created: now, Updated: now, First: now, Last: now, DeviceMAC: cam,
		RuleID: "R-0100", RuleVersion: 1, Destination: "evil<b>.example", Severity: "medium", Source: store.SourceTier1, Count: 1,
		FirstEventID: e.ID, LastEventID: e.ID, Event: data}}); err != nil {
		t.Fatal(err)
	}
	// A destination in the device's baseline that is an address.
	if _, err := h.inv.Edit(context.Background(), inventory.DeviceEdit{MAC: cam, Baseline: &inventory.BaselineAdd{Destination: "198.51.100.7", Port: 443, Proto: "tcp"}}); err != nil {
		t.Fatal(err)
	}
	if err := h.st.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := h.client("192.0.2.84")
	c.login(owner, password)
	for path, want := range map[string][]string{
		"/alerts/AC1": {"Example &lt;Hosting&gt; (AS64498), DE", "TLS 1.0", "for &lt;i&gt;Major&lt;/i&gt; (a.example)", "self-signed",
			"&lt;script&gt;alert(1)&lt;/script&gt;", "not verified"},
		"/devices/" + cam: {"Example Cloud, Inc. (AS64497), US", "Example &lt;Hosting&gt; (AS64498), DE",
			"TLS 1.0; certificate for &lt;i&gt;Major&lt;/i&gt;, self-signed; user agent &lt;script&gt;"},
		"/": {"Example &lt;Hosting&gt; (AS64498), DE"},
	} {
		body := c.get(path).Body.String()
		for _, w := range want {
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %q", path, w)
			}
		}
		if strings.Contains(body, "<script>alert") || strings.Contains(body, "<i>Major") || strings.Contains(body, "<Hosting>") {
			t.Errorf("%s: remote text unescaped", path)
		}
	}
	// The home's own addresses name no network.
	if r := h.inv.Network(netip.MustParseAddr("192.168.1.5")); r != nil {
		t.Errorf("a private address: %+v", r)
	}
}
