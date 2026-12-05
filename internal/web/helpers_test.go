package web

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/deploy"
	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
	"github.com/devsoftx/local-firewall-agent/internal/inventory"
	"github.com/devsoftx/local-firewall-agent/internal/ipinfo"
	"github.com/devsoftx/local-firewall-agent/internal/ipinfo/ipinfotest"
	"github.com/devsoftx/local-firewall-agent/internal/rules"
	"github.com/devsoftx/local-firewall-agent/internal/sensor"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

func TestMain(m *testing.M) {
	// Cheap hashes for the tests; TestRealHashParameters checks the real
	// ones.
	argonTime, argonMemory, argonThreads = 1, 8*1024, 1
	os.Exit(m.Run())
}

const (
	bind     = "172.16.9.2:8443"
	owner    = "admin"
	password = "correct horse battery"
	cam      = "02:00:00:00:00:01"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// harness is a dashboard over a real store, rule manager, Tier 1,
// dispatcher and inventory, driven through its handler.
type harness struct {
	t     *testing.T
	s     *Server
	h     http.Handler
	st    *store.Store
	clock *event.ManualClock
	mgr   *rules.Manager
	tier1 *rules.Engine
	disp  *alert.Dispatcher
	inv   *inventory.Inventory
	reg   *intel.Registry
	invIn chan event.Event
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	ctx := context.Background()
	h := &harness{t: t, clock: event.NewManualClock(t0)}
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), store.FileName), store.Options{BatchWait: 2 * time.Millisecond, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	h.st = st
	cfg, err := config.Parse([]byte("data_dir: " + t.TempDir() + "\ndashboard: {bind: \"" + bind + "\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	seeds, err := rules.LoadFS(deploy.SeedRules, deploy.SeedDir)
	if err != nil {
		t.Fatal(err)
	}
	h.mgr = rules.NewManager(st, seeds, h.clock, quiet())
	rs, err := h.mgr.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	inbox := alert.NewInbox(64)
	h.tier1 = rules.NewEngine(rs, rules.Options{Alerts: inbox, Logger: quiet()})
	h.mgr.Attach(h.tier1)
	h.disp = alert.NewDispatcher(alert.Options{Inbox: inbox, Store: st, Clock: h.clock, Logger: quiet()})
	if err := h.disp.Start(ctx); err != nil {
		t.Fatal(err)
	}
	networks, err := ipinfo.Open(ipinfotest.Databases(ipinfotest.Networks))
	if err != nil {
		t.Fatal(err)
	}
	h.inv = inventory.New(inventory.ConfigFrom(cfg), inventory.Options{Clock: h.clock, Store: st, Logger: quiet(), WaitForRoom: true,
		Networks: networks, Internal: sensor.NewInternalSet(cfg.InternalPrefixes())})
	if err := h.inv.Load(ctx, st); err != nil {
		t.Fatal(err)
	}
	h.invIn = make(chan event.Event)
	out := make(chan event.Event, 64)
	done := make(chan error, 1)
	go func() { done <- h.inv.Run(ctx, h.invIn, out) }()
	go func() {
		for range out {
		}
	}()
	t.Cleanup(func() { close(h.invIn); <-done })
	h.reg, err = intel.NewRegistry(config.DefaultConnectors(), intel.RegistryOptions{Getenv: func(string) string { return "" }})
	if err != nil {
		t.Fatal(err)
	}
	h.s, err = New(Options{
		Config: cfg, Store: st, Alerts: h.disp, Rules: h.mgr, Tier1: func() *rules.Engine { return h.tier1 },
		Inventory: h.inv, Connectors: h.reg, Clock: h.clock, Logger: quiet(),
		Health: func() Health {
			return Health{Since: t0, Stages: map[string]any{"tier1": h.tier1.Stats()}, ClockSynced: true}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.h = h.s.Handler()
	return h
}

// addUser makes the owner's account.
func (h *harness) addUser() {
	h.t.Helper()
	hash, err := HashPassword(context.Background(), password)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := h.st.SetPassword(context.Background(), owner, hash, t0, "test", ""); err != nil {
		h.t.Fatal(err)
	}
}

// addDevice brings a device into the inventory and the store.
func (h *harness) addDevice(mac string) {
	h.t.Helper()
	h.invIn <- event.Event{TS: h.clock.Now(), Type: event.DeviceSeen, Direction: event.Unknown, DeviceMAC: mac,
		Fields: &event.DeviceSeenFields{Source: event.SourceFrame}}
	h.invIn <- event.Event{TS: h.clock.Now(), Type: event.DeviceSeen, Direction: event.Unknown, DeviceMAC: mac,
		Fields: &event.DeviceSeenFields{Source: event.SourceFrame}} // the first is handled once the second is taken
	for range 200 {
		if _, ok, _ := h.st.Device(context.Background(), mac); ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	h.t.Fatal("the device never reached the store")
}

// flowEvent is an egress flow of cam to dst on port.
func (h *harness) flowEvent(id, dst string, port uint16) event.Event {
	return event.Event{ID: id, TS: h.clock.Now(), Type: event.FlowStart, Direction: event.Egress, DeviceMAC: cam,
		SrcIP: netip.MustParseAddr("192.0.2.10"), SrcPort: 40000, DstIP: netip.MustParseAddr("203.0.113.9"), DstPort: port, Proto: "tcp",
		Fields:   &event.FlowStartFields{DstName: dst, NameSource: event.NameDNS},
		Device:   &event.DeviceSnapshot{Class: "iot", ClassSource: "auto"},
		Baseline: &event.BaselineResult{Destination: dst, NewDestination: true},
	}
}

// addAlert stores an alert for an egress flow of cam to dst, and the
// event with its Tier 1 verdict.
func (h *harness) addAlert(id, dst string) store.AlertRow {
	h.t.Helper()
	e := h.flowEvent("ev-"+id, dst, 23)
	data, err := json.Marshal(e)
	if err != nil {
		h.t.Fatal(err)
	}
	now := h.clock.Now()
	a := store.AlertRow{ID: id, Created: now, Updated: now, First: now, Last: now, DeviceMAC: cam, RuleID: "R-0101", RuleVersion: 1,
		Destination: dst, Severity: "high", Source: store.SourceTier1, Count: 1, FirstEventID: e.ID, LastEventID: e.ID, Event: data}
	h.st.SaveTier1(store.EventRow{ID: e.ID, TS: e.TS, Type: string(e.Type), Direction: string(e.Direction), DeviceMAC: cam, Data: data},
		store.VerdictRow{EventID: e.ID, Tier: 1, Verdict: "escalate", Severity: "high", RuleID: "R-0101", RuleVersion: 1, TS: now})
	if err := h.st.SaveAlerts(context.Background(), []store.AlertRow{a}); err != nil {
		h.t.Fatal(err)
	}
	if err := h.st.Sync(context.Background()); err != nil {
		h.t.Fatal(err)
	}
	return a
}

// client is a browser: cookies, and the CSRF token of the last page.
type client struct {
	h       *harness
	ip      string
	cookies map[string]string
	csrf    string
}

func (h *harness) client(ip string) *client {
	return &client{h: h, ip: ip, cookies: map[string]string{}}
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (c *client) do(method, path string, form url.Values, hdr map[string]string) *httptest.ResponseRecorder {
	c.h.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequest(method, "https://"+bind+path, body)
	req.Host = bind
	req.RemoteAddr = c.ip + ":50000"
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range c.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	c.h.h.ServeHTTP(rec, req)
	for _, ck := range rec.Result().Cookies() {
		if ck.MaxAge < 0 {
			delete(c.cookies, ck.Name)
		} else {
			c.cookies[ck.Name] = ck.Value
		}
	}
	if m := csrfRE.FindStringSubmatch(rec.Body.String()); m != nil {
		c.csrf = m[1]
	}
	return rec
}

func (c *client) get(path string) *httptest.ResponseRecorder {
	return c.do(http.MethodGet, path, nil, nil)
}

// post sends a form with the client's CSRF token.
func (c *client) post(path string, form url.Values) *httptest.ResponseRecorder {
	if form == nil {
		form = url.Values{}
	}
	if form.Get("csrf") == "" {
		form.Set("csrf", c.csrf)
	}
	return c.do(http.MethodPost, path, form, nil)
}

// login signs in and loads a page, so the client holds the session's
// CSRF token.
func (c *client) login(user, pass string) *httptest.ResponseRecorder {
	c.h.t.Helper()
	c.get("/login")
	rec := c.post("/login", url.Values{"user": {user}, "password": {pass}})
	if rec.Code == http.StatusSeeOther {
		c.get("/settings")
	}
	return rec
}

func (h *harness) audit() []store.AuditEntry {
	h.t.Helper()
	a, err := h.st.AuditTail(context.Background(), 1000)
	if err != nil {
		h.t.Fatal(err)
	}
	return a
}

func newRecorder() *httptest.ResponseRecorder { return httptest.NewRecorder() }
