package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/inventory"
	"github.com/devsoftx/local-firewall-agent/internal/rules"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// route is one page or action. Every POST route names the audit action it
// writes, or says why it writes none; TestEveryChangeIsAudited checks
// each one (SPEC section 13).
type route struct {
	method, pattern string
	h               http.Handler
	public          bool
	audit           string
}

// noAudit marks a POST that changes nothing stored.
const noAudit = "none: "

func (s *Server) routes() []route {
	get := func(p string, f http.HandlerFunc) route { return route{method: http.MethodGet, pattern: p, h: f} }
	post := func(p, audit string, f http.HandlerFunc) route {
		return route{method: http.MethodPost, pattern: p, h: f, audit: audit}
	}
	return []route{
		{method: http.MethodGet, pattern: "/static/", h: staticHandler(), public: true},
		{method: http.MethodGet, pattern: "/login", h: http.HandlerFunc(s.loginPage), public: true},
		{method: http.MethodPost, pattern: "/login", h: http.HandlerFunc(s.login), public: true,
			audit: store.ActionLogin + ", " + store.ActionLockout},
		post("/logout", store.ActionLogout, s.logout),

		get("/{$}", s.overview),
		get("/alerts", s.alertList),
		get("/alerts/{id}", s.alertPage),
		post("/alerts/{id}/state", store.ActionAlertState, s.alertState),
		post("/alerts/{id}/false-positive", store.ActionAlertFeedback, s.alertFalsePositive),
		post("/alerts/{id}/baseline", actionBaseline, s.alertBaseline),
		get("/devices", s.deviceList),
		get("/devices/{mac}", s.devicePage),
		post("/devices/{mac}", actionDevice, s.deviceEdit),
		get("/rules", s.ruleList),
		get("/rules/new", s.ruleNewPage),
		post("/rules/new", rules.ActionAdded, s.ruleSave),
		get("/rules/{id}", s.rulePage),
		post("/rules/{id}", rules.ActionUpdated, s.ruleSave),
		post("/rules/{id}/enabled", rules.ActionUpdated, s.ruleEnabled),
		post("/rules/{id}/accept-seed", rules.ActionSeedAccepted, s.ruleAcceptSeed),
		post("/dry-run", noAudit+"a dry run stores nothing", s.dryRun),
		post("/proposals/{id}/approve", store.ActionProposalStatus+", "+rules.ActionAdded, s.proposalDecide),
		post("/proposals/{id}/reject", store.ActionProposalStatus, s.proposalDecide),
		get("/connectors", s.connectorList),
		post("/connectors/{id}/enabled", store.ActionConnectorEnabled, s.connectorEnabled),
		get("/agent", s.agentPage),
		get("/settings", s.settingsPage),
		post("/settings/password", store.ActionPasswordSet, s.passwordChange),
		post("/settings/notifier-test", noAudit+"a test notification changes nothing", s.notifierTest),

		get("/api/v1/alerts", s.apiAlerts),
		get("/api/v1/devices", s.apiDevices),
		get("/api/v1/rules", s.apiRules),
		get("/api/v1/connectors", s.apiConnectors),
		get("/api/v1/metrics", s.apiMetrics),
		get("/api/v1/health", s.apiHealth),

		get("/traffic", s.trafficPage),
		get("/traffic/hosts/{remote}", s.trafficHostPage),
		get("/api/v1/traffic", s.apiTraffic),
		get("/api/v1/traffic/series", s.apiTrafficSeries),
		get("/api/v1/traffic/devices/{mac}", s.apiTrafficDeviceHosts),
		get("/api/v1/traffic/devices/{mac}/series", s.apiTrafficSeries),
		get("/api/v1/traffic/hosts/{remote}", s.apiTrafficHost),
	}
}

// Audit actions the web package writes itself.
const (
	actionDevice   = "device.updated"
	actionBaseline = "device.baseline_added"
)

// audit writes one audit entry for the signed-in user.
func (s *Server) audit(r *http.Request, action, target string, detail map[string]any) error {
	return s.o.Store.AppendAudit(context.WithoutCancel(r.Context()), store.AuditEntry{
		TS: s.now(), Actor: sessionOf(r).user, Action: action, Target: target, Detail: detail,
	})
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	status := errStatus(err)
	if status >= 500 {
		s.log.Error("dashboard request failed", "path", r.URL.Path, "err", err)
	}
	http.Error(w, err.Error(), status)
}

// back redirects to the page an action came from, with a fixed notice.
func back(w http.ResponseWriter, r *http.Request, path, notice string) {
	http.Redirect(w, r, path+"?done="+notice, http.StatusSeeOther)
}

// notices are the fixed messages ?done= may name; nothing from the
// request is echoed.
var notices = map[string]string{
	"state": "Alert state changed.", "fp": "Marked as a false positive.", "baseline": "Destination added to the device's baseline.",
	"device": "Device saved.", "rule": "Rule saved.", "enabled": "Rule switched.", "seed": "The shipped seed rule is in use again.",
	"approved": "Proposal approved: the rule is in the set.", "rejected": "Proposal rejected.", "connector": "Connector switched.",
	"password": "Password changed. Other sessions were signed out.", "sent": "Test notification sent.",
}

func notice(r *http.Request) string { return notices[r.URL.Query().Get("done")] }

// ---- Overview -------------------------------------------------------------

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	since := s.now().Add(-24 * time.Hour)
	sev, err1 := s.o.Store.AlertSeverities(ctx, since)
	devs, err2 := s.o.Store.TopDevices(ctx, since, 10)
	dests, err3 := s.o.Store.TopDestinations(ctx, since, 10)
	labels, err4 := s.deviceLabels(ctx)
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		s.fail(w, r, err)
		return
	}
	bySev := map[string]int64{}
	for _, c := range sev {
		bySev[c.Key] = c.Count
	}
	h := s.health()
	stages := make([]kv, 0, len(h.Stages))
	for _, k := range slices.Sorted(mapKeys(h.Stages)) {
		b, _ := json.Marshal(h.Stages[k])
		stages = append(stages, kv{k, string(b)})
	}
	s.render(w, r, http.StatusOK, "overview", page{Title: "Overview", Nav: "overview", Notice: notice(r), Labels: labels, Data: map[string]any{
		"Severities": alert.Severities, "BySeverity": bySev, "Devices": devs, "Destinations": dests,
		"Health": h, "Stages": stages,
	}})
}

type kv struct{ Key, Value string }

func mapKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// ---- Alerts ---------------------------------------------------------------

var (
	macRE    = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
	ruleIDRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_:-]{0,31}$`)
)

// deviceLabels is the owner's label of each device in the inventory, by
// MAC address: "" for one without.
func (s *Server) deviceLabels(ctx context.Context) (map[string]string, error) {
	devs, err := s.o.Store.Devices(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(devs))
	for _, d := range devs {
		out[d.MAC] = d.Label
	}
	return out, nil
}

// findDevice reads what the owner typed to name a device: a MAC address,
// or a label in any case. The message says why there is no answer.
func findDevice(labels map[string]string, q string) (mac, msg string) {
	if m := strings.ToLower(q); macRE.MatchString(m) {
		return m, ""
	}
	for m, l := range labels {
		if l == "" || !strings.EqualFold(strings.TrimSpace(l), q) {
			continue
		}
		if mac != "" {
			return "", "More than one device has that label: filter by MAC address instead."
		}
		mac = m
	}
	if mac == "" {
		return "", "No device has that label or MAC address."
	}
	return mac, ""
}

func (s *Server) alertList(w http.ResponseWriter, r *http.Request) {
	labels, err := s.deviceLabels(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	f := store.AlertFilter{Limit: 500}
	if v := q.Get("state"); alert.State(v).Valid() {
		f.State = v
	}
	if v := q.Get("severity"); alert.Severity(v).Rank() > 0 {
		f.Severity = v
	}
	if v := q.Get("rule"); ruleIDRE.MatchString(v) {
		f.Rule = v
	}
	dev, msg := strings.TrimSpace(q.Get("device")), ""
	if dev != "" {
		f.Device, msg = findDevice(labels, dev)
	}
	var rows []store.AlertRow
	if msg == "" { // an unknown device has no alerts, rather than everyone's
		if rows, err = s.o.Store.Alerts(r.Context(), f); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	s.render(w, r, http.StatusOK, "alerts", page{Title: "Alerts", Nav: "alerts", Notice: notice(r), Error: msg, Labels: labels, Data: map[string]any{
		"Alerts": rows, "Filter": f, "Device": dev, "States": []string{"open", "acknowledged", "muted", "closed"}, "Severities": alert.Severities,
	}})
}

// alertView is an alert with its parsed event and verdict, for the page.
type alertView struct {
	store.AlertRow
	Event *event.Event
	Agent *alert.AgentVerdict
}

func (s *Server) loadAlert(r *http.Request) (alertView, error) {
	row, ok, err := s.o.Store.Alert(r.Context(), r.PathValue("id"))
	if err != nil {
		return alertView{}, err
	}
	if !ok {
		return alertView{}, store.ErrNoAlert
	}
	v := alertView{AlertRow: row}
	if len(row.Event) > 0 {
		v.Event = new(event.Event)
		if json.Unmarshal(row.Event, v.Event) != nil {
			v.Event = nil
		}
	}
	if len(row.Agent) > 0 {
		v.Agent = new(alert.AgentVerdict)
		if json.Unmarshal(row.Agent, v.Agent) != nil {
			v.Agent = nil
		}
	}
	return v, nil
}

func (s *Server) alertPage(w http.ResponseWriter, r *http.Request) {
	v, err := s.loadAlert(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	labels, err := s.deviceLabels(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "alert", page{Title: "Alert " + v.ID, Nav: "alerts", Notice: notice(r), Labels: labels, Data: map[string]any{
		"A": v, "CanBaseline": v.Event != nil && v.Event.Baseline != nil && v.DeviceMAC != "",
	}})
}

func (s *Server) alertState(w http.ResponseWriter, r *http.Request) {
	st := alert.State(r.PostFormValue("state"))
	if !st.Valid() {
		http.Error(w, "unknown state", http.StatusBadRequest)
		return
	}
	id := r.PathValue("id")
	if err := s.o.Alerts.SetState(context.WithoutCancel(r.Context()), id, st, sessionOf(r).user); err != nil {
		s.fail(w, r, err)
		return
	}
	back(w, r, "/alerts/"+id, "state")
}

// alertFalsePositive records the feedback, then offers an allow rule for
// the device and destination (SPEC section 11), prefilled in the editor.
func (s *Server) alertFalsePositive(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.o.Store.SetAlertFeedback(context.WithoutCancel(r.Context()), id, store.FeedbackFalsePositive, s.now(), sessionOf(r).user); err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/rules/new?from_alert="+id, http.StatusSeeOther)
}

// alertBaseline adds the alert's destination to its device's baseline.
func (s *Server) alertBaseline(w http.ResponseWriter, r *http.Request) {
	v, err := s.loadAlert(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if v.Event == nil || v.Event.Baseline == nil || v.DeviceMAC == "" {
		http.Error(w, "this alert's event has no baseline destination", http.StatusBadRequest)
		return
	}
	add := inventory.BaselineAdd{Destination: v.Event.Baseline.Destination, Port: v.Event.DstPort, Proto: v.Event.Proto}
	if v.Event.Type == event.DNSQuery {
		add.Port = 53 // the baseline keys DNS by resolver and port 53 (SPEC section 7)
	}
	if err := s.editDevice(r, inventory.DeviceEdit{MAC: v.DeviceMAC, Baseline: &add}, actionBaseline,
		map[string]any{"destination": add.Destination, "port": add.Port, "proto": add.Proto, "alert": v.ID}); err != nil {
		s.fail(w, r, err)
		return
	}
	back(w, r, "/alerts/"+v.ID, "baseline")
}

// ---- Devices --------------------------------------------------------------

func (s *Server) deviceList(w http.ResponseWriter, r *http.Request) {
	devs, err := s.o.Store.Devices(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	slices.SortFunc(devs, func(a, b store.Device) int { return b.LastSeen.Compare(a.LastSeen) })
	s.render(w, r, http.StatusOK, "devices", page{Title: "Devices", Nav: "devices", Notice: notice(r), Data: devs})
}

func (s *Server) devicePage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	mac := strings.ToLower(r.PathValue("mac"))
	period, err1 := parsePeriod(r.URL.Query().Get("traffic"))
	sort, err2 := parseSort(r.URL.Query().Get("sort"))
	if err := errors.Join(err1, err2); err != nil {
		s.fail(w, r, err)
		return
	}
	d, ok, err := s.o.Store.Device(ctx, mac)
	if err == nil && !ok {
		err = inventory.ErrNoDevice
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	data := map[string]any{"D": d, "Classes": append([]string{"auto"}, inventory.Classes...)}
	if s.o.Inventory != nil {
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if v, err := s.o.Inventory.Edit(qctx, inventory.DeviceEdit{MAC: mac}); err == nil {
			data["KEV"], data["BaselineSize"], data["D"] = v.KEV, v.BaselineSize, v.Device
		}
		cancel()
	}
	base, err1 := s.o.Store.DeviceBaseline(ctx, mac, 200)
	evs, err2 := s.o.Store.DeviceEvents(ctx, mac, s.now().Add(-24*time.Hour), s.now().Add(time.Second), 50)
	traffic, err3 := s.deviceTraffic(ctx, mac, period, sort)
	labels, err4 := s.deviceLabels(ctx)
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		s.fail(w, r, err)
		return
	}
	data["Baseline"], data["Events"], data["Traffic"] = s.baselineViews(base), eventViews(evs, labels), traffic
	s.render(w, r, http.StatusOK, "device", page{Title: "Device " + mac, Nav: "devices", Notice: notice(r), Data: data})
}

// eventView is a stored event with what the device page shows of it.
type eventView struct {
	store.StoredEvent
	Destination         destRef
	Network, Connection string
}

func eventViews(list []store.StoredEvent, labels map[string]string) []eventView {
	out := make([]eventView, len(list))
	for i, se := range list {
		out[i].StoredEvent = se
		var e event.Event
		if json.Unmarshal(se.Data, &e) != nil {
			continue
		}
		out[i].Destination = destOf(labels, alert.Destination(&e), &e)
		if out[i].Network = alert.NetworkLine(e.Remote); out[i].Network != "" && alert.NetworkLabel(&e) != "Network" {
			out[i].Network = "resolver: " + out[i].Network
		}
		out[i].Connection = alert.ConnectionLine(&e)
	}
	return out
}

// baselineView is a baseline entry with the network of its address, when
// the destination is one.
type baselineView struct {
	store.BaselineEntry
	Network string
}

func (s *Server) baselineViews(list []store.BaselineEntry) []baselineView {
	out := make([]baselineView, len(list))
	for i, b := range list {
		out[i].BaselineEntry = b
		if a, err := netip.ParseAddr(b.Destination); err == nil && s.o.Inventory != nil {
			out[i].Network = alert.NetworkLine(s.o.Inventory.Network(a))
		}
	}
	return out
}

func (s *Server) deviceEdit(w http.ResponseWriter, r *http.Request) {
	mac := strings.ToLower(r.PathValue("mac"))
	label, model, class := r.PostFormValue("label"), r.PostFormValue("model"), r.PostFormValue("class")
	e := inventory.DeviceEdit{MAC: mac, Label: &label, Model: &model}
	if class != "" {
		e.Class = &class
	}
	if err := s.editDevice(r, e, actionDevice, nil); err != nil {
		s.fail(w, r, err)
		return
	}
	back(w, r, "/devices/"+mac, "device")
}

// editDevice applies an edit through the inventory and audits what it
// changed.
func (s *Server) editDevice(r *http.Request, e inventory.DeviceEdit, action string, detail map[string]any) error {
	if s.o.Inventory == nil {
		return inventory.ErrNotRunning
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	v, err := s.o.Inventory.Edit(ctx, e)
	if err != nil {
		return err
	}
	if len(v.Changed) == 0 {
		return nil
	}
	if detail == nil {
		detail = map[string]any{}
	}
	detail["changed"] = v.Changed
	if e.Label != nil {
		detail["label"] = v.Device.Label
	}
	if e.Model != nil {
		detail["model"] = v.Device.Model
	}
	if e.Class != nil {
		detail["class"], detail["class_source"] = v.Device.Class, v.Device.ClassSource
	}
	return s.audit(r, action, e.MAC, detail)
}

// ---- Rules ----------------------------------------------------------------

type ruleView struct {
	Rule rules.Rule
	Row  store.RuleRow
	Body string
	OK   bool // the stored body parses
}

func (s *Server) ruleViews(ctx context.Context) ([]ruleView, error) {
	rs, rows, err := s.o.Rules.Rules(ctx)
	if err != nil {
		return nil, err
	}
	byID := map[string]rules.Rule{}
	for _, r := range rs {
		byID[r.ID] = r
	}
	out := make([]ruleView, 0, len(rows))
	for _, row := range rows {
		r, ok := byID[row.ID]
		out = append(out, ruleView{Rule: r, Row: row, Body: row.Body, OK: ok})
	}
	slices.SortFunc(out, func(a, b ruleView) int {
		if a.Rule.Priority != b.Rule.Priority {
			return a.Rule.Priority - b.Rule.Priority
		}
		return strings.Compare(a.Row.ID, b.Row.ID)
	})
	return out, nil
}

func (s *Server) ruleList(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	views, err := s.ruleViews(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	props, err := s.o.Store.PendingProposals(ctx, maxProposalsShown)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var warnings []string
	if s.o.Tier1 != nil {
		if t := s.o.Tier1(); t != nil {
			warnings = t.Health()
		}
	}
	s.render(w, r, http.StatusOK, "rules", page{Title: "Rules", Nav: "rules", Notice: notice(r), Data: map[string]any{
		"Rules": views, "Proposals": props, "Warnings": warnings,
	}})
}

func (s *Server) rulePage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	views, err := s.ruleViews(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	i := slices.IndexFunc(views, func(v ruleView) bool { return v.Row.ID == id })
	if i < 0 {
		s.fail(w, r, rules.ErrNoRule)
		return
	}
	s.renderRule(w, r, http.StatusOK, views[i], views[i].Body, "")
}

func (s *Server) renderRule(w http.ResponseWriter, r *http.Request, status int, v ruleView, body, errMsg string) {
	versions, err := s.o.Store.RuleVersions(r.Context(), v.Row.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	slices.Reverse(versions)
	data := map[string]any{"V": v, "Body": body, "Versions": versions}
	if seed, ok := s.o.Rules.Seed(v.Row.ID); ok && v.Row.Edited {
		data["SeedBody"], _ = seed.Body()
		data["SeedVersion"] = seed.SeedVersion
	}
	s.render(w, r, status, "rule", page{Title: "Rule " + v.Row.ID, Nav: "rules", Error: errMsg, Notice: notice(r), Data: data})
}

// ruleTemplate is the editor's starting point for a new rule.
const ruleTemplate = `id: %s
name: %s
enabled: true
priority: %d
when:
%s
verdict: %s
`

func (s *Server) ruleNewPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := s.nextRuleID(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	body := fmt.Sprintf(ruleTemplate, id, "New rule", 50, "  event: flow_start\n  dst_port: 23", "alert\nseverity: medium")
	data := map[string]any{"Body": body}
	if aid := r.URL.Query().Get("from_alert"); aid != "" {
		r.SetPathValue("id", aid)
		if a, err := s.loadAlert(r); err == nil {
			data["FromAlert"] = a
			if draft, ok := s.allowRuleFor(id, a); ok {
				data["Body"] = draft
			} else {
				data["NoDraft"] = true
			}
		}
	}
	s.render(w, r, http.StatusOK, "rule_new", page{Title: "New rule", Nav: "rules", Notice: notice(r), Data: data})
}

// allowRuleFor drafts the allow rule a false positive offers: the alert's
// event type, device and destination, after the alert rules (priority
// 150), so it can stop escalations but never a Tier 1 alert (invariant
// I1). An alert without a destination gets no draft: an allow rule for a
// whole device or event type would be far too broad.
func (s *Server) allowRuleFor(id string, a alertView) (string, bool) {
	// Values are double-quoted YAML; %q's escapes mean the same there for
	// valid UTF-8, so nothing in them can add a key or a document.
	a.DeviceMAC = strings.ToValidUTF8(a.DeviceMAC, "\uFFFD")
	a.Destination = strings.ToValidUTF8(a.Destination, "\uFFFD")
	if a.Destination == "" || a.Event == nil {
		return "", false
	}
	when := []string{fmt.Sprintf("  event: %q", strings.ToValidUTF8(string(a.Event.Type), "\uFFFD"))}
	if a.DeviceMAC != "" {
		when = append(when, fmt.Sprintf("  device_mac: %q", a.DeviceMAC))
	}
	switch {
	case isAddr(a.Destination):
		when = append(when, fmt.Sprintf("  dst_ip: %q", a.Destination))
	case a.Event.Type == event.DNSQuery || a.Event.Type == event.DNSAnswer:
		when = append(when, fmt.Sprintf("  fields.qname: %q", a.Destination))
	case a.Event.Type == event.TLSHello:
		when = append(when, fmt.Sprintf("  fields.sni: %q", a.Destination))
	default:
		when = append(when, fmt.Sprintf("  fields.dst_name: %q", a.Destination))
	}
	name := strings.Map(func(r rune) rune {
		if r < ' ' || r == '"' || r == '\\' {
			return -1
		}
		return r
	}, fmt.Sprintf("False positive of %s (alert %s)", a.RuleID, a.ID))
	return fmt.Sprintf(ruleTemplate, id, strconv.Quote(name), 150, strings.Join(when, "\n"), "allow"), true
}

func isAddr(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

var ownerIDRE = regexp.MustCompile(`^R-(\d{4})$`)

// nextRuleID is the first R-1000 or above after every stored rule's and
// pending proposal's ID.
func (s *Server) nextRuleID(ctx context.Context) (string, error) {
	_, rows, err := s.o.Rules.Rules(ctx)
	if err != nil {
		return "", err
	}
	props, err := s.o.Store.PendingProposals(ctx, maxProposalsShown)
	if err != nil {
		return "", err
	}
	ids := make([]string, 0, len(rows)+len(props))
	for _, row := range rows {
		ids = append(ids, row.ID)
	}
	for _, p := range props {
		ids = append(ids, p.RuleID)
	}
	n := 999
	for _, id := range ids {
		if m := ownerIDRE.FindStringSubmatch(id); m != nil {
			if v, _ := strconv.Atoi(m[1]); v > n {
				n = v
			}
		}
	}
	return fmt.Sprintf("R-%04d", n+1), nil
}

// ruleExists reports whether a stored rule has id.
func (s *Server) ruleExists(ctx context.Context, id string) (bool, error) {
	_, rows, err := s.o.Rules.Rules(ctx)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(rows, func(r store.RuleRow) bool { return r.ID == id }), nil
}

// maxProposalsShown bounds the pending proposals read for a page.
const maxProposalsShown = 200

// ruleSave stores a new or edited rule after validating the whole set.
func (s *Server) ruleSave(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	body := r.PostFormValue("body")
	pathID := r.PathValue("id")
	rule, err := rules.ParseRule("the rule", []byte(body))
	if err == nil && pathID != "" && rule.ID != pathID {
		err = fmt.Errorf("the rule's id is %s; this page edits %s (use New rule for another id)", rule.ID, pathID)
	}
	if err == nil && pathID == "" {
		// A new rule never replaces one: editing goes through the rule's
		// own page.
		var exists bool
		if exists, err = s.ruleExists(ctx, rule.ID); err == nil && exists {
			err = fmt.Errorf("a rule with id %s exists; edit it on its own page, or pick another id", rule.ID)
		}
	}
	if err == nil {
		if rule.SeedVersion != 0 {
			err = errors.New("seed_version is set only in shipped seed files; remove it")
		} else {
			_, err = s.o.Rules.Put(context.WithoutCancel(ctx), sessionOf(r).user, rule)
		}
	}
	if err != nil {
		if pathID == "" {
			s.render(w, r, http.StatusUnprocessableEntity, "rule_new", page{Title: "New rule", Nav: "rules", Error: err.Error(),
				Data: map[string]any{"Body": body}})
			return
		}
		views, verr := s.ruleViews(ctx)
		if verr != nil {
			s.fail(w, r, verr)
			return
		}
		i := slices.IndexFunc(views, func(v ruleView) bool { return v.Row.ID == pathID })
		if i < 0 {
			s.fail(w, r, rules.ErrNoRule)
			return
		}
		s.renderRule(w, r, http.StatusUnprocessableEntity, views[i], body, err.Error())
		return
	}
	back(w, r, "/rules/"+rule.ID, "rule")
}

func (s *Server) ruleEnabled(w http.ResponseWriter, r *http.Request) {
	on := r.PostFormValue("on") == "true"
	id := r.PathValue("id")
	if _, err := s.o.Rules.SetEnabled(context.WithoutCancel(r.Context()), sessionOf(r).user, id, on); err != nil {
		s.fail(w, r, err)
		return
	}
	back(w, r, "/rules", "enabled")
}

func (s *Server) ruleAcceptSeed(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.o.Rules.AcceptSeed(context.WithoutCancel(r.Context()), sessionOf(r).user, id); err != nil {
		s.fail(w, r, err)
		return
	}
	back(w, r, "/rules/"+id, "seed")
}

// Dry-run bounds: hours back, events read, changes listed. One dry run
// runs at a time: each holds its events and two engines in memory.
const (
	maxDryRunHours  = 168
	maxDryRunEvents = 10000
	maxDryRunShown  = 100
)

var dryRunning = make(chan struct{}, 1)

// dryRun runs the stored rules with the edited rule in place over the
// stored events of the last hours, and shows what would change.
func (s *Server) dryRun(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	hours, err := strconv.Atoi(r.PostFormValue("hours"))
	if err != nil || hours < 1 || hours > maxDryRunHours {
		hours = 24
	}
	labels, err := s.deviceLabels(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	data := map[string]any{"Hours": hours}
	// Problems are part of the answer, with status 200: HTMX does not
	// swap error responses in, and the owner must see what went wrong.
	render := func(_ int, msg string) {
		s.render(w, r, http.StatusOK, "dryrun", page{Title: "Dry run", Nav: "rules", Error: msg, Labels: labels, Data: data})
	}
	select {
	case dryRunning <- struct{}{}:
		defer func() { <-dryRunning }()
	default:
		render(http.StatusTooManyRequests, "Another dry run is under way; try again when it is done.")
		return
	}
	rule, err := rules.ParseRule("the rule", []byte(r.PostFormValue("body")))
	if err != nil {
		render(http.StatusUnprocessableEntity, err.Error())
		return
	}
	if s.o.Tier1 == nil || s.o.Tier1() == nil {
		render(http.StatusServiceUnavailable, "Tier 1 is not running")
		return
	}
	tier1 := s.o.Tier1()
	// The stored set is what Tier 1 runs, or will from its next event.
	storedRules, _, err := s.o.Rules.Rules(ctx)
	if err != nil {
		s.log.Error("dry run: stored rules not read", "err", err)
		render(http.StatusInternalServerError, "The stored rules could not be read.")
		return
	}
	current, err := rules.Compile(storedRules)
	if err != nil {
		current = tier1.Current()
	}
	list := slices.DeleteFunc(current.Rules(), func(x rules.Rule) bool { return x.ID == rule.ID })
	rule.SeedVersion = 0
	next, err := rules.Compile(append(list, rule))
	if err != nil {
		render(http.StatusUnprocessableEntity, err.Error())
		return
	}
	stored, err := s.o.Store.RecentEvents(ctx, s.now().Add(-time.Duration(hours)*time.Hour), maxDryRunEvents)
	if err != nil {
		s.log.Error("dry run: stored events not read", "err", err)
		render(http.StatusInternalServerError, "The stored events could not be read.")
		return
	}
	evs := make([]event.Event, 0, len(stored))
	for _, se := range stored {
		var e event.Event
		if json.Unmarshal(se.Data, &e) == nil {
			evs = append(evs, e)
		}
	}
	data["Result"] = rules.DryRun(current, next, tier1.Sets(), evs, maxDryRunShown)
	data["Truncated"] = len(stored) == maxDryRunEvents
	data["Warnings"] = next.Warnings()
	render(http.StatusOK, "")
}

// proposalDecide approves (the rule goes in through Put, validated) or
// rejects a pending proposal.
func (s *Server) proposalDecide(w http.ResponseWriter, r *http.Request) {
	ctx := context.WithoutCancel(r.Context())
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad proposal id", http.StatusBadRequest)
		return
	}
	user := sessionOf(r).user
	if strings.HasSuffix(r.URL.Path, "/reject") {
		if err := s.o.Store.SetProposalStatus(ctx, id, "rejected", s.now(), user); err != nil {
			s.fail(w, r, err)
			return
		}
		back(w, r, "/rules", "rejected")
		return
	}
	p, ok, err := s.o.Store.Proposal(ctx, id)
	if err == nil && (!ok || p.Status != "pending") {
		err = store.ErrNoProposal
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rule, err := rules.ParseRule("proposal", []byte(p.Body))
	if err == nil && rule.Verdict == rules.Allow {
		err = errors.New("an allow rule from the agent is never applied (SPEC section 10)")
	}
	if err == nil {
		// A proposal never replaces a rule, the owner's or a seed.
		var exists bool
		if exists, err = s.ruleExists(ctx, rule.ID); err == nil && exists {
			err = fmt.Errorf("a rule with id %s exists now; reject the proposal, or write the rule yourself", rule.ID)
		}
	}
	if err == nil {
		_, err = s.o.Rules.Put(ctx, user, rule)
	}
	if err != nil {
		http.Error(w, "the proposal cannot be applied: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if err := s.o.Store.SetProposalStatus(ctx, id, "approved", s.now(), user); err != nil {
		s.fail(w, r, err)
		return
	}
	back(w, r, "/rules", "approved")
}

// ---- Connectors -----------------------------------------------------------

type connectorView struct {
	ID, Kind, Why string
	Hosts         []string
	Enabled       bool
	State         store.ConnectorState
	QuotaPerDay   int
}

func (s *Server) connectorViews(ctx context.Context) ([]connectorView, error) {
	states, err := s.o.Store.ConnectorStates(ctx)
	if err != nil {
		return nil, err
	}
	byID := map[string]store.ConnectorState{}
	for _, st := range states {
		byID[st.ID] = st
	}
	var out []connectorView
	if s.o.Connectors == nil {
		return out, nil
	}
	for _, id := range s.o.Connectors.IDs() {
		c, _ := s.o.Connectors.Get(id)
		out = append(out, connectorView{ID: id, Kind: c.Kind, Hosts: c.Hosts, Enabled: c.Enabled(), Why: c.Why(),
			State: byID[id], QuotaPerDay: c.Quota.PerDay})
	}
	return out, nil
}

func (s *Server) connectorList(w http.ResponseWriter, r *http.Request) {
	views, err := s.connectorViews(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var warnings []string
	if s.o.Feeds != nil {
		for _, f := range s.o.Feeds() {
			if f.LastError != "" {
				warnings = append(warnings, f.ID+": "+f.LastError)
			}
		}
	}
	s.render(w, r, http.StatusOK, "connectors", page{Title: "Connectors", Nav: "connectors", Notice: notice(r), Data: map[string]any{
		"Connectors": views, "Warnings": warnings,
	}})
}

func (s *Server) connectorEnabled(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	on := r.PostFormValue("on") == "true"
	if s.o.Connectors == nil {
		http.Error(w, "no connector registry", http.StatusServiceUnavailable)
		return
	}
	if _, ok := s.o.Connectors.Get(id); !ok {
		http.Error(w, "no such connector", http.StatusNotFound)
		return
	}
	if err := s.o.Store.SetConnectorEnabled(context.WithoutCancel(r.Context()), id, on, s.now(), sessionOf(r).user); err != nil {
		s.fail(w, r, err)
		return
	}
	_ = s.o.Connectors.SetEnabled(id, on)
	back(w, r, "/connectors", "connector")
}

// ---- Agent ----------------------------------------------------------------

// Bounds on the Agent page's lists.
const (
	maxReviewsShown = 50
	maxFailedShown  = 20
)

// reviewView is one of the agent's jobs, with the names the page shows.
type reviewView struct {
	store.AgentReview
	// Device has its label of now, or of when it was judged if it is no
	// longer in the inventory.
	Device      deviceRef
	Destination destRef
}

func (s *Server) recentReviews(ctx context.Context, labels map[string]string, failed bool, limit int) ([]reviewView, error) {
	rows, err := s.o.Store.RecentReviews(ctx, failed, limit)
	if err != nil {
		return nil, err
	}
	out := make([]reviewView, 0, len(rows))
	for _, row := range rows {
		label, known := labels[row.Event.DeviceMAC]
		v := reviewView{AgentReview: row, Device: deviceRef{MAC: row.Event.DeviceMAC, Label: label}}
		var e event.Event
		if json.Unmarshal(row.Event.Data, &e) == nil {
			v.Destination = destOf(labels, alert.Destination(&e), &e)
			if !known && e.Device != nil {
				v.Device.Label = e.Device.Label
			}
		}
		out = append(out, v)
	}
	return out, nil
}

func (s *Server) agentPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now().UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	calls, tokens, err := s.o.Store.LLMUsageTotals(ctx, day, day.Add(24*time.Hour))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	disp, err := s.o.Store.Dispositions(ctx, now.Add(-24*time.Hour))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	labels, err := s.deviceLabels(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	reviews, err := s.recentReviews(ctx, labels, false, maxReviewsShown)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	failed, err := s.recentReviews(ctx, labels, true, maxFailedShown)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	data := map[string]any{"Calls": calls, "Tokens": tokens, "LLM": s.o.Config.LLM, "Dispositions": disp, "Reviews": reviews, "Failed": failed}
	if s.o.Agent != nil {
		if st, ok := s.o.Agent(); ok {
			b, _ := json.Marshal(st)
			data["Stats"] = string(b)
		}
	}
	s.render(w, r, http.StatusOK, "agent", page{Title: "Agent", Nav: "agent", Data: data})
}

// ---- Settings -------------------------------------------------------------

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	s.renderSettings(w, r, http.StatusOK, "")
}

func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	log, err := s.o.Store.AuditTail(r.Context(), 100)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	type auditView struct {
		store.AuditEntry
		DetailJSON string
	}
	views := make([]auditView, len(log))
	for i, a := range log {
		b, _ := json.Marshal(a.Detail)
		views[i] = auditView{a, string(b)}
	}
	var chans []string
	for _, c := range s.o.Channels {
		chans = append(chans, c.Notifier.Name())
	}
	s.render(w, r, status, "settings", page{Title: "Settings", Nav: "settings", Error: errMsg, Notice: notice(r), Data: map[string]any{
		"Audit": views, "Channels": chans, "Retention": s.o.Config.Retention, "Dashboard": s.cfg,
	}})
}

// passwordChange needs the current password, and wrong guesses count
// against the same limits as sign-in, so a stolen session cannot try
// passwords without end.
func (s *Server) passwordChange(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sess := sessionOf(r)
	cur, next, again := r.PostFormValue("current"), r.PostFormValue("new"), r.PostFormValue("again")
	u, ok, err := s.o.Store.User(ctx, sess.user)
	if err == nil && !ok {
		err = store.ErrNoUser
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	keys := []string{clientKey(r), "user:" + sess.user}
	if wait, ok := s.lim.begin(keys...); !ok {
		w.Header().Set("Retry-After", fmt.Sprint(int(wait.Seconds())+1))
		s.renderSettings(w, r, http.StatusTooManyRequests, "Too many wrong passwords. Try again later.")
		return
	}
	good, err := verifyPassword(ctx, cur, u.Hash)
	if err != nil && notChecked(err) {
		s.lim.end(attemptNotChecked, keys...)
		s.renderSettings(w, r, http.StatusServiceUnavailable, ErrBusy.Error())
		return
	}
	if !good {
		s.failedLogin(ctx, keys, clientIP(r), true)
		s.renderSettings(w, r, http.StatusUnprocessableEntity, "The current password is wrong.")
		return
	}
	s.lim.end(attemptSucceeded, keys...)
	if next != again {
		s.renderSettings(w, r, http.StatusUnprocessableEntity, "The new passwords differ.")
		return
	}
	hash, err := HashPassword(ctx, next)
	if err != nil {
		s.renderSettings(w, r, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := s.o.Store.SetPassword(context.WithoutCancel(ctx), sess.user, hash, s.now(), sess.user, sess.hash); err != nil {
		s.fail(w, r, err)
		return
	}
	back(w, r, "/settings", "password")
}

func (s *Server) notifierTest(w http.ResponseWriter, r *http.Request) {
	name := r.PostFormValue("name")
	i := slices.IndexFunc(s.o.Channels, func(c alert.Channel) bool { return c.Notifier.Name() == name })
	if i < 0 {
		http.Error(w, "no such notifier", http.StatusNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	if err := s.o.Channels[i].Notifier.Notify(ctx, alert.Notification{Kind: alert.KindTest, Sent: s.now()}); err != nil {
		s.renderSettings(w, r, http.StatusBadGateway, "The test notification failed: "+err.Error())
		return
	}
	back(w, r, "/settings", "sent")
}
