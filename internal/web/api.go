package web

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/identity"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// The JSON API (SPEC section 13) mirrors the pages' data. It is read-only:
// every change goes through the pages, with their CSRF tokens and audit
// entries. It needs a signed-in session, like the pages.

type apiAlert struct {
	ID           string          `json:"id"`
	Created      time.Time       `json:"created"`
	Updated      time.Time       `json:"updated"`
	First        time.Time       `json:"first"`
	Last         time.Time       `json:"last"`
	Device       string          `json:"device_mac,omitempty"`
	Rule         string          `json:"rule_id"`
	RuleVersion  int             `json:"rule_version,omitempty"`
	Destination  string          `json:"destination,omitempty"`
	Severity     string          `json:"severity"`
	State        string          `json:"state"`
	Source       string          `json:"source"`
	Count        int             `json:"count"`
	FirstEventID string          `json:"first_event_id,omitempty"`
	LastEventID  string          `json:"last_event_id,omitempty"`
	Reason       string          `json:"reason,omitempty"`
	Feedback     string          `json:"feedback,omitempty"`
	Tags         []string        `json:"tags,omitempty"`
	Agent        json.RawMessage `json:"agent,omitempty"`
	Event        json.RawMessage `json:"event,omitempty"`
}

func (s *Server) apiAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.AlertFilter{Limit: 500}
	if v := q.Get("state"); alert.State(v).Valid() {
		f.State = v
	}
	if v := q.Get("severity"); alert.Severity(v).Rank() > 0 {
		f.Severity = v
	}
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 && n <= 5000 {
		f.Limit = n
	}
	rows, err := s.o.Store.Alerts(r.Context(), f)
	if err != nil {
		apiError(w, err)
		return
	}
	out := make([]apiAlert, len(rows))
	for i, a := range rows {
		out[i] = apiAlert{ID: a.ID, Created: a.Created, Updated: a.Updated, First: a.First, Last: a.Last, Device: a.DeviceMAC,
			Rule: a.RuleID, RuleVersion: a.RuleVersion, Destination: a.Destination, Severity: a.Severity, State: a.State,
			Source: a.Source, Count: a.Count, FirstEventID: a.FirstEventID, LastEventID: a.LastEventID, Reason: a.Reason,
			Feedback: a.Feedback, Tags: a.Tags, Agent: raw(a.Agent), Event: raw(a.Event)}
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": out})
}

func raw(b []byte) json.RawMessage {
	if len(b) == 0 || !json.Valid(b) {
		return nil
	}
	return json.RawMessage(b)
}

func apiError(w http.ResponseWriter, err error) {
	writeJSON(w, errStatus(err), map[string]string{"error": err.Error()})
}

type apiDevice struct {
	MAC         string `json:"mac"`
	Vendor      string `json:"vendor,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	Class       string `json:"class"`
	ClassSource string `json:"class_source"`
	Label       string `json:"label,omitempty"`
	Model       string `json:"model,omitempty"`
	// Detected is what the device announces about itself.
	Detected     identity.Identity `json:"detected,omitzero"`
	Services     []string          `json:"services,omitempty"`
	FirstSeen    time.Time         `json:"first_seen"`
	LastSeen     time.Time         `json:"last_seen"`
	LearningTill time.Time         `json:"learning_until"`
	IPs          []store.IPSeen    `json:"-"`
	Addresses    []map[string]any  `json:"addresses"`
}

func (s *Server) apiDevices(w http.ResponseWriter, r *http.Request) {
	devs, err := s.o.Store.Devices(r.Context())
	if err != nil {
		apiError(w, err)
		return
	}
	out := make([]apiDevice, len(devs))
	for i, d := range devs {
		a := apiDevice{MAC: d.MAC, Vendor: d.Vendor, Hostname: d.Hostname, Class: d.Class, ClassSource: d.ClassSource,
			Label: d.Label, Model: d.Model, Detected: d.Detected, Services: d.Services, FirstSeen: d.FirstSeen, LastSeen: d.LastSeen,
			LearningTill: d.LearningUntil, Addresses: []map[string]any{}}
		for _, ip := range d.IPs {
			a.Addresses = append(a.Addresses, map[string]any{"ip": ip.IP.String(), "last_seen": ip.LastSeen})
		}
		out[i] = a
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

func (s *Server) apiRules(w http.ResponseWriter, r *http.Request) {
	views, err := s.ruleViews(r.Context())
	if err != nil {
		apiError(w, err)
		return
	}
	type apiRule struct {
		ID          string    `json:"id"`
		Name        string    `json:"name,omitempty"`
		Enabled     bool      `json:"enabled"`
		Priority    int       `json:"priority"`
		Verdict     string    `json:"verdict,omitempty"`
		Severity    string    `json:"severity,omitempty"`
		Version     int       `json:"version"`
		Origin      string    `json:"origin"`
		SeedVersion int       `json:"seed_version,omitempty"`
		Edited      bool      `json:"edited"`
		NewerSeed   int       `json:"newer_seed,omitempty"`
		Valid       bool      `json:"valid"`
		Body        string    `json:"body"`
		Updated     time.Time `json:"updated"`
	}
	out := make([]apiRule, len(views))
	for i, v := range views {
		out[i] = apiRule{ID: v.Row.ID, Name: v.Rule.Name, Enabled: v.Rule.Enabled, Priority: v.Rule.Priority,
			Verdict: string(v.Rule.Verdict), Severity: string(v.Rule.Severity), Version: v.Row.Version, Origin: v.Row.Origin,
			SeedVersion: v.Row.SeedVersion, Edited: v.Row.Edited, NewerSeed: v.Row.NewerSeed, Valid: v.OK, Body: v.Body,
			Updated: v.Row.UpdatedAt}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": out})
}

func (s *Server) apiConnectors(w http.ResponseWriter, r *http.Request) {
	views, err := s.connectorViews(r.Context())
	if err != nil {
		apiError(w, err)
		return
	}
	type apiConnector struct {
		ID          string    `json:"id"`
		Kind        string    `json:"kind"`
		Hosts       []string  `json:"hosts"`
		Enabled     bool      `json:"enabled"`
		Off         string    `json:"off,omitempty"`
		LastAttempt time.Time `json:"last_attempt"`
		LastSuccess time.Time `json:"last_success"`
		LastError   string    `json:"last_error,omitempty"`
		Entries     int       `json:"entries"`
		QuotaUsed   int       `json:"quota_used"`
		QuotaPerDay int       `json:"quota_per_day,omitempty"`
	}
	out := make([]apiConnector, len(views))
	for i, v := range views {
		out[i] = apiConnector{ID: v.ID, Kind: v.Kind, Hosts: v.Hosts, Enabled: v.Enabled, Off: v.Why,
			LastAttempt: v.State.LastAttempt, LastSuccess: v.State.LastSuccess, LastError: v.State.LastError,
			Entries: v.State.Entries, QuotaUsed: v.State.QuotaUsed, QuotaPerDay: v.QuotaPerDay}
	}
	writeJSON(w, http.StatusOK, map[string]any{"connectors": out})
}

// apiMetrics returns per-minute rollups over the last hours (1 to 168),
// summed into at most 288 buckets: {"buckets": [unix seconds...],
// "series": {"events/flow_start": [...], ...}}.
func (s *Server) apiMetrics(w http.ResponseWriter, r *http.Request) {
	hours, err := strconv.Atoi(r.URL.Query().Get("hours"))
	if err != nil || hours < 1 || hours > 168 {
		hours = 24
	}
	to := s.now().Truncate(time.Minute).Add(time.Minute)
	from := to.Add(-time.Duration(hours) * time.Hour)
	rows, err := s.o.Store.Rollups(r.Context(), from, to)
	if err != nil {
		apiError(w, err)
		return
	}
	const points = 288
	step := time.Duration(hours) * time.Hour / points
	buckets := make([]int64, points)
	for i := range buckets {
		buckets[i] = from.Add(time.Duration(i) * step).Unix()
	}
	series := map[string][]int64{}
	for _, row := range rows {
		i := int(row.Minute.Sub(from) / step)
		if i < 0 || i >= points {
			continue
		}
		k := row.Metric + "/" + row.Key
		if series[k] == nil {
			if len(series) >= 64 {
				continue // bounded: the metrics have few keys
			}
			series[k] = make([]int64, points)
		}
		series[k][i] += row.Value
	}
	keys := slices.Sorted(mapKeys(series))
	writeJSON(w, http.StatusOK, map[string]any{"hours": hours, "buckets": buckets, "keys": keys, "series": series})
}

func (s *Server) apiHealth(w http.ResponseWriter, r *http.Request) {
	var h Health
	if s.o.Health != nil {
		h = s.o.Health()
	}
	if h.Warnings == nil {
		h.Warnings = []string{}
	}
	writeJSON(w, http.StatusOK, h)
}
