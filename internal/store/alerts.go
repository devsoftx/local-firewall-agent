package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Alert states (SPEC section 11).
const (
	AlertOpen         = "open"
	AlertAcknowledged = "acknowledged"
	AlertMuted        = "muted"
	AlertClosed       = "closed"
)

// Alert sources: what made the alert.
const (
	SourceTier1    = "tier1"    // a Tier 1 alert verdict
	SourceAgent    = "agent"    // a suspicious or malicious Tier 2 verdict
	SourceFallback = "fallback" // an escalation without a Tier 2 verdict (invariant I3)
	SourceOverflow = "overflow" // the dispatcher's input was full (invariant I8)
)

// Errors from SetAlertState.
var (
	ErrNoAlert     = errors.New("no such alert")
	ErrAlertClosed = errors.New("the alert is closed")
)

// AlertRow is an alerts row.
type AlertRow struct {
	ID               string
	Created, Updated time.Time // the dispatcher's clock
	First, Last      time.Time // event time of the first and the latest event
	DeviceMAC        string
	RuleID           string
	RuleVersion      int
	Destination      string
	Severity         string
	State            string
	StateChanged     time.Time // zero until the owner changes the state
	Source           string
	Count            int
	FirstEventID     string
	LastEventID      string
	Event            []byte // the first event as JSON; nil for overflow
	Tags             []string
	Reason           string
	Agent            []byte // Tier 2's verdict as JSON; nil when none
	Feedback         string // '' or FeedbackFalsePositive: the owner's
}

// FeedbackFalsePositive is the owner's feedback that an alert was wrong.
const FeedbackFalsePositive = "false_positive"

// Audit actions for alerts.
const (
	ActionAlertState    = "alert.state"
	ActionAlertFeedback = "alert.feedback"
)

// SaveAlerts writes alerts as one transaction and waits for the commit.
// Each row is the alert as the dispatcher holds it: a new alert is
// inserted, and an existing one gets the row's latest event, count,
// severity, source, reason and verdict. The count never goes back, and
// the state is left alone, since the owner may have changed it meanwhile.
// Because every write carries the whole row, a write that failed is
// repaired by the next one.
func (s *Store) SaveAlerts(ctx context.Context, rows []AlertRow) error {
	for start := 0; start < len(rows); start += maxBatchRows {
		part := rows[start:min(start+maxBatchRows, len(rows))]
		args := make([][]any, len(part))
		for i, a := range part {
			tags, err := json.Marshal(nonNil(a.Tags))
			if err != nil {
				return err
			}
			if a.State == "" {
				a.State = AlertOpen
			}
			args[i] = []any{a.ID, ms(a.Created), ms(a.Updated), ms(a.First), ms(a.Last), a.DeviceMAC, a.RuleID, a.RuleVersion,
				a.Destination, a.Severity, a.State, msOrZero(a.StateChanged), a.Source, max(a.Count, 1), a.FirstEventID,
				a.LastEventID, string(a.Event), string(tags), a.Reason, string(a.Agent)}
		}
		err := s.submit(ctx, op{rows: len(part), now: true, apply: func(ctx context.Context, tx *sql.Tx) error {
			for _, a := range args {
				// Every right-hand side reads the stored row as it was.
				if _, err := tx.ExecContext(ctx, `INSERT INTO alerts (id, created, updated, first_ts, last_ts, device_mac, rule_id,
						rule_version, destination, severity, state, state_changed, source, count, first_event_id, last_event_id,
						event, tags, reason, agent)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
					ON CONFLICT (id) DO UPDATE SET updated = excluded.updated,
						last_event_id = CASE WHEN excluded.last_ts >= alerts.last_ts THEN excluded.last_event_id ELSE alerts.last_event_id END,
						last_ts = MAX(alerts.last_ts, excluded.last_ts), count = MAX(alerts.count, excluded.count),
						rule_version = MAX(alerts.rule_version, excluded.rule_version), severity = excluded.severity,
						source = excluded.source, reason = excluded.reason,
						agent = CASE WHEN excluded.agent <> '' THEN excluded.agent ELSE alerts.agent END`, a...); err != nil {
					return err
				}
			}
			return nil
		}}, true)
		if err != nil {
			return err
		}
	}
	return nil
}

// SetAlertState changes an alert's state and logs the change in the audit
// log, in one transaction, and waits for the commit. A closed alert stays
// closed: ErrAlertClosed. An unknown ID is ErrNoAlert.
func (s *Store) SetAlertState(ctx context.Context, id, state string, at time.Time, actor string) error {
	switch state {
	case AlertOpen, AlertAcknowledged, AlertMuted, AlertClosed:
	default:
		return fmt.Errorf("alert state %q is not one of open, acknowledged, muted, closed", state)
	}
	var outcome error
	err := s.submit(ctx, op{rows: 1, now: true, apply: func(ctx context.Context, tx *sql.Tx) error {
		outcome = nil // a failed batch runs this again on its own
		var cur string
		switch err := tx.QueryRowContext(ctx, `SELECT state FROM alerts WHERE id = ?`, id).Scan(&cur); {
		case errors.Is(err, sql.ErrNoRows):
			outcome = ErrNoAlert
			return nil
		case err != nil:
			return err
		}
		if cur == AlertClosed {
			outcome = ErrAlertClosed
			return nil
		}
		if cur == state {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE alerts SET state = ?, state_changed = ?, updated = ? WHERE id = ?`,
			state, ms(at), ms(at), id); err != nil {
			return err
		}
		return insertAudit(ctx, tx, AuditEntry{TS: at, Actor: actor, Action: ActionAlertState, Target: id,
			Detail: map[string]any{"from": cur, "to": state}})
	}}, true)
	if err != nil {
		return err
	}
	return outcome
}

// SetAlertFeedback records the owner's feedback on an alert, with its
// audit entry, and waits for the commit.
func (s *Store) SetAlertFeedback(ctx context.Context, id, feedback string, at time.Time, actor string) error {
	if feedback != "" && feedback != FeedbackFalsePositive {
		return fmt.Errorf("alert feedback %q is not false_positive", feedback)
	}
	var outcome error
	err := s.submit(ctx, op{rows: 2, now: true, apply: func(ctx context.Context, tx *sql.Tx) error {
		outcome = nil
		res, err := tx.ExecContext(ctx, `UPDATE alerts SET feedback = ?, updated = ? WHERE id = ?`, feedback, ms(at), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			outcome = ErrNoAlert
			return nil
		}
		return insertAudit(ctx, tx, AuditEntry{TS: at, Actor: actor, Action: ActionAlertFeedback, Target: id,
			Detail: map[string]any{"feedback": feedback}})
	}}, true)
	if err != nil {
		return err
	}
	return outcome
}

// AlertFilter selects alerts. Zero values select everything.
type AlertFilter struct {
	State    string    // one state, or "" for all
	NotState string    // exclude one state
	Since    time.Time // last_ts at or after
	Severity string    // one severity, or "" for all
	Rule     string    // one rule ID, or "" for all
	Device   string    // one device MAC, or "" for all
	Limit    int       // 0: no limit
}

// Alerts returns the alerts f selects, the latest first.
func (s *Store) Alerts(ctx context.Context, f AlertFilter) ([]AlertRow, error) {
	var where []string
	var args []any
	if f.State != "" {
		where, args = append(where, "state = ?"), append(args, f.State)
	}
	if f.NotState != "" {
		where, args = append(where, "state <> ?"), append(args, f.NotState)
	}
	if !f.Since.IsZero() {
		where, args = append(where, "last_ts >= ?"), append(args, ms(f.Since))
	}
	for _, c := range [][2]string{{"severity", f.Severity}, {"rule_id", f.Rule}, {"device_mac", f.Device}} {
		if c[1] != "" {
			where, args = append(where, c[0]+" = ?"), append(args, c[1])
		}
	}
	tail := ""
	if len(where) > 0 {
		tail = " WHERE " + strings.Join(where, " AND ")
	}
	tail += " ORDER BY last_ts DESC, id DESC"
	if f.Limit > 0 {
		tail, args = tail+" LIMIT ?", append(args, f.Limit)
	}
	return s.queryAlerts(ctx, tail, args...)
}

// Alert returns the alert with id.
func (s *Store) Alert(ctx context.Context, id string) (AlertRow, bool, error) {
	list, err := s.queryAlerts(ctx, " WHERE id = ?", id)
	if err != nil || len(list) == 0 {
		return AlertRow{}, false, err
	}
	return list[0], true, nil
}

func (s *Store) queryAlerts(ctx context.Context, tail string, args ...any) ([]AlertRow, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT id, created, updated, first_ts, last_ts, device_mac, rule_id, rule_version,
			destination, severity, state, state_changed, source, count, first_event_id, last_event_id, event, tags, reason, agent,
			feedback
		FROM alerts`+tail, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertRow
	for rows.Next() {
		var a AlertRow
		var created, updated, first, last, changed int64
		var ev, tags, agent string
		if err := rows.Scan(&a.ID, &created, &updated, &first, &last, &a.DeviceMAC, &a.RuleID, &a.RuleVersion,
			&a.Destination, &a.Severity, &a.State, &changed, &a.Source, &a.Count, &a.FirstEventID, &a.LastEventID,
			&ev, &tags, &a.Reason, &agent, &a.Feedback); err != nil {
			return nil, err
		}
		a.Created, a.Updated, a.First, a.Last = fromMS(created), fromMS(updated), fromMS(first), fromMS(last)
		if changed != 0 {
			a.StateChanged = fromMS(changed)
		}
		if ev != "" {
			a.Event = []byte(ev)
		}
		if agent != "" {
			a.Agent = []byte(agent)
		}
		if err := json.Unmarshal([]byte(tags), &a.Tags); err != nil {
			return nil, fmt.Errorf("alert %s: tags: %w", a.ID, err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func msOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return ms(t)
}
