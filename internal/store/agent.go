package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// Tier 2 dispositions (agent_results.disposition).
const (
	Alerted          = "alerted"            // a suspicious or malicious verdict became an alert
	DismissedByAgent = "dismissed_by_agent" // a benign verdict; the event stays stored and visible (I2)
	Fallback         = "fallback"           // no usable verdict: the rule's severity alerted (I3)
)

// AgentResult is what Tier 2 did with one escalated event: an
// agent_results row, and the Tier 2 verdicts row that goes with it.
type AgentResult struct {
	// Event is stored as well, in case Tier 1's copy was dropped from the
	// bulk channel (SPEC section 12: Tier 2 verdicts go with their events).
	Event             EventRow
	JobID             string
	TS                time.Time
	Disposition       string
	Verdict           string // benign | suspicious | malicious; empty for the fallback
	Severity          string
	Confidence        float64
	Summary           string
	Evidence          []string
	RecommendedAction string
	Reason            string
	Model             string
	RuleID            string
	RuleVersion       int
}

// SaveAgentResults queues Tier 2's results with their events and verdicts
// on the priority channel. It waits for room in the channel, not for the
// commit, which comes with the next batch (Sync waits for it).
func (s *Store) SaveAgentResults(ctx context.Context, results []AgentResult) error {
	const per = maxBatchRows / 3
	for start := 0; start < len(results); start += per {
		part := results[start:min(start+per, len(results))]
		err := s.submit(ctx, op{rows: 3 * len(part), apply: func(ctx context.Context, tx *sql.Tx) error {
			for _, r := range part {
				if err := saveAgentResult(ctx, tx, r); err != nil {
					return err
				}
			}
			return nil
		}}, false)
		if err != nil {
			return err
		}
	}
	return nil
}

func saveAgentResult(ctx context.Context, tx *sql.Tx, r AgentResult) error {
	e := r.Event
	if _, err := tx.ExecContext(ctx, `INSERT INTO events (id, ts, type, direction, device_mac, data) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO NOTHING`, e.ID, ms(e.TS), e.Type, e.Direction, e.DeviceMAC, string(e.Data)); err != nil {
		return err
	}
	verdict := r.Verdict
	if r.Disposition == Fallback {
		verdict = "unavailable"
	}
	v := VerdictRow{EventID: e.ID, Tier: 2, Verdict: verdict, Severity: r.Severity, RuleID: r.RuleID, RuleVersion: r.RuleVersion, TS: r.TS}
	if err := insertVerdict(ctx, tx, v); err != nil {
		return err
	}
	evidence, err := json.Marshal(nonNil(r.Evidence))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO agent_results (event_id, job_id, ts, disposition, verdict, severity, confidence,
			summary, evidence, recommended_action, reason, model)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (event_id) DO NOTHING`,
		e.ID, r.JobID, ms(r.TS), r.Disposition, r.Verdict, r.Severity, r.Confidence, r.Summary, string(evidence),
		r.RecommendedAction, r.Reason, r.Model)
	return err
}

// AgentResults returns every stored Tier 2 result, oldest first, with
// only the event's ID, time, type and device filled in.
func (s *Store) AgentResults(ctx context.Context) ([]AgentResult, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT a.event_id, e.ts, e.type, e.device_mac, a.job_id, a.ts, a.disposition, a.verdict,
			a.severity, a.confidence, a.summary, a.evidence, a.recommended_action, a.reason, a.model,
			COALESCE(v.rule_id, ''), COALESCE(v.rule_version, 0)
		FROM agent_results a JOIN events e ON e.id = a.event_id
		LEFT JOIN verdicts v ON v.event_id = a.event_id AND v.tier = 2
		ORDER BY a.ts, a.event_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentResult
	for rows.Next() {
		var r AgentResult
		var ets, ts int64
		var evidence string
		if err := rows.Scan(&r.Event.ID, &ets, &r.Event.Type, &r.Event.DeviceMAC, &r.JobID, &ts, &r.Disposition, &r.Verdict,
			&r.Severity, &r.Confidence, &r.Summary, &evidence, &r.RecommendedAction, &r.Reason, &r.Model,
			&r.RuleID, &r.RuleVersion); err != nil {
			return nil, err
		}
		r.Event.TS, r.TS = fromMS(ets), fromMS(ts)
		if err := json.Unmarshal([]byte(evidence), &r.Evidence); err != nil {
			return nil, fmt.Errorf("agent result %s evidence: %w", r.Event.ID, err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AgentReview is one Tier 2 job as the dashboard lists it: the result of
// its first event, with that event's data, and how many events share it.
type AgentReview struct {
	AgentResult
	Events int
}

// RecentReviews returns the latest limit Tier 2 jobs that ended with a
// verdict, newest first; with failed, those that did not (over the budget,
// an API error). They are two lists because an outage makes many of the
// second, which must not hide the first. Job IDs are ULIDs, so their order
// is that of time, and their index finds the latest first. Fallbacks that
// never became a job (a full queue) have no job ID and are in neither.
func (s *Store) RecentReviews(ctx context.Context, failed bool, limit int) ([]AgentReview, error) {
	rows, err := s.read.QueryContext(ctx, `WITH jobs AS (
			SELECT job_id, MIN(event_id) AS first, COUNT(*) AS events FROM agent_results
			WHERE job_id > '' AND (disposition = 'fallback') = ? GROUP BY job_id ORDER BY job_id DESC LIMIT ?)
		SELECT e.id, e.ts, e.type, e.direction, e.device_mac, e.data, a.job_id, a.ts, a.disposition, a.verdict, a.severity,
			a.confidence, a.summary, a.evidence, a.recommended_action, a.reason, a.model,
			COALESCE(v.rule_id, ''), COALESCE(v.rule_version, 0), j.events
		FROM jobs j JOIN agent_results a ON a.event_id = j.first JOIN events e ON e.id = a.event_id
		LEFT JOIN verdicts v ON v.event_id = a.event_id AND v.tier = 2
		ORDER BY j.job_id DESC`, failed, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentReview
	for rows.Next() {
		var r AgentReview
		var ets, ts int64
		var data, evidence string
		if err := rows.Scan(&r.Event.ID, &ets, &r.Event.Type, &r.Event.Direction, &r.Event.DeviceMAC, &data, &r.JobID, &ts,
			&r.Disposition, &r.Verdict, &r.Severity, &r.Confidence, &r.Summary, &evidence, &r.RecommendedAction, &r.Reason,
			&r.Model, &r.RuleID, &r.RuleVersion, &r.Events); err != nil {
			return nil, err
		}
		r.Event.TS, r.TS, r.Event.Data = fromMS(ets), fromMS(ts), []byte(data)
		if err := json.Unmarshal([]byte(evidence), &r.Evidence); err != nil {
			return nil, fmt.Errorf("agent result %s evidence: %w", r.Event.ID, err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LLMUsage is an llm_usage row: one call to the LLM.
type LLMUsage struct {
	TS           time.Time
	JobID        string
	Provider     string
	Model        string
	InputTokens  int64
	OutputTokens int64
	Latency      time.Duration
	ToolCalls    int
	Outcome      string // answer | tool_use | refusal | max_tokens | error | timeout
}

// SaveLLMUsage queues one call's row on the priority channel, without
// waiting for the commit.
func (s *Store) SaveLLMUsage(ctx context.Context, u LLMUsage) error {
	return s.submit(ctx, op{rows: 1, apply: func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO llm_usage (ts, job_id, provider, model, input_tokens, output_tokens, latency_ms,
			tool_calls, outcome) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, ms(u.TS), u.JobID, u.Provider, u.Model,
			u.InputTokens, u.OutputTokens, u.Latency.Milliseconds(), u.ToolCalls, u.Outcome)
		return err
	}}, false)
}

// LLMUsageTotals returns the calls and the tokens (input plus output)
// recorded with ts in [from, to).
func (s *Store) LLMUsageTotals(ctx context.Context, from, to time.Time) (calls int, tokens int64, err error) {
	err = s.read.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(input_tokens + output_tokens), 0)
		FROM llm_usage WHERE ts >= ? AND ts < ?`, ms(from), ms(to)).Scan(&calls, &tokens)
	return calls, tokens, err
}

// LLMUsageRows returns the calls recorded with ts in [from, to), oldest
// first.
func (s *Store) LLMUsageRows(ctx context.Context, from, to time.Time) ([]LLMUsage, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT ts, job_id, provider, model, input_tokens, output_tokens, latency_ms, tool_calls,
		outcome FROM llm_usage WHERE ts >= ? AND ts < ? ORDER BY id`, ms(from), ms(to))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LLMUsage
	for rows.Next() {
		var u LLMUsage
		var ts, latency int64
		if err := rows.Scan(&ts, &u.JobID, &u.Provider, &u.Model, &u.InputTokens, &u.OutputTokens, &latency, &u.ToolCalls,
			&u.Outcome); err != nil {
			return nil, err
		}
		u.TS, u.Latency = fromMS(ts), time.Duration(latency)*time.Millisecond
		out = append(out, u)
	}
	return out, rows.Err()
}

// PruneLLMUsage deletes calls recorded before before.
func (s *Store) PruneLLMUsage(ctx context.Context, before time.Time) (int64, error) {
	return s.pruneBatches(ctx, `DELETE FROM llm_usage WHERE id IN (SELECT id FROM llm_usage WHERE ts < ? LIMIT ?)`, before)
}

// RuleProposal is a rule_proposals row.
type RuleProposal struct {
	ID      int64
	TS      time.Time
	JobID   string
	EventID string
	RuleID  string
	Body    string // the rule as YAML
	Status  string // pending | approved | rejected
}

// SaveProposal queues a pending rule proposal on the priority channel,
// without waiting for the commit.
func (s *Store) SaveProposal(ctx context.Context, p RuleProposal) error {
	return s.submit(ctx, op{rows: 1, apply: func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO rule_proposals (ts, job_id, event_id, rule_id, body) VALUES (?, ?, ?, ?, ?)`,
			ms(p.TS), p.JobID, p.EventID, p.RuleID, p.Body)
		return err
	}}, false)
}

// Proposals returns every rule proposal, oldest first.
func (s *Store) Proposals(ctx context.Context) ([]RuleProposal, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT id, ts, job_id, event_id, rule_id, body, status FROM rule_proposals ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RuleProposal
	for rows.Next() {
		var p RuleProposal
		var ts int64
		if err := rows.Scan(&p.ID, &ts, &p.JobID, &p.EventID, &p.RuleID, &p.Body, &p.Status); err != nil {
			return nil, err
		}
		p.TS = fromMS(ts)
		out = append(out, p)
	}
	return out, rows.Err()
}

// Event returns the stored event with id and its verdicts.
func (s *Store) Event(ctx context.Context, id string) (StoredEvent, bool, error) {
	out, err := s.queryEvents(ctx, `SELECT e.id, e.ts, e.type, e.direction, e.device_mac, e.data,
			v.tier, v.verdict, v.severity, v.rule_id, v.rule_version, v.ts
		FROM events e LEFT JOIN verdicts v ON v.event_id = e.id WHERE e.id = ? ORDER BY v.tier`, id)
	if err != nil || len(out) == 0 {
		return StoredEvent{}, false, err
	}
	return out[0], true, nil
}

// DeviceEvents returns up to limit stored events of the device mac with ts
// in [from, to), newest first, with their verdicts.
func (s *Store) DeviceEvents(ctx context.Context, mac string, from, to time.Time, limit int) ([]StoredEvent, error) {
	return s.queryEvents(ctx, `SELECT e.id, e.ts, e.type, e.direction, e.device_mac, e.data,
			v.tier, v.verdict, v.severity, v.rule_id, v.rule_version, v.ts
		FROM (SELECT * FROM events WHERE device_mac = ? AND ts >= ? AND ts < ? ORDER BY ts DESC, id DESC LIMIT ?) e
		LEFT JOIN verdicts v ON v.event_id = e.id ORDER BY e.ts DESC, e.id DESC, v.tier`, mac, ms(from), ms(to), limit)
}

// RecentEvents returns up to limit stored events with ts at or after
// since, oldest first, with their verdicts (the dashboard's dry run).
func (s *Store) RecentEvents(ctx context.Context, since time.Time, limit int) ([]StoredEvent, error) {
	return s.queryEvents(ctx, `SELECT e.id, e.ts, e.type, e.direction, e.device_mac, e.data,
			v.tier, v.verdict, v.severity, v.rule_id, v.rule_version, v.ts
		FROM (SELECT * FROM events WHERE ts >= ? ORDER BY ts, id LIMIT ?) e
		LEFT JOIN verdicts v ON v.event_id = e.id ORDER BY e.ts, e.id, v.tier`, ms(since), limit)
}

// RelatedEvents returns up to limit stored events other than id within
// window of its time that share its device or its destination address,
// closest in time first.
func (s *Store) RelatedEvents(ctx context.Context, id string, window time.Duration, limit int) ([]StoredEvent, error) {
	return s.queryEvents(ctx, `WITH t AS (SELECT id, ts, device_mac, COALESCE(json_extract(data, '$.dst_ip'), '') AS dst FROM events WHERE id = ?)
		SELECT e.id, e.ts, e.type, e.direction, e.device_mac, e.data,
			v.tier, v.verdict, v.severity, v.rule_id, v.rule_version, v.ts
		FROM (SELECT ev.*, ABS(ev.ts - t.ts) AS dist FROM events ev, t
			WHERE ev.id <> t.id AND ev.ts >= t.ts - ? AND ev.ts <= t.ts + ?
				AND ((t.device_mac <> '' AND ev.device_mac = t.device_mac)
					OR (t.dst <> '' AND COALESCE(json_extract(ev.data, '$.dst_ip'), '') = t.dst))
			ORDER BY dist, ev.id LIMIT ?) e
		LEFT JOIN verdicts v ON v.event_id = e.id ORDER BY e.dist, e.id, v.tier`,
		id, window.Milliseconds(), window.Milliseconds(), limit)
}

// queryEvents runs a query that returns events joined with their
// verdicts, each event's rows next to each other.
func (s *Store) queryEvents(ctx context.Context, query string, args ...any) ([]StoredEvent, error) {
	rows, err := s.read.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredEvent
	for rows.Next() {
		var e EventRow
		var ts int64
		var data string
		var tier, version sql.NullInt64
		var verdict, severity, rule sql.NullString
		var vts sql.NullInt64
		if err := rows.Scan(&e.ID, &ts, &e.Type, &e.Direction, &e.DeviceMAC, &data,
			&tier, &verdict, &severity, &rule, &version, &vts); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].ID != e.ID {
			e.TS, e.Data = fromMS(ts), []byte(data)
			out = append(out, StoredEvent{EventRow: e})
		}
		if tier.Valid {
			last := &out[len(out)-1]
			last.Verdicts = append(last.Verdicts, VerdictRow{EventID: e.ID, Tier: int(tier.Int64), Verdict: verdict.String,
				Severity: severity.String, RuleID: rule.String, RuleVersion: int(version.Int64), TS: fromMS(vts.Int64)})
		}
	}
	return out, rows.Err()
}
