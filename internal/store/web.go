package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Audit actions for users, sessions, connectors and proposals (SPEC
// section 13: every state change is in the audit log).
const (
	ActionPasswordSet      = "user.password_set"
	ActionLogin            = "user.login"
	ActionLogout           = "user.logout"
	ActionLockout          = "user.locked_out"
	ActionConnectorEnabled = "connector.enabled"
	ActionProposalStatus   = "proposal.status"
)

// ErrNoUser and ErrNoProposal are returned for unknown names and IDs.
var (
	ErrNoUser     = errors.New("no such user")
	ErrNoProposal = errors.New("no such pending proposal")
)

// UserRow is a users row.
type UserRow struct {
	Name             string
	Hash             string // argon2id, PHC string
	Created, Updated time.Time
}

// SessionRow is a sessions row.
type SessionRow struct {
	TokenHash string // hex SHA-256 of the cookie's token
	User      string
	CSRF      string
	Created   time.Time
	LastSeen  time.Time
	Client    string
}

// AppendAudit adds one audit entry and waits for the commit.
func (s *Store) AppendAudit(ctx context.Context, a AuditEntry) error {
	return s.submit(ctx, op{rows: 1, now: true, apply: func(ctx context.Context, tx *sql.Tx) error {
		return insertAudit(ctx, tx, a)
	}}, true)
}

// AuditTail returns the latest limit audit entries, newest first.
func (s *Store) AuditTail(ctx context.Context, limit int) ([]AuditEntry, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT id, ts, actor, action, target, detail FROM audit_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var a AuditEntry
		var ts int64
		var detail string
		if err := rows.Scan(&a.ID, &ts, &a.Actor, &a.Action, &a.Target, &detail); err != nil {
			return nil, err
		}
		a.TS = fromMS(ts)
		if err := json.Unmarshal([]byte(detail), &a.Detail); err != nil {
			return nil, fmt.Errorf("audit %d detail: %w", a.ID, err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SetPassword creates the user or replaces its password, ends every
// session of the user except keep (the caller's own, when it changes its
// password from the dashboard), and logs the change, in one transaction.
func (s *Store) SetPassword(ctx context.Context, user, hash string, at time.Time, actor, keep string) error {
	return s.submit(ctx, op{rows: 3, now: true, apply: func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO users (name, hash, created, updated) VALUES (?, ?, ?, ?)
			ON CONFLICT (name) DO UPDATE SET hash = excluded.hash, updated = excluded.updated`, user, hash, ms(at), ms(at)); err != nil {
			return err
		}
		ended, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user = ? AND token_hash <> ?`, user, keep)
		if err != nil {
			return err
		}
		n, _ := ended.RowsAffected()
		return insertAudit(ctx, tx, AuditEntry{TS: at, Actor: actor, Action: ActionPasswordSet, Target: user,
			Detail: map[string]any{"sessions_ended": n}})
	}}, true)
}

// User returns the user with name.
func (s *Store) User(ctx context.Context, name string) (UserRow, bool, error) {
	var u UserRow
	var created, updated int64
	err := s.read.QueryRowContext(ctx, `SELECT name, hash, created, updated FROM users WHERE name = ?`, name).
		Scan(&u.Name, &u.Hash, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return UserRow{}, false, nil
	}
	if err != nil {
		return UserRow{}, false, err
	}
	u.Created, u.Updated = fromMS(created), fromMS(updated)
	return u, true, nil
}

// UserCount returns how many users there are.
func (s *Store) UserCount(ctx context.Context) (int, error) {
	var n int
	err := s.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// CreateSession stores a session and its login's audit entry, and waits
// for the commit.
func (s *Store) CreateSession(ctx context.Context, r SessionRow) error {
	return s.submit(ctx, op{rows: 2, now: true, apply: func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO sessions (token_hash, user, csrf, created, last_seen, client) VALUES (?, ?, ?, ?, ?, ?)`,
			r.TokenHash, r.User, r.CSRF, ms(r.Created), ms(r.LastSeen), r.Client); err != nil {
			return err
		}
		return insertAudit(ctx, tx, AuditEntry{TS: r.Created, Actor: r.User, Action: ActionLogin, Target: r.User,
			Detail: map[string]any{"client": r.Client}})
	}}, true)
}

// Session returns the session whose token hashes to tokenHash.
func (s *Store) Session(ctx context.Context, tokenHash string) (SessionRow, bool, error) {
	var r SessionRow
	var created, seen int64
	err := s.read.QueryRowContext(ctx, `SELECT token_hash, user, csrf, created, last_seen, client FROM sessions WHERE token_hash = ?`, tokenHash).
		Scan(&r.TokenHash, &r.User, &r.CSRF, &created, &seen, &r.Client)
	if errors.Is(err, sql.ErrNoRows) {
		return SessionRow{}, false, nil
	}
	if err != nil {
		return SessionRow{}, false, err
	}
	r.Created, r.LastSeen = fromMS(created), fromMS(seen)
	return r, true, nil
}

// TouchSession moves a session's last_seen forward. It does not wait for
// the commit: the dashboard calls it at most once a minute per session.
func (s *Store) TouchSession(ctx context.Context, tokenHash string, at time.Time) error {
	return s.submit(ctx, op{rows: 1, apply: func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE sessions SET last_seen = MAX(last_seen, ?) WHERE token_hash = ?`, ms(at), tokenHash)
		return err
	}}, false)
}

// EndSession deletes a session. audit, when set, is logged with it (a
// logout); an expired session ends without one.
func (s *Store) EndSession(ctx context.Context, tokenHash string, audit *AuditEntry) error {
	return s.submit(ctx, op{rows: 2, now: true, apply: func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash); err != nil {
			return err
		}
		if audit != nil {
			return insertAudit(ctx, tx, *audit)
		}
		return nil
	}}, true)
}

// PruneSessions deletes sessions created before created or last seen
// before seen.
func (s *Store) PruneSessions(ctx context.Context, created, seen time.Time) error {
	return s.submit(ctx, op{rows: 1, apply: func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE created < ? OR last_seen < ?`, ms(created), ms(seen))
		return err
	}}, true)
}

// ConnectorSettings returns the owner's on and off switches, by connector.
func (s *Store) ConnectorSettings(ctx context.Context) (map[string]bool, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT id, enabled FROM connector_settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		var on int
		if err := rows.Scan(&id, &on); err != nil {
			return nil, err
		}
		out[id] = on == 1
	}
	return out, rows.Err()
}

// SetConnectorEnabled stores the owner's switch for a connector, with its
// audit entry, and waits for the commit.
func (s *Store) SetConnectorEnabled(ctx context.Context, id string, enabled bool, at time.Time, actor string) error {
	return s.submit(ctx, op{rows: 2, now: true, apply: func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO connector_settings (id, enabled, updated) VALUES (?, ?, ?)
			ON CONFLICT (id) DO UPDATE SET enabled = excluded.enabled, updated = excluded.updated`, id, boolInt(enabled), ms(at)); err != nil {
			return err
		}
		return insertAudit(ctx, tx, AuditEntry{TS: at, Actor: actor, Action: ActionConnectorEnabled, Target: id,
			Detail: map[string]any{"enabled": enabled}})
	}}, true)
}

// Proposal returns the rule proposal with id.
func (s *Store) Proposal(ctx context.Context, id int64) (RuleProposal, bool, error) {
	var p RuleProposal
	var ts int64
	err := s.read.QueryRowContext(ctx, `SELECT id, ts, job_id, event_id, rule_id, body, status FROM rule_proposals WHERE id = ?`, id).
		Scan(&p.ID, &ts, &p.JobID, &p.EventID, &p.RuleID, &p.Body, &p.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return RuleProposal{}, false, nil
	}
	if err != nil {
		return RuleProposal{}, false, err
	}
	p.TS = fromMS(ts)
	return p, true, nil
}

// PendingProposals returns up to limit pending proposals, oldest first.
func (s *Store) PendingProposals(ctx context.Context, limit int) ([]RuleProposal, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT id, ts, job_id, event_id, rule_id, body, status FROM rule_proposals
		WHERE status = 'pending' ORDER BY id LIMIT ?`, limit)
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

// SetProposalStatus approves or rejects a pending proposal, with its audit
// entry, and waits for the commit. A proposal that is not pending is
// ErrNoProposal.
func (s *Store) SetProposalStatus(ctx context.Context, id int64, status string, at time.Time, actor string) error {
	if status != "approved" && status != "rejected" {
		return fmt.Errorf("proposal status %q is not approved or rejected", status)
	}
	var outcome error
	err := s.submit(ctx, op{rows: 2, now: true, apply: func(ctx context.Context, tx *sql.Tx) error {
		outcome = nil
		res, err := tx.ExecContext(ctx, `UPDATE rule_proposals SET status = ? WHERE id = ? AND status = 'pending'`, status, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			outcome = ErrNoProposal
			return nil
		}
		return insertAudit(ctx, tx, AuditEntry{TS: at, Actor: actor, Action: ActionProposalStatus, Target: fmt.Sprint(id),
			Detail: map[string]any{"status": status}})
	}}, true)
	if err != nil {
		return err
	}
	return outcome
}

// Count is a key and how often it occurred.
type Count struct {
	Key   string
	Count int64
}

// TopDevices returns the devices with the most stored (non-allow) events
// since since, most first.
func (s *Store) TopDevices(ctx context.Context, since time.Time, limit int) ([]Count, error) {
	return s.counts(ctx, `SELECT device_mac, COUNT(*) FROM events WHERE ts >= ? AND device_mac <> ''
		GROUP BY device_mac ORDER BY 2 DESC, 1 LIMIT ?`, ms(since), limit)
}

// DestinationCount is a destination, how often it was alerted, and the
// first event of its earliest alert in the window, from which the
// dashboard reads its network (M10).
type DestinationCount struct {
	Key   string
	Count int64
	Event []byte // JSON; nil when the alert has none
}

// TopDestinations returns the destinations of the most alerted events
// since since, most first.
func (s *Store) TopDestinations(ctx context.Context, since time.Time, limit int) ([]DestinationCount, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT destination, total, event FROM (
			SELECT destination, event, SUM(count) OVER (PARTITION BY destination) AS total,
				ROW_NUMBER() OVER (PARTITION BY destination ORDER BY first_ts, id) AS n
			FROM alerts WHERE last_ts >= ? AND destination <> '')
		WHERE n = 1 ORDER BY total DESC, destination LIMIT ?`, ms(since), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DestinationCount
	for rows.Next() {
		var c DestinationCount
		var ev string
		if err := rows.Scan(&c.Key, &c.Count, &ev); err != nil {
			return nil, err
		}
		if ev != "" {
			c.Event = []byte(ev)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AlertSeverities counts the alerts not closed whose latest event is at or
// after since, by severity.
func (s *Store) AlertSeverities(ctx context.Context, since time.Time) ([]Count, error) {
	return s.counts(ctx, `SELECT severity, COUNT(*) FROM alerts WHERE last_ts >= ? AND state <> 'closed' GROUP BY severity`, ms(since), -1)
}

// Dispositions counts Tier 2's results since since, by disposition.
func (s *Store) Dispositions(ctx context.Context, since time.Time) ([]Count, error) {
	return s.counts(ctx, `SELECT disposition, COUNT(*) FROM agent_results WHERE ts >= ? GROUP BY disposition`, ms(since), -1)
}

func (s *Store) counts(ctx context.Context, query string, args ...any) ([]Count, error) {
	if limit := args[len(args)-1]; limit == -1 {
		args = args[:len(args)-1]
	}
	rows, err := s.read.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Count
	for rows.Next() {
		var c Count
		if err := rows.Scan(&c.Key, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
