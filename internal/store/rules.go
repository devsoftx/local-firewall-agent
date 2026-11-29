package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Rule origins.
const (
	OriginSeed  = "seed"
	OriginOwner = "owner"
)

// RuleRow is a rules row: a rule's current version (SPEC section 8).
type RuleRow struct {
	ID          string
	Version     int
	Body        string // YAML
	Origin      string // seed | owner
	SeedVersion int    // seed rules: the shipped seed_version followed or edited from
	Edited      bool   // the owner changed a seed rule
	NewerSeed   int    // a newer shipped seed_version held back by the owner's edit; 0 if none
	UpdatedAt   time.Time
}

// RuleVersion is a rule_versions row.
type RuleVersion struct {
	ID          string
	Version     int
	Body        string
	Author      string // "seed", or the owner's user name
	SeedVersion int
	CreatedAt   time.Time
}

// AuditEntry is an audit_log row.
type AuditEntry struct {
	ID     int64
	TS     time.Time
	Actor  string
	Action string
	Target string
	Detail map[string]any
}

// RuleChange is one change to the rule set. With Body set it stores a new
// version and makes it current; without, it only updates the row's
// metadata (NewerSeed). Audit, when set, is logged with it.
type RuleChange struct {
	ID          string
	Body        string
	Author      string
	Origin      string
	SeedVersion int
	Edited      bool
	NewerSeed   int
	Audit       *AuditEntry
}

// ApplyRuleChanges stores changes and their audit entries in one
// transaction through the priority channel, and waits for the commit
// (SPEC sections 8 and 12). Either all of them are stored or none is.
func (s *Store) ApplyRuleChanges(ctx context.Context, changes []RuleChange, at time.Time) error {
	if len(changes) == 0 {
		return nil
	}
	changes = append([]RuleChange(nil), changes...)
	return s.submit(ctx, op{rows: 3 * len(changes), now: true, apply: func(ctx context.Context, tx *sql.Tx) error {
		for _, c := range changes {
			if err := applyRuleChange(ctx, tx, c, at); err != nil {
				return fmt.Errorf("rule %s: %w", c.ID, err)
			}
		}
		return nil
	}}, true)
}

func applyRuleChange(ctx context.Context, tx *sql.Tx, c RuleChange, at time.Time) error {
	if c.Origin != OriginSeed && c.Origin != OriginOwner {
		return fmt.Errorf("origin %q", c.Origin)
	}
	version := 0
	if c.Body != "" {
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) + 1 FROM rule_versions WHERE id = ?`, c.ID).Scan(&version); err != nil {
			return err
		}
		// The rules row first: rule_versions refers to it.
		if _, err := tx.ExecContext(ctx, `INSERT INTO rules (id, version, body, origin, seed_version, edited, newer_seed, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (id) DO UPDATE SET version = excluded.version, body = excluded.body, origin = excluded.origin,
				seed_version = excluded.seed_version, edited = excluded.edited, newer_seed = excluded.newer_seed,
				updated_at = excluded.updated_at`,
			c.ID, version, c.Body, c.Origin, c.SeedVersion, boolInt(c.Edited), c.NewerSeed, ms(at)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO rule_versions (id, version, body, author, seed_version, created_at)
			VALUES (?, ?, ?, ?, ?, ?)`, c.ID, version, c.Body, c.Author, c.SeedVersion, ms(at)); err != nil {
			return err
		}
	} else {
		res, err := tx.ExecContext(ctx, `UPDATE rules SET newer_seed = ?, updated_at = ? WHERE id = ?`, c.NewerSeed, ms(at), c.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errors.New("no such rule")
		}
	}
	if c.Audit != nil {
		a := *c.Audit
		if a.Detail == nil {
			a.Detail = map[string]any{}
		}
		if version > 0 {
			a.Detail["version"] = version
		}
		if a.TS.IsZero() {
			a.TS = at
		}
		return insertAudit(ctx, tx, a)
	}
	return nil
}

func insertAudit(ctx context.Context, tx *sql.Tx, a AuditEntry) error {
	detail, err := json.Marshal(a.Detail)
	if err != nil {
		return err
	}
	if a.Detail == nil {
		detail = []byte("{}")
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_log (ts, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)`,
		ms(a.TS), a.Actor, a.Action, a.Target, string(detail))
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Rules returns every rule's current version, ordered by ID.
func (s *Store) Rules(ctx context.Context) ([]RuleRow, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT id, version, body, origin, seed_version, edited, newer_seed, updated_at
		FROM rules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RuleRow
	for rows.Next() {
		var r RuleRow
		var edited int
		var updated int64
		if err := rows.Scan(&r.ID, &r.Version, &r.Body, &r.Origin, &r.SeedVersion, &edited, &r.NewerSeed, &updated); err != nil {
			return nil, err
		}
		r.Edited, r.UpdatedAt = edited == 1, fromMS(updated)
		out = append(out, r)
	}
	return out, rows.Err()
}

// RuleVersions returns a rule's history, oldest first.
func (s *Store) RuleVersions(ctx context.Context, id string) ([]RuleVersion, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT id, version, body, author, seed_version, created_at
		FROM rule_versions WHERE id = ? ORDER BY version`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RuleVersion
	for rows.Next() {
		var v RuleVersion
		var created int64
		if err := rows.Scan(&v.ID, &v.Version, &v.Body, &v.Author, &v.SeedVersion, &created); err != nil {
			return nil, err
		}
		v.CreatedAt = fromMS(created)
		out = append(out, v)
	}
	return out, rows.Err()
}

// AuditLog returns the audit log, oldest first.
func (s *Store) AuditLog(ctx context.Context) ([]AuditEntry, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT id, ts, actor, action, target, detail FROM audit_log ORDER BY id`)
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
