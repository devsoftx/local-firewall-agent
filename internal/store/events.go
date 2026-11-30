package store

import (
	"context"
	"database/sql"
	"sync/atomic"
	"time"
)

// EventRow is an events row: a non-allow event (SPEC section 12).
type EventRow struct {
	ID        string
	TS        time.Time
	Type      string
	Direction string
	DeviceMAC string
	Data      []byte // the event as JSON (SPEC section 6)
}

// VerdictRow is a verdicts row.
type VerdictRow struct {
	EventID     string
	Tier        int // 1 or 2
	Verdict     string
	Severity    string
	RuleID      string
	RuleVersion int
	TS          time.Time
}

// SaveTier1 stores a non-allow event with its Tier 1 verdict through the
// bulk channel (SPEC section 12). It never waits: when the channel is
// full the write is dropped, counted, and false is returned (invariant I8).
func (s *Store) SaveTier1(e EventRow, v VerdictRow) bool {
	v.EventID = e.ID
	return s.submitBulk(op{rows: 2, apply: func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO events (id, ts, type, direction, device_mac, data) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (id) DO NOTHING`, e.ID, ms(e.TS), e.Type, e.Direction, e.DeviceMAC, string(e.Data)); err != nil {
			return err
		}
		return insertVerdict(ctx, tx, v)
	}})
}

func insertVerdict(ctx context.Context, tx *sql.Tx, v VerdictRow) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO verdicts (event_id, tier, verdict, severity, rule_id, rule_version, ts)
		VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (event_id, tier) DO NOTHING`,
		v.EventID, v.Tier, v.Verdict, v.Severity, v.RuleID, v.RuleVersion, ms(v.TS))
	return err
}

// StoredEvent is an event with its verdicts.
type StoredEvent struct {
	EventRow
	Verdicts []VerdictRow
}

// Events returns stored events with ts in [from, to), oldest first, with
// their verdicts.
func (s *Store) Events(ctx context.Context, from, to time.Time) ([]StoredEvent, error) {
	return s.queryEvents(ctx, `SELECT e.id, e.ts, e.type, e.direction, e.device_mac, e.data,
			v.tier, v.verdict, v.severity, v.rule_id, v.rule_version, v.ts
		FROM events e LEFT JOIN verdicts v ON v.event_id = e.id
		WHERE e.ts >= ? AND e.ts < ? ORDER BY e.ts, e.id, v.tier`, ms(from), ms(to))
}

// PruneEvents deletes events older than before, with their verdicts, in
// batches of 1,000 events (SPEC section 12).
func (s *Store) PruneEvents(ctx context.Context, before time.Time) (int64, error) {
	return s.pruneBatches(ctx, `DELETE FROM events WHERE id IN (SELECT id FROM events WHERE ts < ? LIMIT ?)`, before)
}

// pruneBatches runs a DELETE taking (before, limit) until it removes fewer
// than a batch.
func (s *Store) pruneBatches(ctx context.Context, query string, before time.Time) (int64, error) {
	var total int64
	for {
		var n atomic.Int64 // set by the writer goroutine, possibly after a cancelled wait
		err := s.submit(ctx, op{rows: pruneBatch, now: true, apply: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, query, ms(before), pruneBatch)
			if err != nil {
				return err
			}
			rows, err := res.RowsAffected()
			n.Store(rows)
			return err
		}}, true)
		total += n.Load()
		if err != nil || n.Load() < pruneBatch {
			return total, err
		}
	}
}
