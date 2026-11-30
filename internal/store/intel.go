package store

import (
	"context"
	"database/sql"
	"time"
)

// IndicatorRow is an indicators row (SPEC section 9).
type IndicatorRow struct {
	Source    string // connector id
	Set       string // indicator set name
	Value     string // canonical address, prefix or domain
	FirstSeen time.Time
	LastSeen  time.Time
	Expires   time.Time
}

// IndicatorKey names one indicator of a sync.
type IndicatorKey struct {
	Set, Value string
}

// SaveIndicators stores one successful sync of source in one transaction:
// every listed indicator gets last_seen at and the given expiry
// (first_seen stays from the sync that first listed it). With replace,
// the source's indicators this sync did not list are deleted; without,
// only those that have expired are, and beyond max indicators the ones
// that expire first. It waits for the commit.
func (s *Store) SaveIndicators(ctx context.Context, source string, list []IndicatorKey, at, expires time.Time, replace bool, max int) error {
	list = append([]IndicatorKey(nil), list...)
	return s.submit(ctx, op{rows: len(list) + 1, now: true, apply: func(ctx context.Context, tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO indicators (source, set_name, value, first_seen, last_seen, expires)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (source, set_name, value) DO UPDATE SET last_seen = excluded.last_seen, expires = excluded.expires`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, k := range list {
			if _, err := stmt.ExecContext(ctx, source, k.Set, k.Value, ms(at), ms(at), ms(expires)); err != nil {
				return err
			}
		}
		if replace {
			_, err = tx.ExecContext(ctx, `DELETE FROM indicators WHERE source = ? AND last_seen < ?`, source, ms(at))
			return err
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM indicators WHERE source = ? AND expires <= ?`, source, ms(at)); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM indicators WHERE source = ? AND (set_name, value) IN (
			SELECT set_name, value FROM indicators WHERE source = ? ORDER BY expires DESC, set_name, value LIMIT -1 OFFSET ?)`,
			source, source, max)
		return err
	}}, true)
}

// EachIndicator calls fn for each indicator that has not expired at now,
// ordered by source, set and value, without holding them all in memory.
func (s *Store) EachIndicator(ctx context.Context, now time.Time, fn func(IndicatorRow) error) error {
	rows, err := s.read.QueryContext(ctx, `SELECT source, set_name, value, first_seen, last_seen, expires
		FROM indicators WHERE expires > ? ORDER BY source, set_name, value`, ms(now))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r IndicatorRow
		var first, last, exp int64
		if err := rows.Scan(&r.Source, &r.Set, &r.Value, &first, &last, &exp); err != nil {
			return err
		}
		r.FirstSeen, r.LastSeen, r.Expires = fromMS(first), fromMS(last), fromMS(exp)
		if err := fn(r); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Indicators returns the indicators that have not expired at now, ordered
// by source, set and value.
func (s *Store) Indicators(ctx context.Context, now time.Time) ([]IndicatorRow, error) {
	var out []IndicatorRow
	err := s.EachIndicator(ctx, now, func(r IndicatorRow) error {
		out = append(out, r)
		return nil
	})
	return out, err
}

// PruneIndicators deletes indicators that expired before now, in batches.
func (s *Store) PruneIndicators(ctx context.Context, now time.Time) (int64, error) {
	return s.pruneBatches(ctx, `DELETE FROM indicators WHERE (source, set_name, value) IN (
		SELECT source, set_name, value FROM indicators WHERE expires < ? LIMIT ?)`, now)
}

// KEVRow is a kev row: one CISA KEV catalog entry.
type KEVRow struct {
	CVE           string
	VendorProject string
	Product       string
	Name          string
	DateAdded     string
	Ransomware    string
}

// ReplaceKEV replaces the KEV catalog with rows in one transaction, and
// waits for the commit.
func (s *Store) ReplaceKEV(ctx context.Context, rows []KEVRow) error {
	rows = append([]KEVRow(nil), rows...)
	return s.submit(ctx, op{rows: len(rows) + 1, now: true, apply: func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM kev`); err != nil {
			return err
		}
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO kev (cve_id, vendor_project, product, name, date_added, ransomware)
			VALUES (?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, r := range rows {
			if _, err := stmt.ExecContext(ctx, r.CVE, r.VendorProject, r.Product, r.Name, r.DateAdded, r.Ransomware); err != nil {
				return err
			}
		}
		return nil
	}}, true)
}

// KEV returns the stored catalog, ordered by CVE ID.
func (s *Store) KEV(ctx context.Context) ([]KEVRow, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT cve_id, vendor_project, product, name, date_added, ransomware FROM kev ORDER BY cve_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KEVRow
	for rows.Next() {
		var r KEVRow
		if err := rows.Scan(&r.CVE, &r.VendorProject, &r.Product, &r.Name, &r.DateAdded, &r.Ransomware); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ConnectorState is a connector_state row.
type ConnectorState struct {
	ID          string
	LastAttempt time.Time // zero: never
	LastSuccess time.Time // zero: never
	LastError   string    // empty after a success
	Entries     int
	QuotaDay    string // YYYY-MM-DD, UTC
	QuotaUsed   int
}

// SaveSyncResult records a sync attempt of connector id at at: a success
// with its entry count when errMsg is empty, a failure otherwise (the last
// success and its count stay). It waits for the commit.
func (s *Store) SaveSyncResult(ctx context.Context, id string, at time.Time, entries int, errMsg string) error {
	return s.submit(ctx, op{rows: 1, now: true, apply: func(ctx context.Context, tx *sql.Tx) error {
		if errMsg == "" {
			_, err := tx.ExecContext(ctx, `INSERT INTO connector_state (id, last_attempt, last_success, last_error, entries)
				VALUES (?, ?, ?, '', ?)
				ON CONFLICT (id) DO UPDATE SET last_attempt = excluded.last_attempt, last_success = excluded.last_success,
					last_error = '', entries = excluded.entries`, id, ms(at), ms(at), entries)
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO connector_state (id, last_attempt, last_error) VALUES (?, ?, ?)
			ON CONFLICT (id) DO UPDATE SET last_attempt = excluded.last_attempt, last_error = excluded.last_error`,
			id, ms(at), errMsg)
		return err
	}}, true)
}

// TakeQuota uses one of connector id's limit calls for day (YYYY-MM-DD,
// UTC). It reports whether one was left, and waits for the commit, so two
// processes sharing the database share the quota.
func (s *Store) TakeQuota(ctx context.Context, id, day string, limit int) (bool, error) {
	var ok bool // set by the writer goroutine before it replies
	err := s.submit(ctx, op{rows: 1, now: true, apply: func(ctx context.Context, tx *sql.Tx) error {
		ok = false
		var used int
		var qday string
		err := tx.QueryRowContext(ctx, `SELECT quota_day, quota_used FROM connector_state WHERE id = ?`, id).Scan(&qday, &used)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		if qday != day {
			used = 0
		}
		if used >= limit {
			return nil
		}
		used++
		_, err = tx.ExecContext(ctx, `INSERT INTO connector_state (id, quota_day, quota_used) VALUES (?, ?, ?)
			ON CONFLICT (id) DO UPDATE SET quota_day = excluded.quota_day, quota_used = excluded.quota_used`, id, day, used)
		ok = err == nil
		return err
	}}, true)
	if err != nil {
		// submit may return on ctx before the writer replies; ok is read
		// only after a reply, which orders it after the write.
		return false, err
	}
	return ok, nil
}

// ConnectorStates returns every connector's state, ordered by ID.
func (s *Store) ConnectorStates(ctx context.Context) ([]ConnectorState, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT id, last_attempt, last_success, last_error, entries, quota_day, quota_used
		FROM connector_state ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConnectorState
	for rows.Next() {
		var c ConnectorState
		var attempt, success int64
		if err := rows.Scan(&c.ID, &attempt, &success, &c.LastError, &c.Entries, &c.QuotaDay, &c.QuotaUsed); err != nil {
			return nil, err
		}
		if attempt > 0 {
			c.LastAttempt = fromMS(attempt)
		}
		if success > 0 {
			c.LastSuccess = fromMS(success)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CachedLookup returns connector's cached result for key, if it has not
// expired at now.
func (s *Store) CachedLookup(ctx context.Context, connector, key string, now time.Time) ([]byte, bool, error) {
	var result string
	err := s.read.QueryRowContext(ctx, `SELECT result FROM lookup_cache WHERE connector = ? AND key = ? AND expires > ?`,
		connector, key, ms(now)).Scan(&result)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return []byte(result), true, nil
}

// PutLookup caches a result until expires. It waits for the commit, so a
// lookup repeated straight after finds it.
func (s *Store) PutLookup(ctx context.Context, connector, key string, result []byte, fetched, expires time.Time) error {
	r := string(result)
	return s.submit(ctx, op{rows: 1, apply: func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO lookup_cache (connector, key, result, fetched, expires) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (connector, key) DO UPDATE SET result = excluded.result, fetched = excluded.fetched, expires = excluded.expires`,
			connector, key, r, ms(fetched), ms(expires))
		return err
	}}, true)
}

// PruneLookups deletes cached lookups that expired before now, in batches.
func (s *Store) PruneLookups(ctx context.Context, now time.Time) (int64, error) {
	return s.pruneBatches(ctx, `DELETE FROM lookup_cache WHERE (connector, key) IN (
		SELECT connector, key FROM lookup_cache WHERE expires < ? LIMIT ?)`, now)
}
