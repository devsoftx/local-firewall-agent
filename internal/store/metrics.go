package store

import (
	"context"
	"database/sql"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

// RollupRow is a metrics_rollup row: a per-minute counter (SPEC section 12).
type RollupRow struct {
	Minute time.Time
	Metric string // events, bytes, drops
	Key    string // event type, stage
	Value  int64
}

// addRollups adds rows to their counters through the bulk channel: it never
// waits, and drops the write (counted) when the channel is full.
func (s *Store) addRollups(rows []RollupRow) bool {
	return s.submitBulk(op{rows: len(rows), apply: func(ctx context.Context, tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO metrics_rollup (minute, metric, key, value) VALUES (?, ?, ?, ?)
			ON CONFLICT (minute, metric, key) DO UPDATE SET value = value + excluded.value`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, r := range rows {
			if _, err := stmt.ExecContext(ctx, ms(r.Minute), r.Metric, r.Key, r.Value); err != nil {
				return err
			}
		}
		return nil
	}})
}

// Rollups returns the counters for minutes in [from, to), ordered.
func (s *Store) Rollups(ctx context.Context, from, to time.Time) ([]RollupRow, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT minute, metric, key, value FROM metrics_rollup
		WHERE minute >= ? AND minute < ? ORDER BY minute, metric, key`, ms(from), ms(to))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RollupRow
	for rows.Next() {
		var r RollupRow
		var m int64
		if err := rows.Scan(&m, &r.Metric, &r.Key, &r.Value); err != nil {
			return nil, err
		}
		r.Minute = fromMS(m)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Rollup accumulates per-minute counters from any goroutine and hands each
// minute to the store once a later minute starts. Minutes come from the
// callers' (injected) clocks, so in replay they follow packet time. A late
// count for a closed minute is still added to that minute's row.
type Rollup struct {
	mu      sync.Mutex
	store   *Store
	latest  time.Time // latest minute seen
	pending map[rollupKey]int64
}

type rollupKey struct {
	minute      int64
	metric, key string
}

// NewRollup returns an accumulator writing to s.
func (s *Store) NewRollup() *Rollup {
	return &Rollup{store: s, pending: map[rollupKey]int64{}}
}

// Add counts delta for metric/key in the minute of ts.
func (r *Rollup) Add(ts time.Time, metric, key string, delta int64) {
	if delta == 0 {
		return
	}
	m := ts.UTC().Truncate(time.Minute)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pending[rollupKey{ms(m), metric, key}] += delta
	if m.After(r.latest) {
		r.latest = m
		r.flushLocked(false)
	}
}

// Flush hands every pending count to the store, the current minute's too.
func (r *Rollup) Flush() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.flushLocked(true)
}

func (r *Rollup) flushLocked(all bool) {
	var rows []RollupRow
	for k, v := range r.pending {
		if all || k.minute < ms(r.latest) {
			rows = append(rows, RollupRow{Minute: fromMS(k.minute), Metric: k.metric, Key: k.key, Value: v})
			delete(r.pending, k)
		}
	}
	if len(rows) == 0 {
		return
	}
	slices.SortFunc(rows, func(a, b RollupRow) int {
		if c := a.Minute.Compare(b.Minute); c != 0 {
			return c
		}
		return strings.Compare(a.Metric+"\x00"+a.Key, b.Metric+"\x00"+b.Key)
	})
	if !r.store.addRollups(rows) {
		slog.Default().Debug("metrics rollup dropped: store bulk queue full", "rows", len(rows))
	}
}

// pendingKeys is for tests.
func (r *Rollup) pendingKeys() []rollupKey {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Collect(maps.Keys(r.pending))
}

// Prune deletes metrics older than before, in batches of 1,000 rows so
// the writer is never held long (SPEC section 12). It returns how many rows
// went.
func (s *Store) Prune(ctx context.Context, before time.Time) (int64, error) {
	return s.pruneBatches(ctx, `DELETE FROM metrics_rollup WHERE (minute, metric, key) IN (
		SELECT minute, metric, key FROM metrics_rollup WHERE minute < ? LIMIT ?)`, before)
}

const pruneBatch = 1000

// Retention says how long rows are kept (SPEC section 12).
type Retention struct {
	Metrics      time.Duration // metrics_rollup
	Events       time.Duration // events, with their verdicts
	TrafficHosts time.Duration // traffic_hosts
	Traffic      time.Duration // traffic_devices
}

// RunRetention prunes rows older than r allows, now and then every
// interval, until ctx ends. now is the injected clock. Expired indicators
// and cached lookups go by the wall clock, since they expire in real time
// whatever the events' time.
func (s *Store) RunRetention(ctx context.Context, now func() time.Time, r Retention, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		s.prune(ctx, "metrics", s.Prune, now().Add(-r.Metrics))
		s.prune(ctx, "events", s.PruneEvents, now().Add(-r.Events))
		if r.TrafficHosts > 0 {
			s.prune(ctx, "traffic_hosts", s.PruneTrafficHosts, now().Add(-r.TrafficHosts))
		}
		if r.Traffic > 0 {
			s.prune(ctx, "traffic_devices", s.PruneTraffic, now().Add(-r.Traffic))
		}
		s.prune(ctx, "indicators", s.PruneIndicators, time.Now())
		s.prune(ctx, "lookup_cache", s.PruneLookups, time.Now())
		// LLM calls are stamped with the wall clock and kept as long as
		// the metrics.
		s.prune(ctx, "llm_usage", s.PruneLLMUsage, time.Now().Add(-r.Metrics))
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Store) prune(ctx context.Context, what string, f func(context.Context, time.Time) (int64, error), before time.Time) {
	if n, err := f(ctx, before); err != nil && ctx.Err() == nil {
		s.log.Warn("retention failed", "table", what, "err", err)
	} else if n > 0 {
		s.log.Info("retention pruned rows", "table", what, "rows", n)
	}
}
