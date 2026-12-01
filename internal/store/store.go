// Package store is LFA's SQLite store (SPEC section 12): versioned
// migrations, one writer goroutine fed by a priority and a bulk channel,
// batched transactions, readers on a separate connection pool, and
// retention.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver (pure Go)
)

// FileName is the database file inside data_dir.
const FileName = "lfa.db"

// Batching (SPEC section 12): a transaction holds up to maxBatchRows rows
// or what arrived within the batch window (1 s) of its first op, whichever
// comes first.
const (
	maxBatchRows     = 500
	defaultBatchWait = time.Second
)

// Options configures Open.
type Options struct {
	PriorityQueue int           // ops the priority channel holds; producers wait beyond it
	BulkQueue     int           // ops the bulk channel holds; beyond it bulk writes are dropped
	BatchWait     time.Duration // batch window; 0 means 1 s
	Logger        *slog.Logger
	// Alive, when set, is called from a ticker in the writer's loop: the
	// watchdog's liveness mark (SPEC section 15). A writer stuck in a
	// commit stops calling it.
	Alive func()
}

// Stats are the store's counters.
type Stats struct {
	Batches     uint64 `json:"batches"`
	Ops         uint64 `json:"ops"`
	BulkDropped uint64 `json:"bulk_dropped"`
	WriteErrors uint64 `json:"write_errors"`
}

// Store is an open database. Writes go through its single writer goroutine;
// reads use a separate read-only pool, which WAL lets run alongside.
type Store struct {
	write, read *sql.DB
	log         *slog.Logger
	prio, bulk  chan op
	batchWait   time.Duration
	alive       func()
	quit        chan struct{}
	stopped     chan struct{}
	closeOnce   sync.Once

	batches, ops, bulkDropped, writeErrors atomic.Uint64
}

// op is one unit of work for the writer. apply runs inside the batch's
// transaction. done, when set, receives the commit result.
type op struct {
	rows  int
	apply func(context.Context, *sql.Tx) error
	done  chan error
	now   bool // commit the batch at once (a new device)
	// barrier also takes in every bulk op queued before it, so Sync waits
	// for both channels.
	barrier bool
}

// ErrClosed is returned for writes submitted after Close.
var ErrClosed = errors.New("store: closed")

// dsn builds a modernc.org/sqlite DSN for path. Only fixed keys are used;
// path is the configured data_dir, never network data.
func dsn(path string, readOnly bool) string {
	q := url.Values{}
	q.Set("_busy_timeout", "5000")
	q.Set("_foreign_keys", "on")
	if readOnly {
		q.Set("_query_only", "1")
	} else {
		q.Set("_journal_mode", "WAL")
		q.Set("_synchronous", "NORMAL") // durable across power loss in WAL up to the last checkpointed commit
		q.Set("_txlock", "immediate")
	}
	return path + "?" + q.Encode()
}

// Open opens (creating if needed) the database at path, runs pending
// migrations, and starts the writer.
func Open(ctx context.Context, path string, o Options) (*Store, error) {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	o.PriorityQueue, o.BulkQueue = max(o.PriorityQueue, 1), max(o.BulkQueue, 1)
	if o.BatchWait <= 0 {
		o.BatchWait = defaultBatchWait
	}
	w, err := sql.Open("sqlite", dsn(path, false))
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	w.SetMaxOpenConns(1) // the single writer
	if err := migrate(ctx, w); err != nil {
		w.Close()
		return nil, fmt.Errorf("store %s: %w", path, err)
	}
	r, err := sql.Open("sqlite", dsn(path, true))
	if err != nil {
		w.Close()
		return nil, fmt.Errorf("store: %w", err)
	}
	r.SetMaxOpenConns(4)
	s := &Store{
		write: w, read: r, log: o.Logger,
		prio: make(chan op, o.PriorityQueue), bulk: make(chan op, o.BulkQueue), batchWait: o.BatchWait, alive: o.Alive,
		quit: make(chan struct{}), stopped: make(chan struct{}),
	}
	go s.loop()
	return s, nil
}

// Close commits what is queued, stops the writer, and closes the database.
func (s *Store) Close() error {
	s.closeOnce.Do(func() { close(s.quit) })
	<-s.stopped
	return errors.Join(s.write.Close(), s.read.Close())
}

// Stats returns a snapshot of the counters.
func (s *Store) Stats() Stats {
	return Stats{Batches: s.batches.Load(), Ops: s.ops.Load(), BulkDropped: s.bulkDropped.Load(), WriteErrors: s.writeErrors.Load()}
}

// submit queues a priority op and, when wait is set, waits for its commit.
// Priority producers are off the capture path and may wait (SPEC section 12).
func (s *Store) submit(ctx context.Context, o op, wait bool) error {
	if wait {
		o.done = make(chan error, 1)
	}
	select {
	case <-s.quit:
		return ErrClosed
	default:
	}
	select {
	case s.prio <- o:
	case <-s.quit:
		return ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
	if !wait {
		return nil
	}
	select {
	case err := <-o.done:
		return err
	case <-s.stopped:
		// The writer has finished: either it ran the op before stopping, or
		// the op slipped into the channel after its last drain.
		select {
		case err := <-o.done:
			return err
		default:
			return ErrClosed
		}
	case <-ctx.Done():
		return ctx.Err()
	}
}

// submitBulk queues a bulk op without waiting. When the bulk channel is
// full the write is dropped and counted (invariant I8).
func (s *Store) submitBulk(o op) bool {
	select {
	case <-s.quit:
		s.bulkDropped.Add(1)
		return false
	default:
	}
	select {
	case s.bulk <- o:
		return true
	default:
		s.bulkDropped.Add(1)
		return false
	}
}

// Sync waits until everything queued before it, on either channel, is
// committed.
func (s *Store) Sync(ctx context.Context) error {
	return s.submit(ctx, op{apply: func(context.Context, *sql.Tx) error { return nil }, now: true, barrier: true}, true)
}

// loop is the writer goroutine: priority ops first, then bulk, batched.
func (s *Store) loop() {
	defer close(s.stopped)
	var batch []op
	rows := 0
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	var beat <-chan time.Time
	if s.alive != nil {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		beat = t.C
	}
	flush := func() {
		if len(batch) > 0 {
			s.commit(batch)
		}
		batch, rows = batch[:0], 0
		timer.Stop()
	}
	var add func(op)
	add = func(o op) {
		if o.barrier {
			for n := len(s.bulk); n > 0; n-- {
				add(<-s.bulk)
			}
		}
		if len(batch) == 0 {
			timer.Reset(s.batchWait)
		}
		batch = append(batch, o)
		rows += max(o.rows, 1)
		if rows >= maxBatchRows || o.now {
			flush()
		}
	}
	for {
		select {
		case o := <-s.prio:
			add(o)
			continue
		default:
		}
		select {
		case o := <-s.prio:
			add(o)
		case o := <-s.bulk:
			add(o)
		case <-timer.C:
			flush()
		case <-beat:
			s.alive()
		case <-s.quit:
			for {
				select {
				case o := <-s.prio:
					add(o)
				case o := <-s.bulk:
					add(o)
				default:
					flush()
					return
				}
			}
		}
	}
}

// commit applies a batch in one transaction. If an op fails, each op is
// retried alone so one bad op cannot lose the others' writes. If the
// transaction itself cannot begin or commit (the database is locked, the
// disk is full), retrying op by op would only repeat the failure, so every
// op gets that error.
func (s *Store) commit(batch []op) {
	ctx := context.Background()
	s.batches.Add(1)
	s.ops.Add(uint64(len(batch)))
	opFailed := false
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		for _, o := range batch {
			if err := o.apply(ctx, tx); err != nil {
				opFailed = true
				return err
			}
		}
		return nil
	})
	if err == nil || !opFailed || len(batch) == 1 {
		if err != nil {
			s.writeErrors.Add(1)
			s.log.Error("store write failed", "err", err, "ops", len(batch))
		}
		for _, o := range batch {
			reply(o, err)
		}
		return
	}
	for _, o := range batch {
		err := s.inTx(ctx, func(tx *sql.Tx) error { return o.apply(ctx, tx) })
		if err != nil {
			s.writeErrors.Add(1)
			s.log.Error("store write failed", "err", err)
		}
		reply(o, err)
	}
}

func reply(o op, err error) {
	if o.done != nil {
		o.done <- err
	}
}

func (s *Store) inTx(ctx context.Context, f func(*sql.Tx) error) error {
	tx, err := s.write.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := f(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

// ms and fromMS convert times to and from the stored Unix milliseconds.
func ms(t time.Time) int64 { return t.UnixMilli() }

func fromMS(v int64) time.Time { return time.UnixMilli(v).UTC() }
