package intel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// SyncStore is the part of the store feed sync uses.
type SyncStore interface {
	EachIndicator(ctx context.Context, now time.Time, fn func(store.IndicatorRow) error) error
	SaveIndicators(ctx context.Context, source string, list []store.IndicatorKey, at, expires time.Time, replace bool, max int) error
	KEV(ctx context.Context) ([]store.KEVRow, error)
	ReplaceKEV(ctx context.Context, rows []store.KEVRow) error
	SaveSyncResult(ctx context.Context, id string, at time.Time, entries int, errMsg string) error
	ConnectorStates(ctx context.Context) ([]store.ConnectorState, error)
}

// SyncOptions configures NewSyncer.
type SyncOptions struct {
	Store  SyncStore
	Clock  event.Clock // the wall clock: syncs happen now, even in replay
	Logger *slog.Logger
	// Base holds the sets that do not come from feeds: dns_resolvers, and
	// owner_allow and abusech_fp, whose entries are excluded from every
	// feed set (SPEC section 9).
	Base Sets
	// OnSets receives every new snapshot of sets: Tier 1's SetSets.
	OnSets func(Sets)
	// OnKEV receives the KEV catalog at start and after each sync.
	OnKEV func([]store.KEVRow)
	// Dir holds the files of the feeds in Files.
	Dir string
	// Files says, for each feed that is files in Dir, how they are checked
	// and who takes them. A feed of files without an entry fails to sync.
	Files map[string]FileFeed
	// RetryMin is the first wait after a failed sync; it doubles with each
	// failure, up to the feed's schedule. 0 means 5 minutes.
	RetryMin time.Duration
}

// FileFeed is what feed sync needs to know about a feed of files.
type FileFeed struct {
	// Check parses the download of the i-th file and returns how many
	// entries it holds. No file is replaced unless every one passes and
	// holds at least Least: a smaller one is not what it should be.
	Check func(i int, data []byte) (int, error)
	Least int
	// Replaced is told once the files are in place, with their contents.
	Replaced func(files [][]byte)
	// Unusable, when set, reports whether the files in Dir could not be
	// used at start. The feed is then due at once, as when one is missing.
	Unusable func() bool
}

// maxErrLen caps a stored sync error.
const maxErrLen = 300

type feedState struct {
	id          string
	impl        feedImpl
	conn        *Connector
	lastSuccess time.Time
	lastAttempt time.Time
	lastErr     string
	failures    int
	next        time.Time
	entries     int
}

// Syncer runs feed sync (SPEC section 9): each feed on its schedule,
// atomically. A sync builds the new data, stores it, and only then swaps
// it in; a failed sync keeps the previous data and raises a health
// warning.
type Syncer struct {
	reg   *Registry
	o     SyncOptions
	log   *slog.Logger
	mu    sync.Mutex
	src   map[string]map[store.IndicatorKey]time.Time // per feed: indicator to its expiry
	built map[string]*Set                             // per feed set, rebuilt when its feed changes
	fs    map[string]*feedState
	ids   []string
	warn  map[string]string // per feed: owner_allow overlap from its last sync
	sets  Sets
}

// NewSyncer returns a syncer for the registry's feed connectors.
func NewSyncer(reg *Registry, o SyncOptions) *Syncer {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Clock == nil {
		o.Clock = event.SystemClock{}
	}
	if o.RetryMin <= 0 {
		o.RetryMin = 5 * time.Minute
	}
	s := &Syncer{reg: reg, o: o, log: o.Logger, src: map[string]map[store.IndicatorKey]time.Time{},
		built: map[string]*Set{}, fs: map[string]*feedState{}, warn: map[string]string{}, sets: o.Base}
	for _, id := range reg.IDs() {
		c, _ := reg.Get(id)
		impl, ok := feeds[id]
		if !ok || c.Kind != "feed" {
			continue
		}
		s.fs[id] = &feedState{id: id, impl: impl, conn: c}
		s.ids = append(s.ids, id)
	}
	return s
}

// Start loads what earlier syncs stored, so a restart does not wait for
// the network, and publishes it.
func (s *Syncer) Start(ctx context.Context) error {
	now := s.o.Clock.Now()
	states, err := s.o.Store.ConnectorStates(ctx)
	if err != nil {
		return err
	}
	kev, err := s.o.Store.KEV(ctx)
	if err != nil {
		return err
	}
	sets, err := s.load(ctx, now, states)
	if err != nil {
		return err
	}
	s.publish(sets)
	if len(kev) > 0 && s.o.OnKEV != nil {
		s.o.OnKEV(kev)
	}
	return nil
}

// load reads the feeds' states and their stored indicators, schedules the
// feeds, and builds the sets.
func (s *Syncer) load(ctx context.Context, now time.Time, states []store.ConnectorState) (Sets, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, st := range states {
		if f, ok := s.fs[st.ID]; ok {
			f.lastSuccess, f.lastAttempt, f.lastErr, f.entries = st.LastSuccess, st.LastAttempt, st.LastError, st.Entries
		}
	}
	// Streamed: a full store is never held as rows and as maps at once. An
	// unsynchronized clock may let stale rows in; the hourly expiry drops
	// them once the clock is right.
	err := s.o.Store.EachIndicator(ctx, now, func(r store.IndicatorRow) error {
		if _, ok := s.fs[r.Source]; !ok {
			return nil // not a feed of this registry: nothing outside the registry is used
		}
		m := s.src[r.Source]
		if m == nil {
			m = map[store.IndicatorKey]time.Time{}
			s.src[r.Source] = m
		}
		if len(m) < maxIndicatorsPerFeed {
			m[store.IndicatorKey{Set: r.Set, Value: r.Value}] = r.Expires
		}
		return nil
	})
	if err != nil {
		return Sets{}, err
	}
	for _, f := range s.fs {
		// Due when the schedule says, but never sooner than RetryMin after
		// the last attempt, so a crash loop cannot hammer a provider.
		f.next = maxTime(f.lastSuccess.Add(f.conn.Schedule), f.lastAttempt.Add(s.o.RetryMin))
		if f.impl.mode == modeFiles && (s.fileMissing(f.impl.files) || s.o.Files[f.id].Unusable != nil && s.o.Files[f.id].Unusable()) {
			// A file an older version did not download, or that was
			// deleted: do not wait out the week.
			f.next = f.lastAttempt.Add(s.o.RetryMin)
		}
	}
	return s.buildLocked(now), nil
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func (s *Syncer) publish(sets Sets) {
	if s.o.OnSets != nil {
		s.o.OnSets(sets)
	}
}

// Sets returns the current snapshot.
func (s *Syncer) Sets() Sets {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sets
}

// SetBase replaces the sets that do not come from feeds (owner_allow, in
// M7) and republishes.
func (s *Syncer) SetBase(base Sets) {
	s.mu.Lock()
	s.o.Base = base
	sets := s.buildLocked(s.o.Clock.Now())
	s.mu.Unlock()
	s.publish(sets)
}

// buildLocked rebuilds the sets of the given feeds (all feeds when none is
// given) from their unexpired indicators, leaving out those owner_allow or
// abusech_fp covers, and returns the snapshot: the base plus every synced
// feed's sets. A feed set is present once its feed has synced, even empty;
// until then rules that name it get a health warning.
func (s *Syncer) buildLocked(now time.Time, ids ...string) Sets {
	if len(ids) == 0 {
		ids = s.ids
	}
	excl := []*Set{s.o.Base.Get("owner_allow"), s.o.Base.Get("abusech_fp")}
	for _, id := range ids {
		f := s.fs[id]
		if f.lastSuccess.IsZero() && len(s.src[id]) == 0 {
			continue
		}
		builders := map[string]*Builder{}
		for _, set := range f.impl.sets {
			builders[set] = &Builder{}
		}
		for k, exp := range s.src[id] {
			if !exp.After(now) || excluded(k.Value, excl) {
				continue
			}
			if b := builders[k.Set]; b != nil {
				_ = b.Add(k.Value) // stored values are canonical
			}
		}
		for name, b := range builders {
			s.built[name] = b.Build()
		}
	}
	sets := s.o.Base
	for _, name := range slices.Sorted(maps.Keys(s.built)) {
		next, err := sets.With(name, s.built[name])
		if err != nil {
			s.log.Error("indicator set refused", "set", name, "err", err)
			continue
		}
		sets = next
	}
	s.sets = sets
	return sets
}

// excluded reports whether any exclusion set covers v: an address inside
// one of its prefixes, or a domain equal to or under one of its names.
func excluded(v string, excl []*Set) bool {
	var a netip.Addr
	if p, err := netip.ParsePrefix(v); err == nil {
		a = p.Addr()
	} else if x, err := netip.ParseAddr(v); err == nil {
		a = x
	}
	for _, e := range excl {
		if e.Len() == 0 {
			continue
		}
		if a.IsValid() && e.ContainsAddr(a) || !a.IsValid() && e.ContainsDomain(v) {
			return true
		}
	}
	return false
}

// Run syncs each enabled feed when it is due, and expires indicators
// hourly, until ctx ends. Syncing first waits for the clock to be
// synchronized (SPEC section 15); expiry does not wait for it, nor for any
// feed to be on, so stale data goes even if no sync ever succeeds again.
func (s *Syncer) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { s.expireLoop(ctx, time.Hour) })
	s.syncLoop(ctx)
	wg.Wait()
}

func (s *Syncer) expireLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		s.expire(s.o.Clock.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Syncer) syncLoop(ctx context.Context) {
	if len(s.ids) == 0 {
		return
	}
	if err := s.reg.Dialer().WaitForClock(ctx, 10*time.Second); err != nil {
		return
	}
	for {
		f := s.nextDue()
		if f == nil {
			return // every feed is off
		}
		if wait := f.next.Sub(s.o.Clock.Now()); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			continue
		}
		s.SyncNow(ctx, f.id)
		if ctx.Err() != nil {
			return
		}
	}
}

func (s *Syncer) nextDue() *feedState {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best *feedState
	for _, id := range s.ids {
		f := s.fs[id]
		if !f.conn.Enabled() {
			continue
		}
		if best == nil || f.next.Before(best.next) {
			best = f
		}
	}
	return best
}

// expire drops indicators past their expiry and republishes if any went.
func (s *Syncer) expire(now time.Time) {
	s.mu.Lock()
	gone := 0
	var changed []string
	for id, m := range s.src {
		n := len(m)
		for k, exp := range m {
			if !exp.After(now) {
				delete(m, k)
			}
		}
		if len(m) < n {
			gone += n - len(m)
			changed = append(changed, id)
		}
	}
	var sets Sets
	if gone > 0 {
		sets = s.buildLocked(now, changed...)
	}
	s.mu.Unlock()
	if gone > 0 {
		s.log.Info("indicators expired", "count", gone)
		s.publish(sets)
	}
}

// ErrUnknownFeed is SyncNow's error for an ID that is not an enabled feed.
var ErrUnknownFeed = errors.New("not an enabled feed connector")

// SyncNow syncs one feed and returns the sync's error, if any. The
// previous data stays on failure.
func (s *Syncer) SyncNow(ctx context.Context, id string) error {
	s.mu.Lock()
	f, ok := s.fs[id]
	s.mu.Unlock()
	if !ok || !f.conn.Enabled() {
		return fmt.Errorf("%s: %w", id, ErrUnknownFeed)
	}
	start := s.o.Clock.Now()
	s.mu.Lock()
	in := feedInput{now: start, lastSuccess: f.lastSuccess}
	s.mu.Unlock()
	out, err := f.impl.fetch(ctx, f.conn, in)
	switch {
	case err != nil, out.files != nil:
	case out.entries() == 0 && out.skipped > 0:
		// Entries that are all refused mean the format changed or the feed
		// is wrong, even for a feed that may list nothing.
		err = fmt.Errorf("all %d entries were refused; keeping the previous data", out.skipped)
	case out.entries() == 0 && !f.impl.allowEmpty:
		err = errors.New("the feed listed nothing; keeping the previous data")
	}
	if err == nil {
		err = s.apply(ctx, f, out, start)
	}
	if ctx.Err() != nil && err != nil {
		return err // shutting down: not a feed failure
	}
	errMsg := ""
	if err != nil {
		// Redacted, then cleaned and cut: the text may quote remote data
		// (a certificate's names, a server's message), and it is stored
		// and shown (invariant I6).
		errMsg = Clean(f.conn.redact(err.Error()), maxErrLen)
	}
	entries := 0
	if out != nil {
		entries = out.entries()
	}
	if serr := s.o.Store.SaveSyncResult(context.WithoutCancel(ctx), id, start, entries, errMsg); serr != nil {
		s.log.Warn("cannot record sync result", "feed", id, "err", serr)
	}
	s.mu.Lock()
	f.lastAttempt = start
	if err == nil {
		f.lastSuccess, f.lastErr, f.failures, f.entries = start, "", 0, entries
		f.next = start.Add(f.conn.Schedule)
	} else {
		f.lastErr = errMsg
		f.failures++
		f.next = start.Add(min(f.conn.Schedule, s.o.RetryMin<<min(f.failures-1, 10)))
	}
	next := f.next
	s.mu.Unlock()
	took := s.o.Clock.Now().Sub(start).Round(time.Millisecond)
	if err != nil {
		s.log.Warn("feed sync failed; keeping the previous data", "feed", id, "err", errMsg, "retry_at", next)
		return errors.New(errMsg)
	}
	skipped := 0
	if out != nil {
		skipped = out.skipped
	}
	s.log.Info("feed synced", "feed", id, "entries", entries, "skipped", skipped, "took", took, "next", next)
	return nil
}

// apply stores a sync's result and swaps it in. Nothing in memory changes
// unless the store took it.
func (s *Syncer) apply(ctx context.Context, f *feedState, out *feedOutput, at time.Time) error {
	ctx = context.WithoutCancel(ctx) // a sync that got this far completes
	switch f.impl.mode {
	case modeKEV:
		if err := s.o.Store.ReplaceKEV(ctx, out.kev); err != nil {
			return fmt.Errorf("storing the KEV catalog: %w", err)
		}
		if s.o.OnKEV != nil {
			s.o.OnKEV(out.kev)
		}
		return nil
	case modeFiles:
		n, err := s.replaceFiles(f.id, f.impl.files, out.files)
		out.inFiles = n
		return err
	}
	expires := at.Add(f.impl.ttl)
	replace := f.impl.mode == modeReplace
	if err := s.o.Store.SaveIndicators(ctx, f.id, out.indicators, at, expires, replace, maxIndicatorsPerFeed); err != nil {
		return fmt.Errorf("storing indicators: %w", err)
	}
	s.mu.Lock()
	old := s.src[f.id]
	next := map[store.IndicatorKey]time.Time{}
	if !replace {
		for k, exp := range old {
			if exp.After(at) {
				next[k] = exp
			}
		}
	}
	var allowed []string
	allow := s.o.Base.Get("owner_allow")
	for _, k := range out.indicators {
		if _, had := old[k]; !had && allow.Len() > 0 && excluded(k.Value, []*Set{allow}) {
			allowed = append(allowed, k.Value)
		}
		next[k] = expires
	}
	capIndicators(next, maxIndicatorsPerFeed)
	s.src[f.id] = next
	// f.lastSuccess is set by the caller; mark it here too, so the set is
	// published even when the feed listed nothing.
	f.lastSuccess = at
	if len(allowed) > 0 {
		slices.Sort(allowed)
		shown := allowed[:min(len(allowed), 5)]
		s.warn[f.id] = fmt.Sprintf("feed %s lists %d destinations in owner_allow, which are excluded from matching: %v", f.id, len(allowed), shown)
	} else {
		delete(s.warn, f.id)
	}
	sets := s.buildLocked(at, f.id)
	s.mu.Unlock()
	if len(allowed) > 0 {
		s.log.Warn("feed lists allowlisted destinations; they stay excluded", "feed", f.id, "count", len(allowed))
	}
	s.publish(sets)
	return nil
}

// capIndicators drops the indicators that expire first until m holds at
// most max, as the store does (invariant I8: an accumulating feed cannot
// grow without bound).
func capIndicators(m map[store.IndicatorKey]time.Time, max int) {
	if len(m) <= max {
		return
	}
	keys := slices.Collect(maps.Keys(m))
	slices.SortFunc(keys, func(a, b store.IndicatorKey) int {
		if c := m[b].Compare(m[a]); c != 0 {
			return c
		}
		if a.Set != b.Set {
			return strings.Compare(a.Set, b.Set)
		}
		return strings.Compare(a.Value, b.Value)
	})
	for _, k := range keys[max:] {
		delete(m, k)
	}
}

// fileMissing reports whether one of the files is absent from Dir.
func (s *Syncer) fileMissing(names []string) bool {
	if s.o.Dir == "" {
		return false
	}
	for _, name := range names {
		if _, err := os.Stat(filepath.Join(s.o.Dir, name)); errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

// replaceFiles checks a feed's downloads, all of them first, and replaces
// its files: each through a temporary file in the same directory, synced,
// then renamed over the old one, so a reader never sees half a file.
func (s *Syncer) replaceFiles(id string, names []string, files [][]byte) (int, error) {
	ff, ok := s.o.Files[id]
	if !ok || s.o.Dir == "" || len(files) != len(names) {
		return 0, errors.New("no files configured")
	}
	total := 0
	for i, data := range files {
		n, err := ff.Check(i, data)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", names[i], err)
		}
		if n < ff.Least {
			return 0, fmt.Errorf("%s: only %d entries", names[i], n)
		}
		total += n
	}
	for i, data := range files {
		if err := writeFileAtomic(filepath.Join(s.o.Dir, names[i]), data); err != nil {
			return 0, err
		}
	}
	if ff.Replaced != nil {
		ff.Replaced(files)
	}
	return total, nil
}

// writeFileAtomic writes data to a temporary file next to path, syncs it,
// and renames it over path.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".feed-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // a no-op once renamed
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// FeedStatus is one feed's state, for health and lfa intel status.
type FeedStatus struct {
	ID          string    `json:"id"`
	Enabled     bool      `json:"enabled"`
	Off         string    `json:"off,omitempty"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	LastAttempt time.Time `json:"last_attempt,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
	Entries     int       `json:"entries"`
	Next        time.Time `json:"next,omitzero"`
}

// Status returns every feed's state.
func (s *Syncer) Status() []FeedStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]FeedStatus, 0, len(s.ids))
	for _, id := range s.ids {
		f := s.fs[id]
		st := FeedStatus{ID: id, Enabled: f.conn.Enabled(), Off: f.conn.Why(), LastSuccess: f.lastSuccess,
			LastAttempt: f.lastAttempt, LastError: f.lastErr, Entries: f.entries}
		if st.Enabled {
			st.Next = f.next
		}
		out = append(out, st)
	}
	return out
}

// Health returns a warning for each feed that is off, whose last sync
// failed, or that lists allowlisted destinations.
func (s *Syncer) Health() []string {
	var out []string
	for _, st := range s.Status() {
		switch {
		case !st.Enabled:
			out = append(out, fmt.Sprintf("feed %s is off: %s", st.ID, st.Off))
		case st.LastError != "":
			since := "it has never synced"
			if !st.LastSuccess.IsZero() {
				since = "using data from " + st.LastSuccess.UTC().Format(time.RFC3339)
			}
			out = append(out, fmt.Sprintf("feed %s: the last sync failed (%s); %s", st.ID, st.LastError, since))
		}
	}
	s.mu.Lock()
	for _, id := range s.ids {
		if w := s.warn[id]; w != "" {
			out = append(out, w)
		}
	}
	s.mu.Unlock()
	return out
}
