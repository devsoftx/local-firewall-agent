package rules

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// RuleStore is where rules live: SQLite, the source of truth (SPEC
// section 8).
type RuleStore interface {
	Rules(context.Context) ([]store.RuleRow, error)
	ApplyRuleChanges(context.Context, []store.RuleChange, time.Time) error
}

// Audit actions for rule changes.
const (
	ActionSeedAdded   = "rule.seed_added"   // a shipped seed rule was added
	ActionSeedUpdated = "rule.seed_updated" // an unedited seed rule moved to a newer shipped version
	ActionSeedHeld    = "rule.seed_held"    // a newer seed exists, but the owner's edit stays
	ActionAdded       = "rule.added"        // the owner added a rule
	ActionUpdated     = "rule.updated"      // the owner changed a rule
)

// SystemActor is the audit actor for changes LFA makes itself.
const SystemActor = "system"

// Manager keeps the stored rules and Tier 1 in step: it brings in shipped
// seed rules at start, validates every change against the whole set,
// stores it with its version and audit entry, and then swaps the engine to
// the new set (SPEC section 8). Safe for concurrent use.
type Manager struct {
	mu     sync.Mutex
	store  RuleStore
	seeds  []Rule
	clock  event.Clock
	log    *slog.Logger
	engine *Engine
}

// NewManager returns a manager for st with the shipped seed rules. clock
// stamps rule changes; it should be the wall clock even in replay, since
// changes happen now, not in packet time.
func NewManager(st RuleStore, seeds []Rule, clock event.Clock, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	return &Manager{store: st, seeds: slices.Clone(seeds), clock: clock, log: logger}
}

// Attach makes later changes swap en to the new set.
func (m *Manager) Attach(en *Engine) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.engine = en
}

// CheckSeeds validates the shipped seed rules: a valid set, each with a
// seed_version.
func CheckSeeds(seeds []Rule) (*RuleSet, error) {
	var errs []error
	for i := range seeds {
		if seeds[i].SeedVersion < 1 {
			errs = append(errs, fmt.Errorf("%s: seed rules need a seed_version of at least 1", seeds[i].Where()))
		}
	}
	rs, err := Compile(seeds)
	return rs, errors.Join(append(errs, err)...)
}

// Start brings the store up to date with the shipped seeds, then compiles
// the stored set. On first start the seeds fill the table. On upgrade, a
// seed rule the owner never edited moves to the shipped version; an edited
// one keeps the owner's version and records that a newer seed exists; new
// seed rules are added. Every change is audit-logged.
//
// If the stored set does not compile (a rule this binary no longer
// accepts), Tier 1 runs the shipped seeds instead, and the returned set's
// warnings say so; the stored rules are left for the owner to fix.
func (m *Manager) Start(ctx context.Context) (*RuleSet, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	seedSet, err := CheckSeeds(m.seeds)
	if err != nil {
		return nil, fmt.Errorf("shipped seed rules: %w", err)
	}
	if err := m.syncSeeds(ctx); err != nil {
		return nil, fmt.Errorf("seed rules: %w", err)
	}
	rs, err := m.compileStored(ctx)
	if err != nil {
		var invalid invalidStoredError
		if !errors.As(err, &invalid) {
			return nil, err
		}
		m.log.Error("stored rule set is invalid; running the shipped seed rules until it is fixed", "err", invalid.err)
		seedSet.warnings = append([]string{"the stored rule set is invalid, so Tier 1 runs the shipped seed rules: " + invalid.err.Error()}, seedSet.warnings...)
		return seedSet, nil
	}
	return rs, nil
}

func (m *Manager) syncSeeds(ctx context.Context) error {
	rows, err := m.store.Rules(ctx)
	if err != nil {
		return err
	}
	byID := map[string]store.RuleRow{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	seeds := slices.Clone(m.seeds)
	slices.SortFunc(seeds, func(a, b Rule) int { return strings.Compare(a.ID, b.ID) })
	var changes []store.RuleChange
	for i := range seeds {
		s := &seeds[i]
		body, err := s.Body()
		if err != nil {
			return err
		}
		row, ok := byID[s.ID]
		audit := func(action string, detail map[string]any) *store.AuditEntry {
			return &store.AuditEntry{Actor: SystemActor, Action: action, Target: s.ID, Detail: detail}
		}
		switch {
		case !ok:
			changes = append(changes, store.RuleChange{ID: s.ID, Body: body, Author: store.OriginSeed, Origin: store.OriginSeed,
				SeedVersion: s.SeedVersion, Audit: audit(ActionSeedAdded, map[string]any{"seed_version": s.SeedVersion})})
		case row.Origin == store.OriginSeed && !row.Edited:
			if s.SeedVersion > row.SeedVersion {
				changes = append(changes, store.RuleChange{ID: s.ID, Body: body, Author: store.OriginSeed, Origin: store.OriginSeed,
					SeedVersion: s.SeedVersion, Audit: audit(ActionSeedUpdated, map[string]any{"from_seed_version": row.SeedVersion, "seed_version": s.SeedVersion})})
			} else if s.SeedVersion < row.SeedVersion {
				m.log.Warn("stored seed rule is newer than this binary's; keeping it", "rule", s.ID, "stored", row.SeedVersion, "shipped", s.SeedVersion)
			}
		default: // the owner edited this seed rule, or owns a rule with its ID
			if s.SeedVersion > row.SeedVersion && s.SeedVersion != row.NewerSeed {
				changes = append(changes, store.RuleChange{ID: s.ID, Origin: row.Origin, NewerSeed: s.SeedVersion,
					Audit: audit(ActionSeedHeld, map[string]any{"seed_version": s.SeedVersion, "edited_from": row.SeedVersion})})
			}
		}
	}
	if len(changes) == 0 {
		return nil
	}
	for _, c := range changes {
		m.log.Info("seed rule change", "rule", c.ID, "action", c.Audit.Action, "detail", c.Audit.Detail)
	}
	return m.store.ApplyRuleChanges(ctx, changes, m.clock.Now())
}

// invalidStoredError is a stored set that does not compile.
type invalidStoredError struct{ err error }

func (e invalidStoredError) Error() string { return "stored rules: " + e.err.Error() }
func (e invalidStoredError) Unwrap() error { return e.err }

// stored reads the stored rules.
func (m *Manager) stored(ctx context.Context) ([]Rule, []store.RuleRow, error) {
	rows, err := m.store.Rules(ctx)
	if err != nil {
		return nil, nil, err
	}
	out := make([]Rule, 0, len(rows))
	var errs []error
	for _, row := range rows {
		r, err := ParseRule("stored rule "+row.ID, []byte(row.Body))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if r.ID != row.ID {
			errs = append(errs, fmt.Errorf("stored rule %s has id %s in its body", row.ID, r.ID))
			continue
		}
		r.Version, r.SeedVersion, r.src, r.line = row.Version, row.SeedVersion, "", 0
		out = append(out, r)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, nil, invalidStoredError{err}
	}
	return out, rows, nil
}

func (m *Manager) compileStored(ctx context.Context) (*RuleSet, error) {
	rules, _, err := m.stored(ctx)
	if err != nil {
		return nil, err
	}
	rs, err := Compile(rules)
	if err != nil {
		return nil, invalidStoredError{err}
	}
	return rs, nil
}

// Reload reads the stored rules and swaps Tier 1 to them: the signal the
// dashboard and feed sync send after a change. An invalid set is rejected
// whole and the current one stays.
func (m *Manager) Reload(ctx context.Context) (*RuleSet, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rs, err := m.compileStored(ctx)
	if err != nil {
		return nil, err
	}
	if m.engine != nil {
		m.engine.Swap(rs)
	}
	return rs, nil
}

// Put adds rule r, or replaces the rule with its ID, on behalf of actor.
// The whole resulting set is validated first: if it is invalid nothing is
// stored and Tier 1 keeps its current set. Otherwise the new version is
// stored with its audit entry in one transaction, and Tier 1 swaps to the
// new set. An edit to a seed rule marks it edited, so seed upgrades leave
// it alone.
func (m *Manager) Put(ctx context.Context, r Rule, actor string) (*RuleSet, error) {
	if actor == "" || len(actor) > 64 || !printable(actor) {
		return nil, errors.New("rules: actor must be 1 to 64 printable characters")
	}
	if r.SeedVersion != 0 {
		return nil, fmt.Errorf("%s: seed_version is set only in shipped seed files", r.Where())
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rules, rows, err := m.stored(ctx)
	if err != nil {
		return nil, err
	}
	body, err := r.Body()
	if err != nil {
		return nil, err
	}
	var row *store.RuleRow
	for i := range rows {
		if rows[i].ID == r.ID {
			row = &rows[i]
		}
	}
	if row != nil && row.Body == body {
		return m.engineSet(), nil // no change
	}
	next := slices.DeleteFunc(rules, func(x Rule) bool { return x.ID == r.ID })
	next = append(next, r)
	if _, err := Compile(next); err != nil {
		return nil, err
	}
	c := store.RuleChange{ID: r.ID, Body: body, Author: actor, Origin: store.OriginOwner,
		Audit: &store.AuditEntry{Actor: actor, Action: ActionAdded, Target: r.ID}}
	if row != nil {
		c.Origin, c.SeedVersion, c.NewerSeed = row.Origin, row.SeedVersion, row.NewerSeed
		c.Edited = row.Origin == store.OriginSeed
		c.Audit.Action = ActionUpdated
		c.Audit.Detail = map[string]any{"from_version": row.Version}
	}
	if err := m.store.ApplyRuleChanges(ctx, []store.RuleChange{c}, m.clock.Now()); err != nil {
		return nil, err
	}
	rs, err := m.compileStored(ctx) // with the stored version numbers
	if err != nil {
		return nil, err
	}
	if m.engine != nil {
		m.engine.Swap(rs)
	}
	return rs, nil
}

func (m *Manager) engineSet() *RuleSet {
	if m.engine == nil {
		return nil
	}
	return m.engine.Current()
}
