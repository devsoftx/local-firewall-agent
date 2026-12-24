package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/devsoftx/local-firewall-agent/deploy"
	"github.com/devsoftx/local-firewall-agent/internal/agent"
	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
	"github.com/devsoftx/local-firewall-agent/internal/inventory"
	"github.com/devsoftx/local-firewall-agent/internal/ipinfo"
	"github.com/devsoftx/local-firewall-agent/internal/rules"
	"github.com/devsoftx/local-firewall-agent/internal/sensor"
	"github.com/devsoftx/local-firewall-agent/internal/store"
	"github.com/devsoftx/local-firewall-agent/internal/traffic"
	"github.com/devsoftx/local-firewall-agent/internal/watchdog"
	"github.com/devsoftx/local-firewall-agent/internal/web"
)

// pipeline is SPEC section 3 as far as M6 goes: source, inventory, Tier 1,
// Tier 2 for escalations, then the alert dispatcher and its notifiers. The
// store and feed sync sit beside them.
type pipeline struct {
	cfg    *config.Config
	logger *slog.Logger
	clock  event.Clock // event time: packet time in replay
	replay bool        // replay waits for room in queues; live drops and counts; never connects out
	// internal is the sensor's set of internal addresses, with what it
	// learned: lookups refuse them and prompts replace them (invariant I5).
	// The dialer never sees it (D-130).
	internal *sensor.InternalSet
	// rules, when set, is the rule set to run instead of the stored one
	// (lfa rules test); the store's rules are then left alone.
	rules *rules.RuleSet
	// onVerdict sees each event and its verdict (lfa rules test).
	onVerdict func(*event.Event, rules.Result)
	quiet     bool // do not log alerts (lfa rules test prints verdicts instead)
	// watch, notify and watchEvery are the systemd watchdog (SPEC section
	// 15), live only: each stage marks its liveness, and the supervisor
	// pings every watchEvery while all of them do.
	watch      *watchdog.Supervisor
	notify     *watchdog.Notifier
	watchEvery time.Duration
	// clockUnsynced: the clock was not synchronized at start (D-037).
	clockUnsynced bool
	// warnings are health warnings found before the pipeline started (a
	// capture interface with an address, SPEC section 15).
	warnings []string
}

// staleAfter is how long a stage may go without marking before the
// watchdog pings stop. Stages mark every 1 to 2 seconds.
const staleAfter = 20 * time.Second

// alive registers a watchdog stage and returns its mark, or nil without a
// supervisor.
func (p pipeline) alive(name string) func() {
	if p.watch == nil {
		return nil
	}
	return p.watch.Stage(name).Mark
}

// sourceStats is what both sensor sources report.
type sourceStats interface{ Stats() sensor.SourceStats }

func (p pipeline) run(ctx context.Context, src event.EventSource, dbPath string) error {
	opts := store.Options{PriorityQueue: p.cfg.Queues.StorePriority, BulkQueue: p.cfg.Queues.StoreBulk, Logger: p.logger,
		Alive: p.alive("store")}
	if p.replay {
		// Replay runs minutes of event time in milliseconds; the 1 s batch
		// window, there to spare the SD card, would only make it wait.
		opts.BatchWait = 20 * time.Millisecond
	}
	st, err := store.Open(ctx, dbPath, opts)
	if err != nil {
		return err
	}
	defer st.Close()
	rollup := st.NewRollup()
	networks, networksBroken := loadNetworks(p.cfg.DataDir, p.logger)
	inv := inventory.New(inventory.ConfigFrom(p.cfg), inventory.Options{
		Clock: p.clock, Store: st, OUI: loadOUI(p.cfg.DataDir, p.logger), Metrics: rollup,
		Networks: networks, Internal: internalSet(p.internal),
		Logger: p.logger, WaitForRoom: p.replay, Alive: p.alive("inventory"), ClockUnsynced: p.clockUnsynced,
	})
	if err := inv.Load(ctx, st); err != nil {
		return err
	}
	rs, mgr := p.rules, (*rules.Manager)(nil)
	if rs == nil {
		seeds, err := rules.LoadFS(deploy.SeedRules, deploy.SeedDir)
		if err != nil {
			return fmt.Errorf("shipped seed rules: %w", err)
		}
		// Rule changes are stamped with the wall clock, even in replay.
		mgr = rules.NewManager(st, seeds, event.SystemClock{}, p.logger)
		if rs, err = mgr.Start(ctx); err != nil {
			return err
		}
	}
	sets, err := configSets(p.cfg)
	if err != nil {
		return err
	}
	// What the sensor learns is for the lookups' argument checks and the
	// prompts' pseudonyms (invariant I5), never for the dialer.
	var internal intel.Internal // a nil *InternalSet must not become a non-nil interface
	if p.internal != nil {
		internal = p.internal
	}
	var extraHosts []intel.Host // the LLM's and the notifiers' (SPEC section 9)
	if !p.replay {
		if p.cfg.LLM.Enabled() {
			for _, h := range p.cfg.LLM.Hosts {
				extraHosts = append(extraHosts, intel.Host{Name: h})
			}
		}
		extraHosts = append(extraHosts, notifierHosts(p.cfg.Notifiers)...)
	}
	// The connector registry and its dialer: every outbound connection,
	// the LLM's included (invariant I4).
	reg, err := intel.NewRegistry(p.cfg.Connectors, intel.RegistryOptions{
		Dialer: dialerConfig(p.cfg, p.logger), ExtraHosts: extraHosts,
	})
	if err != nil {
		return err
	}
	// The owner's on and off switches from the dashboard (M7).
	switches, err := st.ConnectorSettings(ctx)
	if err != nil {
		return err
	}
	for id, on := range switches {
		if reg.SetEnabled(id, on) == nil && !on {
			p.logger.Info("connector turned off in the dashboard", "connector", id)
		}
	}

	// The traffic history (SPEC section 12): Tier 1 hands it every
	// flow_end, whatever the verdict.
	var acct *traffic.Accountant
	if p.cfg.Traffic.On() {
		acct = traffic.New(traffic.Options{Store: st, MaxDevices: p.cfg.Inventory.MaxDevices, ActiveTimeout: p.cfg.Flow.ActiveTimeout,
			Logger: p.logger})
		// What is stored for the current hours counts toward the bounds
		// after a restart. A replay's hours are its capture's, which it
		// does not know yet: it starts without (D-124).
		if !p.replay {
			if err := acct.Load(ctx, time.Now()); err != nil {
				return err
			}
		}
	}

	inbox := alert.NewInbox(p.cfg.Queues.Alerts)
	var tier1 *rules.Engine
	ag, err := p.newAgent(ctx, reg, st, inbox, internal, rollup, func() *rules.Engine { return tier1 })
	if err != nil {
		return err
	}
	t1 := rules.Options{
		Sets: sets, Alerts: inbox, Store: st, Metrics: rollup, Logger: p.logger, Alive: p.alive("tier1"),
		OnVerdict: func(e *event.Event, r rules.Result) {
			p.logger.Debug("event", "event", e, "verdict", r.Verdict, "rule", r.RuleID)
			if acct != nil {
				acct.Add(e)
			}
			if p.onVerdict != nil {
				p.onVerdict(e, r)
			}
		},
	}
	if ag != nil {
		t1.Escalate, t1.OnChange = ag.Offer, ag.Invalidate
	}
	tier1 = rules.NewEngine(rs, t1)
	if mgr != nil {
		mgr.Attach(tier1) // the dashboard (M7) signals rule changes through it
	}
	p.logger.Info("rules loaded", "enabled", rs.Len(), "total", len(rs.Rules()))

	// The alert dispatcher (SPEC section 11): every alert is stored, and
	// notified on the channels whose minimum it meets. A replay never
	// connects out, so it has no channels.
	var channels []alert.Channel
	if !p.replay {
		if channels, err = newChannels(p.cfg.Notifiers, reg.Dialer(), os.Getenv, p.logger); err != nil {
			return err
		}
		if len(channels) == 0 {
			p.logger.Info("no notifiers: alerts are stored and logged only")
		}
	}
	disp := alert.NewDispatcher(alert.Options{
		Inbox: inbox, Store: st, Clock: p.clock, IDs: event.NewSecureIDs(),
		DedupeWindow: p.cfg.Alerts.DedupeWindow, DigestMaxSeverity: alert.Severity(p.cfg.Alerts.FallbackDigestMaxSeverity),
		Channels: channels, RuleName: ruleNamer(func() *rules.Engine { return tier1 }), Logger: p.logger, LogAlerts: !p.quiet,
		Alive: p.alive("dispatcher"),
		Delivery: alert.DeliveryOptions{
			// No notification before the clock is synchronized (SPEC section 15).
			Ready: func(ctx context.Context) error { return reg.Dialer().WaitForClock(ctx, 5*time.Second) },
		},
	})
	if err := disp.Start(ctx); err != nil {
		return err
	}

	// Feed sync (SPEC section 9): what earlier syncs stored is loaded now,
	// so Tier 1 has its sets before the first event. Replay never connects
	// out.
	syncer := newSyncer(p.cfg, reg, st, sets, tier1, inv, p.logger, networksBroken)
	if err := syncer.Start(ctx); err != nil {
		return fmt.Errorf("feed sync: %w", err)
	}
	if !p.replay {
		for _, w := range syncer.Health() {
			p.logger.Warn("intelligence warning", "warning", w)
		}
	}
	for _, w := range tier1.Health() {
		p.logger.Warn("rule set warning", "warning", w)
	}

	started := time.Now()
	health := func() web.Health {
		h := web.Health{Since: started, Stages: map[string]any{
			"inventory": inv.Snapshot(), "tier1": tier1.Stats(), "alerts": inbox.Stats(), "dispatcher": disp.Stats(), "store": st.Stats(),
		}}
		if ag != nil {
			h.Stages["tier2"] = ag.Stats()
		}
		if acct != nil {
			h.Stages["traffic"] = acct.Stats()
		}
		if ss, ok := src.(sourceStats); ok {
			h.Stages["sensor"] = ss.Stats()
		}
		h.Warnings = append(h.Warnings, p.warnings...)
		h.Warnings = append(h.Warnings, tier1.Health()...)
		h.Warnings = append(h.Warnings, syncer.Health()...)
		synced, err := intel.ClockStatus()
		h.ClockSynced = synced || err != nil
		return h
	}

	sensorOut := make(chan event.Event, p.cfg.Queues.SensorEvents)
	invOut := make(chan event.Event, p.cfg.Queues.InventoryEvents)
	invDone := make(chan error, 1)
	go func() { invDone <- inv.Run(ctx, sensorOut, invOut) }()
	agentDone := make(chan struct{})
	if ag != nil {
		go func() {
			defer close(agentDone)
			ag.Run(ctx)
		}()
	} else {
		close(agentDone)
	}
	tier1Done := make(chan struct{})
	go func() {
		defer close(tier1Done)
		tier1.Run(invOut)
		// Tier 2 takes what is queued and finishes its jobs; whatever it
		// cannot judge alerts at the rule's severity (invariant I3).
		if ag != nil {
			ag.Close()
		}
		<-agentDone
		inbox.Close()
	}()
	dispatchDone := make(chan struct{})
	go func() {
		defer close(dispatchDone)
		// It runs until the inbox closes, after Tier 1 and Tier 2 have
		// finished, so the alerts they raise while stopping are stored.
		disp.Run(ctx)
	}()
	bgCtx, stopBg := context.WithCancel(ctx)
	var bg sync.WaitGroup
	defer func() { stopBg(); bg.Wait() }()
	if !p.replay && p.cfg.Dashboard.Bind != "" {
		srv, err := web.New(web.Options{
			Config: p.cfg, Store: st, Alerts: disp, Rules: mgr, Tier1: func() *rules.Engine { return tier1 }, Inventory: inv,
			Connectors: reg, Feeds: syncer.Status, Channels: channels, Health: health, Logger: p.logger,
			Agent: func() (agent.Stats, bool) {
				if ag == nil {
					return agent.Stats{}, false
				}
				return ag.Stats(), true
			},
		})
		if err != nil {
			return err
		}
		// The dashboard is beside the pipeline: if it cannot listen, capture
		// goes on and the error is logged.
		bg.Go(func() {
			if err := srv.Serve(bgCtx); err != nil {
				p.logger.Error("dashboard off", "err", err)
			}
		})
	}
	if !p.replay {
		keep := store.Retention{
			Metrics:      time.Duration(p.cfg.Retention.MetricsDays) * 24 * time.Hour,
			Events:       time.Duration(p.cfg.Retention.EventsDays) * 24 * time.Hour,
			TrafficHosts: time.Duration(p.cfg.Retention.TrafficHostsDays) * 24 * time.Hour,
			Traffic:      time.Duration(p.cfg.Retention.TrafficDays) * 24 * time.Hour,
		}
		bg.Go(func() { st.RunRetention(bgCtx, p.clock.Now, keep, time.Hour) })
		if acct != nil {
			bg.Go(func() { acct.Run(bgCtx) })
		}
		bg.Go(func() { syncer.Run(bgCtx) })
		if ss, ok := src.(sourceStats); ok {
			bg.Go(func() { recordDrops(bgCtx, p.clock, ss, st, rollup) })
		}
	}

	if p.clockUnsynced {
		// D-037: devices first seen before the clock was right learn
		// for a full window from when it is.
		bg.Go(func() {
			if reg.Dialer().WaitForClock(bgCtx, 10*time.Second) != nil {
				return
			}
			if _, err := inv.ClockSynced(bgCtx); err != nil && bgCtx.Err() == nil {
				p.logger.Warn("clock synchronized, but the inventory did not take it", "err", err)
			}
		})
	}
	// Once every stage runs and the capture socket is open, systemd may
	// consider the start done, and the watchdog starts watching.
	ready := func() {
		p.logger.Info("pipeline running", "startup", time.Since(processStart).Round(time.Millisecond).String())
		if p.notify == nil {
			return
		}
		if err := p.notify.Send("READY=1"); err != nil {
			p.logger.Warn("systemd notify failed", "err", err)
		}
		bg.Go(func() { p.watch.Run(bgCtx, p.notify, p.watchEvery, staleAfter, p.logger) })
	}
	if live, ok := src.(*sensor.Live); ok {
		live.Started = ready
	} else {
		ready()
	}

	runErr := src.Run(ctx, sensorOut)
	if p.notify != nil {
		_ = p.notify.Send("STOPPING=1")
	}
	close(sensorOut)
	invErr := <-invDone
	<-tier1Done
	<-dispatchDone
	stopBg()
	bg.Wait() // the last drop sample is in the rollup before it is flushed
	rollup.Flush()
	if acct != nil {
		acct.Flush() // what Tier 1 counted last; a replay has no Run
	}
	attrs := []any{"inventory", inv.Stats(), "tier1", tier1.Stats(), "alerts", inbox.Stats(), "dispatcher", disp.Stats(), "store", st.Stats()}
	if ag != nil {
		attrs = append(attrs, "tier2", ag.Stats())
	}
	if acct != nil {
		attrs = append(attrs, "traffic", acct.Stats())
	}
	if ss, ok := src.(sourceStats); ok {
		attrs = append(attrs, "stats", ss.Stats())
	}
	if p.replay {
		p.logger.Info("replay finished", attrs...)
	} else {
		p.logger.Info("stopping", attrs...)
	}
	return errors.Join(runErr, invErr)
}

// newSyncer wires feed sync to Tier 1 (indicator sets), the inventory (the
// KEV catalog, the OUI registry and the IP databases), and the store.
// networksBroken says that the IP databases in data_dir could not be used
// at start, so that their feed is due at once.
func newSyncer(cfg *config.Config, reg *intel.Registry, st *store.Store, base intel.Sets, tier1 *rules.Engine, inv *inventory.Inventory, logger *slog.Logger, networksBroken bool) *intel.Syncer {
	return intel.NewSyncer(reg, intel.SyncOptions{
		Store: st, Clock: event.SystemClock{}, Logger: logger, Base: base,
		OnSets: func(s intel.Sets) {
			if tier1 != nil {
				tier1.SetSets(s)
			}
		},
		OnKEV: func(rows []store.KEVRow) {
			m, err := inventory.NewKEVMatcher(rows)
			if err != nil {
				logger.Error("KEV catalog not applied", "err", err)
				return
			}
			if inv != nil {
				inv.SetKEV(m)
			}
		},
		Dir: cfg.DataDir,
		Files: map[string]intel.FileFeed{
			"ieee_oui": {
				Check: func(_ int, b []byte) (int, error) {
					t, err := inventory.LoadOUICSV(bytes.NewReader(b))
					return t.Len(), err
				},
				// MA-L holds about 40,000 assignments, MA-M and MA-S about
				// 7,000 each.
				Least: 1000,
				Replaced: func([][]byte) {
					if t := loadOUI(cfg.DataDir, logger); t != nil && inv != nil {
						inv.SetOUI(t)
					}
				},
			},
			"ip_location_db": {
				Check: func(i int, b []byte) (int, error) {
					return []func([]byte) (int, error){ipinfo.CheckASN, ipinfo.CheckCountry}[i](b)
				},
				Least: ipinfo.MinNetworks,
				Replaced: func(files [][]byte) {
					d, err := ipinfo.Open(files[0], files[1])
					if err != nil {
						logger.Error("IP databases not applied", "err", err)
						return
					}
					if inv != nil {
						inv.SetNetworks(d)
					}
				},
				Unusable: func() bool { return networksBroken },
			},
		},
	})
}

// internalSet returns the sensor's internal set as an interface that is
// nil when the set is: a nil *InternalSet must not become a non-nil
// interface.
func internalSet(s *sensor.InternalSet) intel.Internal {
	if s == nil {
		return nil
	}
	return s
}

// dialerConfig is how every command and the pipeline set up the dialer:
// with the configured internal networks only (SPEC section 9, D-130).
func dialerConfig(cfg *config.Config, logger *slog.Logger) intel.DialerConfig {
	return intel.DialerConfig{InternalNetworks: cfg.InternalPrefixes(), Logger: logger}
}

// loadNetworks reads the IP databases in data_dir, if they are there.
// Without them, events name no network. broken says that they are there
// and cannot be used: feed sync then replaces them at once.
func loadNetworks(dataDir string, logger *slog.Logger) (d *ipinfo.DB, broken bool) {
	var files [][]byte
	for _, name := range intel.IPFiles {
		b, err := os.ReadFile(filepath.Join(dataDir, name))
		if errors.Is(err, os.ErrNotExist) {
			logger.Info("no IP databases; events name no network owner or country", "dir", dataDir)
			return nil, false
		}
		if err != nil {
			logger.Warn("cannot read an IP database", "file", name, "err", err)
			return nil, true
		}
		files = append(files, b)
	}
	d, err := ipinfo.Open(files[0], files[1])
	if err != nil {
		logger.Warn("cannot use the IP databases; feed sync replaces them", "dir", dataDir, "err", err)
		return nil, true
	}
	logger.Info("IP databases loaded", "dir", dataDir)
	return d, false
}

// configSets builds the indicator sets that come from the config:
// dns_resolvers. Feed sets come from feed sync; owner_allow arrives with
// the dashboard (M7).
func configSets(cfg *config.Config) (intel.Sets, error) {
	var b intel.Builder
	for _, a := range cfg.DNSResolverAddrs() {
		b.AddPrefix(netip.PrefixFrom(a, a.BitLen()))
	}
	return intel.NewSets(map[string]*intel.Set{"dns_resolvers": b.Build()})
}

// recordDrops adds the sensor's and the store's drop counters to the
// per-minute metrics (SPEC section 12) every 10 seconds, and once more
// when ctx ends.
func recordDrops(ctx context.Context, clock event.Clock, ss sourceStats, st *store.Store, r *store.Rollup) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	var last sensor.SourceStats
	var lastBulk uint64
	sample := func() {
		s, bulk, now := ss.Stats(), st.Stats().BulkDropped, clock.Now()
		r.Add(now, "drops", "sensor", int64(s.EventsDropped-last.EventsDropped))
		r.Add(now, "drops", "kernel", int64(s.KernelDrops-last.KernelDrops))
		r.Add(now, "drops", "store_bulk", int64(bulk-lastBulk))
		last, lastBulk = s, bulk
	}
	for {
		select {
		case <-ctx.Done():
			sample()
			return
		case <-t.C:
			sample()
		}
	}
}

// loadOUI reads the IEEE registries in data_dir that are there. Without
// them, devices have no vendor and classification relies on what they
// announce. One unreadable file does not cost the others.
func loadOUI(dataDir string, logger *slog.Logger) *inventory.OUITable {
	t := &inventory.OUITable{}
	for _, name := range intel.OUIFiles {
		path := filepath.Join(dataDir, name)
		f, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err == nil {
			err = t.AddCSV(f)
			f.Close()
		}
		if err != nil {
			logger.Warn("cannot read OUI registry", "path", path, "err", err)
		}
	}
	if t.Len() == 0 {
		logger.Info("no OUI registry; device vendors stay unknown", "dir", dataDir)
		return nil
	}
	logger.Info("OUI registries loaded", "dir", dataDir, "prefixes", t.Len())
	return t
}

// runReplay replays a pcap through the pipeline. tmpl, when set, adjusts
// the pipeline (lfa rules test). It returns the exit code.
func runReplay(ctx context.Context, cfg *config.Config, path, dbPath string, logger *slog.Logger, tmpl func(*pipeline)) int {
	f, err := os.Open(path)
	if err != nil {
		logger.Error("cannot open pcap", "err", err)
		return 1
	}
	defer f.Close()
	if dbPath == "" {
		dir, err := os.MkdirTemp("", "lfa-replay-")
		if err != nil {
			logger.Error("cannot create a temporary database", "err", err)
			return 1
		}
		defer os.RemoveAll(dir)
		dbPath = filepath.Join(dir, store.FileName)
	}
	clock := event.NewManualClock(time.Time{})
	internal := sensor.NewInternalSet(cfg.InternalPrefixes())
	src := &sensor.Replay{
		Reader: f, Config: sensor.ConfigFrom(cfg, ownMACs(logger)), IDs: event.NewSecureIDs(),
		Internal: internal, Logger: logger, Clock: clock,
	}
	logger.Info("replaying", "file", path, "db", dbPath)
	p := pipeline{cfg: cfg, logger: logger, clock: clock, replay: true, internal: internal}
	if tmpl != nil {
		tmpl(&p)
	}
	if err := p.run(ctx, src, dbPath); err != nil && !errors.Is(err, context.Canceled) {
		logger.Error("replay failed", "file", path, "err", err)
		return 1
	}
	return 0
}

func runLive(ctx context.Context, cfg *config.Config, logger *slog.Logger) int {
	name := cfg.Capture.Interface
	iface, err := net.InterfaceByName(name)
	if err != nil {
		logger.Error("capture interface not found", "interface", name, "err", err)
		return 1
	}
	// SPEC section 15: the capture interface must have no IP configuration:
	// an error in the log and a health warning on the dashboard.
	var warnings []string
	if addrs, err := iface.Addrs(); err == nil && len(addrs) > 0 {
		list := make([]string, len(addrs))
		for i, a := range addrs {
			list[i] = a.String()
		}
		logger.Error("capture interface has IP addresses; it should have none (SPEC section 15)", "interface", name, "addresses", list)
		warnings = append(warnings, fmt.Sprintf("the capture interface %s has %d IP addresses; it should have none (see the runbook)", name, len(list)))
	}
	clock := event.SystemClock{}
	internal := sensor.NewInternalSet(cfg.InternalPrefixes())
	notify, every, err := watchdog.FromEnv(os.Getenv)
	if err != nil {
		logger.Warn("systemd notify settings ignored", "err", err)
	}
	watch := watchdog.New(nil)
	src := &sensor.Live{
		Interface: name, Config: sensor.ConfigFrom(cfg, ownMACs(logger)), Clock: clock, IDs: event.NewSecureIDs(),
		Internal: internal, Logger: logger, Alive: watch.Stage("sensor").Mark,
	}
	synced, clockErr := intel.ClockStatus()
	if clockErr == nil && !synced {
		logger.Warn("the system clock is not synchronized yet: events are stamped with it, and devices first seen now learn again once it is")
	}
	logger.Info("capturing", "interface", name, "watchdog", every > 0)
	p := pipeline{cfg: cfg, logger: logger, clock: clock, internal: internal, watch: watch, notify: notify, watchEvery: every,
		clockUnsynced: clockErr == nil && !synced, warnings: warnings}
	err = p.run(ctx, src, filepath.Join(cfg.DataDir, store.FileName))
	if err != nil {
		logger.Error("capture failed", "interface", name, "err", err)
		return 1
	}
	return 0
}
