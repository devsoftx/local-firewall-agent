package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/inventory"
	"github.com/devsoftx/local-firewall-agent/internal/sensor"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// ouiFile is the IEEE MA-L listing (oui.csv) the inventory reads vendors
// from, when present in data_dir (DECISIONS.md D-034).
const ouiFile = "oui.csv"

// pipeline is SPEC section 3 as far as M2 goes: source, then inventory,
// then (until Tier 1 arrives in M3) an event log. The store sits beside it.
type pipeline struct {
	cfg    *config.Config
	logger *slog.Logger
	clock  event.Clock
	replay bool // replay waits for room in queues; live drops and counts
	level  slog.Level
}

// sourceStats is what both sensor sources report.
type sourceStats interface{ Stats() sensor.SourceStats }

func (p pipeline) run(ctx context.Context, src event.EventSource, dbPath string) error {
	opts := store.Options{PriorityQueue: p.cfg.Queues.StorePriority, BulkQueue: p.cfg.Queues.StoreBulk, Logger: p.logger}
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
	inv := inventory.New(inventory.ConfigFrom(p.cfg), inventory.Options{
		Clock: p.clock, Store: st, OUI: loadOUI(p.cfg.DataDir, p.logger), Metrics: rollup,
		Logger: p.logger, WaitForRoom: p.replay,
	})
	if err := inv.Load(ctx, st); err != nil {
		return err
	}

	sensorOut := make(chan event.Event, p.cfg.Queues.SensorEvents)
	invOut := make(chan event.Event, p.cfg.Queues.InventoryEvents)
	invDone := make(chan error, 1)
	go func() { invDone <- inv.Run(ctx, sensorOut, invOut) }()
	sinkDone := make(chan struct{})
	go func() {
		defer close(sinkDone)
		for e := range invOut {
			p.logger.Log(context.Background(), p.level, "event", "event", e)
		}
	}()
	bgCtx, stopBg := context.WithCancel(ctx)
	var bg sync.WaitGroup
	defer func() { stopBg(); bg.Wait() }()
	if !p.replay {
		keep := store.Retention{
			Metrics: time.Duration(p.cfg.Retention.MetricsDays) * 24 * time.Hour,
			Events:  time.Duration(p.cfg.Retention.EventsDays) * 24 * time.Hour,
		}
		bg.Go(func() { st.RunRetention(bgCtx, p.clock.Now, keep, time.Hour) })
		if ss, ok := src.(sourceStats); ok {
			bg.Go(func() { recordDrops(bgCtx, p.clock, ss, st, rollup) })
		}
	}

	runErr := src.Run(ctx, sensorOut)
	close(sensorOut)
	invErr := <-invDone
	<-sinkDone
	stopBg()
	bg.Wait() // the last drop sample is in the rollup before it is flushed
	rollup.Flush()
	attrs := []any{"inventory", inv.Stats(), "store", st.Stats()}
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

// loadOUI reads data_dir/oui.csv when it is there. Without it, devices have
// no vendor and classification relies on DHCP and announced services.
func loadOUI(dataDir string, logger *slog.Logger) *inventory.OUITable {
	path := filepath.Join(dataDir, ouiFile)
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		logger.Info("no OUI table; device vendors stay unknown", "path", path)
		return nil
	}
	if err != nil {
		logger.Warn("cannot read OUI table", "path", path, "err", err)
		return nil
	}
	defer f.Close()
	t, err := inventory.LoadOUICSV(f)
	if err != nil {
		logger.Warn("cannot read OUI table", "path", path, "err", err)
		return nil
	}
	logger.Info("OUI table loaded", "path", path, "prefixes", t.Len())
	return t
}

func runReplay(ctx context.Context, cfg *config.Config, path, dbPath string, logger *slog.Logger) int {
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
	src := &sensor.Replay{
		Reader: f, Config: sensor.ConfigFrom(cfg, ownMACs(logger)), IDs: event.NewSecureIDs(),
		Internal: sensor.NewInternalSet(cfg.InternalPrefixes()), Logger: logger, Clock: clock,
	}
	logger.Info("replaying", "file", path, "db", dbPath)
	err = pipeline{cfg: cfg, logger: logger, clock: clock, replay: true, level: slog.LevelInfo}.run(ctx, src, dbPath)
	if err != nil && !errors.Is(err, context.Canceled) {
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
	// SPEC section 15: the capture interface must have no IP configuration.
	if addrs, err := iface.Addrs(); err == nil && len(addrs) > 0 {
		list := make([]string, len(addrs))
		for i, a := range addrs {
			list[i] = a.String()
		}
		logger.Error("capture interface has IP addresses; it should have none (SPEC section 15)", "interface", name, "addresses", list)
	}
	clock := event.SystemClock{}
	src := &sensor.Live{
		Interface: name, Config: sensor.ConfigFrom(cfg, ownMACs(logger)), Clock: clock, IDs: event.NewSecureIDs(),
		Internal: sensor.NewInternalSet(cfg.InternalPrefixes()), Logger: logger,
	}
	logger.Info("capturing", "interface", name)
	err = pipeline{cfg: cfg, logger: logger, clock: clock, level: slog.LevelDebug}.run(ctx, src, filepath.Join(cfg.DataDir, store.FileName))
	if err != nil {
		logger.Error("capture failed", "interface", name, "err", err)
		return 1
	}
	return 0
}
