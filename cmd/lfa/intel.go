package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
	"github.com/devsoftx/local-firewall-agent/internal/sensor"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

const intelUsage = `Usage:
  lfa intel status [--config PATH] [--secrets FILE]
  lfa intel sync   [--config PATH] [--secrets FILE] [FEED...]
  lfa intel lookup [--config PATH] [--secrets FILE] ip|ioc|cve VALUE

status lists the connector registry and each connector's last sync and
quota use, from data_dir/lfa.db.

sync syncs the named feeds (every enabled feed when none is named) once,
now, into data_dir/lfa.db, then exits. A running daemon uses the new data
after its next start.

lookup runs one lookup the way the agent will (M5): the same argument
checks, cache and quota. It prints the result as JSON. Only the configured
internal_networks and local_domains count as internal here; the addresses
the daemon learns from traffic are not known to this command.

Secrets come from the environment, as systemd sets them from
/etc/lfa/secrets.env; --secrets FILE reads that file instead. Every
connection goes through the allowlisted dialer and waits for the clock to
be synchronized.
`

func cmdIntel(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, intelUsage)
		return 2
	}
	switch args[0] {
	case "status", "sync", "lookup":
	case "help", "-h", "--help":
		fmt.Fprint(stdout, intelUsage)
		return 0
	default:
		fmt.Fprintf(stderr, "lfa intel: unknown command %q\n\n%s", args[0], intelUsage)
		return 2
	}
	fs := flag.NewFlagSet("intel "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to config.yaml (default "+config.DefaultPath+" if it exists)")
	secrets := fs.String("secrets", "", "read secrets from this KEY=VALUE file instead of the environment")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	cfg, err := testConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "lfa: %v\n", err)
		return 1
	}
	getenv := os.Getenv
	if *secrets != "" {
		m, err := readSecrets(*secrets)
		if err != nil {
			fmt.Fprintf(stderr, "lfa: %v\n", err)
			return 1
		}
		getenv = func(k string) string { return m[k] }
	}
	logger := newLogger(stderr, cfg.SlogLevel())
	reg, err := intel.NewRegistry(cfg.Connectors, intel.RegistryOptions{
		Getenv: getenv,
		Dialer: intel.DialerConfig{Internal: sensor.NewInternalSet(cfg.InternalPrefixes()), Logger: logger},
	})
	if err != nil {
		fmt.Fprintf(stderr, "lfa: %v\n", err)
		return 1
	}
	st, err := store.Open(ctx, filepath.Join(cfg.DataDir, store.FileName), store.Options{
		PriorityQueue: cfg.Queues.StorePriority, BulkQueue: cfg.Queues.StoreBulk, Logger: logger,
	})
	if err != nil {
		fmt.Fprintf(stderr, "lfa: %v\n", err)
		return 1
	}
	defer st.Close()

	switch args[0] {
	case "status":
		if fs.NArg() > 0 {
			fmt.Fprint(stderr, intelUsage)
			return 2
		}
		return intelStatus(ctx, reg, st, stdout, stderr)
	case "sync":
		sets, err := configSets(cfg)
		if err != nil {
			fmt.Fprintf(stderr, "lfa: %v\n", err)
			return 1
		}
		_, broken := loadNetworks(cfg.DataDir, logger)
		syncer := newSyncer(cfg, reg, st, sets, nil, nil, logger, broken)
		if err := syncer.Start(ctx); err != nil {
			fmt.Fprintf(stderr, "lfa: %v\n", err)
			return 1
		}
		return intelSync(ctx, reg, syncer, fs.Args(), stdout, stderr)
	}
	if fs.NArg() != 2 {
		fmt.Fprint(stderr, intelUsage)
		return 2
	}
	lk := intel.NewLookups(reg, intel.LookupOptions{
		Store: st, Internal: sensor.NewInternalSet(cfg.InternalPrefixes()), LocalDomains: cfg.LocalDomains, Logger: logger,
	})
	// No waiting for the clock here: an unsynchronized clock makes the
	// lookup unavailable, and the result says so.
	var res any
	var out *intel.Outcome
	switch fs.Arg(0) {
	case "ip":
		r := lk.IP(ctx, fs.Arg(1))
		res, out = r, &r.Outcome
	case "ioc":
		r := lk.IOC(ctx, fs.Arg(1))
		res, out = r, &r.Outcome
	case "cve":
		r := lk.CVE(ctx, fs.Arg(1))
		res, out = r, &r.Outcome
	default:
		fmt.Fprint(stderr, intelUsage)
		return 2
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
	if out.Status == intel.StatusOK || out.Status == intel.StatusNotFound {
		return 0
	}
	return 1
}

func intelStatus(ctx context.Context, reg *intel.Registry, st *store.Store, stdout, stderr io.Writer) int {
	states, err := st.ConnectorStates(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "lfa: %v\n", err)
		return 1
	}
	byID := map[string]store.ConnectorState{}
	for _, s := range states {
		byID[s.ID] = s
	}
	when := func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return t.UTC().Format(time.RFC3339)
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CONNECTOR\tKIND\tSTATE\tLAST SUCCESS\tENTRIES / QUOTA\tLAST ERROR")
	for _, id := range reg.IDs() {
		c, _ := reg.Get(id)
		s := byID[id]
		state := "on"
		if !c.Enabled() {
			state = "off: " + c.Off
		}
		count := fmt.Sprint(s.Entries)
		if c.Kind == config.KindLookup {
			used := 0
			if s.QuotaDay == time.Now().UTC().Format(time.DateOnly) {
				used = s.QuotaUsed
			}
			count = fmt.Sprintf("%d of %d today", used, c.Quota.PerDay)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", id, c.Kind, state, when(s.LastSuccess), count, intel.Clean(s.LastError, 300))
	}
	tw.Flush()
	return 0
}

func intelSync(ctx context.Context, reg *intel.Registry, syncer *intel.Syncer, ids []string, stdout, stderr io.Writer) int {
	if len(ids) == 0 {
		for _, id := range reg.IDs() {
			if c, _ := reg.Get(id); c.Kind == config.KindFeed && c.Enabled() {
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		fmt.Fprintln(stderr, "lfa intel sync: no enabled feed connectors")
		return 1
	}
	if err := reg.Dialer().WaitForClock(ctx, time.Second); err != nil {
		return 1
	}
	code := 0
	for _, id := range ids {
		if err := syncer.SyncNow(ctx, id); err != nil {
			fmt.Fprintf(stdout, "%s: failed: %v\n", id, err)
			code = 1
			continue
		}
		for _, s := range syncer.Status() {
			if s.ID == id {
				fmt.Fprintf(stdout, "%s: synced, %d entries\n", id, s.Entries)
			}
		}
	}
	return code
}

// readSecrets reads a systemd EnvironmentFile: KEY=VALUE lines, # comments,
// values optionally in double or single quotes.
func readSecrets(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m := map[string]string{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%s:%d: not KEY=VALUE", path, n)
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		m[strings.TrimSpace(strings.TrimPrefix(k, "export "))] = v
	}
	return m, sc.Err()
}
