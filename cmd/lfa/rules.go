package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/devsoftx/local-firewall-agent/deploy"
	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/rules"
)

const rulesUsage = `Usage:
  lfa rules validate [--seeds] PATH...
  lfa rules test --pcap FILE [--config PATH] [--seeds] [--all] [PATH...]
  lfa rules fields

validate checks rule files (or directories of *.yaml) as one rule set and
prints the validator's warnings. With --seeds, the shipped seed rules are
part of the set, and a file rule with a seed rule's ID replaces it, as an
owner's edit does.

test replays a pcap through the sensor, the inventory and Tier 1 with the
given rules (the shipped seed rules when no PATH is given), and prints one
JSON line per non-allow verdict (--all: per event). The inventory starts
empty, so every device is new. Indicator sets are empty, except
dns_resolvers from the config: the replay uses a temporary database and
never connects out.

fields lists the field paths rules can match.
`

func cmdRules(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, rulesUsage)
		return 2
	}
	switch args[0] {
	case "validate":
		return cmdRulesValidate(args[1:], stdout, stderr)
	case "test":
		return cmdRulesTest(ctx, args[1:], stdout, stderr)
	case "fields":
		return cmdRulesFields(stdout)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, rulesUsage)
		return 0
	}
	fmt.Fprintf(stderr, "lfa rules: unknown command %q\n\n%s", args[0], rulesUsage)
	return 2
}

// loadRules reads rules from paths, after the shipped seeds when seeds is
// set. A file rule with a seed rule's ID replaces it.
func loadRules(paths []string, seeds bool) ([]rules.Rule, error) {
	var own []rules.Rule
	var errs []error
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var rs []rules.Rule
		if info.IsDir() {
			rs, err = rules.LoadFS(os.DirFS(p), ".")
			if err == nil && len(rs) == 0 {
				err = fmt.Errorf("%s: no *.yaml files", p)
			}
		} else {
			var data []byte
			if data, err = os.ReadFile(p); err == nil {
				rs, err = rules.ParseFile(filepath.Base(p), data)
			}
		}
		if err != nil {
			errs = append(errs, err)
		}
		own = append(own, rs...)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	if !seeds {
		return own, nil
	}
	shipped, err := rules.LoadFS(deploy.SeedRules, deploy.SeedDir)
	if err != nil {
		return nil, fmt.Errorf("shipped seed rules: %w", err)
	}
	replaced := map[string]bool{}
	for _, r := range own {
		replaced[r.ID] = true
	}
	var out []rules.Rule
	for _, r := range shipped {
		if !replaced[r.ID] {
			out = append(out, r)
		}
	}
	return append(out, own...), nil
}

func cmdRulesValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seeds := fs.Bool("seeds", false, "include the shipped seed rules")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 && !*seeds {
		fmt.Fprint(stderr, "lfa rules validate: name rule files or directories, or --seeds\n\n"+rulesUsage)
		return 2
	}
	list, err := loadRules(fs.Args(), *seeds)
	if err != nil {
		fmt.Fprintf(stderr, "lfa rules validate: invalid:\n%s\n", err)
		return 1
	}
	rs, err := rules.Compile(list)
	if err != nil {
		fmt.Fprintf(stderr, "lfa rules validate: invalid:\n%s\n", err)
		return 1
	}
	for _, w := range rs.Warnings() {
		fmt.Fprintf(stdout, "warning: %s\n", w)
	}
	fmt.Fprintf(stdout, "%d rules valid (%d enabled), %d warnings\n", len(list), rs.Len(), len(rs.Warnings()))
	return 0
}

// verdictLine is one line of lfa rules test output.
type verdictLine struct {
	Verdict     rules.Verdict `json:"verdict"`
	RuleID      string        `json:"rule_id,omitempty"`
	RuleVersion int           `json:"rule_version,omitempty"`
	Severity    string        `json:"severity,omitempty"`
	Event       *event.Event  `json:"event"`
}

func cmdRulesTest(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pcap := fs.String("pcap", "", "pcap or pcapng file to replay (required)")
	configPath := fs.String("config", "", "path to config.yaml (default: "+config.DefaultPath+" if it exists, else built-in defaults)")
	seeds := fs.Bool("seeds", false, "include the shipped seed rules alongside PATH")
	all := fs.Bool("all", false, "print every event, allowed ones too")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *pcap == "" {
		fmt.Fprint(stderr, "lfa rules test: --pcap is required\n\n"+rulesUsage)
		return 2
	}
	cfg, err := testConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "lfa: %v\n", err)
		return 1
	}
	list, err := loadRules(fs.Args(), *seeds || fs.NArg() == 0)
	if err != nil {
		fmt.Fprintf(stderr, "lfa rules test: invalid:\n%s\n", err)
		return 1
	}
	rs, err := rules.Compile(list)
	if err != nil {
		fmt.Fprintf(stderr, "lfa rules test: invalid:\n%s\n", err)
		return 1
	}
	// Logs go to stderr, warnings and up, so stdout is only verdicts.
	logger := newLogger(stderr, max(cfg.SlogLevel(), slog.LevelWarn))
	enc := json.NewEncoder(stdout)
	counts := map[rules.Verdict]int{}
	var encErr error
	code := runReplay(ctx, cfg, *pcap, "", logger, func(p *pipeline) {
		p.rules, p.quiet = rs, true
		p.onVerdict = func(e *event.Event, r rules.Result) {
			counts[r.Verdict]++
			if r.Verdict == rules.Allow && !*all {
				return
			}
			if err := enc.Encode(verdictLine{Verdict: r.Verdict, RuleID: r.RuleID, RuleVersion: r.Version, Severity: string(r.Severity), Event: e}); err != nil && encErr == nil {
				encErr = err
			}
		}
	})
	if encErr != nil {
		fmt.Fprintf(stderr, "lfa rules test: %v\n", encErr)
		return 1
	}
	if code == 0 {
		fmt.Fprintf(stderr, "lfa rules test: %d events: %d allow, %d alert, %d escalate\n",
			counts[rules.Allow]+counts[rules.Alert]+counts[rules.Escalate], counts[rules.Allow], counts[rules.Alert], counts[rules.Escalate])
	}
	return code
}

// testConfig loads the config for lfa rules test: the named file, else
// the default path if present, else the built-in defaults.
func testConfig(path string) (*config.Config, error) {
	if path != "" {
		return config.Load(path)
	}
	cfg, err := config.Load(config.DefaultPath)
	if errors.Is(err, fs.ErrNotExist) {
		return config.Parse(nil)
	}
	return cfg, err
}

func cmdRulesFields(stdout io.Writer) int {
	for _, f := range rules.Fields() {
		line := fmt.Sprintf("%-34s %s", f.Path, f.Kind)
		if len(f.Values) > 0 {
			line += ": " + strings.Join(f.Values, " | ")
		}
		if f.InSet {
			line += "; in_set applies"
		}
		if len(f.Types) > 0 {
			line += " [" + strings.Join(f.Types, ", ") + "]"
		}
		fmt.Fprintln(stdout, line)
	}
	return 0
}
