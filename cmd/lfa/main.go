// Command lfa is the Local Firewall Agent daemon and its admin CLI (SPEC section 5).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"syscall"

	"github.com/devsoftx/local-firewall-agent/internal/config"
)

// version is set at build time: -ldflags "-X main.version=...".
var version = "dev"

const usageText = `Usage: lfa <command> [flags]

Commands:
  run       Run the daemon (flags: --config PATH)
  version   Print version information

Planned: run --pcap (M1), rules validate|test (M3), admin set-password (M7).
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run dispatches a subcommand and returns the process exit code:
// 0 success, 1 runtime or config error, 2 usage error.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "run":
		return cmdRun(ctx, args[1:], stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, versionString())
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	default:
		fmt.Fprintf(stderr, "lfa: unknown command %q\n\n%s", args[0], usageText)
		return 2
	}
}

// cmdRun loads the config, starts logging, and runs until ctx is cancelled.
// Capture and the pipeline arrive in M1 and later milestones.
func cmdRun(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", config.DefaultPath, "path to config.yaml")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "lfa run: unexpected argument %q\n", fs.Arg(0))
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "lfa: %v\n", err)
		return 1
	}

	logger := newLogger(stdout, cfg.SlogLevel())
	logger.Info("starting", "version", version, "config", *configPath, "data_dir", cfg.DataDir)
	if cfg.Capture.Interface == "" {
		logger.Warn("capture.interface is not set; capture stays off until the config names an interface")
	}

	<-ctx.Done()
	logger.Info("stopping")
	return 0
}

// newLogger returns the daemon's JSON logger on w (journald collects stdout).
func newLogger(w io.Writer, level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}))
}

func versionString() string {
	commit, dirty := "unknown", ""
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				commit = s.Value
				if len(commit) > 12 {
					commit = commit[:12]
				}
			case "vcs.modified":
				if s.Value == "true" {
					dirty = "-dirty"
				}
			}
		}
	}
	return fmt.Sprintf("lfa %s (commit %s%s, %s, %s/%s)", version, commit, dirty, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
