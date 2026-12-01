// Command lfa is the Local Firewall Agent daemon and its admin CLI (SPEC section 5).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/sensor"
	"github.com/devsoftx/local-firewall-agent/internal/watchdog"
)

// version is set at build time: -ldflags "-X main.version=...".
var version = "dev"

// processStart is when the process began, for the startup time SPEC
// section 15 targets (under 5 s to capturing).
var processStart = time.Now()

const usageText = `Usage: lfa <command> [flags]

Commands:
  run       Run the daemon (flags: --config PATH, --pcap FILE, --db PATH)
  rules     Check rule files and try them on a capture: lfa rules help
  intel     Feed status, a one-off sync, and lookups: lfa intel help
  notify    Send a test notification: lfa notify help
  admin     Set the dashboard password: lfa admin help
  version   Print version information

run --pcap FILE replays a pcap or pcapng file through the sensor, the
inventory, Tier 1 and the alert dispatcher instead of capturing, logs each
alert (and, at log level debug, each event), and exits at the end of the
file. A replay never connects out: no Tier 2, no notifications. Its
database is temporary unless --db PATH names one to keep.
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
	case "rules":
		return cmdRules(ctx, args[1:], stdout, stderr)
	case "intel":
		return cmdIntel(ctx, args[1:], stdout, stderr)
	case "notify":
		return cmdNotify(ctx, args[1:], stdout, stderr)
	case "admin":
		return cmdAdmin(ctx, args[1:], os.Stdin, stdout, stderr)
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

// cmdRun loads the config, starts logging, and runs the pipeline: replaying
// --pcap to its end, or capturing live until ctx is cancelled.
func cmdRun(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", config.DefaultPath, "path to config.yaml")
	pcapPath := fs.String("pcap", "", "replay this pcap or pcapng file instead of capturing, then exit")
	dbPath := fs.String("db", "", "with --pcap: keep the replay's database at this path (default: a temporary one, deleted at exit)")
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
	if *dbPath != "" && *pcapPath == "" {
		fmt.Fprintln(stderr, "lfa run: --db only applies with --pcap; live capture uses data_dir")
		return 2
	}
	if *pcapPath != "" {
		return runReplay(ctx, cfg, *pcapPath, *dbPath, logger, nil)
	}
	if cfg.Capture.Interface == "" {
		logger.Warn("capture.interface is not set; capture stays off until the config names an interface")
		// Still a healthy service to systemd: ready, and fed while it waits.
		notify, every, err := watchdog.FromEnv(os.Getenv)
		if err != nil {
			logger.Warn("systemd notify settings ignored", "err", err)
		}
		_ = notify.Send("READY=1")
		go watchdog.New(nil).Run(ctx, notify, every, time.Minute, logger)
		<-ctx.Done()
		_ = notify.Send("STOPPING=1")
		logger.Info("stopping")
		return 0
	}
	return runLive(ctx, cfg, logger)
}

// ownMACs lists this host's MAC addresses. Frames to or from them are the
// Pi's own traffic and are dropped (SPEC section 6).
func ownMACs(logger *slog.Logger) []sensor.MAC {
	ifaces, err := net.Interfaces()
	if err != nil {
		logger.Warn("cannot list network interfaces; own traffic will not be excluded", "err", err)
		return nil
	}
	var out []sensor.MAC
	for _, i := range ifaces {
		if m, ok := sensor.MACFromHardwareAddr(i.HardwareAddr); ok && m != (sensor.MAC{}) {
			out = append(out, m)
		}
	}
	return out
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
