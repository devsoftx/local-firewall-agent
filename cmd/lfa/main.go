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

	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/sensor"
)

// version is set at build time: -ldflags "-X main.version=...".
var version = "dev"

const usageText = `Usage: lfa <command> [flags]

Commands:
  run       Run the daemon (flags: --config PATH, --pcap FILE)
  version   Print version information

run --pcap FILE replays a pcap or pcapng file through the sensor instead of
capturing, logs each event, and exits at the end of the file.

Planned: rules validate|test (M3), admin set-password (M7).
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

// cmdRun loads the config, starts logging, and runs the sensor: replaying
// --pcap to its end, or capturing live until ctx is cancelled. Until the
// inventory exists (M2), sensor events are logged.
func cmdRun(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", config.DefaultPath, "path to config.yaml")
	pcapPath := fs.String("pcap", "", "replay this pcap or pcapng file instead of capturing, then exit")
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
	if *pcapPath != "" {
		return runReplay(ctx, cfg, *pcapPath, logger)
	}
	if cfg.Capture.Interface == "" {
		logger.Warn("capture.interface is not set; capture stays off until the config names an interface")
		<-ctx.Done()
		logger.Info("stopping")
		return 0
	}
	return runLive(ctx, cfg, logger)
}

// runSensor runs src until it ends, logging every event at level, and
// returns its error.
func runSensor(ctx context.Context, src event.EventSource, queue int, logger *slog.Logger, level slog.Level) error {
	events := make(chan event.Event, queue)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for e := range events {
			logger.Log(context.Background(), level, "event", "event", e)
		}
	}()
	err := src.Run(ctx, events)
	close(events)
	<-done
	return err
}

func runReplay(ctx context.Context, cfg *config.Config, path string, logger *slog.Logger) int {
	f, err := os.Open(path)
	if err != nil {
		logger.Error("cannot open pcap", "err", err)
		return 1
	}
	defer f.Close()
	src := &sensor.Replay{
		Reader:   f,
		Config:   sensor.ConfigFrom(cfg, ownMACs(logger)),
		IDs:      event.NewSecureIDs(),
		Internal: sensor.NewInternalSet(cfg.InternalPrefixes()),
		Logger:   logger,
	}
	err = runSensor(ctx, src, cfg.Queues.SensorEvents, logger, slog.LevelInfo)
	if err != nil && !errors.Is(err, context.Canceled) {
		logger.Error("replay failed", "file", path, "err", err)
		return 1
	}
	logger.Info("replay finished", "file", path, "stats", src.Stats())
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
	src := &sensor.Live{
		Interface: name,
		Config:    sensor.ConfigFrom(cfg, ownMACs(logger)),
		Clock:     event.SystemClock{},
		IDs:       event.NewSecureIDs(),
		Internal:  sensor.NewInternalSet(cfg.InternalPrefixes()),
		Logger:    logger,
	}
	logger.Info("capturing", "interface", name)
	if err := runSensor(ctx, src, cfg.Queues.SensorEvents, logger, slog.LevelDebug); err != nil {
		logger.Error("capture failed", "interface", name, "err", err)
		return 1
	}
	logger.Info("stopping", "stats", src.Stats())
	return 0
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
