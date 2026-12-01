// Package watchdog keeps the systemd watchdog fed while the pipeline is
// alive (SPEC section 15). Each pipeline stage marks its liveness from a
// ticker in its main loop; the supervisor pings systemd only while every
// stage has marked recently. A stage stuck in a call stops marking, the
// pings stop, and systemd restarts the daemon. An idle network keeps the
// tickers running, so it does not.
//
// Liveness is measured on the monotonic clock, never wall or event time:
// an NTP step (the Pi has no real-time clock) must not make every stage
// look stuck, or hide one that is.
package watchdog

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Stage is one stage's liveness. A nil *Stage is valid and marks nothing,
// so components take one optionally.
type Stage struct {
	name string
	sup  *Supervisor
	last atomic.Int64 // nanoseconds since the supervisor began, at the last mark
}

// Mark records that the stage's main loop is running.
func (s *Stage) Mark() {
	if s != nil {
		s.last.Store(int64(s.sup.since()))
	}
}

// Supervisor watches the stages.
type Supervisor struct {
	mu     sync.Mutex
	stages []*Stage
	now    func() time.Time
	base   time.Time
}

// New returns a supervisor. now is time.Now when nil, whose readings carry
// the monotonic clock; tests pass a clock of their own.
func New(now func() time.Time) *Supervisor {
	if now == nil {
		now = time.Now
	}
	return &Supervisor{now: now, base: now()}
}

// since is the time since the supervisor began: monotonic with time.Now.
func (s *Supervisor) since() time.Duration { return s.now().Sub(s.base) }

// Stage registers a stage, marked as alive now.
func (s *Supervisor) Stage(name string) *Stage {
	st := &Stage{name: name, sup: s}
	st.Mark()
	s.mu.Lock()
	s.stages = append(s.stages, st)
	s.mu.Unlock()
	return st
}

// MarkAll marks every stage alive: when supervision begins, so a slow
// start is not taken for a stuck stage.
func (s *Supervisor) MarkAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, st := range s.stages {
		st.Mark()
	}
}

// Stale returns the stages that have not marked within maxAge, sorted.
func (s *Supervisor) Stale(maxAge time.Duration) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := int64(s.since() - maxAge)
	var out []string
	for _, st := range s.stages {
		if st.last.Load() < cutoff {
			out = append(out, st.name)
		}
	}
	slices.Sort(out)
	return out
}

// Run pings n every interval while no stage is staler than maxAge, until
// ctx ends. While a stage is stale it logs once and pings nothing, so
// systemd's WatchdogSec ends the daemon.
func (s *Supervisor) Run(ctx context.Context, n *Notifier, interval, maxAge time.Duration, log *slog.Logger) {
	if n == nil || interval <= 0 {
		return
	}
	s.MarkAll()
	t := time.NewTicker(interval)
	defer t.Stop()
	warned := false
	for {
		if stale := s.Stale(maxAge); len(stale) > 0 {
			if !warned {
				log.Error("pipeline stage stuck; the systemd watchdog will restart LFA", "stages", stale, "max_age", maxAge)
				warned = true
			}
		} else {
			warned = false
			if err := n.Send("WATCHDOG=1"); err != nil {
				log.Warn("watchdog ping failed", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Notifier speaks systemd's notify protocol (sd_notify(3)): one datagram
// per message to the socket NOTIFY_SOCKET names.
type Notifier struct {
	addr *net.UnixAddr
}

// FromEnv returns a notifier for NOTIFY_SOCKET (nil when systemd did not
// set it), and the watchdog ping interval: a quarter of WATCHDOG_USEC, so
// a ping that comes late still lands well before systemd's deadline; or 0
// when the watchdog is off. WATCHDOG_PID, when set, must be this process.
func FromEnv(getenv func(string) string) (*Notifier, time.Duration, error) {
	path := getenv("NOTIFY_SOCKET")
	if path == "" {
		return nil, 0, nil
	}
	n, err := newNotifier(path)
	if err != nil {
		return nil, 0, err
	}
	var interval time.Duration
	if v := getenv("WATCHDOG_USEC"); v != "" {
		usec, err := strconv.ParseUint(v, 10, 63)
		if err != nil || usec == 0 {
			return n, 0, fmt.Errorf("WATCHDOG_USEC %q is not a number of microseconds", v)
		}
		pid := getenv("WATCHDOG_PID")
		if pid == "" || pid == strconv.Itoa(os.Getpid()) {
			interval = time.Duration(usec) * time.Microsecond / 4
		}
	}
	return n, interval, nil
}

func newNotifier(path string) (*Notifier, error) {
	switch {
	case strings.HasPrefix(path, "@"):
		// An abstract socket: Go writes a leading '@' as the NUL byte.
	case strings.HasPrefix(path, "/"):
	default:
		return nil, errors.New("NOTIFY_SOCKET is neither a path nor an abstract socket")
	}
	return &Notifier{addr: &net.UnixAddr{Name: path, Net: "unixgram"}}, nil
}

// Send sends one notify message, such as READY=1 or WATCHDOG=1. A nil
// notifier sends nothing.
func (n *Notifier) Send(state string) error {
	if n == nil {
		return nil
	}
	c, err := net.DialUnix("unixgram", nil, n.addr)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte(state))
	return err
}
