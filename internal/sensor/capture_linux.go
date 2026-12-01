//go:build linux

package sensor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/gopacket/gopacket/afpacket"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// Ring sizing for live capture: 32 blocks of 512 KiB, a 16 MiB ring, about
// 1.3 s of a saturated 100 Mbit/s mirror. Frames longer than a ring frame
// are truncated; byte counts come from IP headers, so flows stay accurate.
const (
	ringFrameSize = afpacket.DefaultFrameSize
	ringBlockSize = afpacket.DefaultBlockSize
	ringBlocks    = 32
	pollTimeout   = 250 * time.Millisecond
	advanceEvery  = time.Second
)

// Live is an event.EventSource capturing from an interface with an AF_PACKET
// TPACKET_V3 ring in promiscuous mode (SPEC section 4). It needs only
// CAP_NET_RAW (DECISIONS.md D-025). It never blocks on out: when out is full
// the event is dropped and counted (invariant I8). If reading fails (the
// interface went down, for example), it reopens the socket with backoff and
// keeps its flow state. Flows still open when ctx ends are discarded, not
// reported.
type Live struct {
	Interface string
	Config    Config
	Clock     event.Clock // event.SystemClock in production
	IDs       event.IDGenerator
	Internal  *InternalSet
	Logger    *slog.Logger
	// Alive, when set, is called about once a second while the capture
	// loop runs, waiting for packets or for the interface to come back:
	// the watchdog's liveness mark (SPEC section 15).
	Alive func()
	// Started, when set, is called once the capture socket is open, before
	// the first packet is read: the pipeline is running from then.
	Started func()
	statsBox
}

const (
	reopenMin = time.Second
	reopenMax = 30 * time.Second
)

func (l *Live) open() (*afpacket.TPacket, error) {
	tp, err := afpacket.NewTPacket(
		afpacket.OptInterface(l.Interface),
		afpacket.TPacketVersion3,
		afpacket.OptFrameSize(ringFrameSize),
		afpacket.OptBlockSize(ringBlockSize),
		afpacket.OptNumBlocks(ringBlocks),
		afpacket.OptPollTimeout(pollTimeout),
	)
	if err != nil {
		return nil, fmt.Errorf("opening AF_PACKET socket on %s (needs CAP_NET_RAW): %w", l.Interface, err)
	}
	// PACKET_MR_PROMISC is a per-socket membership: the kernel drops it when
	// the socket closes, so the interface is left as it was found.
	if err := tp.SetPromiscuous(true); err != nil {
		tp.Close()
		return nil, fmt.Errorf("enabling promiscuous mode on %s: %w", l.Interface, err)
	}
	return tp, nil
}

// Run implements event.EventSource. Only the first open failing is an
// error; later failures are retried until ctx ends.
func (l *Live) Run(ctx context.Context, out chan<- event.Event) error {
	logger := l.Logger
	if logger == nil {
		logger = slog.Default()
	}
	tp, err := l.open()
	if err != nil {
		return err
	}
	if l.Started != nil {
		l.Started()
	}
	var st SourceStats
	var dropsBefore uint64 // kernel drops of sockets already closed
	s := New(l.Config, Options{Clock: l.Clock, IDs: l.IDs, Internal: l.Internal, Logger: logger}, dropWhenFull(out, &st))
	kernelDrops := func() uint64 {
		if tp == nil {
			return 0
		}
		if _, v3, err := tp.SocketStats(); err == nil {
			return uint64(v3.Drops())
		}
		return 0
	}
	publish := func() {
		st.Stats = s.Stats()
		st.KernelDrops = dropsBefore + kernelDrops()
		l.publish(st)
	}
	defer func() {
		publish()
		if tp != nil {
			tp.Close()
		}
	}()

	last, backoff := l.Clock.Now(), reopenMin
	for ctx.Err() == nil {
		if tp == nil {
			if tp = l.reopen(ctx, s, logger, &backoff); tp == nil {
				return nil // ctx ended while waiting
			}
		}
		data, _, err := tp.ZeroCopyReadPacketData()
		switch {
		case err == nil:
			st.Packets++
			backoff = reopenMin
			s.HandleFrame(data)
		case errors.Is(err, afpacket.ErrTimeout):
		default:
			logger.Warn("capture read failed; reopening the socket", "interface", l.Interface, "err", err)
			dropsBefore += kernelDrops()
			tp.Close()
			tp = nil
		}
		if now := l.Clock.Now(); now.Sub(last) >= advanceEvery {
			s.Advance()
			publish()
			last = now
			if l.Alive != nil {
				l.Alive()
			}
		}
	}
	return nil
}

// reopen retries opening the socket, advancing flow timeouts while it
// waits. The backoff doubles on every attempt, up to reopenMax, and Run
// resets it once a packet is read, so an interface that stays down is
// retried ever more slowly. It returns nil when ctx ends.
func (l *Live) reopen(ctx context.Context, s *Sensor, logger *slog.Logger, backoff *time.Duration) *afpacket.TPacket {
	for {
		wait := *backoff
		*backoff = min(2*wait, reopenMax)
		if !sleepAlive(ctx, wait, l.Alive) {
			return nil
		}
		s.Advance()
		tp, err := l.open()
		if err == nil {
			logger.Info("capture socket reopened", "interface", l.Interface)
			return tp
		}
		logger.Warn("cannot reopen capture socket; retrying", "interface", l.Interface, "err", err, "retry_in", backoff.String())
	}
}

// sleepAlive waits d, calling alive once a second meanwhile: waiting for
// an interface to come back is alive, not stuck, however long the backoff
// (it reaches 30 s, beyond the watchdog's 20 s). It reports false when ctx
// ends first.
func sleepAlive(ctx context.Context, d time.Duration, alive func()) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if alive != nil {
			alive()
		}
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		case <-tick.C:
		}
	}
}
