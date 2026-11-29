package sensor

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// SourceStats are a source's counters: the sensor's plus the source's own.
type SourceStats struct {
	Stats
	Packets      uint64 `json:"packets_read"`
	EventsQueued uint64 `json:"events_queued"`
	// EventsDropped counts events lost because the output queue was full
	// (live capture only; invariant I8).
	EventsDropped uint64 `json:"events_dropped"`
	// TimestampRegressions counts replayed packets older than the one before.
	TimestampRegressions uint64 `json:"timestamp_regressions"`
	// KernelDrops counts frames the kernel dropped before LFA read them.
	KernelDrops uint64 `json:"kernel_drops"`
	// NonEthernet counts replayed packets on a non-Ethernet interface.
	NonEthernet uint64 `json:"non_ethernet_packets"`
}

// dropWhenFull is live capture's emit function: it never blocks. When out
// is full the event is dropped and counted (invariant I8).
func dropWhenFull(out chan<- event.Event, st *SourceStats) func(event.Event) {
	return func(e event.Event) {
		select {
		case out <- e:
			st.EventsQueued++
		default:
			st.EventsDropped++
		}
	}
}

// waitForRoom is replay's emit function: it waits for room in out, so a
// replay never loses events, until ctx ends.
func waitForRoom(ctx context.Context, out chan<- event.Event, st *SourceStats) func(event.Event) {
	return func(e event.Event) {
		select {
		case out <- e:
			st.EventsQueued++
		case <-ctx.Done():
			st.EventsDropped++
		}
	}
}

// statsBox publishes a source's counters to other goroutines.
type statsBox struct{ p atomic.Pointer[SourceStats] }

func (b *statsBox) publish(s SourceStats) { b.p.Store(&s) }

// Stats returns the latest published counters.
func (b *statsBox) Stats() SourceStats {
	if s := b.p.Load(); s != nil {
		return *s
	}
	return SourceStats{}
}

// Replay is an event.EventSource reading a pcap or pcapng stream of Ethernet
// frames (lfa run --pcap, golden tests). The clock follows packet
// timestamps, so timeouts behave as they did live (SPEC section 16). Unlike
// live capture it applies back-pressure: it waits for room in out instead
// of dropping, so a replay always yields the same events. At end of file
// every remaining flow is drained.
type Replay struct {
	Reader   io.Reader
	Config   Config
	IDs      event.IDGenerator
	Internal *InternalSet
	Logger   *slog.Logger
	// Clock, when set, is the clock Replay drives from packet timestamps,
	// shared with later stages so they follow packet time too. Nil means a
	// private one.
	Clock *event.ManualClock
	statsBox
}

var errNotEthernet = errors.New("only Ethernet captures are supported")

// packetReader is what pcapgo's Reader and NgReader have in common.
type packetReader interface {
	ZeroCopyReadPacketData() ([]byte, gopacket.CaptureInfo, error)
}

// openCapture detects pcap or pcapng by magic number.
func openCapture(r io.Reader) (packetReader, func(gopacket.CaptureInfo) bool, error) {
	br := bufio.NewReaderSize(r, 1<<16)
	magic, err := br.Peek(4)
	if err != nil {
		return nil, nil, fmt.Errorf("reading capture header: %w", err)
	}
	if binary.LittleEndian.Uint32(magic) == 0x0A0D0D0A {
		ng, err := pcapgo.NewNgReader(br, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			return nil, nil, fmt.Errorf("pcapng: %w", err)
		}
		isEth := func(ci gopacket.CaptureInfo) bool {
			intf, err := ng.Interface(ci.InterfaceIndex)
			return err == nil && intf.LinkType == layers.LinkTypeEthernet
		}
		return ng, isEth, nil
	}
	pr, err := pcapgo.NewReader(br)
	if err != nil {
		return nil, nil, fmt.Errorf("pcap: %w", err)
	}
	if pr.LinkType() != layers.LinkTypeEthernet {
		return nil, nil, fmt.Errorf("pcap link type %v: %w", pr.LinkType(), errNotEthernet)
	}
	return pr, func(gopacket.CaptureInfo) bool { return true }, nil
}

// Run implements event.EventSource.
func (r *Replay) Run(ctx context.Context, out chan<- event.Event) error {
	pr, isEth, err := openCapture(r.Reader)
	if err != nil {
		return err
	}
	var st SourceStats
	clock := r.Clock
	if clock == nil {
		clock = event.NewManualClock(time.Time{})
	}
	s := New(r.Config, Options{Clock: clock, IDs: r.IDs, Internal: r.Internal, Logger: r.Logger}, waitForRoom(ctx, out, &st))
	defer func() {
		st.Stats = s.Stats()
		r.publish(st)
	}()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, ci, err := pr.ZeroCopyReadPacketData()
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("reading packet %d: %w", st.Packets+1, err)
		}
		st.Packets++
		if !isEth(ci) {
			st.NonEthernet++
			continue
		}
		if !clock.Set(ci.Timestamp) {
			st.TimestampRegressions++
		}
		s.HandleFrame(data)
	}
	s.Drain()
	return ctx.Err()
}
