// Command trafficgen writes a synthetic home network's traffic onto an
// interface, for measuring LFA (SPEC section 15, M8). It is meant for a
// veth pair inside a network namespace of its own (tools/soak): it sends
// raw frames with AF_PACKET, as a switch mirror port would deliver them,
// and never touches a real network.
//
//	trafficgen -iface gen0 -mbps 8 -burst-mbps 100 -burst-every 1h -burst-for 10m -duration 24h
//	trafficgen -ipdb DATA_DIR   # made-up IP databases for those addresses, then exit
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func main() {
	iface := flag.String("iface", "", "interface to write frames to (the generator's end of a veth pair)")
	mbps := flag.Float64("mbps", 8, "typical rate, Mbit/s")
	burstMbps := flag.Float64("burst-mbps", 100, "burst rate, Mbit/s")
	burstEvery := flag.Duration("burst-every", time.Hour, "a burst ends every this long; the run starts at the typical rate (0: no bursts)")
	burstFor := flag.Duration("burst-for", 10*time.Minute, "how long a burst lasts, at the end of each burst-every")
	duration := flag.Duration("duration", time.Hour, "how long to run")
	devices := flag.Int("devices", 30, "LAN devices at start")
	seed := flag.Uint64("seed", 1, "random seed")
	ipdb := flag.String("ipdb", "", "write made-up IP databases for the generated addresses into this directory (LFA's data_dir), and exit")
	flag.Parse()
	if *ipdb != "" {
		if err := writeIPDatabases(*ipdb); err != nil {
			fmt.Fprintln(os.Stderr, "trafficgen:", err)
			os.Exit(1)
		}
		return
	}
	if *iface == "" {
		fmt.Fprintln(os.Stderr, "trafficgen: -iface is required")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *iface, *mbps, *burstMbps, *burstEvery, *burstFor, *duration, *devices, *seed); err != nil {
		fmt.Fprintln(os.Stderr, "trafficgen:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, iface string, mbps, burstMbps float64, burstEvery, burstFor, duration time.Duration, devices int, seed uint64) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0) // protocol 0: send only, receive nothing
	if err != nil {
		return fmt.Errorf("AF_PACKET socket (needs CAP_NET_RAW): %w", err)
	}
	defer unix.Close(fd)
	addr := &unix.SockaddrLinklayer{Ifindex: ifi.Index, Halen: 6}
	g := newGen(seed, devices, mbps, func(b []byte) error {
		for {
			err := unix.Sendto(fd, b, 0, addr)
			if err == unix.ENOBUFS || err == unix.EAGAIN {
				time.Sleep(50 * time.Microsecond) // the veth queue is full: back off, never drop silently
				continue
			}
			return err
		}
	})
	start := time.Now()
	end := start.Add(duration)
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()
	report := time.NewTicker(time.Minute)
	defer report.Stop()
	last, lastBytes := start, int64(0)
	p := pacer{prev: start}
	for now := start; now.Before(end); {
		select {
		case <-ctx.Done():
			return nil
		case <-report.C:
			el := time.Since(last).Seconds()
			fmt.Fprintf(os.Stderr, "trafficgen: %s %.1f Mbit/s, %d frames, %d flows open, %d streams, %d devices\n",
				time.Now().UTC().Format(time.RFC3339), float64(g.sent-lastBytes)*8/el/1e6, g.frames, len(g.flows), len(g.streams), len(g.devices))
			last, lastBytes = time.Now(), g.sent
			continue
		case now = <-tick.C:
		}
		rate := mbps
		if burst(now.Sub(start), burstEvery, burstFor) {
			rate = burstMbps
		}
		if err := p.tick(g, now, rate); err != nil {
			return err
		}
	}
	fmt.Fprintf(os.Stderr, "trafficgen: done: %d bytes, %d frames in %s\n", g.sent, g.frames, time.Since(start).Round(time.Second))
	return nil
}

// debtFloor is the most a pacer is owed (bytes). What a step sends beyond
// its budget, chiefly a burst of video, is paid back by bulk flows sending
// less in the next steps; past this much it is forgiven, so that the
// generator never stalls for long.
const debtFloor = -8e6

// pacer holds the generator to a rate: it credits bytes as time passes and
// spends them on steps.
type pacer struct {
	debt float64
	prev time.Time
}

// tick credits the time since the last tick at mbps, and steps. It credits
// the time that passed, not a tick's nominal length: a late or dropped
// tick must not lower the rate silently. Streams are sent on time even
// when the pacer is owed; bulk flows wait.
func (p *pacer) tick(g *gen, now time.Time, mbps float64) error {
	p.debt += mbps * 1e6 / 8 * now.Sub(p.prev).Seconds()
	p.prev = now
	before := g.sent
	if err := g.step(now, int(p.debt)); err != nil {
		return err
	}
	p.debt = max(p.debt-float64(g.sent-before), debtFloor)
	return nil
}

// burst reports whether elapsed falls in a burst: the last burstFor of
// each burstEvery, so a run starts at the typical rate.
func burst(elapsed, every, length time.Duration) bool {
	return every > 0 && elapsed%every >= every-length
}
