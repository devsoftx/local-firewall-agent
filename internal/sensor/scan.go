package sensor

import (
	"net/netip"
	"time"
)

// maxScanSources bounds how many initiators are tracked at once. With the
// largest thresholds config allows (1,000 ports and 1,000 hosts), the
// worst case is about 60 MB.
const maxScanSources = 1024

// scanDetector flags fan-out: one initiator starting flows to many distinct
// ports or hosts within a tumbling window (SPEC section 6, scan_suspected).
// Per-source sets stop growing at their threshold, so memory is bounded by
// maxScanSources times the thresholds.
type scanDetector struct {
	window       time.Duration
	ports, hosts int
	sources      *lru[netip.Addr, *scanState]
}

type scanState struct {
	start time.Time
	ports map[uint16]struct{}
	hosts map[netip.Addr]struct{}
	fired bool
}

func newScanDetector(window time.Duration, ports, hosts int) *scanDetector {
	return &scanDetector{window: window, ports: max(ports, 1), hosts: max(hosts, 1), sources: newLRU[netip.Addr, *scanState](maxScanSources)}
}

// observe records a new flow from src to dst. It reports the distinct counts
// and true the first time either threshold is reached in a window.
func (d *scanDetector) observe(src netip.Addr, dst netip.AddrPort, now time.Time) (ports, hosts int, fire bool) {
	s, ok := d.sources.get(src)
	if !ok || now.Sub(s.start) >= d.window {
		s = &scanState{start: now, ports: map[uint16]struct{}{}, hosts: map[netip.Addr]struct{}{}}
		d.sources.put(src, s)
	}
	if s.fired {
		return len(s.ports), len(s.hosts), false
	}
	if len(s.ports) < d.ports {
		s.ports[dst.Port()] = struct{}{}
	}
	if len(s.hosts) < d.hosts {
		s.hosts[dst.Addr()] = struct{}{}
	}
	if len(s.ports) >= d.ports || len(s.hosts) >= d.hosts {
		s.fired = true
		return len(s.ports), len(s.hosts), true
	}
	return len(s.ports), len(s.hosts), false
}
