package sensor

import (
	"strconv"

	"github.com/gopacket/gopacket/layers"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// maxSYNOptions caps the options in a signature. A TCP header has room for
// 40 one-byte options; real stacks send fewer than ten.
const maxSYNOptions = 16

// handleSYN notes how a device opens TCP connections. The order of the
// options and the initial TTL differ between operating systems and hardly
// vary within one, so a device sends very few different signatures (the
// window and MSS, which do vary, are left out).
//
// Only the device's own SYNs count: not those a gateway forwards from the
// Internet, and not those that already crossed a router, whose TTL is no
// longer an initial value.
func (s *Sensor) handleSYN(fr *frame) {
	if !s.gw.known() || !s.gw.isLAN(fr.srcMAC) || s.own[fr.srcMAC] {
		return
	}
	opts := fr.tcp.Options
	if len(opts) == 0 || fr.hopLimit != 64 && fr.hopLimit != 128 && fr.hopLimit != 255 {
		return // no options: a scanner or a tiny stack, which tell nothing
	}
	// This runs for every connection, so what was seen before is
	// recognized without building the text (FNV-1a, as factSum).
	const prime = 1099511628211
	sum := uint64(14695981039346656037)
	mix := func(b byte) { sum = (sum ^ uint64(b)) * prime }
	mix(fr.hopLimit)
	opts = opts[:min(len(opts), maxSYNOptions)]
	for _, o := range opts {
		mix(byte(o.OptionType))
	}
	k := factKey{mac: fr.srcMAC, src: event.SourceTCP, sum: sum}
	if _, ok := s.facts.get(k); ok {
		return
	}
	s.facts.put(k, struct{}{})
	s.emitSeen(fr.srcMAC, fr.srcIP, event.SourceTCP, event.DeviceDetails{TCPSignature: synSignature(fr.hopLimit, opts)})
}

// synSignature is like "64:mss,sok,ts,nop,ws".
func synSignature(ttl uint8, opts []layers.TCPOption) string {
	b := strconv.AppendUint(nil, uint64(ttl), 10)
	for i, o := range opts {
		if i == 0 {
			b = append(b, ':')
		} else {
			b = append(b, ',')
		}
		switch o.OptionType {
		case layers.TCPOptionKindEndList:
			b = append(b, "eol"...)
		case layers.TCPOptionKindNop:
			b = append(b, "nop"...)
		case layers.TCPOptionKindMSS:
			b = append(b, "mss"...)
		case layers.TCPOptionKindWindowScale:
			b = append(b, "ws"...)
		case layers.TCPOptionKindSACKPermitted:
			b = append(b, "sok"...)
		case layers.TCPOptionKindTimestamps:
			b = append(b, "ts"...)
		default:
			b = append(b, 'k')
			b = strconv.AppendUint(b, uint64(o.OptionType), 10)
		}
	}
	return string(b)
}
