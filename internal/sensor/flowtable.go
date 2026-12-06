package sensor

import (
	"container/heap"
	"net/netip"
	"strconv"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

// protoNames are the event "proto" values for the IP protocols a home
// network carries; others are written as their number.
var protoNames = map[uint8]string{
	protoICMP: "icmp", 2: "igmp", 4: "ipip", protoTCP: "tcp", protoUDP: "udp", 41: "ipv6",
	47: "gre", 50: "esp", 51: "ah", protoICMPv6: "icmpv6", 132: "sctp",
}

func protoName(p uint8) string {
	if n, ok := protoNames[p]; ok {
		return n
	}
	return strconv.Itoa(int(p))
}

// closedLinger is how long a flow that ended on FIN or RST stays in the
// table. Its stray packets (the last ACK, retransmissions) are absorbed
// instead of starting a new mid-stream flow. A pure SYN starts a new flow.
const closedLinger = 15 * time.Second

// flowKey identifies a flow regardless of packet direction: a <= b.
type flowKey struct {
	proto uint8
	a, b  netip.AddrPort
}

func makeKey(proto uint8, src, dst netip.AddrPort) flowKey {
	if dst.Compare(src) < 0 {
		src, dst = dst, src
	}
	return flowKey{proto: proto, a: src, b: dst}
}

// flow is one entry of the flow table. client is the initiator: the sender
// of the SYN for TCP, of the first packet for UDP, or the higher port for a
// mid-stream TCP flow (SPEC section 6). The MACs are those of the
// initiating frame, oriented the same way.
type flow struct {
	key                  flowKey
	client, server       netip.AddrPort
	clientMAC, serverMAC MAC
	midstream            bool
	idle                 time.Duration

	lastSeen time.Time

	// Reporting window: counters since flow_start or the last active_timeout.
	winOpen           bool
	winStart, winLast time.Time
	bytesOut, bytesIn uint64
	packets           uint64
	// Seconds of the window with packets in each direction, for the kind
	// guess (SPEC section 6): the Unix second of the last one counted.
	secsOut, secsIn uint32
	lastOut, lastIn int64
	reported        bool // a flow_end was emitted

	finClient, finServer bool
	closed               bool
	closedAt             time.Time

	// Next sequence number each side will send, as far as the sensor has
	// seen. A RST or FIN that does not fit it is ignored, as the peer's
	// stack would ignore it (RFC 5961), so injected segments cannot end a
	// flow that carries on.
	cliNext, srvNext   uint32
	cliKnown, srvKnown bool

	// DNS query IDs seen client to server; answers must match one before
	// they teach the name map.
	dnsIDs [4]uint16
	dnsIDn uint8

	name    string
	nameSrc event.NameSource

	app     *appState // payload reassembly in progress; nil when none
	appDone bool      // payload parsing finished or not needed
	// waitServer: the ClientHello was read, and the server's first
	// messages are wanted. What they and an HTTP request showed is kept
	// for flow_end (SPEC section 6).
	waitServer bool
	tlsVersion event.TLSVersion
	cert       *event.Certificate
	userAgent  string
	// waitHTTP: an HTTP request's head was read, and the head of the
	// response is wanted. wsAsked: the request asked for WebSocket.
	waitHTTP    bool
	wsAsked     bool
	appProto    event.App
	contentType string
	udpChecks   uint8 // datagrams checked for QUIC and STUN

	// Table bookkeeping.
	deadline   time.Time
	heapIndex  int
	prev, next *flow // LRU list; head is the most recently used
}

func (f *flow) proto() string { return protoName(f.key.proto) }

// seqNext returns the sequence number the given side is expected to send next.
func (f *flow) seqNext(client bool) (uint32, bool) {
	if client {
		return f.cliNext, f.cliKnown
	}
	return f.srvNext, f.srvKnown
}

// advance records that a side sent up to (not including) end.
func (f *flow) advance(client bool, end uint32) {
	next, known := f.seqNext(client)
	if known && int32(end-next) <= 0 {
		return
	}
	if client {
		f.cliNext, f.cliKnown = end, true
	} else {
		f.srvNext, f.srvKnown = end, true
	}
}

func (f *flow) addQueryID(id uint16) {
	f.dnsIDs[f.dnsIDn%uint8(len(f.dnsIDs))] = id
	f.dnsIDn++
}

func (f *flow) hasQueryID(id uint16) bool {
	for i := range min(int(f.dnsIDn), len(f.dnsIDs)) {
		if f.dnsIDs[i] == id {
			return true
		}
	}
	return false
}

// fromClient reports whether a packet from src travels client to server.
func (f *flow) fromClient(src netip.AddrPort) bool { return src == f.client }

// count adds one packet of ipLen bytes to the reporting window.
func (f *flow) count(now time.Time, ipLen int, fromClient bool) {
	if !f.winOpen {
		f.winOpen, f.winStart = true, now
		f.bytesOut, f.bytesIn, f.packets = 0, 0, 0
		f.secsOut, f.secsIn, f.lastOut, f.lastIn = 0, 0, 0, 0
	}
	f.winLast, f.lastSeen = now, now
	f.packets++
	sec := now.Unix()
	if fromClient {
		f.bytesOut += uint64(ipLen)
		if sec != f.lastOut || f.secsOut == 0 {
			f.secsOut, f.lastOut = f.secsOut+1, sec
		}
	} else {
		f.bytesIn += uint64(ipLen)
		if sec != f.lastIn || f.secsIn == 0 {
			f.secsIn, f.lastIn = f.secsIn+1, sec
		}
	}
}

// flowTable is bounded: inserting into a full table evicts the least
// recently used flow. A min-heap orders flows by their next deadline (idle
// timeout, or the end of a closed flow's linger), so expiry costs O(log n)
// per flow and never scans the table.
type flowTable struct {
	max        int
	m          map[flowKey]*flow
	head, tail *flow
	h          flowHeap
}

func newFlowTable(maxEntries int) *flowTable {
	maxEntries = max(maxEntries, 1)
	return &flowTable{max: maxEntries, m: make(map[flowKey]*flow, min(maxEntries, 4096))}
}

func (t *flowTable) len() int { return len(t.m) }

func (t *flowTable) get(k flowKey) *flow { return t.m[k] }

// insert adds f, first evicting and returning the least recently used flow
// when the table is full.
func (t *flowTable) insert(f *flow) (evicted *flow) {
	if len(t.m) >= t.max && t.tail != nil {
		evicted = t.tail
		t.remove(evicted)
	}
	t.m[f.key] = f
	t.pushFront(f)
	f.deadline = t.deadlineOf(f)
	heap.Push(&t.h, f)
	return evicted
}

// touch marks f recently used and recomputes its deadline.
func (t *flowTable) touch(f *flow) {
	if t.head != f {
		t.unlink(f)
		t.pushFront(f)
	}
	t.reschedule(f)
}

// reschedule recomputes f's deadline after its state changed.
func (t *flowTable) reschedule(f *flow) {
	f.deadline = t.deadlineOf(f)
	heap.Fix(&t.h, f.heapIndex)
}

func (t *flowTable) remove(f *flow) {
	delete(t.m, f.key)
	t.unlink(f)
	heap.Remove(&t.h, f.heapIndex)
}

// next returns the flow with the earliest deadline, or nil.
func (t *flowTable) next() *flow {
	if len(t.h) == 0 {
		return nil
	}
	return t.h[0]
}

func (t *flowTable) deadlineOf(f *flow) time.Time {
	if f.closed {
		return f.closedAt.Add(closedLinger)
	}
	return f.lastSeen.Add(f.idle)
}

func (t *flowTable) pushFront(f *flow) {
	f.prev, f.next = nil, t.head
	if t.head != nil {
		t.head.prev = f
	}
	t.head = f
	if t.tail == nil {
		t.tail = f
	}
}

func (t *flowTable) unlink(f *flow) {
	if f.prev != nil {
		f.prev.next = f.next
	} else {
		t.head = f.next
	}
	if f.next != nil {
		f.next.prev = f.prev
	} else {
		t.tail = f.prev
	}
	f.prev, f.next = nil, nil
}

// flowHeap is a container/heap of flows by deadline. Ties break on the flow
// key so expiry order, and with it the event stream, is deterministic.
type flowHeap []*flow

func (h flowHeap) Len() int { return len(h) }
func (h flowHeap) Less(i, j int) bool {
	if !h[i].deadline.Equal(h[j].deadline) {
		return h[i].deadline.Before(h[j].deadline)
	}
	return keyLess(h[i].key, h[j].key)
}
func (h flowHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIndex, h[j].heapIndex = i, j
}
func (h *flowHeap) Push(x any) {
	f := x.(*flow)
	f.heapIndex = len(*h)
	*h = append(*h, f)
}
func (h *flowHeap) Pop() any {
	old := *h
	f := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	f.heapIndex = -1
	return f
}

func keyLess(x, y flowKey) bool {
	if x.proto != y.proto {
		return x.proto < y.proto
	}
	if c := x.a.Compare(y.a); c != 0 {
		return c < 0
	}
	return x.b.Compare(y.b) < 0
}
