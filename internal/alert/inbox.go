package alert

import (
	"net/netip"
	"sync"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// Severity is an alert or rule severity (SPEC section 8).
type Severity string

// Severities, lowest first.
const (
	Info     Severity = "info"
	Low      Severity = "low"
	Medium   Severity = "medium"
	High     Severity = "high"
	Critical Severity = "critical"
)

// Severities lists every severity, lowest first.
var Severities = []Severity{Info, Low, Medium, High, Critical}

// Rank orders severities: info is 1, critical 5, anything else 0.
func (s Severity) Rank() int {
	for i, v := range Severities {
		if v == s {
			return i + 1
		}
	}
	return 0
}

// Key is the dedupe key of SPEC section 11: (device, rule, destination).
type Key struct {
	Device      string // device MAC; empty when the event has none
	Rule        string
	Destination string
}

// KeyOf returns the dedupe key of an event matched by rule.
func KeyOf(e *event.Event, rule string) Key {
	return Key{Device: e.DeviceMAC, Rule: rule, Destination: Destination(e)}
}

// Destination is the destination part of the dedupe and grouping keys
// (SPEC sections 10 and 11): dst_name, or dst_ip, for flow events; the
// query name for DNS events; the SNI, or dst_ip, for a TLS hello; empty for
// scan_suspected and device_seen.
func Destination(e *event.Event) string {
	switch f := e.Fields.(type) {
	case *event.FlowStartFields:
		return nameOrIP(f.DstName, e.DstIP)
	case *event.FlowEndFields:
		return nameOrIP(f.DstName, e.DstIP)
	case *event.DNSQueryFields:
		return f.QName
	case *event.DNSAnswerFields:
		return f.QName
	case *event.TLSHelloFields:
		return nameOrIP(f.SNI, e.DstIP)
	}
	return ""
}

func nameOrIP(name string, ip netip.Addr) string {
	if name != "" {
		return name
	}
	if ip.IsValid() {
		return ip.String()
	}
	return ""
}

// Candidate is what Tier 1 and the fallback path hand to the dispatcher:
// one matched event that must become, or add to, an alert (invariant I1).
type Candidate struct {
	Key         Key
	RuleVersion int
	Severity    Severity
	Tags        []string
	Event       event.Event
	// AgentUnavailable marks the fallback path (invariant I3): an escalated
	// event alerting at the rule's default severity without a Tier 2
	// verdict. Reason says why (no agent, queue full, ...).
	AgentUnavailable bool
	Reason           string
	// Agent is Tier 2's verdict when the alert comes from it (SPEC section
	// 11); nil for Tier 1's alerts and for the fallback path.
	Agent *AgentVerdict
}

// AgentVerdict is the part of a Tier 2 verdict an alert carries. Its text
// is the model's, with pseudonyms mapped back and cleaned (invariant I6).
type AgentVerdict struct {
	JobID             string   `json:"job_id"`
	Verdict           string   `json:"verdict"` // suspicious | malicious; benign in a Review only
	Confidence        float64  `json:"confidence"`
	Summary           string   `json:"summary"`
	Evidence          []string `json:"evidence"`
	RecommendedAction string   `json:"recommended_action"`
	Model             string   `json:"model"`
}

// Pending is a candidate waiting in the inbox, with the repeats of its key
// that arrived meanwhile.
type Pending struct {
	Candidate
	Count       int       // candidates folded into this one, itself included
	First, Last time.Time // event times of the first and the latest
	LastEventID string
}

// Review sums up one Tier 2 job that ended with a verdict, for the channels
// that ask for reviews (SPEC section 11). A dismissal has one too, though
// it raises no alert. It is only ever a message: nothing decides on it.
type Review struct {
	Severity    Severity     `json:"severity,omitempty"` // of the alert this verdict raised; none for a dismissal
	Rule        string       `json:"rule_id"`
	RuleName    string       `json:"rule_name,omitempty"`
	Device      string       `json:"device_mac,omitempty"`
	Destination string       `json:"destination,omitempty"`
	Events      int          `json:"events"` // events waiting for this verdict when it came
	Agent       AgentVerdict `json:"agent"`
	Event       *event.Event `json:"event,omitempty"` // the event that started the job
	// Alert is the alert that stands for the same device, rule and
	// destination, which the verdict may only have added to, or which an
	// earlier event raised. The dispatcher fills it in; nil when it knows
	// of none.
	Alert *StandingAlert `json:"alert,omitempty"`
}

// StandingAlert says which alert a review belongs with, as it is now.
type StandingAlert struct {
	ID       string   `json:"id"`
	Severity Severity `json:"severity"`
	State    State    `json:"state"`
	Count    int      `json:"count"`
}

// key is the dedupe key of the alert the review is about.
func (r *Review) key() Key {
	return Key{Device: r.Device, Rule: r.Rule, Destination: r.Destination}
}

// maxReviews bounds the reviews waiting in an inbox (invariant I8). They
// have a list of their own, so they never take an alert's place.
const maxReviews = 64

// InboxStats are the inbox's counters.
type InboxStats struct {
	Received       uint64 `json:"received"`  // candidates put
	Coalesced      uint64 `json:"coalesced"` // added to a pending key's count
	Overflow       uint64 `json:"overflow"`  // lost: a new key found the inbox full
	Pending        int    `json:"pending"`
	ReviewsDropped uint64 `json:"reviews_dropped"` // no room; they stay in the store
}

// Inbox is the dispatcher's input (SPEC section 11): a bounded buffer keyed
// by dedupe key. Put never blocks. A repeated key adds to the pending
// entry's count. When the buffer is full, a new key is counted as overflow
// and Take reports the count, so the dispatcher can raise one high alert
// saying how many were lost (invariants I1 and I8). Safe for concurrent
// use.
type Inbox struct {
	mu       sync.Mutex
	max      int
	index    map[Key]int // position in items
	items    []Pending
	reviews  []Review
	lost     uint64 // overflow since the last Take
	stats    InboxStats
	ready    chan struct{}
	closed   bool
	closedCh chan struct{}
}

// NewInbox returns an inbox holding at most size keys (at least 1).
func NewInbox(size int) *Inbox {
	return &Inbox{max: max(size, 1), index: map[Key]int{}, ready: make(chan struct{}, 1), closedCh: make(chan struct{})}
}

// Put hands c over. It never blocks.
func (b *Inbox) Put(c Candidate) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.put(c)
	b.signal()
}

// PutReviewed hands over a finished Tier 2 job: the candidates it raises
// (none for a dismissal) and its review, together, so the dispatcher sees
// whether an alert already says what the review does. It never blocks.
func (b *Inbox) PutReviewed(cs []Candidate, r Review) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range cs {
		b.put(c)
	}
	if len(b.reviews) >= maxReviews {
		b.stats.ReviewsDropped++
	} else {
		b.reviews = append(b.reviews, r)
	}
	b.signal()
}

// signal wakes the dispatcher. Called with b.mu held.
func (b *Inbox) signal() {
	select {
	case b.ready <- struct{}{}:
	default:
	}
}

// put adds c to the buffer. Called with b.mu held.
func (b *Inbox) put(c Candidate) {
	b.stats.Received++
	if i, ok := b.index[c.Key]; ok {
		p := &b.items[i]
		p.Count++
		if c.Event.TS.After(p.Last) {
			p.Last = c.Event.TS
		}
		p.LastEventID = c.Event.ID
		raised := c.Severity.Rank() > p.Severity.Rank()
		if raised { // never lower (invariant I2)
			p.Severity = c.Severity
		}
		if c.Agent != nil && (p.Agent == nil || raised) {
			// A Tier 2 verdict outranks a fallback for the same key, and a
			// worse verdict a milder one: the alert shows that summary.
			p.Agent, p.AgentUnavailable, p.Reason = c.Agent, false, ""
		}
		b.stats.Coalesced++
		return
	}
	if len(b.items) >= b.max {
		b.lost++
		b.stats.Overflow++
		return
	}
	b.index[c.Key] = len(b.items)
	b.items = append(b.items, Pending{Candidate: c, Count: 1, First: c.Event.TS, Last: c.Event.TS, LastEventID: c.Event.ID})
}

// Ready is signalled after a Put; the dispatcher then calls Take.
func (b *Inbox) Ready() <-chan struct{} { return b.ready }

// Take removes and returns every pending entry, in arrival order, and the
// number of candidates lost to overflow since the last Take. Reviews stay:
// the dispatcher calls TakeAll.
func (b *Inbox) Take() ([]Pending, uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.take()
}

// TakeAll is Take with the waiting reviews, in arrival order. What one
// PutReviewed handed over comes out of one TakeAll.
func (b *Inbox) TakeAll() ([]Pending, []Review, uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	reviews := b.reviews
	b.reviews = nil
	items, lost := b.take()
	return items, reviews, lost
}

// take is Take's work. Called with b.mu held.
func (b *Inbox) take() ([]Pending, uint64) {
	items, lost := b.items, b.lost
	b.items, b.lost = nil, 0
	clear(b.index)
	return items, lost
}

// Close marks the end of input: Done is closed, so a dispatcher can take
// what is left and stop. Put still works after Close.
func (b *Inbox) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed {
		b.closed = true
		close(b.closedCh)
	}
}

// Done is closed by Close.
func (b *Inbox) Done() <-chan struct{} { return b.closedCh }

// Stats returns a snapshot of the counters.
func (b *Inbox) Stats() InboxStats {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.stats
	s.Pending = len(b.items)
	return s
}
