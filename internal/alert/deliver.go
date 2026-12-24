package alert

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// DeliveryOptions configures how notifications are delivered. Each channel
// has its own bounded queue and worker, so a failing channel delays only
// itself and never the dispatcher (SPEC section 11).
type DeliveryOptions struct {
	Queue      int           // notifications waiting per channel; 0: 64. A full queue drops and counts (invariant I8)
	Attempts   int           // tries per notification; 0: 6
	Backoff    time.Duration // the first retry's delay, doubled each time; 0: 10 s
	MaxBackoff time.Duration // 0: 5 min
	// Grace is how long queued notifications may still take once the
	// dispatcher stops; what is left then is counted as dropped. 0: 10 s.
	Grace time.Duration
	// Ready, when set, is waited on before each attempt: the dialer's clock
	// check (SPEC section 15). It returns ctx's error when ctx ends. Every
	// channel's worker calls it, so it must be safe for concurrent use.
	Ready func(ctx context.Context) error
}

func (o *DeliveryOptions) defaults() {
	if o.Queue <= 0 {
		o.Queue = 64
	}
	if o.Attempts <= 0 {
		o.Attempts = 6
	}
	if o.Backoff <= 0 {
		o.Backoff = 10 * time.Second
	}
	if o.MaxBackoff <= 0 {
		o.MaxBackoff = 5 * time.Minute
	}
	if o.Grace <= 0 {
		o.Grace = 10 * time.Second
	}
}

// ChannelStats are one channel's counters.
type ChannelStats struct {
	Name    string `json:"name"`
	Sent    uint64 `json:"sent"`
	Digests uint64 `json:"digests"` // of Sent, how many were digests
	Reviews uint64 `json:"reviews"` // of Sent, how many were agent reviews
	Retries uint64 `json:"retries"`
	Failed  uint64 `json:"failed"`  // alert notifications given up after the last attempt, or refused for good
	Dropped uint64 `json:"dropped"` // alert notifications that found the queue full, or that the dispatcher stopped before
	Queued  int    `json:"queued"`
	// ReviewsLost are the agent reviews that failed or were dropped. They
	// are on the dashboard's Agent page.
	ReviewsLost uint64 `json:"reviews_lost"`
}

// maxQueuedReviews bounds the agent reviews waiting on one channel.
const maxQueuedReviews = 32

// outbox is one channel's queues and their workers. Agent reviews have a
// queue and a worker of their own, so one that waits for a retry neither
// delays an alert nor takes its place (SPEC section 11). Notify is called
// from both workers, and from the dashboard's test button, at once.
type outbox struct {
	ch    Channel
	o     DeliveryOptions
	clock event.Clock
	log   *slog.Logger
	q     chan Notification
	revq  chan Notification // KindReview only

	mu     sync.Mutex
	closed bool

	sent, digests, reviews, retries, failed, dropped, reviewsLost atomic.Uint64
}

func newOutbox(ch Channel, o DeliveryOptions, clock event.Clock, log *slog.Logger) *outbox {
	return &outbox{ch: ch, o: o, clock: clock, log: log.With("channel", ch.Notifier.Name()), q: make(chan Notification, o.Queue), revq: make(chan Notification, maxQueuedReviews)}
}

// offer queues n without blocking.
func (b *outbox) offer(n Notification) {
	b.mu.Lock()
	defer b.mu.Unlock()
	q, lost := b.q, &b.dropped
	if n.Kind == KindReview {
		q, lost = b.revq, &b.reviewsLost
	}
	if b.closed {
		lost.Add(1)
		return
	}
	select {
	case q <- n:
	default:
		lost.Add(1)
		b.log.Warn("notification dropped: the channel's queue is full; what it says is stored", "kind", n.Kind, "alerts", len(n.Alerts))
	}
}

// close ends the queues: run delivers what is in them and returns.
func (b *outbox) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed {
		b.closed = true
		close(b.q)
		close(b.revq)
	}
}

// run delivers from both queues until they are closed and empty.
func (b *outbox) run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { b.work(ctx, b.revq, &b.reviewsLost, &b.reviewsLost) })
	b.work(ctx, b.q, &b.failed, &b.dropped)
	wg.Wait()
}

// work delivers what is in q, counting what it gives up in failed and what
// it has no time for in dropped.
func (b *outbox) work(ctx context.Context, q <-chan Notification, failed, dropped *atomic.Uint64) {
	for n := range q {
		if ctx.Err() != nil {
			dropped.Add(1)
			continue
		}
		b.deliver(ctx, n, failed, dropped)
	}
}

func (b *outbox) deliver(ctx context.Context, n Notification, failed, dropped *atomic.Uint64) {
	delay := b.o.Backoff
	for attempt := 1; ; attempt++ {
		if b.o.Ready != nil {
			if err := b.o.Ready(ctx); err != nil {
				dropped.Add(1)
				return
			}
		}
		n.Sent = b.clock.Now()
		err := b.ch.Notifier.Notify(ctx, n)
		if err == nil {
			b.sent.Add(1)
			switch n.Kind {
			case KindDigest:
				b.digests.Add(1)
			case KindReview:
				b.reviews.Add(1)
			}
			return
		}
		if ctx.Err() != nil {
			dropped.Add(1)
			return
		}
		if IsPermanent(err) || attempt >= b.o.Attempts {
			failed.Add(1)
			b.log.Error("notification failed; what it says is stored", "kind", n.Kind, "alerts", len(n.Alerts), "attempts", attempt, "err", err)
			return
		}
		b.retries.Add(1)
		b.log.Warn("notification failed; retrying", "kind", n.Kind, "attempt", attempt, "retry_in", delay, "err", err)
		t := time.NewTimer(delay)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			dropped.Add(1)
			return
		}
		delay = min(2*delay, b.o.MaxBackoff)
	}
}

func (b *outbox) stats() ChannelStats {
	return ChannelStats{
		Name: b.ch.Notifier.Name(), Sent: b.sent.Load(), Digests: b.digests.Load(), Reviews: b.reviews.Load(), Retries: b.retries.Load(),
		Failed: b.failed.Load(), Dropped: b.dropped.Load(), Queued: len(b.q), ReviewsLost: b.reviewsLost.Load(),
	}
}
