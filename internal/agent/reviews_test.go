package agent

import (
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// reviews takes everything the dispatcher would.
func (h *harness) reviews() ([]alert.Pending, []alert.Review) {
	items, reviews, _ := h.inbox.TakeAll()
	return items, reviews
}

// TestReviewPerJob: every job that ends with a verdict hands over one
// review, a dismissal too; events that share a verdict given before make
// none (SPEC section 11, C53).
func TestReviewPerJob(t *testing.T) {
	h := newHarness(t, nil)
	h.prov.block = make(chan struct{})
	h.prov.script = always(answer(verdict(Benign, "info", positive...)))
	h.start()
	first := esc(telnet(t0), "R-0101", alert.High)
	h.offer(first)
	h.waitFor("the job", func() bool { return h.prov.callCount() == 1 })
	h.offer(esc(telnet(t0.Add(time.Minute)), "R-0101", alert.High))
	h.waitFor("the attachment", func() bool { return h.ag.Stats().Attached == 1 })
	close(h.prov.block)
	h.waitFor("the verdict", func() bool { return h.ag.Stats().Dismissed == 2 })
	h.offer(esc(telnet(t0.Add(2*time.Minute)), "R-0101", alert.High)) // shares the group's verdict
	h.clock.Set(t0.Add(10 * time.Minute))
	h.offer(esc(telnet(t0.Add(10*time.Minute)), "R-0101", alert.High)) // reuses the cached one
	h.stop()
	if s := h.ag.Stats(); s.Dismissed != 4 || s.CacheHits != 1 || s.Jobs != 1 {
		t.Fatalf("stats %+v", s)
	}
	items, reviews := h.reviews()
	if len(items) != 0 || len(reviews) != 1 {
		t.Fatalf("%d candidates and %d reviews, want 0 and 1", len(items), len(reviews))
	}
	r, res := reviews[0], h.results()[first.Event.ID]
	if r.Events != 2 || r.Rule != "R-0101" || r.Device != devMAC || r.Destination != "c2.evil.example" || r.Severity != "" ||
		r.Event == nil || r.Event.ID != first.Event.ID {
		t.Errorf("review %+v", r)
	}
	if r.Agent.JobID == "" || r.Agent.JobID != res.JobID || r.Agent.Verdict != Benign || r.Agent.Summary != res.Summary || r.Agent.Summary == "" {
		t.Errorf("verdict %+v, stored %+v", r.Agent, res)
	}
}

// TestReviewWithAlert: a verdict that alerts hands over its review with
// the alert, so the dispatcher can tell that they say the same.
func TestReviewWithAlert(t *testing.T) {
	h := newHarness(t, nil)
	h.prov.script = always(answer(verdict(Malicious, "critical", positive...)))
	h.start()
	h.offer(esc(telnet(t0), "R-0101", alert.High))
	h.stop()
	items, reviews := h.reviews()
	if len(items) != 1 || len(reviews) != 1 {
		t.Fatalf("%d candidates and %d reviews, want 1 and 1", len(items), len(reviews))
	}
	if a, r := items[0], reviews[0]; a.Agent == nil || a.Agent.JobID != r.Agent.JobID || r.Severity != alert.Critical || r.Agent.Verdict != Malicious {
		t.Errorf("alert %+v, review %+v", a.Agent, r)
	}
}

// TestNoReviewWithoutVerdict: a job that gave no verdict is a fallback
// alert, never a review, and so is a dismissal that could not be stored.
func TestNoReviewWithoutVerdict(t *testing.T) {
	for name, edit := range map[string]func(*Options){
		"over the budget": func(o *Options) { o.Config.Budget.CallsPerDay = 0 },
		"not stored":      func(o *Options) { o.Store = failingDismissals{o.Store.(*store.Store)} },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, edit)
			h.prov.script = always(answer(verdict(Benign, "high", positive...)))
			h.start()
			h.offer(esc(telnet(t0), "R-0101", alert.High))
			h.stop()
			items, reviews := h.reviews()
			if len(items) != 1 || !items[0].AgentUnavailable || len(reviews) != 0 {
				t.Errorf("candidates %+v, reviews %+v", items, reviews)
			}
		})
	}
}
