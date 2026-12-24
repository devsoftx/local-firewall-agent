package alert

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
)

// reviewOf is the review of a job that judged c.
func reviewOf(c Candidate, job, verdict string) Review {
	ev := c.Event
	if verdict == "benign" {
		c.Severity = "" // a dismissal raises no alert
	}
	return Review{Severity: c.Severity, Rule: c.Key.Rule, Device: c.Key.Device, Destination: c.Key.Destination, Events: 1, Event: &ev,
		Agent: AgentVerdict{JobID: job, Verdict: verdict, Confidence: 0.9, Summary: "Summary of " + job + ".", RecommendedAction: "Nothing to do."}}
}

// judgedBy is c with job's verdict, as the agent hands it over.
func judgedBy(c Candidate, job, verdict string) Candidate {
	r := reviewOf(c, job, verdict)
	c.Agent = &r.Agent
	return c
}

// said is what a channel was sent, in short: a review's job, or the kind
// and the job an alert carries.
func said(ns []Notification) string {
	var out []string
	for _, n := range ns {
		switch {
		case n.Kind == KindReview:
			out = append(out, "review "+n.Review.Agent.JobID)
		case n.Alerts[0].Agent != nil:
			out = append(out, string(n.Kind)+" "+n.Alerts[0].Agent.JobID)
		default:
			out = append(out, string(n.Kind))
		}
	}
	return strings.Join(out, ", ")
}

// TestAgentReviews: a channel with AgentReviews hears of every job the
// agent finished with a verdict, once; the others get what they got before
// (SPEC section 11, C53).
func TestAgentReviews(t *testing.T) {
	phone, mail := &recorder{name: "phone"}, &recorder{name: "mail"}
	h := newHarness(t, Options{
		RuleName: func(id string) string { return "Name of " + id },
		Channels: []Channel{{Notifier: phone, MinSeverity: Medium, AgentReviews: true}, {Notifier: mail, MinSeverity: Low}},
	})
	expect := func(what, wantPhone, wantMail string) {
		t.Helper()
		if got := said(h.queued(0)); got != wantPhone {
			t.Errorf("%s: phone got %q, want %q", what, got, wantPhone)
		}
		if got := said(h.queued(1)); got != wantMail {
			t.Errorf("%s: mail got %q, want %q", what, got, wantMail)
		}
	}
	reviewed := func(r Review, cs ...Candidate) {
		h.inbox.PutReviewed(cs, r)
		h.d.take()
	}

	c := named(cam, "R-0100", "a.example", 1, Medium)
	h.inbox.PutReviewed(nil, reviewOf(c, "j1", "benign"))
	h.d.take()
	n := h.queued(0)
	if len(n) != 1 || n[0].Kind != KindReview || len(n[0].Alerts) != 0 || n[0].Review.RuleName != "Name of R-0100" || n[0].Review.Destination != "a.example" {
		t.Fatalf("a dismissal sent %+v", n)
	}
	expect("after a dismissal", "", "")
	if len(h.alerts()) != 0 {
		t.Error("a dismissal's review made an alert")
	}

	reviewed(reviewOf(c, "j2", "suspicious"), judgedBy(c, "j2", "suspicious"))
	expect("a new alert carries the summary itself", "alert j2", "alert j2")

	again := at(c, 10*time.Minute)
	reviewed(reviewOf(again, "j3", "suspicious"), judgedBy(again, "j3", "suspicious"))
	expect("a repeat adds to the alert's count and sends no alert", "review j3", "")

	low := named(cam, "R-0100", "b.example", 5, Low)
	reviewed(reviewOf(low, "j4", "suspicious"), judgedBy(low, "j4", "suspicious"))
	expect("an alert below the phone's minimum", "review j4", "alert j4")

	// Two jobs with one key in one take: the alert carries the first's
	// verdict, so only the second needs a review.
	d := named(pc, "R-0100", "d.example", 6, Medium)
	h.inbox.PutReviewed([]Candidate{judgedBy(d, "j5", "suspicious")}, reviewOf(d, "j5", "suspicious"))
	h.inbox.PutReviewed([]Candidate{judgedBy(d, "j6", "suspicious")}, reviewOf(d, "j6", "suspicious"))
	h.d.take()
	expect("two jobs in one take", "alert j5, review j6", "alert j5")

	// The owner muted it: silence, for a dismissal also after the window,
	// since the alert is still muted. A verdict that alerts then makes a new
	// alert, which nobody muted.
	if err := h.d.SetState(context.Background(), h.alerts()[0].ID, Muted, "owner"); err != nil {
		t.Fatal(err)
	}
	reviewed(reviewOf(at(c, 20*time.Minute), "j7", "benign"))
	muted := at(c, 21*time.Minute)
	reviewed(reviewOf(muted, "j8", "suspicious"), judgedBy(muted, "j8", "suspicious"))
	expect("while muted", "", "")
	reviewed(reviewOf(named(cam, "R-0100", "other.example", 1300, Medium), "j9", "benign"))
	expect("another destination is not muted", "review j9", "")
	late := at(c, 3*time.Hour)
	reviewed(reviewOf(late, "j10", "benign"))
	expect("a dismissal after the muted alert's window", "", "")
	reviewed(reviewOf(late, "j11", "suspicious"), judgedBy(late, "j11", "suspicious"))
	expect("a new alert after the muted one's window", "alert j11", "alert j11")
}

// TestReviewNamesStandingAlert: a dismissal does not read as if nothing
// were open, and a repeat shows the severity the alert has.
func TestReviewNamesStandingAlert(t *testing.T) {
	h := newHarness(t, Options{Channels: []Channel{{Notifier: &recorder{name: "phone"}, MinSeverity: Low, AgentReviews: true}}})
	c := named(cam, "R-0100", "a.example", 1, Medium)
	send := func(r Review, cs ...Candidate) (Review, string) {
		t.Helper()
		h.inbox.PutReviewed(cs, r)
		h.d.take()
		n := h.queued(0)
		if len(n) != 1 || n[0].Kind != KindReview {
			t.Fatalf("sent %+v", n)
		}
		return *n[0].Review, text(n[0])
	}
	r, body := send(reviewOf(c, "j1", "benign"))
	if r.Alert != nil || r.Severity != "" || !strings.Contains(body, "Alert:       none from this\n") {
		t.Errorf("a dismissal with no alert: %+v\n%s", r, body)
	}
	high := c
	high.Severity = High
	h.put(fallback(high)) // the agent could not judge it the first time
	h.queued(0)
	r, body = send(reviewOf(at(c, 10*time.Minute), "j2", "benign"))
	if r.Alert == nil || r.Alert.Severity != High || r.Alert.State != Open || !strings.Contains(body, "none from this; an earlier one is still open (high)") {
		t.Errorf("a dismissal beside an open alert: %+v\n%s", r.Alert, body)
	}
	again := at(c, 20*time.Minute)
	r, body = send(reviewOf(again, "j3", "suspicious"), judgedBy(again, "j3", "suspicious"))
	if r.Alert == nil || r.Alert.Severity != High || r.Alert.Count != 2 || r.Severity != Medium || !strings.Contains(body, "Alert:       high, open, count 2") {
		t.Errorf("a repeat of a high alert: %+v %s\n%s", r.Alert, r.Severity, body)
	}
}

// TestInvariant_I8_Reviews: reviews are bounded where they wait, and never
// take the place of an alert (invariant I1).
func TestInvariant_I8_Reviews(t *testing.T) {
	const size = 8
	ch := &recorder{name: "phone"}
	h := newHarness(t, Options{
		Inbox:    NewInbox(size),
		Channels: []Channel{{Notifier: ch, MinSeverity: Low, AgentReviews: true}},
		Delivery: DeliveryOptions{Queue: size, Backoff: time.Millisecond, Grace: time.Second},
	})
	r := reviewOf(candidate(cam, "R-0100", "203.0.113.1", 1, Medium), "j", "benign")
	for range 1000 {
		h.inbox.PutReviewed(nil, r)
	}
	if n, d := len(h.inbox.reviews), h.inbox.Stats().ReviewsDropped; n != maxReviews || d != 1000-maxReviews {
		t.Errorf("%d reviews wait and %d were dropped, want %d and %d", n, d, maxReviews, 1000-maxReviews)
	}
	for i := range size {
		h.inbox.Put(candidate(cam, "R-0010", "203.0.113."+string(rune('1'+i)), i, High))
	}
	if s := h.inbox.Stats(); s.Overflow != 0 {
		t.Errorf("reviews made the inbox lose %d alerts", s.Overflow)
	}
	// Take leaves the reviews to TakeAll.
	if items, _ := h.inbox.Take(); len(items) != size || len(h.inbox.reviews) != maxReviews {
		t.Errorf("took %d candidates; %d reviews left", len(items), len(h.inbox.reviews))
	}

	// A channel that does not deliver: its queue still takes as many
	// alerts as without any review, and the losses are counted apart.
	h.d.take()
	if a, r := len(h.d.outs[0].q), len(h.d.outs[0].revq); a != 0 || r != maxQueuedReviews {
		t.Errorf("%d in the alerts' queue and %d in the reviews', want 0 and %d", a, r, maxQueuedReviews)
	}
	for i := range size {
		h.put(candidate(cam, "R-0010", "203.0.113."+string(rune('1'+i)), i, High))
	}
	if s := h.d.Stats().Channels[0]; s.Queued != size || s.Dropped != 0 || s.ReviewsLost != maxReviews-maxQueuedReviews {
		t.Errorf("stats %+v", s)
	}
}

// TestReviewsDoNotDelayAlerts: a channel that keeps refusing reviews still
// delivers an alert at once, and at shutdown too (SPEC section 11).
func TestReviewsDoNotDelayAlerts(t *testing.T) {
	for name, stop := range map[string]bool{"running": false, "at shutdown": true} {
		t.Run(name, func(t *testing.T) {
			refused := make(chan struct{}, 100)
			ch := &recorder{name: "phone", fail: func(_ int, n Notification) error {
				if n.Kind == KindReview {
					refused <- struct{}{}
					return errors.New("busy")
				}
				return nil
			}}
			// A review's retry waits longer than the test may take.
			h := newHarness(t, Options{
				Channels: []Channel{{Notifier: ch, MinSeverity: Low, AgentReviews: true}},
				Delivery: DeliveryOptions{Backoff: time.Hour, MaxBackoff: time.Hour, Grace: 200 * time.Millisecond},
			})
			done := make(chan struct{})
			go func() { defer close(done); h.d.Run(context.Background()) }()
			for _, job := range []string{"j1", "j2", "j3"} {
				h.inbox.PutReviewed(nil, reviewOf(candidate(cam, "R-0100", "203.0.113.1", 1, Medium), job, "benign"))
			}
			<-refused // the first review waits for its retry
			h.inbox.Put(candidate(cam, "R-0010", "203.0.113.9", 2, Critical))
			if !stop {
				deadline := time.Now().Add(5 * time.Second)
				for len(ch.sent()) == 0 && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
				if got := said(ch.sent()); got != "alert" {
					t.Errorf("while a review waits, the channel sent %q", got)
				}
			}
			h.inbox.Close()
			<-done
			if got := said(ch.sent()); got != "alert" {
				t.Errorf("sent %q, want the alert", got)
			}
			if s := h.d.Stats().Channels[0]; s.Sent != 1 || s.Dropped != 0 || s.Failed != 0 || s.ReviewsLost != 3 {
				t.Errorf("stats %+v", s)
			}
		})
	}
}

// TestReviewDelivered: a review reaches a webhook as JSON of kind review,
// and is counted.
func TestReviewDelivered(t *testing.T) {
	cert, roots := testCertificate(t, "hooks.example.com")
	bodies := make(chan []byte, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies <- b
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	n := &fakeNet{resolve: map[string][]netip.Addr{"hooks.example.com": {netip.MustParseAddr("192.0.2.80")}}, to: srv.Listener.Addr().String()}
	w, err := NewWebhook(WebhookConfig{Name: "hook", URL: "https://hooks.example.com/x", Timeout: 5 * time.Second, Dialer: newDialer(t, n, roots, intel.Host{Name: "hooks.example.com"})})
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, Options{Channels: []Channel{{Notifier: w, MinSeverity: Critical, AgentReviews: true}}})
	h.inbox.PutReviewed(nil, reviewOf(named(cam, "R-0100", "a.example", 1, Medium), "j1", "benign"))
	h.inbox.Close()
	h.d.Run(context.Background())

	var got struct {
		Kind   string
		Alerts []any
		Review struct {
			Rule        string `json:"rule_id"`
			Device      string `json:"device_mac"`
			Destination string
			Agent       struct{ Verdict, Summary string }
			Event       struct{ Type string }
		}
	}
	select {
	case b := <-bodies:
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatalf("%v: %s", err, b)
		}
		if !strings.Contains(string(b), `"alerts":[]`) {
			t.Errorf("alerts is not an empty list: %s", b)
		}
	default:
		t.Fatal("nothing was sent")
	}
	r := got.Review
	if got.Kind != "review" || r.Rule != "R-0100" || r.Device != cam || r.Destination != "a.example" || r.Agent.Verdict != "benign" ||
		r.Agent.Summary != "Summary of j1." || r.Event.Type != string(event.FlowStart) {
		t.Errorf("payload %+v", got)
	}
	if s := h.d.Stats().Channels[0]; s.Sent != 1 || s.Reviews != 1 || s.Digests != 0 {
		t.Errorf("stats %+v", s)
	}
}

// TestReviewEmail: the email is brief, with the summary first.
func TestReviewEmail(t *testing.T) {
	c := named(cam, "R-0100", "a.example", 1, Medium)
	c.Event.Device = &event.DeviceSnapshot{Class: "iot", ClassSource: "auto", Label: "Hall thermostat"}
	r := reviewOf(c, "j1", "benign")
	r.RuleName, r.Events, r.Agent.Evidence = "New destination", 3, []string{"The vendor's update server."}
	n := Notification{Kind: KindReview, Sent: t0, Review: &r}
	if got, want := subject(n), "[LFA] agent review: benign: New destination (R-0100) on Hall thermostat to a.example"; got != want {
		t.Errorf("subject %q, want %q", got, want)
	}
	body := text(n)
	if !strings.HasPrefix(body, "Summary of j1.\n") {
		t.Errorf("the summary is not first:\n%s", body)
	}
	for _, want := range []string{"benign, confidence 0.90\n", "none from this\n", "Hall thermostat", "a.example (203.0.113.50", "Events:      3", "Nothing to do."} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q in:\n%s", want, body)
		}
	}
	r.Agent.Verdict, r.Severity = "malicious", High
	if body = text(n); !strings.Contains(body, "malicious, confidence 0.90\n") || !strings.Contains(body, "Alert:       high\n") {
		t.Errorf("verdict line in:\n%s", body)
	}
}
