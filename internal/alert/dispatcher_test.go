package alert

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// TestDedupe is M6's dedupe test (SPEC section 11): the same (device,
// rule, destination) within the window adds to one alert's count.
func TestDedupe(t *testing.T) {
	ch := &recorder{name: "a"}
	h := newHarness(t, Options{DedupeWindow: time.Hour, Channels: []Channel{{Notifier: ch, MinSeverity: Low}}})
	c := candidate(cam, "R-0010", "203.0.113.9", 1, Critical)

	h.put(c, at(c, 2*time.Second), at(c, 3*time.Second)) // coalesced in the inbox
	h.put(at(c, 40*time.Minute))                         // within the window of the latest
	h.put(at(c, 90*time.Minute))                         // 50 min after the latest: still within
	h.put(candidate(cam, "R-0010", "203.0.113.10", 5, Critical))
	h.put(candidate(pc, "R-0010", "203.0.113.9", 6, Critical))
	h.put(candidate(cam, "R-0011", "203.0.113.9", 7, Critical))
	h.put(at(c, 4*time.Hour)) // after the window: a new alert

	rows := h.alerts()
	if len(rows) != 5 {
		t.Fatalf("%d alerts, want 5: %+v", len(rows), rows)
	}
	first := rows[0]
	if first.Count != 5 || first.RuleID != "R-0010" || first.Destination != "203.0.113.9" || first.DeviceMAC != cam ||
		!first.First.Equal(t0.Add(time.Second)) || !first.Last.Equal(t0.Add(90*time.Minute)) || first.Source != store.SourceTier1 {
		t.Errorf("deduped alert = %+v", first)
	}
	if last := rows[4]; last.Count != 1 || !last.First.Equal(t0.Add(4*time.Hour)) {
		t.Errorf("alert after the window = %+v", last)
	}
	// One notification per alert; the repeats sent nothing.
	if n := h.queued(0); len(n) != 5 {
		t.Errorf("%d notifications, want 5", len(n))
	}
	if s := h.d.Stats(); s.Created != 5 || s.Updated != 2 {
		t.Errorf("stats %+v", s)
	}
}

func TestDedupeAcrossRestart(t *testing.T) {
	path := t.TempDir() + "/lfa.db"
	st := openStore(t, path)
	ch := &recorder{name: "a"}
	h := newHarness(t, Options{Store: st, Channels: []Channel{{Notifier: ch, MinSeverity: Low}}})
	h.st = st
	c := candidate(cam, "R-0010", "203.0.113.9", 1, High)
	h.put(c)
	if err := st.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A new dispatcher on the same store, as after a restart, 10 minutes on.
	h.clock.Set(t0.Add(10 * time.Minute))
	h2 := newHarness(t, Options{Store: st, Clock: h.clock, IDs: &seqIDs{n: 50}, Channels: []Channel{{Notifier: ch, MinSeverity: Low}}})
	h2.st = st
	h2.put(at(c, 10*time.Minute))
	rows := h2.alerts()
	if len(rows) != 1 || rows[0].Count != 2 {
		t.Fatalf("alerts after the restart = %+v", rows)
	}
	if n := h2.queued(0); len(n) != 0 {
		t.Errorf("the repeat after a restart notified again: %+v", n)
	}
	// Closed alerts are not loaded: a repeat of a closed alert's key is a
	// new alert.
	if err := h2.d.SetState(context.Background(), rows[0].ID, Closed, "owner"); err != nil {
		t.Fatal(err)
	}
	h3 := newHarness(t, Options{Store: st, Clock: h.clock, IDs: &seqIDs{n: 100}})
	h3.st = st
	h3.put(at(c, 11*time.Minute))
	if rows := h3.alerts(); len(rows) != 2 || rows[1].Count != 1 || rows[1].State != store.AlertOpen {
		t.Errorf("alerts = %+v", rows)
	}
}

func TestStates(t *testing.T) {
	ch := &recorder{name: "a"}
	h := newHarness(t, Options{Channels: []Channel{{Notifier: ch, MinSeverity: Info}}})
	ctx := context.Background()
	c := candidate(cam, "R-0101", "203.0.113.9", 1, Medium)
	h.put(c)
	id := h.alerts()[0].ID
	h.queued(0)

	// Acknowledged: repeats count and send nothing, unless the severity
	// rises.
	if err := h.d.SetState(ctx, id, Acknowledged, "owner"); err != nil {
		t.Fatal(err)
	}
	h.put(at(c, time.Minute))
	if n := h.queued(0); len(n) != 0 {
		t.Errorf("a repeat of an acknowledged alert notified: %+v", n)
	}
	raised := at(c, 2*time.Minute)
	raised.Severity = High
	h.put(raised)
	if n := h.queued(0); len(n) != 1 || n[0].Kind != KindUpdate || n[0].Alerts[0].Severity != High {
		t.Errorf("a raised severity sent %+v", n)
	}

	// Muted: repeats count (invariant I1) and send nothing, even raised.
	if err := h.d.SetState(ctx, id, Muted, "owner"); err != nil {
		t.Fatal(err)
	}
	crit := at(c, 3*time.Minute)
	crit.Severity = Critical
	h.put(crit, at(c, 4*time.Minute))
	if n := h.queued(0); len(n) != 0 {
		t.Errorf("a muted alert notified: %+v", n)
	}
	rows := h.alerts()
	if len(rows) != 1 || rows[0].Count != 5 || rows[0].State != store.AlertMuted || rows[0].Severity != "critical" {
		t.Fatalf("muted alert = %+v", rows)
	}

	// Closed stays closed; a repeat makes a new alert, which notifies.
	if err := h.d.SetState(ctx, id, Closed, "owner"); err != nil {
		t.Fatal(err)
	}
	if err := h.d.SetState(ctx, id, Open, "owner"); !errors.Is(err, store.ErrAlertClosed) {
		t.Errorf("reopening a closed alert: %v", err)
	}
	h.put(at(c, 5*time.Minute))
	if rows := h.alerts(); len(rows) != 2 || rows[1].Count != 1 {
		t.Errorf("alerts after closing = %+v", rows)
	}
	if n := h.queued(0); len(n) != 1 || n[0].Kind != KindAlert {
		t.Errorf("new alert after closing sent %+v", n)
	}
	if err := h.d.SetState(ctx, "nope", Muted, "owner"); !errors.Is(err, store.ErrNoAlert) {
		t.Errorf("unknown alert: %v", err)
	}
	if err := h.d.SetState(ctx, id, "snoozed", "owner"); !errors.Is(err, ErrUnknownState) {
		t.Errorf("unknown state: %v", err)
	}
}

// TestOverflowAlert is M6's overflow test (SPEC section 11, invariants I1
// and I8): one high alert says how many candidates the full inbox lost.
func TestOverflowAlert(t *testing.T) {
	ch := &recorder{name: "a"}
	h := newHarness(t, Options{Inbox: NewInbox(2), Channels: []Channel{{Notifier: ch, MinSeverity: High}}})
	for i := range 5 {
		h.inbox.Put(candidate(cam, "R-0101", "203.0.113."+string(rune('1'+i)), i, Low))
	}
	h.d.take()
	rows := h.alerts()
	if len(rows) != 3 {
		t.Fatalf("alerts = %+v", rows)
	}
	o := rows[2]
	if o.RuleID != OverflowRule || o.Severity != "high" || o.Count != 3 || o.Source != store.SourceOverflow ||
		o.Event != nil || !strings.Contains(o.Reason, "input was full") {
		t.Errorf("overflow alert = %+v", o)
	}
	if totalCount(rows) != 5 {
		t.Errorf("stored alerts account for %d of 5 candidates", totalCount(rows))
	}
	n := h.queued(0)
	if len(n) != 1 || n[0].Alerts[0].Rule != OverflowRule || n[0].Kind != KindAlert {
		t.Fatalf("notifications = %+v", n)
	}
	// A second overflow within the window adds to the same alert.
	for i := range 4 {
		h.inbox.Put(candidate(pc, "R-0101", "203.0.113."+string(rune('1'+i)), 10+i, Low))
	}
	h.d.take()
	rows = h.alerts()
	if len(rows) != 5 || rows[2].Count != 5 || totalCount(rows) != 9 {
		t.Errorf("after a second overflow: %+v", rows)
	}
	if s := h.d.Stats(); s.Overflows != 2 || s.Lost != 5 {
		t.Errorf("stats %+v", s)
	}
}

// TestDigest is M6's digest test (SPEC section 11): fallback alerts at or
// below the digest severity go out in one digest per channel per
// interval; everything else notifies at once; every alert is stored at
// once.
func TestDigest(t *testing.T) {
	low, med := &recorder{name: "low"}, &recorder{name: "med"}
	h := newHarness(t, Options{DigestMaxAlerts: 3, Channels: []Channel{{Notifier: low, MinSeverity: Low}, {Notifier: med, MinSeverity: Medium}}})
	fbLow := fallback(candidate(cam, "R-0103", "198.51.100.53", 1, Low))
	fbMed := fallback(named(cam, "R-0100", "a.example", 2, Medium))
	h.put(fbLow, fbMed)
	if len(h.alerts()) != 2 {
		t.Fatal("fallback alerts are not stored at once")
	}
	if n := h.queued(0); len(n) != 0 {
		t.Errorf("fallback alerts at or below medium notified at once: %+v", n)
	}
	h.put(fallback(candidate(cam, "R-0101", "203.0.113.23", 3, High))) // above the digest severity
	h.put(candidate(pc, "R-0001", "198.51.100.7", 4, Medium))          // Tier 1
	h.put(judged(named(pc, "R-0100", "b.example", 5, Medium), "suspicious"))
	for i, want := range []int{3, 3} {
		if n := h.queued(i); len(n) != want {
			t.Errorf("channel %d: %d immediate notifications, want %d", i, len(n), want)
		} else {
			for _, x := range n {
				if x.Kind != KindAlert || len(x.Alerts) != 1 {
					t.Errorf("immediate %+v", x)
				}
			}
		}
	}

	// A repeat refreshes the pending digest's copy.
	h.put(at(fbLow, time.Minute))
	h.d.FlushDigests()
	dl, dm := h.queued(0), h.queued(1)
	if len(dl) != 1 || dl[0].Kind != KindDigest || len(dl[0].Alerts) != 2 || dl[0].Alerts[0].Count != 2 {
		t.Fatalf("low channel digest = %+v", dl)
	}
	if len(dm) != 1 || len(dm[0].Alerts) != 1 || dm[0].Alerts[0].Rule != "R-0100" {
		t.Fatalf("medium channel digest = %+v", dm)
	}
	// Nothing pending: no digest.
	h.d.FlushDigests()
	if n := h.queued(0); len(n) != 0 {
		t.Errorf("an empty digest was sent: %+v", n)
	}

	// A digest lists at most DigestMaxAlerts and counts the rest.
	for i := range 5 {
		h.put(fallback(named(cam, "R-0100", "c"+string(rune('0'+i))+".example", 10+i, Low)))
	}
	// Muting one removes it from the digest.
	rows := h.alerts()
	if err := h.d.SetState(context.Background(), rows[len(rows)-5].ID, Muted, "owner"); err != nil {
		t.Fatal(err)
	}
	// One judged by the agent later notifies at once.
	h.put(judged(fallback(named(cam, "R-0100", "c1.example", 20, Low)), "malicious"))
	if n := h.queued(0); len(n) != 1 || n[0].Kind != KindUpdate || n[0].Alerts[0].Source != FromAgent {
		t.Errorf("an agent verdict after a fallback sent %+v", n)
	}
	// Of c0 to c4, the digest listed c0 to c2 and counted two more. c0 is
	// muted and c1 was judged: only c2 is left to list.
	h.d.FlushDigests()
	dl = h.queued(0)
	if len(dl) != 1 || len(dl[0].Alerts) != 1 || dl[0].Alerts[0].Destination != "c2.example" || dl[0].Omitted != 2 {
		t.Fatalf("capped digest = %+v", dl)
	}
}

// TestDigestEveryInterval runs the dispatcher: one digest per channel per
// interval, and the pending one when it stops.
func TestDigestEveryInterval(t *testing.T) {
	ch := &recorder{name: "a"}
	h := newHarness(t, Options{DigestInterval: 150 * time.Millisecond, Channels: []Channel{{Notifier: ch, MinSeverity: Low}}})
	done := make(chan struct{})
	go func() { h.d.Run(context.Background()); close(done) }()
	for i := range 3 {
		h.inbox.Put(fallback(named(cam, "R-0100", "d"+string(rune('0'+i))+".example", i, Low)))
	}
	waitFor(t, func() bool { return len(ch.sent()) == 1 })
	if s := ch.sent(); s[0].Kind != KindDigest || len(s[0].Alerts) != 3 {
		t.Fatalf("digest = %+v", s)
	}
	h.inbox.Put(fallback(named(cam, "R-0100", "e.example", 9, Low)))
	h.inbox.Close()
	<-done
	if s := ch.sent(); len(s) != 2 || s[1].Kind != KindDigest || len(s[1].Alerts) != 1 {
		t.Fatalf("after stopping: %+v", s)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRetries(t *testing.T) {
	flaky := &recorder{name: "flaky", fail: func(attempt int, _ Notification) error {
		if attempt <= 2 {
			return errors.New("connection refused")
		}
		return nil
	}}
	refused := &recorder{name: "refused", fail: func(int, Notification) error { return Permanent(errors.New("HTTP 403")) }}
	down := &recorder{name: "down", fail: func(int, Notification) error { return errors.New("timeout") }}
	var ready atomic.Int32 // every channel's worker calls Ready
	h := newHarness(t, Options{
		Channels: []Channel{{Notifier: flaky, MinSeverity: Low}, {Notifier: refused, MinSeverity: Low}, {Notifier: down, MinSeverity: Low}},
		Delivery: DeliveryOptions{Attempts: 4, Backoff: time.Millisecond, MaxBackoff: 2 * time.Millisecond, Grace: time.Second,
			Ready: func(context.Context) error { ready.Add(1); return nil }},
	})
	done := make(chan struct{})
	go func() { h.d.Run(context.Background()); close(done) }()
	h.inbox.Put(candidate(cam, "R-0010", "203.0.113.9", 1, Critical))
	h.inbox.Close()
	<-done
	s := h.d.Stats().Channels
	if s[0].Sent != 1 || s[0].Retries != 2 || s[0].Failed != 0 {
		t.Errorf("flaky %+v", s[0])
	}
	if s[1].Sent != 0 || s[1].Retries != 0 || s[1].Failed != 1 || refused.n != 1 {
		t.Errorf("refused %+v after %d attempts", s[1], refused.n)
	}
	if s[2].Failed != 1 || s[2].Retries != 3 || down.n != 4 {
		t.Errorf("down %+v after %d attempts", s[2], down.n)
	}
	if n := ready.Load(); n != 3+1+4 {
		t.Errorf("Ready was waited on %d times, want once per attempt", n)
	}
}

// TestDeviceLine: an email names the device by what is known of it; its own
// word only fills gaps, marked as such.
func TestDeviceLine(t *testing.T) {
	line := func(d event.DeviceSnapshot) string {
		return deviceLine(Alert{Device: cam, Event: &event.Event{Device: &d}})
	}
	said := &event.Detected{Maker: "Example\r\nBcc: x", Model: "EX-1"}
	if got := line(event.DeviceSnapshot{Class: "iot", Detected: said}); !strings.Contains(got, "(iot, says it is Example") || !strings.Contains(got, "EX-1)") || strings.ContainsAny(got, "\r\n") {
		t.Errorf("%q", got)
	}
	if got := line(event.DeviceSnapshot{Class: "iot", Vendor: "Vendor Co", Model: "M1", Detected: said}); strings.Contains(got, "says") || !strings.Contains(got, "(iot, Vendor Co, M1)") {
		t.Errorf("%q", got)
	}
	if got := line(event.DeviceSnapshot{Class: "iot", Detected: &event.Detected{OS: "Linux"}}); strings.Contains(got, "says") {
		t.Errorf("%q", got)
	}
}

// TestConnectionInEmail: the network and what the connection showed reach
// the email on one line each, cleaned of line breaks (M10).
func TestConnectionInEmail(t *testing.T) {
	e := &event.Event{Type: event.FlowEnd, Direction: event.Egress, DstIP: netip.MustParseAddr("198.51.100.9"), DstPort: 443, Proto: "tcp",
		Remote: &event.Remote{ASN: 64497, Owner: "Example\r\nBcc: x", Country: "US"},
		Fields: &event.FlowEndFields{TLSVersion: event.TLS12, UserAgent: "Cam/1\r\nSubject: hi",
			Certificate: &event.Certificate{Subject: "www.example.com", Issuer: "Example Trust, CA 1"}}}
	body := text(Notification{Kind: KindAlert, Alerts: []Alert{{ID: "A1", Severity: "medium", Rule: "R-0100", Device: cam, Event: e, Count: 1}}})
	for _, want := range []string{"Network:     Example Bcc: x (AS64497), US\n",
		"Connection:  TLS 1.2; certificate for www.example.com from Example Trust, CA 1; user agent Cam/1 Subject: hi\n"} {
		if !strings.Contains(body, want) {
			t.Errorf("lacks %q:\n%s", want, body)
		}
	}
	dns := &event.Event{Type: event.DNSQuery, Direction: event.Egress, DstIP: netip.MustParseAddr("198.51.100.53"), Proto: "udp", DstPort: 53,
		Remote: &event.Remote{ASN: 64497, Owner: "Example Cloud, Inc."}, Fields: &event.DNSQueryFields{QName: "evil.example"}}
	body = text(Notification{Kind: KindAlert, Alerts: []Alert{{ID: "A2", Severity: "low", Rule: "R-0103", Device: cam, Event: dns, Count: 1, Destination: "evil.example"}}})
	if !strings.Contains(body, "Resolver:    Example Cloud, Inc. (AS64497)\n") || strings.Contains(body, "Network:") {
		t.Errorf("a DNS event's network is the resolver's:\n%s", body)
	}
	if got := NetworkLine(&event.Remote{Country: "JP"}); got != "JP" {
		t.Errorf("%q", got)
	}
	if got := NetworkLine(&event.Remote{ASN: 64496}); got != "AS64496" {
		t.Errorf("%q", got)
	}
	if got := ConnectionLine(&event.Event{Fields: &event.FlowEndFields{Certificate: &event.Certificate{Subject: "x", SelfSigned: true}}}); got != "certificate for x, self-signed" {
		t.Errorf("%q", got)
	}
	// What a flow carries and the kind guessed (M11).
	for f, want := range map[*event.FlowEndFields]string{
		{App: event.AppTLS, TLSVersion: event.TLS13, Kind: event.KindVideo, KindFrom: event.KindFromShape}:                      "TLS 1.3; video (a guess from the flow's shape)",
		{App: event.AppHTTP, ContentType: "text/event-stream", Kind: event.KindTextStream, KindFrom: event.KindFromContentType}: "HTTP; content type text/event-stream; streaming text (from its media type)",
		{App: event.AppWebSocket}: "WebSocket",
		{App: event.AppQUIC, Kind: event.KindCall, KindFrom: event.KindFromName}: "QUIC; a call (a guess from the host name)",
	} {
		if got := ConnectionLine(&event.Event{Fields: f}); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
