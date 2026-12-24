package alert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// State is an alert's state (SPEC section 11).
type State string

// States. A closed alert stays closed; a repeat of its key makes a new
// alert.
const (
	Open         State = store.AlertOpen
	Acknowledged State = store.AlertAcknowledged
	Muted        State = store.AlertMuted
	Closed       State = store.AlertClosed
)

// Valid reports whether s is one of the four states.
func (s State) Valid() bool {
	switch s {
	case Open, Acknowledged, Muted, Closed:
		return true
	}
	return false
}

// Source says what made an alert.
type Source string

// Sources.
const (
	FromTier1    Source = store.SourceTier1    // a Tier 1 alert verdict
	FromAgent    Source = store.SourceAgent    // a suspicious or malicious Tier 2 verdict
	FromFallback Source = store.SourceFallback // an escalation without a Tier 2 verdict (invariant I3)
	FromOverflow Source = store.SourceOverflow // alerts lost to a full dispatcher input (invariant I8)
)

// OverflowRule is the rule ID of the overflow alert. Rule IDs cannot
// contain ':', so no rule can share it.
const OverflowRule = "lfa:overflow"

// Alert is a stored alert as the dispatcher and the notifiers see it. A
// webhook receives it as JSON.
type Alert struct {
	ID           string        `json:"id"`
	Created      time.Time     `json:"created"`
	Updated      time.Time     `json:"updated"`
	First        time.Time     `json:"first"` // event time of the first event
	Last         time.Time     `json:"last"`  // and of the latest
	Severity     Severity      `json:"severity"`
	State        State         `json:"state"`
	Source       Source        `json:"source"`
	Count        int           `json:"count"`
	Rule         string        `json:"rule_id"`
	RuleName     string        `json:"rule_name,omitempty"`
	RuleVersion  int           `json:"rule_version,omitempty"`
	Device       string        `json:"device_mac,omitempty"`
	Destination  string        `json:"destination,omitempty"`
	Tags         []string      `json:"tags,omitempty"`
	Reason       string        `json:"reason,omitempty"` // why the fallback; what the overflow lost
	Agent        *AgentVerdict `json:"agent,omitempty"`
	FirstEventID string        `json:"first_event_id,omitempty"`
	LastEventID  string        `json:"last_event_id,omitempty"`
	Event        *event.Event  `json:"event,omitempty"` // the first event; nil for the overflow alert
}

// row is the alert as a store row.
func (a *Alert) row() (store.AlertRow, error) {
	r := store.AlertRow{
		ID: a.ID, Created: a.Created, Updated: a.Updated, First: a.First, Last: a.Last, DeviceMAC: a.Device,
		RuleID: a.Rule, RuleVersion: a.RuleVersion, Destination: a.Destination, Severity: string(a.Severity),
		State: string(a.State), Source: string(a.Source), Count: a.Count, FirstEventID: a.FirstEventID,
		LastEventID: a.LastEventID, Tags: a.Tags, Reason: a.Reason,
	}
	var err error
	if a.Event != nil {
		if r.Event, err = json.Marshal(a.Event); err != nil {
			return r, err
		}
	}
	if a.Agent != nil {
		if r.Agent, err = json.Marshal(a.Agent); err != nil {
			return r, err
		}
	}
	return r, nil
}

// fromRow reads a stored alert back.
func fromRow(r store.AlertRow) (Alert, error) {
	a := Alert{
		ID: r.ID, Created: r.Created, Updated: r.Updated, First: r.First, Last: r.Last, Severity: Severity(r.Severity),
		State: State(r.State), Source: Source(r.Source), Count: r.Count, Rule: r.RuleID, RuleVersion: r.RuleVersion,
		Device: r.DeviceMAC, Destination: r.Destination, Tags: r.Tags, Reason: r.Reason,
		FirstEventID: r.FirstEventID, LastEventID: r.LastEventID,
	}
	if len(r.Event) > 0 {
		a.Event = new(event.Event)
		if err := json.Unmarshal(r.Event, a.Event); err != nil {
			return a, fmt.Errorf("alert %s: event: %w", r.ID, err)
		}
	}
	if len(r.Agent) > 0 {
		a.Agent = new(AgentVerdict)
		if err := json.Unmarshal(r.Agent, a.Agent); err != nil {
			return a, fmt.Errorf("alert %s: agent: %w", r.ID, err)
		}
	}
	return a, nil
}

// Kind is what a notification says.
type Kind string

// Kinds.
const (
	KindAlert  Kind = "alert"  // a new alert
	KindUpdate Kind = "update" // an alert whose severity rose, or that the agent judged after a fallback
	KindDigest Kind = "digest" // the hour's fallback alerts at or below the digest severity
	KindReview Kind = "review" // what the agent concluded, on channels with AgentReviews
	KindTest   Kind = "test"   // a test notification (lfa notify test)
)

// Notification is one message on one channel.
type Notification struct {
	Kind   Kind
	Sent   time.Time
	Alerts []Alert
	// Omitted counts a digest's alerts beyond the number it lists.
	Omitted int
	// Review is set for KindReview, which has no Alerts.
	Review *Review
}

// Notifier delivers notifications on one channel (SPEC section 11): the
// webhook and SMTP notifiers implement it. Notify makes one attempt; the
// dispatcher retries with backoff. It is called from several goroutines at
// once.
type Notifier interface {
	Name() string
	Notify(ctx context.Context, n Notification) error
}

// Channel is a notifier and what it is sent.
type Channel struct {
	Notifier    Notifier
	MinSeverity Severity // the lowest severity of an alert
	// AgentReviews sends a summary of every job Tier 2 finished with a
	// verdict, whatever its severity (SPEC section 11).
	AgentReviews bool
}

// permanentError marks a failure that retrying cannot fix: the server
// refused the request itself.
type permanentError struct{ err error }

func (p permanentError) Error() string { return p.err.Error() }
func (p permanentError) Unwrap() error { return p.err }

// Permanent marks err as not worth retrying.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return permanentError{err}
}

// IsPermanent reports whether err was marked with Permanent.
func IsPermanent(err error) bool {
	var p permanentError
	return errors.As(err, &p)
}
