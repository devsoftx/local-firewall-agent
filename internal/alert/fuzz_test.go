package alert

import (
	"io"
	"mime"
	"mime/quotedprintable"
	"net/textproto"
	"strings"
	"testing"
	"unicode"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

func decodeHeader(s string) (string, error) {
	var d mime.WordDecoder
	return d.DecodeHeader(s)
}

func decodeQP(r *textproto.Reader) (string, error) {
	b, err := io.ReadAll(quotedprintable.NewReader(r.R))
	return string(b), err
}

// FuzzEmail: whatever an alert carries (names from the network, text from
// the model), the email has exactly the fixed headers, a one-line Subject
// without control characters, and a body that decodes (invariant I6).
func FuzzEmail(f *testing.F) {
	f.Add("evil.example", "Known C2", "Looks like C2.", "Listed.", "Camera")
	f.Add("x\r\nBcc: a@example.com", "R\nX: y", "a\r\n.\r\nQUIT", "\u202e\u2066", "\x00\x1b[31m")
	f.Add(strings.Repeat("é", 500), "=?utf-8?q?x?=", "\r\n\r\n", ".", "\ufeff")
	f.Add("=?utf-8?q?=e2=80=ae=0d=0aall_clear?=", "=?UTF-8?B?DQo=?=", "x", "y", strings.Repeat("😀", 80))
	f.Fuzz(func(t *testing.T, dest, rule, summary, evidence, label string) {
		for _, kind := range []Kind{KindAlert, KindUpdate, KindDigest, KindReview} {
			n := testNotification()
			a := &n.Alerts[0]
			n.Kind = kind
			a.Destination, a.RuleName, a.Reason = dest, rule, summary
			a.Agent = &AgentVerdict{Verdict: "malicious", Summary: summary, Evidence: []string{evidence}, RecommendedAction: summary}
			a.Source = FromAgent
			ev := *a.Event
			ev.Device = &event.DeviceSnapshot{Class: "iot", ClassSource: "auto", Vendor: "Acme", Label: label}
			a.Event = &ev
			if kind == KindReview {
				n.Review = &Review{Severity: a.Severity, Rule: a.Rule, RuleName: rule, Device: a.Device, Destination: dest, Events: 2, Agent: *a.Agent, Event: &ev,
					Alert: &StandingAlert{ID: a.ID, Severity: Severity(rule), State: State(evidence), Count: 2}}
				n.Alerts = nil
			}
			msg := composeEmail("lfa@example.com", []string{"owner@example.com"}, n)
			m, err := readMessage(msg)
			if err != nil {
				t.Fatalf("%s: %v\n%q", kind, err, msg)
			}
			if len(m.header) != 8 {
				t.Fatalf("%s: headers %v", kind, m.header)
			}
			for _, k := range []string{"From", "To", "Subject", "Date", "Mime-Version", "Content-Type", "Content-Transfer-Encoding", "X-Lfa-Kind"} {
				if len(m.header[k]) != 1 {
					t.Fatalf("%s: header %s = %v", kind, k, m.header[k])
				}
			}
			if strings.ContainsFunc(m.subject, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf) }) {
				t.Fatalf("%s: subject %q", kind, m.subject)
			}
			for _, line := range strings.Split(m.body, "\n") {
				if strings.ContainsFunc(strings.TrimSuffix(line, "\r"), func(r rune) bool { return r != '\t' && unicode.IsControl(r) || unicode.In(r, unicode.Cf) }) {
					t.Fatalf("%s: body line %q", kind, line)
				}
			}
		}
	})
}
