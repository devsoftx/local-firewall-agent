package alert

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// clean makes untrusted text safe to show on one line: control and format
// characters (bidirectional controls among them), line breaks and other
// spaces become single spaces, and the result is cut to limit runes
// (invariant I6: text from the network or from a model is data).
func clean(s string, limit int) string {
	out := make([]rune, 0, min(len(s), limit+1))
	gap := false
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.IsSpace(r) || unicode.In(r, unicode.Cf, unicode.Co, unicode.Cs) {
			gap = len(out) > 0
			continue
		}
		if gap {
			out, gap = append(out, ' '), false
		}
		out = append(out, r)
		if len(out) > limit {
			return strings.TrimRight(string(out[:limit]), " ") + "…"
		}
	}
	return string(out)
}

// Limits on what one rendered alert shows.
const (
	shortText = 200
	longText  = 600
)

// subject is a notification's one-line summary: an email's Subject.
func subject(n Notification) string {
	switch n.Kind {
	case KindDigest:
		total := len(n.Alerts) + n.Omitted
		noun := "alerts"
		if total == 1 {
			noun = "alert"
		}
		return fmt.Sprintf("[LFA] digest: %d %s the agent could not judge", total, noun)
	case KindTest:
		return "[LFA] test notification"
	case KindReview:
		if n.Review == nil {
			return "[LFA] agent review"
		}
		a := n.Review.alert()
		return clean(fmt.Sprintf("[LFA] agent review: %s: %s", clean(a.Agent.Verdict, 16), about(a)), shortText)
	}
	if len(n.Alerts) == 0 {
		return "[LFA] alert"
	}
	a := n.Alerts[0]
	verb := ""
	if n.Kind == KindUpdate {
		verb = "now "
	}
	return clean(fmt.Sprintf("[LFA] %s%s: %s", verb, clean(string(a.Severity), 16), about(a)), shortText)
}

// about names an alert's rule, device and destination on one line.
func about(a Alert) string {
	s := title(a)
	if dev := deviceName(a); dev != "" {
		s += " on " + dev
	}
	if a.Destination != "" {
		s += " to " + clean(a.Destination, 80)
	}
	return s
}

// alert is r as the alert it raised or would have raised, to be rendered
// like one.
func (r *Review) alert() Alert {
	return Alert{Severity: r.Severity, Source: FromAgent, Count: r.Events, Rule: r.Rule, RuleName: r.RuleName,
		Device: r.Device, Destination: r.Destination, Agent: &r.Agent, Event: r.Event}
}

// title names what the alert is about: the rule's name, else its ID.
func title(a Alert) string {
	if a.RuleName != "" {
		return clean(a.RuleName, 80) + " (" + clean(a.Rule, 40) + ")"
	}
	return clean(a.Rule, 40)
}

// deviceName is the device's label, else its MAC.
func deviceName(a Alert) string {
	if a.Event != nil && a.Event.Device != nil && a.Event.Device.Label != "" {
		return clean(a.Event.Device.Label, 60)
	}
	return clean(a.Device, 20)
}

// text renders a notification as plain text: an email's body.
func text(n Notification) string {
	var b strings.Builder
	switch n.Kind {
	case KindDigest:
		fmt.Fprintf(&b, "%s.\n", strings.TrimPrefix(subject(n), "[LFA] digest: "))
		b.WriteString("Tier 2 could not judge these escalations, so each alerted at its rule's severity.\n")
		b.WriteString("Every alert is in the dashboard.\n\n")
		for _, a := range n.Alerts {
			fmt.Fprintf(&b, "- %s: %s", clean(string(a.Severity), 16), title(a))
			if dev := deviceName(a); dev != "" {
				b.WriteString(" on " + dev)
			}
			if a.Destination != "" {
				b.WriteString(" to " + clean(a.Destination, 80))
			}
			fmt.Fprintf(&b, ", %s\n", times(a))
			if a.Reason != "" {
				fmt.Fprintf(&b, "  Why: %s\n", clean(a.Reason, shortText))
			}
			fmt.Fprintf(&b, "  Alert %s\n", clean(a.ID, 40))
		}
		if n.Omitted > 0 {
			fmt.Fprintf(&b, "\nAnd %d more, in the dashboard.\n", n.Omitted)
		}
		return b.String()
	case KindTest:
		b.WriteString("This is a test notification from LFA. If you read this, the channel works.\n")
		return b.String()
	case KindReview:
		if n.Review != nil {
			writeReview(&b, n.Review)
		}
		return b.String()
	}
	for i, a := range n.Alerts {
		if i > 0 {
			b.WriteString("\n")
		}
		writeAlert(&b, n.Kind, a)
	}
	return b.String()
}

// writeReview renders an agent review: brief, the summary first. The
// evidence is on the dashboard.
func writeReview(b *strings.Builder, r *Review) {
	a := r.alert()
	fmt.Fprintf(b, "%s\n\n", clean(a.Agent.Summary, longText))
	line := func(k, v string) {
		if v != "" {
			fmt.Fprintf(b, "%-13s%s\n", k+":", v)
		}
	}
	line("Verdict", fmt.Sprintf("%s, confidence %s", clean(a.Agent.Verdict, 16), strconv.FormatFloat(a.Agent.Confidence, 'f', 2, 64)))
	line("Alert", reviewAlertLine(r))
	line("Device", deviceLine(a))
	line("Destination", destinationLine(a))
	line("Rule", title(a))
	if a.Count > 1 {
		line("Events", strconv.Itoa(a.Count))
	}
	line("Next step", clean(a.Agent.RecommendedAction, 400))
	b.WriteString("\nThe evidence is on the dashboard's Agent page.\n")
}

// reviewAlertLine says what the review means for alerts: a dismissal
// raises none, but one from an earlier event may still stand.
func reviewAlertLine(r *Review) string {
	dismissed := r.Agent.Verdict == "benign"
	switch s := r.Alert; {
	case s != nil && dismissed:
		return fmt.Sprintf("none from this; an earlier one is still %s (%s)", clean(string(s.State), 16), clean(string(s.Severity), 16))
	case s != nil:
		return fmt.Sprintf("%s, %s, count %d", clean(string(s.Severity), 16), clean(string(s.State), 16), s.Count)
	case dismissed:
		return "none from this"
	}
	return clean(string(r.Severity), 16)
}

func writeAlert(b *strings.Builder, kind Kind, a Alert) {
	head := "Alert"
	if kind == KindUpdate {
		head = "Alert raised"
	}
	fmt.Fprintf(b, "%s: %s, %s\n\n", head, clean(string(a.Severity), 16), title(a))
	line := func(k, v string) {
		if v != "" {
			fmt.Fprintf(b, "%-13s%s\n", k+":", v)
		}
	}
	line("Device", deviceLine(a))
	line("Destination", destinationLine(a))
	if e := a.Event; e != nil {
		line(NetworkLabel(e), NetworkLine(e.Remote))
		line("Connection", ConnectionLine(e))
		line("Event", clean(string(e.Type)+", "+string(e.Direction), 40))
	}
	line("When", times(a))
	line("State", clean(string(a.State), 16))
	switch a.Source {
	case FromTier1:
		line("Decided by", "Tier 1 rule")
	case FromAgent:
		if ag := a.Agent; ag != nil {
			line("Decided by", fmt.Sprintf("the LLM agent: %s, confidence %s", clean(ag.Verdict, 16), strconv.FormatFloat(ag.Confidence, 'f', 2, 64)))
		}
	case FromFallback:
		line("Decided by", "the rule's severity; the LLM agent was unavailable")
	case FromOverflow:
		line("Decided by", "the dispatcher")
	}
	line("Why", clean(a.Reason, shortText))
	if ag := a.Agent; ag != nil {
		if s := clean(ag.Summary, longText); s != "" {
			fmt.Fprintf(b, "\nSummary: %s\n", s)
		}
		if len(ag.Evidence) > 0 {
			b.WriteString("Evidence:\n")
			for i, e := range ag.Evidence {
				if i == 12 {
					break
				}
				fmt.Fprintf(b, "  - %s\n", clean(e, 300))
			}
		}
		if s := clean(ag.RecommendedAction, 400); s != "" {
			fmt.Fprintf(b, "Recommended action: %s\n", s)
		}
	}
	fmt.Fprintf(b, "\nAlert %s\n", clean(a.ID, 40))
}

func deviceLine(a Alert) string {
	var parts []string
	if e := a.Event; e != nil && e.Device != nil {
		if e.Device.Label != "" {
			parts = append(parts, clean(e.Device.Label, 60))
		}
		var what []string
		for _, s := range []string{e.Device.Class, e.Device.Vendor, e.Device.Model} {
			if s != "" {
				what = append(what, clean(s, 40))
			}
		}
		// The device's own word only fills gaps, and is marked as such.
		if d := e.Device.Detected; d != nil && (e.Device.Vendor == "" || e.Device.Model == "") {
			if said := strings.TrimSpace(d.Maker + " " + d.Model); said != "" {
				what = append(what, "says it is "+clean(said, 60))
			}
		}
		if len(what) > 0 {
			parts = append(parts, "("+strings.Join(what, ", ")+")")
		}
	}
	if a.Device != "" {
		parts = append(parts, clean(a.Device, 20))
	}
	return strings.Join(parts, " ")
}

func destinationLine(a Alert) string {
	s := clean(a.Destination, 120)
	e := a.Event
	if e == nil || !e.DstIP.IsValid() {
		return s
	}
	addr := e.DstIP.String()
	if e.Proto == "tcp" || e.Proto == "udp" {
		addr += ":" + strconv.Itoa(int(e.DstPort)) + "/" + e.Proto
	}
	if s == "" || s == e.DstIP.String() {
		return addr
	}
	return s + " (" + addr + ")"
}

// NetworkLabel names what an event's remote is about: for a DNS event it
// is the resolver's network, not the queried name's.
func NetworkLabel(e *event.Event) string {
	if e != nil && (e.Type == event.DNSQuery || e.Type == event.DNSAnswer) {
		return "Resolver"
	}
	return "Network"
}

// NetworkLine says who announces the other side's address, and where it
// is roughly: "Example Cloud, Inc. (AS64497), US".
func NetworkLine(r *event.Remote) string {
	if r == nil {
		return ""
	}
	s := clean(r.Owner, 100)
	if r.ASN != 0 {
		as := "AS" + strconv.FormatUint(uint64(r.ASN), 10)
		if s == "" {
			s = as
		} else {
			s += " (" + as + ")"
		}
	}
	if r.Country != "" {
		if s != "" {
			s += ", "
		}
		s += clean(r.Country, 2)
	}
	return s
}

// ConnectionLine is what the connection showed in clear: its TLS version,
// the server's certificate and the client's User-Agent. All of them are
// the sender's own words.
func ConnectionLine(e *event.Event) string {
	f, ok := e.Fields.(*event.FlowEndFields)
	if !ok {
		return ""
	}
	var parts []string
	if f.App != "" && !(f.App == event.AppTLS && f.TLSVersion != "") {
		parts = append(parts, AppName(f.App))
	}
	if f.TLSVersion != "" {
		parts = append(parts, TLSName(f.TLSVersion))
	}
	if c := f.Certificate; c != nil {
		s := "certificate for " + clean(c.Subject, 80)
		if c.SelfSigned {
			s += ", self-signed"
		} else if c.Issuer != "" {
			s += " from " + clean(c.Issuer, 80)
		}
		parts = append(parts, s)
	}
	if f.UserAgent != "" {
		parts = append(parts, "user agent "+clean(f.UserAgent, 120))
	}
	if f.ContentType != "" {
		parts = append(parts, "content type "+clean(f.ContentType, 80))
	}
	if f.Kind != "" {
		parts = append(parts, KindLabel(f.Kind, f.KindFrom))
	}
	return strings.Join(parts, "; ")
}

// AppName writes what a flow carries the way people do: "WebSocket".
func AppName(a event.App) string {
	switch a {
	case event.AppWebSocket:
		return "WebSocket"
	case "":
		return ""
	}
	return strings.ToUpper(string(a))
}

// kindNames are the kinds as the owner reads them.
var kindNames = map[event.Kind]string{
	event.KindVideo: "video", event.KindAudio: "audio", event.KindCall: "a call", event.KindTextStream: "streaming text",
	event.KindDownload: "a download", event.KindUpload: "an upload",
}

// KindLabel says what a flow was guessed to be for, and from what (SPEC
// section 6): "video (a guess from the flow's shape)".
func KindLabel(k event.Kind, from event.KindFrom) string {
	name, ok := kindNames[k]
	if !ok {
		return ""
	}
	switch from {
	case event.KindFromContentType:
		return name + " (from its media type)"
	case event.KindFromName:
		return name + " (a guess from the host name)"
	}
	return name + " (a guess from the flow's shape)"
}

// TLSName writes a TLS version the way people do: "TLS 1.2".
func TLSName(v event.TLSVersion) string {
	switch v {
	case event.SSL3:
		return "SSL 3.0"
	case "":
		return ""
	}
	return "TLS " + strings.TrimPrefix(string(v), "tls")
}

// times says when the alert's events happened, and how many there were.
func times(a Alert) string {
	f := func(t time.Time) string { return t.UTC().Format(event.TimeFormat) }
	if a.Count <= 1 || a.First.Equal(a.Last) {
		if a.Count > 1 {
			return fmt.Sprintf("%s, %d times", f(a.First), a.Count)
		}
		return f(a.First)
	}
	return fmt.Sprintf("%d times, %s to %s", a.Count, f(a.First), f(a.Last))
}
