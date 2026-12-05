package rules

import (
	"fmt"
	"strings"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// repeat is what every repeated device_seen has in common: the sensor emits
// it about every 5 minutes while a known device keeps sending (SPEC section
// 6, DECISIONS.md D-116). Fields for which variesOnRepeat is true differ
// from one to the next and are left out.
var repeat = event.Event{Type: event.DeviceSeen, Direction: event.Unknown, Fields: &event.DeviceSeenFields{Source: event.SourceFrame}}

func variesOnRepeat(path string) bool {
	return path == "device_mac" || path == "src_ip" || strings.HasPrefix(path, "device.")
}

// outcome is what a condition can give for a repeated device_seen. Both are
// possible when it depends on the device.
type outcome struct{ yes, no bool }

func (o outcome) not() outcome          { return outcome{yes: o.no, no: o.yes} }
func (o outcome) and(p outcome) outcome { return outcome{yes: o.yes && p.yes, no: o.no || p.no} }
func (o outcome) or(p outcome) outcome  { return outcome{yes: o.yes || p.yes, no: o.no && p.no} }

// onRepeat returns the outcome of p, a condition on the field path.
func onRepeat(path string, p pred) outcome {
	if variesOnRepeat(path) {
		return outcome{yes: true, no: true}
	}
	m := p(&repeat, &env{})
	return outcome{yes: m, no: !m}
}

// repeatWarnings warns when an alert or escalate rule matches repeated
// device_seen events: it fires, or counts, every few minutes for as long as
// a device is in use, not once. For an allow rule that makes no difference.
func repeatWarnings(rules []*compiled) []string {
	var out []string
	for _, c := range rules {
		if c.rule.Verdict == Allow || !c.repeats {
			continue
		}
		verb := "matches"
		if c.rate != nil {
			verb = "counts"
		}
		out = append(out, fmt.Sprintf("%s (%s) %s the device_seen events that repeat about every 5 minutes while a known device keeps sending: "+
			"fields.new_device: true, another fields.source or another event leaves them out", c.rule.Where(), c.rule.Verdict, verb))
	}
	return out
}
