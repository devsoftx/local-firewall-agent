package rules

import (
	"strings"
	"testing"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// TestTrafficFields: rules match what a flow carries and the kind guessed
// for it (SPEC sections 6 and 8, M11); allow rules on the kind or the media
// type get a warning.
func TestTrafficFields(t *testing.T) {
	end := withName(egress("e1", event.FlowEnd, "02:00:00:00:00:0e", &event.DeviceSnapshot{Class: "media", ClassSource: "auto"}, "198.51.100.9", 443), "www.example.com")
	f := end.Fields.(*event.FlowEndFields)
	f.App, f.ContentType, f.Kind, f.KindFrom = event.AppWebSocket, "text/event-stream", event.KindTextStream, event.KindFromContentType
	bare := withName(egress("e2", event.FlowEnd, "02:00:00:00:00:0e", &event.DeviceSnapshot{Class: "media", ClassSource: "auto"}, "198.51.100.9", 443), "www.example.com")
	for when, want := range map[string]bool{
		"{ event: flow_end, fields.app: websocket }":                     true,
		"{ event: flow_end, fields.app: { in: [quic, stun] } }":          false,
		"{ event: flow_end, fields.content_type: text/event-stream }":    true,
		"{ event: flow_end, fields.content_type: Text/Event-Stream }":    true,
		"{ event: flow_end, fields.kind: text_stream }":                  true,
		"{ event: flow_end, fields.kind: { in: [video, audio, call] } }": false,
		"{ event: flow_end, fields.kind_from: content_type }":            true,
	} {
		rs := compileSrc(t, rule("R-T", 210, when))
		if got := evalWith(t, rs, end).RuleID == "R-T"; got != want {
			t.Errorf("%s: matched %v, want %v", when, got, want)
		}
		if evalWith(t, rs, bare).RuleID == "R-T" {
			t.Errorf("%s matched an event without them", when)
		}
	}
	for when, msg := range map[string]string{
		"{ event: flow_end, fields.app: https }":     "is not one of tls, http",
		"{ event: flow_end, fields.kind: stream }":   "is not one of video, audio",
		"{ event: flow_start, fields.kind: video }":  "flow_start events do not carry this field",
		"{ event: flow_end, fields.kind_from: dpi }": "is not one of content_type, name, shape",
	} {
		if _, err := Compile(parse(t, rule("R-T", 210, when))); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%s: %v, want %q", when, err, msg)
		}
	}
	allow := func(when string) string {
		return "- id: R-A\n  name: a\n  priority: 150\n  when: " + when + "\n  verdict: allow\n"
	}
	for when, warns := range map[string]bool{
		"{ event: flow_end, fields.kind: video }":             true,
		"{ event: flow_end, fields.kind_from: name }":         true,
		"{ event: flow_end, fields.content_type: video/mp4 }": true,
		"{ event: flow_end, fields.app: quic }":               false,
	} {
		w := compileSrc(t, allow(when)).Warnings()
		if got := len(w) == 1 && strings.Contains(w[0], "writes or shapes itself"); got != warns {
			t.Errorf("%s: warnings %q", when, w)
		}
	}
}
