package rules

import (
	"strings"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// TestConnectionFields: rules match the network of the other side and what
// a connection showed in clear (SPEC sections 6 and 8, M10).
func TestConnectionFields(t *testing.T) {
	end := withName(egress("e1", event.FlowEnd, "02:00:00:00:00:0a", &event.DeviceSnapshot{Class: "iot", ClassSource: "auto"}, "198.51.100.9", 443), "www.example.com")
	f := end.Fields.(*event.FlowEndFields)
	f.TLSVersion, f.UserAgent = event.TLS10, "Example-Camera/1.0"
	f.Certificate = &event.Certificate{Subject: "Major Example Strike", Issuer: "Major Example Strike", Names: []string{"a.example", "b.example"},
		NotBefore: t0, NotAfter: t0.Add(time.Hour), SelfSigned: true}
	end.Remote = &event.Remote{ASN: 64497, Owner: "Example Cloud, Inc.", Country: "US"}
	bare := withName(egress("e2", event.FlowEnd, "02:00:00:00:00:0a", &event.DeviceSnapshot{Class: "iot", ClassSource: "auto"}, "198.51.100.9", 443), "www.example.com")
	for when, want := range map[string]bool{
		"{ remote.country: US }":                                                        true,
		"{ remote.country: us }":                                                        true,
		"{ remote.country: { in: [nl, Us] } }":                                          true,
		"{ not: { remote.country: { in: [NL, DE] } } }":                                 true,
		"{ remote.asn: 64497 }":                                                         true,
		"{ remote.asn: { gt: 64496 } }":                                                 true,
		"{ remote.owner: \"Example Cloud, Inc.\" }":                                     true,
		"{ event: flow_end, fields.tls_version: { in: [ssl3, tls1.0, tls1.1] } }":       true,
		"{ event: flow_end, fields.tls_version: tls1.3 }":                               false,
		"{ event: flow_end, fields.certificate.self_signed: true }":                     true,
		"{ event: flow_end, fields.certificate.names: b.example }":                      true,
		"{ event: flow_end, fields.certificate.names: B.Example. }":                     true,
		"{ event: flow_end, fields.certificate.names: { in: [x.example, A.EXAMPLE] } }": true,
		"{ event: flow_end, fields.certificate.issuer: \"Major Example Strike\" }":      true,
		"{ event: flow_end, fields.user_agent: Example-Camera/1.0 }":                    true,
	} {
		rs := compileSrc(t, rule("R-C", 210, when))
		if got := evalWith(t, rs, end).RuleID == "R-C"; got != want {
			t.Errorf("%s: matched %v, want %v", when, got, want)
		}
		// An event without them matches only a negation.
		if got, neg := evalWith(t, rs, bare).RuleID == "R-C", strings.HasPrefix(when, "{ not:"); got != neg {
			t.Errorf("%s on an event without them: matched %v", when, got)
		}
	}
	for when, msg := range map[string]string{
		"{ remote.country: Netherlands }":                   "not a two-letter country code",
		"{ remote.country: \"N1\" }":                        "not a two-letter country code",
		"{ event: flow_end, fields.tls_version: \"1.2\" }":  "is not one of ssl3, tls1.0",
		"{ event: flow_start, fields.tls_version: tls1.2 }": "flow_start events do not carry this field",
		"{ event: tls_hello, fields.user_agent: x }":        "tls_hello events do not carry this field",
		"{ remote.asn: AS64496 }":                           "not a whole number",
	} {
		if _, err := Compile(parse(t, rule("R-C", 210, when))); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%s: %v, want %q", when, err, msg)
		}
	}
	// An allow rule that trusts what the other side wrote gets a warning;
	// one that trusts the network does not.
	allow := func(when string) string {
		return "- id: R-A\n  name: a\n  priority: 150\n  when: " + when + "\n  verdict: allow\n"
	}
	for when, warns := range map[string]bool{
		"{ event: flow_end, fields.certificate.issuer: Example }":  true,
		"{ event: flow_end, fields.certificate.names: a.example }": true,
		"{ event: flow_end, fields.user_agent: Example }":          true,
		"{ remote.asn: 64497 }":                                    false,
		"{ event: flow_end, fields.tls_version: tls1.3 }":          false,
	} {
		w := compileSrc(t, allow(when)).Warnings()
		if got := len(w) == 1 && strings.Contains(w[0], "which the sender writes or shapes itself"); got != warns {
			t.Errorf("%s: warnings %q", when, w)
		}
	}
}
