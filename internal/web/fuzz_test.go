package web

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/rules"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// FuzzAllowRule: the allow rule a false positive drafts holds the alert's
// event type, device and destination as quoted YAML values (and there is
// no draft without a destination). Whatever they are (the
// destination comes from the network), the draft is one rule, an allow
// rule, whose matchers are exactly those values: no extra key, no second
// document (invariant I6).
func FuzzAllowRule(f *testing.F) {
	f.Add("c2.example", "02:00:00:00:00:01", "flow_start")
	f.Add("x\"\nverdict: alert\n---\nid: R-9", "\x00\\", "dns_query")
	f.Add("203.0.113.9", "", "tls_hello")
	f.Add("a b\x85c: d #e", "{x}", "flow_end")
	s := &Server{}
	f.Fuzz(func(t *testing.T, dest, mac, typ string) {
		ev := event.Event{Type: event.Type(typ)}
		a := alertView{AlertRow: store.AlertRow{ID: "A1", RuleID: "R-0100", DeviceMAC: mac, Destination: dest}, Event: &ev}
		body, ok := s.allowRuleFor("R-1000", a)
		if !ok {
			if strings.ToValidUTF8(dest, "\uFFFD") != "" {
				t.Fatalf("no draft for destination %q", dest)
			}
			return
		}
		r, err := rules.ParseRule("draft", []byte(body))
		if err != nil {
			// A value the rule language refuses (a field's type, a bad
			// MAC) is fine: the owner sees the error. Structure is not.
			if strings.Contains(err.Error(), "more than one YAML document") || strings.Contains(err.Error(), "unknown key") {
				t.Fatalf("draft %q: %v", body, err)
			}
			return
		}
		if r.ID != "R-1000" || r.Verdict != rules.Allow || r.Priority != 150 {
			t.Fatalf("draft %q parsed as %+v", body, r)
		}
		// The matchers are exactly the device and the destination, with
		// the values given.
		w := r.When
		if w == nil || w.Kind != yaml.MappingNode {
			t.Fatalf("draft %q: when %+v", body, w)
		}
		for i := 0; i+1 < len(w.Content); i += 2 {
			k, v := w.Content[i].Value, w.Content[i+1]
			want := strings.ToValidUTF8(dest, "\uFFFD")
			switch k {
			case "device_mac":
				want = strings.ToValidUTF8(mac, "\uFFFD")
			case "dst_ip", "fields.qname", "fields.sni", "fields.dst_name":
			case "event":
				want = strings.ToValidUTF8(typ, "\uFFFD")
			default:
				t.Fatalf("draft %q: matcher %q", body, k)
			}
			if v.Kind != yaml.ScalarNode || v.Value != want {
				t.Fatalf("draft %q: %s = %q, want %q", body, k, v.Value, want)
			}
		}
	})
}
