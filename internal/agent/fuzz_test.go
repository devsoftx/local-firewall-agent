package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
)

// FuzzParseOutput: any answer parses without panicking, and an accepted
// one is within the schema's bounds.
func FuzzParseOutput(f *testing.F) {
	f.Add(validAnswer)
	f.Add("```json\n" + validAnswer + "\n```")
	f.Add(`{"verdict":"benign","severity":"info","confidence":0,"summary":"x","evidence":[],"recommended_action":"","suggested_rule":"id: R-1\nverdict: allow"}`)
	f.Add(`{"verdict":null}`)
	f.Fuzz(func(t *testing.T, s string) {
		out, reason := ParseOutput(s)
		if reason != "" {
			return
		}
		if alert.Severity(out.Severity).Rank() == 0 || out.Confidence < 0 || out.Confidence > 1 ||
			utf8.RuneCountInString(out.Summary) > maxSummary || len(out.Evidence) > maxEvidence {
			t.Errorf("accepted out of bounds: %+v", out)
		}
		switch out.Verdict {
		case Benign, Suspicious, Malicious:
		default:
			t.Errorf("accepted verdict %q", out.Verdict)
		}
		g, _ := Guard(out, alert.High)
		if alert.Severity(g.Severity).Rank() < alert.High.Rank() {
			t.Errorf("Guard lowered severity: %+v", g)
		}
	})
}

// FuzzPseudonymText: whatever surrounds them, the internal identifiers in
// a text never survive Text, and Restore never panics.
func FuzzPseudonymText(f *testing.F) {
	for _, s := range []string{"", "x", "device-1", "host-2.", ":", "[", "%eth0", "1.2.3", "02:00", "in-addr.arpa", "\u00e9", "a.lan"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ps := NewPseudonyms(testInternal, testLocalDomains)
		ps.AddName("kitchen-cam")
		text := s + " 192.168.1.40 " + s + " 02:00:00:00:00:01 " + s + " printer.lan " + s + " kitchen-cam " + s + " 2001:db8:1::40 "
		out := ps.Text(text)
		low := strings.ToLower(out)
		for _, sec := range []string{"192.168.1.40", "02:00:00:00:00:01", "printer.lan", "kitchen-cam", "2001:db8:1::40"} {
			// The fuzzed text may itself spell a secret; count only ours.
			if strings.Count(low, sec) > strings.Count(strings.ToLower(s), sec)*5 {
				t.Errorf("%q survived in %q", sec, out)
			}
		}
		_ = ps.Restore(out)
	})
}

// FuzzScrub: any JSON value scrubs without panicking, and the result
// encodes.
func FuzzScrub(f *testing.F) {
	f.Add(`{"device_mac":"02:00:00:00:00:01","fields":{"qname":"printer.lan","answers":[{"data":"192.168.1.1"}]}}`)
	f.Add(`{"services":["a._b._tcp.local", 1, null], "txt": "x", "data": {"data": []}}`)
	f.Add(`[[[["hostname"]]]]`)
	f.Fuzz(func(t *testing.T, s string) {
		var v any
		if json.Unmarshal([]byte(s), &v) != nil {
			return
		}
		ps := NewPseudonyms(testInternal, testLocalDomains)
		ps.Register(v)
		if _, err := json.Marshal(ps.Scrub(v)); err != nil {
			t.Errorf("scrubbed value does not encode: %v", err)
		}
	})
}
