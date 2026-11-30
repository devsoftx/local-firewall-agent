package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
)

const validAnswer = `{"verdict":"malicious","severity":"high","confidence":0.9,"summary":"Bad.","evidence":["One."],"recommended_action":"Act.","suggested_rule":null}`

func TestParseOutput(t *testing.T) {
	ok := []string{
		validAnswer,
		"```json\n" + validAnswer + "\n```",
		strings.Replace(validAnswer, `"suggested_rule":null`, `"suggested_rule":""`, 1),
		strings.Replace(validAnswer, `"evidence":["One."]`, `"evidence":[]`, 1),
	}
	for _, s := range ok {
		if _, reason := ParseOutput(s); reason != "" {
			t.Errorf("ParseOutput(%q): %s", s, reason)
		}
	}
	out, _ := ParseOutput(strings.Replace(validAnswer, `"suggested_rule":null`, `"suggested_rule":"id: R-1"`, 1))
	if out.SuggestedRule == nil || *out.SuggestedRule != "id: R-1" {
		t.Errorf("suggested rule %v", out.SuggestedRule)
	}
	bad := map[string]string{
		"prose":           "It is malicious.",
		"text after":      validAnswer + " Hope this helps!",
		"text before":     "Sure: " + validAnswer,
		"two objects":     validAnswer + validAnswer,
		"missing field":   strings.Replace(validAnswer, `,"suggested_rule":null`, "", 1),
		"unknown field":   strings.Replace(validAnswer, `{`, `{"allow":true,`, 1),
		"bad verdict":     strings.Replace(validAnswer, `"malicious"`, `"allow"`, 1),
		"bad severity":    strings.Replace(validAnswer, `"high"`, `"urgent"`, 1),
		"confidence > 1":  strings.Replace(validAnswer, `0.9`, `1.5`, 1),
		"confidence < 0":  strings.Replace(validAnswer, `0.9`, `-0.1`, 1),
		"empty summary":   strings.Replace(validAnswer, `"Bad."`, `"  "`, 1),
		"long summary":    strings.Replace(validAnswer, `"Bad."`, `"`+strings.Repeat("x", maxSummary+1)+`"`, 1),
		"evidence string": strings.Replace(validAnswer, `["One."]`, `"One."`, 1),
		"evidence null":   strings.Replace(validAnswer, `["One."]`, `null`, 1),
		"empty evidence":  strings.Replace(validAnswer, `["One."]`, `[""]`, 1),
		"many evidence":   strings.Replace(validAnswer, `["One."]`, `[`+strings.Repeat(`"x",`, maxEvidence)+`"x"]`, 1),
		"rule object":     strings.Replace(validAnswer, `"suggested_rule":null`, `"suggested_rule":{"id":"R-1"}`, 1),
		"huge":            strings.Repeat(" ", maxOutputBytes+1) + validAnswer,
		"array":           "[" + validAnswer + "]",
	}
	for name, s := range bad {
		if _, reason := ParseOutput(s); reason == "" {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(reason, "Hope") || strings.Contains(reason, "allow") {
			t.Errorf("%s: the reason quotes the answer: %q", name, reason)
		}
	}
}

func TestGuard(t *testing.T) {
	out, changed := Guard(Output{Verdict: Malicious, Severity: "low", Evidence: []string{}}, alert.High)
	if out.Severity != "high" || len(changed) != 1 {
		t.Errorf("raise: %+v %v", out, changed)
	}
	out, changed = Guard(Output{Verdict: Malicious, Severity: "critical"}, alert.High)
	if out.Severity != "critical" || len(changed) != 0 {
		t.Errorf("keep higher: %+v %v", out, changed)
	}
	for _, ev := range [][]string{
		{},
		{"Not found in any database."},
		{"AbuseIPDB has no reports for 203.0.113.9.", "ThreatFox: no result."},
		{"ok"},
	} {
		out, changed = Guard(Output{Verdict: Benign, Severity: "info", Evidence: ev}, alert.Medium)
		if out.Verdict != Suspicious || out.Severity != "medium" || len(changed) == 0 {
			t.Errorf("benign on %q: %+v", ev, out)
		}
	}
	out, _ = Guard(Output{Verdict: Benign, Severity: "info", Evidence: []string{"The SNI is the vendor's documented update server."}}, alert.Medium)
	if out.Verdict != Benign || out.Severity != "medium" {
		t.Errorf("benign with positive evidence: %+v", out)
	}
}

func TestOutputSchemaIsStrict(t *testing.T) {
	b, err := json.Marshal(OutputSchema())
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Properties           map[string]any `json:"properties"`
		Required             []string       `json:"required"`
		AdditionalProperties bool           `json:"additionalProperties"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Required) != len(s.Properties) || s.AdditionalProperties {
		t.Errorf("schema %s", b)
	}
	for _, spec := range ToolSpecs() {
		req, _ := spec.Schema["required"].([]string)
		props, _ := spec.Schema["properties"].(map[string]any)
		if len(req) != len(props) || spec.Schema["additionalProperties"] != false || spec.Description == "" {
			t.Errorf("tool %s schema %v", spec.Name, spec.Schema)
		}
	}
}
