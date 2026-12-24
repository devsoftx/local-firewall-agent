package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
)

// Agent verdicts (SPEC section 10).
const (
	Benign     = "benign"
	Suspicious = "suspicious"
	Malicious  = "malicious"
)

// Output is the agent's answer, in the output schema of SPEC section 10.
type Output struct {
	Verdict           string   `json:"verdict"`
	Severity          string   `json:"severity"`
	Confidence        float64  `json:"confidence"`
	Summary           string   `json:"summary"`
	Evidence          []string `json:"evidence"`
	RecommendedAction string   `json:"recommended_action"`
	// SuggestedRule is a Tier 1 rule in YAML, or null. It is stored as a
	// proposal only (invariant I7).
	SuggestedRule *string `json:"suggested_rule"`
}

// Bounds on an answer. Longer fields make the answer invalid. The system
// prompt asks for less (rule 7), since a model counts characters roughly.
const (
	maxOutputBytes = 32 << 10
	maxSummary     = 600
	maxEvidence    = 12
	maxEvidenceLen = 300
	maxAction      = 400
	maxRuleText    = 4 << 10
)

// OutputSchema is the JSON schema of Output, sent to the provider for
// structured output (strict: every object closed, every field required).
func OutputSchema() map[string]any {
	str := map[string]any{"type": "string"}
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"verdict":            map[string]any{"type": "string", "enum": []string{Benign, Suspicious, Malicious}},
			"severity":           map[string]any{"type": "string", "enum": severityNames()},
			"confidence":         map[string]any{"type": "number", "description": "from 0 to 1"},
			"summary":            map[string]any{"type": "string", "description": "one or two sentences for the alert"},
			"evidence":           map[string]any{"type": "array", "items": str, "description": "short factual statements, each tied to an input or a tool result"},
			"recommended_action": map[string]any{"type": "string", "description": "what the owner should do"},
			"suggested_rule":     map[string]any{"anyOf": []any{str, map[string]any{"type": "null"}}, "description": "null, or one Tier 1 rule in YAML that alerts or escalates"},
		},
		"required":             []string{"verdict", "severity", "confidence", "summary", "evidence", "recommended_action", "suggested_rule"},
		"additionalProperties": false,
	}
}

func severityNames() []string {
	out := make([]string, len(alert.Severities))
	for i, s := range alert.Severities {
		out[i] = string(s)
	}
	return out
}

// ParseOutput reads a final answer. It returns the reason it is invalid,
// in fixed words (never the model's text), or "" when it is valid.
func ParseOutput(text string) (Output, string) {
	var out Output
	if len(text) > maxOutputBytes {
		return out, "the answer is too long"
	}
	text = strings.TrimSpace(text)
	// Tolerate a fenced block around the object; nothing else.
	if t, ok := strings.CutPrefix(text, "```json"); ok {
		text = t
	} else if t, ok := strings.CutPrefix(text, "```"); ok {
		text = t
	}
	text = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(text), "```"))
	if !strings.HasPrefix(text, "{") {
		return out, "the answer is not a JSON object"
	}
	// Every field is required, null included: a pointer cannot tell an
	// absent field from a null one, so presence is read first.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &fields); err != nil {
		return out, "the answer does not follow the output schema"
	}
	for _, k := range []string{"verdict", "severity", "confidence", "summary", "evidence", "recommended_action", "suggested_rule"} {
		if _, ok := fields[k]; !ok {
			return out, "the answer lacks a required field"
		}
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(text)))
	dec.DisallowUnknownFields()
	var raw struct {
		Verdict           string          `json:"verdict"`
		Severity          string          `json:"severity"`
		Confidence        float64         `json:"confidence"`
		Summary           string          `json:"summary"`
		Evidence          []string        `json:"evidence"`
		RecommendedAction string          `json:"recommended_action"`
		SuggestedRule     json.RawMessage `json:"suggested_rule"`
	}
	if err := dec.Decode(&raw); err != nil {
		return out, "the answer does not follow the output schema"
	}
	if _, err := dec.Token(); err != io.EOF {
		return out, "the answer has text after the JSON object"
	}
	if raw.Evidence == nil {
		return out, "evidence is not a list"
	}
	out = Output{Verdict: raw.Verdict, Severity: raw.Severity, Confidence: raw.Confidence, Summary: raw.Summary,
		Evidence: raw.Evidence, RecommendedAction: raw.RecommendedAction}
	switch r := bytes.TrimSpace(raw.SuggestedRule); {
	case string(r) == "null":
	case len(r) > 0 && r[0] == '"':
		var s string
		if err := json.Unmarshal(r, &s); err != nil {
			return out, "suggested_rule is not a string or null"
		}
		if strings.TrimSpace(s) != "" {
			out.SuggestedRule = &s
		}
	default:
		return out, "suggested_rule is not a string or null"
	}
	switch {
	case !slices.Contains([]string{Benign, Suspicious, Malicious}, out.Verdict):
		return out, "verdict is not benign, suspicious or malicious"
	case alert.Severity(out.Severity).Rank() == 0:
		return out, "severity is not info, low, medium, high or critical"
	case math.IsNaN(out.Confidence) || out.Confidence < 0 || out.Confidence > 1:
		return out, "confidence is not between 0 and 1"
	case strings.TrimSpace(out.Summary) == "" || utf8.RuneCountInString(out.Summary) > maxSummary:
		return out, fmt.Sprintf("summary is empty or longer than %d characters", maxSummary)
	case len(out.Evidence) > maxEvidence:
		return out, fmt.Sprintf("evidence has more than %d items", maxEvidence)
	case utf8.RuneCountInString(out.RecommendedAction) > maxAction:
		return out, fmt.Sprintf("recommended_action is longer than %d characters", maxAction)
	case out.SuggestedRule != nil && len(*out.SuggestedRule) > maxRuleText:
		return out, fmt.Sprintf("suggested_rule is longer than %d bytes", maxRuleText)
	}
	for _, e := range out.Evidence {
		if strings.TrimSpace(e) == "" || utf8.RuneCountInString(e) > maxEvidenceLen {
			return out, fmt.Sprintf("an evidence item is empty or longer than %d characters", maxEvidenceLen)
		}
	}
	return out, ""
}

// negativeOnly are phrasings of an absence of findings. Evidence made of
// them alone does not support a benign verdict (SPEC section 10).
var negativeOnly = []string{
	"not found", "no result", "no match", "not listed", "no report", "no record", "no data", "no information",
	"not in any", "not present", "not known", "unknown", "no known", "absent", "no hit", "nothing found", "not flagged",
	"no indicator", "no evidence", "no abuse", "zero report", "0 report", "not malicious", "unavailable", "invalid",
	"could not", "couldn't", "no entries",
}

// positiveEvidence reports whether evidence holds at least one statement
// that is not merely the absence of a finding.
func positiveEvidence(evidence []string) bool {
	for _, e := range evidence {
		low := strings.ToLower(e)
		if utf8.RuneCountInString(strings.TrimSpace(e)) < 12 {
			continue
		}
		neg := false
		for _, n := range negativeOnly {
			if strings.Contains(low, n) {
				neg = true
				break
			}
		}
		if !neg {
			return true
		}
	}
	return false
}

// Guard applies the guardrails of SPEC section 10 to a valid answer for an
// event whose rule has severity floor. It never lowers severity below the
// rule's (invariant I2), and turns a benign verdict without positive
// evidence into suspicious at the rule's severity. It returns what it
// changed, in fixed words.
func Guard(out Output, floor alert.Severity) (Output, []string) {
	var changed []string
	if out.Verdict == Benign && !positiveEvidence(out.Evidence) {
		out.Verdict = Suspicious
		out.Severity = string(floor)
		changed = append(changed, "benign without positive evidence became suspicious")
	}
	if alert.Severity(out.Severity).Rank() < floor.Rank() {
		out.Severity = string(floor)
		changed = append(changed, "severity raised to the rule's")
	}
	return out, changed
}
