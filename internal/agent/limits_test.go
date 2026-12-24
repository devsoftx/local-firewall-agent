package agent

import (
	"bytes"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
)

// TestPromptStatesLimits: the prompt asks for lengths, and an answer at
// them passes the validator with room to spare (D-137).
func TestPromptStatesLimits(t *testing.T) {
	for _, c := range []struct {
		re    string
		limit int
	}{
		{`for the owner, at most (\d+) characters`, maxSummary},
		{`evidence: at most (\d+) short`, maxEvidence},
		{`tool result and at most (\d+) characters`, maxEvidenceLen},
		{`should do, at most (\d+) characters`, maxAction},
	} {
		m := regexp.MustCompile(c.re).FindStringSubmatch(systemPrompt)
		if m == nil {
			t.Errorf("the prompt does not say %q", c.re)
			continue
		}
		if n, _ := strconv.Atoi(m[1]); n*5/4 > c.limit {
			t.Errorf("%q asks for %d; the validator allows only %d", c.re, n, c.limit)
		}
	}
}

// TestRejectedAnswerIsLogged: the log and the retry say why an answer was
// rejected, and the log never carries the model's text (invariant I6).
func TestRejectedAnswerIsLogged(t *testing.T) {
	long := answer(verdict(Malicious, "high", "MODELTEXT"+strings.Repeat("x", maxEvidenceLen)))
	unknown := answer(verdict(Malicious, "high", "MODELTEXT"))
	unknown.Stop = StopOther
	for name, c := range map[string]struct {
		first Response
		why   string
		retry bool // the retry tells the model
	}{
		"too long":     {long, "an evidence item is empty or longer than 300 characters", true},
		"unknown stop": {unknown, "it stopped for an unknown reason", false},
	} {
		t.Run(name, func(t *testing.T) {
			var log bytes.Buffer // read only after stop
			h := newHarness(t, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(&log, nil)) })
			h.prov.script = sequence(c.first, answer(verdict(Malicious, "high")))
			h.start()
			h.offer(esc(telnet(t0), "R-0101", alert.High))
			h.stop()
			out := log.String()
			if strings.Count(out, "Tier 2 answer rejected") != 1 || !strings.Contains(out, c.why) || strings.Contains(out, "MODELTEXT") {
				t.Errorf("log %s", out)
			}
			reqs := h.prov.requests()
			if len(reqs) != 2 {
				t.Fatalf("%d calls", len(reqs))
			}
			last := reqs[1].Messages[len(reqs[1].Messages)-1].Text
			if strings.Contains(last, c.why) != c.retry {
				t.Errorf("retry says %q", last)
			}
		})
	}
}
