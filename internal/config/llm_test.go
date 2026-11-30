package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestNoLLMSection(t *testing.T) {
	cfg, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LLM.Enabled() {
		t.Error("Tier 2 is on without an llm section")
	}
}

func TestLLMDefaults(t *testing.T) {
	cfg, err := Parse([]byte("llm: {provider: anthropic, model: claude-opus-5-5}\n"))
	if err != nil {
		t.Fatal(err)
	}
	l := cfg.LLM
	if !l.Enabled() || l.Hosts[0] != "api.anthropic.com" || len(l.Hosts) != 1 || l.Secret != "ANTHROPIC_API_KEY" || !l.UseRefusalFallback() {
		t.Errorf("llm %+v", l)
	}
	want := DefaultLLM
	want.Provider, want.Model, want.Hosts, want.Secret, want.RefusalFallback = l.Provider, l.Model, l.Hosts, l.Secret, l.RefusalFallback
	if !equalLLM(l, want) {
		t.Errorf("llm %+v, want the defaults %+v", l, want)
	}
	cfg, err = Parse([]byte("llm: {provider: anthropic, model: claude-opus-5-5, refusal_fallback: false}\n"))
	if err != nil || cfg.LLM.UseRefusalFallback() {
		t.Errorf("refusal_fallback: false gave %v, %v", cfg.LLM.UseRefusalFallback(), err)
	}
}

func equalLLM(a, b LLM) bool {
	return a.Provider == b.Provider && a.Model == b.Model && strings.Join(a.Hosts, ",") == strings.Join(b.Hosts, ",") &&
		a.Secret == b.Secret && a.MaxTokens == b.MaxTokens && a.Effort == b.Effort && a.UseRefusalFallback() == b.UseRefusalFallback() &&
		a.JobTimeout == b.JobTimeout && a.MaxToolRounds == b.MaxToolRounds && a.Workers == b.Workers && a.Queue == b.Queue &&
		a.GroupWindow == b.GroupWindow && a.CacheTTL == b.CacheTTL && a.ContextEvents == b.ContextEvents && a.Budget == b.Budget &&
		a.MaxResponseBytes == b.MaxResponseBytes
}

func TestExampleLLMMatchesDefaults(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "deploy", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	l := cfg.LLM
	if l.Provider != "anthropic" || l.Model != "claude-opus-5-5" {
		t.Errorf("example llm %+v", l)
	}
	want := DefaultLLM
	want.Provider, want.Model, want.Hosts, want.Secret = l.Provider, l.Model, []string{"api.anthropic.com"}, "ANTHROPIC_API_KEY"
	if !equalLLM(l, want) {
		t.Errorf("example llm %+v should show the defaults %+v", l, want)
	}
}

func TestInvalidLLM(t *testing.T) {
	cases := map[string]string{
		"llm: {provider: openai, model: x}":                                      "llm.provider",
		"llm: {provider: anthropic}":                                             "llm.model",
		"llm: {provider: anthropic, model: 'claude opus'}":                       "llm.model",
		"llm: {model: claude-opus-5-5}":                                          "llm.provider",
		"llm: {provider: anthropic, model: m, hosts: [localhost]}":               "llm.hosts[0]",
		"llm: {provider: anthropic, model: m, hosts: [a.b, c.d, e.f, g.h, i.j]}": "llm.hosts",
		"llm: {provider: anthropic, model: m, secret: lower}":                    "llm.secret",
		"llm: {provider: anthropic, model: m, effort: extreme}":                  "llm.effort",
		"llm: {provider: anthropic, model: m, max_tokens: 10}":                   "llm.max_tokens",
		"llm: {provider: anthropic, model: m, job_timeout: 1s}":                  "llm.job_timeout",
		"llm: {provider: anthropic, model: m, max_tool_rounds: 50}":              "llm.max_tool_rounds",
		"llm: {provider: anthropic, model: m, workers: 99}":                      "llm.workers",
		"llm: {provider: anthropic, model: m, queue: 100000000}":                 "llm.queue",
		"llm: {provider: anthropic, model: m, group_window: 10s}":                "llm.group_window",
		"llm: {provider: anthropic, model: m, cache_ttl: 48h}":                   "llm.cache_ttl",
		"llm: {provider: anthropic, model: m, context_events: 500}":              "llm.context_events",
		"llm: {provider: anthropic, model: m, budget: {calls_per_day: 1000000}}": "llm.budget.calls_per_day",
		"llm: {provider: anthropic, model: m, budget: {tokens_per_day: 5}}":      "llm.budget.tokens_per_day",
		"llm: {provider: anthropic, model: m, max_response_bytes: 1KB}":          "llm.max_response_bytes",
		"llm: {provider: anthropic, model: m, temperature: 0.2}":                 "temperature",
	}
	for in, key := range cases {
		_, err := Parse([]byte(in + "\n"))
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s: error %v, want one naming %s", in, err, key)
		}
	}
}
