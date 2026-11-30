package config

import (
	"fmt"
	"regexp"
	"slices"
	"time"
)

// LLM configures Tier 2, the LLM agent (SPEC sections 10 and 14). Without
// a provider Tier 2 is off, and every escalation alerts at its rule's
// severity (invariant I3). The model is never defaulted: SPEC A4 has it
// set in config, never hardcoded.
type LLM struct {
	// Provider names the adapter: "anthropic", or empty for no Tier 2.
	Provider string `yaml:"provider"`
	// Model is the provider's model ID. Required with a provider.
	Model string `yaml:"model"`
	// Hosts the adapter may reach; they join the dialer's allowlist
	// (invariant I4). Default: the provider's API host.
	Hosts []string `yaml:"hosts"`
	// Secret is the environment variable (from /etc/lfa/secrets.env) that
	// holds the API key. Default: the provider's usual name.
	Secret string `yaml:"secret"`
	// MaxTokens bounds each response.
	MaxTokens int `yaml:"max_tokens"`
	// Effort is the provider's effort level: low, medium, high, xhigh, max.
	Effort string `yaml:"effort"`
	// RefusalFallback lets the provider answer a request its safety
	// classifiers decline with another of its models, inside the same call.
	// Absent means on.
	RefusalFallback *bool `yaml:"refusal_fallback"`
	// JobTimeout is the hard limit on one job: every call and tool round.
	JobTimeout time.Duration `yaml:"job_timeout"`
	// MaxToolRounds bounds the tool rounds of a job (SPEC section 10).
	MaxToolRounds int `yaml:"max_tool_rounds"`
	// Workers is how many jobs run at once.
	Workers int `yaml:"workers"`
	// Queue bounds both the escalations waiting for the agent and the jobs
	// waiting for a worker. A full queue sends an escalation to the
	// fallback path (invariants I3, I8).
	Queue int `yaml:"queue"`
	// GroupWindow is the grouping window, in event time (SPEC section 10).
	GroupWindow time.Duration `yaml:"group_window"`
	// CacheTTL is how long a verdict is reused for an identical group.
	CacheTTL time.Duration `yaml:"cache_ttl"`
	// ContextEvents is N in "up to N recent related events".
	ContextEvents int `yaml:"context_events"`
	// Budget holds the daily ceilings; over them, jobs take the fallback.
	Budget LLMBudget `yaml:"budget"`
	// MaxResponseBytes caps each response body.
	MaxResponseBytes ByteSize `yaml:"max_response_bytes"`
}

// LLMBudget is the daily call and token ceiling (UTC days).
type LLMBudget struct {
	CallsPerDay  int   `yaml:"calls_per_day"`
	TokensPerDay int64 `yaml:"tokens_per_day"` // input plus output
}

// LLM providers LFA has adapters for, with their default host and secret.
var llmProviders = map[string]struct{ host, secret string }{
	"anthropic": {host: "api.anthropic.com", secret: "ANTHROPIC_API_KEY"},
}

// LLMEfforts are the effort levels.
var LLMEfforts = []string{"low", "medium", "high", "xhigh", "max"}

// DefaultLLM holds the defaults for an LLM section that names a provider.
var DefaultLLM = LLM{
	MaxTokens: 16000, Effort: "medium", JobTimeout: 2 * time.Minute, MaxToolRounds: 4, Workers: 2, Queue: 256,
	GroupWindow: 5 * time.Minute, CacheTTL: time.Hour, ContextEvents: 10,
	Budget:           LLMBudget{CallsPerDay: 300, TokensPerDay: 1_000_000},
	MaxResponseBytes: 4e6,
}

// Enabled reports whether Tier 2 is configured.
func (l LLM) Enabled() bool { return l.Provider != "" }

// UseRefusalFallback reports whether refusal fallbacks are on.
func (l LLM) UseRefusalFallback() bool { return l.RefusalFallback == nil || *l.RefusalFallback }

var modelID = regexp.MustCompile(`^[a-z0-9][a-z0-9._:@-]{0,99}$`)

func (l *LLM) applyDefaults() {
	if p, ok := llmProviders[l.Provider]; ok {
		if len(l.Hosts) == 0 {
			l.Hosts = []string{p.host}
		}
		if l.Secret == "" {
			l.Secret = p.secret
		}
	}
	if l.Effort == "" {
		l.Effort = DefaultLLM.Effort
	}
	setDefault(&l.MaxTokens, DefaultLLM.MaxTokens)
	setDefault(&l.JobTimeout, DefaultLLM.JobTimeout)
	setDefault(&l.MaxToolRounds, DefaultLLM.MaxToolRounds)
	setDefault(&l.Workers, DefaultLLM.Workers)
	setDefault(&l.Queue, DefaultLLM.Queue)
	setDefault(&l.GroupWindow, DefaultLLM.GroupWindow)
	setDefault(&l.CacheTTL, DefaultLLM.CacheTTL)
	setDefault(&l.ContextEvents, DefaultLLM.ContextEvents)
	setDefault(&l.Budget.CallsPerDay, DefaultLLM.Budget.CallsPerDay)
	if l.Budget.TokensPerDay == 0 {
		l.Budget.TokensPerDay = DefaultLLM.Budget.TokensPerDay
	}
	if l.MaxResponseBytes == 0 {
		l.MaxResponseBytes = DefaultLLM.MaxResponseBytes
	}
}

func validateLLM(l LLM, bad func(key, format string, args ...any)) {
	if l.Provider == "" {
		if l.Model != "" || len(l.Hosts) > 0 || l.Secret != "" {
			bad("llm.provider", "missing: model, hosts and secret need a provider (anthropic)")
		}
		return
	}
	if _, ok := llmProviders[l.Provider]; !ok {
		bad("llm.provider", "%q is not a provider LFA has an adapter for (anthropic)", l.Provider)
	}
	if !modelID.MatchString(l.Model) {
		bad("llm.model", "%q is not a model ID like claude-opus-5-5; the model has no default", l.Model)
	}
	if len(l.Hosts) == 0 || len(l.Hosts) > 4 {
		bad("llm.hosts", "1 to 4 host names")
	}
	for i, h := range l.Hosts {
		if !validDomain(h) || len(h) < 3 || !containsDot(h) {
			bad(fmt.Sprintf("llm.hosts[%d]", i), "%q is not a host name like api.anthropic.com", h)
		}
	}
	if !envName.MatchString(l.Secret) {
		bad("llm.secret", "%q is not an environment variable name like ANTHROPIC_API_KEY", l.Secret)
	}
	if !slices.Contains(LLMEfforts, l.Effort) {
		bad("llm.effort", "%q is not one of low, medium, high, xhigh, max", l.Effort)
	}
	intRange := func(key string, v, lo, hi int) {
		if v < lo || v > hi {
			bad(key, "%d is out of range [%d, %d]", v, lo, hi)
		}
	}
	durRange := func(key string, v, lo, hi time.Duration) {
		if v < lo || v > hi {
			bad(key, "%s is out of range [%s, %s]", v, lo, hi)
		}
	}
	intRange("llm.max_tokens", l.MaxTokens, 1024, 128000)
	durRange("llm.job_timeout", l.JobTimeout, 10*time.Second, 15*time.Minute)
	intRange("llm.max_tool_rounds", l.MaxToolRounds, 1, 10)
	intRange("llm.workers", l.Workers, 1, 8)
	intRange("llm.queue", l.Queue, 1, 1<<16)
	durRange("llm.group_window", l.GroupWindow, time.Minute, time.Hour)
	durRange("llm.cache_ttl", l.CacheTTL, time.Minute, 24*time.Hour)
	intRange("llm.context_events", l.ContextEvents, 1, 50)
	intRange("llm.budget.calls_per_day", l.Budget.CallsPerDay, 1, 100_000)
	if t := l.Budget.TokensPerDay; t < 10_000 || t > 1_000_000_000 {
		bad("llm.budget.tokens_per_day", "%d is out of range [10000, 1000000000]", t)
	}
	if b := l.MaxResponseBytes; b < 64e3 || b > 32e6 {
		bad("llm.max_response_bytes", "%d is out of range [64KB, 32MB]", b)
	}
}

func containsDot(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			return true
		}
	}
	return false
}
