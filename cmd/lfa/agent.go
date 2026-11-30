package main

import (
	"context"
	"os"
	"strings"

	"github.com/devsoftx/local-firewall-agent/internal/agent"
	"github.com/devsoftx/local-firewall-agent/internal/agent/anthropic"
	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
	"github.com/devsoftx/local-firewall-agent/internal/rules"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// anthropicKeyHeader is the request header that carries the API key (the
// SDK sends it as a bearer token); the dialer's client drops it on a
// redirect to another host.
const anthropicKeyHeader = "Authorization"

// newAgent builds Tier 2 (SPEC section 10) when the config has an llm
// section, the run is live and the key is set. Otherwise it returns nil,
// and every escalation alerts at its rule's severity (invariant I3).
// Replay never connects out, so it never runs Tier 2.
func (p pipeline) newAgent(ctx context.Context, reg *intel.Registry, st *store.Store, inbox *alert.Inbox, internal intel.Internal,
	rollup *store.Rollup, tier1 func() *rules.Engine) (*agent.Agent, error) {
	c := p.cfg.LLM
	switch {
	case !c.Enabled():
		if !p.replay {
			p.logger.Info("Tier 2 is off: the config has no llm section; escalations alert at their rules' severity")
		}
		return nil, nil
	case p.replay:
		p.logger.Info("Tier 2 is off in replay, which never connects out; escalations alert at their rules' severity")
		return nil, nil
	}
	key := strings.TrimSpace(os.Getenv(c.Secret))
	if key == "" {
		p.logger.Warn("Tier 2 is off: its secret is not set (in /etc/lfa/secrets.env); escalations alert at their rules' severity",
			"secret", c.Secret)
		return nil, nil
	}
	client := reg.Dialer().HTTPClient(intel.ClientOptions{Hosts: c.Hosts, Timeout: c.JobTimeout, Credentials: []string{anthropicKeyHeader}})
	prov, err := anthropic.New(anthropic.Config{
		Model: c.Model, MaxTokens: c.MaxTokens, Effort: c.Effort, RefusalFallback: c.UseRefusalFallback(),
		APIKey: key, HTTPClient: client, MaxResponseBytes: int64(c.MaxResponseBytes),
	})
	if err != nil {
		return nil, err
	}
	lookups := intel.NewLookups(reg, intel.LookupOptions{Store: st, Internal: internal, LocalDomains: p.cfg.LocalDomains, Logger: p.logger})
	ag, err := agent.New(agent.Options{
		Config: c, Provider: prov, ProviderName: anthropic.Name, Lookups: lookups, Store: st, Alerts: inbox,
		Internal: internal, LocalDomains: p.cfg.LocalDomains,
		Sets: func() intel.Sets {
			if t := tier1(); t != nil {
				return t.Sets()
			}
			return intel.Sets{}
		},
		RuleName: func(id string) string {
			if t := tier1(); t != nil {
				for _, r := range t.Current().Rules() {
					if r.ID == id {
						return r.Name
					}
				}
			}
			return ""
		},
		Clock: p.clock, Wall: event.SystemClock{}, IDs: event.NewSecureIDs(), Metrics: rollup, Logger: p.logger,
	})
	if err != nil {
		return nil, err
	}
	if err := ag.Start(ctx); err != nil {
		return nil, err
	}
	p.logger.Info("Tier 2 on", "provider", c.Provider, "model", c.Model, "workers", c.Workers, "queue", c.Queue)
	return ag, nil
}
