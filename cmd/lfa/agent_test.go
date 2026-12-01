package main

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
	"github.com/devsoftx/local-firewall-agent/internal/rules"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

const llmSection = "llm: {provider: anthropic, model: claude-opus-5-5}\n"

// TestNewAgent: Tier 2 runs only live, with an llm section and its key.
func TestNewAgent(t *testing.T) {
	cases := []struct {
		name, config, key string
		replay            bool
		on                bool
		log               string
	}{
		{name: "no llm section", log: "the config has no llm section"},
		{name: "no key", config: llmSection, log: "its secret is not set"},
		{name: "replay", config: llmSection, key: "tk-test", replay: true, log: "off in replay"},
		{name: "on", config: llmSection, key: "tk-test", on: true, log: "Tier 2 on"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ANTHROPIC_API_KEY", tc.key)
			cfg, err := config.Parse([]byte(tc.config))
			if err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			p := pipeline{cfg: cfg, logger: slog.New(slog.NewJSONHandler(&logs, nil)), clock: event.SystemClock{}, replay: tc.replay}
			st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), store.FileName), store.Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			reg, err := intel.NewRegistry(cfg.Connectors, intel.RegistryOptions{
				Getenv: func(string) string { return "" }, ExtraHosts: []intel.Host{{Name: "api.anthropic.com"}},
				Dialer: intel.DialerConfig{Synced: func() (bool, error) { return true, nil }},
			})
			if err != nil {
				t.Fatal(err)
			}
			ag, err := p.newAgent(context.Background(), reg, st, alert.NewInbox(16), nil, nil, func() *rules.Engine { return nil })
			if err != nil {
				t.Fatal(err)
			}
			if (ag != nil) != tc.on {
				t.Errorf("agent %v, want on %v", ag != nil, tc.on)
			}
			if !strings.Contains(logs.String(), tc.log) {
				t.Errorf("log %q lacks %q", logs.String(), tc.log)
			}
			if strings.Contains(logs.String(), "tk-test") {
				t.Error("the key was logged")
			}
			if ag != nil {
				ag.Close()
				done := make(chan struct{})
				go func() { ag.Run(context.Background()); close(done) }()
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Fatal("the agent did not stop")
				}
			}
		})
	}
}

// TestReplayWithLLMSection: a replay with Tier 2 configured never runs it
// and still finishes.
func TestReplayWithLLMSection(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "tk-test")
	cfg := writeConfig(t, "data_dir: "+t.TempDir()+"\n"+llmSection)
	code, out, errOut := runCLI(t, context.Background(), "run", "--config", cfg, "--pcap", filepath.Join("..", "..", "testdata", "sensor", "ipv4_home.pcap"))
	if code != 0 {
		t.Fatalf("exit code %d, stderr %q", code, errOut)
	}
	if !strings.Contains(out, "Tier 2 is off in replay") || strings.Contains(out, "Tier 2 on") {
		t.Errorf("output %s", out)
	}
}
