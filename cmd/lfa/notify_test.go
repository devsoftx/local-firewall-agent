package main

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

const notifiersSection = `notifiers:
  - {name: hook, type: webhook, url: "https://hooks.example.com/lfa", auth: {header: Authorization, secret: HOOK_TOKEN}, min_severity: medium}
  - {name: ha, type: webhook, url: "http://192.168.1.10:8123/api/webhook/x", lan: true, agent_reviews: true}
  - {name: mail, type: smtp, host: smtp.example.com, username: lfa, password_secret: SMTP_PASSWORD, from: lfa@example.com, to: [owner@example.com]}
`

// TestChannels: each notifier's host joins the allowlist, marked LAN when
// the notifier is; a notifier whose secret is not set stays off, and no
// secret is logged.
func TestChannels(t *testing.T) {
	cfg, err := config.Parse([]byte(notifiersSection))
	if err != nil {
		t.Fatal(err)
	}
	hosts := notifierHosts(cfg.Notifiers)
	want := []intel.Host{{Name: "hooks.example.com"}, {Name: "192.168.1.10", LAN: true}, {Name: "smtp.example.com"}}
	if len(hosts) != len(want) {
		t.Fatalf("hosts %+v", hosts)
	}
	for i := range want {
		if hosts[i] != want[i] {
			t.Errorf("host %d = %+v, want %+v", i, hosts[i], want[i])
		}
	}
	d, err := intel.NewDialer(intel.DialerConfig{Hosts: hosts})
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	secrets := map[string]string{"SMTP_PASSWORD": "pw-secret-1"}
	chans, err := newChannels(cfg.Notifiers, d, func(k string) string { return secrets[k] }, logger)
	if err != nil {
		t.Fatal(err)
	}
	if len(chans) != 2 || chans[0].Notifier.Name() != "ha" || chans[1].Notifier.Name() != "mail" || chans[1].MinSeverity != "low" ||
		!chans[0].AgentReviews || chans[1].AgentReviews {
		t.Errorf("channels %+v", chans)
	}
	if !strings.Contains(logs.String(), `"notifier":"hook"`) || !strings.Contains(logs.String(), "HOOK_TOKEN") {
		t.Errorf("no warning for the hook without its secret: %s", logs.String())
	}
	secrets["HOOK_TOKEN"] = "Bearer tok-secret-2"
	logs.Reset()
	if chans, _ = newChannels(cfg.Notifiers, d, func(k string) string { return secrets[k] }, logger); len(chans) != 3 || chans[0].MinSeverity != "medium" {
		t.Errorf("channels %+v", chans)
	}
	if strings.Contains(logs.String(), "secret-") {
		t.Errorf("a secret was logged: %s", logs.String())
	}
}

// TestReplayStoresAlerts: a replay stores every alert, connects nowhere,
// and logs no notifier even with notifiers configured.
func TestReplayStoresAlerts(t *testing.T) {
	dir := t.TempDir()
	cfg := writeConfig(t, "data_dir: "+dir+"\n"+notifiersSection)
	db := filepath.Join(dir, "replay.db")
	code, out, errOut := runCLI(t, context.Background(), "run", "--config", cfg, "--db", db,
		"--pcap", filepath.Join("..", "..", "testdata", "sensor", "ipv4_home.pcap"))
	if code != 0 {
		t.Fatalf("exit code %d, stderr %q", code, errOut)
	}
	if strings.Count(out, `"msg":"alert"`) != 5 || strings.Contains(out, "notifier") {
		t.Errorf("output %s", out)
	}
	st, err := store.Open(context.Background(), db, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rows, err := st.Alerts(context.Background(), store.AlertFilter{})
	if err != nil {
		t.Fatal(err)
	}
	fallbacks := 0
	for _, r := range rows {
		if r.Source == store.SourceFallback {
			fallbacks++
		}
		if r.State != store.AlertOpen || len(r.Event) == 0 {
			t.Errorf("alert %+v", r)
		}
	}
	if len(rows) != 5 || fallbacks != 1 {
		t.Errorf("%d stored alerts (%d fallbacks), want 5 (1)", len(rows), fallbacks)
	}
}

func TestNotifyUsage(t *testing.T) {
	cfg := writeConfig(t, "data_dir: "+t.TempDir()+"\n")
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{nil, 2, "Usage"},
		{[]string{"send"}, 2, "unknown command"},
		{[]string{"test", "--config", cfg}, 1, "no notifiers"},
		{[]string{"test", "--config", writeConfig(t, notifiersSection), "pager"}, 2, `no notifier named "pager"`},
	} {
		code, _, errOut := runCLI(t, context.Background(), append([]string{"notify"}, tc.args...)...)
		if code != tc.code || !strings.Contains(errOut, tc.want) {
			t.Errorf("lfa notify %v: code %d, stderr %q", tc.args, code, errOut)
		}
	}
}
