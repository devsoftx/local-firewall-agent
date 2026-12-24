package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAlertsDefaults(t *testing.T) {
	cfg, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Alerts != DefaultAlerts || len(cfg.Notifiers) != 0 {
		t.Errorf("alerts %+v, notifiers %+v", cfg.Alerts, cfg.Notifiers)
	}
	ex, err := Load(filepath.Join("..", "..", "deploy", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if ex.Alerts != DefaultAlerts || len(ex.Notifiers) != 0 {
		t.Errorf("the example should show the defaults: %+v, %+v", ex.Alerts, ex.Notifiers)
	}
}

// TestExampleNotifiers: the commented notifiers in the example config are
// valid once uncommented.
func TestExampleNotifiers(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	_, tail, ok := strings.Cut(string(b), "\nnotifiers: []\n")
	if !ok {
		t.Fatal("no notifiers: [] in the example")
	}
	var lines []string
	for _, l := range strings.Split(tail, "\n") {
		if l, ok := strings.CutPrefix(l, "#"); ok {
			lines = append(lines, l)
		}
	}
	cfg, err := Parse([]byte("notifiers:\n" + strings.Join(lines, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Notifiers) != 3 {
		t.Fatalf("notifiers %+v", cfg.Notifiers)
	}
	phone, ha, mail := cfg.Notifiers[0], cfg.Notifiers[1], cfg.Notifiers[2]
	if phone.Type != NotifierWebhook || phone.Auth.Header != "Authorization" || phone.Auth.Secret != "PUSH_TOKEN" ||
		phone.MinSeverity != "medium" || phone.DialHost() != "push.example.com" || phone.LAN {
		t.Errorf("phone %+v", phone)
	}
	if !ha.LAN || ha.DialHost() != "192.168.1.10" || ha.Timeout != DefaultNotifierTimeout {
		t.Errorf("home-assistant %+v", ha)
	}
	if mail.Type != NotifierSMTP || mail.Port != 465 || mail.StartTLS || mail.PasswordSecret != "SMTP_PASSWORD" ||
		mail.To[0] != "owner@example.com" || mail.DialHost() != "smtp.example.com" {
		t.Errorf("email %+v", mail)
	}
}

func TestNotifierDefaults(t *testing.T) {
	cfg, err := Parse([]byte(`notifiers:
  - {name: a, type: smtp, host: smtp.example.com, starttls: true, from: a@example.com, to: [b@example.com]}
  - {name: b, type: webhook, url: "https://hooks.example.com/x"}
`))
	if err != nil {
		t.Fatal(err)
	}
	a, b := cfg.Notifiers[0], cfg.Notifiers[1]
	if a.Port != 587 || a.MinSeverity != "low" || a.Timeout != 30*time.Second {
		t.Errorf("smtp %+v", a)
	}
	if a.AgentReviews || b.AgentReviews {
		t.Error("agent reviews are on without being asked for")
	}
	if b.MinSeverity != "low" || b.Auth != (Auth{}) {
		t.Errorf("webhook %+v", b)
	}
}

func TestInvalidAlerts(t *testing.T) {
	for _, tc := range []struct{ name, yaml, want string }{
		{"window", "alerts: {dedupe_window: 10s}", "alerts.dedupe_window"},
		{"digest severity", "alerts: {fallback_digest_max_severity: severe}", "alerts.fallback_digest_max_severity"},
		{"name", "notifiers: [{name: Phone!, type: webhook, url: 'https://h.example.com/'}]", "notifiers[0].name"},
		{"twice", "notifiers: [{name: a, type: webhook, url: 'https://h.example.com/'}, {name: a, type: webhook, url: 'https://h.example.com/'}]", "notifiers[1].name"},
		{"type", "notifiers: [{name: a, type: sms}]", "notifiers[0].type"},
		{"min severity", "notifiers: [{name: a, type: webhook, url: 'https://h.example.com/', min_severity: urgent}]", "notifiers[0].min_severity"},
		{"timeout", "notifiers: [{name: a, type: webhook, url: 'https://h.example.com/', timeout: 1h}]", "notifiers[0].timeout"},
		{"no url", "notifiers: [{name: a, type: webhook}]", "notifiers[0].url: missing"},
		{"plain http", "notifiers: [{name: a, type: webhook, url: 'http://h.example.com/'}]", "plain HTTP is allowed only with lan: true"},
		{"scheme", "notifiers: [{name: a, type: webhook, url: 'ftp://h.example.com/'}]", "scheme"},
		{"userinfo", "notifiers: [{name: a, type: webhook, url: 'https://u:p@h.example.com/'}]", "user name or password"},
		{"port", "notifiers: [{name: a, type: webhook, url: 'https://h.example.com:8443/'}]", "only 443"},
		{"private", "notifiers: [{name: a, type: webhook, url: 'https://192.168.1.10/'}]", "set lan: true"},
		{"plain http to a public address", "notifiers: [{name: a, type: webhook, url: 'http://203.0.113.10:8123/x', lan: true}]", "plain HTTP goes only to an address on the home network"},
		{"loopback", "notifiers: [{name: a, type: smtp, host: 127.0.0.1, from: a@example.com, to: [b@example.com]}]", "set lan: true"},
		{"host", "notifiers: [{name: a, type: webhook, url: 'https://Bad_Host/'}]", "is not a host name"},
		{"auth header", "notifiers: [{name: a, type: webhook, url: 'https://h.example.com/', auth: {header: 'Bad Header', secret: TOKEN}}]", "auth.header"},
		{"auth secret", "notifiers: [{name: a, type: webhook, url: 'https://h.example.com/', auth: {header: Authorization, secret: token}}]", "auth.secret"},
		{"auth optional", "notifiers: [{name: a, type: webhook, url: 'https://h.example.com/', auth: {header: X, secret: T, optional: true}}]", "optional is for connectors"},
		{"smtp keys on webhook", "notifiers: [{name: a, type: webhook, url: 'https://h.example.com/', to: [b@example.com]}]", "are for smtp notifiers"},
		{"webhook keys on smtp", "notifiers: [{name: a, type: smtp, url: 'https://h.example.com/', host: smtp.example.com, from: a@example.com, to: [b@example.com]}]", "are for webhook notifiers"},
		{"smtp host", "notifiers: [{name: a, type: smtp, from: a@example.com, to: [b@example.com]}]", "notifiers[0].host: missing"},
		{"smtp port", "notifiers: [{name: a, type: smtp, host: smtp.example.com, port: 70000, from: a@example.com, to: [b@example.com]}]", "notifiers[0].port"},
		{"from", "notifiers: [{name: a, type: smtp, host: smtp.example.com, from: 'LFA <a@example.com>', to: [b@example.com]}]", "notifiers[0].from"},
		{"to header injection", "notifiers: [{name: a, type: smtp, host: smtp.example.com, from: a@example.com, to: [\"b@example.com\\r\\nBcc: c@example.com\"]}]", "notifiers[0].to[0]"},
		{"no recipients", "notifiers: [{name: a, type: smtp, host: smtp.example.com, from: a@example.com}]", "notifiers[0].to"},
		{"password without user", "notifiers: [{name: a, type: smtp, host: smtp.example.com, from: a@example.com, to: [b@example.com], password_secret: P}]", "needs a username"},
		{"user without password", "notifiers: [{name: a, type: smtp, host: smtp.example.com, from: a@example.com, to: [b@example.com], username: u}]", "password_secret"},
		{"user with space", "notifiers: [{name: a, type: smtp, host: smtp.example.com, from: a@example.com, to: [b@example.com], username: 'a b', password_secret: P}]", "notifiers[0].username"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml + "\n"))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want one containing %q", err, tc.want)
			}
		})
	}
}

func TestLANNotifierMayUseHTTPAndPrivateAddresses(t *testing.T) {
	_, err := Parse([]byte(`notifiers:
  - {name: ha, type: webhook, url: "http://192.168.1.10:8123/api/webhook/x", lan: true}
  - {name: relay, type: smtp, host: 172.16.9.25, port: 465, lan: true, from: a@example.com, to: [b@example.com]}
`))
	if err != nil {
		t.Fatal(err)
	}
}
