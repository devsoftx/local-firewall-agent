package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
	"github.com/devsoftx/local-firewall-agent/internal/rules"
	"github.com/devsoftx/local-firewall-agent/internal/sensor"
)

const notifyUsage = `Usage:
  lfa notify test [--config PATH] [--secrets FILE] [NAME...]

test sends a test notification on the named channels (every configured
notifier when none is named) and prints each result. It exits 1 if any
failed.

Secrets come from the environment, as systemd sets them from
/etc/lfa/secrets.env; --secrets FILE reads that file instead. Every
connection goes through the allowlisted dialer and waits up to a minute for
the clock to be synchronized.
`

// notifierHosts returns the notifiers' hosts for the dialer's allowlist
// (invariant I4), each marked LAN when its notifier is.
func notifierHosts(ns []config.Notifier) []intel.Host {
	var out []intel.Host
	for _, n := range ns {
		if h := n.DialHost(); h != "" {
			out = append(out, intel.Host{Name: h, LAN: n.LAN})
		}
	}
	return out
}

// newChannels builds the configured notifiers on d. A notifier whose
// secret is not set stays off, with a warning: its alerts are still stored
// and logged.
func newChannels(ns []config.Notifier, d *intel.Dialer, getenv func(string) string, logger *slog.Logger) ([]alert.Channel, error) {
	var out []alert.Channel
	for _, n := range ns {
		secret := func(name string) (string, bool) {
			v := strings.TrimSpace(getenv(name))
			if v == "" || len(v) > 512 || strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
				logger.Warn("notifier is off: its secret is not set or malformed (in /etc/lfa/secrets.env)", "notifier", n.Name, "secret", name)
				return "", false
			}
			return v, true
		}
		var nt alert.Notifier
		var err error
		switch n.Type {
		case config.NotifierWebhook:
			c := alert.WebhookConfig{Name: n.Name, URL: n.URL, LAN: n.LAN, Timeout: n.Timeout, Dialer: d}
			if !n.Auth.None && n.Auth.Header != "" {
				v, ok := secret(n.Auth.Secret)
				if !ok {
					continue
				}
				c.Header, c.Secret = n.Auth.Header, v
			}
			nt, err = alert.NewWebhook(c)
		case config.NotifierSMTP:
			c := alert.SMTPConfig{
				Name: n.Name, Host: n.Host, Port: n.Port, StartTLS: n.StartTLS, LAN: n.LAN, Username: n.Username,
				From: n.From, To: n.To, Timeout: n.Timeout, Dialer: d,
			}
			if n.Username != "" {
				v, ok := secret(n.PasswordSecret)
				if !ok {
					continue
				}
				c.Password = v
			}
			nt, err = alert.NewSMTP(c)
		default:
			err = fmt.Errorf("notifier %s: unknown type %q", n.Name, n.Type)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, alert.Channel{Notifier: nt, MinSeverity: alert.Severity(n.MinSeverity)})
	}
	return out, nil
}

// ruleNamer returns a rule's name from Tier 1's current set, for alerts and
// the agent's context.
func ruleNamer(tier1 func() *rules.Engine) func(string) string {
	return func(id string) string {
		if t := tier1(); t != nil {
			for _, r := range t.Current().Rules() {
				if r.ID == id {
					return r.Name
				}
			}
		}
		return ""
	}
}

func cmdNotify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, notifyUsage)
		return 2
	}
	switch args[0] {
	case "test":
	case "help", "-h", "--help":
		fmt.Fprint(stdout, notifyUsage)
		return 0
	default:
		fmt.Fprintf(stderr, "lfa notify: unknown command %q\n\n%s", args[0], notifyUsage)
		return 2
	}
	fs := flag.NewFlagSet("notify test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to config.yaml (default "+config.DefaultPath+" if it exists)")
	secrets := fs.String("secrets", "", "read secrets from this KEY=VALUE file instead of the environment")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	cfg, err := testConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "lfa: %v\n", err)
		return 1
	}
	ns := cfg.Notifiers
	if names := fs.Args(); len(names) > 0 {
		ns = nil
		for _, name := range names {
			i := slices.IndexFunc(cfg.Notifiers, func(n config.Notifier) bool { return n.Name == name })
			if i < 0 {
				fmt.Fprintf(stderr, "lfa notify test: no notifier named %q\n", name)
				return 2
			}
			ns = append(ns, cfg.Notifiers[i])
		}
	}
	if len(ns) == 0 {
		fmt.Fprintln(stderr, "lfa notify test: the config has no notifiers")
		return 1
	}
	getenv := os.Getenv
	if *secrets != "" {
		m, err := readSecrets(*secrets)
		if err != nil {
			fmt.Fprintf(stderr, "lfa: %v\n", err)
			return 1
		}
		getenv = func(k string) string { return m[k] }
	}
	logger := newLogger(stderr, cfg.SlogLevel())
	d, err := intel.NewDialer(intel.DialerConfig{Hosts: notifierHosts(ns), Internal: sensor.NewInternalSet(cfg.InternalPrefixes()), Logger: logger})
	if err != nil {
		fmt.Fprintf(stderr, "lfa: %v\n", err)
		return 1
	}
	chans, err := newChannels(ns, d, getenv, logger)
	if err != nil {
		fmt.Fprintf(stderr, "lfa: %v\n", err)
		return 1
	}
	wctx, cancel := context.WithTimeout(ctx, time.Minute)
	err = d.WaitForClock(wctx, time.Second)
	cancel()
	if err != nil {
		fmt.Fprintln(stderr, "lfa notify test: the system clock is not synchronized; nothing was sent")
		return 1
	}
	code := 0
	for _, n := range ns {
		i := slices.IndexFunc(chans, func(c alert.Channel) bool { return c.Notifier.Name() == n.Name })
		if i < 0 {
			fmt.Fprintf(stdout, "%s: off (its secret is not set)\n", n.Name)
			code = 1
			continue
		}
		err := chans[i].Notifier.Notify(ctx, alert.Notification{Kind: alert.KindTest, Sent: event.SystemClock{}.Now()})
		if err != nil {
			fmt.Fprintf(stdout, "%s: failed: %v\n", n.Name, err)
			code = 1
			continue
		}
		fmt.Fprintf(stdout, "%s: sent\n", n.Name)
	}
	return code
}
