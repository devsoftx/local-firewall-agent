package config

import (
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Alerts configures the alert dispatcher (SPEC section 11).
type Alerts struct {
	// DedupeWindow: a repeat of an alert's (device, rule, destination) key
	// within this long after the alert's latest event, in event time, adds
	// to that alert's count instead of making a new alert.
	DedupeWindow time.Duration `yaml:"dedupe_window"`
	// FallbackDigestMaxSeverity: alerts from the fallback path (agent:
	// unavailable) at or below this severity are notified in one digest
	// per channel per hour. Higher severities notify at once.
	FallbackDigestMaxSeverity string `yaml:"fallback_digest_max_severity"`
}

// DefaultAlerts holds the alerts section's defaults.
var DefaultAlerts = Alerts{DedupeWindow: time.Hour, FallbackDigestMaxSeverity: "medium"}

// Severities are the alert severities, lowest first (SPEC section 8).
var Severities = []string{"info", "low", "medium", "high", "critical"}

// Notifier types.
const (
	NotifierWebhook = "webhook"
	NotifierSMTP    = "smtp"
)

// Notifier is one notification channel (SPEC section 11). Its host joins
// the dialer's allowlist (invariant I4).
type Notifier struct {
	// Name identifies the channel in logs and in the dashboard.
	Name string `yaml:"name"`
	// Type is webhook (a JSON POST) or smtp (an email).
	Type string `yaml:"type"`
	// MinSeverity: alerts below it are not sent on this channel.
	MinSeverity string `yaml:"min_severity"`
	// AgentReviews also sends a short summary of every review the LLM
	// agent finished, dismissals included, whatever MinSeverity says.
	AgentReviews bool `yaml:"agent_reviews"`
	// LAN lets the channel reach a service on the home network (a private,
	// loopback or link-local address, or one in internal_networks), and
	// lets a webhook use plain HTTP and any port. SMTP is always over TLS.
	LAN bool `yaml:"lan"`
	// Timeout bounds one delivery attempt.
	Timeout time.Duration `yaml:"timeout"`

	// Webhook: the URL to POST to, and an optional header whose value is
	// a secret from /etc/lfa/secrets.env.
	URL  string `yaml:"url"`
	Auth Auth   `yaml:"auth"`

	// SMTP: the server, implicit TLS (port 465) unless StartTLS (port
	// 587), an optional login whose password is a secret, and the
	// envelope.
	Host           string   `yaml:"host"`
	Port           int      `yaml:"port"`
	StartTLS       bool     `yaml:"starttls"`
	Username       string   `yaml:"username"`
	PasswordSecret string   `yaml:"password_secret"`
	From           string   `yaml:"from"`
	To             []string `yaml:"to"`
}

// Notifier defaults.
const (
	DefaultNotifierMinSeverity = "low"
	DefaultNotifierTimeout     = 30 * time.Second
	DefaultSMTPPort            = 465
	DefaultSMTPStartTLSPort    = 587
	maxNotifiers               = 8
	maxRecipients              = 16
)

// DialHost is the host name the channel connects to: the URL's host for a
// webhook, Host for SMTP.
func (n Notifier) DialHost() string {
	if n.Type == NotifierWebhook {
		if u, err := url.Parse(n.URL); err == nil {
			return u.Hostname()
		}
		return ""
	}
	return n.Host
}

var notifierName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

func (a *Alerts) applyDefaults() {
	setDefault(&a.DedupeWindow, DefaultAlerts.DedupeWindow)
	if a.FallbackDigestMaxSeverity == "" {
		a.FallbackDigestMaxSeverity = DefaultAlerts.FallbackDigestMaxSeverity
	}
}

func (n *Notifier) applyDefaults() {
	if n.MinSeverity == "" {
		n.MinSeverity = DefaultNotifierMinSeverity
	}
	setDefault(&n.Timeout, DefaultNotifierTimeout)
	if n.Type == NotifierSMTP && n.Port == 0 {
		n.Port = DefaultSMTPPort
		if n.StartTLS {
			n.Port = DefaultSMTPStartTLSPort
		}
	}
}

func validateAlerts(a Alerts, ns []Notifier, bad func(key, format string, args ...any)) {
	if a.DedupeWindow < time.Minute || a.DedupeWindow > 7*24*time.Hour {
		bad("alerts.dedupe_window", "%s is out of range [1m0s, 168h0m0s]", a.DedupeWindow)
	}
	if !slices.Contains(Severities, a.FallbackDigestMaxSeverity) {
		bad("alerts.fallback_digest_max_severity", "%q is not one of info, low, medium, high, critical", a.FallbackDigestMaxSeverity)
	}
	if len(ns) > maxNotifiers {
		bad("notifiers", "at most %d notifiers", maxNotifiers)
	}
	seen := map[string]bool{}
	for i, n := range ns {
		key := fmt.Sprintf("notifiers[%d]", i)
		if !notifierName.MatchString(n.Name) {
			bad(key+".name", "%q is not a name like phone or email (lower case letters, digits, '-' and '_')", n.Name)
		} else if seen[n.Name] {
			bad(key+".name", "%q is used twice", n.Name)
		}
		seen[n.Name] = true
		if !slices.Contains(Severities, n.MinSeverity) {
			bad(key+".min_severity", "%q is not one of info, low, medium, high, critical", n.MinSeverity)
		}
		if n.Timeout < time.Second || n.Timeout > 5*time.Minute {
			bad(key+".timeout", "%s is out of range [1s, 5m0s]", n.Timeout)
		}
		switch n.Type {
		case NotifierWebhook:
			validateWebhook(key, n, bad)
		case NotifierSMTP:
			validateSMTP(key, n, bad)
		default:
			bad(key+".type", "%q is not webhook or smtp", n.Type)
		}
	}
}

func validateWebhook(key string, n Notifier, bad func(key, format string, args ...any)) {
	if n.Host != "" || n.Port != 0 || n.StartTLS || n.Username != "" || n.PasswordSecret != "" || n.From != "" || len(n.To) > 0 {
		bad(key, "host, port, starttls, username, password_secret, from and to are for smtp notifiers")
	}
	u, err := url.Parse(n.URL)
	switch {
	case n.URL == "":
		bad(key+".url", "missing")
		return
	case len(n.URL) > 2048 || err != nil || u.Host == "" || u.Opaque != "":
		bad(key+".url", "is not a URL like https://hooks.example.com/lfa")
		return
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && n.LAN:
	case u.Scheme == "http":
		bad(key+".url", "plain HTTP is allowed only with lan: true; use https")
	default:
		bad(key+".url", "scheme %q is not https", u.Scheme)
	}
	if u.User != nil {
		bad(key+".url", "must not carry a user name or password; use auth with a secret")
	}
	if u.Fragment != "" {
		bad(key+".url", "must not have a fragment")
	}
	validHost(key+".url", u.Hostname(), n.LAN, bad)
	if a, err := netip.ParseAddr(u.Hostname()); err == nil && u.Scheme == "http" && !nonPublic(a) {
		bad(key+".url", "%q is a public address; plain HTTP goes only to an address on the home network", u.Hostname())
	}
	if p := u.Port(); p != "" {
		v, err := strconv.Atoi(p)
		switch {
		case err != nil || v < 1 || v > 65535:
			bad(key+".url", "port %q is not a port number", p)
		case !n.LAN && v != 443:
			bad(key+".url", "port %d: only 443 is allowed, unless lan: true", v)
		}
	}
	a := n.Auth
	switch {
	case a.Optional:
		bad(key+".auth", "optional is for connectors; a notifier's secret must be set")
	case a.None || (a.Header == "" && a.Secret == ""):
	case !headerName.MatchString(a.Header):
		bad(key+".auth.header", "%q is not an HTTP header name", a.Header)
	case !envName.MatchString(a.Secret):
		bad(key+".auth.secret", "%q is not an environment variable name like WEBHOOK_TOKEN", a.Secret)
	}
}

func validateSMTP(key string, n Notifier, bad func(key, format string, args ...any)) {
	if n.URL != "" || n.Auth != (Auth{}) {
		bad(key, "url and auth are for webhook notifiers")
	}
	if n.Host == "" {
		bad(key+".host", "missing")
	} else {
		validHost(key+".host", n.Host, n.LAN, bad)
	}
	if n.Port < 1 || n.Port > 65535 {
		bad(key+".port", "%d is not a port number", n.Port)
	}
	if !mailAddress(n.From) {
		bad(key+".from", "%q is not an email address like lfa@example.com", n.From)
	}
	if len(n.To) == 0 || len(n.To) > maxRecipients {
		bad(key+".to", "1 to %d email addresses", maxRecipients)
	}
	for i, to := range n.To {
		if !mailAddress(to) {
			bad(fmt.Sprintf("%s.to[%d]", key, i), "%q is not an email address like owner@example.com", to)
		}
	}
	switch {
	case n.Username == "" && n.PasswordSecret != "":
		bad(key+".username", "missing: password_secret needs a username")
	case n.Username != "" && !envName.MatchString(n.PasswordSecret):
		bad(key+".password_secret", "%q is not an environment variable name like SMTP_PASSWORD", n.PasswordSecret)
	}
	if len(n.Username) > 256 || strings.ContainsFunc(n.Username, func(r rune) bool { return r < 0x21 || r == 0x7f }) {
		bad(key+".username", "is not a user name (no spaces or control characters, at most 256 bytes)")
	}
}

// validHost checks a notifier's host: a domain name, or an IP address that
// is public unless the channel is on the LAN.
func validHost(key, h string, lan bool, bad func(key, format string, args ...any)) {
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		switch {
		case a.Zone() != "":
			bad(key, "%q: an address with a zone is not allowed", h)
		case !lan && nonPublic(a):
			bad(key, "%q is not a public address; set lan: true for a service on the home network", h)
		}
		return
	}
	if !validDomain(h) {
		bad(key, "%q is not a host name", h)
	}
}

// mailAddress reports whether s is a bare email address: no display name,
// no angle brackets, nothing that could break a header.
func mailAddress(s string) bool {
	if s == "" || len(s) > 254 || strings.ContainsAny(s, "\r\n<>\" ,;") {
		return false
	}
	a, err := mail.ParseAddress(s)
	return err == nil && a.Name == "" && a.Address == s && strings.Count(s, "@") == 1
}

// nonPublic reports an address on the home network or the host itself, as
// far as the config can tell; the dialer checks the rest when connecting.
func nonPublic(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified()
}
