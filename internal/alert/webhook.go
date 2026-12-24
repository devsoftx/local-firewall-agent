package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/intel"
)

// WebhookConfig configures a webhook notifier.
type WebhookConfig struct {
	Name string
	URL  string
	// LAN marks a channel the owner set lan: true: it may use plain HTTP,
	// any port, and a private address (invariant I4). Its host must be in
	// the dialer's allowlist with LAN set too.
	LAN bool
	// Header and Secret are an optional request header and its value. The
	// value is never logged.
	Header, Secret string
	Timeout        time.Duration
	// Dialer makes the connection: the allowlisted dialer, always
	// (invariant I4).
	Dialer *intel.Dialer
}

// Webhook POSTs each notification as JSON (SPEC section 11).
type Webhook struct {
	name           string
	url            string
	safeURL        string // scheme and host only: the path may hold a token
	header, secret string
	client         *http.Client
}

// WebhookPayload is the JSON a webhook receives.
type WebhookPayload struct {
	Source string    `json:"source"` // "lfa"
	Kind   Kind      `json:"kind"`
	Sent   time.Time `json:"sent"`
	Alerts []Alert   `json:"alerts"`
	// Omitted counts a digest's alerts beyond the ones listed.
	Omitted int `json:"omitted,omitempty"`
	// Review is there for kind review only, whose alerts are empty.
	Review *Review `json:"review,omitempty"`
}

// maxWebhookResponse bounds how much of a response is read (and dropped).
const maxWebhookResponse = 64 << 10

// NewWebhook returns a webhook notifier whose client reaches only the
// URL's host, through c.Dialer.
func NewWebhook(c WebhookConfig) (*Webhook, error) {
	if c.Dialer == nil {
		return nil, errors.New("webhook: no dialer")
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("webhook %s: not a URL", c.Name)
	}
	var creds []string
	if c.Header != "" {
		creds = []string{c.Header}
	}
	return &Webhook{
		name: c.Name, url: c.URL, safeURL: u.Scheme + "://" + u.Host, header: c.Header, secret: c.Secret,
		client: c.Dialer.HTTPClient(intel.ClientOptions{Hosts: []string{u.Hostname()}, Timeout: c.Timeout, LAN: c.LAN, Credentials: creds}),
	}, nil
}

// Name returns the channel's name.
func (w *Webhook) Name() string { return w.name }

// Notify POSTs n. A 2xx answer is success. Other 4xx answers, except
// 408, 425 and 429, are not retried: the request itself was refused.
func (w *Webhook) Notify(ctx context.Context, n Notification) error {
	body, err := json.Marshal(WebhookPayload{Source: "lfa", Kind: n.Kind, Sent: n.Sent.UTC(), Alerts: nonNilAlerts(n.Alerts), Omitted: n.Omitted, Review: n.Review})
	if err != nil {
		return Permanent(fmt.Errorf("webhook %s: %w", w.name, err))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return Permanent(fmt.Errorf("webhook %s: %w", w.name, w.redact(err)))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", intel.UserAgent)
	if w.header != "" {
		req.Header.Set(w.header, w.secret)
	}
	resp, err := w.client.Do(req)
	if err != nil {
		err = fmt.Errorf("webhook %s: %w", w.name, w.redact(err))
		if errors.Is(err, intel.ErrHostNotAllowed) || errors.Is(err, intel.ErrPlainHTTP) {
			return Permanent(err)
		}
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxWebhookResponse))
	resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	err = fmt.Errorf("webhook %s: HTTP %d", w.name, resp.StatusCode)
	switch {
	case resp.StatusCode == http.StatusRequestTimeout, resp.StatusCode == http.StatusTooEarly, resp.StatusCode == http.StatusTooManyRequests:
		return err
	case resp.StatusCode >= 400 && resp.StatusCode < 500:
		return Permanent(err)
	}
	return err
}

// redact replaces the URL in a *url.Error with its scheme and host: a
// webhook's path or query often holds its token.
func (w *Webhook) redact(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return &url.Error{Op: ue.Op, URL: w.safeURL, Err: ue.Err}
	}
	return err
}

func nonNilAlerts(a []Alert) []Alert {
	if a == nil {
		return []Alert{}
	}
	return a
}
