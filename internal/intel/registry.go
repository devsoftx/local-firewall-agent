package intel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/devsoftx/local-firewall-agent/internal/config"
)

// UserAgent is sent with every request: the program's name and version,
// nothing about the install.
var UserAgent = "lfa"

// Connector is a registry entry at run time (SPEC section 9): its
// configuration, its secret, and a client that reaches its hosts only.
type Connector struct {
	config.Connector
	// Off says why the connector is not used ("" when it is): its secret is
	// not set, for one.
	Off    string
	secret string // never logged; redacted from errors
	client *http.Client
	// ownerOff is the owner's switch from the dashboard (M7), set at start
	// from the store and changed at run time.
	ownerOff atomic.Bool
}

// Enabled reports whether the connector can be used: it is configured,
// its secret is set, and the owner has not turned it off.
func (c *Connector) Enabled() bool { return c != nil && c.Off == "" && !c.ownerOff.Load() }

// Why says why the connector is not used, or "" when it is.
func (c *Connector) Why() string {
	switch {
	case c.Off != "":
		return c.Off
	case c.ownerOff.Load():
		return "turned off in the dashboard"
	}
	return ""
}

// SetEnabled is the owner's switch for connector id. Turning on a
// connector the config or a missing secret keeps off changes nothing
// until those are fixed.
func (r *Registry) SetEnabled(id string, on bool) error {
	c, ok := r.byID[id]
	if !ok {
		return fmt.Errorf("no connector %q", id)
	}
	c.ownerOff.Store(!on)
	return nil
}

// Registry holds the connectors and the one dialer they share.
type Registry struct {
	dialer *Dialer
	byID   map[string]*Connector
	order  []string
}

// RegistryOptions configures NewRegistry.
type RegistryOptions struct {
	// Getenv reads secrets; nil means os.Getenv. Secrets come from
	// /etc/lfa/secrets.env, which systemd loads into the environment.
	Getenv func(string) string
	// Dialer configures the shared dialer. Its Hosts are the connectors'
	// hosts plus ExtraHosts.
	Dialer DialerConfig
	// ExtraHosts are other allowlisted destinations: the LLM (M5) and the
	// notifiers (M6).
	ExtraHosts []Host
}

// maxSecretLen bounds a secret; longer values are refused as malformed.
const maxSecretLen = 512

// NewRegistry builds the registry for a validated config's connectors.
func NewRegistry(cs []config.Connector, o RegistryOptions) (*Registry, error) {
	getenv := o.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	r := &Registry{byID: map[string]*Connector{}}
	dc := o.Dialer
	dc.Hosts = slices.Clone(o.ExtraHosts)
	for _, cc := range cs {
		c := &Connector{Connector: cc}
		c.Hosts = slices.Clone(cc.Hosts)
		if !cc.Auth.None {
			v := strings.TrimSpace(getenv(cc.Auth.Secret))
			switch {
			case v == "" && cc.Auth.Optional:
			case v == "":
				c.Off = fmt.Sprintf("its secret %s is not set (in /etc/lfa/secrets.env)", cc.Auth.Secret)
			case len(v) > maxSecretLen || !printableASCII(v):
				c.Off = fmt.Sprintf("its secret %s is malformed", cc.Auth.Secret)
			default:
				c.secret = v
			}
		}
		for _, h := range cc.Hosts {
			dc.Hosts = append(dc.Hosts, Host{Name: h})
		}
		r.byID[cc.ID] = c
		r.order = append(r.order, cc.ID)
	}
	d, err := NewDialer(dc)
	if err != nil {
		return nil, err
	}
	r.dialer = d
	for _, id := range r.order {
		c := r.byID[id]
		var creds []string
		if !c.Auth.None && c.Auth.Header != "" {
			creds = []string{c.Auth.Header}
		}
		c.client = d.HTTPClient(ClientOptions{Hosts: c.Hosts, Timeout: c.Timeout, Credentials: creds})
	}
	return r, nil
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// Dialer returns the shared dialer.
func (r *Registry) Dialer() *Dialer { return r.dialer }

// Get returns the connector with id, if the registry has it.
func (r *Registry) Get(id string) (*Connector, bool) {
	c, ok := r.byID[id]
	return c, ok
}

// IDs returns the connector IDs in registry order.
func (r *Registry) IDs() []string { return slices.Clone(r.order) }

// Health returns a warning for each connector that is off.
func (r *Registry) Health() []string {
	var out []string
	for _, id := range r.order {
		if c := r.byID[id]; c.Off != "" {
			out = append(out, fmt.Sprintf("connector %s is off: %s", id, c.Off))
		}
	}
	return out
}

// request builds a request with the connector's authentication header (if
// its auth uses one and the secret is set), a JSON Accept header unless
// accept is given, and the user agent.
func (c *Connector) request(ctx context.Context, method, rawURL string, body io.Reader, accept string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, errors.New(c.redact(err.Error()))
	}
	if c.secret != "" && c.Auth.Header != "" {
		req.Header.Set(c.Auth.Header, c.secret)
	}
	if accept == "" {
		accept = "application/json"
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", UserAgent)
	return req, nil
}

// response is a body read within the connector's cap.
type response struct {
	status int
	header http.Header
	body   []byte
}

// requestError is a failed request. Its text is redacted (no secret, no
// URL query); the cause stays reachable for errors.Is and errors.As, and
// is never printed.
type requestError struct {
	msg   string
	cause error
}

func (e *requestError) Error() string { return e.msg }
func (e *requestError) Unwrap() error { return e.cause }

// do sends req and reads the body, at most max_response_bytes. Errors
// never carry the secret or the request's URL query.
func (c *Connector) do(req *http.Request) (*response, error) {
	resp, err := c.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, &requestError{msg: fmt.Sprintf("%s %s: %s", req.Method, c.redact(req.URL.Host+req.URL.Path), c.redact(err.Error())), cause: err}
	}
	body, err := ReadBody(resp, int64(c.MaxResponseBytes))
	if err != nil {
		return nil, &requestError{msg: fmt.Sprintf("%s %s: %s", req.Method, c.redact(req.URL.Host+req.URL.Path), c.redact(err.Error())), cause: err}
	}
	return &response{status: resp.StatusCode, header: resp.Header, body: body}, nil
}

// redact removes the connector's secret from s.
func (c *Connector) redact(s string) string {
	if c.secret == "" {
		return s
	}
	s = strings.ReplaceAll(s, c.secret, "[secret]")
	return strings.ReplaceAll(s, url.PathEscape(c.secret), "[secret]")
}

// secretPath returns the secret escaped for a URL path segment (abuse.ch
// file exports take the key in the path).
func (c *Connector) secretPath() string { return url.PathEscape(c.secret) }
