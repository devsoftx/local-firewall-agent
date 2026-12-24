package intel

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/netclass"
)

// Errors from the dialer and the HTTP client. They name the host but never
// a secret or a request's query.
var (
	ErrHostNotAllowed   = errors.New("host is not in the allowlist")
	ErrAddressForbidden = errors.New("address is not public")
	ErrClockUnsynced    = errors.New("the system clock is not synchronized yet")
	ErrPlainHTTP        = errors.New("plain HTTP is allowed only to LAN notifiers")
	ErrTooLarge         = errors.New("response exceeds the connector's max_response_bytes")
)

// Host is one allowlisted destination (invariant I4).
type Host struct {
	// Name is a host name or an IP literal, matched exactly, ignoring ASCII
	// case and a trailing dot.
	Name string
	// LAN marks a notifier the owner set lan: true (SPEC section 11, M6). It
	// may reach private, loopback and link-local addresses and the
	// public ones in the configured internal networks, and may use plain
	// HTTP to those addresses only, not through a translator (NAT64,
	// 6to4), through a connection that asks for it (WithLAN, or a
	// client with ClientOptions.LAN): a connector that shares the host name
	// gets no such leeway.
	LAN bool
}

type lanKey struct{}

// WithLAN marks ctx's connections as a LAN notifier's: a Host with LAN set
// may then be reached at a private address.
func WithLAN(ctx context.Context) context.Context { return context.WithValue(ctx, lanKey{}, true) }

func lanAllowed(ctx context.Context) bool {
	v, _ := ctx.Value(lanKey{}).(bool)
	return v
}

type lanOnlyKey struct{}

// withLANOnly marks a LAN notifier's plain-HTTP connection: every address
// must then be on the home network, so cleartext never crosses the
// internet, whatever the host name resolves to.
func withLANOnly(ctx context.Context) context.Context {
	return context.WithValue(WithLAN(ctx), lanOnlyKey{}, true)
}

func lanOnly(ctx context.Context) bool {
	v, _ := ctx.Value(lanOnlyKey{}).(bool)
	return v
}

// Resolver resolves host names. *net.Resolver implements it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// DialerConfig configures NewDialer.
type DialerConfig struct {
	Hosts []Host
	// InternalNetworks are the configured internal networks, which the
	// dialer refuses like the fixed private ranges. It is a list of
	// prefixes, not an Internal, on purpose: what the sensor learns from
	// traffic must not get here, because any LAN device can forge it and
	// so cut LFA off from a provider (SPEC section 9, D-130).
	InternalNetworks []netip.Prefix
	Resolver         Resolver // nil: net.DefaultResolver
	// Synced reports whether the clock is synchronized, and an error when
	// that cannot be told; nil: ClockStatus.
	Synced func() (bool, error)
	// Connect opens the TCP connection to an address the dialer has
	// checked; nil: a net.Dialer with ConnectTimeout. Tests send it to a
	// local server while the dialer checks the address the name resolved
	// to.
	Connect        func(ctx context.Context, network, addr string) (net.Conn, error)
	ConnectTimeout time.Duration // 0: 10 s
	RootCAs        *x509.CertPool
	Logger         *slog.Logger
}

// DialerStats are the dialer's counters.
type DialerStats struct {
	Dials   uint64 `json:"dials"`
	Refused uint64 `json:"refused"`
}

// Dialer makes every outbound connection (SPEC section 9, invariant I4).
// It refuses hosts outside its allowlist, resolves the name itself,
// refuses non-public addresses and those in the configured internal
// networks, then connects to the address it checked, so a second
// resolution cannot change it. It waits for
// nothing: before the clock is synchronized it refuses, and callers wait
// with WaitForClock.
type Dialer struct {
	hosts    map[string]Host
	internal netclass.Networks
	resolver Resolver
	synced   func() (bool, error)
	connect  func(ctx context.Context, network, addr string) (net.Conn, error)
	roots    *x509.CertPool
	log      *slog.Logger

	clockErrOnce sync.Once
	dials        atomic.Uint64
	refused      atomic.Uint64
}

// NewDialer returns a dialer for c.Hosts.
func NewDialer(c DialerConfig) (*Dialer, error) {
	d := &Dialer{
		hosts: map[string]Host{}, internal: slices.Clone(c.InternalNetworks), resolver: c.Resolver, synced: c.Synced,
		connect: c.Connect, roots: c.RootCAs, log: c.Logger,
	}
	if d.resolver == nil {
		d.resolver = net.DefaultResolver
	}
	if d.synced == nil {
		d.synced = ClockStatus
	}
	if d.log == nil {
		d.log = slog.Default()
	}
	if d.connect == nil {
		timeout := c.ConnectTimeout
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		nd := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
		d.connect = nd.DialContext
	}
	for _, h := range c.Hosts {
		name := normalizeHost(h.Name)
		if !validHostName(name) {
			return nil, fmt.Errorf("allowlist: %q is not a host name or an IP address", h.Name)
		}
		if old, ok := d.hosts[name]; ok {
			h.LAN = h.LAN || old.LAN
		}
		h.Name = name
		d.hosts[name] = h
	}
	return d, nil
}

// Stats returns the counters.
func (d *Dialer) Stats() DialerStats {
	return DialerStats{Dials: d.dials.Load(), Refused: d.refused.Load()}
}

// Allowed returns the allowlist entry for host.
func (d *Dialer) Allowed(host string) (Host, bool) {
	h, ok := d.hosts[normalizeHost(host)]
	return h, ok
}

// Hosts returns the allowlisted host names, sorted.
func (d *Dialer) Hosts() []string {
	out := make([]string, 0, len(d.hosts))
	for n := range d.hosts {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

func (d *Dialer) clockSynced() bool {
	ok, err := d.synced()
	if err != nil {
		// The kernel cannot be asked (a seccomp filter, another OS). Waiting
		// forever would stop every feed, so carry on and say so once.
		d.clockErrOnce.Do(func() {
			d.log.Warn("cannot tell whether the clock is synchronized; connecting anyway", "err", err)
		})
		return true
	}
	return ok
}

// WaitForClock returns once the clock is synchronized, checking every
// interval, or with ctx's error.
func (d *Dialer) WaitForClock(ctx context.Context, interval time.Duration) error {
	logged := false
	for !d.clockSynced() {
		if !logged {
			d.log.Info("waiting for the clock to be synchronized before connecting out (SPEC section 15)")
			logged = true
		}
		t := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

// DialContext connects to addr ("host:port") over TCP, if the allowlist
// and the address checks let it.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := d.dial(ctx, network, addr)
	if err != nil {
		if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			d.refused.Add(1)
		}
		return nil, err
	}
	d.dials.Add(1)
	return conn, nil
}

func (d *Dialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	family := "ip"
	switch network {
	case "tcp":
	case "tcp4":
		family = "ip4"
	case "tcp6":
		family = "ip6"
	default:
		return nil, fmt.Errorf("dial %s: only TCP connections are made", network)
	}
	hostPart, portPart, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	port, err := strconv.ParseUint(portPart, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("dial %s: bad port", hostPart)
	}
	h, ok := d.Allowed(hostPart)
	if !ok {
		return nil, fmt.Errorf("dial %s: %w", hostPart, ErrHostNotAllowed)
	}
	if !d.clockSynced() {
		return nil, fmt.Errorf("dial %s: %w", h.Name, ErrClockUnsynced)
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(h.Name); err == nil {
		addrs = []netip.Addr{a}
	} else {
		// Fully qualified, so the resolver never tries the name under a
		// search domain from resolv.conf.
		addrs, err = d.resolver.LookupNetIP(ctx, family, h.Name+".")
		if err != nil {
			return nil, fmt.Errorf("dial %s: %w", h.Name, err)
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("dial %s: no addresses", h.Name)
	}
	// Every address must pass: an allowlisted name that resolves to a
	// private address as well as a public one is being tampered with.
	lan := h.LAN && lanAllowed(ctx)
	for _, a := range addrs {
		c := addrClass(a, d.internal)
		if c != addrOK && !(lan && lanReachable(c)) {
			return nil, fmt.Errorf("dial %s: %s resolves to a %s address: %w", h.Name, a, c, ErrAddressForbidden)
		}
		if lanOnly(ctx) && (!(lan && lanReachable(c)) || netclass.Translated(a)) {
			return nil, fmt.Errorf("dial %s: %s is not on the home network, and plain HTTP goes only there: %w", h.Name, a, ErrPlainHTTP)
		}
	}
	var errs []error
	for _, a := range addrs {
		target := netip.AddrPortFrom(a.Unmap(), uint16(port)).String()
		conn, err := d.connect(ctx, network, target)
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, fmt.Errorf("dial %s: %w", h.Name, errors.Join(errs...))
}

// lanReachable lists the address classes a LAN notifier may reach.
func lanReachable(class string) bool {
	switch class {
	case addrPrivate, addrLoopback, addrLinkLocal, addrInternal:
		return true
	}
	return false
}

// normalizeHost lower-cases an ASCII host name and drops a trailing dot.
// IPv6 literals lose their brackets.
func normalizeHost(h string) string {
	h = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(h), "["), "]")
	return LowerASCII(strings.TrimSuffix(h, "."))
}

func validHostName(h string) bool {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == ""
	}
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// TLSConfig is the TLS configuration every connection through d uses, for
// serverName: TLS 1.2 or later, verified against the system's roots (the
// SMTP notifier uses it; the HTTP client sets the same).
func (d *Dialer) TLSConfig(serverName string) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: d.roots, ServerName: serverName}
}

// ClientOptions configures an HTTP client.
type ClientOptions struct {
	// Hosts are the dialer hosts the client may reach (one connector's).
	// A client with none reaches nothing.
	Hosts []string
	// Timeout bounds each request, from dialing to the end of the body;
	// 0 means 60 s.
	Timeout time.Duration
	// LAN makes this a LAN notifier's client: to Hosts marked LAN it may
	// use plain HTTP, any port, and private addresses.
	LAN bool
	// Credentials are request headers that carry secrets (the connector's
	// auth header). A redirect to another host drops them; Go strips only
	// Authorization and Cookie by itself.
	Credentials []string
}

// HTTPClient returns a client whose every connection goes through d. It
// ignores proxy variables, speaks HTTPS on port 443 only (except a LAN
// client to a LAN notifier), refuses redirects to hosts it may not reach,
// sends no Referer and no credentials to another host, and times out
// every request. Callers read bodies with ReadBody to cap their size.
func (d *Dialer) HTTPClient(o ClientOptions) *http.Client {
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	only := map[string]bool{}
	for _, h := range o.Hosts {
		only[normalizeHost(h)] = true
	}
	tr := &http.Transport{
		Proxy:                  nil, // proxy variables are ignored (SPEC section 9)
		DialContext:            d.DialContext,
		TLSClientConfig:        d.TLSConfig(""),
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 64 << 10,
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           4,
		IdleConnTimeout:        90 * time.Second,
	}
	g := &guard{d: d, only: only, lan: o.LAN, next: tr}
	creds := slices.Clone(o.Credentials)
	return &http.Client{
		Transport: g,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if err := g.check(req); err != nil {
				return fmt.Errorf("redirect refused: %w", err)
			}
			if via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return errors.New("redirect refused: from HTTPS to plain HTTP")
			}
			// The previous URL may hold a key (abuse.ch exports take it in
			// the path), and another host gets no credentials.
			req.Header.Del("Referer")
			if !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				for _, h := range creds {
					req.Header.Del(h)
				}
			}
			return nil
		},
	}
}

// guard checks each request's scheme, host and port before the transport
// dials, so a redirect is checked as the first request is.
type guard struct {
	d    *Dialer
	only map[string]bool
	lan  bool
	next http.RoundTripper
}

func (g *guard) check(req *http.Request) error {
	host := req.URL.Hostname()
	h, ok := g.d.Allowed(host)
	if !ok || !g.only[h.Name] {
		return fmt.Errorf("%s: %w", host, ErrHostNotAllowed)
	}
	lan := g.lan && h.LAN
	switch req.URL.Scheme {
	case "https":
	case "http":
		if !lan {
			return fmt.Errorf("%s: %w", host, ErrPlainHTTP)
		}
	default:
		return fmt.Errorf("%s: scheme %q is not allowed", host, req.URL.Scheme)
	}
	if port := req.URL.Port(); !lan && port != "" && port != "443" {
		return fmt.Errorf("%s: port %s is not allowed; only 443", host, port)
	}
	if req.URL.User != nil {
		return fmt.Errorf("%s: credentials in a URL are not allowed", host)
	}
	return nil
}

func (g *guard) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := g.check(req); err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		g.d.refused.Add(1)
		return nil, err
	}
	if g.lan {
		if req.URL.Scheme == "http" {
			req = req.WithContext(withLANOnly(req.Context()))
		} else {
			req = req.WithContext(WithLAN(req.Context()))
		}
	}
	return g.next.RoundTrip(req)
}

// ReadBody reads resp's body, at most limit bytes (after any transparent
// decompression), and closes it. A longer body is ErrTooLarge.
func ReadBody(resp *http.Response, limit int64) ([]byte, error) {
	defer resp.Body.Close()
	if resp.ContentLength > limit {
		return nil, ErrTooLarge
	}
	var buf bytes.Buffer
	if resp.ContentLength > 0 {
		// One allocation, so that a file of 10 MB does not leave several
		// times that behind. The length is at most limit.
		buf.Grow(int(resp.ContentLength) + bytes.MinRead)
	}
	if _, err := buf.ReadFrom(io.LimitReader(resp.Body, limit+1)); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	if int64(len(b)) > limit {
		return nil, ErrTooLarge
	}
	return b, nil
}
