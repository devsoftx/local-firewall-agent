package intel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// Status is a lookup's outcome (SPEC section 9). Lookups never return an
// error: the agent (M5) gets one of these.
type Status string

// Lookup outcomes.
const (
	StatusOK          Status = "ok"          // the provider answered with data
	StatusNotFound    Status = "not_found"   // the provider knows nothing about it
	StatusInvalid     Status = "invalid"     // the argument was refused; nothing was sent
	StatusUnavailable Status = "unavailable" // quota used up, connector off, or the provider failed
)

// Outcome is the part every lookup result shares.
type Outcome struct {
	Status Status `json:"status"`
	Reason string `json:"reason,omitempty"`
	Cached bool   `json:"cached,omitempty"`
}

func (o *Outcome) outcome() *Outcome { return o }

type result interface{ outcome() *Outcome }

// LookupStore is the part of the store lookups use: the cache and the
// daily quota.
type LookupStore interface {
	CachedLookup(ctx context.Context, connector, key string, now time.Time) ([]byte, bool, error)
	PutLookup(ctx context.Context, connector, key string, result []byte, fetched, expires time.Time) error
	TakeQuota(ctx context.Context, id, day string, limit int) (bool, error)
}

// LookupOptions configures NewLookups.
type LookupOptions struct {
	Store LookupStore
	Clock event.Clock // the wall clock
	// Internal is the home's internal addresses: lookup_ip and lookup_ioc
	// refuse them (invariant I5).
	Internal Internal
	// LocalDomains are the configured local_domains: names under them are
	// internal and refused.
	LocalDomains []string
	Logger       *slog.Logger
}

// Lookups answers the agent's lookup tools (SPEC section 9). Every lookup
// checks its argument by type, then tries the cache, then the quota, then
// the network.
type Lookups struct {
	reg *Registry
	o   LookupOptions
	log *slog.Logger

	mu      sync.Mutex
	windows map[string][]time.Time // per connector: request times in the current window
}

// NewLookups returns the lookup service for the registry's lookup
// connectors.
func NewLookups(reg *Registry, o LookupOptions) *Lookups {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Clock == nil {
		o.Clock = event.SystemClock{}
	}
	local := make([]string, 0, len(o.LocalDomains))
	for _, d := range o.LocalDomains {
		if d = strings.Trim(LowerASCII(strings.TrimSpace(d)), "."); d != "" {
			local = append(local, d)
		}
	}
	o.LocalDomains = local
	return &Lookups{reg: reg, o: o, log: o.Logger, windows: map[string][]time.Time{}}
}

// maxArgLen bounds a lookup argument before it is parsed.
const maxArgLen = 255

// alwaysInternal are suffixes that are never public names: special-use
// domains (RFC 6761, 6762, 7686, 9476, 8375's home.arpa under arpa) and
// common local ones.
var alwaysInternal = []string{"local", "localhost", "localdomain", "arpa", "internal", "test", "invalid", "example", "onion", "alt", "lan", "home", "corp", "intranet"}

// refuse logs and returns an invalid outcome. The argument is logged
// cleaned and cut: it may come from a hostile event.
func (l *Lookups) refuse(tool, arg, reason string) Outcome {
	l.log.Warn("lookup argument refused", "tool", tool, "argument", Clean(arg, 64), "reason", reason)
	return Outcome{Status: StatusInvalid, Reason: reason}
}

// checkIP accepts a public unicast address that is not internal.
func (l *Lookups) checkIP(arg string) (netip.Addr, string) {
	a, err := netip.ParseAddr(arg)
	if err != nil {
		return netip.Addr{}, "not an IP address"
	}
	if c := addrClass(a, l.o.Internal); c != addrOK {
		return netip.Addr{}, "a " + c + " address"
	}
	return a.Unmap(), ""
}

// checkDomain accepts a public domain name: letters, digits and hyphens,
// at least two labels, under an ICANN top-level domain, with a registrable
// part, and not under a local or special-use suffix.
func (l *Lookups) checkDomain(arg string) (string, string) {
	d := LowerASCII(strings.TrimSuffix(arg, "."))
	if len(d) == 0 || len(d) > 253 {
		return "", "not a domain name"
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", "a single-label name is internal"
	}
	for _, lb := range labels {
		if lb == "" || len(lb) > 63 || lb[0] == '-' || lb[len(lb)-1] == '-' {
			return "", "not a domain name"
		}
		for i := 0; i < len(lb); i++ {
			if c := lb[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", "not a domain name (IDNs must be in xn-- form)"
			}
		}
	}
	for _, suf := range append(alwaysInternal, l.o.LocalDomains...) {
		if d == suf || strings.HasSuffix(d, "."+suf) {
			return "", "an internal name (under " + suf + ")"
		}
	}
	if _, icann := publicsuffix.PublicSuffix(labels[len(labels)-1]); !icann {
		return "", "not under a public top-level domain"
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(d); err != nil {
		return "", "a public suffix, not a domain"
	}
	return d, ""
}

// hashKind names a hex digest by its length.
func hashKind(arg string) string {
	for i := 0; i < len(arg); i++ {
		c := arg[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return ""
		}
	}
	switch len(arg) {
	case 32:
		return "md5"
	case 40:
		return "sha1"
	case 64:
		return "sha256"
	}
	return ""
}

// run is the path every lookup takes after its argument passed: the
// connector, the cache, the per-window rate, the daily quota, the network.
// fetch sets the outcome to ok, not_found or invalid; an error means
// unavailable.
func run[T any, P interface {
	*T
	result
}](ctx context.Context, l *Lookups, connID, key string, fetch func(context.Context, *Connector) (T, error)) T {
	var r T
	out := P(&r).outcome()
	c, ok := l.reg.Get(connID)
	if !ok || c.Kind != "lookup" {
		*out = Outcome{Status: StatusUnavailable, Reason: "connector " + connID + " is not in the registry"}
		return r
	}
	if !c.Enabled() {
		*out = Outcome{Status: StatusUnavailable, Reason: "connector " + connID + " is off: " + c.Why()}
		return r
	}
	now := l.o.Clock.Now()
	if b, ok, err := l.o.Store.CachedLookup(ctx, connID, key, now); err == nil && ok {
		var cached T
		if json.Unmarshal(b, &cached) == nil {
			P(&cached).outcome().Cached = true
			return cached
		}
	}
	if !l.takeWindow(c, now) {
		*out = Outcome{Status: StatusUnavailable, Reason: fmt.Sprintf("rate limit: %d requests per %s", c.Quota.PerWindow, c.Quota.Window)}
		return r
	}
	day := now.UTC().Format(time.DateOnly)
	okQuota, err := l.o.Store.TakeQuota(ctx, connID, day, c.Quota.PerDay)
	if err != nil {
		*out = Outcome{Status: StatusUnavailable, Reason: "quota check failed"}
		l.log.Warn("lookup quota check failed", "connector", connID, "err", err)
		return r
	}
	if !okQuota {
		*out = Outcome{Status: StatusUnavailable, Reason: fmt.Sprintf("daily quota of %d used up", c.Quota.PerDay)}
		return r
	}
	got, err := fetch(ctx, c)
	if err != nil {
		// The details (resolver and refused addresses among them) go to the
		// log only: the reason reaches the agent (M5), so it says what kind
		// of failure it was and nothing internal (invariant I5).
		l.log.Warn("lookup failed", "connector", connID, "err", Clean(c.redact(err.Error()), 300))
		*out = Outcome{Status: StatusUnavailable, Reason: failureReason(err)}
		return r
	}
	r = got
	out = P(&r).outcome()
	if out.Status == StatusOK || out.Status == StatusNotFound {
		if b, err := json.Marshal(r); err == nil {
			if err := l.o.Store.PutLookup(context.WithoutCancel(ctx), connID, key, b, now, now.Add(c.CacheTTL)); err != nil {
				l.log.Warn("cannot cache lookup", "connector", connID, "err", err)
			}
		}
	}
	return r
}

// takeWindow applies the connector's per-window limit, if it has one.
func (l *Lookups) takeWindow(c *Connector, now time.Time) bool {
	if c.Quota.PerWindow <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	times := l.windows[c.ID][:0]
	for _, t := range l.windows[c.ID] {
		if now.Sub(t) < c.Quota.Window {
			times = append(times, t)
		}
	}
	if len(times) >= c.Quota.PerWindow {
		l.windows[c.ID] = times
		return false
	}
	l.windows[c.ID] = append(times, now)
	return true
}

// failureReason names the kind of a failed lookup in fixed words.
func failureReason(err error) string {
	var pe *providerError
	var dns *net.DNSError
	var syntax *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &pe):
		return pe.Error()
	case errors.Is(err, ErrClockUnsynced):
		return "the clock is not synchronized yet"
	case errors.Is(err, ErrAddressForbidden):
		return "the provider's name resolved to an address LFA does not connect to"
	case errors.Is(err, ErrHostNotAllowed), errors.Is(err, ErrPlainHTTP):
		return "the provider sent LFA somewhere it does not connect to"
	case errors.Is(err, ErrTooLarge):
		return "the provider's answer was too large"
	case errors.As(err, &dns):
		return "the provider's name did not resolve"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "the provider timed out"
	case errors.Is(err, errNoData), errors.As(err, &syntax), errors.As(err, &typ), errors.Is(err, io.ErrUnexpectedEOF):
		return "the provider's answer could not be read"
	}
	return "the provider could not be reached"
}

// providerError is a provider's answer that is not data.
type providerError struct {
	status int
	detail string
}

func (e *providerError) Error() string {
	switch e.status {
	case 401, 403:
		return "the provider refused the credentials" + e.detail
	case 429:
		return "the provider's rate limit was reached" + e.detail
	}
	return fmt.Sprintf("HTTP %d%s", e.status, e.detail)
}

var errNoData = errors.New("the provider's answer has no data")
