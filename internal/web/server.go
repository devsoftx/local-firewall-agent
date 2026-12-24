package web

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/agent"
	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
	"github.com/devsoftx/local-firewall-agent/internal/inventory"
	"github.com/devsoftx/local-firewall-agent/internal/rules"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// Store is the part of the store the dashboard reads and writes.
// *store.Store implements it.
type Store interface {
	User(ctx context.Context, name string) (store.UserRow, bool, error)
	UserCount(ctx context.Context) (int, error)
	SetPassword(ctx context.Context, user, hash string, at time.Time, actor, keep string) error
	CreateSession(ctx context.Context, r store.SessionRow) error
	Session(ctx context.Context, tokenHash string) (store.SessionRow, bool, error)
	TouchSession(ctx context.Context, tokenHash string, at time.Time) error
	EndSession(ctx context.Context, tokenHash string, audit *store.AuditEntry) error
	PruneSessions(ctx context.Context, created, seen time.Time) error
	AppendAudit(ctx context.Context, a store.AuditEntry) error
	AuditTail(ctx context.Context, limit int) ([]store.AuditEntry, error)

	Alerts(ctx context.Context, f store.AlertFilter) ([]store.AlertRow, error)
	Alert(ctx context.Context, id string) (store.AlertRow, bool, error)
	SetAlertFeedback(ctx context.Context, id, feedback string, at time.Time, actor string) error
	Devices(ctx context.Context) ([]store.Device, error)
	Device(ctx context.Context, mac string) (store.Device, bool, error)
	DeviceBaseline(ctx context.Context, mac string, limit int) ([]store.BaselineEntry, error)
	DeviceEvents(ctx context.Context, mac string, from, to time.Time, limit int) ([]store.StoredEvent, error)
	RecentEvents(ctx context.Context, since time.Time, limit int) ([]store.StoredEvent, error)
	RuleVersions(ctx context.Context, id string) ([]store.RuleVersion, error)
	PendingProposals(ctx context.Context, limit int) ([]store.RuleProposal, error)
	Proposal(ctx context.Context, id int64) (store.RuleProposal, bool, error)
	SetProposalStatus(ctx context.Context, id int64, status string, at time.Time, actor string) error
	ConnectorStates(ctx context.Context) ([]store.ConnectorState, error)
	SetConnectorEnabled(ctx context.Context, id string, enabled bool, at time.Time, actor string) error
	Rollups(ctx context.Context, from, to time.Time) ([]store.RollupRow, error)
	TopDevices(ctx context.Context, since time.Time, limit int) ([]store.Count, error)
	TopDestinations(ctx context.Context, since time.Time, limit int) ([]store.DestinationCount, error)
	AlertSeverities(ctx context.Context, since time.Time) ([]store.Count, error)
	Dispositions(ctx context.Context, since time.Time) ([]store.Count, error)
	RecentReviews(ctx context.Context, failed bool, limit int) ([]store.AgentReview, error)
	LLMUsageTotals(ctx context.Context, from, to time.Time) (calls int, tokens int64, err error)

	// The traffic history (SPEC section 12).
	TrafficDevices(ctx context.Context, from, to time.Time, limit int) ([]store.TrafficTotal, error)
	TrafficSeries(ctx context.Context, mac string, from, to time.Time, step time.Duration) ([]store.TrafficTotal, error)
	TrafficHosts(ctx context.Context, mac string, from, to time.Time, sort store.TrafficSort, limit int) ([]store.TrafficHost, error)
	TrafficHostDevices(ctx context.Context, remote string, from, to time.Time) ([]store.TrafficHost, error)
}

// Alerts changes alert states: the dispatcher.
type Alerts interface {
	SetState(ctx context.Context, id string, s alert.State, actor string) error
	Stats() alert.Stats
}

// Rules is the rule manager.
type Rules interface {
	Rules(ctx context.Context) ([]rules.Rule, []store.RuleRow, error)
	Put(ctx context.Context, actor string, rs ...rules.Rule) (*rules.RuleSet, error)
	SetEnabled(ctx context.Context, actor, id string, on bool) (*rules.RuleSet, error)
	AcceptSeed(ctx context.Context, actor, id string) (*rules.RuleSet, error)
	Seed(id string) (rules.Rule, bool)
}

// Inventory edits devices.
type Inventory interface {
	Edit(ctx context.Context, e inventory.DeviceEdit) (inventory.DeviceView, error)
	Snapshot() inventory.Stats
	// Network names the network of a public address, from the local IP
	// databases; nil for the home's own and unknown ones.
	Network(netip.Addr) *event.Remote
}

// Connectors is the connector registry.
type Connectors interface {
	IDs() []string
	Get(id string) (*intel.Connector, bool)
	SetEnabled(id string, on bool) error
}

// Health is the pipeline's state, for the overview and /api/v1/health.
type Health struct {
	Stages      map[string]any `json:"stages"`
	Warnings    []string       `json:"warnings"`
	ClockSynced bool           `json:"clock_synced"`
	Since       time.Time      `json:"since"`
}

// Options are the dashboard's settings and the parts of LFA it drives.
type Options struct {
	Config     *config.Config
	Store      Store
	Alerts     Alerts
	Rules      Rules
	Tier1      func() *rules.Engine
	Inventory  Inventory
	Connectors Connectors
	Feeds      func() []intel.FeedStatus // nil: none
	Agent      func() (agent.Stats, bool)
	Channels   []alert.Channel
	Health     func() Health
	Clock      event.Clock // wall time
	Logger     *slog.Logger
}

// Server is the dashboard (SPEC section 13).
type Server struct {
	o     Options
	cfg   config.Dashboard
	log   *slog.Logger
	now   func() time.Time
	host  netip.AddrPort // the bind address, accepted as Host beside cfg.Hosts
	cert  *certSource
	dummy string // a hash to check against for unknown users
	lim   *limiter
	views *views
	mux   *http.ServeMux
	cop   *http.CrossOriginProtection
}

// New returns a dashboard for o. It does not listen; call Serve.
func New(o Options) (*Server, error) {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Clock == nil {
		o.Clock = event.SystemClock{}
	}
	v, err := loadViews()
	if err != nil {
		return nil, err
	}
	host, err := netip.ParseAddrPort(o.Config.Dashboard.Bind)
	if err != nil {
		return nil, fmt.Errorf("dashboard.bind %q: %w", o.Config.Dashboard.Bind, err)
	}
	// An unknown user name is checked against this, so it takes as long as
	// a wrong password.
	dummy, err := HashPassword(context.Background(), "an unused password of some length")
	if err != nil {
		return nil, err
	}
	s := &Server{
		o: o, cfg: o.Config.Dashboard, log: o.Logger, now: o.Clock.Now, host: netip.AddrPortFrom(host.Addr().Unmap(), host.Port()),
		dummy: dummy, lim: newLimiter(o.Clock.Now), views: v, mux: http.NewServeMux(), cop: http.NewCrossOriginProtection(),
	}
	s.cert = &certSource{certPath: s.cfg.TLSCert, keyPath: s.cfg.TLSKey, hosts: s.cfg.Hosts, every: certCheck, log: s.log}
	s.cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
	}))
	for _, rt := range s.routes() {
		h := rt.h
		switch {
		case rt.public:
		case rt.method == http.MethodPost:
			h = s.authed(s.csrf(h))
		default:
			h = s.authed(h)
		}
		s.mux.Handle(rt.method+" "+rt.pattern, h)
	}
	return s, nil
}

// Handler is the whole dashboard: security headers, the Host check,
// cross-origin protection, then the routes.
func (s *Server) Handler() http.Handler {
	return s.headers(s.hostCheck(s.cop.Handler(s.mux)))
}

// Serve listens on the bind address with TLS until ctx ends.
func (s *Server) Serve(ctx context.Context) error {
	ap, err := netip.ParseAddrPort(s.cfg.Bind)
	if err != nil || !ap.Addr().Unmap().IsPrivate() {
		return fmt.Errorf("dashboard.bind %q: must be an RFC 1918 or IPv6 ULA address (SPEC section 13)", s.cfg.Bind)
	}
	cert, fp, err := LoadCertificate(s.cfg.TLSCert, s.cfg.TLSKey, s.o.Config.DataDir, ap.Addr(), s.cfg.Hosts, s.now())
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", s.cfg.Bind)
	if err != nil {
		return fmt.Errorf("dashboard: %w", err)
	}
	return s.serve(ctx, ln, cert, fp)
}

func (s *Server) serve(ctx context.Context, ln net.Listener, cert tls.Certificate, fp string) error {
	s.cert.cur.Store(&cert)
	s.cert.checkNames()
	srv := &http.Server{
		Handler:           s.Handler(),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.cert.get},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute, // the dry run can take a while
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	n, _ := s.o.Store.UserCount(ctx)
	s.log.Info("dashboard on", "url", "https://"+s.cfg.Bind+"/", "hosts", s.cfg.Hosts, "certificate_sha256", fp, "users", n)
	if n == 0 {
		s.log.Warn("the dashboard has no user yet: run lfa admin set-password")
	}
	go s.pruneSessions(ctx)
	go s.watchCertificate(ctx)
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(ln, "", "") }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
		<-done
		return nil
	}
}

func (s *Server) watchCertificate(ctx context.Context) {
	t := time.NewTicker(s.cert.every)
	defer t.Stop()
	for {
		s.cert.check(s.now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// health is the pipeline's health with the dashboard's own warning.
func (s *Server) health() Health {
	var h Health
	if s.o.Health != nil {
		h = s.o.Health()
	}
	if w := s.cert.warning(s.now()); w != "" {
		h.Warnings = append(slices.Clip(h.Warnings), w)
	}
	return h
}

func (s *Server) pruneSessions(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		now := s.now()
		if err := s.o.Store.PruneSessions(ctx, now.Add(-s.cfg.SessionMax), now.Add(-s.cfg.SessionIdle)); err != nil && ctx.Err() == nil {
			s.log.Warn("expired sessions not pruned", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// csp is the Content-Security-Policy (SPEC section 13): scripts and styles
// from the dashboard's own files only, nothing inline, no framing.
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; " +
	"form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

func (s *Server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-store")
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		next.ServeHTTP(w, r)
	})
}

// maxBody bounds a request body: a form, or a rule being edited.
const maxBody = 256 << 10

// hostCheck accepts only requests for the bind address and the configured
// names, so a page that
// gets a browser to resolve its own name to the Pi (DNS rebinding) is
// refused. Addresses compare as addresses: a browser leaves out port 443,
// and IPv6 may be written more than one way.
func (s *Server) hostCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.hostOK(r.Host) {
			http.Error(w, "unknown host", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) hostOK(h string) bool {
	if ap, err := netip.ParseAddrPort(h); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()) == s.host
	}
	// A configured name is good with any port: what stops rebinding is that
	// the name is the owner's, and a redirect from 443 changes the port.
	name := h
	if n, _, err := net.SplitHostPort(h); err == nil {
		name = n
	}
	if slices.Contains(s.cfg.Hosts, strings.ToLower(strings.TrimSuffix(name, "."))) {
		return true
	}
	// No port: the scheme's default.
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(h, "["), "]"))
	return err == nil && a.Unmap() == s.host.Addr() && s.host.Port() == 443
}

// Cookies. The __Host- prefix makes the browser keep them to this origin,
// Secure, with Path=/.
const (
	sessionCookie = "__Host-lfa_session"
	loginCookie   = "__Host-lfa_login"
)

type sessionKey struct{}

// session is the signed-in user of a request.
type session struct {
	user, csrf, hash string
}

func sessionOf(r *http.Request) *session {
	s, _ := r.Context().Value(sessionKey{}).(*session)
	return s
}

// authed admits requests with a live session; others go to the login page
// (pages) or get 401 (the API).
func (s *Server) authed(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, err := s.lookupSession(r)
		if err != nil {
			s.log.Error("session lookup failed", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if sess == nil {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "not signed in"})
				return
			}
			if r.Method != http.MethodGet {
				http.Error(w, "not signed in", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, sess)))
	})
}

// lookupSession returns the request's live session, or nil. An expired
// session is deleted; a live one is touched at most once a minute.
func (s *Server) lookupSession(r *http.Request) (*session, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" || len(c.Value) > 64 {
		return nil, nil
	}
	h := tokenHash(c.Value)
	row, ok, err := s.o.Store.Session(r.Context(), h)
	if err != nil || !ok {
		return nil, err
	}
	now := s.now()
	if now.Sub(row.Created) > s.cfg.SessionMax || now.Sub(row.LastSeen) > s.cfg.SessionIdle {
		if err := s.o.Store.EndSession(context.WithoutCancel(r.Context()), h, nil); err != nil {
			s.log.Warn("expired session not deleted", "err", err)
		}
		return nil, nil
	}
	if now.Sub(row.LastSeen) > time.Minute {
		if err := s.o.Store.TouchSession(r.Context(), h, now); err != nil {
			s.log.Warn("session not touched", "err", err)
		}
	}
	return &session{user: row.User, csrf: row.CSRF, hash: h}, nil
}

// csrf checks a state-changing request's token (SPEC section 13): the
// form field csrf, or the X-CSRF-Token header HTMX sends. Cross-origin
// requests are already refused by Go's CrossOriginProtection.
func (s *Server) csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := sessionOf(r)
		tok := r.Header.Get("X-CSRF-Token")
		if tok == "" {
			tok = r.PostFormValue("csrf")
		}
		if sess == nil || !sameToken(tok, sess.csrf) {
			http.Error(w, "missing or wrong CSRF token", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// clientIP is the request's peer address (no proxy is in front).
func clientIP(r *http.Request) string {
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ap.Addr().Unmap().String()
	}
	return "unknown"
}

// clientKey is the rate limiter's key for the client: its IPv4 address, or
// its IPv6 /64, since one host can take any address in its prefix.
func clientKey(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return "ip:unknown"
	}
	a := ap.Addr().Unmap()
	if a.Is6() {
		return "ip:" + netip.PrefixFrom(a, 64).Masked().String()
	}
	return "ip:" + a.String()
}

// maxLoginBody bounds a sign-in form: a user name, a password and a token.
const maxLoginBody = 4 << 10

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	tok, err := newToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Value: tok, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: 600})
	n, _ := s.o.Store.UserCount(r.Context())
	s.render(w, r, http.StatusOK, "login", page{Title: "Sign in", CSRF: tok, Data: map[string]any{"NoUser": n == 0}})
}

// loginFailed is the one message for every refused login, so it tells
// nothing about which part was wrong.
const loginFailed = "Wrong user name or password."

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
	c, err := r.Cookie(loginCookie)
	if err != nil || !sameToken(r.PostFormValue("csrf"), c.Value) {
		http.Error(w, "missing or wrong CSRF token; reload the sign-in page", http.StatusForbidden)
		return
	}
	user, pass := r.PostFormValue("user"), r.PostFormValue("password")
	ip := clientIP(r)
	fail := func(status int, msg string) {
		s.render(w, r, status, "login", page{Title: "Sign in", CSRF: c.Value, Error: msg})
	}
	// A name that cannot be a user is not a key: it counts against the
	// client only, and is neither logged nor audited.
	valid := ValidUserName(user) && len(pass) <= MaxPassword
	keys := []string{clientKey(r)}
	if valid {
		keys = append(keys, "user:"+user)
	}
	if wait, ok := s.lim.begin(keys...); !ok {
		w.Header().Set("Retry-After", fmt.Sprint(int(wait.Seconds())+1))
		fail(http.StatusTooManyRequests, "Too many failed sign-ins. Try again later.")
		return
	}
	if !valid {
		s.failedLogin(ctx, keys, ip, false)
		fail(http.StatusUnauthorized, loginFailed)
		return
	}
	u, exists, err := s.o.Store.User(ctx, user)
	if err != nil {
		s.lim.end(attemptNotChecked, keys...)
		s.fail(w, r, err)
		return
	}
	hash := u.Hash
	if !exists {
		hash = s.dummy
	}
	good, err := verifyPassword(ctx, pass, hash)
	switch {
	case err != nil && notChecked(err):
		s.lim.end(attemptNotChecked, keys...)
		w.Header().Set("Retry-After", "2")
		fail(http.StatusServiceUnavailable, ErrBusy.Error())
		return
	case err != nil && exists:
		s.log.Error("stored password hash unusable", "user", user, "err", err)
	}
	if !exists || !good {
		s.failedLogin(ctx, keys, ip, exists)
		fail(http.StatusUnauthorized, loginFailed)
		return
	}
	s.lim.end(attemptSucceeded, keys...)
	tok, err1 := newToken()
	csrf, err2 := newToken()
	if err1 != nil || err2 != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	now := s.now()
	if err := s.o.Store.CreateSession(context.WithoutCancel(ctx), store.SessionRow{
		TokenHash: tokenHash(tok), User: u.Name, CSRF: csrf, Created: now, LastSeen: now, Client: ip,
	}); err != nil {
		s.log.Error("session not stored", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode})
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Value: "", Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
	s.log.Info("dashboard sign-in", "user", u.Name, "client", ip)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// failedLogin ends an attempt as failed. A lockout it starts is logged,
// and audited for a client or an existing user: names that are no user
// cannot fill the audit log, which is kept forever.
func (s *Server) failedLogin(ctx context.Context, keys []string, ip string, userExists bool) {
	s.log.Warn("dashboard sign-in failed", "client", ip)
	for _, k := range s.lim.end(attemptFailed, keys...) {
		s.log.Warn("dashboard sign-in locked out", "key", k)
		if strings.HasPrefix(k, "user:") && !userExists {
			continue
		}
		if err := s.o.Store.AppendAudit(context.WithoutCancel(ctx), store.AuditEntry{
			TS: s.now(), Actor: "system", Action: store.ActionLockout, Target: k,
		}); err != nil {
			s.log.Error("audit entry not stored", "err", err)
		}
	}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	if err := s.o.Store.EndSession(context.WithoutCancel(r.Context()), sess.hash, &store.AuditEntry{
		TS: s.now(), Actor: sess.user, Action: store.ActionLogout, Target: sess.user,
	}); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// errStatus maps an error to an HTTP status. Errors not known to be the
// request's fault are internal (500), and logged.
func errStatus(err error) int {
	switch {
	case errors.Is(err, errBadQuery):
		return http.StatusBadRequest
	case errors.Is(err, store.ErrNoAlert), errors.Is(err, store.ErrNoProposal), errors.Is(err, inventory.ErrNoDevice),
		errors.Is(err, rules.ErrNoRule), errors.Is(err, store.ErrNoUser):
		return http.StatusNotFound
	case errors.Is(err, store.ErrAlertClosed):
		return http.StatusConflict
	case errors.Is(err, inventory.ErrInvalid), errors.Is(err, rules.ErrInvalid), errors.Is(err, alert.ErrUnknownState):
		return http.StatusUnprocessableEntity
	case errors.Is(err, inventory.ErrNotRunning), errors.Is(err, ErrBusy):
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}
