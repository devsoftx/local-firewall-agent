package intel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// Test hosts besides the providers' (SPEC section 16: tests never touch
// the network; every name below is served by fakeNet).
var testHosts = []string{
	"threatfox-api.abuse.ch", "urlhaus-api.abuse.ch", "feodotracker.abuse.ch", "mb-api.abuse.ch",
	"api.abuseipdb.com", "www.cisa.gov", "standards-oui.ieee.org", "services.nvd.nist.gov",
	"github.com", "release-assets.githubusercontent.com",
	"allowed.example", "other.example", "lan.example", "evil.example",
}

// publicTestAddr is where fakeNet's names resolve unless a test says
// otherwise: a documentation address, which the dialer treats as public.
var publicTestAddr = netip.MustParseAddr("203.0.113.80")

// Secrets the test registry reads.
var testSecrets = map[string]string{
	"ABUSECH_AUTH_KEY": "tk-abusech-0123456789",
	"ABUSEIPDB_KEY":    "tk-abuseipdb-0123456789",
}

// fakeNet is the internet as tests see it: one TLS server whose
// certificate covers testHosts, a resolver, and a connect hook that sends
// every checked connection to that server.
type fakeNet struct {
	t     *testing.T
	srv   *httptest.Server
	roots *x509.CertPool

	mu      sync.Mutex
	routes  map[string]http.HandlerFunc // "host/path"
	hits    map[string]int
	dialed  []string            // the addresses the dialer connected to
	resolve map[string][]string // host -> addresses; absent: publicTestAddr
	resErr  map[string]error    // host -> resolution error
	headers []http.Header       // every request's headers
	queries []string            // every request's raw query
}

func newFakeNet(t *testing.T) *fakeNet {
	t.Helper()
	n := &fakeNet{t: t, routes: map[string]http.HandlerFunc{}, hits: map[string]int{}, resolve: map[string][]string{}, resErr: map[string]error{}}
	cert, roots := testCertificate(t, testHosts)
	n.roots = roots
	n.srv = httptest.NewUnstartedServer(http.HandlerFunc(n.serve))
	n.srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	n.srv.Config.ErrorLog = log.New(io.Discard, "", 0) // TLS handshakes the tests abort on purpose
	n.srv.StartTLS()
	t.Cleanup(n.srv.Close)
	return n
}

func (n *fakeNet) serve(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	key := host + r.URL.Path
	n.mu.Lock()
	n.hits[key]++
	n.headers = append(n.headers, r.Header.Clone())
	n.queries = append(n.queries, r.URL.RawQuery)
	h := n.routes[key]
	n.mu.Unlock()
	if h == nil {
		http.Error(w, "no such fixture: "+key, http.StatusNotFound)
		return
	}
	h(w, r)
	if r.Context().Err() != nil {
		// The client gave up. Returning would answer 200, and a client
		// still closing its TLS connection takes that as the response.
		panic(http.ErrAbortHandler)
	}
}

// handle serves h at "host/path".
func (n *fakeNet) handle(hostPath string, h http.HandlerFunc) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.routes[hostPath] = h
}

// serveBytes serves body with status at "host/path".
func (n *fakeNet) serveBytes(hostPath string, status int, body []byte) {
	n.handle(hostPath, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		w.Write(body)
	})
}

// serveFile serves a testdata/intel fixture with 200.
func (n *fakeNet) serveFile(hostPath, name string) {
	n.serveBytes(hostPath, http.StatusOK, fixture(n.t, name))
}

func (n *fakeNet) hitCount(hostPath string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.hits[hostPath]
}

func (n *fakeNet) totalHits() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	total := 0
	for _, v := range n.hits {
		total += v
	}
	return total
}

// lastRequest returns the last request's headers and raw query.
func (n *fakeNet) lastRequest() (http.Header, string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.headers) == 0 {
		return nil, ""
	}
	return n.headers[len(n.headers)-1], n.queries[len(n.queries)-1]
}

// allHeaders returns every request's headers.
func (n *fakeNet) allHeaders() []http.Header {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]http.Header(nil), n.headers...)
}

func (n *fakeNet) dialedAddrs() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.dialed...)
}

// setResolve makes host resolve to addrs.
func (n *fakeNet) setResolve(host string, addrs ...string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.resolve[host] = addrs
}

// failResolve makes resolving host fail with err.
func (n *fakeNet) failResolve(host string, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.resErr[host] = err
}

func (n *fakeNet) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	if !strings.HasSuffix(host, ".") {
		n.t.Errorf("resolving %q: names are resolved fully qualified", host)
	}
	host = strings.TrimSuffix(host, ".")
	n.mu.Lock()
	list, ok := n.resolve[host]
	rerr := n.resErr[host]
	n.mu.Unlock()
	if rerr != nil {
		return nil, rerr
	}
	if !ok {
		return []netip.Addr{publicTestAddr}, nil
	}
	var out []netip.Addr
	for _, s := range list {
		a := netip.MustParseAddr(s)
		if network == "ip4" && !a.Unmap().Is4() || network == "ip6" && a.Unmap().Is4() {
			continue
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return out, nil
}

// connect records the checked address and connects to the test server.
func (n *fakeNet) connect(ctx context.Context, network, addr string) (net.Conn, error) {
	n.mu.Lock()
	n.dialed = append(n.dialed, addr)
	n.mu.Unlock()
	var d net.Dialer
	return d.DialContext(ctx, "tcp", n.srv.Listener.Addr().String())
}

// dialerConfig is a DialerConfig that reaches only fakeNet.
func (n *fakeNet) dialerConfig(hosts ...Host) DialerConfig {
	return DialerConfig{
		Hosts: hosts, Resolver: n, Connect: n.connect, RootCAs: n.roots,
		Synced: func() (bool, error) { return true, nil }, Logger: discardLogger(),
	}
}

// registry builds the default registry with the test secrets, reaching
// only fakeNet. edit, when set, changes the connectors first.
func (n *fakeNet) registry(edit func([]config.Connector) []config.Connector) *Registry {
	n.t.Helper()
	cs := config.DefaultConnectors()
	if edit != nil {
		cs = edit(cs)
	}
	reg, err := NewRegistry(cs, RegistryOptions{
		Getenv: func(k string) string { return testSecrets[k] },
		Dialer: n.dialerConfig(),
	})
	if err != nil {
		n.t.Fatal(err)
	}
	return reg
}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// logBuffer is a logger whose output tests can read.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (l *logBuffer) logger() *slog.Logger { return slog.New(slog.NewJSONHandler(l, nil)) }

// testCertificate makes a CA and a server certificate for names.
func testCertificate(t *testing.T, names []string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "LFA test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// openStore opens a store in a temporary directory.
func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), store.FileName), store.Options{
		PriorityQueue: 16, BulkQueue: 16, BatchWait: 5 * time.Millisecond, Logger: discardLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func readFixture(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join("..", "..", "testdata", "intel", name))
}

// fixture reads testdata/intel/name.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := readFixture(name)
	if err != nil {
		t.Fatalf("%v (regenerate with go test ./internal/intel -run TestFixtures -update)", err)
	}
	return b
}

// staticInternal is an Internal of fixed prefixes.
type staticInternal []netip.Prefix

func (s staticInternal) Contains(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range s {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// wallClock is a manual clock for the syncer and lookups.
func wallClock(t time.Time) *event.ManualClock { return event.NewManualClock(t) }

var t0 = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
