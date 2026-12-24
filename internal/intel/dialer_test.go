package intel

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAddrClass(t *testing.T) {
	internal := staticInternal{netip.MustParsePrefix("2001:db8:1234::/48")} // the home's public IPv6 prefix
	for addr, want := range map[string]string{
		"203.0.113.9":       addrOK, // documentation ranges stand for the internet in tests
		"2001:db8:ffff::1":  addrOK,
		"8.8.8.8":           addrOK,
		"2606:4700::1111":   addrOK,
		"10.1.2.3":          addrPrivate,
		"172.16.0.1":        addrPrivate,
		"192.168.1.10":      addrPrivate,
		"fd00::1":           addrPrivate,
		"127.0.0.1":         addrLoopback,
		"::1":               addrLoopback,
		"169.254.1.1":       addrLinkLocal,
		"fe80::1":           addrLinkLocal,
		"fe80::1%eth0":      addrZoned,
		"0.0.0.0":           addrUnspecified,
		"::":                addrUnspecified,
		"224.0.0.251":       addrMulticast,
		"ff02::fb":          addrMulticast,
		"255.255.255.255":   addrMulticast,
		"100.64.0.1":        addrReserved, // carrier-grade NAT
		"0.1.2.3":           addrReserved,
		"198.18.0.1":        addrReserved,
		"240.0.0.1":         addrReserved,
		"192.0.0.170":       addrReserved,
		"::ffff:10.255.0.1": addrPrivate,  // IPv4-mapped
		"::ffff:8.8.8.8":    addrOK,       // IPv4-mapped, public
		"64:ff9b::aff:1":    addrPrivate,  // NAT64 of 10.255.0.1
		"64:ff9b::808:808":  addrOK,       // NAT64 of 8.8.8.8
		"64:ff9b:1::1":      addrReserved, // local-use NAT64
		"2002:c0a8:101::1":  addrPrivate,  // 6to4 of 192.168.1.1
		"::10.255.0.1":      addrReserved, // IPv4-compatible
		"fec0::1":           addrReserved, // site-local
		"3fff::1":           addrOK,       // documentation, in 2000::/3
		"2001:2::1":         addrReserved, // benchmarking
		"2001:10::1":        addrReserved, // ORCHID
		"2001:20::1":        addrReserved, // ORCHIDv2
		"4000::1":           addrReserved, // outside the global unicast space
		"2001:db8:1234::5":  addrInternal, // learned home prefix
		"::ffff:127.0.0.1":  addrLoopback,
		"64:ff9b::7f00:1":   addrLoopback,
	} {
		if got := addrClass(netip.MustParseAddr(addr), internal); got != want {
			t.Errorf("addrClass(%s) = %q, want %q", addr, got, want)
		}
	}
	if addrClass(netip.Addr{}, nil) != addrInvalid {
		t.Error("the zero address is not invalid")
	}
}

// TestInvariant_I4: outbound connections only reach allowlisted hosts, at
// public addresses outside internal_networks, and only over TLS, unless the
// host is a LAN notifier (SPEC section 3, I4; section 9).
func TestInvariant_I4(t *testing.T) {
	n := newFakeNet(t)
	n.serveBytes("allowed.example/ok", http.StatusOK, []byte("fine"))
	n.serveBytes("lan.example/hook", http.StatusOK, []byte("lan"))
	cfg := n.dialerConfig(Host{Name: "allowed.example"}, Host{Name: "other.example"}, Host{Name: "lan.example", LAN: true},
		Host{Name: "203.0.113.99"}, Host{Name: "192.168.1.50"})
	cfg.InternalNetworks = []netip.Prefix{netip.MustParsePrefix("2001:db8:1234::/48")}
	d, err := NewDialer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	t.Run("hosts outside the allowlist are refused before resolving", func(t *testing.T) {
		before := len(n.dialedAddrs())
		for _, addr := range []string{"evil.example:443", "allowed.example.evil.example:443", "ALLOWED.EXAMPLE.:443"} {
			_, err := d.DialContext(ctx, "tcp", addr)
			if addr == "ALLOWED.EXAMPLE.:443" { // case and a trailing dot do not matter
				if err != nil {
					t.Errorf("%s: %v", addr, err)
				}
				continue
			}
			if !errors.Is(err, ErrHostNotAllowed) {
				t.Errorf("%s: err = %v, want ErrHostNotAllowed", addr, err)
			}
		}
		if got := len(n.dialedAddrs()) - before; got != 1 {
			t.Errorf("%d connections made, want 1", got)
		}
	})

	t.Run("private, loopback, link-local and configured internal addresses are refused", func(t *testing.T) {
		for _, addrs := range [][]string{
			{"10.255.0.5"}, {"172.20.1.1"}, {"192.168.1.10"}, {"fd12:3456::1"}, {"127.0.0.1"}, {"::1"},
			{"169.254.169.254"}, {"fe80::1"}, {"::ffff:10.255.0.1"}, {"64:ff9b::c0a8:101"}, {"2002:a00:1::1"},
			{"100.64.1.1"}, {"0.0.0.0"}, {"224.0.0.1"}, {"ff02::1"},
			{"2001:db8:1234::5"},             // the home's own public IPv6 prefix, set in internal_networks
			{"203.0.113.80", "192.168.1.10"}, // one bad address taints the name (DNS rebinding)
		} {
			n.setResolve("other.example", addrs...)
			before := len(n.dialedAddrs())
			_, err := d.DialContext(ctx, "tcp", "other.example:443")
			if !errors.Is(err, ErrAddressForbidden) {
				t.Errorf("other.example -> %v: err = %v, want ErrAddressForbidden", addrs, err)
			}
			if len(n.dialedAddrs()) != before {
				t.Errorf("other.example -> %v: a connection was made", addrs)
			}
		}
		if _, err := d.DialContext(ctx, "tcp", "192.168.1.50:443"); !errors.Is(err, ErrAddressForbidden) {
			t.Errorf("an allowlisted private IP literal: err = %v", err)
		}
	})

	t.Run("the address checked is the address connected to", func(t *testing.T) {
		n.setResolve("other.example", "198.51.100.7")
		conn, err := d.DialContext(ctx, "tcp", "other.example:8443")
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		got := n.dialedAddrs()
		if last := got[len(got)-1]; last != "198.51.100.7:8443" {
			t.Errorf("connected to %s", last)
		}
		if conn, err := d.DialContext(ctx, "tcp", "203.0.113.99:443"); err != nil {
			t.Errorf("an allowlisted public IP literal: %v", err)
		} else {
			conn.Close()
		}
	})

	t.Run("a LAN notifier may reach the LAN, when its connection asks", func(t *testing.T) {
		n.setResolve("lan.example", "192.168.1.20")
		defer n.setResolve("lan.example")
		conn, err := d.DialContext(WithLAN(ctx), "tcp", "lan.example:8123")
		if err != nil {
			t.Fatalf("lan notifier: %v", err)
		}
		conn.Close()
		// A connection for something else (a connector that shares the
		// name) gets no such leeway.
		if _, err := d.DialContext(ctx, "tcp", "lan.example:8123"); !errors.Is(err, ErrAddressForbidden) {
			t.Errorf("a LAN host without WithLAN: err = %v", err)
		}
		n.setResolve("lan.example", "224.0.0.1")
		if _, err := d.DialContext(WithLAN(ctx), "tcp", "lan.example:8123"); !errors.Is(err, ErrAddressForbidden) {
			t.Errorf("lan notifier to multicast: err = %v", err)
		}
	})

	t.Run("only TCP", func(t *testing.T) {
		if _, err := d.DialContext(ctx, "udp", "allowed.example:53"); err == nil {
			t.Error("UDP was dialed")
		}
	})

	hosts := []string{"allowed.example", "other.example", "lan.example"}
	client := d.HTTPClient(ClientOptions{Hosts: hosts, Timeout: 5 * time.Second})
	lanClient := d.HTTPClient(ClientOptions{Hosts: []string{"lan.example"}, LAN: true, Timeout: 5 * time.Second})
	get := func(url string) (string, error) {
		resp, err := client.Get(url)
		if err != nil {
			return "", err
		}
		b, err := ReadBody(resp, 1<<10)
		return string(b), err
	}

	t.Run("HTTPS to an allowlisted host works", func(t *testing.T) {
		if body, err := get("https://allowed.example/ok"); err != nil || body != "fine" {
			t.Fatalf("body %q, err %v", body, err)
		}
	})

	t.Run("plain HTTP only to a LAN notifier", func(t *testing.T) {
		if _, err := get("http://allowed.example/ok"); !errors.Is(err, ErrPlainHTTP) {
			t.Errorf("plain HTTP to a public host: err = %v", err)
		}
		if _, err := get("ftp://allowed.example/ok"); err == nil {
			t.Error("an ftp URL was fetched")
		}
		// From a LAN client to a LAN notifier the request goes out (the test
		// server speaks TLS, so the exchange itself then fails); from
		// another client it does not.
		n.setResolve("lan.example", "192.168.1.20")
		if _, err := get("http://lan.example/hook"); !errors.Is(err, ErrPlainHTTP) {
			t.Errorf("plain HTTP to a LAN host from a non-LAN client: %v", err)
		}
		before := len(n.dialedAddrs())
		if resp, err := lanClient.Get("http://lan.example:8123/hook"); errors.Is(err, ErrPlainHTTP) {
			t.Errorf("plain HTTP to a LAN notifier: %v", err)
		} else if err == nil {
			resp.Body.Close()
		}
		if got := n.dialedAddrs(); len(got) != before+1 || got[len(got)-1] != "192.168.1.20:8123" {
			t.Errorf("plain HTTP to a LAN notifier connected to %v", got[before:])
		}
		// A public address is a home one only when internal_networks says so.
		n.setResolve("lan.example", "2001:db8:1234::20")
		if resp, err := lanClient.Get("http://lan.example:8123/hook"); errors.Is(err, ErrPlainHTTP) {
			t.Errorf("plain HTTP to a LAN notifier in internal_networks: %v", err)
		} else if err == nil {
			resp.Body.Close()
		}
		if got := n.dialedAddrs(); got[len(got)-1] != "[2001:db8:1234::20]:8123" {
			t.Errorf("plain HTTP to a LAN notifier in internal_networks connected to %v", got[before:])
		}
		before = len(n.dialedAddrs())
		for _, a := range []string{
			"2001:db8:5678::20",                     // public, outside internal_networks
			"64:ff9b::c0a8:114", "2002:c0a8:114::1", // 192.168.1.20 behind a translator that may be anywhere
		} {
			n.setResolve("lan.example", a)
			if resp, err := lanClient.Get("http://lan.example:8123/hook"); !errors.Is(err, ErrPlainHTTP) {
				if err == nil {
					resp.Body.Close()
				}
				t.Errorf("plain HTTP to %s: %v, want ErrPlainHTTP", a, err)
			}
		}
		if got := n.dialedAddrs(); len(got) != before {
			t.Errorf("plain HTTP left the home for %v", got[before:])
		}
		n.setResolve("lan.example")
	})

	t.Run("proxy variables are ignored", func(t *testing.T) {
		t.Setenv("HTTPS_PROXY", "http://proxy.example:3128")
		t.Setenv("HTTP_PROXY", "http://proxy.example:3128")
		t.Setenv("ALL_PROXY", "socks5://proxy.example:1080")
		fresh := d.HTTPClient(ClientOptions{Hosts: hosts})
		resp, err := fresh.Get("https://allowed.example/ok")
		if err != nil {
			t.Fatalf("with proxy variables set: %v", err)
		}
		resp.Body.Close()
		got := n.dialedAddrs()
		if last := got[len(got)-1]; last != "203.0.113.80:443" {
			t.Errorf("connected to %s, not the host itself", last)
		}
	})

	t.Run("redirects are checked like requests", func(t *testing.T) {
		n.handle("allowed.example/to-evil", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example/x", http.StatusFound)
		})
		n.handle("allowed.example/to-plain", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://lan.example/hook", http.StatusFound)
		})
		n.handle("allowed.example/to-other", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://allowed.example/ok", http.StatusFound)
		})
		if _, err := get("https://allowed.example/to-evil"); !errors.Is(err, ErrHostNotAllowed) {
			t.Errorf("redirect to a host outside the allowlist: err = %v", err)
		}
		if _, err := get("https://allowed.example/to-plain"); err == nil || !strings.Contains(err.Error(), "plain HTTP") {
			t.Errorf("redirect from HTTPS to plain HTTP: err = %v", err)
		}
		if body, err := get("https://allowed.example/to-other"); err != nil || body != "fine" {
			t.Errorf("redirect within the allowlist: %q, %v", body, err)
		}
		if n.hitCount("evil.example/x") != 0 {
			t.Error("the redirect target outside the allowlist was reached")
		}
	})

	t.Run("a connector's client reaches its own hosts only", func(t *testing.T) {
		for _, c := range []*http.Client{d.HTTPClient(ClientOptions{Hosts: []string{"other.example"}}), d.HTTPClient(ClientOptions{})} {
			resp, err := c.Get("https://allowed.example/ok")
			if !errors.Is(err, ErrHostNotAllowed) {
				if resp != nil {
					resp.Body.Close()
				}
				t.Errorf("err = %v", err)
			}
		}
	})

	t.Run("HTTPS on port 443 only", func(t *testing.T) {
		if _, err := get("https://allowed.example:8443/ok"); err == nil || !strings.Contains(err.Error(), "only 443") {
			t.Errorf("port 8443: err = %v", err)
		}
		if body, err := get("https://allowed.example:443/ok"); err != nil || body != "fine" {
			t.Errorf("an explicit 443: %q, %v", body, err)
		}
	})

	t.Run("redirects carry no Referer, and no credentials to another host", func(t *testing.T) {
		var mu sync.Mutex
		seen := map[string]http.Header{}
		record := func(name string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen[name] = r.Header.Clone()
				mu.Unlock()
				w.Write([]byte("ok"))
			}
		}
		n.handle("other.example/land", record("other"))
		n.handle("allowed.example/land", record("same"))
		n.handle("allowed.example/secret-path/away", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://other.example/land", http.StatusFound)
		})
		n.handle("allowed.example/secret-path/stay", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://allowed.example/land", http.StatusFound)
		})
		keyed := d.HTTPClient(ClientOptions{Hosts: hosts, Credentials: []string{"Auth-Key"}})
		for _, path := range []string{"away", "stay"} {
			req, _ := http.NewRequest(http.MethodGet, "https://allowed.example/secret-path/"+path, nil)
			req.Header.Set("Auth-Key", "tk-redirect")
			resp, err := keyed.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
		}
		mu.Lock()
		defer mu.Unlock()
		if h := seen["other"]; h.Get("Auth-Key") != "" || h.Get("Referer") != "" {
			t.Errorf("another host got Auth-Key %q, Referer %q", h.Get("Auth-Key"), h.Get("Referer"))
		}
		if h := seen["same"]; h.Get("Auth-Key") != "tk-redirect" || h.Get("Referer") != "" {
			t.Errorf("the same host got Auth-Key %q, Referer %q", h.Get("Auth-Key"), h.Get("Referer"))
		}
	})

	t.Run("responses are capped", func(t *testing.T) {
		n.serveBytes("allowed.example/big", http.StatusOK, []byte(strings.Repeat("x", 4096)))
		if _, err := get("https://allowed.example/big"); !errors.Is(err, ErrTooLarge) {
			t.Errorf("err = %v, want ErrTooLarge", err)
		}
		n.handle("allowed.example/chunked", func(w http.ResponseWriter, _ *http.Request) {
			for range 8 {
				w.Write([]byte(strings.Repeat("y", 512)))
				w.(http.Flusher).Flush() // no Content-Length: the cap applies while reading
			}
		})
		if _, err := get("https://allowed.example/chunked"); !errors.Is(err, ErrTooLarge) {
			t.Errorf("chunked: err = %v, want ErrTooLarge", err)
		}
	})

	t.Run("every request times out", func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		n.handle("allowed.example/slow", func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		})
		quick := d.HTTPClient(ClientOptions{Hosts: hosts, Timeout: 200 * time.Millisecond})
		start := time.Now()
		resp, err := quick.Get("https://allowed.example/slow")
		if err == nil {
			resp.Body.Close()
			t.Fatal("a stalled response did not time out")
		}
		if time.Since(start) > 3*time.Second {
			t.Errorf("the timeout took %s", time.Since(start))
		}
	})
}

func TestDialerWaitsForTheClock(t *testing.T) {
	n := newFakeNet(t)
	synced := false
	cfg := n.dialerConfig(Host{Name: "allowed.example"})
	cfg.Synced = func() (bool, error) { return synced, nil }
	d, err := NewDialer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.DialContext(context.Background(), "tcp", "allowed.example:443"); !errors.Is(err, ErrClockUnsynced) {
		t.Fatalf("err = %v, want ErrClockUnsynced", err)
	}
	if len(n.dialedAddrs()) != 0 {
		t.Fatal("connected before the clock was synchronized")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := d.WaitForClock(ctx, 5*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitForClock = %v", err)
	}
	synced = true
	if err := d.WaitForClock(context.Background(), 5*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	// When the kernel cannot be asked, connections go ahead (and say so).
	cfg.Synced = func() (bool, error) { return false, errors.New("EPERM") }
	d2, _ := NewDialer(cfg)
	conn, err := d2.DialContext(context.Background(), "tcp", "allowed.example:443")
	if err != nil {
		t.Fatalf("clock status unknown: %v", err)
	}
	conn.Close()
}

func TestNewDialerRefusesBadHosts(t *testing.T) {
	for _, h := range []string{"", "a b.example", "fe80::1%eth0", "-x.example", "x..example", strings.Repeat("a", 64) + ".example"} {
		if _, err := NewDialer(DialerConfig{Hosts: []Host{{Name: h}}}); err == nil {
			t.Errorf("host %q accepted", h)
		}
	}
}

// TestInvariant_I4_Registry: every connector's client goes through the
// one dialer and reaches only that connector's hosts.
func TestInvariant_I4_Registry(t *testing.T) {
	n := newFakeNet(t)
	reg := n.registry(nil)
	d := reg.Dialer()
	for _, id := range reg.IDs() {
		c, _ := reg.Get(id)
		for _, h := range c.Hosts {
			if _, ok := d.Allowed(h); !ok {
				t.Errorf("%s: host %s is not in the dialer's allowlist", id, h)
			}
		}
		// Another connector's host is out of reach for this client.
		req, _ := http.NewRequest(http.MethodGet, "https://allowed.example/", nil)
		if resp, err := c.client.Do(req); !errors.Is(err, ErrHostNotAllowed) {
			if resp != nil {
				resp.Body.Close()
			}
			t.Errorf("%s: a host outside the registry: err = %v", id, err)
		}
	}
	if got := d.Hosts(); len(got) != 10 {
		t.Errorf("allowlist = %v, want the 10 default connector hosts", got)
	}
	before := d.Stats().Dials
	n.serveBytes("www.cisa.gov/x", http.StatusOK, []byte("{}"))
	c, _ := reg.Get("cisa_kev")
	if _, err := c.get(context.Background(), "https://www.cisa.gov/x", ""); err != nil {
		t.Fatal(err)
	}
	if d.Stats().Dials != before+1 {
		t.Error("the connector's request did not go through the dialer")
	}
}

func TestReadBodyClosesAndCaps(t *testing.T) {
	body := &closeTracker{Reader: strings.NewReader("hello")}
	resp := &http.Response{Body: body, ContentLength: -1}
	if b, err := ReadBody(resp, 5); err != nil || string(b) != "hello" || !body.closed {
		t.Fatalf("%q, %v, closed %v", b, err, body.closed)
	}
	resp = &http.Response{Body: io.NopCloser(strings.NewReader("x")), ContentLength: 10}
	if _, err := ReadBody(resp, 5); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a declared length over the cap: %v", err)
	}
}

type closeTracker struct {
	io.Reader
	closed bool
}

func (c *closeTracker) Close() error { c.closed = true; return nil }
