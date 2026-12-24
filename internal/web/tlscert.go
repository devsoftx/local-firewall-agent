package web

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"
)

// Self-signed certificates (SPEC section 13): made on first run in
// data_dir/tls, for the bind address and the configured names, and made
// again when they near their end or no longer name them all.
const (
	certFile     = "cert.pem"
	keyFile      = "key.pem"
	certLifetime = 5 * 365 * 24 * time.Hour
	certRenew    = 30 * 24 * time.Hour
)

// LoadCertificate returns the dashboard's certificate: the configured
// pair when certPath is set, otherwise data_dir/tls's self-signed one,
// made if needed. It also returns the certificate's SHA-256 fingerprint,
// which the owner can compare with what the browser shows.
func LoadCertificate(certPath, keyPath, dataDir string, addr netip.Addr, hosts []string, now time.Time) (tls.Certificate, string, error) {
	if certPath != "" {
		c, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return tls.Certificate{}, "", fmt.Errorf("dashboard certificate: %w", err)
		}
		return c, fingerprint(c), nil
	}
	dir := filepath.Join(dataDir, "tls")
	cp, kp := filepath.Join(dir, certFile), filepath.Join(dir, keyFile)
	if c, err := tls.LoadX509KeyPair(cp, kp); err == nil && usable(c, addr, hosts, now) {
		return c, fingerprint(c), nil
	}
	certPEM, keyPEM, err := selfSigned(addr, hosts, now)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := writeFile(kp, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := writeFile(cp, certPEM, 0o644); err != nil {
		return tls.Certificate{}, "", err
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return c, fingerprint(c), nil
}

func usable(c tls.Certificate, addr netip.Addr, hosts []string, now time.Time) bool {
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil || now.Add(certRenew).After(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		return false
	}
	for _, h := range hosts {
		if leaf.VerifyHostname(h) != nil {
			return false
		}
	}
	return leaf.VerifyHostname(addr.String()) == nil
}

func selfSigned(addr netip.Addr, hosts []string, now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "LFA dashboard"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(certLifetime),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IPAddresses: []net.IP{addr.AsSlice()}, DNSNames: hosts,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), nil
}

// certSource serves the dashboard's certificate. A configured one is read
// again every certCheck, so a renewed certificate needs no restart.
type certSource struct {
	certPath, keyPath string
	hosts             []string
	every             time.Duration
	log               *slog.Logger
	cur               atomic.Pointer[tls.Certificate]

	lastErr string    // the last failure logged, so each is logged once
	warned  time.Time // when the coming end was last logged
}

const certCheck = time.Minute

func (c *certSource) get(*tls.ClientHelloInfo) (*tls.Certificate, error) { return c.cur.Load(), nil }

// check takes a changed certificate from the files. While they cannot be
// used, such as between the writes of the two, it keeps the current one.
func (c *certSource) check(now time.Time) {
	if c.certPath == "" {
		return
	}
	next, err := tls.LoadX509KeyPair(c.certPath, c.keyPath)
	if err != nil {
		if err.Error() != c.lastErr {
			c.lastErr = err.Error()
			c.log.Warn("dashboard certificate not read again; the current one stays", "err", err)
		}
	} else {
		c.lastErr = ""
		// The whole chain counts: a file read while it was being written may
		// have had the leaf only.
		if !slices.EqualFunc(next.Certificate, c.cur.Load().Certificate, bytes.Equal) {
			c.cur.Store(&next)
			c.warned = time.Time{}
			c.log.Info("dashboard certificate renewed", "certificate_sha256", fingerprint(next))
			c.checkNames()
		}
	}
	if w := c.warning(now); w != "" && now.Sub(c.warned) >= 24*time.Hour {
		c.warned = now
		c.log.Warn(w)
	}
}

func (c *certSource) checkNames() {
	leaf := c.leaf()
	if leaf == nil {
		return
	}
	for _, h := range c.hosts {
		if err := leaf.VerifyHostname(h); err != nil {
			c.log.Warn("the dashboard certificate does not name this host", "host", h, "err", err)
		}
	}
}

func (c *certSource) leaf() *x509.Certificate {
	cur := c.cur.Load()
	if cur == nil || len(cur.Certificate) == 0 {
		return nil
	}
	leaf, err := x509.ParseCertificate(cur.Certificate[0])
	if err != nil {
		return nil
	}
	return leaf
}

// warning speaks up when a configured certificate is in the last sixth of
// its life: renewal, normally due with a third left, has not worked.
func (c *certSource) warning(now time.Time) string {
	leaf := c.leaf()
	if c.certPath == "" || leaf == nil || leaf.NotAfter.Sub(now) > leaf.NotAfter.Sub(leaf.NotBefore)/6 {
		return ""
	}
	verb := "ends"
	if now.After(leaf.NotAfter) {
		verb = "ended"
	}
	return "the dashboard certificate " + verb + " on " + leaf.NotAfter.UTC().Format("2006-01-02") + ": check its renewal"
}

func fingerprint(c tls.Certificate) string {
	if len(c.Certificate) == 0 {
		return ""
	}
	sum := sha256.Sum256(c.Certificate[0])
	return hex.EncodeToString(sum[:])
}

// writeFile writes data to path atomically, with perm.
func writeFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}
