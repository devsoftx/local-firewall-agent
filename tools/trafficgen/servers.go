package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/ipinfo/ipinfotest"
)

// What servers answer to a ClientHello, what plain HTTP clients send
// (M10), and what plain HTTP servers and SSH peers answer (M11). The certificates are made up, signed with keys made from fixed
// seeds; they are only ever data in frames.

// serverHello13 is a TLS 1.3 ServerHello in a record.
func serverHello13() []byte { return tlsRecord(0x16, serverHelloMsg(0x0304)) }

// serverFlight12 is a TLS 1.2 ServerHello and Certificate message carrying
// der, in one record.
func serverFlight12(der []byte) []byte {
	cert := append([]byte{0, byte(len(der) >> 8), byte(len(der))}, der...)
	list := append([]byte{0, byte(len(cert) >> 8), byte(len(cert))}, cert...)
	msg := append(serverHelloMsg(0), handshake(11, list)...)
	return tlsRecord(0x16, msg)
}

func serverHelloMsg(supported uint16) []byte {
	body := binary.BigEndian.AppendUint16(nil, 0x0303)
	body = append(body, bytes.Repeat([]byte{7}, 32)...)
	body = append(body, 0, 0x13, 0x01, 0)
	if supported != 0 {
		body = append(body, 0, 6, 0, 0x2b, 0, 2)
		body = binary.BigEndian.AppendUint16(body, supported)
	}
	return handshake(2, body)
}

func handshake(typ byte, body []byte) []byte {
	return append([]byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

func tlsRecord(typ byte, payload []byte) []byte {
	return append([]byte{typ, 3, 3, byte(len(payload) >> 8), byte(len(payload))}, payload...)
}

// certificates makes n made-up server certificates for names.
func certificates(names []string, n int) [][]byte {
	caKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Issuing CA", Organization: []string{"Example Trust"}},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC), IsCA: true, BasicConstraintsValid: true}
	var out [][]byte
	for i := range n {
		name := names[i%len(names)]
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(100 + i)), Subject: pkix.Name{CommonName: name},
			DNSNames: []string{name, "*." + name}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
		der, err := x509.CreateCertificate(nil, tmpl, ca, key.Public(), caKey)
		if err != nil {
			panic(err)
		}
		out = append(out, der)
	}
	return out
}

// userAgents are what the devices' plain HTTP requests say.
var userAgents = []string{
	"ExampleTV/4.2 (Linux; Android 12) Build/SP1A.210812.016",
	"Example-Camera/1.8.3",
	"Mozilla/5.0 (X11; Linux aarch64; rv:128.0) Gecko/20100101 Firefox/128.0",
	"ExampleSpeaker/2.0 UPnP/1.0",
}

// exchange is what a plain HTTP connection carries (M11): a response with
// a media type, or with contentType "" an upgrade to WebSocket that the
// server accepts. in is the range of the response's size, or of what the
// server sends over the WebSocket.
type exchange struct {
	path, contentType string
	in                [2]int
	weight            int
}

// exchanges, in proportion to their weights. Some media types carry
// parameters, which LFA drops.
var exchanges = []exchange{
	{"/api/v1/status", "application/json; charset=utf-8", [2]int{500, 20_000}, 6},
	{"/", "text/html; charset=utf-8", [2]int{5_000, 80_000}, 5},
	{"/media/clip.mp4", "video/mp4", [2]int{500_000, 3_000_000}, 3},
	{"/events", "text/event-stream", [2]int{5_000, 40_000}, 2},
	{"/socket", "", [2]int{5_000, 60_000}, 4},
}

var exchangeWeights = func() (n int) {
	for _, x := range exchanges {
		n += x.weight
	}
	return n
}()

// pickExchange gives the exchange that r, in [0, exchangeWeights), falls on.
func pickExchange(r int) exchange {
	for _, x := range exchanges {
		if r < x.weight {
			return x
		}
		r -= x.weight
	}
	return exchanges[0]
}

// httpRequest is a GET for path, or one that asks to upgrade to WebSocket
// (RFC 6455; the key is the RFC's example).
func httpRequest(host, ua, path string, websocket bool) []byte {
	h := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + ua + "\r\n"
	if websocket {
		h += "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
	} else {
		h += "Accept: */*\r\n"
	}
	return []byte(h + "\r\n")
}

// httpResponse is the head of a response: 200 with contentType and the
// body's length (an event stream has none), or with contentType "" the
// server's acceptance of a WebSocket upgrade.
func httpResponse(contentType string, length int) []byte {
	if contentType == "" {
		return []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
	}
	h := "HTTP/1.1 200 OK\r\nContent-Type: " + contentType + "\r\n"
	if contentType == "text/event-stream" {
		h += "Cache-Control: no-cache\r\n"
	} else {
		h += fmt.Sprintf("Content-Length: %d\r\n", length)
	}
	return []byte(h + "\r\n")
}

// SSH identification strings (RFC 4253 section 4.2): the client's, which
// it sends first, and the server's.
var sshClients = []string{"SSH-2.0-OpenSSH_9.6\r\n", "SSH-2.0-PuTTY_Release_0.81\r\n"}

const sshServer = "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n"

// sshHost is the address index (addrOf) of ssh.example.net, which popular
// names do not use.
const sshHost = 739

// writeIPDatabases writes made-up IP databases for the generator's
// Internet addresses into dir, as feed sync names them, so that a demo
// shows networks without downloading the real ones.
func writeIPDatabases(dir string) error {
	asn, country := ipinfotest.Databases(ipinfotest.Generator)
	for name, b := range map[string][]byte{"ip-asn.mmdb": asn, "ip-country.mmdb": country} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			return fmt.Errorf("writing %s: %w", name, err)
		}
	}
	return nil
}
