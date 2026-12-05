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

// What servers answer to a ClientHello, and what plain HTTP clients send
// (M10). The certificates are made up, signed with keys made from fixed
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

func httpRequest(host, ua string) []byte {
	return []byte("GET /status HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + ua + "\r\nAccept: */*\r\n\r\n")
}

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
