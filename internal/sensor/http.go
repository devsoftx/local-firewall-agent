package sensor

import (
	"bytes"
	"regexp"
	"unicode/utf8"
)

// httpMaxHead is how much of an unencrypted request's start is read to find
// its User-Agent; a header block longer than that is skipped.
const httpMaxHead = 8 << 10

var httpMethods = [][]byte{[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "), []byte("DELETE "),
	[]byte("OPTIONS "), []byte("PATCH "), []byte("CONNECT ")}

// looksLikeHTTP reports a client's first payload that starts an HTTP/1
// request.
func looksLikeHTTP(p []byte) bool {
	for _, m := range httpMethods {
		if bytes.HasPrefix(p, m) {
			return true
		}
	}
	return false
}

// httpUserAgent reads the User-Agent of the request at the start of a
// client's stream, as it was sent: the caller cleans it (cleanUserAgent).
// more means the stream ends inside the request line or the headers. A
// request without one, or that is not HTTP/1, gives nil. Nothing else of
// the request is kept: its path may say who the owner is.
func httpUserAgent(stream []byte) (ua []byte, more bool) {
	head := stream[:min(len(stream), httpMaxHead)]
	line, rest, ok := bytes.Cut(head, []byte("\n"))
	if !ok {
		return nil, len(stream) < httpMaxHead
	}
	line = bytes.TrimSuffix(line, []byte("\r"))
	if !bytes.HasSuffix(line, []byte(" HTTP/1.1")) && !bytes.HasSuffix(line, []byte(" HTTP/1.0")) {
		return nil, false
	}
	for {
		line, rest, ok = bytes.Cut(rest, []byte("\n"))
		if !ok {
			return nil, len(stream) < httpMaxHead
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 {
			return nil, false // the end of the headers
		}
		name, value, ok := bytes.Cut(line, []byte(":"))
		if ok && len(name) == len("user-agent") && bytes.EqualFold(name, []byte("user-agent")) {
			return bytes.TrimSpace(value), false
		}
	}
}

// uaMaxRaw is how much of a User-Agent is cleaned. It is longer than what
// is kept (maxTextLen, after escaping), so that no identifier is cut in two
// before it is found.
const uaMaxRaw = 2 * maxTextLen

// identifiers finds what can identify a device or its owner in a
// User-Agent, wherever it stands, also glued to letters ("IMEI3569..."):
// MAC addresses, UUIDs, runs of 10 or more digits (serial numbers, IMEIs),
// and runs of 12 or more hexadecimal characters (which replaceIdentifier
// keeps when they hold no digit: then they are words). Versions and build
// numbers are shorter.
var identifiers = regexp.MustCompile(`(?i)` +
	`[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}|` +
	`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|` +
	`[0-9a-f]{12,}|[0-9]{10,}`)

var ellipsis = []byte("…")

// cleanUserAgent replaces identifiers with "…" in the raw value, before
// anything is escaped or cut (SPEC section 6), then escapes what cannot be
// shown (invariant I6) and cuts the text.
func cleanUserAgent(raw []byte) string {
	raw = raw[:min(len(raw), uaMaxRaw)]
	clean := identifiers.ReplaceAllFunc(raw, func(m []byte) []byte {
		if bytes.ContainsAny(m, ":-") || bytes.ContainsFunc(m, func(r rune) bool { return r >= '0' && r <= '9' }) {
			return ellipsis // a MAC address or a UUID, or a run with a digit
		}
		return m // a run of letters only: a word such as "deadbeefcafe"
	})
	// Cut where escapeText would, but not inside a character: an "…" cut
	// in two would show as escapes.
	if len(clean) > maxTextLen {
		clean = clean[:maxTextLen]
		for i := len(clean) - 1; i >= 0 && i >= len(clean)-utf8.UTFMax; i-- {
			if utf8.RuneStart(clean[i]) {
				if !utf8.FullRune(clean[i:]) {
					clean = clean[:i]
				}
				break
			}
		}
	}
	return escapeText(clean)
}
