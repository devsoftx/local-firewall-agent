package sensor

import (
	"bytes"
	"regexp"
	"strings"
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

// httpRequestHead is what the sensor reads of a request's head: nothing
// else of it is kept, since its path may say who the owner is.
type httpRequestHead struct {
	ua        []byte // the User-Agent as it was sent; the caller cleans it
	websocket bool   // it asks to upgrade to WebSocket
}

// httpResponseHead is what the sensor reads of a response's head.
type httpResponseHead struct {
	status      int
	contentType []byte // as it was sent; the caller cleans it
	websocket   bool   // Upgrade: websocket
}

// httpRequest reads the HTTP/1 request at the start of a client's stream,
// to the end of its headers. more means the stream ends before them; ok is
// false for what is not an HTTP/1.0 or 1.1 request. Of a header block
// longer than httpMaxHead, what comes before the limit is read.
func httpRequest(stream []byte) (h httpRequestHead, ok, more bool) {
	head := stream[:min(len(stream), httpMaxHead)]
	line, rest, found := bytes.Cut(head, []byte("\n"))
	if !found {
		return h, len(stream) < httpMaxHead, len(stream) < httpMaxHead
	}
	line = bytes.TrimSuffix(line, []byte("\r"))
	if !bytes.HasSuffix(line, []byte(" HTTP/1.1")) && !bytes.HasSuffix(line, []byte(" HTTP/1.0")) {
		return h, false, false
	}
	_, complete := httpHeaders(rest, func(name, value []byte) {
		switch {
		case h.ua == nil && headerIs(name, "user-agent"):
			h.ua = bytes.TrimSpace(value)
		case headerIs(name, "upgrade") && hasToken(value, "websocket"):
			h.websocket = true
		}
	})
	return h, true, !complete && len(stream) < httpMaxHead
}

// httpResponse reads the first response at the start of a server's stream,
// as httpRequest reads a request. Interim responses (1xx), up to 4, are
// skipped, except 101, which answers an upgrade.
func httpResponse(stream []byte) (h httpResponseHead, ok, more bool) {
	rest := stream[:min(len(stream), httpMaxHead)]
	partial := len(stream) < httpMaxHead
	for range 5 {
		h = httpResponseHead{}
		line, after, found := bytes.Cut(rest, []byte("\n"))
		if !found {
			return h, partial, partial
		}
		if h.status = statusCode(bytes.TrimSuffix(line, []byte("\r"))); h.status == 0 {
			return h, false, false
		}
		var complete bool
		rest, complete = httpHeaders(after, func(name, value []byte) {
			switch {
			case h.contentType == nil && headerIs(name, "content-type"):
				h.contentType = bytes.TrimSpace(value)
			case headerIs(name, "upgrade") && hasToken(value, "websocket"):
				h.websocket = true
			}
		})
		if !complete {
			return h, true, partial
		}
		if h.status >= 200 || h.status == 101 {
			return h, true, false
		}
	}
	return h, true, false
}

// statusCode reads an HTTP/1 status line, or gives 0.
func statusCode(line []byte) int {
	code, ok := bytes.CutPrefix(line, []byte("HTTP/1.1 "))
	if !ok {
		if code, ok = bytes.CutPrefix(line, []byte("HTTP/1.0 ")); !ok {
			return 0
		}
	}
	if len(code) < 3 || len(code) > 3 && code[3] != ' ' {
		return 0
	}
	n := 0
	for _, c := range code[:3] {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	if n < 100 {
		return 0
	}
	return n
}

// httpHeaders calls f for each header line of a head, up to the blank line
// that ends it, and returns what follows that line. complete is false when
// the head ends first.
func httpHeaders(head []byte, f func(name, value []byte)) (rest []byte, complete bool) {
	for {
		line, after, found := bytes.Cut(head, []byte("\n"))
		if !found {
			return nil, false
		}
		head = after
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 {
			return head, true
		}
		if name, value, ok := bytes.Cut(line, []byte(":")); ok {
			f(name, value)
		}
	}
}

func headerIs(name []byte, want string) bool {
	return len(name) == len(want) && bytes.EqualFold(name, []byte(want))
}

// hasToken reports whether a comma-separated header value lists token.
func hasToken(value []byte, token string) bool {
	for v := range bytes.SplitSeq(value, []byte(",")) {
		if bytes.EqualFold(bytes.TrimSpace(v), []byte(token)) {
			return true
		}
	}
	return false
}

// contentTypeMax is the longest media type kept.
const contentTypeMax = 64

// cleanContentType keeps a Content-Type's media type, in lower case and
// without parameters (SPEC section 6). What is not a plain type/subtype
// (RFC 6838), is longer than contentTypeMax, or holds what looks like an
// identifier gives "".
func cleanContentType(raw []byte) string {
	v, _, _ := bytes.Cut(raw, []byte(";"))
	v = bytes.TrimSpace(v)
	if len(v) == 0 || len(v) > contentTypeMax {
		return ""
	}
	typ, sub, ok := bytes.Cut(v, []byte("/"))
	if !ok || !mediaName(typ) || !mediaName(sub) || hasIdentifier(v) {
		return ""
	}
	return strings.ToLower(string(v))
}

// mediaName checks an RFC 6838 restricted-name.
func mediaName(b []byte) bool {
	if len(b) == 0 || !isAlnum(b[0]) {
		return false
	}
	for _, c := range b[1:] {
		if !isAlnum(c) && !strings.ContainsRune("!#$&-^_.+", rune(c)) {
			return false
		}
	}
	return true
}

// hasIdentifier reports what cleanUserAgent would replace.
func hasIdentifier(b []byte) bool {
	for _, m := range identifiers.FindAll(b, -1) {
		if bytes.ContainsAny(m, ":-0123456789") {
			return true
		}
	}
	return false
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
