// Package web serves the HTTPS dashboard and its read-only JSON API (SPEC
// section 13): sign-in with argon2id and server-side sessions, CSRF tokens
// on every change, sign-in rate limits, a strict Content-Security-Policy,
// and an audit entry for every state change.
package web
