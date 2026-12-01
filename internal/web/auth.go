package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Password hashing: argon2id with RFC 9106's second recommended setting
// (3 passes, 64 MiB, 4 lanes), a 16-byte salt and a 32-byte key, stored as
// a PHC string.
var (
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024 // KiB
	argonThreads uint8  = 4
)

const (
	argonKeyLen = 32
	saltLen     = 16

	MinPassword = 12
	MaxPassword = 256
)

// hashing allows one argon2id computation at a time: each takes 64 MiB,
// and the service's memory is capped (SPEC section 15). hashSlots bounds
// the computations running and waiting; beyond it a request gets ErrBusy
// at once rather than queue (and hold its form) without end.
var (
	hashing   = make(chan struct{}, 1)
	hashSlots = make(chan struct{}, 4)
)

// ErrBusy means too many password checks are under way; nothing was
// checked.
var ErrBusy = errors.New("too many sign-ins at once; try again in a moment")

func withHashing(ctx context.Context, f func()) error {
	select {
	case hashSlots <- struct{}{}:
	default:
		return ErrBusy
	}
	defer func() { <-hashSlots }()
	select {
	case hashing <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-hashing }()
	f()
	// The 64 MiB just used is garbage now. Give it back to the system at
	// once rather than when the runtime gets round to it: a sign-in must
	// not leave the daemon's resident memory three times its steady size
	// (M8 soak, D-102).
	debug.FreeOSMemory()
	return nil
}

// notChecked reports an error that means the password was never compared:
// a busy hasher or a request that ended while waiting. It must not count
// as a failed sign-in.
func notChecked(err error) bool {
	return errors.Is(err, ErrBusy) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// userNameRE is what a user name may be; anything else is refused before
// it is used as a key, logged, or looked up.
var userNameRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// ValidUserName reports whether s is a user name: lower-case letters,
// digits, '-' and '_', starting with a letter, at most 32 characters.
func ValidUserName(s string) bool { return userNameRE.MatchString(s) }

// CheckPassword says what is wrong with a new password, or nil.
func CheckPassword(p string) error {
	switch n := utf8.RuneCountInString(p); {
	case !utf8.ValidString(p):
		return errors.New("the password is not valid UTF-8")
	case n < MinPassword:
		return fmt.Errorf("the password must have at least %d characters", MinPassword)
	case len(p) > MaxPassword:
		return fmt.Errorf("the password must have at most %d bytes", MaxPassword)
	}
	return nil
}

// HashPassword returns p's argon2id hash as a PHC string.
func HashPassword(ctx context.Context, p string) (string, error) {
	if err := CheckPassword(p); err != nil {
		return "", err
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	var key []byte
	if err := withHashing(ctx, func() { key = argon2.IDKey([]byte(p), salt, argonTime, argonMemory, argonThreads, argonKeyLen) }); err != nil {
		return "", err
	}
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// verifyPassword reports whether p matches the PHC string. Parameters come
// from the string, within bounds, so a stored hash cannot make it run
// away.
func verifyPassword(ctx context.Context, p, phc string) (bool, error) {
	parts := strings.Split(phc, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return false, errors.New("not an argon2id hash")
	}
	var m, t uint32
	var th uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &th); err != nil || m < 8*1024 || m > 256*1024 || t < 1 || t > 10 || th < 1 {
		return false, errors.New("argon2id parameters out of bounds")
	}
	b64 := base64.RawStdEncoding
	salt, err1 := b64.DecodeString(parts[4])
	want, err2 := b64.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(want) < 16 || len(want) > 64 || len(p) > MaxPassword {
		return false, errors.New("malformed argon2id hash")
	}
	var got []byte
	if err := withHashing(ctx, func() { got = argon2.IDKey([]byte(p), salt, t, m, th, uint32(len(want))) }); err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// newToken returns 32 random bytes, base64url.
func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// tokenHash is what the store keeps of a session token.
func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func sameToken(a, b string) bool {
	return a != "" && len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// limiter counts failed logins per client address and per user name, and
// locks a key out after freeFails failures within failWindow: for a
// minute the first time, twice as long each time after, up to an hour
// (SPEC section 13). A locked key's attempts are refused before the
// password is checked. It holds at most maxKeys keys.
type limiter struct {
	mu      sync.Mutex
	now     func() time.Time
	maxKeys int
	keys    map[string]*failState
}

type failState struct {
	fails    int
	first    time.Time // of the current run of failures
	until    time.Time // locked until
	lockouts int       // so far; reset after a quiet day
	inflight int       // attempts being checked now
	seen     time.Time
}

const (
	freeFails  = 5
	failWindow = 15 * time.Minute
	baseLock   = time.Minute
	maxLock    = time.Hour
	forgetLock = 24 * time.Hour
	maxKeys    = 4096
)

func newLimiter(now func() time.Time) *limiter {
	return &limiter{now: now, maxKeys: maxKeys, keys: map[string]*failState{}}
}

// begin reserves an attempt for keys. It is refused, with how long to
// wait, while any key is locked, or while its failures plus the attempts
// already being checked reach freeFails: concurrent attempts cannot get
// past the limit. Every begin that is not refused needs an end.
func (l *limiter) begin(keys ...string) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for _, k := range keys {
		s := l.keys[k]
		if s == nil {
			continue
		}
		if s.until.After(now) {
			return s.until.Sub(now), false
		}
		fails := s.fails
		if now.Sub(s.first) > failWindow {
			fails = 0
		}
		if fails+s.inflight >= freeFails {
			return time.Second, false
		}
	}
	for _, k := range keys {
		s := l.keys[k]
		if s == nil {
			l.makeRoom(now)
			s = &failState{seen: now}
			l.keys[k] = s
		}
		s.inflight++
	}
	return 0, true
}

// end finishes an attempt begun for keys. A failure counts, and the keys
// it locked are returned; a success clears the keys' failures; neither
// (the password was never checked) leaves them as they were.
func (l *limiter) end(outcome attemptOutcome, keys ...string) []string {
	l.mu.Lock()
	for _, k := range keys {
		if s := l.keys[k]; s != nil && s.inflight > 0 {
			s.inflight--
		}
	}
	l.mu.Unlock()
	switch outcome {
	case attemptFailed:
		return l.fail(keys...)
	case attemptSucceeded:
		for _, k := range keys {
			l.succeed(k)
		}
	}
	return nil
}

type attemptOutcome int

const (
	attemptNotChecked attemptOutcome = iota
	attemptFailed
	attemptSucceeded
)

// locked returns how long the longest lock among keys still runs; 0 when
// none is locked.
func (l *limiter) locked(keys ...string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	var d time.Duration
	for _, k := range keys {
		if s := l.keys[k]; s != nil && s.until.After(now) {
			d = max(d, s.until.Sub(now))
		}
	}
	return d
}

// fail counts a failure for each key and returns the keys it locked.
func (l *limiter) fail(keys ...string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	var locked []string
	for _, k := range keys {
		s := l.keys[k]
		if s == nil {
			l.makeRoom(now)
			s = &failState{}
			l.keys[k] = s
		}
		if now.Sub(s.seen) > forgetLock {
			s.lockouts = 0
		}
		s.seen = now
		if s.fails == 0 || now.Sub(s.first) > failWindow {
			s.fails, s.first = 0, now
		}
		s.fails++
		if s.fails >= freeFails {
			lock := min(baseLock<<min(s.lockouts, 10), maxLock)
			s.until, s.fails = now.Add(lock), 0
			s.lockouts++
			locked = append(locked, k)
		}
	}
	return locked
}

// succeed clears a key's failures (not its lockout history).
func (l *limiter) succeed(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if s := l.keys[key]; s != nil {
		s.fails = 0
	}
}

// makeRoom drops the least recently seen unlocked key when the map is
// full; if every key is locked, the least recently seen goes anyway
// (invariant I8).
func (l *limiter) makeRoom(now time.Time) {
	if len(l.keys) < l.maxKeys {
		return
	}
	var victim string
	var at time.Time
	unlocked := false
	for k, s := range l.keys {
		if s.inflight > 0 {
			continue
		}
		u := !s.until.After(now)
		if victim == "" || u && !unlocked || u == unlocked && s.seen.Before(at) {
			victim, at, unlocked = k, s.seen, u
		}
	}
	if victim != "" {
		delete(l.keys, victim)
	}
}
