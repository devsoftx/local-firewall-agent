package event

import (
	"crypto/rand"
	"io"
	mrand "math/rand/v2"
	"sync"
	"time"
)

// IDGenerator makes event IDs. Components take one by injection, so golden
// tests can use a deterministic one (SPEC section 16).
type IDGenerator interface {
	// NewID returns a new ID for an event at time t.
	NewID(t time.Time) string
}

// crockford is the ULID alphabet (Crockford base32).
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

const maxULIDTime = 1<<48 - 1

// ULIDGenerator makes monotonic ULIDs (https://github.com/ulid/spec): 48 bits
// of Unix milliseconds, then 80 bits from its entropy source. Within one
// millisecond, or when t goes backwards, it keeps the previous timestamp and
// increments the random part, so IDs sort in generation order. It is safe
// for concurrent use.
type ULIDGenerator struct {
	mu      sync.Mutex
	entropy io.Reader
	lastMS  uint64
	last    [10]byte // random part of the last ID
	started bool
}

// NewULIDGenerator returns a generator drawing randomness from entropy.
func NewULIDGenerator(entropy io.Reader) *ULIDGenerator {
	return &ULIDGenerator{entropy: entropy}
}

// NewSecureIDs returns the production generator, seeded from crypto/rand.
func NewSecureIDs() *ULIDGenerator {
	return NewULIDGenerator(rand.Reader)
}

// NewDeterministicIDs returns a generator whose output depends only on seed
// and the timestamps it is given, for golden tests.
func NewDeterministicIDs(seed uint64) *ULIDGenerator {
	var s [32]byte
	for i := range 8 {
		s[i] = byte(seed >> (8 * i))
	}
	return NewULIDGenerator(mrand.NewChaCha8(s))
}

// NewID implements IDGenerator.
func (g *ULIDGenerator) NewID(t time.Time) string {
	ms := uint64(0)
	if m := t.UnixMilli(); m > 0 {
		ms = uint64(m)
	}
	ms = min(ms, maxULIDTime)

	g.mu.Lock()
	defer g.mu.Unlock()
	if g.started && ms <= g.lastMS {
		ms = g.lastMS
		if !increment(&g.last) {
			// 2^80 IDs in one millisecond, or an unlucky start near the top:
			// move to the next millisecond rather than fail.
			ms = min(ms+1, maxULIDTime)
			g.fill()
		}
	} else {
		g.fill()
	}
	g.lastMS, g.started = ms, true
	return encodeULID(ms, g.last)
}

func (g *ULIDGenerator) fill() {
	if _, err := io.ReadFull(g.entropy, g.last[:]); err != nil {
		// Fall back to incrementing; the ID stays unique and monotonic.
		increment(&g.last)
	}
}

// increment adds one to the 80-bit big-endian value, reporting false on overflow.
func increment(b *[10]byte) bool {
	for i := len(b) - 1; i >= 0; i-- {
		b[i]++
		if b[i] != 0 {
			return true
		}
	}
	return false
}

// encodeULID writes the 26-character canonical form.
func encodeULID(ms uint64, r [10]byte) string {
	var out [26]byte
	for i := 9; i >= 0; i-- {
		out[i] = crockford[ms&31]
		ms >>= 5
	}
	// 80 random bits become 16 characters of 5 bits each.
	var acc uint64
	bits, pos := 0, 10
	for _, b := range r {
		acc = acc<<8 | uint64(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out[pos] = crockford[(acc>>bits)&31]
			pos++
		}
	}
	return string(out[:])
}
