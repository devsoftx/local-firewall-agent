//go:build linux

package sensor

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// TestReopenWaitStaysAlive: while the sensor waits to reopen a capture
// socket, however long the backoff, it marks its liveness every second,
// so a link that stays down does not trip the watchdog (M8 review).
func TestReopenWaitStaysAlive(t *testing.T) {
	var marks atomic.Int32
	start := time.Now()
	if !sleepAlive(context.Background(), 3500*time.Millisecond, func() { marks.Add(1) }) {
		t.Fatal("the wait was cut short")
	}
	if el := time.Since(start); el < 3500*time.Millisecond {
		t.Errorf("waited %s", el)
	}
	if n := marks.Load(); n < 4 {
		t.Errorf("%d marks in 3.5 s, want one a second", n)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if sleepAlive(ctx, time.Hour, nil) {
		t.Error("a cancelled wait did not end")
	}
}
