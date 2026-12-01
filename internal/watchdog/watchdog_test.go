package watchdog

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// listener is a fake systemd notify socket.
type listener struct {
	c    *net.UnixConn
	mu   sync.Mutex
	msgs []string
}

func listen(t *testing.T) (*listener, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "notify")
	c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	l := &listener{c: c}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 256)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			l.mu.Lock()
			l.msgs = append(l.msgs, string(buf[:n]))
			l.mu.Unlock()
		}
	}()
	return l, path
}

func (l *listener) count(msg string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, m := range l.msgs {
		if m == msg {
			n++
		}
	}
	return n
}

func TestFromEnv(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if n, iv, err := FromEnv(env(nil)); n != nil || iv != 0 || err != nil {
		t.Errorf("no NOTIFY_SOCKET: %v %v %v", n, iv, err)
	}
	if _, iv, err := FromEnv(env(map[string]string{"NOTIFY_SOCKET": "/run/x", "WATCHDOG_USEC": "30000000"})); iv != 7500*time.Millisecond || err != nil {
		t.Errorf("interval %v %v", iv, err)
	}
	if _, iv, _ := FromEnv(env(map[string]string{"NOTIFY_SOCKET": "/run/x", "WATCHDOG_USEC": "30000000", "WATCHDOG_PID": "1"})); iv != 0 {
		t.Errorf("another process's watchdog: %v", iv)
	}
	if _, iv, _ := FromEnv(env(map[string]string{"NOTIFY_SOCKET": "@abstract", "WATCHDOG_USEC": "30000000", "WATCHDOG_PID": strconv.Itoa(os.Getpid())})); iv != 7500*time.Millisecond {
		t.Errorf("this process's watchdog: %v", iv)
	}
	if _, _, err := FromEnv(env(map[string]string{"NOTIFY_SOCKET": "relative"})); err == nil {
		t.Error("a relative socket path was accepted")
	}
	if _, _, err := FromEnv(env(map[string]string{"NOTIFY_SOCKET": "/run/x", "WATCHDOG_USEC": "soon"})); err == nil {
		t.Error("a bad WATCHDOG_USEC was accepted")
	}
}

// TestPingsOnlyWhileEveryStageIsAlive is SPEC section 15's watchdog: the
// ping goes out while every stage marks, stops when one is stuck, and
// resumes when it marks again.
func TestPingsOnlyWhileEveryStageIsAlive(t *testing.T) {
	l, path := listen(t)
	n, err := newNotifier(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Send("READY=1"); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	sup := New(clock)
	a, b := sup.Stage("tier1"), sup.Stage("inventory")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go sup.Run(ctx, n, 5*time.Millisecond, 20*time.Second, slog.New(slog.NewTextHandler(io.Discard, nil)))

	waitFor := func(cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatal("timed out")
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitFor(func() bool { return l.count("WATCHDOG=1") >= 3 })
	// Tier 1 is stuck: 25 s pass and only the inventory marks.
	advance(25 * time.Second)
	b.Mark()
	if s := sup.Stale(20 * time.Second); len(s) != 1 || s[0] != "tier1" {
		t.Fatalf("stale %v", s)
	}
	time.Sleep(20 * time.Millisecond) // a ping in flight may land
	before := l.count("WATCHDOG=1")
	time.Sleep(50 * time.Millisecond)
	if after := l.count("WATCHDOG=1"); after != before {
		t.Errorf("pings went on with a stuck stage: %d then %d", before, after)
	}
	// It recovers.
	a.Mark()
	waitFor(func() bool { return l.count("WATCHDOG=1") > before })
	if l.count("READY=1") != 1 {
		t.Error("READY=1 was not received")
	}
	var nilStage *Stage
	nilStage.Mark() // no panic
	if s := strings.Join(sup.Stale(time.Hour), ","); s != "" {
		t.Errorf("stale %q", s)
	}
}

// TestWallClockSteps: liveness follows the monotonic clock, so a step of
// the wall clock (the first NTP sync of a Pi without a real-time clock)
// neither makes every stage stale nor hides a stuck one.
func TestWallClockSteps(t *testing.T) {
	sup := New(nil) // time.Now: monotonic readings
	a := sup.Stage("tier1")
	a.Mark()
	if s := sup.Stale(time.Second); len(s) != 0 {
		t.Fatalf("stale at once: %v", s)
	}
	// A wall step cannot be made here, but marks and checks use only
	// differences of time.Now readings, which Go takes from the
	// monotonic clock when both carry one.
	if !strings.Contains(time.Now().String(), "m=+") {
		t.Skip("this platform's time.Now has no monotonic reading")
	}
	time.Sleep(30 * time.Millisecond)
	if s := sup.Stale(10 * time.Millisecond); len(s) != 1 {
		t.Errorf("a stage silent for 30 ms is not stale at 10 ms: %v", s)
	}
	sup.MarkAll()
	if s := sup.Stale(10 * time.Millisecond); len(s) != 0 {
		t.Errorf("after MarkAll: %v", s)
	}
}
