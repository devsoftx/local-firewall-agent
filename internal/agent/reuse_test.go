package agent

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
	"github.com/devsoftx/local-firewall-agent/internal/rules"
)

func mustSets(t *testing.T, m map[string][]string) intel.Sets {
	t.Helper()
	sets := map[string]*intel.Set{}
	for name, values := range m {
		s, err := intel.NewSet(values...)
		if err != nil {
			t.Fatal(err)
		}
		sets[name] = s
	}
	out, err := intel.NewSets(sets)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestFeedSyncAndReuse: through the real Tier 1 engine, a feed sync ends
// the verdicts whose event it lists or delists, and only those (D-135).
// The event is telnet to 203.0.113.9, c2.evil.example.
func TestFeedSyncAndReuse(t *testing.T) {
	unrelated := map[string][]string{"feodo_ip": {"198.51.100.7"}, "urlhaus_domain": {"other.example"}}
	cases := []struct {
		name          string
		before, after map[string][]string
		calls         int
	}{
		{"unrelated entries", nil, unrelated, 1},
		{"address listed", unrelated, map[string][]string{"feodo_ip": {"203.0.113.9"}}, 2},
		{"prefix listed", unrelated, map[string][]string{"abuseipdb_blacklist": {"203.0.113.0/24"}}, 2},
		{"name listed", unrelated, map[string][]string{"threatfox_domain": {"c2.evil.example"}}, 2},
		{"parent domain listed", unrelated, map[string][]string{"urlhaus_domain": {"evil.example"}}, 2},
		{"delisted", map[string][]string{"feodo_ip": {"203.0.113.9"}}, unrelated, 2},
		{"listed elsewhere", map[string][]string{"feodo_ip": {"203.0.113.9"}}, map[string][]string{"threatfox_ip": {"203.0.113.9"}}, 2},
		{"still listed", map[string][]string{"feodo_ip": {"203.0.113.9"}}, map[string][]string{"feodo_ip": {"203.0.113.9", "198.51.100.7"}}, 1},
	}
	for _, c := range cases {
		// The second event is in the first one's group, or past it, where
		// only the cache can answer.
		for where, later := range map[string]time.Duration{"group": time.Minute, "cache": 20 * time.Minute} {
			t.Run(c.name+"/"+where, func(t *testing.T) {
				h := newHarness(t, nil)
				en := escalatingEngine(t, h)
				h.ag.o.Sets = en.Sets
				h.prov.script = always(answer(verdict(Benign, "high", positive...)))
				en.SetSets(mustSets(t, c.before))
				h.start()
				e := telnet(t0)
				en.Process(&e)
				h.waitFor("the verdict", func() bool { return h.ag.Stats().Dismissed == 1 })
				en.SetSets(mustSets(t, c.after))
				h.clock.Set(t0.Add(later))
				e = telnet(t0.Add(later))
				en.Process(&e)
				h.stop()
				if n := h.prov.callCount(); n != c.calls {
					t.Errorf("%d calls, want %d", n, c.calls)
				}
				if s := h.ag.Stats(); s.Dismissed != 2 {
					t.Errorf("stats %+v", s)
				}
			})
		}
	}
}

// TestReuseComparesWithWhatTheModelSaw: when a sync lands between the
// escalation and the prompt, the verdict stands for the later matches.
func TestReuseComparesWithWhatTheModelSaw(t *testing.T) {
	h := newHarness(t, nil)
	listed := mustSets(t, map[string][]string{"feodo_ip": {"203.0.113.9"}})
	reads := 0 // the dispatcher's read comes first, then the worker's
	h.ag.o.Sets = func() intel.Sets {
		reads++
		if reads == 1 {
			return intel.Sets{}
		}
		return listed
	}
	h.prov.script = always(answer(verdict(Benign, "high", positive...)))
	h.start()
	h.offer(esc(telnet(t0), "R-0101", alert.High))
	h.waitFor("the verdict", func() bool { return h.ag.Stats().Dismissed == 1 })
	h.offer(esc(telnet(t0.Add(time.Minute)), "R-0101", alert.High))
	h.stop()
	if n := h.prov.callCount(); n != 1 {
		t.Errorf("%d calls; the model already saw the listing", n)
	}
}

// TestUnknownStopIsDiscarded: a response that stopped for an unknown
// reason is never used, even when its text parses, and is not shown to the
// model again.
func TestUnknownStopIsDiscarded(t *testing.T) {
	bad := answer(verdict(Benign, "high", positive...))
	bad.Stop = StopOther
	t.Run("then an answer", func(t *testing.T) {
		h := newHarness(t, nil)
		h.prov.script = sequence(bad, answer(verdict(Malicious, "high")))
		h.start()
		h.offer(esc(telnet(t0), "R-0101", alert.High))
		h.stop()
		reqs := h.prov.requests()
		if len(reqs) != 2 || !slices.EqualFunc(reqs[0].Messages, reqs[1].Messages, func(a, b Message) bool { return a.Role == b.Role && a.Text == b.Text }) {
			t.Errorf("%d requests; the second should repeat the first", len(reqs))
		}
		if a := h.alerts(); len(a) != 1 || a[0].AgentUnavailable {
			t.Errorf("alerts %+v", a)
		}
	})
	t.Run("twice", func(t *testing.T) {
		h := newHarness(t, nil)
		h.prov.script = always(bad)
		h.start()
		h.offer(esc(telnet(t0), "R-0101", alert.High))
		h.stop()
		if a := h.alerts(); len(a) != 1 || !a[0].AgentUnavailable || a[0].Severity != alert.High {
			t.Errorf("alerts %+v; want the fallback", a)
		}
		if n := h.prov.callCount(); n != 2 {
			t.Errorf("%d calls, want 2", n)
		}
	})
}

// TestListedSources: a scan from many listed sources is one job per group,
// but a listed source does not take the cached verdict of an unlisted one.
func TestListedSources(t *testing.T) {
	from := func(ts time.Time, src string) rules.Escalation {
		e := telnet(ts)
		e.SrcIP = netip.MustParseAddr(src)
		return esc(e, "R-0101", alert.High)
	}
	h := newHarness(t, nil)
	h.sets = mustSets(t, map[string][]string{"abuseipdb_blacklist": {"198.51.100.1", "198.51.100.2", "198.51.100.3"}})
	h.prov.script = always(answer(verdict(Benign, "high", positive...)))
	h.start()
	h.offer(from(t0, "192.0.2.1"))
	h.waitFor("the verdict", func() bool { return h.ag.Stats().Dismissed == 1 })
	h.offer(from(t0.Add(time.Second), "198.51.100.1"), from(t0.Add(2*time.Second), "198.51.100.2"))
	h.waitFor("the group", func() bool { return h.ag.Stats().Dismissed == 3 })
	if n := h.prov.callCount(); n != 1 {
		t.Errorf("%d calls in one group, want 1", n)
	}
	h.clock.Set(t0.Add(20 * time.Minute))
	h.offer(from(t0.Add(20*time.Minute), "198.51.100.3"))
	h.stop()
	if n := h.prov.callCount(); n != 2 {
		t.Errorf("%d calls; the listed source needs its own", n)
	}
}
