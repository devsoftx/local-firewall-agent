package store

import (
	"context"
	"testing"
	"time"
)

func TestIndicatorsReplaceAndAccumulate(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	a, b, c := IndicatorKey{"feodo_ip", "203.0.113.9"}, IndicatorKey{"feodo_ip", "203.0.113.10"}, IndicatorKey{"feodo_ip", "198.51.100.7"}
	day := 24 * time.Hour
	if err := s.SaveIndicators(ctx, "feodo", []IndicatorKey{a, b}, t0, t0.Add(7*day), true, 100); err != nil {
		t.Fatal(err)
	}
	// A replacing sync: a stays with its first_seen, b goes, c arrives.
	if err := s.SaveIndicators(ctx, "feodo", []IndicatorKey{a, c}, t0.Add(day), t0.Add(8*day), true, 100); err != nil {
		t.Fatal(err)
	}
	rows, err := s.Indicators(ctx, t0.Add(day))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]IndicatorRow{}
	for _, r := range rows {
		got[r.Value] = r
	}
	if len(rows) != 2 || got[a.Value].FirstSeen != t0 || got[a.Value].LastSeen != t0.Add(day) || got[c.Value].FirstSeen != t0.Add(day) {
		t.Fatalf("after replace: %+v", rows)
	}
	// An accumulating source keeps what the new sync does not list, until
	// it expires.
	tf1, tf2 := IndicatorKey{"threatfox_ip", "203.0.113.50"}, IndicatorKey{"threatfox_domain", "c2.example"}
	if err := s.SaveIndicators(ctx, "threatfox", []IndicatorKey{tf1}, t0, t0.Add(2*day), false, 100); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveIndicators(ctx, "threatfox", []IndicatorKey{tf2}, t0.Add(day), t0.Add(31*day), false, 100); err != nil {
		t.Fatal(err)
	}
	if rows, _ := s.Indicators(ctx, t0.Add(day)); len(rows) != 4 {
		t.Fatalf("accumulated: %+v", rows)
	}
	// Expired indicators are not returned, and are pruned.
	if rows, _ := s.Indicators(ctx, t0.Add(3*day)); len(rows) != 3 {
		t.Fatalf("after expiry: %+v", rows)
	}
	n, err := s.PruneIndicators(ctx, t0.Add(3*day))
	if err != nil || n != 1 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	// Beyond its cap, an accumulating source loses what expires first.
	more := []IndicatorKey{{"threatfox_domain", "a.example"}, {"threatfox_domain", "b.example"}}
	if err := s.SaveIndicators(ctx, "threatfox", more, t0.Add(2*day), t0.Add(40*day), false, 2); err != nil {
		t.Fatal(err)
	}
	rows, _ = s.Indicators(ctx, t0.Add(2*day))
	var tf []string
	for _, r := range rows {
		if r.Source == "threatfox" {
			tf = append(tf, r.Value)
		}
	}
	if len(tf) != 2 || tf[0] != "a.example" || tf[1] != "b.example" {
		t.Errorf("capped source holds %v", tf)
	}
}

func TestKEVIsReplacedWhole(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	one := []KEVRow{{CVE: "CVE-2024-0001", VendorProject: "Example", Product: "Router", Name: "x", DateAdded: "2024-01-02", Ransomware: "Unknown"}}
	two := []KEVRow{{CVE: "CVE-2024-0002", VendorProject: "Example", Product: "Camera", Name: "y", DateAdded: "2024-02-03", Ransomware: "Known"}}
	if err := s.ReplaceKEV(ctx, one); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceKEV(ctx, two); err != nil {
		t.Fatal(err)
	}
	got, err := s.KEV(ctx)
	if err != nil || len(got) != 1 || got[0] != two[0] {
		t.Fatalf("kev = %+v, %v", got, err)
	}
}

func TestSyncResultsAndQuota(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	if err := s.SaveSyncResult(ctx, "feodo", t0, 5, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveSyncResult(ctx, "feodo", t0.Add(time.Hour), 0, "HTTP 503"); err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{true, true, false} {
		ok, err := s.TakeQuota(ctx, "abuseipdb", "2026-11-29", 2)
		if err != nil || ok != want {
			t.Fatalf("take %d = %v, %v", i, ok, err)
		}
	}
	if ok, _ := s.TakeQuota(ctx, "abuseipdb", "2026-11-30", 2); !ok {
		t.Fatal("the quota did not reset on a new day")
	}
	states, err := s.ConnectorStates(ctx)
	if err != nil || len(states) != 2 {
		t.Fatalf("states = %+v, %v", states, err)
	}
	q, f := states[0], states[1]
	if f.ID != "feodo" || f.LastSuccess != t0 || f.LastAttempt != t0.Add(time.Hour) || f.LastError != "HTTP 503" || f.Entries != 5 {
		t.Errorf("feodo state = %+v", f)
	}
	if q.ID != "abuseipdb" || q.QuotaDay != "2026-11-30" || q.QuotaUsed != 1 || !q.LastSuccess.IsZero() {
		t.Errorf("abuseipdb state = %+v", q)
	}
}

func TestLookupCache(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	if err := s.PutLookup(ctx, "nvd", "CVE-2024-0001", []byte(`{"status":"ok"}`), t0, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if b, ok, err := s.CachedLookup(ctx, "nvd", "CVE-2024-0001", t0.Add(time.Minute)); err != nil || !ok || string(b) != `{"status":"ok"}` {
		t.Fatalf("cached = %q, %v, %v", b, ok, err)
	}
	if _, ok, _ := s.CachedLookup(ctx, "nvd", "CVE-2024-0001", t0.Add(2*time.Hour)); ok {
		t.Error("an expired entry was returned")
	}
	if _, ok, _ := s.CachedLookup(ctx, "abusech", "CVE-2024-0001", t0); ok {
		t.Error("an entry of another connector was returned")
	}
	if n, err := s.PruneLookups(ctx, t0.Add(2*time.Hour)); err != nil || n != 1 {
		t.Errorf("pruned %d, %v", n, err)
	}
}

func TestTakeQuotaWithCancelledContext(t *testing.T) {
	s := openTest(t, "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ok, err := s.TakeQuota(ctx, "abuseipdb", "2026-11-29", 5); ok || err == nil {
		t.Errorf("a cancelled take = %v, %v", ok, err)
	}
}
