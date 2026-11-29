package rules

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSeedVersionsAreBumped guards seed upgrades (SPEC section 8): an
// install moves an unedited seed rule to the shipped version only when its
// seed_version is higher, so a seed whose text changes must get a new
// seed_version. testdata/rules/seed_versions.txt records each seed's
// version and a hash of its body; -update rewrites it, but never accepts a
// changed body under the same version.
func TestSeedVersionsAreBumped(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "rules", "seed_versions.txt")
	recorded := map[string]string{} // "id version" -> hash
	if data, err := os.ReadFile(path); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			if f := strings.Fields(l); len(f) == 3 {
				recorded[f[0]+" "+f[1]] = f[2]
			}
		}
	}
	var b strings.Builder
	for _, r := range seedRules(t) {
		body, err := r.Body()
		if err != nil {
			t.Fatal(err)
		}
		sum := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))[:16]
		key := fmt.Sprintf("%s %d", r.ID, r.SeedVersion)
		if h, ok := recorded[key]; ok && h != sum {
			t.Errorf("%s changed but its seed_version is still %d: bump it, or installs keep the old rule", r.ID, r.SeedVersion)
		}
		fmt.Fprintf(&b, "%s %s\n", key, sum)
	}
	if t.Failed() {
		return
	}
	got := b.String()
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil || string(want) != got {
		t.Fatalf("%s is out of date (a seed was added or its version bumped): run go test ./internal/rules -update\ngot:\n%s", path, got)
	}
}
