package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSystemdUnitMatchesSpec guards the hardening required by SPEC section 15.
func TestSystemdUnitMatchesSpec(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "..", "deploy", "lfa.service"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	got := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("malformed unit line %q", line)
		}
		got[k] = v
	}

	want := map[string]string{
		"User":                "lfa",
		"AmbientCapabilities": "CAP_NET_RAW",
		// PACKET_MR_PROMISC needs no CAP_NET_ADMIN (DECISIONS.md D-025).
		"CapabilityBoundingSet": "CAP_NET_RAW",
		"NoNewPrivileges":       "yes",
		"ProtectSystem":         "strict",
		"ProtectHome":           "yes",
		"PrivateTmp":            "yes",
		"ReadWritePaths":        "/var/lib/lfa",
		"Restart":               "on-failure",
		"EnvironmentFile":       "-/etc/lfa/secrets.env",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
	if got["MemoryMax"] == "" {
		t.Error("MemoryMax must be set")
	}
	if !strings.Contains(got["ExecStart"], "/usr/local/bin/lfa run") {
		t.Errorf("ExecStart: got %q", got["ExecStart"])
	}
}
