package main

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devsoftx/local-firewall-agent/internal/config"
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
		// The watchdog (M8): lfa sends READY=1 and pings while every stage
		// is alive.
		"Type":         "notify",
		"NotifyAccess": "main",
		"WatchdogSec":  "30s",
		// The database is private (M8 review).
		"StateDirectoryMode": "0750",
		"UMask":              "0027",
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

// TestInstallScript runs deploy/install.sh into a staging directory: it
// installs the binary and the unit, creates the config and the secrets
// file once (0640 and 0600), keeps them on a second run, and never touches
// the network configuration.
func TestInstallScript(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "lfa-stub")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho lfa test-version\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "root")
	script := filepath.Join("..", "..", "deploy", "install.sh")
	run := func() string {
		cmd := exec.Command(sh, script, bin)
		cmd.Env = append(os.Environ(), "DESTDIR="+dest)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("install.sh: %v\n%s", err, out)
		}
		return string(out)
	}
	out := run()
	if !strings.Contains(out, "Installing lfa test-version") || !strings.Contains(out, "Created /etc/lfa/config.yaml") {
		t.Errorf("first run: %s", out)
	}
	for path, mode := range map[string]os.FileMode{
		"usr/local/bin/lfa": 0o755, "etc/systemd/system/lfa.service": 0o644, "etc/systemd/system/lfa-capture@.service": 0o644,
		"etc/lfa/config.yaml": 0o640, "etc/lfa/secrets.env": 0o600, "var/lib/lfa": 0o750 | os.ModeDir,
	} {
		st, err := os.Stat(filepath.Join(dest, path))
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		if st.Mode()&(os.ModePerm|os.ModeDir) != mode {
			t.Errorf("%s: mode %v, want %v", path, st.Mode(), mode)
		}
	}
	// The owner's config survives an upgrade.
	cfg := filepath.Join(dest, "etc/lfa/config.yaml")
	if err := os.WriteFile(cfg, []byte("log: {level: debug}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if out := run(); !strings.Contains(out, "Kept /etc/lfa/config.yaml") || !strings.Contains(out, "Kept /etc/lfa/secrets.env") {
		t.Errorf("second run: %s", out)
	}
	if b, _ := os.ReadFile(cfg); string(b) != "log: {level: debug}\n" {
		t.Errorf("the config was overwritten: %q", b)
	}
	// The example config it installs is valid.
	if _, err := config.Load(filepath.Join(filepath.Join("..", "..", "deploy"), "config.example.yaml")); err != nil {
		t.Error(err)
	}
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(body), "\n") {
		code, _, _ := strings.Cut(strings.TrimSpace(line), "#")
		for _, net := range []string{"nmcli", "ip addr", "ip link", "ip route", "sysctl", "ifconfig", "networkctl", "dhclient"} {
			if strings.Contains(code, net) {
				t.Errorf("install.sh changes the network: %q", line)
			}
		}
	}
}
