package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devsoftx/local-firewall-agent/internal/store"
)

func TestAdminSetPassword(t *testing.T) {
	dir := t.TempDir()
	cfg := writeConfig(t, "data_dir: "+dir+"\n")
	run := func(stdin string, args ...string) (int, string) {
		var out, errOut bytes.Buffer
		code := cmdAdmin(context.Background(), args, strings.NewReader(stdin), &out, &errOut)
		return code, out.String() + errOut.String()
	}
	if code, out := run("short\n", "set-password", "--config", cfg); code != 1 || !strings.Contains(out, "at least 12") {
		t.Errorf("a short password: %d %s", code, out)
	}
	if code, out := run("long enough password\n", "set-password", "--config", cfg, "--user", "Bad User"); code != 2 {
		t.Errorf("a bad user name: %d %s", code, out)
	}
	if code, out := run("", "frobnicate"); code != 2 || !strings.Contains(out, "unknown command") {
		t.Errorf("an unknown command: %d %s", code, out)
	}
	if code, out := run("long enough password\n", "set-password", "--config", cfg); code != 0 || !strings.Contains(out, "Password set for admin") {
		t.Fatalf("set-password: %d %s", code, out)
	}
	st, err := store.Open(context.Background(), filepath.Join(dir, store.FileName), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	u, ok, _ := st.User(context.Background(), "admin")
	if !ok || !strings.HasPrefix(u.Hash, "$argon2id$") || strings.Contains(u.Hash, "long enough") {
		t.Errorf("user %+v", u)
	}
	log, _ := st.AuditTail(context.Background(), 1)
	if len(log) != 1 || log[0].Action != store.ActionPasswordSet || log[0].Actor != "lfa admin" {
		t.Errorf("audit %+v", log)
	}
}
