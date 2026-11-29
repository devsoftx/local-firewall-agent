package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func runCLI(t *testing.T, ctx context.Context, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(ctx, args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestVersion(t *testing.T) {
	code, out, _ := runCLI(t, context.Background(), "version")
	if code != 0 {
		t.Fatalf("exit code %d", code)
	}
	if !strings.HasPrefix(out, "lfa ") || !strings.Contains(out, runtime.GOARCH) {
		t.Fatalf("unexpected version output: %q", out)
	}
}

func TestUsageErrors(t *testing.T) {
	if code, _, errOut := runCLI(t, context.Background()); code != 2 || !strings.Contains(errOut, "Usage:") {
		t.Errorf("no args: code %d, stderr %q", code, errOut)
	}
	if code, _, errOut := runCLI(t, context.Background(), "frobnicate"); code != 2 || !strings.Contains(errOut, `unknown command "frobnicate"`) {
		t.Errorf("unknown command: code %d, stderr %q", code, errOut)
	}
	if code, _, _ := runCLI(t, context.Background(), "run", "--bogus"); code != 2 {
		t.Errorf("unknown flag: code %d", code)
	}
	if code, _, _ := runCLI(t, context.Background(), "run", "extra"); code != 2 {
		t.Errorf("extra argument: code %d", code)
	}
}

func TestRunRejectsInvalidConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("log: {level: loud}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(t, context.Background(), "run", "--config", path)
	if code != 1 {
		t.Fatalf("exit code %d, want 1", code)
	}
	if !strings.Contains(errOut, path) || !strings.Contains(errOut, "log.level") {
		t.Fatalf("error should name the file and key, got %q", errOut)
	}
	if out != "" {
		t.Fatalf("nothing should be logged before the config is valid, got %q", out)
	}
}

func TestRunMissingConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.yaml")
	code, _, errOut := runCLI(t, context.Background(), "run", "--config", path)
	if code != 1 || !strings.Contains(errOut, path) {
		t.Fatalf("code %d, stderr %q", code, errOut)
	}
}

func TestRunLogsJSONAndStopsOnCancel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("log: {level: info}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already stopped: run should start, log, and return.

	code, out, errOut := runCLI(t, ctx, "run", "--config", path)
	if code != 0 {
		t.Fatalf("exit code %d, stderr %q", code, errOut)
	}
	var msgs []string
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		var rec map[string]any
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("log line is not JSON: %q", sc.Text())
		}
		for _, k := range []string{"time", "level", "msg"} {
			if _, ok := rec[k]; !ok {
				t.Fatalf("log line missing %q: %q", k, sc.Text())
			}
		}
		msgs = append(msgs, rec["msg"].(string))
	}
	want := []string{"starting", "capture.interface is not set; capture stays off until the config names an interface", "stopping"}
	if strings.Join(msgs, "|") != strings.Join(want, "|") {
		t.Fatalf("log messages: got %q, want %q", msgs, want)
	}
}

func TestDebugLinesHiddenAtInfo(t *testing.T) {
	var buf bytes.Buffer
	l := newLogger(&buf, slog.LevelInfo)
	l.Debug("hidden")
	l.Info("shown")
	if strings.Contains(buf.String(), "hidden") || !strings.Contains(buf.String(), "shown") {
		t.Fatalf("level filtering broken: %q", buf.String())
	}
}
