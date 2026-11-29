package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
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

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type logRecord struct {
	Msg   string          `json:"msg"`
	Event json.RawMessage `json:"event"`
	Stats json.RawMessage `json:"stats"`
}

func logRecords(t *testing.T, out string) []logRecord {
	t.Helper()
	var recs []logRecord
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var r logRecord
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("log line is not JSON: %q", sc.Text())
		}
		recs = append(recs, r)
	}
	return recs
}

func withoutID(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if id, _ := m["id"].(string); len(id) != 26 {
		t.Fatalf("event without a ULID: %s", raw)
	}
	delete(m, "id")
	return m
}

// TestRunPcapReplay runs lfa run --pcap end to end: sensor, inventory and
// store. The logged events match the inventory's golden file for the same
// pcap, apart from the random IDs.
func TestRunPcapReplay(t *testing.T) {
	cfg := writeConfig(t, "log: {level: info}\ndata_dir: "+t.TempDir()+"\n")
	dir := filepath.Join("..", "..", "testdata", "sensor")
	code, out, errOut := runCLI(t, context.Background(), "run", "--config", cfg, "--pcap", filepath.Join(dir, "ipv6_public.pcap"))
	if code != 0 {
		t.Fatalf("exit code %d, stderr %q, stdout %s", code, errOut, out)
	}
	var got []map[string]any
	var finished *logRecord
	for _, r := range logRecords(t, out) {
		switch r.Msg {
		case "event":
			got = append(got, withoutID(t, r.Event))
		case "replay finished":
			finished = &r
		}
	}
	golden, err := os.ReadFile(filepath.Join("..", "..", "testdata", "inventory", "ipv6_public.events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var want []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(golden)), "\n") {
		want = append(want, withoutID(t, []byte(line)))
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("replayed events differ from the golden file: got %d events, want %d", len(got), len(want))
	}
	if finished == nil || !strings.Contains(string(finished.Stats), `"events":`+strconv.Itoa(len(want))) {
		t.Fatalf("missing or wrong replay summary: %+v", finished)
	}
}

func TestRunPcapMissingFile(t *testing.T) {
	cfg := writeConfig(t, "log: {level: info}\n")
	code, out, _ := runCLI(t, context.Background(), "run", "--config", cfg, "--pcap", filepath.Join(t.TempDir(), "absent.pcap"))
	if code != 1 || !strings.Contains(out, "cannot open pcap") {
		t.Fatalf("code %d, out %s", code, out)
	}
}

func TestRunPcapRejectsGarbage(t *testing.T) {
	cfg := writeConfig(t, "log: {level: info}\n")
	bad := filepath.Join(t.TempDir(), "bad.pcap")
	if err := os.WriteFile(bad, []byte("this is not a capture file"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCLI(t, context.Background(), "run", "--config", cfg, "--pcap", bad)
	if code != 1 || !strings.Contains(out, "replay failed") {
		t.Fatalf("code %d, out %s", code, out)
	}
}

func TestRunLiveMissingInterface(t *testing.T) {
	cfg := writeConfig(t, "capture: {interface: lfanone0}\n")
	code, out, _ := runCLI(t, context.Background(), "run", "--config", cfg)
	if code != 1 || !strings.Contains(out, "capture interface not found") {
		t.Fatalf("code %d, out %s", code, out)
	}
}

// TestRunPcapKeepsDatabase replays the same capture twice into one --db:
// the first run reports its devices as new, the second (a restart) does not.
func TestRunPcapKeepsDatabase(t *testing.T) {
	cfg := writeConfig(t, "log: {level: info}\ndata_dir: "+t.TempDir()+"\n")
	db := filepath.Join(t.TempDir(), "replay.db")
	pcap := filepath.Join("..", "..", "testdata", "sensor", "ipv4_home.pcap")
	newDevices := func() int {
		code, out, errOut := runCLI(t, context.Background(), "run", "--config", cfg, "--pcap", pcap, "--db", db)
		if code != 0 {
			t.Fatalf("exit %d: %s %s", code, errOut, out)
		}
		n := 0
		for _, r := range logRecords(t, out) {
			if r.Msg == "event" && strings.Contains(string(r.Event), `"new_device":true`) {
				n++
			}
		}
		return n
	}
	// Camera, router, laptop, and the fixture's "Pi" (02:00:00:00:00:99):
	// lfa excludes this host's own MACs, not the fixture's.
	if n := newDevices(); n != 4 {
		t.Fatalf("first run: %d new devices, want 4", n)
	}
	if n := newDevices(); n != 0 {
		t.Fatalf("second run on the same database: %d new devices, want 0", n)
	}
	if _, err := os.Stat(db); err != nil {
		t.Fatal(err)
	}
}

func TestRunDBNeedsPcap(t *testing.T) {
	cfg := writeConfig(t, "log: {level: info}\n")
	if code, _, errOut := runCLI(t, context.Background(), "run", "--config", cfg, "--db", "/tmp/x.db"); code != 2 || !strings.Contains(errOut, "--db") {
		t.Fatalf("code %d, stderr %q", code, errOut)
	}
}
