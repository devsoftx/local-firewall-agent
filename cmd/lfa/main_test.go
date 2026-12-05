package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"github.com/devsoftx/local-firewall-agent/internal/ipinfo/ipinfotest"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/store"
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
	Tier1 json.RawMessage `json:"tier1"`
	Rule  string          `json:"rule"`
	Agent string          `json:"agent"`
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

// TestRunPcapReplay runs lfa run --pcap end to end: sensor, inventory,
// Tier 1 and store. At log level debug the logged events match the
// inventory's golden file for the same pcap, apart from the random IDs,
// and each new device raises an R-0001 alert.
func TestRunPcapReplay(t *testing.T) {
	data := t.TempDir()
	// The golden file names networks from the made-up IP databases, which
	// the replay loads from data_dir (M10).
	asn, country := ipinfotest.Databases(ipinfotest.Networks)
	for name, b := range map[string][]byte{"ip-asn.mmdb": asn, "ip-country.mmdb": country} {
		if err := os.WriteFile(filepath.Join(data, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := writeConfig(t, "log: {level: debug}\ndata_dir: "+data+"\n")
	dir := filepath.Join("..", "..", "testdata", "sensor")
	code, out, errOut := runCLI(t, context.Background(), "run", "--config", cfg, "--pcap", filepath.Join(dir, "ipv6_public.pcap"))
	if code != 0 {
		t.Fatalf("exit code %d, stderr %q, stdout %s", code, errOut, out)
	}
	var got []map[string]any
	var finished *logRecord
	alerts := 0
	for _, r := range logRecords(t, out) {
		switch r.Msg {
		case "event":
			got = append(got, withoutID(t, r.Event))
		case "alert":
			if r.Rule != "R-0001" {
				t.Errorf("unexpected alert from %s", r.Rule)
			}
			alerts++
		case "replay finished":
			finished = &r
		}
	}
	if alerts != 3 { // the fixture's router, laptop and phone
		t.Errorf("%d new-device alerts, want 3", alerts)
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
	if finished == nil || !strings.Contains(string(finished.Stats), `"events":`+strconv.Itoa(len(want))) ||
		!strings.Contains(string(finished.Tier1), `"events":`+strconv.Itoa(len(want))) {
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
			if r.Msg == "alert" && r.Rule == "R-0001" {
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

// gatewayConfig is a config naming the fixtures' router, which the
// baseline_week capture needs (it has no DHCP or router advertisement to
// learn it from).
func gatewayConfig(t *testing.T) string {
	return writeConfig(t, "log: {level: info}\ndata_dir: "+t.TempDir()+"\ncapture: {gateway_macs: [\"02:00:00:00:00:01\"]}\n")
}

var baselineWeek = filepath.Join("..", "..", "testdata", "sensor", "baseline_week.pcap")

// TestRunPcapStoresVerdicts: Tier 1 stores every non-allow event with its
// verdict, the seeds fill the rules table with their audit entries, and
// escalations alert through the fallback path while there is no Tier 2.
func TestRunPcapStoresVerdicts(t *testing.T) {
	db := filepath.Join(t.TempDir(), "replay.db")
	code, out, errOut := runCLI(t, context.Background(), "run", "--config", gatewayConfig(t), "--pcap", baselineWeek, "--db", db)
	if code != 0 {
		t.Fatalf("exit %d: %s %s", code, errOut, out)
	}
	fallbacks := 0
	for _, r := range logRecords(t, out) {
		if r.Msg == "alert" && r.Agent == "unavailable" {
			fallbacks++
		}
	}
	if fallbacks != 3 {
		t.Errorf("%d fallback alerts, want 3 (R-0100 twice, R-0103)", fallbacks)
	}
	st, err := store.Open(context.Background(), db, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	evs, err := st.Events(ctx, time.Time{}, time.Now().Add(100*365*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	byRule := map[string]int{}
	for _, e := range evs {
		for _, v := range e.Verdicts {
			byRule[v.RuleID+" "+v.Verdict]++
		}
	}
	want := map[string]int{"R-0001 alert": 2, "R-0100 escalate": 2, "R-0103 escalate": 1}
	if !reflect.DeepEqual(byRule, want) {
		t.Errorf("stored verdicts = %v, want %v", byRule, want)
	}
	rows, _ := st.Rules(ctx)
	audit, _ := st.AuditLog(ctx)
	if len(rows) != 11 || len(audit) != 11 {
		t.Errorf("%d rules, %d audit entries; want the 11 seeds", len(rows), len(audit))
	}
}

func writeRules(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mine.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const allowEverythingTCP = `- id: U-0001
  name: allow all TCP
  priority: 5
  when: { proto: tcp }
  verdict: allow
`

func TestRulesValidate(t *testing.T) {
	ctx := context.Background()
	if code, out, errOut := runCLI(t, ctx, "rules", "validate", "--seeds"); code != 0 || !strings.Contains(out, "11 rules valid (11 enabled), 0 warnings") {
		t.Errorf("seeds: code %d, out %q, err %q", code, out, errOut)
	}
	if code, out, _ := runCLI(t, ctx, "rules", "validate", filepath.Join("..", "..", "deploy", "rules.d")); code != 0 || !strings.Contains(out, "11 rules valid") {
		t.Errorf("seed directory: code %d, out %q", code, out)
	}
	// An allow rule ahead of the alert rules: valid, with a warning.
	mine := writeRules(t, allowEverythingTCP)
	code, out, _ := runCLI(t, ctx, "rules", "validate", "--seeds", mine)
	if code != 0 || !strings.Contains(out, "warning: U-0001 (mine.yaml:1) (allow, priority 5) runs before alert rule R-0010 (priority 10), R-0011 (priority 20), R-0001 (priority 50)") ||
		!strings.Contains(out, "12 rules valid (12 enabled), 1 warnings") {
		t.Errorf("code %d, out %q", code, out)
	}
	// A file rule replaces the seed with its ID.
	disable := writeRules(t, "- id: R-0001\n  name: off\n  enabled: false\n  priority: 50\n  when: {event: device_seen}\n  verdict: alert\n  severity: low\n")
	if code, out, _ := runCLI(t, ctx, "rules", "validate", "--seeds", disable); code != 0 || !strings.Contains(out, "11 rules valid (10 enabled)") {
		t.Errorf("override: code %d, out %q", code, out)
	}
	bad := writeRules(t, "- id: U-1\n  name: typo\n  priority: 300\n  when: { dst_prot: 23 }\n  verdict: escalate\n  severity: low\n")
	if code, _, errOut := runCLI(t, ctx, "rules", "validate", bad); code != 1 || !strings.Contains(errOut, "U-1 (mine.yaml:4): when: dst_prot: unknown field") {
		t.Errorf("invalid: code %d, err %q", code, errOut)
	}
	if code, _, _ := runCLI(t, ctx, "rules", "validate"); code != 2 {
		t.Errorf("no paths: code %d", code)
	}
	if code, _, _ := runCLI(t, ctx, "rules", "frob"); code != 2 {
		t.Errorf("unknown subcommand: code %d", code)
	}
	if code, _, _ := runCLI(t, ctx, "rules", "validate", filepath.Join(t.TempDir(), "absent.yaml")); code != 1 {
		t.Errorf("missing file: code %d", code)
	}
}

func TestRulesTest(t *testing.T) {
	ctx := context.Background()
	cfg := gatewayConfig(t)
	type line struct {
		Verdict string          `json:"verdict"`
		RuleID  string          `json:"rule_id"`
		Event   json.RawMessage `json:"event"`
	}
	parse := func(out string) []line {
		var ls []line
		for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
			if l == "" {
				continue
			}
			var x line
			if err := json.Unmarshal([]byte(l), &x); err != nil {
				t.Fatalf("not JSON: %q", l)
			}
			withoutID(t, x.Event)
			ls = append(ls, x)
		}
		return ls
	}
	code, out, errOut := runCLI(t, ctx, "rules", "test", "--config", cfg, "--pcap", baselineWeek)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var got []string
	for _, l := range parse(out) {
		got = append(got, l.RuleID+" "+l.Verdict)
	}
	want := []string{"R-0001 alert", "R-0001 alert", "R-0100 escalate", "R-0103 escalate", "R-0100 escalate"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("verdicts = %v, want %v", got, want)
	}
	if !strings.Contains(errOut, "31 events: 26 allow, 2 alert, 3 escalate") {
		t.Errorf("summary: %q", errOut)
	}
	if code, out, _ := runCLI(t, ctx, "rules", "test", "--config", cfg, "--pcap", baselineWeek, "--all"); code != 0 || len(parse(out)) != 31 {
		t.Errorf("--all: code %d, %d lines", code, len(parse(out)))
	}
	// Only the given rules run: an allow-everything-TCP file and no seeds.
	mine := writeRules(t, allowEverythingTCP+"- id: U-0002\n  name: dns\n  priority: 300\n  when: { event: dns_query }\n  verdict: alert\n  severity: info\n")
	code, out, _ = runCLI(t, ctx, "rules", "test", "--config", cfg, "--pcap", baselineWeek, mine)
	ls := parse(out)
	if code != 0 || len(ls) == 0 {
		t.Fatalf("own rules: code %d, out %q", code, out)
	}
	for _, l := range ls {
		if l.RuleID != "U-0002" {
			t.Errorf("own rules: verdict from %s", l.RuleID)
		}
	}
	if code, _, _ := runCLI(t, ctx, "rules", "test", "--config", cfg); code != 2 {
		t.Errorf("without --pcap: code %d", code)
	}
}

func TestRulesFields(t *testing.T) {
	code, out, _ := runCLI(t, context.Background(), "rules", "fields")
	if code != 0 || !strings.Contains(out, "fields.bytes_out") || !strings.Contains(out, "number [flow_end]") ||
		!strings.Contains(out, "device.class") || !strings.Contains(out, "iot | computer") {
		t.Errorf("code %d, out %q", code, out)
	}
}

// intelConfig writes a config whose data_dir is a temporary directory.
func intelConfig(t *testing.T, extra string) string {
	t.Helper()
	return writeConfig(t, "data_dir: "+t.TempDir()+"\n"+extra)
}

func TestIntelStatus(t *testing.T) {
	for _, k := range []string{"ABUSECH_AUTH_KEY", "ABUSEIPDB_KEY", "NVD_API_KEY"} {
		t.Setenv(k, "")
	}
	cfg := intelConfig(t, "")
	code, out, errOut := runCLI(t, context.Background(), "intel", "status", "--config", cfg)
	if code != 0 {
		t.Fatalf("code %d: %s", code, errOut)
	}
	for _, want := range []string{"threatfox", "off: its secret ABUSECH_AUTH_KEY is not set", "cisa_kev", "never", "nvd", "0 of 2000 today"} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %q:\n%s", want, out)
		}
	}
	// --secrets reads the systemd environment file instead.
	secrets := filepath.Join(t.TempDir(), "secrets.env")
	os.WriteFile(secrets, []byte("# test\nABUSECH_AUTH_KEY=\"tk-cli-0123\"\nABUSEIPDB_KEY=tk-cli-4567\n"), 0o600)
	code, out, _ = runCLI(t, context.Background(), "intel", "status", "--config", cfg, "--secrets", secrets)
	if code != 0 || strings.Contains(out, "ABUSECH_AUTH_KEY is not set") || strings.Contains(out, "tk-cli") {
		t.Errorf("with --secrets: code %d\n%s", code, out)
	}
}

func TestIntelLookupRefusesInternalArguments(t *testing.T) {
	cfg := intelConfig(t, "")
	for _, args := range [][]string{{"ip", "192.168.1.20"}, {"ioc", "nas.lan"}, {"cve", "CVE-1"}} {
		code, out, _ := runCLI(t, context.Background(), append([]string{"intel", "lookup", "--config", cfg}, args...)...)
		var r struct {
			Status, Reason string
		}
		if err := json.Unmarshal([]byte(out), &r); err != nil || code != 1 || r.Status != "invalid" || r.Reason == "" {
			t.Errorf("%v: code %d, %q", args, code, out)
		}
	}
	if code, _, _ := runCLI(t, context.Background(), "intel", "lookup", "--config", cfg, "url", "x"); code != 2 {
		t.Errorf("an unknown tool: code %d", code)
	}
}

func TestIntelSyncNeedsAFeed(t *testing.T) {
	cfg := intelConfig(t, "connectors: []\n")
	code, _, errOut := runCLI(t, context.Background(), "intel", "sync", "--config", cfg)
	if code != 1 || !strings.Contains(errOut, "no enabled feed connectors") {
		t.Errorf("code %d: %s", code, errOut)
	}
	if code, _, _ := runCLI(t, context.Background(), "intel", "frobnicate"); code != 2 {
		t.Errorf("an unknown subcommand: code %d", code)
	}
}

func TestReadSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.env")
	os.WriteFile(path, []byte("# comment\n\nA=1\nexport B = 'two words'\nC=\"x=y\"\n"), 0o600)
	m, err := readSecrets(path)
	if err != nil || m["A"] != "1" || m["B"] != "two words" || m["C"] != "x=y" {
		t.Errorf("%v, %v", m, err)
	}
	os.WriteFile(path, []byte("NOEQUALS\n"), 0o600)
	if _, err := readSecrets(path); err == nil {
		t.Error("a line without = was accepted")
	}
}
