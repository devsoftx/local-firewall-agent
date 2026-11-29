# CLAUDE.md

Guide for Claude Code sessions on LFA (Local Firewall Agent). Read `SPEC.md` (v0.2, approved 2026-11-29) and this file at the start of every session. The spec wins over code; change the spec first.

## Status

- M0 (scaffold): done. Merged into `main` on https://github.com/devsoftx/local-firewall-agent (public) as PR #1, merge commit 4ba2654; CI passed with the race detector on amd64.
- M1 (sensor): done. Merged as PR #2, merge commit 209d38a; CI passed. Its open questions (evicted end_reason, flows at live shutdown, spoofable learned internal addresses, scan thresholds) await the owner; see the PR.
- M2 (store and device inventory): done. Merged as PR #3, merge commit 3081405; CI passed. Its open questions (bundling the IEEE OUI registry, the `device`/`baseline` event shape, the RTC-less learning window) await the owner; see the PR.
- M3 (rule engine, SPEC section 17): in progress on branch `m3-rule-engine`.

## Environment

- The dev machine is the target hardware: Raspberry Pi 4, 8 GB, Debian 13 (trixie) arm64, root on an SD card. `eth0` and `wlan0` are both on the LAN today; `eth0` becomes the capture port later.
- Go 1.27.4 lives in `~/.local/go`. `~/.profile` adds `~/.local/go/bin` and `~/go/bin` to `PATH`; if `go` is not found, `export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"`.
- `gh` is logged in as `devsoftx` and pushes over SSH (`origin` is `git@github.com:devsoftx/local-firewall-agent.git`). Git identity is set in this repo's local config only (not global). The repository is public: never commit anything that identifies the home network (real IPs, MACs, hostnames); use documentation ranges such as `2001:db8::/32` and `192.0.2.0/24` in tests.
- Live capture (`capture.interface`) needs `CAP_NET_RAW` only (DECISIONS.md D-025). Do not run it on `eth0` while `eth0` is the Pi's LAN link; test live capture inside `unshare --user --net --map-root-user` on `lo` instead.
- The race detector cannot run on this kernel (39-bit virtual addresses; ThreadSanitizer needs 48). `make test` falls back to tests without `-race` and says so. CI runs `make check REQUIRE_RACE=1`, which fails instead of falling back. See DECISIONS.md D-006.

## Commands

```bash
make check          # gate for every milestone: gofmt, vet, staticcheck, go mod tidy -diff, tests, 3 s per fuzz target, arm64 build
make build          # bin/lfa for this machine
make build-arm64    # bin/lfa-linux-arm64, static (CGO_ENABLED=0)
make fuzz           # every fuzz target for 60 s (FUZZTIME=60s); about 10 minutes
go test ./internal/config/ -run TestName -v
go test ./internal/sensor -run 'TestFixtures|TestGolden' -update   # regenerate testdata/sensor pcaps and golden files
bin/lfa version
bin/lfa run --config deploy/config.example.yaml   # Ctrl-C to stop
bin/lfa run --config deploy/config.example.yaml --pcap testdata/sensor/ipv4_home.pcap   # replay, log alerts (events at log level debug), exit
bin/lfa run --config deploy/config.example.yaml --pcap testdata/sensor/ipv4_home.pcap --db /tmp/lfa.db   # keep the replay's database
bin/lfa rules validate --seeds                     # check the shipped seed rules (add PATHs to check your own with them)
bin/lfa rules test --pcap testdata/sensor/ipv4_home.pcap   # verdicts as JSON lines; --all for every event
bin/lfa rules fields                               # the field paths rules can match
go test ./internal/inventory -update   # regenerate testdata/inventory golden files
go test ./internal/rules -update       # regenerate testdata/rules verdict goldens and seed_versions.txt
sqlite3 /tmp/lfa.db 'select mac, class, hostname from devices'   # if the sqlite3 CLI is installed
```

Changing a seed rule in `deploy/rules.d/`: bump its `seed_version`, or installs that never edited it keep the old one. `TestSeedVersionsAreBumped` catches a forgotten bump.

After `-update`, read the golden diff line by line before committing: a golden file is only as right as the review it got.

## Layout

- `cmd/lfa`: CLI entry point (`run`, `rules validate|test|fields` in `rules.go`, `version`), logger setup, and a test that checks `deploy/lfa.service` against SPEC section 15.
- `internal/config`: strict YAML config loading and validation. When adding a config section, update `config.go`, `deploy/config.example.yaml`, and the tests together.
- `internal/event`: the `Event` type and its JSON form (SPEC section 6), ULID generator, injected `Clock`, `EventSource` interface.
- `internal/sensor`: frame decoding (gopacket, L2 to L4 only), direction and gateway learning (`direction.go`), bounded flow table (`flowtable.go`), the sensor state machine (`sensor.go`), TCP stream starts (`stream.go`), own parsers for DNS, TLS/JA4, DHCP, ARP, RA, mDNS, SSDP, the IP-to-name map, scan detection, and the `Replay` and `Live` sources. Every growing structure is bounded; tests check it.
- `internal/sensor` tests: `helpers_test.go` builds frames and pcaps; `golden_test.go` holds the fixture scenarios; `hardening_test.go` covers evasion cases (fragments, tunnels, forged RST/FIN/DNS, stalled streams); fuzz targets are in `fuzz_test.go`.
- `internal/store`: SQLite (`modernc.org/sqlite`, pure Go). Embedded migrations in `internal/store/migrations/` (add a new numbered file; never edit a released one), one writer goroutine with priority and bulk channels, device and baseline records, rules with their versions and the audit log (`rules.go`), Tier 1's non-allow events and verdicts (`events.go`), per-minute metrics, retention.
- `internal/inventory`: devices in memory between the sensor and Tier 1. `classes.yaml` is the classification table; `oui.go` reads the IEEE `oui.csv` from `data_dir` when present (not bundled, D-034). Enriches events with `device` and `baseline`.
- `internal/rules`: Tier 1. `rule.go` parses rule files strictly; `fields.go` is the table of field paths rules may name; `compile.go` turns `when` into matchers and holds the validator's warnings; `rate.go` the bounded rate counters; `engine.go` the Tier 1 stage (first match wins, never blocks, fallback for escalations until Tier 2); `manager.go` seed sync, validated edits and hot reload. Tests: `golden_test.go` (verdict goldens), `invariants_test.go` (I1, I3, I8), `manager_test.go` (seed upgrades, atomic rejection).
- `internal/intel`: indicator sets (`sets.go`) and the catalog of set names rules may use. Feed sync, lookups and the allowlisted dialer come in M4.
- `internal/alert`: the dispatcher's input (`inbox.go`): bounded, keyed by (device, rule, destination), never blocks. The dispatcher and notifiers come in M6.
- `cmd/lfa/pipeline.go`: sensor, inventory, Tier 1, then an alert log standing in for the dispatcher (until M6), with the store beside them.
- `internal/{agent,web}`: placeholders with a `doc.go` naming the milestone that fills them.
- `deploy/`: systemd unit, example config, and the seed rules in `rules.d/`, embedded into the binary by `deploy/seeds.go`. The install script comes in M8.
- `testdata/`: generated fixtures only. `testdata/sensor/` holds the synthetic pcaps and golden event streams; `testdata/inventory/` the enriched streams and stored devices those pcaps produce; `testdata/rules/` the verdicts the seed rules give for those streams and for hand-built cases.

## Rules of the road

- One milestone per branch and pull request. Do not start the next until `make check` passes.
- Write the acceptance-criteria tests before or with the code. Invariant tests are named `TestInvariant_I1` and so on, and grow with each milestone.
- No dependency, and no decision the spec leaves open, without a DECISIONS.md entry. Prefer the standard library.
- No network access in tests; no secrets anywhere in the repo, fixtures included.
- Ask before changing an invariant, an interface named in the spec, or the event schema.
- Verify library APIs, provider endpoints, and rate limits against current docs, not memory.
- End each session with a short status: done, not done, open questions.
