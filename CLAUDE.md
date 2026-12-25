# CLAUDE.md

Guide for Claude Code sessions on LFA (Local Firewall Agent). Read `SPEC.md` (v0.6.6; 0.4 approved 2026-12-03, 0.5 reviewed in M10's pull request, 0.6 in M11's, 0.6.1 with C51 approved 2026-12-24, 0.6.2 to 0.6.6 at the owner's request) and this file at the start of every session. The spec wins over code; change the spec first.

## Status

- M0 (scaffold): done. Merged into `main` on https://github.com/devsoftx/local-firewall-agent (public) as PR #1, merge commit 4ba2654; CI passed with the race detector on amd64.
- M1 (sensor): done. Merged as PR #2, merge commit 209d38a; CI passed.
- M2 (store and device inventory): done. Merged as PR #3, merge commit 3081405; CI passed.
- M3 (rule engine): done. Merged as PR #4, merge commit 0059a79.
- The owner answered every open question of M1 to M3 ("approve all as written"); DECISIONS.md D-056 lists the answers and the two accepted risks, and SPEC 0.3 records the spec changes.
- M4 (threat intelligence): done. Merged as PR #5, merge commit cac683c; PR CI passed. Of its six open questions (listed in PR #5), the first is answered (D-130); the others have no answer yet.
- M5 (LLM agent): done. Merged as PR #6, merge commit 2587534; PR CI passed. Its four open questions (listed in PR #6) have no answer yet.
- M6 (alerting): done. Merged as PR #7, merge commit 435ade9; PR CI passed. Its three open questions (listed in PR #7) have no answer yet.
- M7 (dashboard and API): done. Merged as PR #8, merge commit b8fcba8; PR CI passed. Its four open questions (listed in PR #8) have no answer yet. PR #9 (an agent fix for DNS query names to local resolvers) was merged after it.
- M8 (hardening and packaging): done. Merged as PR #10, merge commit ef954fd; PR CI passed. Its two open questions (listed in PR #10) have no answer yet. Agreed scope: a synthetic soak on the Pi in a network namespace; the real mirror-port soak and the runbook's capture-interface steps (`docs/runbook.md` section 2) wait for a capture port (DECISIONS.md M8 intro).
- The 24-hour synthetic soak was still running when M8 merged; the owner chose not to record its results in a PR, so DECISIONS.md D-102 stays a placeholder. Its summary is in `~/lfa-soak/summary.txt` on the Pi.
- M0 to M9 are merged. Open questions from M4 to M9 wait for the owner; see each PR.
- M9 (device identity): done. Merged as PR #12, merge commit c536dfa; PR CI passed. The owner approved SPEC 0.4 with it (2026-12-03). Its two open questions (listed in PR #12) have no answer yet. PR #11 (the soak script signs in again after 12 hours) was merged after it.
- Recognition of real devices (D-114, D-115): on branch `m9-real-devices`, after the first passive capture of a real network.
- `last_seen` of devices without flows (D-116, SPEC 0.4.2): on branch `fix/last-seen-refresh`.
- M10 (connections: network owner and country, TLS, User-Agent): done. Merged as PR #15, merge commit d3cab4c; SPEC 0.5 (C39 to C43) and DECISIONS.md D-117 to D-122. Its two open questions (listed in PR #15) have no answer yet.
- M11 (traffic per device, and the type of traffic): done. Merged as PR #16, merge commit b6c3f15; PR CI passed. SPEC 0.6 (C44 to C50) and DECISIONS.md D-123 to D-129. The owner answered its three open questions on 2026-12-23: keep the shape thresholds, ship more names in `traffic.services` (D-127; PR #17), and count a flow between two home devices for both (D-123).
- The dialer uses no learned address (D-130, D-131, SPEC 0.6.1): done. Merged as PR #18, merge commit bd2af14. It answers the first open question of M4 (PR #5).
- A summary of every agent review, by notification and on the Agent page (D-132, D-133, SPEC 0.6.2): done. Merged as PR #19, merge commit f61d65e.
- Host names for the dashboard, and certificates renewed without a restart (D-134, SPEC 0.6.3): done. Merged as PR #20, merge commit f2e0f0a.
- Agent verdicts kept across feed syncs that do not touch them, and unknown stop reasons discarded (D-135, D-136, SPEC 0.6.4): done. Merged as PR #21, merge commit 2597d07.
- The agent is told the length limits of its answer, and rejected answers are logged with the reason (D-137): done. Merged as PR #22, merge commit 762814a.
- Pages name devices by the owner's label (D-138, SPEC 0.6.5): done. Merged as PR #23, merge commit 3dcedf7.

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
make tools          # bin/trafficgen, the soak's traffic generator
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
bin/lfa intel status --config deploy/config.example.yaml   # connector registry, last syncs, quota use
bin/lfa intel sync --secrets /etc/lfa/secrets.env [FEED...]   # one sync now (makes network calls)
bin/lfa intel lookup cve CVE-2021-44228            # one lookup as the agent will make it (network)
bin/lfa notify test --secrets /etc/lfa/secrets.env [NAME...]   # a test notification on each configured notifier (network)
bin/lfa admin set-password --config deploy/config.example.yaml [--user NAME]   # the dashboard's user; asks twice, or reads stdin
DESTDIR=/tmp/stage deploy/install.sh bin/lfa   # stage an install without root (the real one: sudo, no DESTDIR)
unshare --user --net --map-root-user tools/soak/soak.sh 10m /tmp/soak bin/lfa bin/trafficgen   # soak in a namespace of its own; 24h for the real run
go test ./internal/inventory -update   # regenerate testdata/inventory golden files
go test ./internal/rules -update       # regenerate testdata/rules verdict goldens and seed_versions.txt
go test ./internal/intel -run TestFixtures -update   # regenerate testdata/intel fixture feeds
go test ./internal/agent -run 'TestInvariant|TestPromptInjection' -v   # Tier 2's invariant and prompt-injection tests
go test ./internal/alert -run 'TestInvariant|TestDedupe|TestDigest|TestOverflow|TestNotifierFailure' -v   # M6's acceptance tests
go test ./internal/web -run 'TestAuth|TestCSRF|TestLoginRateLimit|TestEveryChangeIsAudited' -v   # M7's acceptance tests
go test ./internal/traffic ./internal/sensor -run 'TestInvariant_I8_Traffic|TestBounds|TestSpread|TestTraffic|TestGuessKind' -v   # M11's accountant and kinds
printf 'data_dir: /tmp\ncapture: {gateway_macs: ["02:00:00:00:00:01"]}\n' > /tmp/lfa-fixture.yaml   # the fixtures' router; most fixtures cannot learn it
bin/lfa run --config /tmp/lfa-fixture.yaml --pcap testdata/sensor/traffic.pcap --db /tmp/lfa.db && sqlite3 /tmp/lfa.db 'select device_mac, remote, kind, bytes_in from traffic_hosts order by bytes_in desc limit 10'   # the M11 fixture's traffic history
sqlite3 /tmp/lfa.db 'select mac, class, hostname from devices'   # if the sqlite3 CLI is installed
```

Changing a seed rule in `deploy/rules.d/`: bump its `seed_version`, or installs that never edited it keep the old one. `TestSeedVersionsAreBumped` catches a forgotten bump.

After `-update`, read the golden diff line by line before committing: a golden file is only as right as the review it got.

## Layout

- `cmd/lfa`: CLI entry point (`run`, `rules validate|test|fields` in `rules.go`, `version`), logger setup, and a test that checks `deploy/lfa.service` against SPEC section 15.
- `internal/config`: strict YAML config loading and validation. When adding a config section, update `config.go`, `deploy/config.example.yaml`, and the tests together.
- `internal/event`: the `Event` type and its JSON form (SPEC section 6), ULID generator, injected `Clock`, `EventSource` interface.
- `internal/identity`: what devices say about themselves (maker, model, OS, firmware, name). `mdns.go` the table of services and the text keys kept (everything else is dropped in the sensor, serial numbers with it), `claims.go` the DHCP, host name, SSDP and SYN readers, `identity.go` the ranked sources and how claims merge. Used by the sensor (what to keep) and the inventory (what it means). Any device can claim anything (D-109).
- `internal/sensor`: frame decoding (gopacket, L2 to L4 only), direction and gateway learning (`direction.go`), bounded flow table (`flowtable.go`), the sensor state machine (`sensor.go`), TCP stream starts (`stream.go`), own parsers for DNS, TLS/JA4, the server's TLS messages and certificate (`tls_server.go`, `cert.go`), the head of an HTTP request (User-Agent, WebSocket upgrade) and of its response (status, Content-Type) (`http.go`), what a flow carries and the kind guessed for each window (`kind.go`: QUIC Initial, STUN, SSH, thresholds), DHCP, ARP, RA, mDNS, SSDP, the IP-to-name map, scan detection, and the `Replay` and `Live` sources. Every growing structure is bounded; tests check it.
- `internal/sensor` tests: `helpers_test.go` builds frames and pcaps; `golden_test.go` holds the fixture scenarios; `hardening_test.go` covers evasion cases (fragments, tunnels, forged RST/FIN/DNS, stalled streams); fuzz targets are in `fuzz_test.go`.
- `internal/store`: SQLite (`modernc.org/sqlite`, pure Go). Embedded migrations in `internal/store/migrations/` (add a new numbered file; never edit a released one), one writer goroutine with priority and bulk channels, device and baseline records, rules with their versions and the audit log (`rules.go`), Tier 1's non-allow events and verdicts (`events.go`), indicators, the KEV catalog, connector state, quotas and the lookup cache (`intel.go`), Tier 2's results, `llm_usage` and rule proposals (`agent.go`), alerts and their states (`alerts.go`), the traffic history (`traffic.go`: upserts, the page queries), per-minute metrics, retention.
- `internal/ipinfo`: the network owner (ASN) and country of public addresses, from two MMDB files in `data_dir` (`ip-asn.mmdb`, `ip-country.mmdb`) that feed sync downloads from ip-location-db (D-117); read with maxminddb-golang, held in memory. `ipinfotest` writes made-up databases for tests and the traffic generator; the real ones are never committed.
- `internal/traffic`: the traffic accountant (SPEC section 12). Tier 1's `OnVerdict` hands it every event; it counts each `flow_end` window per device, remote host and hour and per device and 5 minutes, in memory, spread over the spans it covers, and writes upserts through the store's bulk channel once a minute (dropped and counted when full). Bounds: 500 rows per device and hour, then the other row. It reads two `flow_end` fields that are not in the JSON (`WindowEnd`, `FirstReport`).
- `internal/inventory`: devices in memory between the sensor and Tier 1. `classes.yaml` is the classification table; `oui.go` reads the IEEE registries (`oui.csv`, `mam.csv`, `oui36.csv`) from `data_dir` (downloaded by feed sync, not bundled, D-034, D-112). `kev.go` and `kev_aliases.yaml` match devices against the KEV catalog (vendor or announced maker, and model; D-061, D-109). Enriches events with `device`, `baseline` and `remote` (the other side's network); `SetOUI`, `SetKEV` and `SetNetworks` take feed updates.
- `internal/rules`: Tier 1. `rule.go` parses rule files strictly; `fields.go` is the table of field paths rules may name; `compile.go` turns `when` into matchers and holds the validator's warnings; `rate.go` the bounded rate counters; `engine.go` the Tier 1 stage (first match wins, never blocks, fallback for escalations until Tier 2); `manager.go` seed sync, validated edits and hot reload. Tests: `golden_test.go` (verdict goldens), `invariants_test.go` (I1, I3, I8), `manager_test.go` (seed upgrades, atomic rejection).
- `internal/intel`: indicator sets (`sets.go`) and the catalog of set names rules may use; the allowlisted dialer and HTTP client (`dialer.go`; it takes the configured internal networks only, never the sensor's learned set, D-130; address classes in `addr.go`, clock sync in `clock_linux.go`), the connector registry (`registry.go`), feeds and their parsers (`feeds.go`), feed sync (`sync.go`), and lookups with their argument checks, cache and quotas (`lookup.go`, `lookup_providers.go`). Tests serve fixture feeds from a local TLS server (`helpers_test.go`: fakeNet); `TestInvariant_I4` is in `dialer_test.go`.
- `internal/alert`: alerting (SPEC section 11). `inbox.go` the dispatcher's input: bounded, keyed by (device, rule, destination), never blocks; a candidate from Tier 2 carries the agent's verdict, and `PutReviewed` hands over a finished job's review with it (D-132). `dispatcher.go` stores alerts, dedupes in event time, raises the overflow alert, keeps states (`SetState`, for M7) and routes notifications, now or in the hourly digest; `deliver.go` one bounded queue and retrying worker per channel; `webhook.go` and `smtp.go` the notifiers, built on the allowlisted dialer only; `render.go` the email text and `clean`. Tests: `invariants_test.go` (I1 through the real Tier 1 engine, a stalled notifier; package `alert_test`), `notifiers_test.go` (`TestInvariant_I4_Notifiers` with a fake SMTP server), `dispatcher_test.go`.
- `internal/agent`: Tier 2. `agent.go` the queue, grouping, verdict cache, workers, budget and fallback; `provider.go` the `LLMProvider` interface; `pseudonym.go` per-job pseudonyms and mapping back (I5); `prompt.go` the fixed system prompt and the context block; `tools.go` the five read-only tools and their argument checks; `output.go` the output schema, validation and guardrails. `internal/agent/anthropic`: the only adapter, on the official Go SDK with its environment defaults, retries and telemetry off (D-067). Tests use a scripted fake provider, the real store and the real lookups with no keys; `TestInvariant_I4_LLM` is in the adapter's tests.
- `cmd/lfa/pipeline.go`: sensor, inventory, Tier 1, Tier 2 for escalations (`agent.go`; live only, with an `llm` section and its key), then the alert dispatcher with its notifiers (`notify.go`), with the store and feed sync beside them (feed sync, Tier 2 and notifications run only live; replay never connects out, but stores and logs alerts). `cmd/lfa/intel.go`: `lfa intel status|sync|lookup`; `cmd/lfa/notify.go`: `lfa notify test`; `cmd/lfa/admin.go`: `lfa admin set-password`. The dashboard runs in live runs that set `dashboard.bind`.
- `internal/web`: the dashboard (SPEC section 13). `server.go` the options, middleware (headers and CSP, Host check, sessions, CSRF) and sign-in; `auth.go` argon2id, tokens and the sign-in limiter; `pages.go` the route table (every POST names its audit action) and the pages, the Agent page's list of reviews among them (D-133); `api.go` the read-only JSON API; `traffic.go` the Traffic page, a host's page, a device's traffic and `/api/v1/traffic` (templates `traffic.html`, `traffic_host.html`, the Traffic section of `device.html`); `tlscert.go` the self-signed certificate, and reading a configured one again when it is renewed (D-134); `templates/` and `static/` (vendored HTMX and uPlot under `static/vendor`, pinned by hash in `security_test.go`). Tests drive the real handler over a real store, rule manager, dispatcher and inventory (`helpers_test.go`); argon2 runs with cheap parameters except in `TestRealHashParameters`.
- `deploy/`: the systemd unit (`Type=notify`, `WatchdogSec=30s`), `install.sh`, the example config, and the seed rules in `rules.d/`, embedded into the binary by `deploy/seeds.go`.
- `internal/watchdog`: per-stage liveness and `sd_notify` (SPEC section 15). Each stage's main loop calls its `Alive` hook from a ticker; the supervisor pings systemd only while all are fresh.
- `docs/runbook.md`: setup and operation on a Pi. `tools/trafficgen` (synthetic home traffic over AF_PACKET) and `tools/soak/soak.sh` (the soak harness): not part of the binary.
- `testdata/`: generated fixtures only. `testdata/sensor/` holds the synthetic pcaps and golden event streams; `testdata/inventory/` the enriched streams and stored devices those pcaps produce; `testdata/rules/` the verdicts the seed rules give for those streams and for hand-built cases; `testdata/intel/` made-up feeds and lookup answers in each provider's format (provider data must never be copied in: their terms forbid redistribution).

## Rules of the road

- One milestone per branch and pull request. Do not start the next until `make check` passes.
- Write the acceptance-criteria tests before or with the code. Invariant tests are named `TestInvariant_I1` and so on, and grow with each milestone.
- No dependency, and no decision the spec leaves open, without a DECISIONS.md entry. Prefer the standard library.
- No network access in tests; no secrets anywhere in the repo, fixtures included.
- Ask before changing an invariant, an interface named in the spec, or the event schema.
- Verify library APIs, provider endpoints, and rate limits against current docs, not memory.
- End each session with a short status: done, not done, open questions.
