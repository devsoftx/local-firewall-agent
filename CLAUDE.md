# CLAUDE.md

Guide for Claude Code sessions on LFA (Local Firewall Agent). Read `SPEC.md` (v0.2, approved 2026-11-29) and this file at the start of every session. The spec wins over code; change the spec first.

## Status

- M0 (scaffold): done. Merged into `main` on https://github.com/devsoftx/local-firewall-agent (public) as PR #1, merge commit 4ba2654; CI passed with the race detector on amd64.
- M1 (sensor, SPEC section 17): in progress on branch `m1-sensor`.

## Environment

- The dev machine is the target hardware: Raspberry Pi 4, 8 GB, Debian 13 (trixie) arm64, root on an SD card. `eth0` and `wlan0` are both on the LAN today; `eth0` becomes the capture port later.
- Go 1.27.4 lives in `~/.local/go`. `~/.profile` adds `~/.local/go/bin` and `~/go/bin` to `PATH`; if `go` is not found, `export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"`.
- `gh` is logged in as `devsoftx` and pushes over SSH (`origin` is `git@github.com:devsoftx/local-firewall-agent.git`). Git identity is set in this repo's local config only (not global). The repository is public: never commit anything that identifies the home network (real IPs, MACs, hostnames); use documentation ranges such as `2001:db8::/32` and `192.0.2.0/24` in tests.
- The race detector cannot run on this kernel (39-bit virtual addresses; ThreadSanitizer needs 48). `make test` falls back to tests without `-race` and says so. CI runs `make check REQUIRE_RACE=1`, which fails instead of falling back. See DECISIONS.md D-006.

## Commands

```bash
make check          # gate for every milestone: gofmt, vet, staticcheck, go mod tidy -diff, tests, arm64 build
make build          # bin/lfa for this machine
make build-arm64    # bin/lfa-linux-arm64, static (CGO_ENABLED=0)
go test ./internal/config/ -run TestName -v
bin/lfa version
bin/lfa run --config deploy/config.example.yaml   # Ctrl-C to stop
```

## Layout

- `cmd/lfa`: CLI entry point (`run`, `version`), logger setup, and a test that checks `deploy/lfa.service` against SPEC section 15.
- `internal/config`: strict YAML config loading and validation. When adding a config section, update `config.go`, `deploy/config.example.yaml`, and the tests together.
- `internal/{event,sensor,inventory,rules,intel,agent,alert,store,web}`: placeholders with a `doc.go` naming the milestone that fills them.
- `deploy/`: systemd unit, example config. The install script comes in M8.
- `testdata/`: generated fixtures only.

## Rules of the road

- One milestone per branch and pull request. Do not start the next until `make check` passes.
- Write the acceptance-criteria tests before or with the code. Invariant tests are named `TestInvariant_I1` and so on, and grow with each milestone.
- No dependency, and no decision the spec leaves open, without a DECISIONS.md entry. Prefer the standard library.
- No network access in tests; no secrets anywhere in the repo, fixtures included.
- Ask before changing an invariant, an interface named in the spec, or the event schema.
- Verify library APIs, provider endpoints, and rate limits against current docs, not memory.
- End each session with a short status: done, not done, open questions.
