# Decisions

Choices made where SPEC.md is silent or leaves a default open, and every dependency with its reason (SPEC section 18, items 5 and 6). Newest last. Spec changes themselves are logged in SPEC.md Appendix A.

## M0 (2026-11-29)

**D-001 Go toolchain.** Go 1.27.4, the current stable release, installed in `~/.local/go` on the dev Pi (checksum verified against go.dev). `go.mod` pins `go 1.27.4`; CI reads it from there.

**D-002 Module path `lfa`.** No Git remote exists yet. Rename to the repository path (for example `github.com/<owner>/lfa`) when one is created; it is a mechanical import rewrite.

**D-003 Dependency: `go.yaml.in/yaml/v3` v3.0.6** (config parsing). `gopkg.in/yaml.v3` was archived in April 2025. This is the YAML organization's maintained copy, same API, last released 2026-10-13. `go.yaml.in/yaml/v4` v4.0.0 (2026-11-04) is too new to adopt; revisit later.

**D-004 Dev tool: staticcheck `honnef.co/go/tools` v0.8.2 (release 2026.2.2)**, pinned with the `tool` directive in `go.mod` and run as `go tool staticcheck`. One pinned linter, no separate install step, the same version locally and in CI. Its own dependencies (`golang.org/x/tools`, `golang.org/x/mod`, `golang.org/x/sync`, `golang.org/x/exp/typeparams`, `github.com/BurntSushi/toml`) are tool-only and never linked into `lfa`.

**D-005 CI: GitHub Actions**, `ubuntu-latest`, running `make check REQUIRE_RACE=1`. `actions/checkout` v7.0.1 and `actions/setup-go` v7.1.0 are pinned by commit SHA, with `permissions: contents: read` and `persist-credentials: false`. The workflow is inert until the repository has a GitHub remote.

**D-006 Race detector on the Pi.** ThreadSanitizer needs a 48-bit virtual address space; Raspberry Pi OS arm64 kernels use 39 bits, so `go test -race` cannot run on the dev Pi. `make test` probes for it and, when unavailable, runs tests without `-race` and prints a warning. CI sets `REQUIRE_RACE=1`, which turns the fallback into a failure, so the race detector still gates every pull request. Until a remote exists, race coverage is unverified.

**D-007 Config loading.** Strict YAML decoding: unknown keys and multiple documents are rejected. Only sections implemented so far exist (`log`, `capture`, `internal_networks`, `local_domains`, `data_dir`, `dashboard`); later milestones add theirs with tests and an example entry. An absent or empty list takes its default. Validation reports every problem at once, each prefixed with its key. `dashboard.bind` is already validated (RFC 1918 or ULA, non-zero port, never unspecified or public IPv6), because the rule is fixed by SPEC section 13 and costs nothing to enforce early.

**D-008 `lfa run` in M0** loads and validates the config, starts the JSON logger at the configured level, warns that capture stays off when `capture.interface` is empty, and waits for SIGINT or SIGTERM. Exit codes: 0 success, 1 config or runtime error, 2 usage error. Subcommands from later milestones are listed as planned in the usage text instead of being stubbed.

**D-009 Version stamping.** `make` sets `main.version` from `git describe --tags --always --dirty` (`dev` when there are no commits). `lfa version` adds the commit from Go's embedded VCS build info, the Go version, and the platform.

**D-010 systemd unit details** beyond the SPEC section 15 list:
- `MemoryMax=400M` with `GOMEMLIMIT=300MiB`, giving headroom over the 200 MB steady-state target.
- `StateDirectory=lfa`, so systemd creates `/var/lib/lfa` with the right owner before `ReadWritePaths` applies.
- `EnvironmentFile=-/etc/lfa/secrets.env`; the leading `-` tolerates a missing file before any connector needs a key.
- `CapabilityBoundingSet=CAP_NET_RAW`, plus `PrivateDevices`, `ProtectKernel*`, `ProtectControlGroups`, `RestrictNamespaces`, `RestrictAddressFamilies` (AF_PACKET, AF_INET, AF_INET6, AF_UNIX, AF_NETLINK), `LockPersonality`, `MemoryDenyWriteExecute`, `SystemCallArchitectures=native`. `systemd-analyze security` rates it 4.0 ("OK").
- `WatchdogSec` stays commented out until M8 adds watchdog pings; set earlier, systemd would kill the daemon.
- `CAP_NET_ADMIN` is left out until M1 shows whether promiscuous mode needs it (SPEC section 15).

**D-011 Package placeholders.** Each `internal/` package from SPEC section 5 has a `doc.go` stating its responsibility and the milestone that implements it. The logger constructor lives in `cmd/lfa`, since SPEC section 5 has no logging package.
