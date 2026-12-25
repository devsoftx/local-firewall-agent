# Decisions

Choices made where SPEC.md is silent or leaves a default open, and every dependency with its reason (SPEC section 18, items 5 and 6). Newest last. Spec changes themselves are logged in SPEC.md Appendix A.

## M0 (2026-11-29)

**D-001 Go toolchain.** Go 1.27.4, the current stable release, installed in `~/.local/go` on the dev Pi (checksum verified against go.dev). `go.mod` pins `go 1.27.4`; CI reads it from there.

**D-002 Module path `github.com/devsoftx/local-firewall-agent`**, matching the GitHub repository. It started as `lfa` before the repository existed. The binary is still named `lfa` (from `cmd/lfa`).

**D-003 Dependency: `go.yaml.in/yaml/v3` v3.0.6** (config parsing). `gopkg.in/yaml.v3` was archived in April 2025. This is the YAML organization's maintained copy, same API, last released 2026-10-13. `go.yaml.in/yaml/v4` v4.0.0 (2026-11-04) is too new to adopt; revisit later.

**D-004 Dev tool: staticcheck `honnef.co/go/tools` v0.8.2 (release 2026.2.2)**, pinned with the `tool` directive in `go.mod` and run as `go tool staticcheck`. One pinned linter, no separate install step, the same version locally and in CI. Its own dependencies (`golang.org/x/tools`, `golang.org/x/mod`, `golang.org/x/sync`, `golang.org/x/exp/typeparams`, `github.com/BurntSushi/toml`) are tool-only and never linked into `lfa`.

**D-005 CI: GitHub Actions**, `ubuntu-latest`, running `make check REQUIRE_RACE=1`. `actions/checkout` v7.0.1 and `actions/setup-go` v7.1.0 are pinned by commit SHA, with `permissions: contents: read` and `persist-credentials: false`.

**D-006 Race detector on the Pi.** ThreadSanitizer needs a 48-bit virtual address space; Raspberry Pi OS arm64 kernels use 39 bits, so `go test -race` cannot run on the dev Pi. `make test` probes for it and, when unavailable, runs tests without `-race` and prints a warning. CI sets `REQUIRE_RACE=1`, which turns the fallback into a failure, so the race detector still gates every pull request. CI is the only place it runs.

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

## M1 (2026-11-29)

**D-012 Dependency: `github.com/gopacket/gopacket` v1.8.1** (capture, pcap files, L2 to L4 decoding). SPEC section 4 names gopacket `afpacket`. The original `google/gopacket` has tagged nothing since v1.1.19 (2020). `gopacket/gopacket` is the maintained fork: BSD 3-Clause, v1.8.1 released 2026-11-25, with security releases v1.7.6 and v1.7.7 that hardened the decoders. Its `afpacket` package is pure Go (`golang.org/x/sys/unix`, no cgo), checked by building with `CGO_ENABLED=0` and by the namespace test in D-025. Used: `afpacket` (live capture), `pcapgo` (pcap and pcapng reading; writing in tests), `layers` (Ethernet, 802.1Q, IPv4, IPv6, TCP, UDP, ICMPv6; packet building in tests). Not used: `pcap` (libpcap, cgo), `routing`, and gopacket's application-layer decoders (D-021). It brings `golang.org/x/net` v0.59.0 (`bpf`, imported by `afpacket`) and `golang.org/x/sys` v0.48.0, both from the Go team; the versions are the ones MVS selects with the staticcheck tool's requirements (D-004). `vishvananda/netlink` and `netns` appear in `go.sum` only, from gopacket's module graph, and are not linked into `lfa`.

**D-013 Event IDs: ULIDs from an in-house generator, no dependency.** `oklog/ulid` v2.1.2 is maintained, but a ULID is a 48-bit millisecond timestamp and 80 random bits in Crockford base32, about 60 lines with the standard library (SPEC section 4: prefer the standard library). The generator is monotonic as the ULID spec describes: within one millisecond the random part is incremented. It also keeps the previous timestamp when time goes backwards, so IDs always sort in generation order. Tests use the ULID spec's examples. Production entropy is `crypto/rand`. Golden tests use ChaCha8 with a fixed seed, so IDs depend only on packet timestamps.

**D-014 The clock and the `EventSource` interface live in `internal/event`.** SPEC section 5 has no clock package. The clock and the ID generator are injected into every component, and every stage already imports `event`. `EventSource` (named in SPEC section 2, shape unspecified) is `Run(ctx, out chan<- Event) error`. Live sources never block on `out`: when the queue is full they drop the event and count it (I8). Replay waits for room instead. A replay is not capture, so I8's "nothing blocks capture" is not at stake, and a replay always yields the same events.

**D-015 Event JSON.** `ts` is UTC with milliseconds (`2026-11-28T23:41:07.123Z`), as in the SPEC example. `device_mac` is always present (`""` when the direction is unknown). `src_ip`, `dst_ip` and `proto` are omitted when absent (`device_seen`, `scan_suspected`). `src_port` and `dst_port` appear exactly when `proto` is `tcp` or `udp`, port 0 included. `proto` is the IANA keyword in lower case (`tcp`, `udp`, `icmp`, `icmpv6`, `gre`, `esp`, `ipip`, ...) or the protocol number. `fields` is a typed struct per event type; decoding refuses unknown types.

**D-016 Field meanings the spec leaves open.**
- `src` and `dst` are the flow's initiator and responder for every flow-derived event (`flow_*`, `dns_*`, `tls_hello`), so `src` is the device for egress. `dns_query.resolver_ip` is the query packet's destination.
- `bytes_out` counts bytes from `src` to `dst`, and `bytes_in` the reverse; `packets` counts both directions. Bytes are IP bytes (IPv4 total length, IPv6 payload length plus 40) taken from headers, so truncated captures still count correctly. `duration_ms` runs from the first to the last packet of the reporting window. After an `active_timeout` report, a new window begins.
- `dns_answer.answers[]` holds objects `{name, type, ttl, data}`, with `data` for A, AAAA, CNAME, PTR and NS, at most 32 per event. `rcode` and `qtype` are mnemonics (`NXDOMAIN`, `AAAA`), or `RCODEn` and `TYPEn` for unknown values.
- `tls_hello.alpn` is the list of offered protocols (at most 8). `ja4` is always computed (D-022).
- `device_seen.fields.details` is an object with per-source keys: DHCP `hostname`, `dhcp_fingerprint` (option 55 as `1,3,6`), `dhcp_vendor_class`, `dhcp_message_type`, `requested_ip`; mDNS `hostname`, `services` (`_googlecast._tcp`), `txt`; SSDP `server`, `location`, `nt` (NT, or ST in a response), `usn`. The top-level `src_ip` is the address the device used in that frame (ARP sender, DHCP `ciaddr`, mDNS or SSDP source). Its `direction` is `unknown`. A `frame` event carries no address: before a gateway is known, a frame's source address may belong to the internet, not the device. (Repeated ones may: D-116.)
- `scan_suspected` has `src_ip` set to the initiator, and no destination or `proto`, since its counts mix the initiator's TCP, UDP and other flows. Its direction and device come from the flow that crossed the threshold.
- Every string taken from the network is made printable before it enters an event (I6). DNS names and SNI use DNS presentation format: printable UTF-8 kept, `.` and `\` inside a label escaped, any other byte written as `\DDD`. They are lower-cased on port 53 and for SNI; mDNS keeps case. Other text (DHCP, TXT, SSDP, ALPN) keeps printable UTF-8, doubles `\`, and writes other bytes as `\xHH`. Each value is cut to 255 bytes.

**D-017 Direction details** (SPEC section 6).
- With no gateway known, every flow is `unknown`, not `lateral`, since traffic to the router cannot yet be told apart from traffic between two devices.
- Direction is computed for each event, not stored on the flow. A flow that starts before the gateway is learned has an `unknown` flow_start and a correct flow_end.
- Group (multicast, broadcast) destinations are `unknown`. Flows are unicast only anyway (D-019).
- Learning: DHCP OFFER or ACK router option (option 3, at most 8 addresses), resolved through the ARP sender address in requests or replies, in either order. Also IPv6 router advertisements with a non-zero router lifetime that pass the RFC 4861 checks (hop limit 255, link-local source, code 0). The gateway is the frame's source MAC. At most 8 gateways.
- Learned gateways expire, so a stale or rogue entry cannot hold a slot forever: one learned from an RA after its router lifetime (refreshed by each RA, withdrawn by an RA with lifetime 0), one learned from DHCP and ARP after 24 hours (refreshed by every ARP from the router's address, which routers send constantly). A full set takes a new gateway only when an entry has expired. In learning mode, a LAN host that sends router advertisements can still become a gateway; configuring `capture.gateway_macs` is the defence.
- When `capture.gateway_macs` is set, learning is off, so a rogue router advertisement or DHCP server cannot change how traffic is classified. RA prefixes are then accepted only from the configured gateways.
- A mid-stream TCP flow with equal ports takes the LAN side (a non-gateway MAC talking to a gateway MAC) as the client. When neither side qualifies, the client is the sender of the first packet.
- A SYN-ACK seen without its SYN is oriented by the SYN-ACK (its receiver initiated) and is not mid-stream: the connection is just starting, and R-0020 and R-0110 should see it.

**D-018 Internal addresses.** `sensor.InternalSet` holds them for later stages (M4 lookups, M5 pseudonymization). It is safe for concurrent reads. It contains the configured `internal_networks`; RA prefixes with the on-link or autonomous flag, of length /32 or longer, at most 16, each kept for its valid lifetime (refreshed by each RA, withdrawn by a valid lifetime of 0), so ISP prefix changes age out; and the source addresses of non-gateway LAN MACs, at most 4,096, oldest evicted first. No address is learned before a gateway is known, because the router's frames would otherwise make internet addresses internal. **Accepted risk** (owner-approved as written, 2026-11-29): as SPEC section 6 requires, any LAN host can make an address internal by sending one packet with it as the source, and 4,096 such packets flush the real entries. For I5 that means a compromised device could stop lookups of its C2 address. Learning stays as described. If this is ever revisited, the options were to require an exchange in both directions before learning an address, or to have lookups ignore learned addresses outside the configured and RA prefixes. Since D-130 the learned addresses no longer decide what LFA may connect to; what is said here about lookups stands.

**D-019 Flow table.**
- Every IP protocol is a flow: TCP and UDP by 5-tuple, others (ICMP, GRE, ESP, IP-in-IP, ...) by addresses and protocol with no ports, so traffic to a known-bad address is seen whatever protocol it uses (R-0010). ICMPv6 neighbour discovery and MLD are link control and are not flows. Only unicast is tracked: broadcast and multicast go to the `device_seen` parsers.
- Fragments: a first fragment carries the L4 header and is handled like any packet; later fragments are matched to its flow by (source, destination, protocol, IP ID) and counted in it (at most 1,024 datagrams tracked; a later fragment that arrives first is only counted in the stats). IPv6 extension headers (hop-by-hop, routing, destination options, AH, fragment) are walked to the upper-layer header.
- Tunnels are not unwrapped: the decoder stops at the first IP header. An IP-in-IP or 6in4 packet is a flow to the tunnel endpoint, and Ethernet carried inside anything is not decoded, so an inner header can never pose as the outer one (hide the peer, forge MACs, inject a router advertisement).
- There are two idle timeouts, `flow.idle_timeout_tcp` (5 min) and `flow.idle_timeout_udp` (1 min, also used for other protocols). These are Zeek's defaults. The spec names a single idle timeout, but IoT devices hold TCP connections that idle for minutes between keepalives; one short timeout would split them into many mid-stream flows.
- The active timeout is checked when a packet arrives: a packet `flow.active_timeout` or more after the window started first makes the flow report that window. A flow that went quiet therefore ends `idle` instead of reporting an active window it no longer has.
- FIN from both sides ends a flow with `fin`, and RST from either side with `rst`. The flow then lingers for 15 s and absorbs stray packets (the last ACK, retransmissions) instead of starting a mid-stream flow; a pure SYN on the same ports starts a new one.
- The sensor tracks how far each side has sent. An RST counts only if its sequence number is exactly the sender's next one (RFC 5961 section 3.2), or, from a side not seen yet (a closed port answering a SYN), if it acknowledges what the other side sent. A FIN counts only if it continues the sender's stream. Others are ignored and counted (`ignored_resets`, `ignored_fins`): otherwise an endpoint could inject a reset the peer's stack ignores, and the rest of the connection would vanish into the linger. If the mirror loses segments, a real RST or FIN may be ignored; the flow then ends `idle` instead, which loses nothing.
- Eviction at `flow.max_entries` is least-recently-used. The evicted flow emits `flow_end` with `end_reason: idle` (the LRU flow is the one idle the longest), and the eviction is counted. Its bytes are not lost, and flooding the table cannot make a flow skip R-0100 or R-0104. **Resolved** (owner-approved as written, 2026-11-29): evicted flows keep `end_reason: idle`. There is no `evicted` value, which would have been an event-schema change.
- An idle `flow_end` is stamped at its deadline (last packet plus idle timeout), not at the time the next packet happened to arrive.
- At the end of a replay, every flow is drained and ends `idle` at its deadline. At a live shutdown, open flows are discarded without a `flow_end`; the stop log reports how many. **Resolved** (owner-approved as written, 2026-11-29): shutdown does not emit them.
- The default of 65,536 entries is about 25 MB at worst. The accepted range is 64 to 262,144.

**D-020 IP-to-name map.** It learns from A and AAAA answers that come from port 53 and answer a query seen on the same flow (same DNS ID), so no host can plant names with forged answers; unsolicited answers are still reported as `dns_answer` and counted. Queries must go to port 53. It stores the question name, not the CNAME target, so a CDN chain still names the site. Each answer is stored twice, under (asker, address) and under the address alone, so shared CDN addresses get the asking device's name, and other addresses of the same device (IPv6 privacy addresses) still get one. An entry lives `names.max_age` (30 min) from its last answer, whatever the DNS TTL: devices often connect on cached answers. At most `names.max_entries` (8,192) entries, LRU. A `flow_end` looks the name up again when its `flow_start` had none. Precedence is SNI, then DNS, then none.

**D-021 Parsers above L4 are this package's own**, not gopacket's: DNS (also used for mDNS), TLS ClientHello, DHCPv4, ARP, router advertisements, SSDP. That keeps escaping (D-016) and size limits in one place and decodes only what events use. Limits: DNS rejects more than 16 questions, keeps 4, reads at most 64 records per section, follows at most 32 compression pointers per name, and refuses names over 255 bytes. A ClientHello is at most 16 KiB with 8 ALPN values kept. DHCP keeps 64 option-55 entries. mDNS keeps 16 services and 16 TXT strings. SSDP reads at most 8 KiB and 32 headers. TCP is reassembled only at the start of a stream, never for a mid-stream flow: a ClientHello on any port (detected by content), and DNS on TCP port 53. Segments must arrive in order (a gap ends reassembly), with at most 20 KiB and 32 segments per direction, 10 s per stream, and 512 flows at once; when all 512 slots are taken, the oldest stream is dropped for the new one, so stalled starts cannot block real ClientHellos, which complete within a round trip. Data on a SYN (TCP Fast Open) starts after the SYN's sequence number. A panic while handling a frame is recovered and counted as a last defence; the fuzz tests are the real guard.

**D-022 JA4 is implemented; the rest of JA4+ is not.** FoxIO's README says JA4 (TLS client fingerprinting) is BSD 3-Clause with no patent claims. JA4S, JA4H, JA4X and the other JA4+ methods are patent-pending under the FoxIO License 1.1, which restricts monetization, so LFA does not implement them. The code follows FoxIO's published algorithm (`technical_details/JA4.md`); no FoxIO code is copied. Tests use that document's worked example (`t13d1516h2_8daaf6152771_e5627efa2ab1`), its hash without signature algorithms (`6d807ffa2a79`), and its ALPN table. Only TLS over TCP (`t`) is fingerprinted; QUIC is a non-goal.

**D-023 device_seen sources and dedupe.** `frame`: once per MAC per run (4,096 MACs, LRU, so a MAC flood re-emits instead of growing memory). Other sources: once per (MAC, source, details), 4,096 remembered; for DHCP the comparison ignores message type and addresses, which change on every exchange. DHCP client messages give `device_seen` for `chaddr`; server OFFER and ACK only teach router addresses. mDNS: responses only. SSDP: NOTIFY `ssdp:alive` and search responses; M-SEARCH and `ssdp:byebye` are ignored. **Amended by D-116:** a MAC or address still in use is reported again every 5 minutes.

**D-024 scan_suspected.** Per initiator address, over a tumbling `scan.window` (60 s), counting new flows. It fires once per window when distinct destination ports reach `scan.distinct_ports` (100) or distinct destination hosts reach `scan.distinct_hosts` (100). Mid-stream flows count only from `flow.idle_timeout_tcp` after the first frame: before that, a burst of them is the connections that predate the sensor; after it, it is a FIN, NULL, ACK or XMAS scan. At most 1,024 initiators tracked (LRU); with the largest thresholds config allows (1,000 each), that is about 60 MB at worst. **Resolved** (owner-approved as written, 2026-11-29): the default thresholds, 100 ports or 100 hosts per minute per initiator, stand until M8 checks them against real traffic.

**D-025 Promiscuous mode needs only `CAP_NET_RAW`** (follow-up to D-010; SPEC section 15). Kernel source: in Linux v6.18 `net/packet/af_packet.c`, the only capability check is `ns_capable(CAP_NET_RAW)` at socket creation. `PACKET_ADD_MEMBERSHIP` with `PACKET_MR_PROMISC` goes through `packet_mc_add`, `packet_dev_mc` and `dev_set_promiscuity` with no check. Test on the dev Pi (kernel 6.18): inside a user and network namespace, a binary restricted to `CAP_NET_RAW` (`setpriv --bounding-set=-all,+net_raw`) opened a TPACKET_V3 socket on `lo` with gopacket and set `PACKET_MR_PROMISC`. The interface's promiscuity count went from 0 to 1, and back to 0 when the socket closed. With no capabilities, opening the socket failed with EPERM. `deploy/lfa.service` therefore keeps `CAP_NET_RAW` alone; its comment now says why, and its test also checks `CapabilityBoundingSet`. The membership belongs to the socket, so the interface returns to its previous state when LFA exits.

**D-026 Live capture.** TPACKET_V3 ring of 16 MiB (32 blocks of 512 KiB, 4 KiB frames), about 1.3 s of a saturated 100 Mbit/s mirror. Poll timeout 250 ms; flow timeouts advance once a second from the injected clock (a timer for timeouts, not a loop over traffic). In live mode, event times come from the injected system clock, which carries Go's monotonic reading, so timeouts survive wall-clock steps on the RTC-less Pi. Frames longer than a ring frame are truncated; byte counts come from IP headers and stay right. The kernel's drop counter is reported. If reading fails (the interface went down, for example), the socket is reopened with backoff from 1 s to 30 s while flow state and timeouts carry on; only a failure to open the socket at startup stops `lfa run`. Generic receive offload on the capture NIC would merge mirrored frames and undercount `packets`; the M8 runbook should turn it off. At startup, a capture interface with IP addresses logs an error (SPEC section 15); the health warning arrives with the dashboard (M7). The Pi's own MACs are those of every local interface.

**D-027 `lfa run` in M1.** `--pcap FILE` replays the file and exits. Until the inventory consumes events (M2), each event is logged as JSON (`"msg":"event"`): at info in replay and at debug live, so journald on the SD card is not flooded. The sensor's counters are logged at the end of a replay and when live capture stops. Replay through the CLI uses production (random) IDs; golden tests use deterministic ones.

**D-028 Config keys added:** `flow.max_entries`, `flow.idle_timeout_tcp`, `flow.idle_timeout_udp`, `flow.active_timeout`, `names.max_entries`, `names.max_age`, `scan.window`, `scan.distinct_ports`, `scan.distinct_hosts`, `queues.sensor_events`. Durations are YAML strings (`5m`); a bare number is rejected as ambiguous. Each key has a range, checked with the rest of the config. The upper bounds keep the worst case inside the unit's `MemoryMax=400M`: `flow.max_entries` at most 262,144 (about 100 MB), `scan.distinct_ports` and `scan.distinct_hosts` at most 1,000.

**D-029 Fuzzing.** Every parser, plus the whole sensor fed a sequence of frames, has a native Go fuzz test. `make fuzz` runs each for 60 s (`FUZZTIME`). `make check` runs each for 3 s (`FUZZSMOKE`), so CI fuzzes on every push without a workflow change. A plain `go test` runs the seed corpus.

**D-030 Fixtures.** Test helpers in `internal/sensor/golden_test.go` generate the pcaps and golden event files in `testdata/sensor/`; `go test ./internal/sensor -run 'TestFixtures|TestGolden' -update` rewrites them. `TestFixturesAreCurrent` fails when a committed pcap differs from its generator. Addresses are documentation ranges and MACs are locally administered (`02:00:00:00:00:xx`). The fixture LAN is deliberately 192.0.2.0/24, which is not RFC 1918, to show that direction does not depend on address ranges; 198.51.100.0/24, 203.0.113.0/24 and 2001:db8::/32 stand for the internet and the public IPv6 LAN.

## M2 (2026-11-29)

**D-031 Dependency: `modernc.org/sqlite` v1.63.0** (the store; named in SPEC section 4). It is a pure-Go translation of SQLite 3.54.1 with a linux/arm64 build, so `CGO_ENABLED=0` still holds. It is actively maintained: v1.61.0 (2026-10-21), v1.62.0 (2026-11-07) and v1.63.0 (2026-11-22). The project requires downstream modules to pin the `modernc.org/libc` version its own `go.mod` uses, so `go.mod` pins `modernc.org/libc` v1.80.1. Linked into `lfa` with it: `modernc.org/libc`, `mathutil`, `memory`, `github.com/dustin/go-humanize`, `github.com/google/uuid` and `github.com/remyoudompheng/bigfft` (checked with `go version -m`); `github.com/google/pprof` is only in `go.sum`. `modernc.org/libc` also raises `golang.org/x/tools`, which only the staticcheck tool uses, to v0.52.0. The arm64 binary grows to 13.7 MB.

**D-032 Dependency: `golang.org/x/net/publicsuffix`** (registrable domains for baselines; named in SPEC section 4). It comes with `golang.org/x/net` v0.61.0, already a dependency. Its list is publicsuffix.org's revision of 2026-02-06; it is updated by moving `x/net` to a newer version.

**D-033 Enrichment in the event.** SPEC sections 3, 7 and 8 have the inventory attach a device snapshot and a baseline result before Tier 1, and rules match them as `device.*` and `baseline.*`. They are two top-level objects, omitted on events straight from the sensor, so the M1 schema is unchanged: `device` {`class`, `class_source`, `vendor`, `label`, `model`, `kev`} and `baseline` {`destination`, `learning`, `new_destination`}. `kev` is false until KEV matching arrives with the KEV feed (M4). **Resolved** (owner-approved as written, 2026-11-29): this shape is the approved event-schema addition. SPEC section 6 describes it from 0.3 (Appendix A, C28).

**D-034 The IEEE OUI registry is not bundled.** SPEC section 7 asks for a bundled vendor table, but I found no IEEE terms that allow redistributing the registry, and this repository is public. LFA reads the IEEE MA-L listing in its published CSV form from `data_dir/oui.csv` when the file is there; without it, vendors stay empty and classification relies on DHCP and announced services. M4's feed sync can download it into the `oui` table. MA-M and MA-S blocks are not used (they are since M9, D-112). Locally administered (randomized) MACs never have a vendor. **Resolved** (owner-approved as written, 2026-11-29): the registry is not bundled. LFA reads `data_dir/oui.csv`, and M4's feed sync downloads it. SPEC sections 7 and 9 say so from 0.3 (Appendix A, C29).

**D-035 Store design** (SPEC section 12).
- Writes use one connection (`SetMaxOpenConns(1)`), owned by one writer goroutine. Reads use a separate pool of 4 read-only (`query_only`) connections, which WAL lets run alongside writes.
- Pragmas: WAL, `synchronous=NORMAL`, `busy_timeout` 5 s, foreign keys on, and `BEGIN IMMEDIATE` transactions.
- The priority channel (`queues.store_priority`, 256) makes producers wait. The bulk channel (`queues.store_bulk`, 256) never waits: a write that does not fit is dropped and counted.
- A transaction holds up to 500 rows or what arrives within 1 s of its first op. Each op states its row count, and large writes are split into ops of at most 500 rows. An op can ask to commit at once (a new device, shutdown).
- If an op fails, the batch's ops are retried one at a time, so one bad write cannot lose the others. If the transaction itself cannot begin or commit (database locked, disk full), every op gets that error at once instead of waiting out the busy timeout again for each op.
- `Sync` is a barrier across both channels. A write submitted while the store closes returns `ErrClosed` rather than waiting forever.
- Times are Unix milliseconds. Tables are `STRICT`, and `services` and `ips` are JSON columns.
- Migrations are embedded SQL files (`NNNN_name.sql`), applied at start, one transaction each. A database newer than the binary is refused, not written to. A released file is never edited. M2 creates only the tables it uses (`devices`, `device_baseline`, `metrics_rollup`); the rest of SPEC section 12 arrives with the milestones that write them.

**D-036 Inventory details** (SPEC section 7).
- Only `device_seen` creates a device. A flow naming a MAC that was never seen gets no snapshot, so R-0001 always sees a new device on its first `device_seen`.
- `new_device` means the MAC is absent from the inventory, which is loaded from the store at start; a restart therefore does not re-alert. Beyond `inventory.max_devices` (1,024), a new MAC is reported as new once per run but not kept. (D-116 changes what happens after 4,096 such MACs.)
- The DHCP host name wins. An mDNS host name, with `.local` removed, is used while there is none.
- `services` holds mDNS service types and SSDP NT and ST values, at most 32.
- `ips[]` comes from `device_seen` source addresses and from the device's side of each flow event: the source for egress and lateral flows, the destination for ingress. Each is kept 7 days in event time, at most 32 per device, oldest dropped first.
- `last_seen` follows every event naming the device, except an idle `flow_end`, which is stamped at its deadline, minutes after the device was last on the wire. It and each address's last-seen time are written with the next flush. Addresses older than 7 days (by the device's `last_seen`) are dropped when the device is written.
- At start, the vendor and the automatic class are worked out again, so a new OUI file or rule table applies to known devices. An owner's class, label and model are kept.
- Resetting or extending learning, and adding a destination to a baseline from an alert, arrive with the dashboard (M7); the schema already holds `learning_until` and baseline entries with `source: owner`.

**D-037 Baseline details** (SPEC section 7).
- Only events the device initiated (egress, lateral) are checked. For an ingress flow the "destination" would be the device itself, so ingress events get no baseline result.
- The key is (registrable domain of `dst_name`, else the IP; port; proto). For a `dns_query` it is (resolver IP, 53, proto). A name that is itself a public suffix, or a single label, is used as it is.
- The baseline learns from `flow_end` and `dns_query` while the event time is before `first_seen` plus `inventory.learning_window` (7 days). It does not learn after that, so a new destination stays new until the owner adds it (M7). `new_destination` is only ever true after the window.
- At most `inventory.baseline_max_per_device` (1,024) entries per device and 131,072 in all. A destination is cut to 253 bytes, because hostile names can be about 1 KB once escaped. That keeps the worst case near 60 MB. Beyond these limits, entries are counted (`baseline_full`), not learned.
- **Known limitation, for M8:** the Pi has no real-time clock, and capture starts before NTP syncs (SPEC section 15). A device first seen while the clock is far behind gets an early `first_seen`, and its learning window may already be over once the clock is right. M8's clock-sync check should restart the learning window of devices first seen before the clock was synchronized.

**D-038 Classification table.** `internal/inventory/classes.yaml` is embedded and parsed strictly: first match wins, and conditions on vendor, DHCP vendor class, DHCP fingerprint and services are combined with AND. Order matters: strong service signals first (cast receivers, HomeKit, Matter, printers), then phones (`android-dhcp-`, `_apple-mobdev2`), then computers (`MSFT 5.0`, workstation, SSH, SMB, VNC), then weaker IoT signals (AirPlay, UPnP media devices, IoT vendors, BusyBox `udhcp`). So an Android TV is iot, and a Mac that announces AirPlay is still a computer. It is a starting table, to be refined against real devices in M8.

**D-039 Flushing.** A new device goes to the store at once and is committed at once. Everything else is flushed when a minute has passed since the last flush, in event time, or in clock time when the network is idle. The flush runs on a flusher goroutine, so a slow store never stalls the inventory. A batch the flusher cannot take yet, or one the store refuses, goes back to pending, new devices still marked as new, and is retried no sooner than 5 s later; nothing is lost and nothing is rebuilt on every event. At shutdown, a final flush commits at once. Replay uses a 20 ms batch window instead of 1 s: its database is temporary, so SD-card wear does not apply, and minutes of event time pass in milliseconds.

**D-040 Metrics rollup.** Per-minute counters go through the bulk channel: `events` by type, `bytes` (`flow_end` in plus out), and `drops` by stage (`inventory`, `sensor`, `kernel`, `store_bulk`). Minutes come from event time in replay and the clock live. A count arriving late for a closed minute is still added to that minute's row. Live, `retention.metrics_days` (180) is enforced hourly, deleting 1,000 rows at a time. Verdict counts arrive with Tier 1 (M3).

**D-041 Pipeline and CLI.** Sensor, then inventory (`queues.inventory_events`, 4,096), then, until Tier 1 exists, an event log. Live, the inventory drops events with a counter when its output is full; in replay it waits. Live capture uses `data_dir/lfa.db`. `lfa run --pcap` uses a temporary database deleted at exit, so a development replay never touches the live inventory; `--db PATH` keeps one, for example to watch `new_device` across runs.

**D-042 Config keys added:** `inventory.max_devices`, `inventory.learning_window`, `inventory.baseline_max_per_device`, `queues.inventory_events`, `queues.store_priority`, `queues.store_bulk`, `retention.metrics_days`. The database file has no key: it is always `data_dir/lfa.db`.

**D-043 Fuzzing in M2.** `FuzzLoadOUICSV` (the file will come from the network with M4) and `FuzzClassify` run under `make fuzz` and `make check`. A fuzz build of `internal/inventory` instruments the SQLite translation it links, so its first compile takes a few minutes on the Pi; later runs are cached.

## M3 (2026-11-29)

**D-044 Seed rules are embedded in the binary.** SPEC section 8 puts them in `deploy/rules.d/*.yaml`, and section 4 asks for one static binary, so `deploy/seeds.go` (package `deploy`) embeds that directory. An upgrade is a new binary, which carries the new seeds. A seed whose text changes must get a higher `seed_version`, or installs that never edited it keep the old one; `TestSeedVersionsAreBumped` fails when a seed's body changes and its `seed_version` does not.

**D-045 Rule language details** (SPEC section 8).
- A rule file is one YAML document holding a list of rules. Keys: `id` (a letter, then up to 31 letters, digits, `-`, `_`), `name`, `enabled` (default true), `priority` (1 to 9999), `when`, `verdict`, `severity` (alert and escalate rules only), `tags`, and `seed_version` (shipped seeds only). Parsing is strict: unknown keys, keys given twice and YAML aliases are errors. Every problem is reported at once, each with the rule ID and file:line.
- Field paths are the event's own attributes (`event`, `direction`, `device_mac`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `proto`), its type-specific fields by their JSON names (`fields.bytes_out`, `fields.details.hostname`), and the inventory's enrichment (`device.*`, `baseline.*`, D-033). `lfa rules fields` lists them. A rule with an `event` condition may only name fields those event types carry. Values from fixed lists (event types, directions, classes, end reasons) are checked, so `device.class: IoT` is an error, not a rule that never matches.
- Matchers: a plain value is equality; `in`; `cidr` (one network or a list); `gt` and `lt`, which combine into a range; `in_set` (one set or a list, matching any). A list field (`fields.alpn`, `fields.details.services`) matches when any element does.
- Case: domain names and MACs compare without regard to ASCII case, as DNS does (RFC 4343) and as the sensor folds them. Other bytes, and all other text, compare exactly. Full Unicode folding would let the Kelvin sign match `k`.
- Addresses: IPv4-mapped IPv6 addresses match their IPv4 form, and an IPv4-mapped `cidr` of /96 or longer means the IPv4 network it covers. A shorter mapped network, and an address with a zone, are errors.
- An `in_set` on a name field also treats an IP literal (a baseline destination, an SNI) as an address. The name is always checked as a name too. A label such as `::1%x` makes `::1%x.payload.example` parse as an IPv6 address with a zone, which must not hide `payload.example`.
- A condition on a field the event does not have is false: a field of another event type, an empty optional field, `device.*` without a snapshot, ports on a protocol other than TCP or UDP. `not` turns that into true.
- `any` is a list of condition mappings of which one must hold. R-0900 needs it: an allowlisted destination may be an address or a name. It was not in SPEC section 8's matcher table. **Resolved** (owner-approved as written, 2026-11-29): section 8 lists it from 0.3 (Appendix A, C30).
- Limits: 1,000 rules, 1 MiB per file, 1,024 values per list, 16 sets per `in_set`, 32 `any` branches, 8 levels of nesting, 64 conditions per mapping, values of at most 255 bytes.
- Not matchable yet: `dns_answer`'s `answers` (a list of objects) and the rarer `device_seen` details (`txt`, `location`, `usn`, `dhcp_message_type`, `requested_ip`).

**D-046 Rate matcher.**
- Each key (rule, `by` value) has a tumbling window that opens with its first counted event, in event time. The matcher counts events, or distinct values of the `distinct` field.
- The event that brings the count to `count` matches. Later events in the same window do not match through this rule and fall through to later rules. The first counted event at or after the window's end opens a new one.
- Only events matching the rule's other conditions are counted (SPEC section 8). An event without the `by` or `distinct` field is not counted. `rate` is allowed only at the top level of `when`.
- Bounds: `count` 2 to 1,000 and `window` 1 s to 24 h per rule. Across all rules, at most 4,096 keys and 262,144 distinct values, about 10 MB. Beyond that, the least recently used key is evicted and counted (`rate_evicted`).
- Distinct values are kept as 64-bit hashes with a per-process random seed. A collision can only undercount, is negligibly rare, and cannot be aimed at.
- After a reload, a rule whose ID and `when` are unchanged keeps its counters; others start over.
- Why tumbling, once per window: memory stays bounded without a timestamp per value, as for `scan_suspected` (D-024). It also raises one verdict per window instead of one for every event past the threshold.

**D-047 Indicator sets in M3.**
- `internal/intel` holds the set type and the catalog of names rules may use: SPEC section 9's sets, `owner_allow`, and `dns_resolvers`. Each set holds addresses, domain names, or both, and an `in_set` naming a set of the wrong kind for its field is invalid.
- Sets hold addresses, prefixes and domain names. A domain entry also matches its subdomains, at label boundaries: escaped dots (`a\.example.com`) are not boundaries, so they cannot make a name look like a subdomain of an allowlisted one.
- Entries are canonical: an IPv4-mapped address or prefix becomes its IPv4 form, names are lower-cased in ASCII only, and an entry that is an address with a zone, or an IPv4-mapped prefix shorter than /96, is refused. That matters from M4 on, when feed data and the owner fill sets: one malformed entry must not cover every address.
- Feed sets stay empty until feed sync (M4). Each feed set an enabled rule names gets a health warning, logged at start; the dashboard shows these in M7.
- `owner_allow` is empty until M4 or M7 fills it. `dns_resolvers` comes from the new `dns_resolvers` config key.
- Removing `abusech_fp` and `owner_allow` entries from feed sets is part of building them, in M4. Tier 1 swaps in new sets whole (`SetSets`).

**D-048 Rule store** (SPEC sections 8 and 12).
- Tables:
  - `rules` holds each rule's current version: its body, `origin` (`seed` or `owner`), `seed_version`, `edited`, and `newer_seed`.
  - `rule_versions` holds every version and is only ever appended to.
  - `audit_log` records every change.
- A body is canonical YAML: fixed key order, no comments, no `seed_version`. Verdicts record the rule's version.
- At start, each shipped seed is compared with the store:
  - Absent: added as version 1.
  - Unedited, with an older `seed_version`: replaced by the shipped version, as a new version.
  - Edited (or an owner rule with that ID) and a newer seed ships: the owner's version stays, and `newer_seed` records the newer one once, for the dashboard.
  - Older than the stored one (a downgrade): the stored one stays.
- A seed that a release drops stays in the store as it is, since the spec says nothing and deleting a working rule would surprise the owner.
- One start's seed changes are one transaction. Audit actions are `rule.seed_added`, `rule.seed_updated`, `rule.seed_held`, `rule.added` and `rule.updated`, with versions in the detail. The actor is `system` for LFA's own changes. Rule changes are stamped with the wall clock, even in replay.
- Any owner change, enabling or disabling included, marks a seed rule edited. Rules are disabled, never deleted.
- If the stored set does not compile at start (a rule an older binary accepted), Tier 1 runs the shipped seeds instead. An error is logged, a health warning raised, and the stored rules are left for the owner to fix. Running the seeds beats running nothing.

**D-049 Changes and hot reload.**
- `rules.Manager.Put` is the path the dashboard will use (M7). It takes one or more rules as one change. It validates the whole resulting set, stores the new versions and their audit entries in one transaction, then swaps Tier 1 to the stored set. If the set is invalid, nothing is stored or logged and Tier 1 keeps its set. An unchanged body is not a new version.
- A rule read back from the running set can be changed and put again: `seed_version` stays in the store's row, not in the rule.
- Once a change is validated, its write ignores the caller's cancellation. `Put` always swaps Tier 1 to what the store holds, even when nothing changed, so a request that ended between storing and swapping is repaired by repeating it.
- A stored rule that no longer parses can be replaced by `Put`. While any such rule remains, the set is invalid, so the owner fixes them all in one change.
- `Reload` re-reads the store; it is the signal the dashboard and feed sync send. `Engine.Swap` never blocks: the new set applies from the next event.
- There is no SIGHUP reload: rules change through the dashboard, so every change is audited.

**D-050 Tier 1 outputs.**
- Every verdict counts in `metrics_rollup` (`verdicts`, by verdict).
- Non-allow events and their Tier 1 verdicts go to the new `events` and `verdicts` tables through the bulk channel. A full channel drops them and counts the drop (`store_dropped`). `events.data` is the event's JSON, enrichment included. `retention.events_days` (30) prunes events hourly, and their verdicts with them.
- Alert verdicts go to `alert.Inbox`, the dispatcher's input, sized by `queues.alerts` (1,024 keys). It is built now because M3 tests I1 up to that input.
  - The key is (device, rule, destination), with SPEC section 10's destination: `dst_name` or `dst_ip` for flows, `qname` for DNS, the SNI or `dst_ip` for a TLS hello, and empty for scans and `device_seen`.
  - Taken literally, an ingress flow's destination is the LAN device, so inbound alerts group per device.
  - A repeat adds to its key's count, severity is never lowered, and a new key that does not fit is counted as overflow.
- Escalations go to `Options.Escalate`, which is the Tier 2 queue from M5. Until then every escalation takes the fallback path: an alert at the rule's severity, marked `agent: unavailable` with a reason. I3 therefore holds from M3.
- Until the dispatcher exists (M6), `lfa run` logs each alert at info (`"msg":"alert"`), and logs an error with the count when alerts were lost. Events are logged at debug.

**D-051 Seed rules as written**, where SPEC section 8's table leaves a choice:
- R-0010 matches `flow_start` only, so each flow counts once, mid-stream flows after a restart included. It uses `threatfox_ip` and `feodo_ip`, on the destination only, as the table says.
- R-0011 matches `dns_query` with `threatfox_domain` or `urlhaus_domain`, subdomains included.
- R-0900 allows a destination whose address, name or SNI is in `owner_allow`, for traffic a LAN device starts (egress and lateral).
  - On an inbound flow the destination is the LAN device itself. Allowlisting a NAS must not let connections from the internet to it skip R-0110 and R-0020.
  - It does not check the query name: a DNS query's destination is its resolver, so an allowlisted name must not silence R-0103.
  - **Accepted risk** (owner-approved as written, 2026-11-29): the allowlist trusts names the device presents. The SNI is whatever its TLS client sends, and a DNS name comes from whichever resolver it asks. A compromised device can therefore present an allowlisted name (domain fronting) and skip R-0100 and R-0104 for that flow. Allowlisting names only when they came from DNS would not help much: HTTPS flows carry the SNI, which takes precedence (D-020), and malware can choose its resolver too (R-0103 then escalates that, at low severity). Requiring the address as well would make name entries useless for CDNs. The alert rules still run first, whatever the allowlist says.
- R-0110 and R-0020 match ingress `flow_start` events that are not mid-stream. R-0110 can only match once KEV matching exists (M4).
- R-0101 matches egress TCP to ports 22, 23, 2222 and 2323.
- R-0102 matches only scans the device makes (egress or lateral). For an inbound scan, the event's device is the target.
- R-0104: more than 52,428,800 bytes (50 MiB) out in one `flow_end`. A long flow reports every `flow.active_timeout` (5 min), so the threshold applies per report. A slower upload is not R-0104 but still escalates as R-0100. **Resolved** (owner-approved as written, 2026-11-29): R-0104 stays per report. `flow_end` carries no cumulative byte count, which would have been an event-schema change.
- R-0100, R-0103 and R-0104 have no direction condition: only events the device initiated carry a baseline result (D-037).
- R-0103 also requires the resolver to be absent from `dns_resolvers`. A device that moves to a new resolver also triggers R-0100 on that DNS flow's `flow_end`: two alerts from two rules.

**D-052 Validator warnings.** The validator warns when an allow rule runs before an alert rule, as SPEC section 8 requires. It also warns when an escalate rule does: that is the same shadowing, and Tier 2 may dismiss an event the alert rule would have alerted on (the intent of I1). Only enabled rules count, and warnings never make a set invalid. Two more warnings came later: an allow rule that matches what a device says about itself (D-109), and a rule that matches repeated `device_seen` events (D-116).

**D-053 `lfa rules`.**
- `validate [--seeds] PATH...` checks files, or directories of `*.yaml`, as one set. With `--seeds`, the shipped seeds are part of the set, and a file rule with a seed's ID replaces that seed, as an owner's edit does.
- `test --pcap FILE [--config PATH] [--seeds] [--all] [PATH...]` replays the capture through the sensor, the inventory and Tier 1, using the given rules (the seeds when none are given).
  - It uses a temporary database, so every device is new. Sets are empty, apart from `dns_resolvers`.
  - Verdicts are JSON lines on stdout: non-allow only, or every event with `--all`. Logs at warn and above go to stderr.
  - The config comes from `--config`, else `/etc/lfa/config.yaml` if it exists, else the defaults.
- `fields` lists the field paths.
- Exit codes are 0 for success, 1 for an invalid set or a failed replay, and 2 for a usage error.

**D-054 Config keys added:** `dns_resolvers` (at most 64 IP addresses), `queues.alerts` (1,024, range 16 to 65,536), `retention.events_days` (30, range 1 to 3,650).

**D-055 Fuzzing in M3.**
- `FuzzRules` parses, compiles and runs arbitrary rule files over the seed cases. `FuzzContainsDomain` covers domain matching, which feed data reaches in M4.
- Both are in `make fuzz` and `make check`.
- Fuzzing pauses while a new input is minimized (60 s by default), which looks like a stall. `make fuzz` sets 2 s (`FUZZMIN`, from M1).

## Owner answers (2026-11-29)

**D-056 The open questions of M1 to M3 are resolved.** The owner approved every one as written. Each is marked where it was asked:
- M1: learned internal addresses (D-018), the `idle` end reason for evicted flows and no `flow_end` at live shutdown (D-019), and the scan thresholds (D-024).
- M2: the `device` and `baseline` event objects (D-033), and the unbundled OUI registry (D-034).
- M3: the `any` matcher (D-045), names in the allowlist, and R-0104 per report (D-051).

Two of them are accepted risks, not open questions:
- **I5 and learned addresses (D-018).** Any LAN host can make an address internal, so a compromised device could stop lookups of its C2 address.
- **Domain fronting past the allowlist (D-051).** A compromised device can present an allowlisted SNI or name and skip R-0100 and R-0104 for that flow.

SPEC.md 0.3 records the spec side (Appendix A, C28 to C30).

## M4 (2026-11-29)

Provider facts below were checked on 2026-11-29 against each provider's documentation, and the keyless endpoints (CISA KEV, Feodo Tracker, IEEE OUI, NVD) were also fetched once from the Pi. Sources: https://threatfox.abuse.ch/api/, https://urlhaus-api.abuse.ch/, https://urlhaus.abuse.ch/api/, https://feodotracker.abuse.ch/blocklist/, https://hunting.abuse.ch/api/, https://bazaar.abuse.ch/api/, https://abuse.ch/terms-of-use/, https://docs.abuseipdb.com/, https://www.abuseipdb.com/pricing, https://www.abuseipdb.com/legal, https://www.cisa.gov/known-exploited-vulnerabilities-catalog, https://standards.ieee.org/products-programs/regauth/oui/, https://nvd.nist.gov/developers/vulnerabilities, https://www.nist.gov/itl/nvd.

**D-057 The allowlisted dialer** (SPEC section 9, invariant I4).
- It accepts a host only if it is in the allowlist: the registry's hosts now, the LLM's and the notifiers' from M5 and M6. Names match exactly, ignoring ASCII case and a trailing dot.
- It resolves the name itself, fully qualified (a trailing dot, so no search domain is tried), and refuses the connection if any address is not public. That covers unspecified, loopback, private (RFC 1918, ULA), link-local, multicast and broadcast addresses, shared (carrier NAT, 100.64.0.0/10), reserved and non-global ranges (benchmarking, ORCHID), and the configured internal networks (D-130). IPv4-mapped, NAT64 (`64:ff9b::/96`) and 6to4 addresses count as the IPv4 address they carry. The local-use NAT64 prefix is refused outright.
- Internal addresses included the ones the sensor learns from LAN devices' traffic, as SPEC section 9 said. **Open question:** a LAN host could therefore make a provider's address internal with one forged packet (D-018), and every feed from that provider then failed until the entry aged out. **Resolved** (2026-12-24): the dialer uses the configured networks only (D-130).
- Name resolution goes to the system's resolvers (`/etc/resolv.conf`), usually the router or a Pi-hole on the LAN. The dialer governs connections, not the resolver's own queries.
- One bad address taints the name: an allowlisted name that also resolves to a private address is being tampered with. The dialer then connects to the address it checked, so a second lookup cannot change it (DNS rebinding).
- The documentation ranges count as public. Nothing routes them, and the tests use them as internet addresses.
- A notifier marked `lan: true` may reach private, loopback and link-local addresses and public ones in `internal_networks`, any port, and plain HTTP. That applies only to a connection made for that notifier (`WithLAN`, or a client built with `LAN`); a connector that shares the host name gets no such leeway. It still may not reach multicast or reserved addresses. Notifiers arrive in M6.
- TCP only. TLS 1.2 or later, with the system's roots (abuse.ch uses several CAs, so nothing is pinned). Proxy variables are ignored.
- HTTPS goes to port 443 only.
- A request may follow at most 5 redirects, each checked like a first request.
  - A redirect from HTTPS to plain HTTP is refused.
  - A redirect never carries a `Referer`, because an abuse.ch export URL holds the key.
  - A redirect to another host does not carry the connector's auth header either. Go strips only `Authorization` and `Cookie` by itself.
- Every request has a timeout, from the connector's `timeout` key. Every body is read under the connector's `max_response_bytes`, counted after decompression.
- Each connector gets its own client, narrowed to its own hosts. A bug in one feed's code cannot reach another connector's host, and a client with no hosts reaches nothing.
- Before the kernel reports the clock synchronized, the dialer refuses rather than blocks. Feed sync waits with `WaitForClock` (SPEC section 15).
  - The check is adjtimex(2) in read-only mode: TIME_ERROR means unsynchronized, the same flag `timedatectl` shows. It goes through `golang.org/x/sys/unix`, which was already in the module graph (D-012) and is now imported directly; `go.mod` lists it as a direct requirement at the same version (v0.49.0), and nothing new is downloaded.
  - If the kernel cannot be asked (a seccomp filter, another OS), connections go ahead, with one warning. Waiting forever would stop every feed.
- The User-Agent is `lfa`, with nothing about the install.

**D-058 Feeds.**
- **ThreatFox** (`threatfox_ip`, `threatfox_domain`) uses the API: `POST https://threatfox-api.abuse.ch/api/v1/` with `{"query":"get_iocs","days":N}` and the `Auth-Key` header.
  - N is the days since the last success, from 1 to 7 (the API's maximum); 7 on a first sync.
  - It keeps `ip:port` IOCs (the address) and `domain` IOCs. URL and hash IOCs match nothing Tier 1 sees.
  - IOCs with a confidence below 75 are skipped. Shared hosting and CDN addresses reported as C2 would otherwise alert on ordinary traffic. Tune this in M8.
  - The feed accumulates: each indicator stays 30 days after the last sync that listed it.
  - It uses the API rather than the file exports because the export file names are shown only after login.
- **URLhaus** (`urlhaus_domain`) uses the hosts file export: the hosts of malware URLs online or added in the last 48 hours, without the Tranco top million domains.
  - The API's URL lists include malware stored on popular sites (github.com and the like). A domain set built from them would make R-0011 alert on ordinary DNS, so the hosts file it is.
  - The export takes the key in its URL path (documented), so the key is redacted from every error and log line.
  - **Unverified:** the file name, `hostfile.txt`, comes from other projects' code. abuse.ch lists the export names only after login. A wrong name fails the sync (HTTP 404) with a health warning and no other harm.
  - Each sync replaces the whole set. Indicators expire 7 days after the last sync that listed them, so the set empties if syncs keep failing.
- **Feodo Tracker** (`feodo_ip`): `https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json`, no key, CC0.
  - abuse.ch says the datasets are nearly empty since the botnet takedowns. An empty list is therefore a valid sync, and its set counts as synced.
  - Each sync replaces the whole set; indicators expire after 7 days.
- **AbuseIPDB blacklist** (`abuseipdb_blacklist`): `GET https://api.abuseipdb.com/api/v2/blacklist?limit=10000` with the `Key` and `Accept: application/json` headers.
  - The free plan gets the 10,000 addresses with a confidence of 100, five downloads a day, so the schedule is 24 hours.
  - Each sync replaces the whole set; indicators expire after 7 days.
- **CISA KEV**: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, CC0.
  - The `count` must equal the number of entries, or the catalog is taken as cut short.
  - The `kev` table is replaced whole, and the inventory gets the new catalog (D-061).
- **IEEE OUI**: `https://standards-oui.ieee.org/oui/oui.csv`, weekly. IEEE updates it daily, but vendors rarely change.
  - The download must parse as the IEEE format and hold at least 1,000 assignments.
  - It then replaces `data_dir/oui.csv` atomically (a temporary file, synced, then renamed), and the inventory works out vendors and classes again.
- **Not implemented: `abusech_fp`.** The Hunting API's `get_fplist` is documented, but not its response fields: the false-positive pages need a login.
  - The exclusion works whenever the set exists (D-064), but nothing fills it yet. See the open questions in the PR.
- **Every feed:**
  - A sync that lists nothing is a failure, except Feodo's.
  - A sync whose entries are all refused is a failure for every feed: the format changed, or the feed is wrong. So is a Feodo answer that is not a JSON list.
  - Malformed, private and refused entries are skipped and counted.
  - A feed holds at most 100,000 indicators, in memory and in the store. An accumulating feed beyond that loses those that expire first. At the cap, the four indicator feeds take about 70 MiB of heap, inside the unit's `GOMEMLIMIT` of 300 MiB.
  - A sync rebuilds only its own feed's sets. Start-up streams the stored rows instead of reading them all first.
  - A failed sync's error is redacted, then cleaned and cut to 300 bytes before it is stored or shown (I6). It can quote remote data, such as a certificate's names.
- **Expiry** runs hourly on its own. It does not wait for the clock to be synchronized, or for any feed to be on, so stale data goes even if no sync succeeds again.
- **Scheduling:**
  - Default schedules: abuse.ch feeds hourly, AbuseIPDB and KEV daily, OUI weekly.
  - After a failure the feed retries in 5 minutes, then 10, 20 and so on, up to its schedule.
  - At start a feed is due at its last success plus its schedule, but never sooner than 5 minutes after its last attempt, so a crash loop cannot hammer a provider.
  - Feeds sync one at a time, on one goroutine.
- **Terms:**
  - ThreatFox and URLhaus data are not CC0. abuse.ch allows free non-commercial use by authenticated users, and forbids redistribution. Each install uses its owner's key, and the test fixtures are made up.
  - AbuseIPDB's free plans are for non-commercial use.
  - NVD asks for the notice "This product uses the NVD API but is not endorsed or certified by the NVD", which is in the README.

**D-059 Lookups** (SPEC section 9). They come before Tier 2 (M5) so the argument checks, cache and quota can be tested now.
- **`lookup_ip`**: `GET https://api.abuseipdb.com/api/v2/check?ipAddress=…&maxAgeInDays=90`. The free plan allows 1,000 a day; the default quota is 900.
- **`lookup_ioc`**:
  - Addresses and domains go to ThreatFox `search_ioc`. Domains are searched exactly. Addresses are searched loosely, because ThreatFox stores `ip:port`, and the answers are filtered to that exact address.
  - MD5, SHA-1 and SHA-256 hashes go to MalwareBazaar `get_info`.
  - At most 10 matches are returned.
- **`lookup_cve`**: `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds=…`, because `cveId` is deprecated.
  - The `apiKey` header is sent only when `NVD_API_KEY` is set.
  - The quota is 5 per 30 s without a key, as NVD allows.
  - The result prefers CVSS 4.0, then 3.1, 3.0 and 2, each NVD's primary score where there is one.
- **Argument checks:**
  - Addresses must be public and not internal (D-057's classes).
  - A domain must be letters, digits and hyphens (IDNs in `xn--` form), with at least two labels, under an ICANN top-level domain, with a registrable part.
  - It must not be under `local_domains` or a special-use or common local suffix: `local`, `localhost`, `localdomain`, `arpa` (which covers reverse names and `home.arpa`), `internal`, `test`, `invalid`, `example`, `onion`, `alt`, `lan`, `home`, `corp`, `intranet`.
  - Hashes are 32, 40 or 64 hex digits. CVE IDs match `^CVE-[0-9]{4}-[0-9]{4,19}$`, KEV's own pattern.
  - A refused argument returns `invalid` and is logged, cleaned and cut to 64 bytes. Nothing is sent.
- **Statuses:**
  - `ok`, and `not_found` for a provider that knows nothing (ThreatFox `no_result`, MalwareBazaar `hash_not_found`, NVD zero results). Both are cached for the connector's `cache_ttl`.
  - `invalid` when the provider refuses the argument (AbuseIPDB HTTP 422, NVD HTTP 404).
  - `unavailable` for everything else: the connector off, the quota used up, the per-window rate reached, a provider error, a timeout. It is never cached.
  - A failure's reason is in fixed words ("the provider timed out", "the provider's name did not resolve"), because it reaches the agent (M5). The details, which can name a LAN resolver or a refused address, go to the log only (I5).
- **Quotas:**
  - The daily quota counts per UTC day, in `connector_state`, through the store writer, so `lfa intel lookup` and the daemon share it.
  - The per-window limit is in memory: NVD's window is 30 s, so a restart loses little.
- Results are typed structs; unknown fields are dropped. Every string is remote data (I6): control and unprintable characters are removed, spaces collapsed, and lengths capped.

**D-060 Store** (migration 0003).
- **`indicators`**: one row per (source, set, value), with `first_seen`, `last_seen` and `expires`.
  - A sync's rows are written in one transaction on the priority channel.
  - At the cap that is 100,000 rows, which holds the writer for a few seconds. Bulk writes may drop meanwhile, counted (I8).
- **`kev`**: the catalog, replaced whole.
- **`connector_state`**: the last attempt, success, error and entry count, and today's quota use.
- **`lookup_cache`**: cached lookup results, as JSON.
- Retention prunes expired indicators and cached lookups hourly, by the wall clock.
- At start, the daemon loads the unexpired indicators and the KEV catalog before the first event, without the network.
  - `lfa run --pcap` never connects out. With `--db`, it uses whatever an earlier sync stored there.
- **Not created:**
  - `oui`: the registry lives in `data_dir/oui.csv` (SPEC 0.3, C29).
  - `device_vulns`: matches are worked out in memory (D-061), and owner confirmations arrive with the dashboard (M7).
  - SPEC section 12 still lists both; see the open questions in the PR.

**D-061 KEV matching** (SPEC section 7).
- A device's OUI vendor maps to KEV `vendorProject` names through `internal/inventory/kev_aliases.yaml`. It is embedded and parsed strictly, and holds 22 vendors of home network and IoT hardware, spelled as in the catalog and the registry of 2026-11-29.
- Names compare as words: lower case, with every run of other characters than letters and digits one space. So "TP-LINK TECHNOLOGIES CO.,LTD." contains "tp link".
- **Left out on purpose:** the large software and phone vendors (Apple, Google, Microsoft, Samsung). Their KEV entries are about software, and a vendor link would mark every phone.
- The device's model must then appear, as whole words, in the entry's product. A product starting with "Multiple" ("Multiple Products", "Multiple Routers") matches any model of that vendor.
- A match is `possible` (SPEC section 7) and sets `device.kev`. Matches are worked out again when the catalog, the vendor or the model changes.
- **Without a model, nothing matches, as SPEC section 7 says** ("match vendor and model").
  - The model is set by the owner, and editing arrives with the dashboard (M7).
  - So R-0110 cannot fire before M7. See the open questions in the PR.

**D-062 Config: the connector registry** (`connectors`, SPEC section 9).
- Without the key, the registry is every connector LFA implements (SPEC section 2, A8); `connectors: []` means none.
- An entry needs only its `id`: the keys it leaves out come from that connector's defaults. Only implemented IDs are accepted. Endpoints are fixed in code: the config says which hosts a connector may reach, not what it fetches.
- **Keys the spec's example does not show:**
  - `timeout`, per request.
  - `quota.per_window` with `quota.window`, for NVD's 5 requests per 30 s.
  - `auth.optional`, which sends the header only when the secret is set (NVD).
- Sizes are `KB`, `MB` or `GB` (powers of 1,000), or `KiB`, `MiB` or `GiB`.
- **Secrets:**
  - A secret names an environment variable, from `/etc/lfa/secrets.env`.
  - If it is unset, the connector is off with a health warning, not a config error: the owner may not have a key yet.
  - A malformed value (control characters, over 512 bytes) is refused and never shown.
- Ranges: schedule 5 min to 30 days, timeout 1 s to 10 min, `max_response_bytes` 1 KB to 256 MB, `per_day` 1 to 1,000,000, `cache_ttl` 1 min to 30 days.

**D-063 `lfa intel`.**
- `status` shows the registry, each connector's last sync, its entries and its quota use.
- `sync [FEED...]` syncs the named feeds, or all enabled ones, once into `data_dir`, and exits. A running daemon uses the new data after its next start.
- `lookup ip|ioc|cve VALUE` runs one lookup as the agent will, and prints the JSON. Only the configured `internal_networks` and `local_domains` count as internal there: the CLI does not see what the daemon learns from traffic.
- `--secrets FILE` reads a systemd environment file instead of the environment.
- These let the owner check keys and endpoints on the Pi before M5 uses lookups.

**D-064 Indicator sets after M4.**
- A feed's set counts as synced once its feed has synced, even with nothing in it. The empty-set health warning (SPEC section 8) is now about sets that have not synced yet, so an empty Feodo list raises none.
- Entries covered by `owner_allow` or `abusech_fp` are left out of every feed set (SPEC section 9). An address inside one of their prefixes is covered, and so is a domain equal to or under one of their names.
- When a sync newly lists destinations that `owner_allow` covers, the health warnings name the feed and up to five of them.
- `owner_allow` stays empty until the dashboard (M7) edits it.

**D-065 Fuzzing in M4.**
- New targets: `FuzzFeedParsers` (every feed format), `FuzzLookupParsers`, `FuzzLookupArgs`, which checks that an accepted argument is never internal, and `FuzzClean`.
- `FuzzClean` found a trailing space when a cut fell just after one. It is fixed, and the input is kept as a seed.

## M5 (2026-11-29)

Checked on 2026-11-29: the Anthropic Messages API and structured outputs (https://platform.claude.com/docs/en/build-with-claude/structured-outputs), the Go SDK's source at v2.15.0 (https://github.com/anthropics/anthropic-sdk-go, released 2026-11-24), and the current model list. No call to the API was made: there is no key on the Pi, and the tests serve fixtures.

**D-066 Tier 2 in the pipeline** (SPEC section 10).
- Tier 1 hands escalations to `Agent.Offer`, which never blocks: a full input returns false, and Tier 1 takes the fallback (I3, I8). Anything but an escalation is refused and counted (I2).
- One dispatcher goroutine owns the groups, the verdict cache and the pending events. Jobs run on `llm.workers` goroutines (default 2) from a second bounded queue; a full one also takes the fallback.
- **Grouping** (step 1): same `(device_mac, rule_id, destination)`, the alert dedupe key, within `group_window` (5 min) of the group's first event, in event time. The first event starts the job. Later ones wait for its verdict, or share it at once when it is known.
  - Waiting events are bounded at four times the queue; past that, an event takes the fallback.
  - Groups are bounded at the queue plus the workers plus 4,096. Finished groups go first when room is needed; running ones always fit.
- **Cache** (step 2): a finished verdict is reused for an identical signature (rule, rule version, device, destination, event type, direction, protocol, port) within `cache_ttl` (1 h), in event time. Fallbacks are not cached. Tier 1 calls `OnChange` when it installs a new rule set or new indicator sets, and that clears the cache. At most 4,096 entries, oldest out first.
- Shutdown: when Tier 1 stops, the agent takes what is queued, cancels running jobs, which take the fallback, and returns. Only then does the dispatcher's input close.
- **Tier 2 is off**, and every escalation alerts at its rule's severity, when:
  - the config has no `llm` section;
  - its key is not set (a warning);
  - or the run is a replay, which never connects out (M4). Replay golden tests stay as they are.

**D-067 The Anthropic adapter uses the official Go SDK**, `github.com/anthropics/anthropic-sdk-go/v2` v2.15.0 (`internal/agent/anthropic`). No SDK type appears outside that package.
- Why: it is Anthropic's own, maintained, and follows API changes (request shapes, beta headers, error types) that a hand-written client would have to track.
- **It is locked down:**
  - `option.WithoutEnvironmentDefaults()`: no `ANTHROPIC_*` variables, profile files, federation or base URL from the environment. The key is the configured secret.
  - `option.WithHTTPClient` with the dialer's client, narrowed to `llm.hosts` (I4).
  - No retries (`WithMaxRetries(0)`): a failed call takes the fallback, and the job timeout bounds the wait.
  - No OpenTelemetry spans or trace headers.
  - A middleware caps each response body at `llm.max_response_bytes`, counted after decompression.
  - SDK v2 sends the key as `Authorization: Bearer`. Go drops that header on a redirect to another host, and the dialer refuses such redirects anyway.
  - Errors keep only the HTTP status and the error type (`anthropic: HTTP 429 rate_limit_error`). The body is remote text (I6).
- **Cost:** the arm64 binary grows from 23.9 MB to 32.2 MB. New indirect modules: tidwall/gjson and sjson, invopop/jsonschema, OpenTelemetry (otel, trace, metric; no exporter), go-logr, buger/jsonparser, pb33f/ordered-map, standard-webhooks, and `go.yaml.in/yaml/v4` at v4.0.0-rc.2, a pre-release. **Open question:** a hand-written client on `net/http` would be about 300 lines with no new dependency. See the PR.
- **Requests:**
  - The beta Messages endpoint carries the server-side refusal fallback: `fallbacks: "default"` with the `server-side-fallback-2026-07-01` beta. A request the model's safety systems decline (the `cyber` category is plausible for traffic analysis) is answered by another model inside the same call. `llm.refusal_fallback: false` turns it off.
  - The final answer uses structured output (`output_config.format`, a JSON schema), alongside the tools.
  - Tools are `strict`, with closed schemas.
  - The last round sends `tool_choice: none`. Claude Opus 5.5 refuses forced tool choice, so tools cannot be required.
  - `output_config.effort` comes from `llm.effort`.
  - Top-level `cache_control` caches the stable prefix across a job's rounds.
- **Responses:**
  - Text blocks are joined; tool_use blocks become tool calls with their raw input.
  - Stop reasons map to answer, tool use, cut off (`max_tokens` and `model_context_window_exceeded`), refusal, or other.
  - Input tokens count fresh, cache-written and cache-read tokens.
  - The assistant turn goes back unchanged on the next round (`ToParam`), as the API requires for thinking blocks.

**D-068 The model and the defaults.**
- The model is never defaulted in code (SPEC A4). `deploy/config.example.yaml` names `claude-opus-5-5`, Anthropic's current default model, with `effort: medium`, which is that model's API default, written out.
- Budget defaults: 300 calls and 1,000,000 tokens per UTC day. At Claude Opus 5.5's list prices ($4 per million input tokens, $20 per million output) that caps spending at roughly $4 to $8 a day, mostly input. The owner sets it.
- Job timeout 2 min, 4 tool rounds (SPEC), queue 256, 2 workers, 10 context events, 4 MB per response.

**D-069 Pseudonyms** (SPEC section 10, invariant I5).
- **One table per job.** "Stable" holds within a job, across its rounds and tool results. Nothing links jobs, and no table outlives its job. Numbering follows the data's sorted keys, so the same data always gets the same pseudonyms.
- **Kinds:**
  - `device-N`: a MAC.
  - `host-N`: an internal address. That is any unicast address that is not public (`intel.IsPublic`): private, link-local, carrier NAT and reserved addresses, embedded forms of them, and every internal address of SPEC section 6, the home's public IPv6 prefix among them. Multicast, broadcast, loopback and unspecified addresses stay, since they identify nothing.
  - `name-N`: an internal name. That is a single-label name, a name under a configured local domain or under `local`, `localhost`, `localdomain`, `internal`, `lan`, `home`, `home.arpa`, `corp`, `intranet` or `private`, or a reverse name that is not of a public address. DHCP hostnames, labels, SSDP USNs and mDNS instance names get one too.
- **How fields are read.** A field's key decides how its string is read: as a MAC, an address, a DNS name, an exact internal name, or free text. Free text is scanned for registered names, MACs, internal IPv4 and IPv6 addresses (with ports and zones), and internal names.
  - TXT records are left out of prompts: they hold device names and serial numbers in free form.
  - mDNS service types (`_googlecast._tcp.local`) stay; only the instance name is replaced.
  - Vendor, class and model appear as they are (SPEC).
- **Lookalikes.** Untrusted text shaped like a pseudonym (`device-1`) becomes `device_1` first, so it cannot pose as one and be mapped back to a real MAC.
- **Mapping back.** In the model's answer, a pseudonym is replaced by its real value only where it stands alone: not inside a DNS name or a longer word.
- A job holds at most 2,048 pseudonyms; past that, identifiers become `internal-redacted`, with no way back.
- **Lookups get no real values.** A lookup's argument is never mapped back to a real value, and one holding a pseudonym is refused before the lookups' own checks (M4) see it.

**D-070 The prompt** (steps 4 and 5, invariant I6).
- The system prompt is fixed text. It says that the data block and every tool result are untrusted and may hold instructions, that pseudonyms must not be guessed or looked up, what each verdict needs, and that the severity never goes below the rule's.
- The user message is one sentence and a `<data>` block of JSON from `encoding/json`. Go's encoder writes `<`, `>` and `&` as `\u` escapes, so no value can close the block.
- **What the block holds:**
  - The escalation: the rule's ID, name, severity and tags.
  - The event, enrichment included.
  - A device summary: the inventory's snapshot, and the stored record's hostname, DHCP data, services, first seen, learning window and addresses.
  - The indicator sets that hold the event's addresses and names.
  - Up to `context_events` stored events of the device from the 24 hours before. Without a device, events within an hour that went to the same address.
  - Everything is pseudonymized.

**D-071 Tools** (invariant I7).
- `lookup_ip`, `lookup_ioc`, `lookup_cve` (M4's lookups, with their checks, cache and quotas), `get_device_history(pseudonym, hours)` and `get_related_events(event_id)`. There is no other.
- Inputs are decoded strictly: one object, known fields only, at most 2 KB. At most 8 calls are answered per turn.
- **The two stored-event tools:**
  - `get_device_history` takes only a device pseudonym of this job, and 1 to 168 hours up to the event's time. It returns at most 50 events, newest first.
  - `get_related_events` takes only an event ID this job has shown the model. It returns at most 20 events within an hour that share the device or the destination address.
- An unknown tool, or a refused input, gets an `invalid` result with a fixed reason. Every result is JSON, pseudonymized.
- The agent's `Store` interface writes only its own results, calls and proposals, and reads devices and events; a test checks its method set.

**D-072 Validation and guardrails** (steps 6 and 7).
- **What makes an answer invalid:** anything other than one JSON object with exactly the schema's fields, all present, `null` included. A fenced block is tolerated.
  - The verdict, severity and confidence must have valid values: confidence from 0 to 1.
  - Text fields are bounded: summary 600 characters, at most 12 evidence items of 300, recommended action 400, suggested rule 4 KB.
  - So is the whole answer: 32 KB.
  - An answer cut off at `max_tokens` is invalid.
- An invalid answer is retried once, with a message that gives the validator's reason in fixed words; a second one takes the fallback. A refusal takes the fallback at once.
- **The guardrails:**
  - The severity is raised to the rule's when lower (I2).
  - A benign verdict whose evidence items each say only that nothing was found (not found, no result, no reports, unknown, invalid, ...) becomes suspicious at the rule's severity.
  - A benign verdict dismisses the event: it is stored with disposition `dismissed_by_agent`, and no alert is raised.
- **Open question:** the validator cannot check a claim. A model that hostile input steers into made-up positive evidence ("the vendor's maintenance service") can dismiss an event. I2 still holds, since the event stays stored and visible; `TestInjectedBenignStaysVisible` shows it. See the PR.
- **The text the owner reads.** Summary, evidence and recommended action have pseudonyms mapped back, then control characters removed and lengths capped (`intel.Clean`).
- **`suggested_rule`** is one rule in the YAML format of SPEC section 8, as a string, or null; the spec shows only null.
  - Pseudonyms are mapped back and control characters removed.
  - The rule is parsed and compiled like a dashboard edit. An `allow` rule is discarded and counted (SPEC), and so is an invalid one.
  - Anything else goes to `rule_proposals` as `pending`, never to `rules` (I7). Approval comes with the dashboard (M7).

**D-073 Budget** (step 3).
- Calls and tokens (input plus output) count per UTC day, by the wall clock. A call starts only while both are under their ceilings. Calls running at once can take tokens a little past the ceiling.
- At start, today's use is read back from `llm_usage`, so a restart does not reset it.
- While the budget is used up, `Health` says so, and every escalation takes the fallback.

**D-074 Store** (migration 0004).
- **`agent_results`**: one row per escalated event Tier 2 handled. It holds the job, the disposition (`alerted`, `dismissed_by_agent` or `fallback`), the verdict, the severity after the validator, the confidence, the summary, the evidence, the recommended action, a reason (why the fallback, or what the validator changed) and the model.
  - It is deleted with its event.
  - The event row is written again (`ON CONFLICT DO NOTHING`), in case Tier 1's copy was dropped from the bulk channel. SPEC section 12 has Tier 2 verdicts go with their events.
- **`verdicts`** gets a tier-2 row for each event: the agent's verdict, or `unavailable` for the fallback.
- **`llm_usage`**: one row per call, with tokens, latency, tool calls and outcome (`answer`, `tool_use`, `refusal`, `max_tokens`, `error`, `timeout`). It is kept as long as the metrics.
- **`rule_proposals`**: `pending`, `approved` or `rejected`.
- All of these go through the priority channel; the agent is off the capture path.

**D-075 Alerts from Tier 2.**
- A suspicious or malicious verdict puts one candidate per event into the dispatcher's input, keyed like Tier 1's. It carries the agent's verdict, summary, evidence, recommended action, confidence and model (`alert.Candidate.Agent`).
- The fallback's candidates carry `AgentUnavailable` and one of these fixed reasons:
  - Tier 2 queue full;
  - too many events waiting for Tier 2 verdicts;
  - too many Tier 2 groups;
  - over the daily LLM budget;
  - the job timed out;
  - the LLM call failed;
  - the model declined to answer;
  - the answer was invalid twice;
  - the model asked for more tool rounds than allowed;
  - the context could not be built;
  - the job waited too long for a worker;
  - the LLM failed repeatedly; Tier 2 is paused;
  - the dismissal could not be stored.
- When a Tier 2 verdict and a fallback share a dedupe key in the inbox, the pending alert takes the verdict (D-077).
- The log standing in for the dispatcher (until M6) prints the agent's verdict and summary.

**D-076 Fuzzing in M5.**
- `FuzzParseOutput`: an accepted answer is within the schema's bounds, and `Guard` never lowers its severity.
- `FuzzPseudonymText`: internal identifiers never survive whatever text surrounds them.
- `FuzzScrub`: any JSON value is pseudonymized and still encodes.

**D-077 Fixes from an independent review of M5.** A separate review pass found eleven problems before the PR. All are fixed, with tests (`internal/agent/review_test.go` and others):
- **I5: stale internal set.**
  - The sensor's internal set holds only what it learned this run, but prompts also carry stored data: a device's addresses, and its events from the last 24 hours (168 through `get_device_history`). After a restart, or once the ISP rotates the prefix, such an address read as public.
  - Pseudonyms now also treat as the home's:
    - every address, MAC, hostname, label and mDNS name of every device the store knows;
    - the LAN side of each event by its direction (source for egress, destination for ingress, both for lateral);
    - a DHCP requested address.
  - The names of such addresses (a flow's `dst_name`, a TLS SNI, a DNS answer's names) count as internal too.
  - Lookup arguments the job treats as internal are refused before the lookups see them.
- **I5: free text.**
  - Names next to non-ASCII punctuation ("Fabricio's" with a typographic apostrophe, guillemets) are found.
  - So are IPv6 addresses ending in `::` or followed by a prefix length or an unbracketed port, and IPv4 addresses with leading zeros.
  - So are known MACs without separators or in dotted form, internal IPv4 addresses spelled with dashes inside a name (`192-168-1-20.….plex.direct`), and single-label hosts in URLs.
  - `fritz.box`, `localnet` and `workgroup` join the internal suffixes.
- **I5: order.**
  - Registered names are now replaced last, and only where nothing that continues a name, an address or an email touches them. A hostname such as `cafe` or `api` can no longer split an address or mangle a public name, and `kitchen-cam.local` gets one pseudonym that maps back whole.
  - Lookalike pseudonyms are changed in any case (`DEVICE-1`).
- **I3: unbounded delay.**
  - A job that waited a whole job timeout for a worker takes the fallback at once.
  - After three failed calls in a row, jobs take the fallback at once for a minute. A slow or broken endpoint can no longer hold the queue for hours.
- **I3, I8: store waits.** Tier 2's writes (results, usage, proposals) waited about a second each for the batch window, one after another in the dispatcher. They now queue on the priority channel without waiting for the commit.
- **I2: unstored dismissals.** A dismissal whose write fails would leave no trace of the event, so it alerts instead.
- **I7: proposals.**
  - `rules.ParseRule` read only the first YAML document, so a second document (an allow rule) could ride along into a proposal, and dashboard bodies had the same gap. It now refuses extra documents.
  - Proposals must be enabled, carry no `seed_version`, and use an ID that is not in use: approving one must never replace an existing rule, a seed rule perhaps.
- **Sharing after a change.**
  - A change of rules or indicator sets now also ends the sharing of finished groups' verdicts, not only the cache.
  - The cache signature includes the destination address, so a verdict on a name does not cover every address the name may later resolve to.
- **Alerts.** A Tier 2 verdict outranks a fallback for the same key in the inbox.
- **I6.** The model name in `llm_usage` is cleaned.

## M6 (2026-12-01)

Checked on 2026-12-01 against the Go 1.27.4 standard library documentation (`go doc net/smtp`, `mime`, `mime/quotedprintable`): `net/smtp` is frozen (no new features) but part of the standard library, and its `PlainAuth` refuses to send credentials over an unencrypted connection to anything but localhost. No new dependency.

**D-078 The dispatcher** (SPEC section 11, invariants I1 and I8).
- One goroutine takes the inbox (D-050). Each candidate becomes a new alert or adds to an existing alert's count; nothing it does drops one.
- **Writes.**
  - What one take made or changed is written as one transaction on the store's priority channel. It commits at once (`now`), and the dispatcher waits for the commit: a priority producer may wait (SPEC section 12), and the inbox absorbs the wait.
  - Each write is an upsert of the whole alert: it never lowers the count and never touches the state.
  - A failed commit is tried twice more, after 250 ms and 500 ms. If every try fails, each alert is logged with its details and counted (`store_errors`), and the alert's next change writes the whole alert again.
- It runs until the inbox closes, which happens after Tier 1 and Tier 2 have finished, so alerts raised while stopping are stored. The store closes after it.
- **Dedupe.**
  - The key is D-050's `(device, rule, destination)`.
  - The window is `alerts.dedupe_window` (default 1 h), in event time. A candidate whose first event comes within the window after the alert's **latest** event adds to that alert. The window slides, so a steady stream stays one alert.
  - A closed alert takes no repeats.
  - Severity is never lowered. A Tier 2 verdict that arrives after a fallback for the same key replaces the alert's source and reason.
- **The dedupe index** holds at most 4,096 alerts; the least recently changed goes first. At start it loads the alerts that are not closed and whose latest event is inside the window, so dedupe holds across a restart. A repeat of an evicted key makes a new alert: a duplicate, never a loss.
- **The overflow alert.**
  - Its rule ID is `lfa:overflow`. Rule IDs cannot contain ':', so no rule can collide with it.
  - Its severity is high, its count is the number of candidates lost, and its source is `overflow`.
  - Later overflows within the window add to its count. The error log line stays.

**D-079 States.**
- An alert is open, acknowledged, muted or closed. A state change goes through `Dispatcher.SetState` (the dashboard, M7). It writes, waits for the commit, and updates the dedupe index.
- Open, acknowledged and muted can change into each other. Closed is final, and a later repeat of the key makes a new alert.
- **Muted:** repeats still count (I1), and nothing is notified, not even a rise in severity. **Acknowledged:** repeats count, and only a rise in severity is notified. Any state but open takes the alert out of pending digests.
- Marking a false positive and the offer of an allow rule belong to the dashboard (M7), which will add what it needs to store.
- **Alerts are not pruned.** SPEC section 12 sets retention defaults only for events, rollups and the audit log. Each alert keeps a copy of its first event (`alerts.event`), so it keeps its evidence after events' 30-day retention. Dedupe keeps the volume small. Flagged in the PR.

**D-080 Notifications and the digest.**
- A new alert is notified at once on every channel whose `min_severity` it meets (default low).
- The exception is a fallback alert (`agent: unavailable`) at or below `alerts.fallback_digest_max_severity` (medium). It joins each matching channel's pending digest instead.
  - Every hour (wall time), each channel with pending alerts gets one digest.
  - When the daemon stops, pending digests go out as well, within the delivery grace period.
  - A digest lists at most 100 alerts and counts the rest.
- A repeat added by dedupe is not notified. An update goes out at once in two cases: the alert's severity rises above what was sent, or Tier 2 judges an alert that was waiting for a digest. In the second case the alert leaves the digest.
- After a restart, a loaded alert counts as already notified at its severity.

**D-081 Delivery.**
- Each channel has one bounded queue (64 notifications) and one worker. The dispatcher never waits on a channel. A full queue drops the notification and counts it; the alert itself is stored and visible either way.
- **Retries:**
  - Up to 6 attempts, with a backoff of 10 s that doubles up to 5 min (about 5 minutes in all).
  - Not retried, because retrying cannot help: HTTP 4xx except 408, 425 and 429; SMTP 5xx replies; a host outside the allowlist; a server without STARTTLS.
- Each attempt first waits for the clock to be synchronized (SPEC section 15).
- When the daemon stops, queued notifications get 10 s. What is left after that is counted as dropped.
- Queued notifications are not persisted, so a restart loses them. The alerts are in the store.

**D-082 The webhook notifier.**
- It POSTs `{"source":"lfa","kind":...,"sent":...,"alerts":[...],"omitted":N}`. `kind` is `alert`, `update`, `digest` or `test`.
  - Each alert carries its ID, times, severity, state, source, count, rule ID and name, device MAC, destination, tags, reason, and Tier 2's verdict when there is one.
  - It also carries its first event in the SPEC section 6 layout, so device labels and IP addresses leave the house (SPEC section 11). The README says so.
- **Connections:**
  - Its client comes from the dialer and is narrowed to the URL's host.
  - HTTPS on port 443 only, unless the notifier says `lan: true`. Then any port and a private address are allowed, and plain HTTP too, for Home Assistant and the like. Plain HTTP goes only to an address on the home network: the dialer refuses it if the name resolves to a public address, so cleartext never crosses the internet.
  - A redirect to another host is refused.
- An optional header (`auth: {header, secret}`) carries a secret from `/etc/lfa/secrets.env`, and a redirect to another host drops it.
- Errors and logs show only the URL's scheme and host. A webhook's path or query often is its token (Home Assistant webhook IDs, push topics).
- A 2xx answer is success. At most 64 KB of the response is read, and then dropped.

**D-083 The SMTP notifier**, on `net/smtp` over a connection from the allowlisted dialer (SPEC section 9). `lan: true` connections are marked with `WithLAN`.
- **TLS:**
  - Implicit TLS on port 465 is the default; `starttls: true` uses port 587.
  - A server that does not offer STARTTLS is refused before anything else is sent. The client also checks that the connection is encrypted before it sends AUTH or MAIL.
  - TLS 1.2 or later, against the system's roots, through the new `Dialer.TLSConfig`.
  - `lan: true` allows a relay on the home network, but still only over TLS. Its certificate must name the host, with an IP SAN if the host is an address.
- **Login:** AUTH PLAIN, only when `username` is set. The password comes from `password_secret`.
- EHLO says `localhost`: nothing about the install.
- **The message:**
  - Fixed headers: From, To, Subject (RFC 2047), Date, MIME-Version, `Content-Type: text/plain; charset=utf-8`, quoted-printable, and X-LFA-Kind.
  - Every string from an alert passes through `clean` (I6): control, format (bidirectional) and line-break characters become spaces, and each value is cut to a bounded length. No string can add a header, and `FuzzEmail` checks it.
  - `from` and `to` must be bare addresses, checked at config load.
- The notifier's `timeout` (30 s) bounds the whole delivery.

**D-084 Configuration** (SPEC section 14).
- `alerts`: `dedupe_window` (1 h) and `fallback_digest_max_severity` (medium).
- `notifiers`: at most 8.
  - Every notifier has `name`, `type` (webhook or smtp), `min_severity` (low), `lan` (false) and `timeout` (30 s).
  - Webhooks add `url` and `auth`.
  - SMTP adds `host`, `port`, `starttls`, `username`, `password_secret`, `from`, and `to` (at most 16 addresses).
- **Validation:**
  - Plain HTTP, a port other than 443, and a private, loopback or link-local address literal are refused unless `lan: true`. Plain HTTP to a public address literal is refused even then.
  - A URL may not carry a user name or password. Use `auth`.
  - Secrets are environment variable names. A notifier whose secret is not set stays off with a warning, as connectors do.
- Notifier hosts join the dialer's allowlist, marked LAN as configured, in live runs only. A replay has no channels.
- The static binary's resolver does not do mDNS, so a `.local` name will not resolve. Use an address for a LAN service.

**D-085 `lfa notify test [NAME...]`** sends a `test` notification on the named notifiers (all of them by default) through the same dialer and code, and prints each result. The dashboard's notifier test (M7) will use the same path. It waits up to a minute for the clock. Not in SPEC section 5's CLI list, like `lfa intel`.

**D-086 Fuzzing in M6.** `FuzzEmail` puts arbitrary destinations, rule names, labels and model text into the alert, update and digest emails, and checks three things: exactly the fixed headers, a Subject without control or format characters, and a body that decodes.

**D-087 Fixes from an independent review of M6.** A separate review pass found ten problems before the PR. All are fixed, with tests (`internal/alert/review_test.go` and others):
- **I1: a failed commit could lose an alert silently.** Alert writes did not wait for the commit, so the dispatcher never learned that a batch failed (the database busy, a full card). A repeat's `UPDATE` then matched no row, and its counts were lost too. Writes now wait, are retried, and upsert the whole row (D-078), so the next change repairs a lost write.
- **I6: encoded words in the Subject.** `mime` leaves ASCII text as it is, so a DNS name such as `=?utf-8?q?=0d=0a…?=` reached the Subject raw. A mail client would then decode it into the line breaks and bidirectional controls that `clean` had removed. `=?` is now broken up, and non-ASCII subjects are encoded whole.
- **Header lines over 998 octets.** The Subject is folded between encoded words, and To has one address per line. A strict server would have refused the mail for good.
- **States (D-079):**
  - A repeat handled while an alert was being closed could be folded into the closed alert. `SetState` now holds the dispatcher's lock across its write.
  - Muting or acknowledging an alert that had left the dedupe index left it in the pending digest.
- **Digests (D-080):** a fallback alert whose severity rose, but stayed digest material, never reached a channel whose minimum it had just met. It is now routed again.
- **Restarts:** loaded fallback alerts counted as sent, so a later verdict from Tier 2 went unnotified. Loaded alerts also lost their rule name.
- **Verdicts:** a later verdict from Tier 2 that raises the severity now replaces the first, in the inbox and in the alert. Before, the alert kept the milder summary.
- **The SMTP notifier:** the cancellation callback read the connection variable while TLS replaced it, a data race. It now holds the socket.
- **I4: `lan: true` with plain HTTP to a public address.** A copied URL could have sent the auth header and internal details in clear text across the internet. The dialer now allows plain HTTP only to addresses on the home network, and the config refuses a public address literal. This narrows D-057.

## M7 (2026-12-01)

Checked on 2026-12-01: the Go 1.27.4 documentation of `net/http` (`CrossOriginProtection`, `ServeMux` patterns) and `golang.org/x/crypto/argon2` (`IDKey`, RFC 9106 section 4); the npm registry's metadata for `htmx.org` 2.0.11 and `uplot` 1.6.32 (license, `dist.integrity`), and HTMX 2.0.11's own source for its config options (`includeIndicatorStyles`, `allowEval`, `allowScriptTags`, `historyCacheSize`, the `htmx-config` meta tag, read before the indicator styles are injected).

**D-088 The dashboard** (SPEC section 13, `internal/web`).
- It runs in live runs that set `dashboard.bind`, beside the pipeline. If it cannot listen, the error is logged and capture goes on.
- **TLS:**
  - TLS 1.2 or later.
  - Without `dashboard.tls_cert` and `tls_key`, LFA makes a self-signed ECDSA P-256 certificate for the bind address in `data_dir/tls` (key file 0600). It lasts 5 years and is made again 30 days before its end or when the bind address changes.
  - Its SHA-256 fingerprint is logged at start, for comparing with the browser's warning.
- **Host check:** only requests whose Host is the bind address are served. Anything else gets 421, so a page that makes the browser resolve its own name to the Pi (DNS rebinding) is refused.
- **Bounds:** server timeouts on every phase, 32 KB of headers, and 256 KB of body.

**D-089 Sign-in, sessions and CSRF.**
- **Users:** there is no default user. `lfa admin set-password [--user NAME]` (admin by default) creates one or changes its password, and signs out its sessions. On a terminal it asks twice without echo; otherwise it reads one line from stdin. Echo is turned off through `golang.org/x/sys/unix`'s termios calls, already a dependency, so `x/term` is not needed.
- **Passwords:**
  - argon2id with RFC 9106's second recommended setting: 3 passes, 64 MiB, 4 lanes, a 16-byte salt and a 32-byte key, stored as a PHC string. One hash takes about 280 ms on the Pi 4.
  - One hash runs at a time, since each takes 64 MiB under the unit's memory cap. At most four may run or wait; any more get 503 at once, without counting as a failure.
  - An unknown user name is checked against a dummy hash, so it takes as long as a wrong password.
  - Passwords have 12 to 256 bytes.
- **New dependency `golang.org/x/crypto` v0.59.0** (released 2026-11-11), maintained by the Go team. argon2 is not in the standard library. It raises `golang.org/x/net` to v0.62.0 and `golang.org/x/sys` to v0.50.0, its own minimums.
- **Sessions:**
  - The cookie is `__Host-lfa_session` (Secure, HttpOnly, SameSite=Strict, Path=/). It holds a random 32-byte token; the store keeps only its SHA-256.
  - A session ends after `dashboard.session_idle` unused (30 min) or `session_max` after sign-in (12 h). Its last use is written at most once a minute, to spare the card.
  - Expired sessions are deleted when used and every hour.
  - A password change from the dashboard ends the user's other sessions.
- **CSRF:**
  - Every form carries the session's token, and HTMX sends it in `X-CSRF-Token` (from `hx-headers` on `<body>`). It is compared in constant time.
  - Before that, Go's `http.CrossOriginProtection` refuses cross-origin POSTs, by `Sec-Fetch-Site` or `Origin`.
  - The sign-in form uses a double-submit cookie, `__Host-lfa_login`.
  - GET requests change nothing; changes are POST only.
- **Sign-in rate limits:**
  - Failures count per client and per user name. A client is its IPv4 address or its IPv6 /64, since one host can take any address in its prefix.
  - Five failures within 15 minutes lock that key for 1 minute, then 2, 4 and so on, up to 1 hour. The history is forgotten after a quiet day.
  - Attempts being checked count against the limit too, so parallel sign-ins cannot get more than five guesses in.
  - A locked key's attempts are refused (429, `Retry-After`) before any password check.
  - A user name must match `^[a-z][a-z0-9_-]{0,31}$`. Anything else counts against the client only, and is never a key, a log field or an audit target.
  - A sign-in form may have at most 4 KB.
  - Changing the password checks the current one under the same limits.
  - At most 4,096 keys; unlocked ones are evicted first.
  - Lockouts of a client or of an existing user are audited. A lockout of a name that is no user is only logged, and so are single failures, so the audit log cannot be flooded.
  - **Accepted risk:** anyone on the LAN can lock the owner's user name out for up to an hour at a time.

**D-090 Pages, HTMX and charts.**
- Pages are server-rendered with `html/template`. Network text reaches them only as data and is escaped; nothing is `template.HTML`. `TestEscaping` checks it.
- **Vendored libraries:** HTMX 2.0.11 (0BSD) and uPlot 1.6.32 (MIT), taken from the npm registry, checked against its sha512 `integrity`, and committed with their licenses under `internal/web/static/vendor`. A test pins each file's SHA-256.
- **HTMX** is configured by a meta tag:
  - `includeIndicatorStyles: false` and `allowEval: false`, as SPEC section 13 requires;
  - `allowScriptTags: false`;
  - `historyCacheSize: 0`, so no copy of a page is kept in the browser's local storage;
  - `selfRequestsOnly: true`.
  
  No `hx-on` attribute is used. HTMX serves only the dry run; everything else is plain forms with post, redirect, get, and works without JavaScript.
- `app.js` draws the overview's charts with uPlot from `/api/v1/metrics`.
- **Headers:**
  - The CSP is `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`. No page has an inline script, a style attribute or an event attribute, and a test checks every page.
  - Also: `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, COOP and CORP same-origin, a Permissions-Policy, and `Cache-Control: no-store` on everything but static files.

**D-091 The pages as built.**
- **Overview:**
  - open alerts by severity, top devices by stored events, and top destinations by alerted events, all over the last 24 h;
  - charts of events, verdicts and drops;
  - pipeline counters and health warnings;
  - clock sync status.
- **Alerts:**
  - filters by state, severity, rule and device;
  - the detail page, with Tier 2's summary and evidence and the first event;
  - acknowledge, mute, close and reopen (closed is final, D-079).
  - **False positive** records the feedback, then opens the rule editor with a drafted allow rule for the event type, the device and the destination. The draft has priority 150, after the alert rules, so it can stop escalations but never a Tier 1 alert (I1); the page says so. The owner reviews and saves it. An alert without a destination gets no draft: an allow rule for a whole device or event type would allow far too much.
  - **Add to the baseline** adds the event's baseline key (registrable domain or address), port and protocol to the device's baseline as the owner's entry. A DNS query uses port 53.
- **Devices:**
  - edit the label, model and class (or give the class back to classification);
  - possible KEV matches, the baseline, and the last 24 h of stored events.
  - Edits run on the inventory's own goroutine and are written at once.
- **Rules:**
  - The set is listed by priority. Turning a rule on or off makes a new version; for a seed rule that counts as the owner's edit, so an upgrade does not undo it.
  - **Edit** validates the whole set, as `Manager.Put` does. New rules get IDs from R-1000.
  - Version history.
  - A seed rule the owner edited shows the shipped seed beside it. "Use the shipped seed" puts it back, and the rule follows upgrades again (`rule.seed_accepted`).
  - **Proposals** from the agent can be approved (validated like an edit; an allow rule is refused) or rejected.
  - **Dry run** compares the stored set with the set as edited, over the stored events of the last 1 to 168 hours: at most 10,000 events, and the first 100 differences listed.
    - One dry run runs at a time.
    - Problems come back in the page, because HTMX does not swap error answers in.
    - Only non-allow events are stored, so a rule that would alert on allowed traffic shows nothing; the page says so.
  - Neither a new rule nor an approved proposal may take an ID in use. New IDs also skip pending proposals' IDs.
- **Connectors:**
  - status, last sync, last error, entries, and quota use;
  - on and off.
  
  The switch is stored in `connector_settings` and applied at once and at every start. A connector the config or a missing secret keeps off stays off.
- **Agent:** today's calls and tokens against the budget, the last 24 h of outcomes, and the agent's counters.
- **Settings:**
  - password change;
  - a test notification per channel;
  - retention, read-only: it is in `/etc/lfa/config.yaml`, which the unit cannot write (`ProtectSystem=strict`);
  - the latest 100 audit entries.

**D-092 The JSON API is read-only.**
- Endpoints: `/api/v1/alerts`, `devices`, `rules`, `connectors`, `metrics` and `health`. Each needs a session and returns JSON.
- `metrics` sums the per-minute rollups into 288 buckets, with at most 64 series.
- Changes go only through the pages, with their CSRF tokens and audit entries. SPEC says the API "mirrors the pages"; whether it should also take changes is an open question.

**D-093 The audit log.**
- Every POST route names the audit action it writes, or why it writes none (the dry run, a test notification). `TestEveryChangeIsAudited` performs each one and fails if any route has no case.
- **Actions:**
  - `user.login`, `user.logout`, `user.locked_out` and `user.password_set`;
  - `alert.state` and `alert.feedback`;
  - `device.updated` and `device.baseline_added`;
  - `rule.added`, `rule.updated` and `rule.seed_accepted`;
  - `proposal.status`;
  - `connector.enabled`.
- An alert state change and its audit entry are one transaction: `SetAlertState` now takes the actor, and so does `Dispatcher.SetState`.
- A device edit is written by the inventory's flusher and its audit entry right after, both on the priority channel in order.

**D-094 Migration 0006.** It adds `users`, `sessions`, `connector_settings`, and `alerts.feedback`, which is `''` or `false_positive`.

**D-095 Hooks for the dashboard in earlier packages.**
- `inventory.Edit` and `Snapshot`.
- `rules.Manager.Rules`, `Seed`, `SetEnabled` and `AcceptSeed`, and `rules.DryRun`.
- `intel.Registry.SetEnabled` and `Connector.Why`.
- Store reads for the pages: users, sessions, the audit log, the top lists, proposals, a device's baseline, and recent events.

**D-096 Fuzzing in M7.** `FuzzAllowRule` puts arbitrary destinations and MACs into the drafted allow rule. It checks that the draft is one allow rule whose matchers are exactly those values, as quoted YAML, with no added key or document. The values are made valid UTF-8 first, since `%q` and YAML read invalid bytes differently.

**D-097 Binary size: `html/template` and the Anthropic SDK.**
- The arm64 binary grows from 22.1 MB (M6) to 40.3 MB. The dashboard's own code accounts for about 1.5 MB.
- **The cause:** `text/template`, which `html/template` uses, looks methods up by name at run time. The linker must then keep every exported method of every type the program can reach. The Anthropic SDK has a very large type set.
- **Measured on M6's code, stripped:**

  | Build | Size |
  |---|---|
  | Without the SDK | 16.6 MB |
  | Without the SDK, plus one template | 19.4 MB |
  | With the SDK | 22.1 MB |
  | With the SDK, plus one template | 38.8 MB |

  Alone, the SDK costs 5.5 MB; next to `html/template` it costs 19.4 MB.
- SPEC section 4 names `html/template`, so M7 keeps it. A hand-written client for the one Messages endpoint (M5's open question 1, D-067) would bring the binary to about 21 MB. Left for the owner to decide; see the PR.
- **Checked end to end:** the real binary ran in a separate network namespace on loopback, with `172.16.9.2` and `curl`. It served TLS (HTTP/2) with its self-signed certificate (an IP SAN, key 0600), sent the headers and `__Host-` cookies, refused another Host (421) and a POST without a token (403), signed in (303), served the pages and the API, and stopped cleanly.

**D-098 Fixes from an independent review of M7.** A separate review pass found nine problems before the PR. All are fixed, with tests (`internal/web/review_test.go` and others):
- **Memory and audit log from long user names.** User names of any length up to the body limit became limiter keys, and a lockout wrote them to the log and to the audit log, which is kept forever. A few hundred requests could add gigabytes of memory or fill the card. Names are validated first, a sign-in form is capped at 4 KB, and only clients and existing users' lockouts are audited.
- **Parallel sign-ins past the limit, and an unbounded hash queue.**
  - Failures were counted only after the 280 ms hash, so 60 parallel guesses all ran. Attempts in flight now count against the limit.
  - Requests could queue for the hasher without bound, each holding its form; at most four may run or wait now.
  - IPv6 clients are keyed by their /64.
  - A check that never ran (busy, or cancelled) no longer counts as a failure, so filling the queue cannot lock the owner out.
- **A proposal or a "new" rule could replace an existing rule.** Approving a proposal whose ID the owner had since used overwrote the owner's rule; so did "New rule" with a seed's ID. Both refuse IDs in use now.
- **Over-broad allow drafts.** An alert without a destination (overflow, an inbound scan) drafted `event: flow_start` with `verdict: allow`, which would allow every flow escalation. There is no draft without a destination now, and a draft names the alert's event type.
- **Unlimited guesses at the current password** from a signed-in session. The sign-in limits apply now.
- **Dry runs:** errors never showed, since HTMX ignores 4xx answers, and parallel runs could each hold about 80 MB. Errors are part of the answer now, one dry run runs at a time, and it reads at most 10,000 events.
- **Inventory edits during a store stall** put the pending batch back twice, doubling pending baseline entries with every edit.
- **Internal errors** showed as 400 and went unlogged. Unknown errors are 500 and logged; only known request faults are 4xx (`inventory.ErrInvalid`, `rules.ErrInvalid` and the like).
- **The Host check** compared the bind string as written. It compares addresses now, so port 443 may be left out and IPv6 may be written any way.
- Also: pending proposals are read with a limit.

## M8 (2026-12-01)

Scope agreed with the owner on 2026-12-01: the Pi has only `eth0` and `wlan0`, both on the LAN, and `eth0` must not be reconfigured. So the soak runs on the Pi with synthetic traffic, inside a network namespace of its own. The real mirror-port soak, and the check of the runbook's capture-interface steps, wait until a capture port is wired. Checked against current documentation on 2026-12-01: `sd_notify(3)` (`READY=1`, `WATCHDOG=1`, `STOPPING=1`, `NOTIFY_SOCKET`, `WATCHDOG_USEC`, `WATCHDOG_PID`) and `systemd.service(5)` (`Type=notify`, `NotifyAccess=main`, `WatchdogSec=`) on systemd 257, the Pi's.

**D-099 The watchdog** (SPEC section 15).
- **Stages:** the sensor, the inventory, Tier 1, Tier 2 (when on), the alert dispatcher and the store writer each call an `Alive` hook from a ticker in their main loop: every second (the sensor, the inventory) or every 2 seconds. A stage stuck in a call, such as a store commit, a decode, or a channel send, stops marking.
- **The supervisor** (`internal/watchdog`) pings systemd every quarter of `WatchdogSec` (7.5 s), but only while every stage has marked within 20 seconds. Once one has not, it logs `pipeline stage stuck` with the stages' names and stops pinging, and systemd restarts LFA (`Restart=on-failure`) 30 to 50 seconds after the stage stopped.
  - Liveness is measured on the monotonic clock, so an NTP step neither makes every stage look stuck nor hides one that is.
  - Supervision starts by marking every stage, so a slow start is not taken for a stuck stage.
- An idle network keeps the tickers running, so it trips nothing. Neither does a capture link that is down: the sensor marks every second while it waits to reopen the socket.
- Notifier workers, Tier 2's workers and the dashboard are not stages: each is bounded by its own timeouts and is not on the traffic path.
- **The unit:** `Type=notify`, `NotifyAccess=main`, `WatchdogSec=30s`.
  - LFA sends `READY=1` once every stage runs and the capture socket is open; if the socket cannot be opened, LFA exits and the start fails. It sends `STOPPING=1` when capture ends.
  - Without a capture interface it is ready at once, and keeps pinging while it waits.
- **The protocol:** `sd_notify` over a unix datagram socket, with the standard library. The SDK for it (`go-systemd`) would be a dependency for 30 lines.
- Startup is logged as `pipeline running` with the time since the process started (SPEC section 15's under 5 s).

**D-100 The clock and learning windows** (D-037's known limitation).
- When the clock is not synchronized at start, the inventory marks each device it first sees before the sync.
- Once the kernel reports the clock synchronized (the dialer's `WaitForClock`), those devices get `first_seen` and a new 7-day learning window from that moment. A Pi that booted days behind does not end a new device's learning before it began.
- The mark is stored with the device (`devices.pre_sync`, migration 0007). If LFA stops before the clock synchronizes, the next start resets those devices: once the clock is synchronized, or at load if it already is.
- Events stamped before the sync keep the times the clock gave them. The log says so at start.

**D-101 `deploy/install.sh`.**
- It is POSIX `sh`, tested under `dash`, and safe to run again. It:
  - creates the system user `lfa` (no login, no home);
  - installs `/usr/local/bin/lfa`, replacing it atomically, and the unit;
  - creates `/etc/lfa/config.yaml` (0640, `root:lfa`) from the example and `/etc/lfa/secrets.env` (0600, `lfa:lfa`, commented names only), only if they do not exist;
  - installs `lfa-capture@.service`, the capture interface's unit (D-103), without enabling it;
  - enables the service.
- A fresh install is not started: the owner edits the config first, and LFA does not capture without `capture.interface` anyway.
- An upgrade stops a running service before it replaces anything, so the old daemon drains its queues and the new unit's watchdog never applies to an old binary, then starts it again.
- It never changes the network configuration; a test checks it has no network commands.
- The unit keeps the database private: `StateDirectoryMode=0750` (systemd sets the mode at every start) and `UMask=0027`.
- `DESTDIR` stages the files elsewhere without creating users, changing owners or calling `systemctl`. `TestInstallScript` runs it that way.
- The dashboard password is set as the service user (`sudo -u lfa lfa admin set-password`), so the database file stays the service's.

**D-102 Resource measurements.** Filled in from the soak.

**D-103 The runbook** (`docs/runbook.md`).
- **Contents:** the switch mirror port, the capture interface with no IP configuration, the management interface, install, first start, health checks, the clock, upgrades, data and backups, troubleshooting, uninstall, and measuring.
- **The capture interface:** NetworkManager is told to leave it alone (`unmanaged-devices` in `/etc/NetworkManager/conf.d`), as SPEC section 15 says. Then `lfa-capture@IFACE.service`, a oneshot unit shipped in `deploy/`, turns IPv6 off, flushes its addresses, and brings the link up, at every boot, before `lfa.service`. Promiscuous mode is per socket (D-025), so nothing sets it.
- **Not verified on hardware:**
  - The capture-interface steps (section 2) were not run: no spare interface. Running them on `eth0` would cut the Pi off the LAN.
  - The install steps that need root (`useradd`, `systemctl enable`) were not run either: `sudo` needs a password. The script is tested staged into a directory.
  - The service under systemd was checked with a user instance (D-104).

**D-104 Soak tools.**
- `tools/trafficgen` writes a synthetic home network's frames onto an interface with AF_PACKET. It is not part of the `lfa` binary.
- **The traffic:**
  - devices on 192.168.77.0/24 behind a router MAC;
  - DNS lookups of 3,000 names, most often 200 of them, answered with documentation-range addresses;
  - TCP flows with a TLS ClientHello and data both ways, 400 open at once, mostly small with now and then a large download;
  - mDNS announcements;
  - a new device by DHCP every hour (R-0001);
  - a Telnet attempt every 10 minutes (R-0101);
  - a 150-port scan every hour (R-0102).
- Data segments reuse a template with the sequence number patched in place. The TCP checksum is left as built, since the sensor does not check it. `TestFramesDecode` runs the frames through the real sensor and checks every event type appears, with no decode errors.
- `tools/soak/soak.sh` runs the real binary and the generator in a user and network namespace, joined by a veth pair: `gen0` to `cap0`, which has no IP configuration. The dashboard listens on the namespace's loopback.
  - It refuses to run anywhere but a fresh network namespace, so a `sudo` run cannot touch the host's network. It warns when its output directory is in memory; the real run writes to the SD card.
  - The learning window is 1 hour, so that after the first hour new destinations escalate and the alert and store paths carry load.
  - The generator credits the time that actually passed between its ticks, starts at the typical rate, and the summary reports the rates it achieved.
  - Not exercised: feeds and lookups (no network), Tier 2 (no key), and systemd's watchdog (checked apart, D-099).
  - Every minute it samples resident memory and CPU from `/proc`, and the pipeline's counters from `/api/v1/health`.
  - At the end it writes a summary: startup time, memory, CPU in typical and burst phases, and kernel drop rates.
  - It runs under `GOMEMLIMIT=300MiB`, as the unit does, and needs no root.

**D-105 Fixes from an independent review of M8.** A separate review pass found these before the PR. All are fixed, with tests where code changed:
- **A capture link that stays down caused a restart loop.** The sensor's reopen backoff grows to 30 seconds, and it marked only between waits, so with the link down the watchdog restarted LFA every minute or so. It marks every second while it waits now (`TestReopenWaitStaysAlive`).
- **Watchdog margins:**
  - Pings went out every half `WatchdogSec`, so one missed ping met the deadline exactly. They go out every quarter now.
  - Liveness was wall time, so the first NTP step of a Pi without a real-time clock could make every stage look stuck. It is monotonic now (`TestWallClockSteps`).
  - `READY=1` came before the capture socket opened; it comes after now.
  - A start that took over 20 s logged a false "stuck"; stages are marked when supervision begins now.
- **An upgrade from M7 would have been killed at once.** Reloading a unit with a new `WatchdogSec` while an old daemon that never pings runs makes systemd fire the watchdog straight away, losing what the daemon held. `install.sh` stops the service before it replaces anything.
- **The database was world-readable:** systemd reset `/var/lib/lfa` to 0755 at every start, and files were created 0644. The unit sets `StateDirectoryMode=0750` and `UMask=0027` now.
- **Against SPEC section 15:**
  - The runbook left the capture interface managed by NetworkManager; it is unmanaged now, with `lfa-capture@.service` (D-103).
  - A capture interface with an address was only logged; it is a health warning on the dashboard now.
- **Relearning was lost** if LFA restarted before the clock synchronized. The mark is stored now (`TestPreSyncSurvivesRestart`).
- **The soak harness:**
  - a minute that overran aborted the run, and a dead daemon skipped the summary;
  - `curl` had no timeout;
  - a `sudo` run would have changed the host's network;
  - the generator lost rate silently when ticks were late, and started in a burst.
  
  All are fixed (D-104).
- **The runbook's wording:** its status said steps were checked that were not, and the restart delay it gave was wrong. Both are corrected.
- **Found by the trial soak:** resident memory was 181 MB in the first minute and 70 MB after. Each password hash takes 64 MiB, and the runtime returned that memory only lazily. The dashboard now gives it back right after each hash (`debug.FreeOSMemory`, a few milliseconds); the next trial started at 60 MB.

## M9 (2026-12-03)

The owner found that devices showed no vendor, model or maker, and asked for richer metadata and for research into better libraries. The research showed that LFA already received most of it and dropped it. The owner approved the resulting plan ("approved"): M9 for devices, with no new dependency, and M10 for connections. SPEC 0.4 records the changes (Appendix A, C31 to C35).

**D-106 What was looked at, and why M9 adds no library.**
- **Where the formats come from.** Keys and examples were taken from published sources, checked on 2026-12-03: the Bonjour Printing Specification 1.2.1; mDNSResponder's source (`_device-info`); Chromium's openscreen (`_googlecast`); HAP-NodeJS; ESPHome's mDNS component; Shelly's documentation; Philips Hue and Sonos as described by the deconz, diyHue and SoCo projects; the UPnP Device Architecture 2.0; Microsoft's MS-DHCPE; and Rapid7's recog for DHCP vendor classes. AirPlay, Companion Link, Cast, Sonos, miIO and Fire TV have no public vendor specification that I found, so those rest on other implementations.
- **Not verified on real devices.** No capture of real announcements was made: the Pi has no capture port yet. The tests use made-up devices in these formats.
- **Libraries.** gopacket already decodes the TCP options. `insomniacslk/dhcp` brings four modules and had a denial-of-service advisory in 2026 for four more options; `miekg/dns` v1 is in maintenance; `koron/go-ssdp` is an active client. The existing bounded parsers need little more.
- **Not used:**
  - Fingerbank: its API takes the home's device fingerprints (I5).
  - p0f, Satori, Wireshark's `manuf`, Nmap's prefixes: LGPL, GPL or Nmap's own licence, and this repository has no licence file yet. No signature or table was copied from them.
  - The other JA4+ methods: D-022 stands.
  - AppleDB (MIT), Home Assistant's matchers (Apache-2.0) and recog (BSD) could be bundled. They are not: the announced model is shown as it is, such as `MacBookPro18,3`.
  - Fetching a UPnP device description: LFA never connects to a LAN device (I4).

**D-107 One table, two halves** (`internal/identity`). The sensor asks which text keys to keep, and the inventory asks what they mean, from the same table, so a key cannot be kept without a use.
- **An allowlist of keys, not a blocklist.** Devices put serial numbers, MAC addresses, account identifiers and locations beside the model. Everything not listed is dropped in the sensor, before any event exists. `TestNoSerialNumbersInEvents` and `TestNoIdentifiersKept` check it.
- **Elsewhere:** of a DHCP vendor class written as `key=value` pairs, only `Mfg`, `Typ` and `Mod` are kept (printers add a serial number and the room). A Roku's serial number is removed from `USN` and `NT`. A DHCP vendor class stored by an older version is cleaned at start.
- **Per service.** `details.txt` was one pool of strings for the whole message, in which `md` was both a Chromecast's model and AirPlay audio's encryption types. `details.announced` replaces it. Events stored before M9 still decode; their text strings are not shown any more.
- **Bounds:** 64 text strings read per record (it was 16, and a published HomePod sample has 19), 16 announced services per message, 64 characters per value.

**D-108 Ranked sources.** Each value carries its source, and every source has its own rank, so between sources the result does not depend on who spoke last, nor on a restart. `TestRanks` tries every order.
- **The order:** services that exist to name the model, then printers, the DHCP vendor class, SSDP, HomeKit (which may be software on another device), `_device-info`, host names, and last the DHCP client and the SYN.
- **The same source updates its own value,** so a firmware update shows. A device that runs several instances of one service (Homebridge's child bridges) therefore shows the one it announced last; only Google's speaker groups are told apart from the speaker.
- **Values are never cleared.** A device that stops announcing keeps what it said.
- **Known false claims are ignored:**
  - Samba, netatalk and Avahi announce a made-up Mac in `_device-info` for the icon. Only macOS adds `osxvers`, so it is required.
  - A computer that shares a printer announces the printer's model. Its path starts with `printers/`, and it reserves `_printer._tcp` with port 0.
  - UxPlay, an AirPlay receiver for PCs, says it is an Apple TV.
  - Smart plugs, lamps and Home Assistant send a Hue bridge's `SERVER` header to be found by voice assistants, so that header gives no maker.
- **Default host names** (`iPhone`, `Galaxy-S23`, `DESKTOP-…`) are read, because many phones announce nothing else. The owner of the device can change them, so they rank low.

**D-109 A device can claim anything.** So what it claims only adds:
- **Detected values are separate** from `vendor` (the MAC address) and `model` (the owner's) in the store, the event, the rules, the API and the pages. The dashboard shows them in grey, with their source and a note that they are not verified. An email says "says it is".
- **Classification.** The vendors known for IoT devices, and BusyBox's DHCP client, now come before any announced model, so such a device stays `iot` when it claims to be a laptop (`TestDetectedIdentity` has a camera that does). A device without such a vendor could already choose its class by what it announced, so an announced model gives it nothing new. Macs and iPhones that receive AirPlay are no longer `iot`, and an Xbox, which uses Windows's DHCP client, no longer `computer`.
- **KEV.** An announced model counts only with a digit in it, only for the maker the device names (or the MAC address's vendor when it names none), and never for a "Multiple Products" entry. A match is `possible`, as before, and can only raise an event (R-0110). This widens D-061: it used to take a model typed in by the owner, so nothing matched by itself.
- **Allow rules** that match `device.detected.*` get a validator warning. The agent's fixed prompt says that such values are never evidence that traffic is benign.

**D-110 Whose announcement it is.**
- **A gateway's mDNS is ignored,** apart from `_airport`: routers that join networks repeat other devices' announcements from their own address. Before M9 such a router got a stranger's host name and class; one that did keeps them.
- **Until a gateway is known,** the sender may be such a router. Detected values are never taken back, so mDNS then gives neither identity nor host name (`TestLateGateway`). Devices repeat their announcements.
- **An SSDP answer from the Internet,** forwarded by the router, is not the router's. Unicast answers count only from internal addresses when the gateway sends them.
- **Answers for others are left out, whoever sends them.** An Apple TV answers for a sleeping Mac, a Thread border router (a HomePod, a smart speaker) for the bulbs behind it, a reflector for another network. Those messages carry the other host's address records, so records whose host has addresses, none of them the sender's, are skipped (`TestAnnouncementsForOthers`). Without address records the sender's word is taken.
- **Not handled:** a message over IPv6 from a link-local address that is not among the addresses it lists is skipped as if it were about another host. Devices announce the same over IPv4.

**D-111 The SYN signature** is the initial TTL and the order of the TCP options (`64:mss,sok,ts,nop,ws`).
- **The window and the MSS are left out:** they vary within one system, and would make an event of every variation.
- **Only the device's own SYNs count:** from a LAN MAC that is no gateway, once a gateway is known, and with a TTL of exactly 64, 128 or 255.
- **Only distinctive stacks are named** (Windows, Linux or Android, Apple), from the order of options these systems are documented to write. It ranks last.
- **Cost:** about 200 ns and no allocation for a signature already seen, which is every connection but the first (`BenchmarkSYN`).

**D-112 The IEEE's smaller registries.** MA-L gives the blocks that MA-M and MA-S divide to "IEEE Registration Authority", which was shown as a vendor. LFA now downloads `oui28/mam.csv` and `oui36/oui36.csv` from the same host and looks for the longest prefix. This replaces "MA-M and MA-S blocks are not used" in D-034.
- **All or nothing:** the three files are checked before any is replaced.
- **After an upgrade** the two new files are missing, so the feed is due at once instead of after its week.
- **The old IAB registry** (closed, 4,575 blocks) and CID (not MAC addresses) are left out.

**D-113 Fixes from an independent review of M9.** A separate review pass found these before the PR. All are fixed, each with a test:
- **A crafted mDNS packet cost the sensor 2 ms** (0.3 ms before M9): service instances were compared pairwise, and compression pointers make a hundred long names out of 1.5 KB. Names of unknown services are dropped before anything is stored, and the rest go through a map. `BenchmarkMDNSLongNames` covers three variants; none costs noticeably more than before M9, and two cost less.
- **Personal text in product fields:**
  - the host name `Galaxy-Anna` became the model "Galaxy Anna", which the pseudonymizer did not recognize. The patterns now accept only model names.
  - a printer's `Loc=` stayed in the DHCP vendor class. An allowlist replaced the blocklist.
- **A device could hide a destination from the agent** by using it as its friendly name, which made it "an internal name" in prompts and lookups. A friendly name that is a public domain name is still replaced where it is announced, but not looked for elsewhere.
- **Product names such as "iPhone"** were replaced by pseudonyms as if they were the home's, which hid the model from the agent.
- **Attribution:** announcements before the gateway was learned, SSDP answers from the Internet, `_device-info` beside another host's addresses, and port-0 placeholders (D-110, D-108).
- **KEV pairing:** a TP-Link plug that announced any model with a digit matched every "Multiple" entry of TP-Link (D-109).
- **Host names by DHCP and by mDNS shared a rank,** so a restart could change the model. They are two sources now.
- **Table errors:** makers of two words, Galaxy Fold, Flip and Tab, Pixel Fold and Tablet, Windows's longer `LAPTOP-` names, and look-alikes such as `desktop-kitchen` and `iphone-charger`.
- **Tests that proved nothing:** the I5 test passed without the registration of friendly names, and nothing checked that a missing registry file is due at once, or that values are cut.

Found by the review and left as they are, because they were there before M9:
- A device's DHCP or mDNS **host name** can hide a destination from the agent in the same way. Unlike a friendly name, a host name with a public domain may really be the home's (`laptop.example.com`), so I5 says to replace it. This needs the owner's decision.
- A computer that shares a printer is classed `iot`, by the printing service.
- DHCP facts are attributed to the address in the message (`chaddr`), not to the frame's sender.

**D-114 What real devices changed** (2026-12-03). M9's formats came from published sources (D-106). LFA then listened to real devices for the first time, and most of the formats held. This is what was missing or wrong. The event format is unchanged.
- **macOS versions.** Current Macs leave `osvers` out of AirPlay, and the bare "macOS" it left blocked the version in `_device-info`. `osxvers`, which only macOS sends, is now a source of its own and ranks first (`TestMacOSRelease`). It names only the release: an older Mac that sends both shows "macOS 15", no longer "macOS 15.2". In return, a Mac that was upgraded does not keep its old version.
- **`osxvers` is not the Darwin version** but the number that the build starts with (Apple's `mDNSMacOSXSystemBuildNumber`). The two agreed until macOS 26. macOS 27 builds start with 26, while its Darwin version is 27.
- **A device's own default name** ("Anna's MacBook Pro") is read like a default host name, because iPhones, iPads and Macs send no model in Companion Link. Only Companion Link and Miracast names count. A HomeKit switch may be called "Office iMac" because it wakes one, and a bridge gives an AirPlay receiver the name of its speaker. One name per message is read (`BenchmarkClaims`).
- **Companion Link** itself means Apple.
- **Android's mDNS host name** is `Android_` and eight random characters (AOSP, `MdnsAdvertiser.generateHostname`). That alone does not make a phone, since TV boxes run Android too. Together with Quick Share it does. Its service type, `_FC9F5ED42C8A._tcp`, is the start of SHA-256("NearbySharing").
- **Roku.** Its SSDP announcements have no `SERVER` header; only its answers do. The service type `roku:ecp` says it as well, but ranks below host names, because home automation software stands in for a Roku. A Roku TV also offers Miracast (`_display._tcp`, MS-MICE) under its default name, such as "Hisense Roku TV - 000". The brands are listed, so that "Anna Roku TV" gives no model.
- **Classes:** `_ecobee._tcp`, `_androidtvremote2._tcp`, DIAL's service type (it was only known as a device type) and two more IoT vendors are `iot`. A Comcast gateway may announce `X1BroadbandGateway` without an `InternetGatewayDevice`, and is `network`. The names that Windows makes up are a `computer`'s, when nothing earlier says otherwise.
- **The class table uses the host name, not the detected OS.** The OS changes with whichever program on the device speaks, and the class would change with it.
- **"Private" is not a vendor.** The IEEE lists 107 blocks that way, because their holders are not disclosed. A stored "Private" is cleared at the next start.
- **A UUID is not a service.** UPnP devices announce their own UUID as a notification type. It was listed among the services, of which at most 32 are kept.
- **The pages say why a vendor is missing** when the device made up its MAC address (the locally administered bit).
- **Queries are skipped before parsing.** A Mac asks up to 19 questions at once, more than the DNS parser accepts, and each such message counted as an mDNS error.
- **Seen and left alone:**
  - An iPad's `_device-info` names its circuit board (`J...AP`), which tells the owner less than "iPad".
  - A Mac may split its addresses over two messages. The first then lists only IPv6 addresses, and is skipped as if it were about another host (D-110). The device repeats itself, so nothing was lost.
  - Some devices use their serial number as their host name. A host name is kept, and replaced in prompts (I5).

An independent review found that the first version of this change let a false claim replace a Mac's OS, never corrected what M9 had stored, and made classes depend on who spoke last. The points above are the corrected ones.

**D-115 A Roku's serial number, again** (SPEC section 6, C32). M9 removed it from `uuid:roku:ecp:<serial>`. A Roku also announces `uuid:roku:rtvaccel-<number>:<serial>`, which passed. In practice those messages were dropped, because they spell their status `ssdp_alive`, and none was found in the store. Of every `USN`, `NT` and `ST` that starts with `uuid:roku:` or `roku:`, only the letters that follow are kept now.

## last_seen (2026-12-04)

**D-116 `device_seen` repeats while a device keeps sending** (SPEC sections 6 and 7, C37; amends D-015, D-023 and D-036). On the first real capture the router was in use while its `last_seen` was 52 minutes old. The inventory moves `last_seen` with events, and D-023 gave one event per MAC and per announcement in a whole run. A mirror port hides this for most devices, but not for the router, which no flow event names as its device.
- **What repeats.** Once 5 minutes have passed, in event time, since a MAC or an address it announced was last reported, the next frame emits `device_seen` with source `frame`. `last_seen` is so at most 5 minutes behind the latest frame, and the stored value about a minute more. Long flows report as often by default. The interval is a constant: nothing about a home makes another value better.
- **Addresses too.** Each address in `ips[]` has its own time, which the device page shows, and one 7 days behind `last_seen` is dropped. With only `last_seen` moving, a device without flows would have lost the address it was using after a week (`TestLastSeenFollowsRepeats`). A repeat therefore names the address the frame came from, if the device announced it before.
- **Only announced addresses** (ARP, DHCP, mDNS, SSDP, as before). A frame's source may be someone else's: an Internet server's, when the sender is a router that LFA does not know as one. `ips[]` is kept in the store, and the agent takes what is in it for internal (D-069), so such an address would be hidden from lookups (`TestAddressInUseIsReported`). Two things follow. An address that a device only ever uses, such as the link-local one its mDNS queries come from, stays unknown without flows, as before. And after a restart an address is followed from its next announcement or flow; if none comes for a week, it is dropped although the device may still use it.
- **Announcements are still reported once,** per (MAC, source, details). Two reasons not to send them again:
  - Among claims of the same rank the latest wins (SPEC section 7). Two different announcements of one device, repeated every few minutes, would replace each other forever, and its model, class and KEV matches with them.
  - Sent again without their details, they would match rules such as "a DHCP client whose host name is not one of these", because a missing field makes `not` true.
- **MACs that send nothing themselves.** An extender may pass on its clients' DHCP and ARP under its own MAC. Those clients are followed by the messages that name them, in a table of their own.
- **New devices.** A repeat names a known MAC, so `new_device` stays false, also after a restart. When the inventory is full (1,024 devices) it remembers 4,096 more MACs as already reported, and every event of a later one was a new device. It now also remembers the 4,096 seen last after those (`TestUntrackedDeviceIsNewOnce`), so the same events give at most as many new devices as before. What is left: while the inventory is full and more than 4,096 further MACs come within 5 minutes, a device that did not fit either is new with each repeat. Such a flood raises that many alerts itself. `devices_untracked` now counts MACs reported this way, not their events.
- **Bounds** (I8).
  - Two tables of 4,096 MACs with at most 32 addresses each, as many as `ips[]` holds. A table is about 0.8 MB with one address per MAC and 8 MB with 32. Of more addresses on one MAC, 32 are reported every 5 minutes (`TestManyAddresses`). A host that changes its address with every message pushes out only its own (`TestNoisyHostDoesNotHideOthers`).
  - A frame makes at most the events it made before. A flood of more MACs than the tables hold makes as many events as before, because what was pushed out is not repeated (`TestRepeatsUnderFlood`). One that fits adds at most one event per MAC, and per address it announced, every 5 minutes.
  - A frame costs 0.1 to 0.2 µs more (1.0 to 1.2 µs for a TCP segment on the Pi), without allocation (`BenchmarkKnownDevice`). At 8,000 frames a second, a full 100 Mbit/s of large ones, that is less than 0.2% of a core.
- **SD card.** Writes stay at most one a minute (SPEC section 12, `TestRepeatsAreFlushedOnceAMinute`). A network without flows used to cause almost none and now comes near that, as one with flows always did.
- **What owners' rules see.** No seed rule is affected. A rule of the owner's is when it matches `device_seen` without `fields.new_device: true`, and either names source `frame` or no source. It used to match once per MAC and run, and now matches about every 5 minutes while the device sends:
  - **Alerts** fold into one while the device keeps sending (`alerts.dedupe_window`, 1 hour). A device that comes back after that raises a new one, and so does the next repeat after the owner closes the alert. Muting it or matching `fields.new_device` is the way out.
  - **Rates** count repeats. "20 different MACs within an hour" was true when many devices appeared at once, and is now true of any home with 20 devices. With `fields.new_device: true` it means what it did.
- **The validator warns about such rules** (SPEC section 8, C38; D-052), in `lfa rules validate`, on the dashboard's pages and in a dry run.
  - It does not look for field names in the rule. While it compiles the conditions, it works out whether they can hold for a repeat, whose fields are all known except the device's own (`device_mac`, `src_ip`, `device.*`). So it also finds rules without an `event`, rules with a `not` on a field that repeats lack, and `fields.new_device: false`. It leaves out a rate that repeats cannot count, such as one by `dst_port`.
  - `allow` rules get no warning: a repeat that no rule matches is allowed anyway.
  - Each rule is looked at alone. An earlier rule that takes the repeats away does not silence the warning.
  - `TestRepeatIsWhatTheSensorSends` compares the validator's idea of a repeat with the ones in `quiet_hour`, and `FuzzRules` checks that a rule without the warning matches none of them.
- **Resolved** (2026-12-04): the owner approved C37 and the warning ("Approve both"), the two questions of PR #14.

Alternatives not taken:
- **Let announcements expire and be sent again.** See above. It also misses devices that only ask (mDNS queries, IGMP).
- **A table of times that the inventory reads from the sensor when it flushes.** No extra events, and nothing for rules to see, but it is shared state between two stages that otherwise only pass events, and a replay's result would depend on how far one ran ahead of the other.
- **A new event type or source.** It would change the event schema. It is the way to go if owners' rules turn out to trip over repeats.

Two independent reviews changed this. The first version repeated ARP, DHCP, mDNS and SSDP events without their details (the `not` problem), kept all addresses in one table, where one noisy host hid the others', and raised new-device alerts again in a full inventory. The second took the source of any frame from a LAN MAC for its address, and followed only 8 per MAC, of which none was reported when a ninth was in use. The above is the corrected one.

## M10 (2026-12-04)

The owner approved M10 as a plan on 2026-12-03 (SPEC C35). SPEC 0.5 records its details (C39 to C43) for review in its pull request.

**D-117 Network owners and countries from ip-location-db.** Checked on 2026-12-04.
- **What:** two databases of [ip-location-db](https://github.com/sapics/ip-location-db).
  - `origin-asn` gives the autonomous system that announces an address, and its name. It describes 855,796 networks in 10.6 MB.
  - `server-country` gives a country, preferring where a server is over where its users are. It describes 902,356 networks in 7.3 MB.
  - The project builds both daily from BGP routing archives (RouteViews, RIPE RIS), the registries' delegation statistics and operators' geofeeds, and not from WHOIS.
- **Licence:** PDDL, "free use without attribution". The files are still not bundled, as with the IEEE's (D-034): they would be 18 MB of the repository a week out of date.
- **Download:** weekly, by feed sync, as `data_dir/ip-asn.mmdb` and `ip-country.mmdb`. Networks change owners slowly, and 18 MB a week costs the SD card nothing.
  - GitHub answers with a redirect to `release-assets.githubusercontent.com` and a signed URL, so the connector has both hosts.
  - Allowlisting `github.com` lets this one connector's client reach any GitHub URL. It only ever asks for two fixed paths, and no other client may use the host.
  - The project also publishes checksums, but from the same host. They would prove nothing that TLS and LFA's own check (D-118) do not.
- **Not taken:**
  - iptoasn: its file was a month old although it claims hourly updates.
  - DB-IP Lite: CC BY, so the dashboard would have to credit it.
  - IPinfo Lite: CC BY-SA, a key, and 10 downloads a day.
  - GeoLite: an EULA that requires a key and deleting old copies within 30 days.
  - bgp.tools: it asks for a contact e-mail in the User-Agent, which would identify the owner.
- **Accuracy:** not measured on real traffic. Anycast addresses get one country for servers everywhere; 1.1.1.1 is "AU".

**D-118 maxminddb-golang v2.9.1** (new dependency).
- **Why:** it reads MaxMind's MMDB format, in which the files come. It is maintained (v2.9.1 on 2026-11-15), pure Go, ISC-licensed, and needs only `golang.org/x/sys`, which LFA already has. The binary grows by 0.4 MB, to 40.8 MB.
- **In memory, not mapped:** an SD card that fails to read a mapped page would kill the process with SIGBUS. The 18 MB of heap hold no pointers, so the garbage collector does not scan them.
- **LFA's own check, not the library's `Verify`:** before a download replaces the files, `CheckASN` and `CheckCountry` decode every network into the two fields LFA reads.
  - The walk includes the branches that end without a record. A tree of N nodes has N+1 branches (the real files: 1,201,556 nodes, 1,201,557 branches), so the walk stops after N+1. A file of a few hundred bytes whose nodes share branches has 2^128 of them, ending in a record or not (`TestCheck`).
  - Each file must describe at least 100,000 useful networks, so a valid file about something else, or the two files swapped, is refused.
  - It takes 1.4 s for both on a Pi 4, once a week.
- **At start** the files are only opened (0.1 ms), not checked again. A damaged file gives lookup errors, which give no `remote`, and never a panic (`FuzzOpen`).
- **Cost:** 1 to 3.5 µs and one allocation per lookup, two lookups per event that has a public address.

**D-119 Which address is looked up.** `remote` is about `dst_ip`, or `src_ip` for ingress. Lateral events have none.
- **Never the home's own:** an address must be public and outside the internal set (`intel.IsPublic`). The home's public IPv6 addresses would otherwise carry the name of its provider into events, the store and prompts, and say who the owner is. The private address of a router answering DNS gets none either.
- **For rules:** `remote.asn` is a number, `remote.owner` exact text, and `remote.country` a two-letter code, upper case, checked when a rule is compiled.
- **In the dashboard:** the alert page, the top destinations on the overview (the network of the earliest alert's first event, never one alert's owner with another's country), and on a device's page the networks of its baseline's addresses (looked up when the page is shown) and of its stored events.
- **In prompts** `remote` goes as it is: it is about the other side, not the home.
- **DNS events** are about the resolver's address, so their `remote` is the resolver's network. The pages and e-mails call it "Resolver", and the overview shows none for a queried name.
- **Damaged files:** files that are there but cannot be opened at start make the feed due at once, as a missing one does.

**D-120 The server's first TLS messages.** They go on `flow_end` and make no event of their own (C40): allowed events are not stored, so the owner and the agent would never see them.
- **Version:** the ServerHello's `supported_versions`, else its legacy version. Drafts of TLS 1.3 count as TLS 1.3, and so does a HelloRetryRequest.
- **Certificate:** up to TLS 1.2, the first of the Certificate message, at most 12 KB. It is read as soon as its last byte arrives, without waiting for the rest of the record. A resumed session sends none.
- **Reassembly:**
  - A TLS 1.3 ServerHello fits in the server's first segment and needs no buffer, as a ClientHello usually does (about 100 ns, no allocation).
  - Otherwise the flow takes a buffer from a queue of its own, with the client queue's bounds (512 flows, 10 s, 32 segments). Servers that never finish therefore cannot take the reassembly of a ClientHello, and with it the SNI, from another flow (`TestStalledServersDoNotBlindTLS`).
  - The server's stream must start at the sequence number its SYN-ACK announced. A server whose first segment was missed is not read.
  - When a buffer is given up, the version stays if it was read.
  - A segment that adds nothing (a retransmission) counts toward the 32 segments and is not parsed again, and at most 64 records are joined into one handshake. Without that, a server that sent its handshake a byte per record and repeated a segment cost the sensor 87 µs per 60-byte packet (`TestServerCannotKeepTheSensorBusy`). The ClientHello and HTTP paths have the same bounds.

**D-121 Certificates.**
- **LFA's own DER reader, not `crypto/x509`:** it reads only the subject's and the issuer's names, the validity and the alternative names, on `x/crypto/cryptobyte`, which LFA already has.
  - It never parses a public key, so it costs 7.7 µs where `x509.ParseCertificate` takes 16 µs, and more with RSA keys.
  - It does not refuse what Go refuses and devices send, such as negative serial numbers.
  - `TestParseCertificateAgreesWithX509` compares the two on eleven kinds of certificate, and `FuzzParseCertificate` fuzzes it.
  - The last 256 certificates read are kept: a server sends the same one to every connection.
- **Only from servers on the Internet:** egress, to an address that `netclass.IsPublic` accepts, the same rule the inventory uses. Private, shared, reserved and internal addresses, also behind NAT64 or 6to4, do not count. A device's own certificate names it, often by its serial number, and a router's by its model.
- **Not caught:** a home device reached through the home's public IPv4 address, by a port forward and hairpin NAT. To LFA that is a server on the Internet, and the address is labelled with the home's provider. LFA cannot learn that address, so the owner lists it in `internal_networks`; the runbook says so. The same holds for a second home network that is routed and announced nowhere LFA sees.
- **`self_signed`** means that the issuer is the subject. The signature is not checked.
- **Not kept:** the fingerprint, which nothing uses yet, and the serial number.
- **Not verified:** a server can send anyone's certificate, so an allow rule that matches one gets a warning (C43), and the prompt says so.

**D-122 The User-Agent.**
- **Which:** the first request of an unencrypted connection, on any port, HTTP/1.0 or 1.1 only, from the first 8 KB of the request. Neither the path, nor the `Host` header, nor any other header is kept: a path can say who the owner is.
- **Identifiers are replaced by "…"** as it is parsed: MAC addresses, UUIDs, numbers of 10 or more digits (IMEIs, serial numbers), and runs of 12 or more hexadecimal characters with a digit among them. Versions and build numbers are shorter.
- **Not caught:** a serial number of letters and digits, such as `C02XG2JHJG5H`. In prompts the User-Agent goes through the pseudonymizer's text rules, which replace known host names, MAC addresses and internal addresses.
- **Where:** on the raw bytes, before they are escaped and cut, and also where an identifier is glued to letters (`IMEI356938035643809`, `SN…`, `id_…`). Of the first 510 bytes cleaned, 255 are kept, so no identifier is cut in two before it is found.
- **Cost:** about 25 µs, mostly the regular expression, so the last 256 cleaned User-Agents are kept: a device sends the same one each time.

An independent review of M10 found these before the pull request, and each is fixed with a test:
- **A file of 571 bytes made the check of a download run forever,** and with it every other feed's sync, because the walk counted only the networks that end in a record (D-118).
- **A server could keep the sensor busy** with a handshake of one-byte records and a repeated segment (D-120).
- **The User-Agent cleaner missed identifiers** glued to letters or cut at 255 bytes, and an "…" cut in two showed as escapes (D-122).
- **The sensor's idea of an Internet server was its own,** and accepted a private address behind NAT64. It now uses the inventory's (D-121, package `netclass`). The fixture has such servers, and the tests fail without the rule.
- **The test of the separate server queue passed without it.** Stalled servers now arrive between the two halves of a ClientHello.
- **The overview mixed networks** of several alerts for one destination, and called a resolver's network the queried name's (D-119).
- **A rule value for certificate names in upper case never matched.** Values are folded now.
- **A damaged database file waited a week** to be replaced (D-119).

Left as it is: a home device reached through the home's public address (D-121).


## M11 (2026-12-05)

The owner approved M11 as a plan on 2026-12-05 (SPEC C44), adding the type of traffic to it. SPEC 0.6 records its details (C45 to C50) for review in its pull request.

**D-123 The traffic accountant.**
- **Where:** Tier 1's `OnVerdict` hands it every event, and it keeps the `flow_end` events, whatever their verdict. Allowed events are never stored, so this is the only place that sees all traffic per device after the inventory has named the device.
- **In memory, written once a minute:** each call adds a window to a few maps under a mutex. Once a minute the counts go to the store as upserts on the bulk channel, at most 500 rows a write. A write the full channel refuses is dropped and counted (`rows_dropped`), never kept for later, so memory stays bounded and capture never waits (`TestInvariant_I8_Traffic`). At shutdown, and at the end of a replay, it writes once more.
- **From the device's side:** egress and lateral flows count for the device that began them, ingress flows for the device they reached, and a lateral flow also for its peer, with bytes in and out swapped. (**Resolved**, 2026-12-23: the owner wants it counted for both, so a sum over devices counts it twice; no page shows one.) Flows of direction `unknown` have no device. The remote host is the flow's `dst_name` when the device began the flow, else the other side's address.
- **Spread in proportion to time:** a window of an active flow lasts up to 5 minutes (`flow.active_timeout`), so it often crosses a 5-minute span or an hour. Its bytes are split over the spans it covers; the last span takes what rounding leaves, so the parts add up (`TestSpread`).
- **Two fields only the accountant sees:** `flow_end` carries the window's last packet and whether it is the flow's first report, as Go fields that are not part of the event's JSON (`json:"-"`). An idle flow's `ts` is its deadline, up to 5 minutes after its last packet, which would put its bytes in the wrong spans; and a flow counts as one connection only in its first window. The event schema is unchanged by them.
- **Not counted:** the Pi's own traffic (dropped before the inventory, SPEC section 6), and anything that is not a flow.

**D-124 The tables.**
- **`traffic_hosts`:** one row per hour, device, direction, remote host, protocol and port, keyed in that order, so retention deletes the oldest hours from the front. Two indexes serve the pages: by device and hour (a device's hosts) and by remote host and hour (a host's devices).
- **`traffic_devices`:** bytes per 5 minutes and device, keyed by time, for the charts and the ranking. No index: both queries read a range of time.
- **Not stored:** the network owner and country. The pages look them up from the row's last address when they are shown, as for a baseline (D-119): it saves about a third of each row, and a row never shows an owner the database no longer has.
- **Text columns** (`app`, `content_type`, `kind`, TLS version, last address) hold the last value that was not empty. A page that sums several hours shows those of the latest hour.
- **Bounds:**
  - 500 rows per device and hour; the rest of that hour goes into the device's one other row (`TestBounds`).
  - At most `inventory.max_devices` devices per hour, in both tables; parts of windows of others are dropped and counted.
  - The rows of as many hours as a window can cover are remembered: the hours of `flow.active_timeout` plus 2 (3 by default). A newer hour pushes out the oldest; a part of a window older than every hour remembered is dropped and counted (`stale`). The extra slot keeps an hour that a wrong clock put far ahead from pushing out the hour in use (`TestHourSlots`).
  - A row is remembered as a 64-bit hash, at most 200,000 of them over all hours. Rows waiting for the next write are written early past 20,000. With every bound reached at once and host names of 200 bytes, the accountant holds about 7 MB (`TestMemoryAtTheBounds`), and at most about 20 MB with that many rows pending.
  - After a restart, the rows already stored for those hours are read back (`TestLoadCountsStoredRows`), so a restart does not give a device 500 more. Rows of hours after the wall clock are left out. A replay reads none, since its hours are its capture's; replayed into a database it already wrote, it can give the same hours a second 500.
- **Size, estimated:** a phone reaches 50 to 150 hosts an hour and a camera 5 to 10. 30 devices at 30 rows an hour make about 650,000 rows in 30 days, roughly 100 to 150 MB with the indexes; `traffic_devices` adds about 1.5 million rows, 50 to 70 MB, in 180 days. Both retentions are configurable. To measure on the owner's network.

**D-125 What a flow carries (`app`).** From its first bytes only:
- `tls`: the client's first payload is a TLS handshake record whose first message, when visible, is a ClientHello.
- `http`: it starts with an HTTP/1.0 or 1.1 request line. RTSP and SIP also begin with a method such as `OPTIONS`, and are not `http`. `websocket`: the request's `Upgrade` header lists `websocket` and the server answers 101 with the same header; a refused upgrade stays `http`.
- `quic`: the client's datagram is a QUIC version 1 or 2 Initial (RFC 9000 section 17.2, RFC 9369): a long header with the fixed bit, the Initial type of that version, connection IDs of at most 20 bytes, in at least 1,200 bytes, as clients must pad it (RFC 9000 section 14.1). The rest of the packet is not read: QUIC server names stay a non-goal.
- `stun`: a message with STUN's first two bits zero, its magic cookie, and a length that is a multiple of 4 and fills the datagram (RFC 8489 section 5). The first 4 datagrams of a UDP flow are checked, from either side.
- `ssh`: the client's first payload starts `SSH-` (RFC 4253 section 4.2). `dns`: a DNS message was parsed on the flow.

**D-126 The head of an HTTP response.**
- **Read like the server's TLS messages (D-120):** after the request's head, from the server's first segment, which must start where its SYN-ACK said. A head in one segment needs no buffer; otherwise the flow takes one from the server queue, with its bounds (512 flows, 10 s, 32 segments), and at most 8 KB is read.
- **The request is now read to the end of its head,** not only to the `User-Agent`, to find the `Upgrade` header. Usually it is in one segment.
- **Interim responses** (100 Continue, 103 Early Hints), up to 4, are skipped; 101 is the answer to an upgrade.
- **Kept:** the media type of `Content-Type`, in lower case and without parameters, if it is a plain `type/subtype` (RFC 6838) of at most 64 characters. A value with what the User-Agent cleaner would take for an identifier is dropped whole (D-122). The status code, other headers and the body are not kept.

**D-127 The kind guess.**
- **In this order:** the media type (`video/*`, `audio/*`, `text/event-stream`), then the owner's table of names (egress only, a name and its subdomains), then the window's shape. Each window of a flow gets its own guess, so a long stream is labelled in every window.
- **Shape thresholds** (SPEC section 6, `TestGuessKindThresholds` on both sides of each):
  - `call`: a UDP flow whose first datagrams had STUN, 20 s or more, at least 16 kbit/s each way, the smaller direction at least a quarter of the larger. WebRTC sends STUN on the media's own 5-tuple. Without STUN, a VPN or a game has the same shape, so it is not a call.
  - `video`: 60 s or more, at least 500 kbit/s to the device and 8 times what it sends, and packets to the device in at most 80% of the window's seconds. Players fetch segments in bursts; a download runs every second.
  - `audio`: 60 s or more, 48 to 500 kbit/s to the device, 8 times what it sends.
  - `download`, `upload`: at least 10 MB one way and 8 times the other.
- **What it costs:** a count of seconds and the last second, per flow and direction, set in the per-packet count (24 bytes a flow), and a few comparisons when a window ends.
- **Default table** (`traffic.services`): only names that serve one kind of traffic. At first only YouTube's, Netflix's and Twitch's video names, checked on 2026-12-05; the owner asked for more, and the others were checked on 2026-12-23:
  - **Published by the service itself:** Apple's update hosts ([Use Apple products on enterprise networks](https://support.apple.com/en-us/101555)); `dl.delivery.mp.microsoft.com` and `windowsupdate.com` ([Windows 11 endpoints](https://learn.microsoft.com/en-us/windows/privacy/manage-windows-11-endpoints)); `meet.turns.goog` and `workspace.turns.goog` ([Prepare your network for Meet](https://support.google.com/a/answer/1279090)); `discord.media` (the voice server in [Discord's voice documentation](https://docs.discord.com/developers/topics/voice-connections)); `video.twimg.com` ([X's data dictionary](https://docs.x.com/x-api/fundamentals/data-dictionary)); SoundCloud's three ([its developer blog](https://developers.soundcloud.com/blog/api-streaming-urls), which replaces the two `sndcdn.com` hosts with the third).
  - **Seen by others:** YouTube, Netflix, Twitch, Prime Video, Hulu, Disney+, Apple TV and Reddit in [Netify's domain pages](https://www.netify.ai/resources/domains/googlevideo.com), with Netflix's [Open Connect overview](https://openconnect.netflix.com/Open-Connect-Overview.pdf) and a [SIGCOMM CCR paper](https://ccronline.sigcomm.org/wp-content/uploads/2018/05/sigcomm-ccr-final186.pdf) on its server names; Spotify's audio hosts in [librespot](https://docs.rs/librespot-core/0.7.0/src/librespot_core/cdn_url.rs.html) and Netify; the game hosts of PlayStation, Xbox and Epic in [cache-domains](https://github.com/uklans/cache-domains), the list game caches use, and Steam's there and in Netify. These can change without notice.
  - **Left out, because they serve other things too:** `spotifycdn.com`, `scdn.co`, `sndcdn.com`, `twimg.com` and `vimeocdn.com` (images and pages), `aiv-cdn.net` (scripts), `gvt1.com` (Google Play's APIs), `zoom.us` (its website). For the first four, the media hosts are listed instead.
  - **What it changes:** a small update check on a listed name also reads "download", and a name wins over the shape, so an upload to a download host reads "download (guess from name)". The bytes each way are shown beside it, and R-0104 (large uploads) does not look at the kind.
  - An own list in the config replaces this one whole, so an install whose config was copied from the example keeps the names it has.
- **Not measured on real traffic.** The Pi still has no capture port (M8). The shapes come from how players and WebRTC behave, and the fixture and the traffic generator follow them; the owner's traffic will show how often the guess is wrong. **Resolved** (2026-12-23): the owner keeps these thresholds.
- **Never evidence:** a server writes its media type, a device can use any name, and any traffic can be shaped. Allow rules on them get a warning (C48), the prompt says so, and the dashboard calls them guesses.

**D-128 Pages and API.**
- **Periods:** 1 hour, 24 hours, 7 days and 30 days, ending now. Charts use steps of 5 minutes, 15 minutes, 1 hour and 6 hours, and show average bit/s per step; a period starts on its step's boundary. Remote hosts are kept per hour, so their tables start on the hour before the period and say so.
- **Sorting:** by total bytes (the default), bytes in, bytes out, connections or last seen, from a fixed list; any other value, like any unknown period, is refused (400). At most 200 hosts are shown.
- **Names:** the owner's label as it is; a name the device gave itself in grey, as on the Devices page. A host's network and country are looked up from its last address when the page is shown (D-124).
- **Kinds** read "video (guess from flow shape)", "(guess from name)" or "(from Content-Type)". A line under the table says that HTTPS hides paths.
- **A host's page** takes the host as a path value of 1 to 255 bytes of printable UTF-8, escaped by the template. The API takes any well-formed MAC, so the history of a device the inventory no longer keeps stays readable.
- **Charts** are drawn by `app.js` from `/api/v1/traffic/` URLs only, under the same Content-Security-Policy. Every new route is a GET that changes nothing, and needs a session (`TestEveryRouteNeedsSignIn` goes through the whole route table).

**D-129 Configuration.**
- `traffic.enabled` (default true) turns the accountant off; the tables stay until retention prunes them.
- `traffic.services` maps a kind to host names, cleaned like local domains. Unknown kinds, names of one label and a name under two kinds are refused, and at most 1,000 names. Without the key, the defaults (D-127); an empty map, none.
- `retention.traffic_hosts_days` (30) and `retention.traffic_days` (180), as the owner approved in the plan.

An independent review of M11 found these before the pull request, and each is fixed with a test that fails without its fix:
- **The 5-minute totals ignored `inventory.max_devices`.** Frames from made-up MAC addresses each counted as a device in `traffic_devices`: 120,000 rows a minute, kept 180 days, and enough bulk writes to crowd out Tier 1's events. They now count only for a device admitted that hour, and the ranking shows at most 200 devices (D-124).
- **A lateral flow's peer got the other side's kind:** a NAS that sent 50 MB showed a download. Download and upload swap for the peer (C45).
- **RTSP and SIP over TCP were `http`,** because they begin with a method. `http` now needs an HTTP/1.0 or 1.1 request line (D-125).
- **At every bound, the accountant held 77 MB.** Rows are now remembered as hashes under one budget, and pending rows are written early: 7 MB (D-124).
- **A replay into a database it had written, or a clock that jumped ahead,** sent every later window into the other row, since the latest hour only moved forward. Hours are now slots that a newer hour takes from the oldest (D-124).
- **Windows longer than 2 hours,** with `flow.active_timeout` raised, lost their early hours to the other row. The hours remembered follow the active timeout (D-124).
- **The ranking linked devices that have no page,** those the inventory does not keep. They are shown without a link; the API has their history (D-128).
- **Three guards had no test:** a name in the table counts on egress only, a 101 the client did not ask for is no WebSocket, and only a client's datagram is a QUIC Initial. The fixture and a test now fail without each.

## Dialer and learned addresses (2026-12-24)

The owner approved this fix of M4's first open question (PR #5) on 2026-12-24 ("Yes, fix it").

**D-130 The dialer uses no learned address** (SPEC section 9, C51; amends D-057).
- **The gap.** The running daemon gave the dialer the sensor's live `InternalSet`. One packet from a LAN device with a provider's address as its source made that address internal, and the dialer then refused it: feeds kept their old data, Tier 2 fell back to the rules' severities, notifications failed. One address was enough, because one bad address taints the name (D-057).
- **Now** the dialer refuses the fixed non-public ranges and the configured `internal_networks`, nothing else. `lfa intel` and `lfa notify test` already worked that way.
- **Prefixes from router advertisements are left out too.** They look more trustworthy than a packet's source, but any LAN device can send an advertisement, and with `capture.gateway_macs` set it only has to forge the router's MAC. One prefix may be as short as /32, which covers a whole provider.
- **What it gives up.** An allowlisted name that resolves to the home's own public IPv6 address is no longer refused, unless its prefix is in `internal_networks`. Someone who can change DNS answers could point LFA's connection at such a device, but it gets no request and no secret: those wait for TLS with a verified certificate for the name (an SMTP notifier with `starttls: true` greets in clear first). I4 names private, loopback and link-local addresses, and those are refused as before.
- **LAN notifiers.** Plain HTTP goes only to home addresses, and a learned address no longer counts as one. That closes a second hole: a forged packet could make an internet address pass for a home one, and the alert would have gone there in clear. A `lan: true` notifier on plain HTTP whose name has a public IPv6 address needs that prefix in `internal_networks`, or, better, a private address: an ISP may give the prefix to someone else. Without either, each delivery fails with an error in the log. HTTPS is not affected.
- **Translated addresses.** The review of this change found that plain HTTP to a LAN notifier also went to NAT64 and 6to4 addresses that carry a private IPv4 address. Their translator or relay may be outside the home, so plain HTTP no longer goes there.
- **By type.** `DialerConfig.InternalNetworks` is a list of prefixes, not the `Internal` interface, so the learned set cannot be passed by mistake. All callers use `dialerConfig` in `cmd/lfa`. `TestForgedPacketsDoNotStopConnections` sends both forgeries through the sensor and dials.
- **What is left.** A LAN device that can answer the Pi's own DNS queries, for example by posing as the router with forged ARP, can still name a private address for a provider, and the dialer then refuses it (D-057). That takes an attack on the Pi's own traffic, no longer one packet that LFA only watches.
- **Unchanged:** lookups, pseudonyms, certificates and network names still use the learned addresses (I5, D-018). There a forged packet hides an address from a lookup, the accepted risk of D-018; without the learned ones, a home device's public address could be sent to a provider.

Alternative not taken: learn an address only after an exchange in both directions. Two devices that work together, or one with two MACs, can forge that as well.

**D-131 Warnings about empty indicator sets at start.** The log said that sets were "empty (not synced yet)" on every start, although feed sync had just loaded them from the database: Tier 1 installs new sets between events, and its loop was not running yet. `Engine.Health` now speaks of what the next event will be matched with, so sets and rules that wait to be installed count (`TestEmptySetsWarn`, `TestHealthOfWaitingRules`). A set that is really empty is still reported.

## Agent reviews (2026-12-24)

The owner asked for "a brief summary every time that agent is invoked" to analyze a traffic trace, a potential vulnerability or suspicious activity.

**D-132 A notification for every review** (SPEC section 11, C53).
- **What was missing.** An alert already carried the agent's summary. Nothing was sent when the agent dismissed an event as benign, when its verdict only added to the count of an alert already sent, or when the alert was below the channel's minimum severity. The owner could not tell that the agent had looked.
- **One per job, not per event.** A job is one conversation with the model about a group of events. Those events share one notification, which says how many they were; later events that reuse the group's verdict or the cache send nothing, because the agent was not asked again.
- **Opt-in per channel**, `agent_reviews: true`, off by default: most reviews are dismissals, and an install that only wants alerts should not change with an update. `min_severity` does not apply, since a dismissal has no severity of its own to compare.
- **Not twice.** When the job's alert goes out at once on the same channel, it has the same summary, so the review is left out there. The agent hands over the alert and the review in one step (`Inbox.PutReviewed`), and the dispatcher takes both in one step, so it can tell without remembering jobs.
- **Muted means muted.** While the alert for the same device, rule and destination is muted, its reviews are not sent either. That holds past the dedupe window, for as long as the dispatcher keeps the alert: a dismissal makes no new alert that would end the mute. A restart loads only alerts inside the window, so it ends an older mute for reviews.
- **What else is open.** A review names the alert that stands for the same key (`alert`: ID, severity, state, count). Without it, "benign, no alert" could arrive while an earlier event's alert, which the agent could not judge at the time, is still open. A dismissal has no `severity`, so a receiver that maps severity to a sound stays quiet.
- **A job without a verdict** (an API error, a timeout, the budget) has no summary to send. It alerts at the rule's severity as before, in the hourly digest up to medium, so an outage still does not send one message per event (C23).
- **How many.** The daily budget bounds them: a review takes at least one call, so at most 50 a day in the owner's config. A push service's daily limit should be above that.
- **Bounded and apart** (I8). At most 64 reviews wait for the dispatcher and 32 on each channel, in lists of their own, and each channel has a second worker for them. An alert therefore never waits for a review's retries, which can take minutes, and a review never takes an alert's place. `Notify` may now be called from two goroutines at once; the dashboard's test button already did that, and neither notifier has state. Lost reviews are counted apart (`reviews_lost`), so `dropped` and `failed` still mean alerts.
- **Payload.** Webhooks get `kind: "review"` with an empty `alerts` list and a `review` object: the rule, device, destination, number of events, the event, and `agent` in the form alerts have. A receiver that turns every payload with no alerts into a test message needs to look at `kind`. The email puts the summary first and leaves the evidence to the dashboard.
- The `Notifier` interface has not changed; `Notification` has one more field.
- **What the review of this change found:** in the first version reviews shared the alerts' queue, up to half of it, and one that kept failing held up an alert behind it for its whole retry schedule. Tests: `TestReviewsDoNotDelayAlerts`, `TestInvariant_I8_Reviews`.

Alternative not taken: one daily summary of all reviews. It is quieter, but the owner asked for every time.

**D-133 The Agent page lists reviews** (SPEC sections 10 and 13, C54). Section 10 says a dismissal is visible in the dashboard, but only its count, and `benign` beside the device's event, were. The page now lists the latest 50 jobs that ended with a verdict, newest first: the verdict, the summary, the evidence, and what LFA's checks changed. Jobs without one are a second list of 20 with the reason. In one list, a day over the budget would fill it: each group of events is then a job that fails at once, and is not cached. It reads `agent_results`, which already had all of it, through the index on `job_id` (job IDs are ULIDs, so their order is that of time); there is no migration. Fallbacks that never became a job, such as a full queue, are alerts and not reviews.

## Dashboard names (2026-12-24)

The owner asked to open the dashboard by a name of their own over HTTPS on the local network.

**D-134 Names and renewed certificates** (SPEC sections 13 and 14, C55, C56).
- **The Host check stays.** It stops DNS rebinding: a web page whose own name is made to resolve to the Pi. A name in `dashboard.hosts` belongs to the owner, so accepting it opens nothing to such a page. At most 8 exact names, no wildcards.
- **Any port with a name.** The name is what stops rebinding, not the port. A firewall redirect from 443 to an unprivileged port then works, and LFA needs no capability beyond `CAP_NET_RAW`. The bind address still needs its own port.
- **Reading the certificate again.** Every minute, by comparing the whole chain. An ACME client replaces two files one after the other, so a pair that does not load or match is logged once and the current one stays.
- **A warning in the last sixth of its life.** ACME clients renew with about a third left, so by then renewal has failed several times. It is relative because public lifetimes are getting shorter. It is on the Overview, in `/api/v1/health`, and in the log once a day.
- **The self-signed certificate** names the hosts too, so it is made again when a name is added.
- **Outside LFA:** local DNS and the ACME client. LFA connects only to its allowlist (I4), and listens on the dashboard's address alone.

Alternative not taken: a reverse proxy in front. It is one more service that holds the dashboard's traffic in clear, and the Host check would then see the proxy's name.

## Verdict reuse across feed syncs (2026-12-24)

The owner raised `llm.cache_ttl` to save tokens, and it had almost no effect: each feed sync cleared every verdict.

**D-135 Indicator matches decide reuse** (SPEC section 10, C57; changes D-066 and D-069).
- **What is compared.** The event's indicator matches: each address or name of the event that a set holds, with the names of those sets. It is the same function that fills `indicators` in the prompt, so the comparison is with what the model was shown. The matches kept are those read when the job's context was built.
- **What ends a verdict.** A sync that lists or delists the event's address or name, a prefix or parent domain over it, or moves it to another set. The same goes for `owner_allow`, which is a set too. Everything else stays until `cache_ttl`.
- **Rule changes** still clear everything, through `OnChange`, which Tier 1 no longer calls for new sets.
- **A new source.** The cache signature has no source address. An inbound event from a listed address no longer takes a cached verdict given for an unlisted one, which it could before.
- **Inside a group** the matches of the judged event are looked up again, not those of the later event. Comparing the later one would make a scan from many listed sources a job for each source, and spend the daily budget on it; this way it stays one job per group.
- **What it does not see.** Matches of the device's recent events and of the addresses inside a DNS answer. The prompt never marked those as matches, and rules cannot match the latter; traffic to such an address is an event of its own.
- **A running job.** Events that arrive before its verdict still share it, as before, even if a sync lands in between.
- The default `cache_ttl` stays 1 h.

Alternative not taken: comparing the old and new sets at each sync and dropping the verdicts they touch. It needs both snapshots and a walk over the cache, for the same result.

**D-136 Unknown stop reasons** (SPEC section 10, C58). Claude Sonnet 5.6 and Opus 5.6 can return HTTP 200 with `stop_reason: "schema_enforcement_failed"`, and Anthropic's migration guide says to discard the response and retry a limited number of times. The adapter already mapped reasons it does not know to `StopOther`, but the agent then parsed the text and could have accepted it. Now it discards the turn, asks again with the same messages, and takes the fallback if the second answer is unusable too; the retry is the one invalid answers already had. The adapter also reads the last text block only, since an earlier one can hold unfinished JSON. Checked on 2026-12-24: https://platform.claude.com/docs/en/models/sonnet-5-6/migration-guide.

**D-137 Lengths in the prompt, and a log line for a rejected answer** (changes D-070 and D-072). One of the first two reviews by Claude Sonnet 5.6 had its first answer rejected, and the second call cost as many tokens as the first. Nothing recorded why; the likely cause is an evidence item over 300 characters, a limit the model was never told.
- The system prompt now asks for a summary of at most 300 characters, at most 8 evidence items of 200, and a recommended action of 250. The validator's limits stay at 600, 12 of 300, and 400: a model counts characters only roughly. `TestPromptStatesLimits` keeps the first below the second.
- The reasons for a rejected length name the limit, so the retry does too.
- Each rejected answer is logged at info with its job, the model and the reason, in the validator's fixed words (I6).

Alternative not taken: cutting long fields instead of rejecting them. A cut statement can say the opposite of the whole one.

## Device labels on every page (2026-12-24)

The owner asked for labels in place of MAC addresses, to make the pages easier to read.

**D-138 Labels name devices** (SPEC section 13, C59).
- **Where.** The Overview, the alert list, an alert, the Agent page and the dry run show the label as the link to the device, with the MAC address as its tooltip. An alert's own page also shows the address beside it. The Traffic pages already used labels (D-128) and are unchanged. Notifications already carry the label the event had.
- **The label of now.** It is read from the inventory's table when the page is shown, so a new label also names old alerts. The Agent page used the label at the time of the event; it does so now only for a device no longer in the inventory.
- **Labels only.** A name the device gives itself is not used on these pages: any device can claim any name, and an alert should not be headed by one. Without a label the MAC address stays.
- **The filter** of the alert list takes a label in any case, or a MAC address. An unknown or shared label shows a message and no alerts; before, a value that was not a MAC address was ignored and every alert was listed.
- **Not changed.** Destinations, the stored event on an alert's page, the words of the agent, and the JSON API, which keep addresses.

**D-139 Labels name destinations** (SPEC section 13, C60; changes D-138). The owner asked for labels in the Destination column too.
- **Where.** The Overview's top destinations, the alert list, an alert, the Agent page, and the stored events on a device's page. The label links to the device, and its tooltip is the destination as it was: an IP address or a name. An alert's own page also shows that beside the label.
- **Which device.** The MAC address in the event: `peer_mac` for a lateral flow, the device itself for ingress. The IP address is not looked up in the inventory: DHCP can have given it to another device since, and an old alert would then name the wrong one. A group of events with one destination uses its first event, as its network does (M10).
- **Not named.** A DNS event's destination is the name asked for, not the resolver. A device without a label keeps its address.
- **Not changed.** A device's baseline, which stores addresses without the device behind them; notifications; drafts of allow rules; the stored event; the agent's words; and the JSON API.
