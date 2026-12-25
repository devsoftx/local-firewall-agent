# Local Firewall Agent (LFA): Implementation Spec

Version: 0.6.6, 2026-12-24. Versions 0.4 and 0.4.2 and change C51 of 0.6.1 were approved by the owner, and so was the plan of M11 (2026-12-05); 0.4.1, 0.5 (C39 to C43, the details of M10), 0.6 (C44 to C50, the details of M11), C52 of 0.6.1, 0.6.2 (C53 and C54), 0.6.3 (C55 and C56), 0.6.4 (C57 and C58), 0.6.5 (C59) and 0.6.6 (C60), all five at the owner's request, are reviewed by the owner in their pull requests. Changes from earlier versions are listed in Appendix A.
Owner: Fabricio Rojas
Architecture diagram: https://lucid.app/lucidchart/fbfa00dc-5381-40c7-8a33-bed6474c6be7/edit (matches section 3, which has not changed since 0.2; if it ever disagrees with section 3, section 3 wins)

This file is the source of truth for implementing LFA with Claude Code. Read it fully before writing code. Where this spec and the code disagree, the spec wins until the spec is changed.

---

## 1. What LFA is

A lightweight daemon for a Raspberry Pi on a home network. It watches ingress and egress traffic, filters it with deterministic rules, sends the suspicious remainder to an LLM agent for inspection, and alerts the owner. It inventories every device on the network, with specific attention to IoT devices, and can consult allowlisted online threat and vulnerability databases. A built-in dashboard shows charts, alerts, devices, and manages rules.

### Goals

1. Detect dangerous traffic entering or leaving the home network.
2. Stay lightweight: one static binary, one systemd service, one SQLite file.
3. Event driven end to end. No polling loops over traffic.
4. Deterministic first: Tier 1 rules decide before any LLM is involved.
5. LLM agent as Tier 2: inspect, enrich, explain, rate severity.
6. Cover IoT devices: inventory, behavior baseline, vulnerability matching.
7. Enrich from allowlisted online databases to reduce false positives and confirm attacks.
8. Dashboard with authentication: charts, alerts, devices, rules, connectors.

### Non-goals for v1

- Blocking or inline prevention (detect and alert only).
- TLS decryption or payload inspection of encrypted traffic.
- QUIC server-name extraction.
- Suricata integration (the `EventSource` interface must allow adding it later).
- Multi-site, cloud sync, mobile app.
- Mirroring more than one switch port (it would need packet deduplication).
- Volume baselines. R-0104 uses a fixed threshold in v1.
- Vulnerability matching against NVD product names, and EPSS scores.

---

## 2. Assumptions and open decisions

These were proposed during design but not confirmed by the owner. Implement the default. Keep each one behind an interface or config key so it can change without a rewrite.

| # | Decision | Default to implement | Isolation point |
|---|---|---|---|
| A1 | Language | Go | n/a |
| A2 | Capture point | Managed switch mirroring its uplink port (the port facing the router), both directions, to a dedicated capture interface on the Pi. LAN side, so device MAC addresses are visible | `EventSource` interface |
| A3 | Tier 1 engine | Custom rule engine | `EventSource` allows a Suricata EVE reader later |
| A4 | LLM provider | Provider-agnostic. Ship one adapter; default Anthropic API. Model set in config, never hardcoded | `LLMProvider` interface |
| A5 | Notification channel | Generic webhook and SMTP email | `Notifier` interface |
| A6 | Hardware | Raspberry Pi 4 or 5, 64-bit Raspberry Pi OS, arm64 | build target |
| A7 | Dashboard auth | Username and password over HTTPS with session cookie (not HTTP Basic) | auth middleware |
| A8 | Enabled sources | Feeds: abuse.ch, AbuseIPDB, CISA KEV, IEEE OUI, ip-location-db. Lookups: AbuseIPDB, abuse.ch, NVD. EPSS deferred to v2 | connector registry |

Known limits of A2, to state in the README:

- Only traffic that crosses the uplink port is seen: everything to and from the internet, plus broadcast and multicast such as ARP, DHCP, mDNS, and SSDP. Traffic between two LAN devices, wired or wireless, is mostly not seen.
- If the router provides Wi-Fi itself, wireless traffic never reaches the switch. The owner must place a separate access point behind the switch, or a different `EventSource` is needed. Check this before buying hardware.
- Access points and mesh nodes must run in bridge (access point) mode. In router mode they hide all their clients behind one MAC address.
- DNS over HTTPS or TLS, and TLS Encrypted Client Hello, hide destination names. Those flows are identified by IP address only.
- At full load, both directions of a 1 Gbit/s uplink can exceed what a 1 Gbit/s mirror port carries. The switch then drops mirrored frames.

---

## 3. Architecture

```
capture iface -> Sensor -> Inventory -> Tier 1 rules --+-- alert ----------------------------------+
(mirror port,              (enrich,                    |                                           v
 no IP)                     baseline)                  +-- escalate -> Tier 2 queue -> LLM agent -> Alert dispatcher -> Notifiers
                                                                            |                        ^
                                                                            +-- fallback (I3) -------+
```

Side connections (not on the traffic path):

- Every stage writes through the store writer (section 12).
- The inventory keeps device state and baselines in memory. It attaches a device snapshot (class, KEV match, label, baseline result) to each event before Tier 1 and persists changes in batches. Tier 1 never reads device state from SQLite.
- Feed sync and the dashboard write to the store, then signal Tier 1, which builds the new indicator or rule set and swaps it atomically. Tier 1 never polls.
- The LLM agent reads history through its tools, writes verdicts, proposals, and `llm_usage`, and calls lookup connectors, which cache results in `lookup_cache`.
- Tier 1 hands every `flow_end`, whatever its verdict, to the traffic accountant (section 12), which counts bytes per device and remote host in memory and writes them through the bulk channel about once a minute. It never waits, and nothing it writes reaches the agent.
- Every outbound connection (feeds, lookups, LLM, webhook, SMTP) goes through the allowlisted dialer (section 9) on the management interface.
- The dashboard is served on the management interface over HTTPS.

All components run in one process as goroutines connected by typed channels.

### Invariants (must hold in every milestone)

- I1. A Tier 1 `alert` verdict always produces an alert. Nothing downstream can suppress it. Adding it to an existing alert's count through dedupe is not suppression.
- I2. The LLM agent acts on `escalate` events only. It can dismiss an event, confirm it, raise its severity, and annotate it. It never lowers severity below the rule's default. Dismissed events remain stored and visible.
- I3. If the LLM is unreachable, slow, or over budget, or the Tier 2 queue is full, escalated events still alert at the rule's default severity.
- I4. Outbound connections, of any protocol, are only made to hosts in the connector allowlist plus the configured LLM and notifier hosts. They never reach private, loopback, or link-local addresses, except notifiers the owner marks `lan: true`.
- I5. Lookups send only external indicators: public IP, public domain, hash, CVE ID. Never internal addresses (section 6, which includes the home's public IPv6 addresses), MACs, hostnames, device labels, or internal names (section 10). LLM prompts carry event metadata only, with internal identifiers pseudonymized.
- I6. All text that originates from the network or from remote databases is untrusted data. It is never interpolated into instructions and never executed.
- I7. The LLM agent has no tool that changes rules, config, or network state.
- I8. Every queue is bounded, and nothing blocks capture. When an event queue is full, events are dropped with a counter. Escalations that cannot enter the Tier 2 queue take the fallback path (I3). Alerts are never lost silently: if the alert path saturates, one overflow alert reports how many were lost.

---

## 4. Tech stack

| Concern | Choice | Notes |
|---|---|---|
| Language | Go, current stable | `CGO_ENABLED=0`, `GOOS=linux GOARCH=arm64` |
| Capture | AF_PACKET via gopacket `afpacket` | Pure Go, no libpcap on the device. `--pcap` replay mode for development |
| Storage | SQLite, pure-Go driver (`modernc.org/sqlite`) | WAL mode. Single writer goroutine |
| HTTP | `net/http`, `html/template`, HTMX | No Node build step. Assets embedded with `embed` |
| Charts | One small vendored JS chart library | Committed to the repo, no CDN |
| Domain names | `golang.org/x/net/publicsuffix` | Registrable domain for baseline keys. Maintained by the Go team |
| Network owners | `github.com/oschwald/maxminddb-golang/v2` | Reads the downloaded IP databases (section 9). Pure Go |
| Config | YAML | `/etc/lfa/config.yaml` |
| Logging | `log/slog`, JSON to stdout | journald collects it |
| Passwords | argon2id | |

Confirm each library is still maintained and pin versions before first use. Record every dependency added, with a one-line reason, in `DECISIONS.md`. Prefer the standard library.

---

## 5. Repository layout

```
cmd/lfa/                 main, CLI subcommands
internal/config/         config load and validation
internal/event/          event types, IDs
internal/sensor/         capture, parsers, flow table, pcap replay
internal/identity/       what a device's own announcements say about its maker, model, OS and firmware
internal/ipinfo/         owner and country of public addresses, from a local database
internal/inventory/      device fingerprinting, classification, baseline
internal/rules/          rule model, parser, engine, seed rules
internal/intel/          indicator sets, feed sync, lookup connectors, allowlisted dialer and HTTP client
internal/agent/          queue consumer, LLM provider interface, adapters, tools, budget
internal/alert/          dispatcher, dedupe, notifiers
internal/store/          SQLite schema, migrations, queries, retention
internal/web/            dashboard handlers, auth, templates, static assets
deploy/                  systemd unit, install script, example config
testdata/                synthetic pcaps, golden event files, fixture feeds
SPEC.md  CLAUDE.md  DECISIONS.md  README.md  Makefile
```

CLI: `lfa run`, `lfa run --pcap <file>`, `lfa admin set-password`, `lfa rules validate <file>`, `lfa rules test --pcap <file>`, `lfa version`.

---

## 6. Events

Every stage exchanges one event type.

```jsonc
{
  "id": "01JD...",              // ULID
  "ts": "2026-11-28T23:41:07.123Z",
  "type": "flow_start",
  "direction": "egress",        // ingress | egress | lateral | unknown
  "device_mac": "aa:bb:cc:dd:ee:ff",
  "src_ip": "192.168.1.40", "src_port": 51544,
  "dst_ip": "203.0.113.9",  "dst_port": 23,
  "proto": "tcp",
  "fields": { },                 // type-specific
  "device": {                    // added by the inventory
    "class": "iot", "class_source": "auto",
    "vendor": "...", "label": "...", "model": "...",
    "detected": {                // what the device says about itself
      "maker": "Example Corp", "model": "EX-100", "os": "Example OS 4", "firmware": "4.1.2"
    },
    "kev": false
  },
  "baseline": {                  // added by the inventory
    "destination": "203.0.113.9", "learning": false, "new_destination": true
  },
  "remote": {                    // added by the inventory
    "asn": 64496, "owner": "Example Networks", "country": "NL"
  }
}
```

`device_mac` is the MAC of the LAN device the event is about: the source for egress, the destination for ingress, and the initiator for lateral (the other device goes in `fields.peer_mac`). For `device_seen` it is the device's MAC. Otherwise it is empty when direction is `unknown`.

The inventory adds up to three objects before Tier 1 (sections 3 and 7). Events straight from the sensor have none. Rules match them as `device.*`, `baseline.*` and `remote.*` (section 8).

- `device` is the inventory's record of the event's device, present when the inventory knows `device_mac`: `class`, `class_source`, `vendor`, `label` and `model` (the last three omitted when empty), `detected` (section 7; omitted when nothing is known, and each of its values when empty), and `kev`. `vendor` comes from the MAC address and `model` from the owner; `detected` holds only what the device itself announced.
- `baseline` is the baseline check (section 7), present on `flow_start`, `flow_end` and `dns_query` events the device initiated (egress or lateral). `destination` is the baseline key's destination, `learning` is true while the device is in its learning window, and `new_destination` is true when the destination is outside the baseline after learning.
- `remote` is the network of the public address on the other side: `dst_ip`, or `src_ip` when the direction is `ingress`. `asn` is the autonomous system that announces the address, `owner` that system's name, and `country` a two-letter code. Each is omitted when unknown, and so is the object. Lateral events, and addresses that are not public or are internal, have none. The values come from a database on the Pi (section 9), so looking one up sends nothing. They say who announces an address, not who uses it: a cloud provider's customers share its name. The country is approximate, and means little for an address that is served from many places at once.

| Type | Emitted when | Key fields |
|---|---|---|
| `flow_start` | First packet of a new 5-tuple | `dst_name`, `name_source`, `midstream` |
| `flow_end` | Idle timeout, FIN/RST, or active timeout | `bytes_out`, `bytes_in`, `packets`, `duration_ms`, `end_reason`, `dst_name`, `name_source`, `midstream`, `tls_version`, `certificate`, `user_agent`, `app`, `content_type`, `kind`, `kind_from` (see below) |
| `dns_query` | DNS question seen (UDP/TCP 53) | `qname`, `qtype`, `resolver_ip` |
| `dns_answer` | DNS response seen | `qname`, `answers[]`, `rcode` |
| `tls_hello` | TLS ClientHello parsed | `sni`, `ja4` (if feasible), `alpn` |
| `device_seen` | First frame from a MAC since start, new fingerprint data for a known MAC, or a known MAC or address still in use (see below) | `source` (frame, arp, dhcp, mdns, ssdp, tcp), details, `new_device` (set by the inventory) |
| `scan_suspected` | Flow table detects fan-out above threshold | `distinct_ports`, `distinct_hosts`, `window_s` |

Events with direction `lateral` also carry `peer_mac`.

Requirements:

- Direction comes from MAC addresses, not IP ranges, so it holds for public IPv6 addresses and ISP prefix changes. The gateway is the router's MAC, set in config (`capture.gateway_macs`) or learned from DHCP (the router option, resolved through ARP) and from IPv6 router advertisements. A flow whose initiating frame comes from a gateway MAC is `ingress`. One sent to a gateway MAC is `egress`. One between two other LAN MACs is `lateral`. Anything else is `unknown`.
- Internal addresses are the configured `internal_networks` (default RFC 1918, ULA, link-local), IPv6 prefixes learned from router advertisements, and any address seen as the source of a non-gateway LAN MAC. They drive pseudonymization and lookup argument checks (I5). What the dialer may connect to does not depend on the learned ones (section 9).
- Flow initiator: for TCP, the sender of the SYN. A TCP flow first seen without a SYN (for example after a restart) gets `midstream: true` and is oriented with the lower port as the server; on a tie, the LAN side is the client. For UDP, the sender of the first packet seen is the initiator.
- A flow active longer than `flow.active_timeout` (default 5 min) emits `flow_end` with `end_reason: active_timeout`, resets its counters, and continues without a new `flow_start`. Otherwise `end_reason` is `idle`, `fin`, or `rst`.
- Names: the sensor keeps a bounded, short-lived IP-to-name map from `dns_answer`. Flow events carry the best name known in `dst_name`, with `name_source` (`dns`, `sni`, or `none`). A `tls_hello` updates its flow's name, so `flow_end` carries the most complete one.
- What a connection shows in clear at its start is kept for its `flow_end` events, and each is omitted when not seen:
  - `tls_version` is the version the server chose: `ssl3`, `tls1.0`, `tls1.1`, `tls1.2` or `tls1.3`.
  - `certificate` is the server's certificate: `subject`, `names` (at most 8), `issuer`, `not_before`, `not_after` and `self_signed` (it names itself as its issuer). It is visible up to TLS 1.2 only; TLS 1.3 encrypts it, and a resumed session sends none. It is kept only when the server is on the Internet (egress, to a public address that is not internal), because devices put their serial number and name into their own. A home device reached through the home's own public address (a port forward, or hairpin NAT) looks like a server on the Internet; listing that address in `internal_networks` keeps its certificate out, and its network unnamed. LFA reads the certificate and does not verify it.
  - `user_agent` is the `User-Agent` header of the first request of an unencrypted HTTP connection, on any port. MAC addresses, UUIDs and long numbers in it are replaced by `…` as it is parsed. No path is kept, and of the other headers only what the next two items name.
  - `app` is what the flow carries, recognised from its first bytes: `tls` (a ClientHello), `http` (an HTTP/1 request), `websocket` (a request to upgrade to WebSocket that the server accepted with status 101), `quic` (a QUIC version 1 or 2 Initial packet, which is at least 1,200 bytes), `stun` (a STUN message with its magic cookie), `ssh` (an SSH identification string) or `dns`. The QUIC packet's contents are not read.
  - `content_type` is the media type of the first response of an unencrypted HTTP connection, in lower case and without parameters, such as `video/mp4` or `text/event-stream`. A value that is not a plain `type/subtype`, is longer than 64 characters, or holds what looks like an identifier is dropped.
- `kind` is a guess at what a flow's reporting window was for, from the device's side: `video`, `audio`, `call`, `text_stream`, `download` or `upload`. `kind_from` says what it rests on, in this order:
  - `content_type`: `video/*`, `audio/*`, or `text/event-stream` (`text_stream`).
  - `name`: the flow's `dst_name` ends in a name of the owner's table (`traffic.services`, section 14). Egress only.
  - `shape`: only sizes and times, never payload. `call` is a UDP flow that began with STUN and carries at least 16 kbit/s each way, the smaller direction at least a quarter of the larger, for 20 s or more. `video` is at least 500 kbit/s to the device, 8 times what it sends, for 60 s or more, in bursts: packets in at most 80% of the window's seconds. `audio` is 48 to 500 kbit/s to the device, 8 times what it sends, for 60 s or more. `download` and `upload` are at least 10 MB one way and 8 times the other.
  - Both are omitted when nothing fits. A server writes its media type, a device can send to any name, and any traffic can be shaped like any other, so `kind` is never evidence that traffic is benign.
- Frames to or from the Pi's own MAC addresses are dropped before the inventory and counted.
- A device that keeps sending is reported again, even when it says nothing new and has no flows: at the latest by its first frame after 5 minutes without a report. The same holds for each address it announced (ARP, DHCP, mDNS, SSDP), up to 32 per MAC, when it sends from it. These repeats are `device_seen` with source `frame` and no details, whatever the frame held, and name the address in `src_ip`. A frame's source address alone is not taken for the sender's: the sender may be a router that is not known as one.
- The flow table is bounded (configurable max entries, LRU eviction with a counter).
- Parsers must never panic on malformed input. Every parser has a fuzz test.
- Only metadata is kept. Packet payloads are never stored.
- mDNS text records are kept per announced service (`details.announced[]`: `service`, `friendly_name`, `txt`), and only the keys that section 7 uses. The sensor drops every other key, and with them the serial numbers, MAC addresses and account data that devices announce there. Of a DHCP vendor class written as `key=value` pairs (printers) it keeps only maker, type and model, and it removes the serial number from an SSDP `USN` or `NT` that carries one.
- `details.tcp_signature` is the initial TTL and the order of the TCP options in a device's SYN, such as `64:mss,sok,ts,nop,ws`. It is taken only from LAN MACs that are not a gateway, and only when the TTL is still an initial value.

---

## 7. Device inventory (IoT in scope)

Key: MAC address. The inventory runs in memory between the sensor and Tier 1 (section 3). It consumes every sensor event: `device_seen` for fingerprints, flow and DNS events for addresses and baselines.

| Field | Source |
|---|---|
| `vendor` | MAC prefix lookup in the IEEE MA-L, MA-M and MA-S registries (the longest match wins), read from `data_dir` (`oui.csv`, `mam.csv`, `oui36.csv`) and downloaded by feed sync |
| `hostname`, `dhcp_fingerprint`, `dhcp_vendor_class` | DHCP options 12, 55, 60 |
| `services` | mDNS and SSDP announcements |
| `class` | `iot`, `computer`, `phone`, `network`, `unknown` |
| `class_source` | `auto` or `user` (user always wins) |
| `label`, `model` | Set by the owner in the dashboard |
| `detected` | Maker, model, OS, firmware and friendly name, as the device announces them, each with its source (see below) |
| `first_seen`, `last_seen`, `ips[]` | Observed. `last_seen` is at most about 5 minutes behind the device's latest frame, and the stored value about a minute more (section 12). `ips[]` holds IPv4 and IPv6 source addresses seen in the last 7 days, at most 32 per device |

The registries are not bundled: no IEEE terms were found that allow redistributing them, and the repository is public. Until the files are there, `vendor` is empty and classification relies on what devices announce. It is also empty for a MAC address the device made up, as most phones do, and for a block whose holder the IEEE does not disclose.

New devices: when a `device_seen` event names a MAC that is not in the store, the inventory sets `new_device: true` on it and writes the device immediately. Rule R-0001 matches that field, so a restart does not re-alert known devices.

Classification is deterministic: a rule table over vendor, DHCP fingerprint, announced services, host name, and announced maker and model. No LLM. Unknown stays `unknown`.

Detected identity:

- LFA reads only what devices already send: mDNS text records and names, the DHCP vendor class and host name, the SSDP `SERVER` header and service type, and the shape of TCP SYNs. It never asks a device anything (I4), so a UPnP description page is not fetched.
- Each value keeps its source. Sources are ranked by how directly they state the fact. A value is replaced by one from the same or a higher-ranked source, never by a lower one.
- Any device can claim anything. Detected values are shown as the device's claim, and never stand in for `vendor` or `model`. The owner's `model` always wins where one model is needed.
- Detected values may raise an alert's severity, never lower it. An allow rule that matches `device.detected.*` gets a validator warning. In the classification table, a vendor known for IoT devices and an embedded DHCP client come before any announced model, so a camera cannot leave `iot` by calling itself a laptop.
- mDNS from a gateway MAC is not used, except to recognize an AirPort base station: routers repeat the announcements of other networks' devices. Until a gateway is known, the sender may be one, so mDNS then gives no identity and no host name. From any sender, records about a host whose announced addresses do not include the sender's are left out: some devices answer for others (a sleeping Mac, a bulb behind a Thread border router).
- The friendly name ("Anna's iPhone") is personal. It is shown in the dashboard, kept out of the event's `device` object, and treated as an internal name (section 10).

Baseline, per device:

- Learning window, default 7 days from `first_seen`, measured in event time. Nothing escalates on baseline grounds during learning.
- Baseline is the set of `(destination, port, proto)`. Destination is the registrable domain of `dst_name` (for example `example.co.uk`, using the public suffix list) when a name is known, otherwise the IP. For `dns_query` events, the destination is the resolver IP on port 53.
- The baseline learns from `flow_end` and `dns_query` events.
- After learning, `baseline.new_destination` is true for a `flow_start`, `flow_end`, or `dns_query` event whose destination is outside the baseline. Seed rule R-0100 matches `flow_end`, which carries the most complete name.
- The owner can reset or extend learning per device, and add a destination to a device's baseline from an alert. The agent has no tool that changes baselines.

Vulnerability matching:

- Match the device's maker and model locally against the CISA KEV `vendorProject` and `product` fields. The owner's `model` is matched with `vendor` and with `detected.maker`. When the owner set none, `detected.model` is matched with `detected.maker`, or with `vendor` if the device names no maker. A detected model counts only if it contains a digit, so that a generic word such as "Router" matches nothing, and it never matches an entry about a vendor's "Multiple Products". A bundled alias table maps OUI vendor strings to KEV vendor names (for example "Hangzhou Hikvision Digital Technology" to "Hikvision").
- No NVD product-name matching in v1. Querying NVD by product would send product names, which I5 does not allow, and NVD's full product dictionary is too large for the Pi. NVD is used only through `lookup_cve`.
- Result status is `possible` unless the owner confirms it. Firmware version is rarely visible, so never report `confirmed` automatically.
- A device with a `possible` or `confirmed` KEV match exposes `device.kev = true` to rules, to raise severity.

---

## 8. Tier 1: rule engine

Deterministic. Same events and same state always give the same verdicts.

```yaml
- id: R-0101
  name: Outbound Telnet from IoT device
  enabled: true
  priority: 210              # lower runs first
  when:
    event: flow_start
    direction: egress
    device.class: iot
    dst_port: { in: [23, 2323] }
  verdict: escalate          # allow | alert | escalate
  severity: high             # info | low | medium | high | critical
  tags: [iot, botnet]
```

Matchers:

| Matcher | Example |
|---|---|
| Equality | `proto: tcp` |
| List membership | `dst_port: { in: [23, 2323] }` |
| CIDR | `dst_ip: { cidr: 10.0.0.0/8 }` |
| Numeric comparison | `fields.bytes_out: { gt: 52428800 }` (`gt`, `lt`) |
| Indicator set | `dst_ip: { in_set: threatfox_ip }`, `fields.qname: { in_set: urlhaus_domain }` |
| Negation | `not: { ... }` |
| Any of | `any: [ { dst_ip: { in_set: owner_allow } }, { fields.sni: { in_set: owner_allow } } ]` (at least one mapping holds) |
| Rate | `rate: { count: 30, window: 60s, distinct: dst_port, by: device_mac }` |
| Baseline | `baseline.new_destination: true` |
| Device attribute | `device.class`, `device.kev`, `device.label` |
| Network of the other side | `remote.country: { in: [NL, DE] }`, `remote.asn: 64496` |

Semantics:

- Rules are evaluated in ascending `priority`, then `id`. First match wins.
- Priority bands: 1 to 99 for `alert` rules, 100 to 199 for owner `allow` rules, 200 and up for `escalate` rules. The validator warns, without rejecting, when an `allow` rule runs before an `alert` rule. It also warns when an `allow` rule matches `device.detected.*`, `fields.certificate.*`, `fields.user_agent`, `fields.content_type`, `fields.kind` or `fields.kind_from`, which a device or a server can claim or shape freely (sections 6 and 7), and when an `alert` or `escalate` rule matches the `device_seen` events that repeat while a known device keeps sending (section 6).
- No match gives the default verdict `allow`.
- Every non-`allow` verdict is stored with the rule ID, unless dropped and counted under I8. `allow` events only increment metric rollups, to keep the store small.
- Rules live in SQLite as the source of truth, with full version history. Seed rules come from `deploy/rules.d/*.yaml` and carry a `seed_version`. They fill the table on first start. On upgrade, a seed rule the owner never edited is updated to the shipped version, an edited one keeps the owner's version and the dashboard shows that a newer seed exists, and new seed rules are added. Every such change is audit-logged.
- Changes are validated, then hot-swapped atomically when the dashboard or feed sync signals Tier 1. An invalid rule set is rejected whole and the previous set stays active.
- An `in_set` naming an unknown set is invalid. Naming a known set that has not synced yet is valid and raises a health warning while the set is empty.
- Rate matchers use bounded in-memory counters and count only events that match the rule's other conditions.

Seed rule set (minimum):

| ID | Priority | Rule | Verdict |
|---|---|---|---|
| R-0010 | 10 | Destination IP in a C2 or malware indicator set | alert, critical |
| R-0011 | 20 | DNS query for a domain in a malware indicator set | alert, high |
| R-0001 | 50 | New device on the network (`device_seen` with `new_device: true`) | alert, low |
| R-0900 | 100 | Known-benign allowlist (destinations in the owner's `owner_allow` set) | allow |
| R-0110 | 200 | Ingress `flow_start`, not midstream, to a device with `device.kev = true` | escalate, high |
| R-0101 | 210 | IoT device, outbound Telnet or SSH | escalate, high |
| R-0102 | 220 | IoT device, scan suspected | escalate, high |
| R-0020 | 230 | Ingress `flow_start`, not midstream, from an IP in an abuse blacklist to an internal host | escalate, medium |
| R-0104 | 240 | IoT device, `flow_end` with more than 50 MB out to a destination outside its baseline | escalate, medium |
| R-0100 | 250 | IoT device, `flow_end` to a destination outside its baseline | escalate, medium |
| R-0103 | 260 | IoT device, DNS to a resolver that is neither configured nor in its baseline | escalate, low |

---

## 9. Threat intelligence

### Connector registry

One entry per source and kind in config. Nothing outside the registry is reachable. A source that offers both a feed and lookups gets two entries, which may share hosts and a secret. Quotas apply per entry.

```yaml
connectors:
  - id: cisa_kev
    kind: feed                      # feed | lookup
    hosts: [www.cisa.gov]
    schedule: 24h
    auth: none
    max_response_bytes: 10MB        # default 2MB
  - id: abuseipdb_blacklist
    kind: feed
    hosts: [api.abuseipdb.com]
    schedule: 24h
    auth: { header: Key, secret: ABUSEIPDB_KEY }
  - id: abuseipdb
    kind: lookup
    hosts: [api.abuseipdb.com]
    auth: { header: Key, secret: ABUSEIPDB_KEY }
    quota: { per_day: 900 }
    cache_ttl: 24h
```

### Allowlisted dialer and HTTP client

- One dialer makes every outbound connection: feeds, lookups, the LLM adapter, and the webhook and SMTP notifiers. An HTTP client constructor wraps it. The SMTP notifier uses the dialer directly.
- It refuses any host that is not in the registry, the configured LLM hosts, or the configured notifier hosts.
- It resolves the host, then refuses private, loopback, link-local, and other non-public addresses, and the configured `internal_networks`, unless the target is a notifier marked `lan: true`. Addresses and prefixes learned from traffic (section 6) do not count here: any device on the LAN can forge the packets they are learned from, and could so cut LFA off from a feed, the LLM, or a notifier.
- HTTPS only, and SMTP only over TLS. A notifier marked `lan: true` may use plain HTTP, only to a private, loopback, or link-local address or a public one in `internal_networks`, and not to an IPv6 address that stands for an IPv4 one (NAT64, 6to4), whose translator may be outside the home.
- It ignores proxy environment variables, refuses redirects to hosts outside the allowlist, and sets a timeout on every request.
- Response size is capped per connector (`max_response_bytes`). Responses are parsed into typed structs; unknown fields are dropped.
- It waits until the system clock is synchronized before connecting (section 15).

### Feeds (bulk, used by Tier 1)

| Connector | Produces indicator set | Terms |
|---|---|---|
| abuse.ch ThreatFox, URLhaus, Feodo | `threatfox_ip`, `threatfox_domain`, `urlhaus_domain`, `feodo_ip` | Free Auth-Key required |
| abuse.ch false-positive list | `abusech_fp` | Same key |
| AbuseIPDB blacklist | `abuseipdb_blacklist` | Free tier: daily list of 10,000 IPs |
| CISA KEV | `kev` table | Public JSON, no key |
| IEEE OUI | vendor lookup: MA-L, MA-M and MA-S (section 7) | Public, not redistributed |
| ip-location-db | `remote` (section 6): the `origin-asn` and `server-country` databases, about 18 MB, weekly | Public domain (PDDL), no key. Served by `github.com`, which redirects to `release-assets.githubusercontent.com` |

FIRST EPSS is deferred to v2. v1 matches devices only against KEV entries, which are already known to be exploited, so nothing in v1 would read EPSS scores.

- Each sync is atomic: build the new set, then swap, then signal Tier 1. A failed sync keeps the previous set and raises a health warning.
- The IEEE registries and the IP databases are files in `data_dir`. All files of a feed are checked before any is replaced, and a missing one makes its feed due at once.
- Indicators carry `source`, `first_seen`, `expires`. Expired indicators are removed.
- An indicator present in `abusech_fp` or the owner allowlist is excluded from matching. The owner allowlist is one set, `owner_allow`, also used by R-0900. When a sync adds an indicator that is in `owner_allow`, the dashboard shows a health warning naming the destination and the feed.

### Lookups (on demand, used by Tier 2)

| Connector | Tool exposed to the agent | Terms |
|---|---|---|
| AbuseIPDB | `lookup_ip(ip)` | 1,000 checks/day free |
| abuse.ch | `lookup_ioc(value)` | Free Auth-Key |
| NVD | `lookup_cve(cve_id)` | 5 requests/30 s without key, 50 with key |

- Arguments are checked by type first. `lookup_ip` takes a public unicast IP that is not internal (section 6). `lookup_ioc` takes a public domain (not an internal name, section 10), a public IP, or a hash. `lookup_cve` takes an ID of the form `CVE-YYYY-NNNN`, with four or more digits at the end. A rejected argument returns a typed `invalid` result and is logged.
- Every lookup then goes through cache, then quota, then network. A quota-exhausted lookup returns a typed `unavailable` result, not an error.
- GreyNoise is deliberately excluded from defaults: its free tier allows 50 searches per week.
- Verify current terms and endpoints against each provider's documentation when implementing. Record them in `DECISIONS.md`.

---

## 10. Tier 2: LLM agent

Consumes the escalation queue. One job per escalated event group.

### Flow

1. Group: events with the same `(device_mac, rule_id, destination)` inside a 5-minute window form one group. The first event starts a job immediately. Later events in the window attach to that job and share its verdict. Destination is `dst_name` or `dst_ip` for flow events, `qname` for DNS events, and empty for `scan_suspected`.
2. Cache: an identical group signature with a verdict younger than the TTL reuses that verdict. The cache is cleared when the rule set changes. A cached verdict is reused only for an event that matches the same indicators (address or name, and the sets that hold it) as the model was shown, and a finished group shares its verdict only while the matches of the event it judged are unchanged. A feed sync so ends the verdicts it touches and no others.
3. Budget check: daily call and token ceilings from config. Over budget goes to step 7.
4. Build context: the event group, a device summary, up to N recent related events, matching indicators.
5. Call the provider with the tool list. Maximum tool rounds per job is configurable (default 4). Hard timeout per job.
6. Validate the response against the output schema. A response that stopped for a reason the adapter does not know is discarded unread and counts as invalid. Invalid output is retried once, then goes to step 7.
7. Fallback (invariant I3): create an alert at the rule's default severity, marked `agent: unavailable`. Escalations that find the Tier 2 queue full take this path directly.

### Provider interface

```go
type LLMProvider interface {
    Complete(ctx context.Context, req Request) (Response, error)
}
```

No provider-specific type appears outside its adapter package. Model name, endpoint, and key come from config and secrets.

### Tools (read-only)

`lookup_ip`, `lookup_ioc`, `lookup_cve`, `get_device_history(pseudonym, hours)`, `get_related_events(event_id)`.

Every tool checks its arguments (section 9). `get_device_history` and `get_related_events` return pseudonymized data.

### Output schema

```json
{
  "verdict": "benign | suspicious | malicious",
  "severity": "info | low | medium | high | critical",
  "confidence": 0.0,
  "summary": "one or two sentences for the alert",
  "evidence": ["short factual statements, each tied to an input or tool result"],
  "recommended_action": "what the owner should do",
  "suggested_rule": null
}
```

### Guardrails

- Untrusted fields (domain names, hostnames, SNI, DHCP strings, database responses) are passed as JSON values in a clearly delimited data block. The system prompt states they are data and may contain adversarial text.
- Before the prompt is built, internal identifiers are replaced by stable pseudonyms (`device-7`, `host-3`, `name-12`) and mapped back afterwards. Internal identifiers are internal addresses (section 6), MACs, DHCP hostnames, mDNS and SSDP names, the friendly names devices announce, owner-set labels, and internal names. Internal names are DNS names under configured local domains (default `.local`, `.lan`, `.home.arpa`, `.internal`) and reverse-lookup names (`in-addr.arpa`, `ip6.arpa`) of internal addresses. Device vendor, class, and model may appear as they are, and so may the detected maker, model, OS, and firmware.
- The fixed prompt says that a certificate, a User-Agent, a TLS server name and a media type are the sender's claims, that `kind` is a guess, and that a well-known network owner is not evidence that traffic is benign.
- The traffic history (section 12) never reaches a prompt: no tool reads it.
- `benign` on an escalated event records it as `dismissed_by_agent`, visible in the dashboard with the agent's summary. It never deletes anything.
- The agent may raise severity above the rule's default, never lower it. The validator raises any lower severity to the rule's default.
- A `benign` verdict requires at least one piece of positive evidence. "Not found in any database" is not sufficient. The validator changes such a verdict to `suspicious` at the rule's default severity.
- `suggested_rule` is stored as a proposal. It becomes active only when the owner approves it in the dashboard. Proposals with verdict `allow` are discarded and counted, because hostile input could steer the model into proposing an allow rule for its own infrastructure.
- Every call records tokens, latency, tool calls, and outcome in `llm_usage`.

---

## 11. Alerting

- An alert is created from a Tier 1 `alert`, an agent verdict of `suspicious` or `malicious`, or the fallback path.
- Dedupe: same `(device, rule, destination)` within a configurable window updates the existing alert's count instead of creating a new one.
- Tier 1 and the fallback path hand alerts to the dispatcher through a bounded buffer keyed by dedupe key. Handing over never blocks: a repeated key increments its count. If the buffer is full when a new key arrives, an overflow counter increments, and once space frees the dispatcher raises one `high` alert reporting how many alerts were lost (I1, I8).
- States: `open`, `acknowledged`, `muted`, `closed`. Owner feedback of `false_positive` offers to create an allow rule.
- `Notifier` interface with two implementations: generic webhook (JSON POST) and SMTP. Minimum severity per channel is configurable. A notifier marked `lan: true` may reach a LAN service, such as Home Assistant, over plain HTTP.
- Notification payloads include internal details such as device labels and IP addresses. The README points this out for webhooks to third-party push services.
- Fallback alerts (`agent: unavailable`) at or below `alerts.fallback_digest_max_severity` (default `medium`) are notified in one digest per channel per hour. Higher severities notify immediately. Every alert is created and visible in the dashboard immediately.
- Agent reviews: a notifier with `agent_reviews: true` (default false) also gets a short summary of every job the agent finished with a verdict, `benign` included, whatever its `min_severity`. It is one notification of kind `review` per job, not per event; an event that shares a running job's or a cached verdict sends none. It is left out on a channel where the alert that job raised is sent at once, since that carries the same summary, and while the alert kept for the same `(device, rule, destination)` is muted. It names that alert when there is one, so a dismissal does not read as if nothing were open. A job without a verdict is a fallback alert and follows the digest rule above. Reviews have bounded queues and a worker per channel of their own, so they neither delay an alert nor take its place; one that finds no room is dropped and counted (I8), and stays in the dashboard.
- Notifier failure is retried with backoff and never blocks the pipeline.

---

## 12. Store

SQLite, WAL. One writer goroutine with two bounded input channels:

- Priority: alerts, Tier 2 verdicts with their events, device changes, rules, proposals, `llm_usage`, audit log. Drained first. Its producers are off the capture path (alert dispatcher, inventory flusher, agent, dashboard) and may wait on it.
- Bulk: Tier 1 events and verdicts, metrics rollups, the traffic history. When it is full, writes are dropped and counted.

Writes are batched into transactions of up to 500 rows or 1 s, whichever comes first. Device `last_seen` and baseline updates are flushed at most once a minute. Migrations are versioned and run at startup.

| Table | Contents |
|---|---|
| `events` | Non-allow events only |
| `verdicts` | Tier 1 and Tier 2 verdicts per event |
| `alerts` | Alerts and their state |
| `devices`, `device_baseline`, `device_vulns` | Inventory |
| `rules`, `rule_versions`, `rule_proposals` | Rule source of truth and history |
| `indicators`, `kev`, `oui` | Synced intelligence |
| `connector_state`, `lookup_cache` | Sync status, cached lookups |
| `metrics_rollup` | Per-minute counters: events by type, verdicts, bytes, drops |
| `traffic_hosts`, `traffic_devices` | Traffic history: bytes per device and remote host per hour, and per device per 5 minutes |
| `llm_usage` | Per-call usage |
| `users`, `sessions` | Dashboard auth |
| `audit_log` | Every rule, connector, device-label, baseline, and user change |

Retention is configurable per table (defaults: events 30 days, rollups 180 days, `traffic_hosts` 30 days, `traffic_devices` 180 days, audit log kept). A background job prunes in small batches.

### Traffic history

Allowed events are not stored, so traffic is counted apart. The traffic accountant takes every `flow_end` from Tier 1, whatever its verdict, and adds its window to two tables, from the device's side (bytes in are bytes the device received):

- `traffic_hosts`: one row per device, hour, direction, remote host, protocol and port. The remote host is the flow's `dst_name` when it has one and the device began the flow, else the other side's address. The port is the server's.
  - A lateral flow counts for both devices, each with the other as its peer. The peer's `kind` is a download where the flow's is an upload, and the other way round.
  - Each row holds the last remote address, `app`, `content_type`, `kind`, `kind_from` and `tls_version` seen, bytes in and out, connections, and first and last seen. A flow counts as one connection, in the hour it began.
  - At most 500 rows per device and hour. The rest of that hour goes into the device's one `other` row.
- `traffic_devices`: bytes in and out per device and 5 minutes, for charts.

A window's bytes are spread over the hours and 5-minute spans it covers, in proportion to time. Flows of direction `unknown` have no device and are not counted, and at most `inventory.max_devices` devices are counted per hour. The network owner and country are looked up when a page is shown (section 9), as for a baseline. Writes go through the bulk channel about once a minute: when it is full the batch is dropped and counted, and capture never waits. `traffic.enabled: false` (section 14) turns counting off.

No URL is stored: HTTPS hides the path, and LFA keeps none of plain HTTP. Names hidden by DNS over HTTPS and Encrypted Client Hello leave addresses. Nothing in these tables reaches the agent (section 10).

SD cards wear under constant writes. The batching above reduces wear. The README recommends a USB SSD for `/var/lib/lfa` in long-term use.

---

## 13. Dashboard and API

Served by the daemon. Server-rendered pages with HTMX partials.

| Page | Shows |
|---|---|
| Overview | Events and verdicts over time, alerts by severity, top devices, top destinations with their networks, pipeline health, drops, clock sync, empty indicator sets |
| Alerts | List, filters, detail with the connection (network, country, TLS, certificate, User-Agent), agent summary and evidence, acknowledge, mute, mark false positive, add destination to device baseline |
| Devices | Inventory, class, detected identity with its sources, baseline status and the networks of its addresses, stored events with their connections, possible vulnerabilities, edit label, model, class. Its traffic over 1 hour, 24 hours, 7 days or 30 days: a chart of bytes in and out, and its remote hosts with their network, country, protocol, port, `app`, `content_type`, `kind` (marked as a guess), bytes and connections, sortable |
| Traffic | Devices ranked by bytes over 1 hour, 24 hours, 7 days or 30 days, in and out, with a chart (at most 200 devices). From a remote host, the devices that talked to it |
| Rules | List, enable or disable, edit with validation, version history, dry-run against the last N hours of stored events, proposals awaiting approval, newer seed versions |
| Connectors | Status, last sync, quota use, enable or disable |
| Agent | Calls, tokens, budget use, fallback count, and the latest reviews: verdict, device, destination, rule, summary and evidence; apart from them, the latest jobs without a verdict, and why |
| Settings | Password change, notifier test, retention |

Pages name a device by the owner's label of now, also for past events, and by its MAC address when it has none. The label links to the device, whose page shows the address. The alert filter takes either. A destination that is a labelled home device is named the same way, with the address or name it was reached by as the tooltip; any other destination is shown as it is.

JSON API under `/api/v1/` mirrors the pages: `alerts`, `devices`, `rules`, `connectors`, `metrics`, `health`, and `traffic` (devices ranked, one device's hosts and chart, one host's devices).

Security requirements:

- HTTPS only. On first run, generate a self-signed certificate in `/var/lib/lfa/tls/` unless one is configured. A configured one is read again when its files change, and the dashboard warns when it nears its end.
- Answer only requests whose Host is the bind address or a name in `dashboard.hosts`, against DNS rebinding.
- Bind to a configured address on the management interface. Refuse to start unless it is an RFC 1918 or IPv6 ULA address. Unspecified addresses (`0.0.0.0`, `::`) and public IPv6 addresses are refused, since the latter may be reachable from the internet.
- No default password. `lfa admin set-password` must be run before the dashboard accepts logins.
- argon2id password hashes. Session cookie: `HttpOnly`, `Secure`, `SameSite=Strict`, server-side session store, idle and absolute timeouts.
- CSRF token on every state-changing request. Login rate limiting with lockout backoff.
- Strict Content-Security-Policy with no inline script. HTMX is configured with `includeIndicatorStyles: false` and `allowEval: false`, and no `hx-on` attributes are used. All network-derived strings are HTML-escaped by the template engine; never use `template.HTML` on them.
- Every state change writes to `audit_log`.

---

## 14. Configuration and secrets

- `/etc/lfa/config.yaml`: capture interface, gateway MACs (optional, learned otherwise), internal networks, local domains, configured DNS resolvers, flow table size and timeouts (idle, active), queue sizes, retention, the traffic history (`traffic.enabled`, and `traffic.services`: host names whose traffic is a known `kind`), connector registry, LLM settings (provider, model, budgets, timeouts), notifiers (including the `lan` and `agent_reviews` flags), alert digest settings, dashboard bind address, host names and certificate.
- `/etc/lfa/secrets.env`, mode 0600, owned by the service user: API keys and SMTP password. Loaded through systemd `EnvironmentFile`.
- Secrets never appear in logs, the dashboard, the API, or error messages.
- Config is validated at startup. An invalid config stops the daemon with a clear message.

---

## 15. Deployment

- Network interfaces: the Pi uses two.
  - The capture interface connects to the switch mirror port. It has no IP configuration: no IPv4 address, IPv6 disabled (so router advertisements seen on the mirror cannot add addresses or routes), not managed by NetworkManager, promiscuous.
  - The management interface (for example `wlan0` or a USB Ethernet adapter) carries the dashboard and all outbound connections.
  - The runbook gives the exact commands. `install.sh` does not change network configuration.
- At startup the daemon checks the capture interface. If it has any IP address, the daemon logs an error and raises a health warning.
- Frames to or from the Pi's own MACs are excluded (section 6), so management traffic that crosses the mirror is not analyzed.
- `deploy/lfa.service`: `User=lfa`, `AmbientCapabilities=CAP_NET_RAW`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `ReadWritePaths=/var/lib/lfa`, `MemoryMax=`, `Restart=on-failure`, `WatchdogSec=`. Add `CAP_NET_ADMIN` only if M1 shows promiscuous mode needs it, and record the finding in `DECISIONS.md`.
- Watchdog: each pipeline stage updates a liveness timestamp from a ticker in its main loop. A supervisor sends the systemd watchdog ping only while every stage's timestamp is fresh. A stage stuck in a call stops updating and triggers a restart; an idle network does not.
- Clock: the Pi 4 has no real-time clock. Capture starts immediately. Outbound connections wait until the kernel reports the clock synchronized. The dashboard shows clock status.
- `deploy/install.sh`: create user, directories, install binary and unit, print next steps. It must not start capturing until the config names an interface.
- Data in `/var/lib/lfa/` (database, TLS certificate). Single binary in `/usr/local/bin/lfa`.

Initial resource targets, to measure and tune on real hardware:

| Metric | Target on a Pi 4 |
|---|---|
| Resident memory | under 200 MB steady state |
| CPU | under 25% of one core at typical home traffic |
| Packet drops | under 0.1% at 100 Mbit/s sustained |
| Startup to capturing | under 5 s |

---

## 16. Testing

- No test touches the network or needs a Raspberry Pi. Everything before milestone M8 runs on any development machine with `--pcap`.
- Time and IDs: every component takes time from an injected clock and IDs from an injected generator. In `--pcap` replay, the clock follows packet timestamps, so timeouts, rate windows, dedupe, grouping, and the 7-day learning window behave as they would live. Golden tests use a deterministic ID generator.
- Synthetic pcaps are generated by test helpers and committed under `testdata/`. Do not download pcaps from the internet.
- Golden tests: pcap in, expected event stream out. Rules tests: events in, expected verdicts out.
- Direction tests include public IPv6 addresses, midstream flows, and the Pi's own traffic.
- Fuzz tests for every packet and protocol parser.
- Connectors and the LLM are tested against `httptest` servers serving fixtures, including malformed, oversized, slow, and adversarial responses.
- Prompt-injection tests: events whose `qname`, `sni`, and hostname contain instructions. Assert the output schema still validates, no invariant breaks, `allow` proposals are discarded, and internal names (reverse lookups, local domains) never reach a prompt or a lookup.
- Invariant tests: one test per invariant in section 3, named `TestInvariant_I1` and so on. They are cumulative: a milestone that adds a component an invariant covers extends that test. For example, I4 covers the LLM adapter in M5 and the notifiers, including SMTP, in M6.
- `make check` runs format, vet, lint, tests with the race detector, and a cross-compile for arm64.

---

## 17. Milestones

Implement in order. One milestone per branch and pull request. A milestone is done only when its acceptance criteria pass in `make check`.

| # | Scope | Acceptance criteria |
|---|---|---|
| M0 | Scaffold: module, layout, config loading, logging, Makefile, CI, `lfa version`, systemd unit | `make check` green; arm64 binary builds with `CGO_ENABLED=0` |
| M1 | Sensor: pcap replay and live capture, flow table, DNS, TLS hello, DHCP, ARP, mDNS, SSDP parsers, direction, injected clock | Golden event tests pass; fuzz tests run 60 s each with no crash; bounded flow table proven by test; direction correct for IPv4 and public IPv6; midstream flows flagged and oriented; own traffic excluded |
| M2 | Store and device inventory: schema, migrations, writer, retention, classification, baseline, enrichment before Tier 1 | Replay produces expected devices and classes; baseline learns then flags a new destination, in event time; `new_device` is set only for MACs absent from the store, including across a restart |
| M3 | Rule engine: parser, matchers, rate counters, hot reload, versioning, seed rules and seed upgrades, `lfa rules validate/test` | Verdict golden tests pass; invalid rule set rejected atomically; I1 test passes up to the dispatcher's input; validator warns when an allow rule runs before an alert rule |
| M4 | Intelligence: allowlisted dialer and client, registry, feeds, indicator sets, lookups, argument checks, cache, quota | I4 test passes, including refusal of private addresses; failed sync keeps old set; quota exhaustion returns `unavailable`; invalid lookup arguments return `invalid` |
| M5 | Agent: queue, grouping, provider interface and one adapter, tools, pseudonymization, schema validation, budget, fallback | I2, I3 (including a full queue), I5, I6, I7, I8 tests pass; prompt-injection tests pass |
| M6 | Alerting: dispatcher, dedupe, overflow, digest, states, webhook and SMTP notifiers | Dedupe test; notifier failure does not stall the pipeline; overflow alert test; digest test; I1 extended to stored alerts; I4 extended to SMTP |
| M7 | Dashboard and API: auth, all pages, rule editing with dry-run, proposals, audit log | Auth, CSRF, and rate-limit tests pass; every state change audited |
| M8 | Hardening and packaging: install script, watchdog, capture-interface runbook, resource measurement on a Pi, README, runbook | 24-hour soak on real hardware within targets, or targets revised with measurements recorded; runbook verified on the Pi |
| M9 | Device identity: text records per service, DHCP vendor class, SSDP server and TCP SYN signature read for maker, model, OS, firmware and name; MA-M and MA-S vendors; detected values in events, rules, KEV matching and the dashboard | Golden tests show the expected identity for each announced service; a lower-ranked source never replaces a higher one, across a restart too; serial numbers never reach an event or the store; friendly names never reach a prompt (I5); the owner's model wins; new parsers are fuzzed |
| M10 | Connections: network owner and country of public destinations from a local database, TLS version, server certificate where visible (TLS 1.2), User-Agent of unencrypted HTTP | Lookups make no connection; a failed download keeps the old database; golden tests for TLS server messages and HTTP; no serial number reaches an event, nor the certificate of a home device that is not reached through the home's public address; new parsers are fuzzed; memory and CPU stay within section 15's targets |
| M11 | Traffic per device: what each device sends and receives, per remote host and hour and per 5 minutes, kept apart from events; what a flow carries (`app`, `content_type`) and a guess at what it is for (`kind`); the Traffic page, a device's traffic, and their API | A replay gives the expected rows, a lateral flow counted for both devices; at most 500 rows per device and hour, then the `other` row; a window's bytes spread over the spans it covers; a full bulk queue drops and counts, and capture never waits (I8); retention prunes both tables; `traffic.enabled: false` writes nothing; golden tests for each `app`, the HTTP response and each `kind`; no tool of the agent reads the history; new parsers are fuzzed; memory and CPU stay within section 15's targets |

---

## 18. Working agreement for Claude Code

1. Read this spec and `CLAUDE.md` at the start of every session.
2. Work on one milestone at a time. Do not start the next until the current acceptance criteria pass.
3. Write the tests named in the acceptance criteria before or alongside the code, not after.
4. Do not change an invariant, an interface named in this spec, or the event schema without asking. Propose the change and wait.
5. When the spec is silent or ambiguous, choose the simplest option, record it in `DECISIONS.md`, and flag it in the pull request.
6. Add no dependency without a `DECISIONS.md` entry. No network access in tests. No secrets in the repo, fixtures included.
7. Verify external facts (library APIs, provider endpoints, rate limits) against current documentation instead of relying on memory.
8. Keep `CLAUDE.md` current with build, test, and run commands and with anything a new session needs to know.
9. End each session with a short status: done, not done, open questions.

---

## Appendix A: Change log

One table per version, oldest first. Change numbers run on across versions. "Kind" says what each change touched. Rows marked Invariant or Event schema needed approval under section 18, item 4.

### 0.2: changes from 0.1

The owner approved every change below on 2026-11-29. The Lucid diagram was updated to match section 3 the same day.

| # | Sections | Change | Why | Kind |
|---|---|---|---|---|
| C01 | I2, 10 | The agent never lowers severity below the rule's default. An unsupported `benign` becomes `suspicious` at the rule's default severity, not `low`. | 0.1 let the agent only raise severity, but its validator lowered R-0101 from high to low. | Invariant |
| C02 | I3, I8, 10, 11, 12 | A full Tier 2 queue sends escalations to the fallback path. Capture-path stages never wait on the store. Alerts pass through a non-blocking buffer keyed by dedupe key, with an overflow alert. The store writer has priority and bulk channels. | Under 0.1's I8, a full queue could drop a Tier 1 alert (breaking I1) or an escalation (breaking I3). | Invariant |
| C03 | I4, 9 | The allowlist is enforced at the dialer for every protocol, including SMTP. Private, loopback, and link-local targets are refused, except notifiers marked `lan: true`, which may also use plain HTTP. Proxy variables are ignored. | 0.1 enforced it only in the HTTP client, so SMTP bypassed it. "HTTPS only" blocked LAN webhooks. An allowlisted name could resolve to a LAN address. | Invariant |
| C04 | I5, 6, 9, 10 | Hostnames, mDNS and SSDP names, labels, and internal names (local domains, reverse lookups of internal addresses) are pseudonymized in prompts. Lookup arguments are checked by type. Internal addresses include learned IPv6 prefixes. | 0.1 sent hostnames to the LLM although I5 treats them as private, and reverse-lookup names carry internal IPs. | Invariant |
| C05 | 6 | Direction comes from the gateway MAC, not IP ranges. | The home network uses public IPv6 addresses, which IP-range rules treat as external. | Event schema |
| C06 | 6 | `device_mac` defined per direction. `fields.peer_mac` added for lateral events. | Lateral events involve two LAN devices. | Event schema |
| C07 | 6, 8 | TCP initiator comes from the SYN. Flows first seen mid-stream get `midstream: true` and port-based orientation. R-0020 and R-0110 skip them. | After a restart, replies to existing outbound flows looked like inbound connections. | Event schema |
| C08 | 4, 6, 7, 8 | Flow events carry `dst_name` and `name_source`. Baselines key on the registrable domain. R-0100 matches `flow_end`. Adds `golang.org/x/net/publicsuffix`. | Full hostnames and CDN IPs churn constantly, and the TLS name arrives after `flow_start`. | Event schema, dependency |
| C09 | 6 | Long flows emit `flow_end` every `flow.active_timeout` (default 5 min), with `end_reason`. | Long flows never reported bytes until they ended. | Event schema |
| C10 | 6, 7, 8 | The inventory sets `device_seen.new_device` by checking the store, and R-0001 matches it. New `device_seen` source `frame`. | The sensor forgets MACs on restart, so 0.1 would re-alert every device after each restart. | Event schema |
| C11 | 3, 5, 7 | Pipeline order is Sensor, Inventory, Tier 1. The inventory holds device state in memory and enriches events. Reload signals replace polling. Missing side connections are listed. | Tier 1 needs device and baseline data when it evaluates; reading them from SQLite races with the asynchronous writer. | Architecture |
| C12 | 1, 2 (A2), 15 | Mirror only the uplink port. The Pi needs a separate management interface. Known limits extended: router Wi-Fi, bridge mode, DoH and ECH, mirror port capacity. | 0.1 did not say which port to mirror, and mirroring several ports duplicates packets. A mirror port usually cannot transmit. | Default |
| C13 | 1, 7 | KEV-only vulnerability matching with a vendor alias table. No NVD product matching. | NVD product queries would break I5, and NVD's product dictionary is too large for the Pi. | Default |
| C14 | 1, 2 (A8), 9, 12 | EPSS deferred to v2. | Nothing in v1 would read it once matching is KEV-only. | Default |
| C15 | 1, 8 | Numeric matchers `gt` and `lt`. R-0104 becomes "IoT device sends more than 50 MB in one flow to a destination outside its baseline". Volume baselines deferred. | 0.1's R-0104 could not be expressed: baselines had no volume and no matcher compared amounts. | Rule set |
| C16 | 7, 8 | R-0103 also requires the resolver to be outside the device's baseline. Baselines learn from `dns_query`. | Many devices hardcode public resolvers. Learning them avoids constant escalations. | Rule set |
| C17 | 8, 9 | Seed rules get priorities in bands (alert, allow, escalate). The validator warns when an allow rule runs before an alert rule. One owner allowlist, `owner_allow`, serves both R-0900 and indicator exclusion. A health warning appears when a feed lists an allowlisted destination. | 0.1 gave no priorities, so an allow rule could shadow R-0010. | Rule set |
| C18 | 8 | Seed rules carry `seed_version` and update on upgrade unless the owner edited them. | 0.1 seeded only on first start, so upgrades could never ship rule fixes. | Design |
| C19 | 8 | An `in_set` of a known but empty set is valid and raises a health warning. Rate matchers count only events that match the rule's other conditions. | Unspecified in 0.1. | Design |
| C20 | 9 | The registry uses `hosts:` lists, one entry per kind, and a per-connector `max_response_bytes`. | abuse.ch uses several hosts. AbuseIPDB and abuse.ch are both feeds and lookups. Bulk feeds exceed a small shared cap. | Config |
| C21 | 10 | Grouping acts on the first event; later events attach. The verdict cache is cleared when rules or indicator sets change. | 0.1 did not say whether the agent waits out the 5-minute window. A cached benign verdict should not outlive new intelligence. | Design |
| C22 | 10 | Agent rule proposals with verdict `allow` are discarded. | A hostile domain name could steer the model into proposing an allow rule for itself. | Design |
| C23 | 11 | Fallback alerts at or below medium are notified in an hourly digest. | An LLM outage or exhausted budget would otherwise send a notification for every escalation. | Design |
| C24 | 12 | Batched writes. `last_seen` and baselines flushed at most once a minute. USB SSD recommended. | SD card wear. | Design |
| C25 | 13 | Bind address must be RFC 1918 or ULA, never unspecified or public IPv6. Certificate in `/var/lib/lfa/tls/`. HTMX with `includeIndicatorStyles: false`, `allowEval: false`, no `hx-on`. | Public IPv6 home addresses may be reachable from the internet. `/etc` is read-only under `ProtectSystem=strict`. HTMX defaults break a strict CSP. | Design |
| C26 | 15 | Capture interface has no IP configuration and IPv6 disabled, checked at startup. Own traffic excluded. Outbound connections wait for clock sync. `CAP_NET_ADMIN` only if M1 shows it is needed. Watchdog based on per-stage liveness. | Router advertisements on the mirror could add a dead default route. The Pi 4 has no real-time clock. An idle network would trip a watchdog fed only by events. | Design |
| C27 | 16, 17 | Injected clock and ID generator, with packet time in replay. Invariant tests are cumulative. Acceptance criteria updated to match. | Golden tests and the 7-day window need event time, and ULIDs mix wall time with randomness. | Process |

### 0.3: changes from 0.2

The owner approved every change below on 2026-11-29, answering the open questions of M1 to M3 ("approve all as written"). They bring the spec in line with what M2 and M3 built; `DECISIONS.md` D-056 lists the answers. Section 3 and the Lucid diagram are unchanged.

| # | Sections | Change | Why | Kind |
|---|---|---|---|---|
| C28 | 6, 7, 8 | Events carry two objects the inventory adds before Tier 1: `device` (`class`, `class_source`, `vendor`, `label`, `model`, `kev`) and `baseline` (`destination`, `learning`, `new_destination`). Rules match them as `device.*` and `baseline.*`. | 0.2 had rules match `device.*` and `baseline.*` without saying how the values reach Tier 1. `DECISIONS.md` D-033. | Event schema |
| C29 | 7, 9 | The IEEE OUI registry is not bundled. LFA reads `data_dir/oui.csv`, which feed sync downloads. Without it, `vendor` is empty. | No IEEE terms were found that allow redistributing the registry, and the repository is public. D-034. | Default |
| C30 | 8 | New matcher `any`: a list of condition mappings, of which at least one must hold. | R-0900 needs an "or", because an allowlisted destination may be an address or a name. 0.2 had `not` but no "or". D-045. | Rule set |

### 0.4: changes from 0.3

The owner approved these changes on 2026-12-03, as the plan for M9 and M10 ("approved"), after asking for richer device and connection metadata. `DECISIONS.md` D-106 records the research behind them. Section 3 and the Lucid diagram are unchanged.

| # | Sections | Change | Why | Kind |
|---|---|---|---|---|
| C31 | 6, 7 | Devices get `detected` values (maker, model, OS, firmware, friendly name), each with its source, kept apart from `vendor` and the owner's `model`. The first four also appear in the event's `device` object. | LFA received most of this and dropped it: `model` could only be typed in by hand. | Event schema |
| C32 | 6 | `device_seen` carries mDNS text records per service, limited to the keys section 7 uses, in place of one list of raw strings. New source `tcp` with `tcp_signature`. Serial numbers are removed as they are parsed. | The same key means different things in different services, and the raw strings held serial numbers and account data. | Event schema |
| C33 | 7 | KEV matching uses the detected maker and model beside the OUI vendor, and the owner's model first. Results stay `possible`. | Without a model typed in by hand, nothing ever matched. | Design |
| C34 | 7, 9 | Vendors come from the IEEE MA-M and MA-S registries too. | MA-L lists the blocks they divide only as "IEEE Registration Authority". | Default |
| C35 | 17 | New milestones M9 (device identity) and M10 (connections). M10 adds a dependency and a connector, which its own pull request settles in detail. | Owner's request. | Process |

### 0.4.1: changes from 0.4

After the first capture of real devices, the owner asked to improve recognition with what they announce. `DECISIONS.md` D-114 and D-115 have the details.

| # | Sections | Change | Why | Kind |
|---|---|---|---|---|
| C36 | 7 | The classification table may also use a device's host name. Detected values also come from a device's own default mDNS name and from the SSDP service type. Undisclosed registry entries give no vendor. | Some devices say what they are only there. | Design |

### 0.4.2: changes from 0.4.1

Found on the same capture: a router in use showed a `last_seen` 52 minutes old. The owner approved both changes on 2026-12-04 ("Approve both"). `DECISIONS.md` D-116 has the details. No field of any event changes.

| # | Sections | Change | Why | Kind |
|---|---|---|---|---|
| C37 | 6, 7 | `device_seen` is emitted again, with source `frame`, when a known MAC or an address it announced is still in use 5 minutes after it was last reported. | `last_seen` follows events, and a device without flows that repeats the same announcements caused none. | Design |
| C38 | 8 | The validator warns when an `alert` or `escalate` rule matches repeated `device_seen` events. | With C37, such a rule matches about every 5 minutes while a device sends, no longer once per run. | Design |

### 0.5: changes from 0.4.2

The details of M10, which the owner approved as a plan on 2026-12-03 (C35). `DECISIONS.md` D-117 to D-122 have the reasons and the measurements.

| # | Sections | Change | Why | Kind |
|---|---|---|---|---|
| C39 | 6, 7, 8 | Events carry a third object the inventory adds, `remote`: the network owner (`asn`, `owner`) and `country` of the public address on the other side. Rules match it as `remote.*`. | An address without a name says nothing to the owner. | Event schema |
| C40 | 6 | `flow_end` carries `tls_version`, `certificate` and `user_agent`. There is no new event type. | Allowed events are not stored, so on an event of their own the owner would never see them. `flow_end` is what R-0100 escalates. | Event schema |
| C41 | 9 | New feed connector `ip_location_db`, with two hosts. | The source of `remote`. | Default |
| C42 | 4 | New dependency `maxminddb-golang`. | Reads the databases' format. | Dependency |
| C43 | 8, 10 | The validator warns about `allow` rules that match a certificate or a User-Agent, and the agent's prompt says what such claims are worth. | Whoever sends them can write anything into them. | Design |

### 0.6: changes from 0.5

The owner approved M11 as a plan on 2026-12-05 ("Approve and start, also include what type of traffic is: udp, tcp, websockets, streaming text, streaming audio/video, content-type, etc."), after asking to see what every device sends and receives. `DECISIONS.md` D-123 to D-129 have the details and the measurements.

| # | Sections | Change | Why | Kind |
|---|---|---|---|---|
| C44 | 17 | New milestone M11 (traffic per device). | Owner's request. | Process |
| C45 | 3, 12 | A traffic accountant beside Tier 1 counts every `flow_end` into two new tables, `traffic_hosts` (per device, hour and remote host) and `traffic_devices` (per device and 5 minutes), through the bulk channel. Retention 30 and 180 days. | Allowed events are not stored, so nothing per device existed. The Lucid diagram does not show the accountant: it is off the traffic path, like the store writer. | Design |
| C46 | 6 | `flow_end` carries `app` and `content_type`, and HTTP requests are read to their end for the WebSocket upgrade. | What a flow carries, where it shows in clear. | Event schema |
| C47 | 6 | `flow_end` carries `kind` and `kind_from`: a guess from the media type, the owner's table of names, or the window's sizes and times. | Encrypted traffic shows nothing else about streaming, calls and transfers, and payload stays unread. | Event schema |
| C48 | 8, 10 | The validator warns about `allow` rules that match `content_type` or `kind`. The prompt says what they are worth, and no tool reads the traffic history. | They can be claimed or shaped by anyone. | Design |
| C49 | 13 | A Traffic page, a device's traffic, and `/api/v1/traffic`. | Owner's request. | Design |
| C50 | 14 | Config `traffic.enabled`, `traffic.services`, `retention.traffic_hosts_days` and `retention.traffic_days`. | To turn it off, name known services, and keep the history shorter or longer. | Default |

### 0.6.1: changes from 0.6

A LAN device could make a provider's address internal with one forged packet, and the dialer then refused it. This was the first open question of M4 (PR #5). The owner approved C51 on 2026-12-24 ("Yes, fix it"); C52 came out of the review of that change. `DECISIONS.md` D-130 has the details. No invariant and no field of any event changes.

| # | Sections | Change | Why | Kind |
|---|---|---|---|---|
| C51 | 6, 9 | The dialer refuses non-public addresses and the configured `internal_networks`, no longer the addresses and prefixes learned from traffic. Plain HTTP to a `lan: true` notifier follows the same rule. | One forged packet or router advertisement could stop a feed, the LLM, or a notifier, or make an internet address pass for a home one. | Design |
| C52 | 9 | Plain HTTP to a `lan: true` notifier does not go to an IPv6 address that stands for an IPv4 one (NAT64, 6to4). | Its translator or relay may be outside the home, and the alert would travel there in clear. | Design |

### 0.6.2: changes from 0.6.1

The owner asked on 2026-12-24 for a brief summary every time the agent analyzes something. `DECISIONS.md` D-132 and D-133 have the details. No invariant, no interface and no field of any event changes.

| # | Sections | Change | Why | Kind |
|---|---|---|---|---|
| C53 | 11, 14 | A notifier with `agent_reviews: true` gets one short notification for each job the agent finished with a verdict, dismissals included. | Owner's request. Until now a dismissal sent nothing, and a repeat of an alert neither. | Default |
| C54 | 10, 13 | The Agent page lists the latest reviews with their summaries. | Section 10 already said that a dismissal is visible in the dashboard, but only its count and its verdict were. | Design |

### 0.6.3: changes from 0.6.2

The owner asked on 2026-12-24 to open the dashboard by a name of their own over HTTPS on the local network. `DECISIONS.md` D-134 has the details. No invariant, no interface and no event changes.

| # | Sections | Change | Why | Kind |
|---|---|---|---|---|
| C55 | 13, 14 | `dashboard.hosts` lists names accepted as Host beside the bind address. Section 13 now states the Host check, which M7 already had. | Owner's request. A public certificate needs a name. | Default |
| C56 | 13 | A configured certificate is read again when its files change, and the dashboard warns in the last sixth of its life. | Public certificates last weeks to months, and a restart for each renewal interrupts capture. | Design |

### 0.6.4: changes from 0.6.3

Every feed sync cleared the verdict cache. With three feeds on hourly schedules, no verdict lived much longer than half an hour, whatever `llm.cache_ttl` said, and the daily budget went to repeats. The owner asked for the fix on 2026-12-24. `DECISIONS.md` D-135 and D-136 have the details. No invariant, no interface and no event changes.

| # | Sections | Change | Why | Kind |
|---|---|---|---|---|
| C57 | 10 | A feed sync no longer clears the verdict cache. A verdict is reused only for an event with the same indicator matches. Changes C21. | Keeps C21's purpose, that a benign verdict does not outlive new intelligence, without reviewing again what the sync did not touch. | Design |
| C58 | 10 | A response with an unknown stop reason is discarded and the call made once more. | Claude Sonnet 5.6 can stop with `schema_enforcement_failed`, and its text must not be used. | Design |

### 0.6.5: changes from 0.6.4

The owner labelled a device, and most pages still showed its MAC address.

| # | Sections | Change | Why | Kind |
|---|---|---|---|---|
| C59 | 13 | Pages name a device by the owner's label of now, else by its MAC address. The alert filter takes a label or a MAC address. | Owner's request. A label is easier to read than a MAC address. | Design |

### 0.6.6: changes from 0.6.5

| # | Sections | Change | Why | Kind |
|---|---|---|---|---|
| C60 | 13 | A destination that is a home device with a label is shown by that label. | Owner's request. | Design |
