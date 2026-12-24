# LFA: Local Firewall Agent

A lightweight intrusion-detection daemon for a Raspberry Pi on a home network. It watches traffic from a switch mirror port, applies deterministic rules, sends the suspicious remainder to an LLM agent for a second look, keeps an inventory of every device (IoT included), and alerts the owner. Despite the name it detects and alerts only; it never blocks traffic.

`SPEC.md` is the source of truth for behavior and design.

## Status

Milestone M8 (hardening and packaging) on top of M7 (the dashboard), M6 (alerting), M5 (the LLM agent), M4 (threat intelligence), M3 (rule engine), M2 (store and inventory) and M1 (sensor). The sensor captures live with AF_PACKET or replays a pcap; it keeps a bounded flow table, takes direction from the router's MAC, and parses DNS, TLS ClientHello (SNI, ALPN, JA4), DHCP, ARP, mDNS and SSDP. The inventory keeps every device in SQLite (`data_dir/lfa.db`), classifies it (IoT, computer, phone, network), learns its usual destinations for 7 days, and attaches the device and baseline result to each event. Tier 1 rules then decide: allow, alert, or escalate. The seed rules ship in `deploy/rules.d/`. Feed sync keeps the indicator sets they match current (abuse.ch, AbuseIPDB), along with the CISA KEV catalog and the IEEE OUI registry; every outbound connection goes through one allowlisted dialer. Escalations go to the LLM agent (Tier 2), which looks them up, rates them and explains them; whenever it cannot, they alert at the rule's severity. The alert dispatcher stores every alert, folds repeats into one, and notifies the owner by webhook or email. An HTTPS dashboard on the management interface shows all of it and manages alerts, devices, rules and connectors. It installs as one systemd service with a watchdog; `docs/runbook.md` covers setup and operation. See SPEC section 17 for the milestone plan.

## Build

Requires Go 1.27.4 or later.

```bash
make check        # format, vet, lint, tests, arm64 build
make build-arm64  # static binary for the Pi: bin/lfa-linux-arm64
```

## Install on a Pi

Follow `docs/runbook.md`: wire a switch mirror port to a capture interface with no IP configuration, then:

```bash
sudo deploy/install.sh bin/lfa-linux-arm64
```

The script installs the binary and the systemd unit, creates `/etc/lfa/config.yaml` and `/etc/lfa/secrets.env`, and enables the service without starting it. Edit the config, set the dashboard password (`sudo -u lfa lfa admin set-password`), then run `sudo systemctl start lfa`. The service is `Type=notify` with a 30-second watchdog: if a pipeline stage stops, systemd restarts LFA.

**Measured on a Pi 4:** see `DECISIONS.md` D-102, and `tools/soak/soak.sh` to measure your own.

## Run

```bash
bin/lfa version
bin/lfa run --config deploy/config.example.yaml
bin/lfa run --config deploy/config.example.yaml --pcap testdata/sensor/ipv4_home.pcap
```

With `--pcap`, LFA replays a pcap or pcapng file of Ethernet frames, logs each alert as JSON (and each event at log level `debug`), and exits. Timeouts and the baseline's learning window follow the packet timestamps, so a replay behaves as the live capture did. A replay uses a temporary database unless `--db PATH` names one to keep.

## Rules

Rules are deterministic: each event gets the verdict of the first matching rule, in priority order, or `allow` when none matches (SPEC section 8). The shipped seed rules live in `deploy/rules.d/` and fill the database on first start; after that the database is the source of truth, with every version kept and every change in the audit log. Editing rules comes with the dashboard (M7). Until then, write and try rules with the CLI:

```bash
bin/lfa rules validate --seeds my-rules.yaml           # your rules checked together with the seeds
bin/lfa rules test --pcap capture.pcap --seeds my-rules.yaml   # verdicts as JSON lines
bin/lfa rules fields                                   # what a rule can match on
```

A rule file is a YAML list:

```yaml
- id: U-0001
  name: Camera talks to an unexpected cloud
  priority: 230                # lower runs first: 1-99 alert, 100-199 allow, 200+ escalate
  when:
    event: flow_end
    device.class: iot
    dst_ip: { cidr: 203.0.113.0/24 }
  verdict: escalate            # allow | alert | escalate
  severity: medium             # info | low | medium | high | critical
```

## Threat intelligence

LFA connects out only to the hosts in its connector registry (`connectors` in the config; SPEC section 9), through one dialer that refuses private, loopback and link-local addresses and the configured `internal_networks`, speaks HTTPS only, ignores proxy variables, and waits for the clock to be synchronized. Feeds sync in the background while `lfa run` captures; a failed sync keeps the previous data and logs a warning.

| Connector | What it gives | Needs |
|---|---|---|
| `threatfox`, `urlhaus` | C2 addresses and domains, malware hosts (rules R-0010, R-0011) | a free abuse.ch Auth-Key in `ABUSECH_AUTH_KEY` |
| `feodo` | botnet C2 addresses (R-0010) | nothing |
| `abuseipdb_blacklist` | abusive addresses (R-0020) | a free AbuseIPDB key in `ABUSEIPDB_KEY` |
| `cisa_kev` | known exploited vulnerabilities, for `device.kev` (R-0110) | nothing |
| `ieee_oui` | device vendors, written to `data_dir` (`oui.csv`, `mam.csv`, `oui36.csv`) | nothing |
| `ip_location_db` | the network owner and country of each public address (`remote.*`), from [ip-location-db](https://github.com/sapics/ip-location-db)'s public-domain databases, written to `data_dir` (`ip-asn.mmdb`, `ip-country.mmdb`); looking an address up sends nothing | nothing |
| `abuseipdb`, `abusech`, `nvd` | lookups for the agent | the keys above; NVD works without one |

Put the keys in `/etc/lfa/secrets.env` (mode 0600, owned by the service user):

```bash
ABUSECH_AUTH_KEY=...
ABUSEIPDB_KEY=...
```

A connector whose key is missing stays off. To check the setup, or to fill the database before the first start:

```bash
sudo -u lfa lfa intel sync --secrets /etc/lfa/secrets.env     # sync every enabled feed once
sudo -u lfa lfa intel status                                   # last sync, entries, quota use
lfa intel lookup --secrets /etc/lfa/secrets.env cve CVE-2021-44228   # one lookup, as JSON
```

The free abuse.ch and AbuseIPDB plans are for non-commercial use, and each install needs its owner's own key. This product uses the NVD API but is not endorsed or certified by the NVD. CISA's KEV catalog is public domain (CC0).

## What LFA knows about a device

- **Vendor**, from its MAC address: the IEEE's registries, which LFA downloads weekly into `data_dir` and does not redistribute. Phones that use random MAC addresses have none.
- **What it says about itself**: maker, model, operating system, firmware and friendly name, read from what devices already announce (mDNS, DHCP, SSDP, and how they open TCP connections). LFA never asks a device anything. Serial numbers and account data in those announcements are dropped as they are parsed, and friendly names never reach the LLM.
- **What you set** in the dashboard: a label, a model and a class. Yours always win.

Nothing a device says about itself is verified, so the dashboard shows it in grey with its source, and it can raise an alert but never quiet one. Rules can match it as `device.detected.maker`, `.model`, `.os` and `.firmware`; an allow rule that does gets a warning.

`device.kev` is set for a device whose maker and model match an entry in CISA's catalog of exploited vulnerabilities. The match is only ever "possible".

## What LFA knows about a connection

- **The network of the other side**: the autonomous system that announces a public address, its name and a country, from [ip-location-db](https://github.com/sapics/ip-location-db)'s public-domain databases, which LFA downloads weekly into `data_dir`. Looking an address up sends nothing anywhere. It says who announces an address, not who uses it, and the country is approximate. The home's own addresses are never labelled. Rules match it as `remote.asn`, `remote.owner` and `remote.country`.
- **What a connection shows in clear at its start**, on its `flow_end` events: the TLS version the server chose, the server's certificate up to TLS 1.2 (later versions encrypt it), and the User-Agent of unencrypted HTTP. Certificates are kept only from servers on the Internet, because devices put their serial numbers in their own. MAC addresses, UUIDs and long numbers are taken out of User-Agents. Nothing here is verified: an allow rule that matches a certificate or a User-Agent gets a warning.
- **What a flow carries**, from its first bytes: TLS, HTTP, WebSocket, QUIC, STUN, SSH or DNS, and of unencrypted HTTP the media type of the first response (`video/mp4`, `text/event-stream`).
- **A guess at what it is for**: video, audio, a call, streaming text, a download or an upload. It comes from the media type, from host names listed in `traffic.services` (by default those that serve only video, audio, calls or downloads for common services, such as YouTube, Spotify, Discord and Apple's updates), or from the flow's sizes and times: a video arrives in bursts, a call is a UDP flow that began with STUN and carries about as much each way. Encrypted payload is never read, so it is a guess, and the dashboard says so.

## Traffic per device

The Traffic page ranks devices by what they sent and received over the last hour, day, week or month. A device's page shows a chart of its traffic and its remote hosts, sortable by bytes or connections, with each host's network, country, protocol, port, and what its traffic carried. From a host, you see which devices talked to it.

- **Hosts, not URLs.** HTTPS hides the path, and LFA keeps none of plain HTTP. A device that uses DNS over HTTPS or Encrypted Client Hello shows addresses instead of names.
- **Kept apart from events.** Allowed events are not stored, so traffic is counted on its own: per device, remote host and hour for 30 days (`retention.traffic_hosts_days`), and per device and 5 minutes for 180 days (`retention.traffic_days`). At most 500 hosts per device and hour; the rest is one "Other hosts" row.
- **Never sent to the LLM.** No tool of the agent reads it.
- `traffic.enabled: false` turns it off.

## Storage and configuration

The database lives in `data_dir` (`/var/lib/lfa`). SD cards wear under constant writes; LFA batches its writes, but for long-term use put `/var/lib/lfa` on a USB SSD.

The daemon reads `/etc/lfa/config.yaml` by default. Unknown keys are rejected, and every invalid value is reported with its key. Secrets go in `/etc/lfa/secrets.env` (mode 0600), never in the config file. LFA does not capture until `capture.interface` names an interface.

## The LLM agent (Tier 2)

Escalated events go to an LLM agent (SPEC section 10), set in the `llm` section of the config. LFA ships an adapter for the Anthropic API; the example config names `claude-opus-5-5`. Put the key in `/etc/lfa/secrets.env`:

```bash
ANTHROPIC_API_KEY=...
```

- **What it does.** Events with the same device, rule and destination within 5 minutes form one job. The agent sees the event, a summary of the device, matching indicators and the device's recent events, can call read-only lookups (AbuseIPDB, abuse.ch, NVD) and read stored history, and answers with a verdict, a severity, a summary and evidence.
  - A suspicious or malicious verdict becomes an alert with that summary.
  - A benign one dismisses the event, which stays stored and visible.
  - The agent can raise a rule's severity, never lower it, and cannot change rules, config or the network. A rule it suggests waits for the owner's approval.
- **What leaves the house.** The agent's prompts carry event metadata only, and replace every internal identifier with a pseudonym: MAC and internal addresses (the home's public IPv6 addresses included), hostnames, mDNS and SSDP names, labels, and local or reverse-lookup names. They are mapped back in the alert.
  - Lookups get public addresses, public domains, hashes and CVE IDs only.
  - The provider receives the traffic metadata of escalated events, such as the public destinations and DNS names a device used. Read its data retention terms before turning the agent on.
- **Cost.** Calls and tokens are capped per UTC day (`llm.budget`; by default 300 calls and 1,000,000 tokens, roughly $4 to $8 a day at Claude Opus 5.5's list prices).
- **When it cannot answer.** Over the budget, without a key, when the API fails or is slow, or when the queue is full, every escalation still alerts at its rule's severity, marked `agent: unavailable`. A replay (`--pcap`) never runs the agent.

## Alerts and notifications

Every alert is stored in `data_dir/lfa.db` as soon as it is raised (SPEC section 11). A repeat of the same device, rule and destination within `alerts.dedupe_window` (1 hour after the latest one) adds to the alert's count instead of making a new alert. An alert is open, acknowledged, muted or closed; the dashboard (M7) will change that. A muted alert keeps counting but sends nothing.

Notifications go to the channels in the `notifiers` section of the config: a webhook (an HTTPS POST of JSON) or email over SMTP with TLS. Each has a minimum severity. Alerts the LLM agent could not judge, at medium severity or lower, come in one digest per channel per hour instead of one by one. A failing channel is retried with backoff and never holds up the rest.

With `agent_reviews: true` a channel also gets a short summary each time the LLM agent finishes a review, even when it finds nothing wrong. It is one message per review, left out when an alert with the same summary goes out on that channel at once. The agent's daily budget (`llm.budget`) bounds how many there are. A webhook gets them as `kind: "review"`, with an empty `alerts` list, the verdict and summary in `review.agent`, and in `review.alert` the alert that is still kept for the same device, rule and destination, if any. The dashboard's Agent page lists the latest reviews either way.

Try a channel with:

```bash
lfa notify test --secrets /etc/lfa/secrets.env
```

- **Secrets.** A webhook's token goes in a header (`auth: {header: Authorization, secret: PUSH_TOKEN}`) and an SMTP password in `password_secret`; both name variables in `/etc/lfa/secrets.env`. LFA never logs a webhook's path or query, in case the token is there.
- **Home network services.** A notifier marked `lan: true` may reach an address on the home network, and a webhook may then use any port, and plain HTTP to an address on the home network only (Home Assistant, for one). Use the service's private IP address: LFA does not resolve `.local` names, and plain HTTP does not go to a public address, unless it is in `internal_networks`.
- **What leaves the house.** Notifications carry internal details: device labels, MAC and IP addresses, destinations, and the agent's summary. Keep that in mind when a webhook goes to a third-party push service.

## The dashboard

Set `dashboard.bind` to an address of the Pi's management interface and a port, such as `192.168.1.5:8443`. Only private (RFC 1918) and IPv6 ULA addresses are accepted. There is no default password, so set one first; this works while the daemon runs:

```bash
sudo -u lfa lfa admin set-password
```

Then browse to `https://192.168.1.5:8443/`, using the same address. Names listed in `dashboard.hosts` work too, once your DNS resolves them to that address; any other host name is refused.
- **The certificate.** Unless the config names one, LFA makes a self-signed certificate in `/var/lib/lfa/tls/`. The browser warns about it; compare the fingerprint it shows with the `certificate_sha256` LFA logs at start. For a name of your own with a public certificate, see section 3 of the [runbook](docs/runbook.md).
- **Pages:**
  - the overview, with charts and pipeline health;
  - alerts: acknowledge, mute, close, mark as a false positive, add a destination to the device's baseline;
  - devices: label, model, class;
  - rules: edit with validation, turn on and off, version history, a dry run over stored events, the agent's proposals, newer shipped versions;
  - connectors: on and off;
  - the agent's usage;
  - settings and the audit log.
- **The audit log** records every change, under the user who made it.
- **Sessions** end after 30 minutes unused or 12 hours after sign-in. Five failed sign-ins lock the address and the user name out for a minute, then longer.
- **The JSON API** under `/api/v1/` (`alerts`, `devices`, `rules`, `connectors`, `metrics`, `health`) needs a signed-in session and only reads.

## What LFA can and cannot see

LFA reads a copy of the traffic on the switch port that faces the router. Before deploying, know these limits:

- Only traffic that crosses that uplink port is seen: everything to and from the internet, plus broadcast and multicast such as ARP, DHCP, mDNS, and SSDP. Traffic between two devices on the LAN, wired or wireless, is mostly not seen.
- If your router provides Wi-Fi itself, wireless traffic never reaches the switch. Put a separate access point behind the switch, or LFA will not see your wireless devices. Check this before buying hardware.
- Access points and mesh nodes must run in bridge (access point) mode. In router mode they hide all their clients behind one MAC address.
- DNS over HTTPS or TLS, and TLS Encrypted Client Hello, hide destination names; those flows are identified by IP address only.
- At full load, both directions of a 1 Gbit/s uplink can exceed what a 1 Gbit/s mirror port carries, and the switch then drops mirrored frames.
