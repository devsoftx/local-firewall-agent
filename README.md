# LFA: Local Firewall Agent

A lightweight intrusion-detection daemon for a Raspberry Pi on a home network. It watches traffic from a switch mirror port, applies deterministic rules, sends the suspicious remainder to an LLM agent for a second look, keeps an inventory of every device (IoT included), and alerts the owner. Despite the name it detects and alerts only; it never blocks traffic.

`SPEC.md` is the source of truth for behavior and design.

## Status

Milestone M2 (store and device inventory) on top of M1 (sensor). The sensor captures live with AF_PACKET or replays a pcap; it keeps a bounded flow table, takes direction from the router's MAC, and parses DNS, TLS ClientHello (SNI, ALPN, JA4), DHCP, ARP, mDNS and SSDP. The inventory keeps every device in SQLite (`data_dir/lfa.db`), classifies it (IoT, computer, phone, network), learns its usual destinations for 7 days, and attaches the device and baseline result to each event. Events are logged until the rule engine (M3) consumes them. See SPEC section 17 for the milestone plan.

## Build

Requires Go 1.27.4 or later.

```bash
make check        # format, vet, lint, tests, arm64 build
make build-arm64  # static binary for the Pi: bin/lfa-linux-arm64
```

## Run

```bash
bin/lfa version
bin/lfa run --config deploy/config.example.yaml
bin/lfa run --config deploy/config.example.yaml --pcap testdata/sensor/ipv4_home.pcap
```

With `--pcap`, LFA replays a pcap or pcapng file of Ethernet frames, logs each event as JSON, and exits. Timeouts and the baseline's learning window follow the packet timestamps, so a replay behaves as the live capture did. A replay uses a temporary database unless `--db PATH` names one to keep.

Device vendors come from the IEEE MA-L registry. LFA does not ship it; to use it, download `oui.csv` from the [IEEE Registration Authority](https://standards-oui.ieee.org/oui/oui.csv) into `data_dir`. Without it, devices are classified from DHCP and the services they announce.

The database lives in `data_dir` (`/var/lib/lfa`). SD cards wear under constant writes; LFA batches its writes, but for long-term use put `/var/lib/lfa` on a USB SSD.

The daemon reads `/etc/lfa/config.yaml` by default. Unknown keys are rejected, and every invalid value is reported with its key. Secrets go in `/etc/lfa/secrets.env` (mode 0600), never in the config file. LFA does not capture until `capture.interface` names an interface.

## What LFA can and cannot see

LFA reads a copy of the traffic on the switch port that faces the router. Before deploying, know these limits:

- Only traffic that crosses that uplink port is seen: everything to and from the internet, plus broadcast and multicast such as ARP, DHCP, mDNS, and SSDP. Traffic between two devices on the LAN, wired or wireless, is mostly not seen.
- If your router provides Wi-Fi itself, wireless traffic never reaches the switch. Put a separate access point behind the switch, or LFA will not see your wireless devices. Check this before buying hardware.
- Access points and mesh nodes must run in bridge (access point) mode. In router mode they hide all their clients behind one MAC address.
- DNS over HTTPS or TLS, and TLS Encrypted Client Hello, hide destination names; those flows are identified by IP address only.
- At full load, both directions of a 1 Gbit/s uplink can exceed what a 1 Gbit/s mirror port carries, and the switch then drops mirrored frames.
