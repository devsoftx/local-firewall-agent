# LFA: Local Firewall Agent

A lightweight intrusion-detection daemon for a Raspberry Pi on a home network. It watches traffic from a switch mirror port, applies deterministic rules, sends the suspicious remainder to an LLM agent for a second look, keeps an inventory of every device (IoT included), and alerts the owner. Despite the name it detects and alerts only; it never blocks traffic.

`SPEC.md` is the source of truth for behavior and design.

## Status

Milestone M1 (sensor): live AF_PACKET capture and pcap replay, a bounded flow table, MAC-based direction (gateway learned from DHCP, ARP and IPv6 router advertisements), and DNS, TLS ClientHello (SNI, ALPN, JA4), DHCP, ARP, mDNS and SSDP parsing. Events are logged until the inventory (M2) consumes them. See SPEC section 17 for the milestone plan.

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

With `--pcap`, LFA replays a pcap or pcapng file of Ethernet frames, logs each event as JSON, and exits. Timeouts follow the packet timestamps, so a replay behaves as the live capture did.

The daemon reads `/etc/lfa/config.yaml` by default. Unknown keys are rejected, and every invalid value is reported with its key. Secrets go in `/etc/lfa/secrets.env` (mode 0600), never in the config file. LFA does not capture until `capture.interface` names an interface.

## What LFA can and cannot see

LFA reads a copy of the traffic on the switch port that faces the router. Before deploying, know these limits:

- Only traffic that crosses that uplink port is seen: everything to and from the internet, plus broadcast and multicast such as ARP, DHCP, mDNS, and SSDP. Traffic between two devices on the LAN, wired or wireless, is mostly not seen.
- If your router provides Wi-Fi itself, wireless traffic never reaches the switch. Put a separate access point behind the switch, or LFA will not see your wireless devices. Check this before buying hardware.
- Access points and mesh nodes must run in bridge (access point) mode. In router mode they hide all their clients behind one MAC address.
- DNS over HTTPS or TLS, and TLS Encrypted Client Hello, hide destination names; those flows are identified by IP address only.
- At full load, both directions of a 1 Gbit/s uplink can exceed what a 1 Gbit/s mirror port carries, and the switch then drops mirrored frames.
