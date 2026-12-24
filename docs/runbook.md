# LFA runbook

How to set up, run and look after LFA on a Raspberry Pi (SPEC section 15). Commands assume Raspberry Pi OS or Debian 12 or later, 64-bit, with NetworkManager, and a user with `sudo`.

Examples use `eth1` for the capture interface and `wlan0` for the management interface. Use your own names (`ip -br link` lists them).

> **Status of this runbook.** Nothing here has been run as root on a Pi yet. What was checked on a Pi 4:
>
> - `install.sh`, staged into a directory;
> - the unit's start and watchdog, under a user instance of systemd;
> - the daemon on a virtual capture link, in a network namespace of its own.
>
> The capture-interface steps (section 2) were **not** run: the development Pi has no spare interface or mirror port. Check each command's result as you go.

## 1. Hardware and network

LFA reads a copy of the traffic on the switch port that faces your router.

1. **The switch:** a managed switch with port mirroring (SPAN). Mirror the uplink port, the one cabled to the router, in **both directions**, to a free port: the *mirror port*.
2. **The capture interface:** cable the mirror port to the Pi's capture interface. The onboard `eth0` works, or a USB 3 Ethernet adapter. It only receives.
3. **The management interface:** the Pi still needs its own link for the dashboard, updates and the online lookups. Use Wi-Fi (`wlan0`) or a second Ethernet port on another switch port. Give it a fixed address (a DHCP reservation in the router is easiest): `dashboard.bind` names it.
4. **Wi-Fi:** if your router also provides Wi-Fi, wireless traffic never reaches the switch. Put an access point behind the switch, in bridge (access point) mode, not router mode.
5. **Storage:** LFA writes its database to `/var/lib/lfa`. For long use, put it on a USB SSD (section 7).

Know the limits: README, "What LFA can and cannot see".

## 2. The capture interface (no IP configuration)

The capture interface must have no IP configuration (SPEC section 15):
- no IPv4 address;
- IPv6 off, so router advertisements seen on the mirror add no address or route;
- not managed by NetworkManager.

LFA turns on promiscuous mode by itself, per socket, so there is nothing to do for that. The unit `lfa-capture@.service`, which `install.sh` installs, brings the interface up that way at every boot.

**Do this on the capture interface only, never on your management link, and from a console or over the management interface.** Mixing them up cuts the Pi off the network.

1. Tell NetworkManager to leave the interface alone, now and after reboots. Create `/etc/NetworkManager/conf.d/90-lfa-capture.conf` with this content:

   ```
   [keyfile]
   unmanaged-devices=interface-name:eth1
   ```

   Then reload NetworkManager:

   ```bash
   sudo systemctl reload NetworkManager
   ```

   `nmcli device status` must now show `eth1` as `unmanaged`. NetworkManager does not remove addresses it had set; the next step does.

2. Enable the capture unit. It turns IPv6 off, removes any address, and brings the link up, now and at every boot:

   ```bash
   sudo systemctl enable --now lfa-capture@eth1
   ```

3. Check it. `ip -br addr show eth1` must list the interface `UP` with no address. `cat /proc/sys/net/ipv6/conf/eth1/disable_ipv6` must print `1`. `ip route` and `ip -6 route` must show nothing via `eth1`.

4. Check the mirror. With `tcpdump` installed, `sudo tcpdump -ni eth1 -c 20` must show other devices' traffic, not only broadcasts. If it shows only broadcasts, the switch is not mirroring the uplink.

LFA checks this at start too: if the capture interface has any address, it logs an error (`capture interface has IP addresses`), and the dashboard shows a health warning.

## 3. Install

Build on any machine with Go 1.27.4 or later. The `bin/` directory and `deploy/` go to the Pi:

```bash
make build-arm64
```

On the Pi, from the repository (or a copy of `bin/` and `deploy/`):

```bash
sudo deploy/install.sh bin/lfa-linux-arm64
```

The script creates the user `lfa`, installs `/usr/local/bin/lfa` and the systemd unit, and creates `/etc/lfa/config.yaml` and `/etc/lfa/secrets.env` (mode 0600), only if they do not exist yet. It enables the service but does not start it, and it never changes the network configuration.

Then:

1. Edit `/etc/lfa/config.yaml`:
   - `capture.interface: eth1`;
   - `dashboard.bind`: the management address and a port, such as `192.168.1.5:8443`;
   - `dns_resolvers`: your router or Pi-hole.
   
   Optionally add `notifiers`, `llm`, and the router's MAC addresses in `capture.gateway_macs`. Every key is explained in the file.
2. Put API keys in `/etc/lfa/secrets.env`, one `NAME=value` per line, for the connectors you use (abuse.ch, AbuseIPDB), the LLM, and SMTP. Without a key, that part stays off with a warning.
3. Set the dashboard password, as the service user so the database stays its own:

   ```bash
   sudo -u lfa lfa admin set-password
   ```

4. Start it, and watch it start:

   ```bash
   sudo systemctl start lfa
   ```

   ```bash
   journalctl -u lfa -f
   ```

   Look for `capturing`, `pipeline running` (with the startup time), and `dashboard on` (with the certificate's fingerprint). Look for no `capture interface has IP addresses`.
5. Open `https://<dashboard.bind>/`. The browser warns about the self-signed certificate: compare its SHA-256 fingerprint with `certificate_sha256` in the log, then sign in. Within a minute or two the Overview shows events and devices.
6. Optional: a name and a certificate browsers trust. LFA does not get the certificate or answer DNS itself.
   - Make your local DNS resolve the name, such as `lfa.example.com`, to the bind address. Many routers drop public DNS answers that hold a private address, so a record in public DNS may not work at home.
   - Get a certificate with an ACME client and the DNS-01 challenge, which needs no way in from the internet. The name appears in public certificate logs. A CNAME at `_acme-challenge.lfa.example.com` to a zone used for nothing else keeps the key of your main zone off the Pi.
   - Set `dashboard.hosts: ["lfa.example.com"]`, `dashboard.tls_cert` and `dashboard.tls_key`. Put the full chain in `tls_cert`. The files must be readable by the user `lfa` and outside home directories, which the service cannot see: `/etc/lfa/tls/`, for example. After a renewal LFA takes the new files within a minute, and the Overview warns when a certificate is near its end.

## 4. Health checks

- `systemctl status lfa` shows `active (running)`. The service is `Type=notify` with `WatchdogSec=30s`: it is only active once every pipeline stage runs and the capture socket is open.
- **The watchdog:** LFA pings systemd every 7.5 seconds while every stage has been alive within the last 20 seconds. If a stage stops, the pings stop, and systemd restarts LFA 30 to 50 seconds after the stage stopped. A capture link that is down is not a stopped stage: LFA waits for it and keeps pinging.
- **The Overview page** shows pipeline counters, drops, warnings (empty indicator sets, failed feeds) and clock sync. `https://<bind>/api/v1/health` gives the same as JSON, for a signed-in session.
- **Drops** appear as `kernel_drops` (the mirror delivered more than LFA read) and `events_dropped` (a stage's queue was full).

## 5. Clock

The Pi 4 has no real-time clock. LFA captures from the first second, but makes no outbound connection until the kernel reports the clock synchronized. Feeds, lookups, the agent and notifications wait.

Devices first seen before the clock was right get a fresh 7-day learning window once it is (DECISIONS.md D-037, D-100). Check the clock with `timedatectl`: it should say `System clock synchronized: yes`.

## 6. Upgrade

Build the new binary, then run the install script again:

```bash
sudo deploy/install.sh bin/lfa-linux-arm64
```

It stops a running service first, so it drains and writes what it holds, then replaces the binary and the units, keeps the config and the secrets, and starts the service again. Database migrations run at start. Read the release's `DECISIONS.md` entries for config keys to add.

## 7. Data

If you reach a device at home through your public IPv4 address (a port forward, with a DDNS name for example), add that address to `internal_networks` in the config. Otherwise LFA takes the device for a server on the Internet: it keeps the device's certificate, which may carry its serial number, and labels the address with your provider's name.

Everything LFA keeps is in `/var/lib/lfa`: `lfa.db` (SQLite), `oui.csv`, `mam.csv`, `oui36.csv`, `ip-asn.mmdb` and `ip-country.mmdb` (synced), and `tls/` (the dashboard's certificate).

- **Back it up:**

  ```bash
  sudo systemctl stop lfa
  ```

  ```bash
  sudo cp -a /var/lib/lfa /root/lfa-backup-$(date +%F)
  ```

  ```bash
  sudo systemctl start lfa
  ```

- **Move it to a USB SSD:** stop LFA, mount the SSD on `/var/lib/lfa` (an `/etc/fstab` entry), copy the files across keeping owners (`cp -a`), and start LFA. The unit allows writes there only.
- **Retention:** non-allow events are kept 30 days and per-minute metrics 180; alerts and the audit log are kept. Change `retention` in the config.

## 8. Troubleshooting

| Symptom | Look at |
|---|---|
| `capture interface not found` | `capture.interface` and `ip -br link`. |
| `capture interface has IP addresses` | Section 2. Router advertisements reach the Pi through it. |
| Overview shows no traffic | The mirror (section 2, step 4), and that the mirror port is cabled to the capture interface. |
| High `kernel_drops` | More traffic than the Pi reads. See the measured limits in DECISIONS.md (D-102). |
| Restarts, `Watchdog timeout` in `systemctl status lfa` | `journalctl -u lfa -b` for `pipeline stage stuck` and the stage named. Report it. |
| Feeds never sync | `timedatectl` (clock sync), then the Connectors page for errors and keys. |
| The dashboard does not answer | The bind address must be the management interface's own, private address. Check `dashboard on` in the log. Host names not in `dashboard.hosts` are refused (421). |
| Locked out of the dashboard | Wait a minute (lockouts double up to an hour), or reset the password with `sudo -u lfa lfa admin set-password`. |

## 9. Uninstall

```bash
sudo systemctl disable --now lfa
```

```bash
sudo rm /etc/systemd/system/lfa.service /usr/local/bin/lfa
```

```bash
sudo systemctl daemon-reload
```

`/etc/lfa` and `/var/lib/lfa` stay until you delete them.

To give the capture interface back to normal use:

```bash
sudo systemctl disable --now lfa-capture@eth1
```

Then delete `/etc/NetworkManager/conf.d/90-lfa-capture.conf`, and reload NetworkManager:

```bash
sudo systemctl reload NetworkManager
```

## 10. Measuring

`tools/soak/soak.sh` runs LFA on the Pi against synthetic home traffic from `tools/trafficgen`. It samples memory, CPU and drops every minute. Everything runs in a network namespace of its own, so it needs no root and touches no interface. It refuses to run outside a fresh namespace.

Give it an output directory on the SD card or SSD, not under `/tmp`, which is in memory on Debian 13: the store's writes should hit the same storage as in production.

```bash
make build tools
```

```bash
unshare --user --net --map-root-user tools/soak/soak.sh 24h ~/lfa-soak
```

The results of the run behind this release are in DECISIONS.md (D-102).
