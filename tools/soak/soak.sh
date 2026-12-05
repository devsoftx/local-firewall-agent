#!/bin/bash
# Soak test for LFA (SPEC section 15, M8): runs the real binary on a
# Raspberry Pi against synthetic home traffic, and samples its memory,
# CPU and drops every minute.
#
#   tools/soak/soak.sh DURATION OUTDIR [LFA] [TRAFFICGEN]
#
# Everything happens in a user and network namespace of its own: a veth
# pair (gen0 -> cap0) stands in for the switch mirror port, and the
# dashboard listens on 172.16.9.2 on the namespace's loopback. The host's
# interfaces are never touched, and no root is needed:
#
#   unshare --user --net --map-root-user tools/soak/soak.sh 24h /tmp/soak
#
# Traffic: TYPICAL_MBPS (8) most of the time, and BURST_MBPS (100) for
# BURST_FOR (10m) every BURST_EVERY (1h), from tools/trafficgen. LFA runs
# with GOMEMLIMIT=300MiB, as under its unit. Results: OUTDIR/samples.csv
# (one row a minute), OUTDIR/lfa.log, OUTDIR/trafficgen.log, and a
# summary on stdout and in OUTDIR/summary.txt.
set -euo pipefail

duration=${1:?duration, such as 24h}
out=${2:?output directory}
lfa=${3:-bin/lfa}
gen=${4:-bin/trafficgen}
typical=${TYPICAL_MBPS:-8}
burst=${BURST_MBPS:-100}
burst_every=${BURST_EVERY:-1h}
burst_for=${BURST_FOR:-10m}
user=admin
pass='soak password 1234'
url=https://172.16.9.2:8443

[ "$(id -u)" = 0 ] || { echo "run inside: unshare --user --net --map-root-user $0 ..." >&2; exit 2; }
# A fresh network namespace has nothing but lo. Anything else means this is
# the host's (sudo, say), whose network must not be touched.
if [ "$(ip -o link | wc -l)" != 1 ]; then
	echo "refusing: this is not a fresh network namespace (run inside unshare --user --net --map-root-user)" >&2
	exit 2
fi
mkdir -p "$out/data"
if [ "$(stat -f -c %T "$out")" = tmpfs ]; then
	echo "warning: $out is in memory (tmpfs); the store's writes will not hit the SD card as in production" >&2
fi
out=$(cd "$out" && pwd)
lfa=$(realpath "$lfa")
gen=$(realpath "$gen")
secs() { python3 -I -c 'import sys,re
v=sys.argv[1]; m={"s":1,"m":60,"h":3600}
print(sum(int(n)*m[u] for n,u in re.findall(r"(\d+)([smh])",v)))' "$1"; }
total=$(secs "$duration")

# The namespace's network: loopback for the dashboard, a veth pair for
# the mirror port. cap0 has no IP configuration, as SPEC section 15 asks.
ip link set lo up
ip addr add 172.16.9.2/32 dev lo
ip link add gen0 type veth peer name cap0
sysctl -qw net.ipv6.conf.cap0.disable_ipv6=1 net.ipv6.conf.gen0.disable_ipv6=1
ip link set gen0 up
ip link set cap0 up

cat >"$out/config.yaml" <<CFG
data_dir: $out/data
capture: { interface: cap0, gateway_macs: ["02:00:00:00:00:01"] }
dns_resolvers: [192.168.77.1]
# A short learning window, so that after the first hour new destinations
# escalate (R-0100) and the alert and store paths carry load too.
inventory: { learning_window: 1h }
dashboard: { bind: "172.16.9.2:8443" }
connectors: []
CFG
echo "$pass" | "$lfa" admin set-password --config "$out/config.yaml" >/dev/null
# Made-up IP databases for the generator's addresses, so that each event is
# looked up as with the real ones (M10).
"$gen" -ipdb "$out/data"

# The generator starts first, slowly, so the startup measured is LFA's.
"$gen" -iface gen0 -mbps "$typical" -burst-mbps "$burst" -burst-every "$burst_every" -burst-for "$burst_for" \
	-duration "$((total + 120))s" 2>"$out/trafficgen.log" &
genpid=$!
sleep 2
GOMEMLIMIT=300MiB "$lfa" run --config "$out/config.yaml" >"$out/lfa.log" 2>&1 &
lfapid=$!
trap 'kill $genpid $lfapid 2>/dev/null || true' EXIT
gen_start=$(($(date +%s) - 2))

jar=$out/cookies
login() {
	rm -f "$jar"
	local page csrf
	page=$(curl -sk --max-time 10 -c "$jar" "$url/login") || return 1
	csrf=$(printf '%s' "$page" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -1)
	curl -sk --max-time 10 -b "$jar" -c "$jar" -o /dev/null --data-urlencode "csrf=$csrf" --data-urlencode "user=$user" \
		--data-urlencode "password=$pass" "$url/login"
}
for _ in $(seq 100); do login && break; sleep 0.2; done

hz=$(getconf CLK_TCK)
echo "minute,phase,rss_mb,cpu_pct,packets,kernel_drops,sensor_drops,inventory_drops,store_bulk_dropped,events,alerts_created,flows_open,devices,heap_note" >"$out/samples.csv"
prev_ticks=$(awk '{print $14+$15}' /proc/$lfapid/stat)
start=$(date +%s)
for ((m = 1; m <= total / 60; m++)); do
	wait_s=$((start + m * 60 - $(date +%s)))
	if [ "$wait_s" -gt 0 ]; then sleep "$wait_s"; fi
	kill -0 $lfapid 2>/dev/null || { echo "lfa exited at minute $m" >&2; break; }
	ticks=$(awk '{print $14+$15}' /proc/$lfapid/stat)
	rss=$(awk '/VmRSS/{print $2}' /proc/$lfapid/status)
	health=$(curl -sk --max-time 10 -b "$jar" -c "$jar" "$url/api/v1/health" || true)
	# A session ends dashboard.session_max (12 h) after sign-in, and the API
	# then answers 401 with a JSON error. So anything but the health report
	# means: sign in again and ask once more.
	case "$health" in *'"stages"'*) ;; *) login || true; health=$(curl -sk --max-time 10 -b "$jar" -c "$jar" "$url/api/v1/health" || true) ;; esac
	# The phase of the minute just sampled, as the generator schedules it:
	# a burst is the last burst_for of each burst_every since it started.
	mid=$(($(date +%s) - 30 - gen_start))
	phase=typical
	be=$(secs "$burst_every"); bf=$(secs "$burst_for")
	if [ "$be" -gt 0 ] && [ $((mid % be)) -ge $((be - bf)) ]; then phase=burst; fi
	printf '%s' "$health" | python3 -I -c '
import json,sys
m,phase,rss,dt,hz=sys.argv[1:6]
try: h=json.load(sys.stdin)["stages"]
except Exception: h={}
s=h.get("sensor",{}); inv=h.get("inventory",{}); st=h.get("store",{}); t1=h.get("tier1",{}); d=h.get("dispatcher",{})
cpu=float(dt)/float(hz)/60*100
print(",".join(str(x) for x in [m,phase,round(int(rss)/1024,1),round(cpu,1),s.get("packets_read",""),s.get("kernel_drops",""),
  s.get("events_dropped",""),inv.get("events_dropped",""),st.get("bulk_dropped",""),t1.get("events",""),d.get("created",""),
  s.get("flows_open",""),inv.get("devices",""),""]))' "$m" "$phase" "$rss" "$((ticks - prev_ticks))" "$hz" >>"$out/samples.csv"
	prev_ticks=$ticks
done

kill $genpid 2>/dev/null || true
wait $genpid 2>/dev/null || true
kill -TERM $lfapid 2>/dev/null || true
wait $lfapid 2>/dev/null || true
trap - EXIT

python3 -I - "$out" <<'PY' | tee "$out/summary.txt"
import csv,json,re,sys
out=sys.argv[1]
rows=list(csv.DictReader(open(out+"/samples.csv")))
def f(r,k):
    try: return float(r[k])
    except: return None
rss=[f(r,"rss_mb") for r in rows if f(r,"rss_mb") is not None]
def cpu(phase): 
    v=[f(r,"cpu_pct") for r in rows if r["phase"]==phase and f(r,"cpu_pct") is not None]
    return (sum(v)/len(v), max(v)) if v else (0,0)
def drops(phase):
    pk=dr=0.0
    for a,b in zip(rows,rows[1:]):
        if b["phase"]!=phase: continue
        try:
            pk+=float(b["packets"])-float(a["packets"]); dr+=float(b["kernel_drops"])-float(a["kernel_drops"])
        except: pass
    return dr/(pk+dr)*100 if pk+dr else 0.0
startup=""; stop={}
for line in open(out+"/lfa.log"):
    if '"msg":"pipeline running"' in line and not startup:
        startup=json.loads(line).get("startup","")
    if '"msg":"stopping"' in line:
        stop=json.loads(line)
counted=[r for r in rows if r.get("packets")]
last=counted[-1] if counted else {}
rates=[float(m) for m in re.findall(r" ([0-9.]+) Mbit/s", open(out+"/trafficgen.log").read())]
if rates:
    mid=(max(rates)+min(rates))/2
    lo=[r for r in rates if r<mid] or rates; hi=[r for r in rates if r>=mid]
    print(f"generator achieved, Mbit/s: typical mean {sum(lo)/len(lo):.1f}, burst mean {sum(hi)/len(hi):.1f} (min {min(hi):.1f})")
print(f"minutes sampled: {len(rows)}")
if len(counted)<len(rows):
    print(f"warning: only {len(counted)} of {len(rows)} minutes have LFA's counters (its dashboard did not answer); the drop rates below cover those minutes only")
print(f"startup to capturing: {startup}")
if rss: print(f"RSS MB: start {rss[0]}, max {max(rss)}, end {rss[-1]}")
for ph in ("typical","burst"):
    a,m=cpu(ph); print(f"CPU % of one core, {ph}: mean {a:.1f}, max {m:.1f}; kernel drops {drops(ph):.4f}%")
if stop:
    # LFA's own totals as it stopped: the whole run, whatever was sampled.
    s=stop.get("stats",{}); inv=stop.get("inventory",{})
    end={"packets":s.get("packets_read"),"kernel_drops":s.get("kernel_drops"),"sensor_drops":s.get("events_dropped"),
         "inventory_drops":inv.get("events_dropped"),"store_bulk_dropped":stop.get("store",{}).get("bulk_dropped"),
         "events":stop.get("tier1",{}).get("events"),"alerts_created":stop.get("dispatcher",{}).get("created"),"devices":inv.get("devices")}
    print("end counters (LFA's totals at shutdown):", end)
else:
    print("end counters (last sample; LFA logged no totals at shutdown):", {k: last.get(k) for k in ("packets","kernel_drops","sensor_drops","inventory_drops","store_bulk_dropped","events","alerts_created","devices")})
PY
