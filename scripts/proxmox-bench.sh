#!/usr/bin/env bash
# Throughput and bufferbloat of a leatos VM, run ON a Proxmox VE host (docs/proxmox.md §1.3).
#
# Needs: two bridges without ports (BR_WAN, BR_LAN: the test ISP and the test LAN), iperf3,
# dnsmasq, python3 (perf optional: `forward` then lists the VM's top exits). Uses network
# namespaces "isp" (203.0.113.1, DHCP for the router's WAN, iperf3 server) and "cli"
# (192.168.1.50, behind the router's default LAN 192.168.1.1), replacing earlier ones, and
# VMIDs VMID / VMID+1, destroying what is there. Images: `build-image.sh --uefi` (copied to the
# host); the router's shaping comes from the image (`--cmdline "shape_up=… shape_down=…"`).
#
#   scripts/proxmox-bench.sh forward LABEL:IMAGE ...
#     Per image: 4-stream TCP down / up, UDP (1400 B) delivered at 900 Mbit/s and 2 Gbit/s
#     offered, then a ping through the router (it must still forward).
#   scripts/proxmox-bench.sh bloat SHAPED_IMAGE UNSHAPED_IMAGE
#     An emulated bloated line: the test ISP behind tbf at DOWN_MBIT / UP_MBIT with a FIFO of
#     BUF_MS. Per image RUNS runs of idle / 4-stream TCP download / upload (DUR s each), ping
#     every 0.1 s, the line's backlog sampled every 0.2 s. Shape the first image below the line
#     rate. The unshaped image is the negative control: its added latency must be large and the
#     line's queue full, while the shaped one keeps the line's queue near empty.
#
# Environment: VMID (960), BR_WAN (vmbr8), BR_LAN (vmbr9), AFFINITY (1-3, the VM's 3 cores),
# PIN (load generators, default "taskset -c 0"; empty = unpinned, needed above ~200 Mbit/s),
# DOWN_MBIT (100), UP_MBIT (20), BUF_MS (200), BURST (16k; 256k at 900 Mbit/s), RUNS (3),
# IDLE (10), DUR (15).
set -u
VMID=${VMID:-960}
BR_WAN=${BR_WAN:-vmbr8}
BR_LAN=${BR_LAN:-vmbr9}
AFFINITY=${AFFINITY:-1-3}
PIN=${PIN-taskset -c 0}
DOWN_MBIT=${DOWN_MBIT:-100}
UP_MBIT=${UP_MBIT:-20}
BUF_MS=${BUF_MS:-200}
BURST=${BURST:-16k}
RUNS=${RUNS:-3}
IDLE=${IDLE:-10}
DUR=${DUR:-15}
ISP=203.0.113.1
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"; pkill -F "$WORK/iperf3.pid" 2>/dev/null' EXIT

in_isp() { ip netns exec isp "$@"; }
in_cli() { ip netns exec cli "$@"; }

setup_ns() { # shaped line? (1 = tbf on both directions)
  pkill -f "dnsmasq --interface=isp0" 2>/dev/null; pkill -f "iperf3 -s -D --pidfile $WORK" 2>/dev/null
  ip netns del isp 2>/dev/null; ip netns del cli 2>/dev/null
  ip link del isp0h 2>/dev/null; ip link del cli0h 2>/dev/null
  ip netns add isp; ip netns add cli
  ip link add isp0h type veth peer name isp0 netns isp
  ip link add cli0h type veth peer name cli0 netns cli
  ip link set isp0h master "$BR_WAN" up; ip link set cli0h master "$BR_LAN" up
  ip -n isp addr add $ISP/24 dev isp0; ip -n isp link set isp0 up; ip -n isp link set lo up
  ip -n cli addr add 192.168.1.50/24 dev cli0; ip -n cli link set cli0 up; ip -n cli link set lo up
  ip -n cli route add default via 192.168.1.1
  if [[ $1 == 1 ]]; then
    # The bloated line: a rate limit and a FIFO holding BUF_MS at that rate. Download leaves
    # isp0 (inside isp), upload leaves isp0h (host side, towards isp).
    in_isp tc qdisc replace dev isp0 root tbf rate "${DOWN_MBIT}mbit" burst "$BURST" \
      limit $((DOWN_MBIT * 125 * BUF_MS))
    tc qdisc replace dev isp0h root tbf rate "${UP_MBIT}mbit" burst "$BURST" \
      limit $((UP_MBIT * 125 * BUF_MS))
  fi
  in_isp dnsmasq --interface=isp0 --bind-interfaces --port=0 \
    --dhcp-range=203.0.113.10,203.0.113.50,1h --dhcp-option=3,$ISP \
    --pid-file="$WORK/dnsmasq.pid" --log-facility="$WORK/dnsmasq.log"
  iperf_server
}

iperf_server() { # a fresh server (a client cut off mid-test can leave it "busy")
  pkill -F "$WORK/iperf3.pid" 2>/dev/null; sleep 0.5
  in_isp $PIN iperf3 -s -D --pidfile "$WORK/iperf3.pid"; sleep 0.5
}

boot_vm() { # vmid image name -> 0 once the router forwards
  qm stop "$1" >/dev/null 2>&1; qm destroy "$1" --purge >/dev/null 2>&1
  qm create "$1" --name "$3" --machine q35 --bios seabios --cpu host --cores 3 --memory 1024 \
    --balloon 0 --affinity "$AFFINITY" --net0 "virtio,bridge=$BR_WAN,firewall=0" \
    --net1 "virtio,bridge=$BR_LAN,firewall=0" --serial0 socket --vga serial0 --tablet 0 \
    --ostype other >/dev/null || return 1
  qm importdisk "$1" "$2" local-lvm >/dev/null 2>&1 || return 1
  qm set "$1" --virtio0 "local-lvm:vm-$1-disk-0" >/dev/null
  qm set "$1" --boot order=virtio0 >/dev/null # separately: with the disk, Proxmox replaces it
  qm start "$1" || return 1
  local i=0
  until in_cli ping -c1 -W1 $ISP >/dev/null 2>&1; do
    i=$((i + 1)); [[ $i -gt 90 ]] && { echo "$3: the router never forwarded"; return 1; }; sleep 1
  done
  sleep 5
}

tcp() { # [-R] -> Mbit/s received
  iperf_server
  in_cli timeout 30 $PIN iperf3 -c $ISP $1 -P 4 -t 10 -J 2>/dev/null | python3 -c '
import json, sys
try: print("%.0f" % (json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"] / 1e6))
except Exception: print("ERR")'
}

udp() { # rate [-R] -> Mbit/s delivered
  iperf_server
  in_cli timeout 30 $PIN iperf3 -c $ISP -u -b "$1" -l 1400 $2 -t 8 -J 2>/dev/null | python3 -c '
import json, sys
try:
    e = json.load(sys.stdin)["end"]["sum"]
    print("%.0f" % (e["bits_per_second"] * (1 - e["lost_percent"] / 100) / 1e6))
except Exception: print("ERR")'
}

forward() {
  setup_ns 0
  local v label img pid
  for v in "$@"; do
    label=${v%%:*}; img=${v#*:}
    boot_vm "$VMID" "$img" "bench-$label" || { qm stop "$VMID" >/dev/null 2>&1; continue; }
    echo "$label: TCP down $(tcp -R) up $(tcp '') | UDP@900M down $(udp 900M -R) up $(udp 900M '')" \
      "| UDP@2G down $(udp 2G -R) up $(udp 2G '') Mbit/s"
    if command -v perf >/dev/null; then
      pid=$(cat "/var/run/qemu-server/$VMID.pid")
      iperf_server
      (in_cli timeout 15 $PIN iperf3 -c $ISP -u -b 900M -l 1400 -R -t 8 >/dev/null 2>&1 &)
      sleep 2
      (cd "$WORK" || exit; perf kvm stat record -o perf.data.guest -p "$pid" sleep 3 >/dev/null 2>&1
        perf kvm stat report --event=vmexit --stdio 2>&1 | # the table goes to stderr
        grep -E '^ +[A-Z_]+ +[0-9]' | head -4 | sed 's/^/  exits (3 s, UDP 900M down):/')
      sleep 4
    fi
    echo "  after: ping $(in_cli ping -c2 -q $ISP | grep -o '[0-9]* received')"
    qm stop "$VMID" >/dev/null 2>&1
  done
}

tbf_stat() { # down|up word -> that counter of the line's qdisc (dropped / backlog)
  if [[ $1 == down ]]; then in_isp tc -s qdisc show dev isp0; else tc -s qdisc show dev isp0h; fi |
    grep -o "$2 [0-9]*" | head -1 | tr -dc 0-9
}

phase() { # label idle|down|up seconds -> one line
  local label=$1 dir=$2 secs=$3 tput=0 d0=0 d1=0 sp pp
  : > "$WORK/backlog"
  in_cli ping -n -i 0.1 -w "$secs" $ISP > "$WORK/ping" 2>&1 & pp=$!
  if [[ $dir != idle ]]; then
    d0=$(tbf_stat "$dir" dropped)
    (while :; do tbf_stat "$dir" backlog >> "$WORK/backlog"; echo >> "$WORK/backlog"; sleep 0.2
     done) & sp=$!
    local r=""; [[ $dir == down ]] && r=-R
    iperf_server
    tput=$(in_cli $PIN iperf3 -c $ISP $r -P 4 -t "$secs" -J 2>/dev/null | python3 -c '
import json, sys
try: print("%.1f" % (json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"] / 1e6))
except Exception: print("ERR")')
    kill "$sp" 2>/dev/null; wait "$sp" 2>/dev/null
    d1=$(tbf_stat "$dir" dropped)
  fi
  wait "$pp"
  python3 - "$label" "$dir" "$tput" "$((d1 - d0))" "$WORK/ping" "$WORK/backlog" <<'EOF'
import re, statistics, sys
label, dirn, tput, drops, pingf, blf = sys.argv[1:]
text = open(pingf).read()
rtt = [float(m) for m in re.findall(r'time=([0-9.]+)', text)]
sent = re.search(r'(\d+) packets transmitted, (\d+) received', text)
loss = 100 * (1 - int(sent.group(2)) / int(sent.group(1))) if sent else -1
bl = [int(x) for x in open(blf).read().split() if x]
q = lambda p: statistics.quantiles(rtt, n=100)[p - 1] if len(rtt) > 2 else -1
print(f"{label:11} {dirn:4} n={len(rtt):3} p50={q(50):7.2f} p90={q(90):7.2f} "
      f"max={max(rtt or [-1]):7.2f} ms loss={loss:4.1f}% Mbit/s={tput:>6} line drops={drops:5} "
      f"line backlog max={max(bl or [0]) // 1000:5} kB avg={(sum(bl) // len(bl) if bl else 0) // 1000:5} kB")
EOF
}

bloat() { # shaped-image unshaped-image
  echo "== line ${DOWN_MBIT}/${UP_MBIT} Mbit/s, FIFO ${BUF_MS} ms, $RUNS runs ($(date '+%F %T'))"
  setup_ns 1
  local v name img r
  for v in "shaped:$1" "unshaped:$2"; do
    name=${v%%:*}; img=${v#*:}
    boot_vm "$VMID" "$img" "bloat-$name" || { qm stop "$VMID" >/dev/null 2>&1; continue; }
    for r in $(seq 1 "$RUNS"); do
      phase "$name#$r" idle "$IDLE"
      phase "$name#$r" down "$DUR"
      phase "$name#$r" up "$DUR"
    done
    qm stop "$VMID" >/dev/null 2>&1
  done
}

case "${1:-}" in
  forward) shift; [[ $# -ge 1 ]] || { echo "usage: $0 forward LABEL:IMAGE ..." >&2; exit 2; }
    forward "$@" ;;
  bloat) shift; [[ $# -eq 2 ]] || { echo "usage: $0 bloat SHAPED_IMAGE UNSHAPED_IMAGE" >&2; exit 2; }
    bloat "$@" ;;
  *) sed -n '2,25p' "$0"; exit 2 ;;
esac
