#!/bin/bash
# Behaviour of one build under load: controller + two Agents in network
# namespaces, one Edge restricted to TRANSPORT. Run it for two builds and
# compare the summary lines.
# usage: compare.sh BIN FLAVOR TRANSPORT CHURN
#   FLAVOR   base (no tcp_proxy setting) or new (tcp_proxy on reliable carriers)
#   CHURN    short connections to open and close before counting what is left
# Prints one line per measurement, prefixed with FLAVOR/TRANSPORT.
set -u
BIN=$1; FLAVOR=$2; T=$3; CHURN=${4:-0}
LOAD=$(dirname "$(readlink -f "$0")")/gnload.py
D=$(mktemp -d /tmp/gn-compare.XXXX)
PASS="compare-password-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
TOKEN="compare-api-token-$(head -c24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
API=https://10.250.0.1:8443
NETCIDR=100.96.0.0/24; OA=100.96.0.1; OB=100.96.0.2
PIDS=(); APIDS=()
out() { echo "[$FLAVOR/$T] $*"; }
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  sleep 1
  for p in "${PIDS[@]}"; do kill -9 "$p" 2>/dev/null; done
  ip netns pids gn-a 2>/dev/null | xargs -r kill -9; ip netns pids gn-b 2>/dev/null | xargs -r kill -9
  ip link del v-a 2>/dev/null; ip link del v-b 2>/dev/null
  ip netns del gn-a 2>/dev/null; ip netns del gn-b 2>/dev/null; ip link del br-gn 2>/dev/null
}
trap cleanup EXIT
cleanup
ip link add br-gn type bridge && ip addr add 10.250.0.1/24 dev br-gn && ip link set br-gn up
for n in a b; do
  ip netns add gn-$n
  ip link add v-$n type veth peer name eth0 netns gn-$n
  ip link set v-$n master br-gn up
  ip -n gn-$n link set lo up; ip -n gn-$n link set eth0 up
done
ip -n gn-a addr add 10.250.0.11/24 dev eth0; ip -n gn-b addr add 10.250.0.12/24 dev eth0
ip -n gn-a route add default via 10.250.0.1; ip -n gn-b route add default via 10.250.0.1

GRAPHNET_ADMIN_PASSWORD=$PASS GRAPHNET_API_TOKEN=$TOKEN "$BIN" server --data-dir "$D/ctl" --listen 10.250.0.1:8443 --tls-hosts 10.250.0.1 >"$D/ctl.log" 2>&1 & PIDS+=($!)
for i in $(seq 100); do [ -s "$D/ctl/ca.pem" ] && curl -s --cacert "$D/ctl/ca.pem" $API/api/v1/health >/dev/null && break; sleep 0.2; done
CA="$D/ctl/ca.pem"
get() { curl -s --cacert "$CA" -H "Authorization: Bearer $TOKEN" "$API$1"; }
rev() { get /api/v1/state | jq -r .revision; }
state() { get /api/v1/state; }
call() {
  local o
  for _ in $(seq 20); do
    o=$(curl -s --cacert "$CA" -X "$1" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H "If-Match: \"$(rev)\"" -d "$3" "$API$2")
    echo "$o" | grep -q 'configuration changed' || break
    sleep 0.1
  done
  echo "$o"
}
for n in a b; do
  KEY=$("$BIN" agent genkey)
  PUB=$(GRAPHNET_PRIVATE_KEY=$KEY "$BIN" agent key 2>/dev/null)
  call POST /api/v1/agents "{\"name\":\"$n\",\"public_key\":\"$PUB\"}" | jq -e .revision >/dev/null || { out "register $n failed"; exit 1; }
  ip netns exec gn-$n env GODEBUG=gctrace=1 GOTRACEBACK=all GRAPHNET_PRIVATE_KEY="$KEY" "$BIN" agent run --server $API --ca "$CA" --data-dir "$D/$n" >"$D/agent-$n.log" 2>&1 & PIDS+=($!); APIDS+=($!)
done
for i in $(seq 100); do [ "$(state | jq '[.agents[] | select(.name=="a" or .name=="b")] | length')" = 2 ] && break; sleep 0.2; done
AID=$(state | jq -r '.agents[] | select(.name=="a") | .id'); BID=$(state | jq -r '.agents[] | select(.name=="b") | .id')
for pair in "$AID 10.250.0.11" "$BID 10.250.0.12"; do
  set -- $pair
  call PATCH /api/v1/agents/$1 "{\"manual_endpoints\":[{\"id\":\"$(head -c16 /dev/urandom | od -An -tx1 | tr -d ' \n')\",\"transport\":\"quic\",\"url\":\"quic://$2:24752\",\"source\":\"manual\"},{\"id\":\"$(head -c16 /dev/urandom | od -An -tx1 | tr -d ' \n')\",\"transport\":\"ws\",\"url\":\"ws://$2:24752/gn\",\"source\":\"manual\"}]}" >/dev/null
done
PROXY=""
if [ "$FLAVOR" = new ]; then
  case $T in udp) PROXY=',"tcp_proxy":false';; *) PROXY=',"tcp_proxy":true';; esac
fi
NA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1; NB=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa2; NET=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb1; EDGE=ccccccccccccccccccccccccccccccc1
NETWORK="{\"id\":\"$NET\",\"name\":\"compare\",\"cidr\":\"$NETCIDR\",\"mtu\":1400$PROXY,\"key_exchange\":\"x25519\",\"cipher\":\"aes-128-gcm\",
 \"nodes\":[{\"id\":\"$NA\",\"agent_id\":\"$AID\",\"name\":\"a\",\"address\":\"$OA\"},{\"id\":\"$NB\",\"agent_id\":\"$BID\",\"name\":\"b\",\"address\":\"$OB\"}],
 \"edges\":[{\"id\":\"$EDGE\",\"a\":\"$NA\",\"b\":\"$NB\",\"weight\":1,\"enabled\":true,\"transports\":[\"$T\"],\"methods\":{\"ipv4_direct\":true,\"ipv6_direct\":false,\"hole_punch\":false}}]}"
call POST /api/v1/networks "$NETWORK" | jq -e .revision >/dev/null || { out "create network failed"; exit 1; }
for i in $(seq 120); do
  act=$(get /api/v1/telemetry | jq -r '[.. | objects | select(has("transport") and .active==true) | .transport] | unique | join(",")' 2>/dev/null)
  [ "$act" = "$T" ] && ip netns exec gn-a ping -c1 -W1 $OB >/dev/null 2>&1 && break
  sleep 0.5
done
[ "$act" = "$T" ] || { out "no $T Link (active=$act)"; exit 1; }
sleep 3

fds() { local n=0; for p in "${APIDS[@]}"; do n=$((n + $(ls /proc/$p/fd | wc -l))); done; echo $n; }
gclines() { cat "$D"/agent-*.log | grep -c '^gc '; }
# allocated MB in the GC cycles logged after line offset $1 of each Agent log
allocated() {
  local total=0
  for n in a b; do
    local from=$(( ${1}_$n + 1 ))
    total=$(( total + $(tail -n +$from "$D/agent-$n.log" | grep '^gc ' | grep -oE '[0-9]+->[0-9]+->[0-9]+ MB' | tr -- '->' '  ' | awk '{ if (seen) s += $1 - live; live = $3; seen = 1 } END { print s + 0 }') ))
  done
  echo $total
}
mark() { for n in a b; do eval "${1}_$n=$(wc -l < "$D/agent-$n.log")"; done; }

ip netns exec gn-b iperf3 -s -B $OB -D --logfile "$D/iperf-b.log"
ip netns exec gn-b python3 "$LOAD" serve $OB 7000 >"$D/serve.log" 2>&1 & SERVE=$!; PIDS+=($SERVE)
sleep 1
FD0=$(fds)

# Throughput and allocation per transferred byte, one stream.
mark P1
J=$(ip netns exec gn-a iperf3 -c $OB -t 6 -J 2>/dev/null)
bytes=$(echo "$J" | jq -r '.end.sum_received.bytes')
gbps=$(echo "$J" | jq -r '.end.sum_received.bits_per_second/1e9')
mb=$(allocated P1)
out "single_stream_gbps=$(printf %.3f "$gbps") alloc_mb_per_gb=$(echo "$mb $bytes" | awk '{printf "%.1f", $1/($2/1e9)}') gc_cycles=$(( $(gclines) - P1_a - P1_b ))"

# Fairness between parallel connections.
J=$(ip netns exec gn-a iperf3 -c $OB -t 6 -P 8 -J 2>/dev/null)
echo "$J" | jq -r '[.end.streams[].receiver.bits_per_second] | "fairness_jain=\((add*add)/(length*(map(.*.)|add)) | .*1000|round/1000) parallel8_gbps=\(add/1e9*1000|round/1000) min_stream_mbps=\(min/1e6|round) max_stream_mbps=\(max/1e6|round)"' | while read l; do out "$l"; done

# Flow control: a connection whose reader stopped takes a bounded number of
# bytes and does not slow another connection.
ip netns exec gn-a python3 "$LOAD" stall $OB 7000 3 >"$D/stall.log" 2>&1 & STALL=$!; PIDS+=($STALL)
for i in $(seq 60); do grep -q accepted "$D/stall.log" && break; sleep 0.5; done
out "$(cat "$D/stall.log")"
gbps=$(ip netns exec gn-a iperf3 -c $OB -t 4 -J 2>/dev/null | jq -r '.end.sum_received.bits_per_second/1e9')
out "beside_stalled_gbps=$(printf %.3f "$gbps")"

# Backlog: many concurrent connections next to the stalled one all finish.
out "$(ip netns exec gn-a python3 "$LOAD" burst $OB 7000 200 262144 60)"
kill $STALL 2>/dev/null

# Leaks: open and close connections, end every application connection,
# let everything settle, then count.
[ "$CHURN" -gt 0 ] && out "$(ip netns exec gn-a python3 "$LOAD" churn $OB 7000 $CHURN 16384 2>"$D/churn.log")"
# Connections an Agent refused or packets it dropped, by reason (new builds).
get /api/v1/telemetry | jq -r '.[] | "\(.agent_id[0:8]) " + ([.counters // {} | to_entries[] | select((.key | test("refused|peer_packets_dropped")) and .value > 0) | "\(.key)=\(.value)"] | join(" "))' | while read -r line; do out "counters $line"; done
kill $SERVE; ip netns exec gn-b pkill iperf3
# An ended connection waits up to 30 s for its far end's last delivery.
sleep ${SETTLE:-45}
out "fds_before=$FD0 fds_after=$(fds)"
for n in a b; do
  i=$([ $n = a ] && echo 0 || echo 1)
  kill -QUIT ${APIDS[$i]}; sleep 1
  out "agent_$n goroutines=$(grep -c '^goroutine ' "$D/agent-$n.log")"
  # Each goroutine by the first GraphNet function on its stack.
  awk '/^goroutine /{ g = 1; next } g && /eddiexyang\/graphnet/ && !/^\t/ { sub(/\([^()]*\)$/, ""); sub(/.*graphnet\//, ""); print; g = 0 }' "$D/agent-$n.log" | sort | uniq -c | sort -rn > "$D/g-$n.txt"
  head -6 "$D/g-$n.txt" | while read c f; do out "  agent_$n $c $f"; done
  cp "$D/g-$n.txt" /tmp/cmp/goroutines-$FLAVOR-$T-$n.txt
done
mkdir -p /tmp/cmp/logs/$FLAVOR-$T-$CHURN && cp "$D"/*.log /tmp/cmp/logs/$FLAVOR-$T-$CHURN/ 2>/dev/null
rm -rf "$D"
