#!/bin/bash
# Cross-version interop: controller + two Agents in network namespaces.
# usage: interop.sh CTL_BIN A_BIN B_BIN [label]
# For each transport the Edge is restricted to it, with the TCP proxy off and,
# on reliable transports, on; the script checks that the active Link uses it,
# that the overlay pings, and measures iperf3 TCP both ways.
set -u
CTL=$1; ABIN=$2; BBIN=$3; LABEL=${4:-run}
D=$(mktemp -d /tmp/gn-interop.XXXX)
PASS="interop-password-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
TOKEN="interop-api-token-$(head -c24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
API=https://10.250.0.1:8443
NETCIDR=100.96.0.0/24; OA=100.96.0.1; OB=100.96.0.2
PIDS=()
log() { echo "[$LABEL] $*" >&2; }
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  sleep 1
  for p in "${PIDS[@]}"; do kill -9 "$p" 2>/dev/null; done
  ip netns pids gn-a 2>/dev/null | xargs -r kill -9; ip netns pids gn-b 2>/dev/null | xargs -r kill -9
  ip link del v-a 2>/dev/null; ip link del v-b 2>/dev/null
  ip netns del gn-a 2>/dev/null; ip netns del gn-b 2>/dev/null; ip link del br-gn 2>/dev/null
}
trap cleanup EXIT

# --- topology ---
cleanup
ip link add br-gn type bridge && ip addr add 10.250.0.1/24 dev br-gn && ip link set br-gn up
for n in a b; do
  ip netns add gn-$n
  ip link add v-$n type veth peer name eth0 netns gn-$n
  ip link set v-$n master br-gn up
  ip -n gn-$n link set lo up
  ip -n gn-$n link set eth0 up
done
ip -n gn-a addr add 10.250.0.11/24 dev eth0
ip -n gn-b addr add 10.250.0.12/24 dev eth0
ip -n gn-a route add default via 10.250.0.1
ip -n gn-b route add default via 10.250.0.1

# --- controller ---
GRAPHNET_ADMIN_PASSWORD=$PASS GRAPHNET_API_TOKEN=$TOKEN "$CTL" server --data-dir "$D/ctl" --listen 10.250.0.1:8443 --tls-hosts 10.250.0.1 >"$D/ctl.log" 2>&1 & PIDS+=($!)
for i in $(seq 100); do [ -s "$D/ctl/ca.pem" ] && curl -s --cacert "$D/ctl/ca.pem" $API/api/v1/health >/dev/null && break; sleep 0.2; done
CA="$D/ctl/ca.pem"
get() { curl -s --cacert "$CA" -H "Authorization: Bearer $TOKEN" "$API$1"; }
rev() { get /api/v1/state | jq -r .revision; }
state() { get /api/v1/state; }
call() { # method path body; retries while Agent reports move the revision
  local out
  for _ in $(seq 20); do
    out=$(curl -s --cacert "$CA" -X "$1" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H "If-Match: \"$(rev)\"" -d "$3" "$API$2")
    echo "$out" | grep -q 'configuration changed' || break
    sleep 0.1
  done
  echo "$out"
}

# --- register Agents by public key and run them ---
for n in a b; do
  BIN=$ABIN; [ $n = b ] && BIN=$BBIN
  KEY=$("$BIN" agent genkey); echo "$KEY" > "$D/key-$n"
  PUB=$(GRAPHNET_PRIVATE_KEY=$KEY "$BIN" agent key 2>/dev/null)
  out=$(call POST /api/v1/agents "{\"name\":\"$n\",\"public_key\":\"$PUB\"}")
  echo "$out" | jq -e .revision >/dev/null || { log "register $n: $out"; exit 1; }
  ip netns exec gn-$n env GRAPHNET_PRIVATE_KEY="$KEY" "$BIN" agent run --server $API --ca "$CA" --data-dir "$D/$n" >"$D/agent-$n.log" 2>&1 & PIDS+=($!)
done
for i in $(seq 100); do [ "$(state | jq '[.agents[] | select(.name=="a" or .name=="b")] | length')" = 2 ] && break; sleep 0.2; done
AID=$(state | jq -r '.agents[] | select(.name=="a") | .id'); BID=$(state | jq -r '.agents[] | select(.name=="b") | .id')
for pair in "a $AID 10.250.0.11" "b $BID 10.250.0.12"; do
  set -- $pair
  call PATCH /api/v1/agents/$2 "{\"manual_endpoints\":[{\"id\":\"$(head -c16 /dev/urandom | od -An -tx1 | tr -d ' \n')\",\"transport\":\"quic\",\"url\":\"quic://$3:24752\",\"source\":\"manual\"},{\"id\":\"$(head -c16 /dev/urandom | od -An -tx1 | tr -d ' \n')\",\"transport\":\"ws\",\"url\":\"ws://$3:24752/gn\",\"source\":\"manual\"}]}" >/dev/null
done

NA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1; NB=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa2; NET=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb1; EDGE=ccccccccccccccccccccccccccccccc1
network() { # transport tcp_proxy
  cat <<EOF
{"id":"$NET","name":"interop","cidr":"$NETCIDR","mtu":1400,"tcp_proxy":${2:-false},"key_exchange":"${KEX:-x25519-mlkem768}","cipher":"${CIPHER:-aes-128-gcm}",
 "nodes":[{"id":"$NA","agent_id":"$AID","name":"a","address":"$OA"},{"id":"$NB","agent_id":"$BID","name":"b","address":"$OB"}],
 "edges":[{"id":"$EDGE","a":"$NA","b":"$NB","weight":1,"enabled":true,"transports":["$1"],"methods":{"ipv4_direct":true,"ipv6_direct":false,"hole_punch":false}}]}
EOF
}
out=$(call POST /api/v1/networks "$(network udp)"); echo "$out" | jq -e .revision >/dev/null || { log "create network: $out"; exit 1; }

# iperf3 binds the overlay address, which b has once it applied the network.
for i in $(seq 60); do ip -n gn-b addr show | grep -q " $OB/" && break; sleep 0.5; done
ip netns exec gn-b iperf3 -s -B $OB -D --logfile "$D/iperf-b.log" 2>/dev/null
RESULT=0
for run in "udp false" "tcp false" "tcp true" "ws false" "ws true" "quic false" "quic true"; do
  set -- $run; T=$1; PROXY=$2
  out=$(call PUT /api/v1/networks/$NET "$(network $T $PROXY)"); echo "$out" | jq -e .revision >/dev/null || { log "$T: put network: $out"; RESULT=1; continue; }
  ok=""
  for i in $(seq 60); do
    act=$(get /api/v1/telemetry | jq -r '[.. | objects | select(has("transport") and .active==true) | .transport] | unique | join(",")' 2>/dev/null)
    if [ "$act" = "$T" ] && ip netns exec gn-a ping -c1 -W1 $OB >/dev/null 2>&1; then ok=1; break; fi
    sleep 0.5
  done
  if [ -z "$ok" ]; then log "$T: FAIL (active=$act)"; RESULT=1; continue; fi
  rtt=$(ip netns exec gn-a ping -c5 -i0.2 -q $OB | awk -F/ '/rtt/{print $5}')
  up=$(ip netns exec gn-a timeout 20 iperf3 -c $OB -t 4 -J 2>/dev/null | jq -r '.end.sum_received.bits_per_second/1e9' 2>/dev/null)
  down=$(ip netns exec gn-a timeout 20 iperf3 -c $OB -t 4 -R -J 2>/dev/null | jq -r '.end.sum_received.bits_per_second/1e9' 2>/dev/null)
  MODE=packets; [ "$PROXY" = true ] && MODE=streams
  printf "[%s] %-5s %-7s ok  rtt_ms=%s  tcp_up_gbps=%.3f  tcp_down_gbps=%.3f\n" "$LABEL" "$T" "$MODE" "$rtt" "${up:-0}" "${down:-0}"
  [ -n "$up" ] && [ "$up" != null ] && [ -n "$down" ] && [ "$down" != null ] || RESULT=1
done
[ $RESULT = 0 ] || { log "logs kept in $D"; trap - EXIT; cleanup; exit 1; }
rm -rf "$D"
exit 0
