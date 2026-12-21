#!/bin/bash
# Real GraphNet in network namespaces for scripts/e2e/run.py: a controller on
# the host and one Agent per node, over kernel TCP Links with netem delay.
#
#   topo.sh up direct   a ==Link== b(gateway, SNAT 10.99.0.0/24) --- s(server 10.99.0.2)
#   topo.sh up relay    a ==c== b and a ==d== b (a-c-b preferred), no a-b Edge
#   topo.sh restart NODE BIN    run NODE's Agent on BIN
#   topo.sh down
#
# Each Agent's NIC delays 50 ms each way (100 ms RTT per Link) at 1 Gbit/s.
# Agents run BIN_<NODE> (BIN_A, BIN_B, ...), default BIN.
set -u
D=${HOME:?}/graphnet-e2e; API=https://10.253.0.1:8443; BR=br-e2e
ip4() { case $1 in a) echo 10.253.0.11;; b) echo 10.253.0.12;; c) echo 10.253.0.13;; d) echo 10.253.0.14;; esac; }
binof() { local v="BIN_${1^^}"; echo "${!v:-${BIN:-}}"; }

down() {
  for n in a b c d s; do ip netns pids e2e-$n 2>/dev/null | xargs -r kill -9; done
  [ -f $D/ctl.pid ] && kill -9 "$(cat $D/ctl.pid)" 2>/dev/null
  for n in a b c d s; do ip netns del e2e-$n 2>/dev/null; ip link del e2eh-$n 2>/dev/null; done
  ip link del $BR 2>/dev/null
  true
}

agent() { # agent NODE BIN: (re)start NODE's Agent on BIN
  local n=$1 bin=$2
  ip netns pids e2e-$n 2>/dev/null | while read -r p; do
    grep -q "agent" /proc/$p/cmdline 2>/dev/null && kill "$p"; done
  for _ in $(seq 50); do ip netns pids e2e-$n | while read -r p; do grep -q agent /proc/$p/cmdline 2>/dev/null && echo x; done | grep -q x || break; sleep 0.1; done
  echo "$bin" > $D/bin-$n
  ip netns exec e2e-$n env GODEBUG=madvdontneed=1 GRAPHNET_PRIVATE_KEY="$(cat $D/key-$n)" \
    "$bin" agent run --server $API --ca $D/ctl/ca.pem --data-dir $D/$n >>$D/agent-$n.log 2>&1 &
  disown
}

ready() { # wait until a reaches the server through the overlay
  for _ in $(seq 240); do
    T=$(ip -n e2e-a -br l | awk '/^gn/{print $1}')
    [ -n "$T" ] && ip -n e2e-a route replace 10.99.0.0/24 dev "$T" 2>/dev/null
    ip netns exec e2e-a ping -c1 -W1 10.99.0.2 >/dev/null 2>&1 && return 0
    sleep 0.5
  done
  echo "topo: a does not reach 10.99.0.2" >&2; tail -3 $D/agent-*.log >&2; return 1
}

up() {
  local topo=$1 nodes
  [ "$topo" = relay ] && nodes="a b c d" || nodes="a b"
  down; rm -rf $D; mkdir -p $D
  ip link add $BR type bridge && ip addr add 10.253.0.1/24 dev $BR && ip link set $BR up
  for n in $nodes; do
    ip netns add e2e-$n; ip link add e2eh-$n type veth peer name eth0 netns e2e-$n
    ip link set e2eh-$n master $BR up; ip -n e2e-$n link set lo up; ip -n e2e-$n link set eth0 up
    ip -n e2e-$n addr add "$(ip4 $n)"/24 dev eth0; ip -n e2e-$n route add default via 10.253.0.1
    ip netns exec e2e-$n tc qdisc add dev eth0 root netem delay 50ms rate 1gbit limit 100000
  done
  ip netns add e2e-s; ip -n e2e-s link set lo up
  ip link add e2es-b netns e2e-b type veth peer name eth0 netns e2e-s
  ip -n e2e-b addr add 10.99.0.1/24 dev e2es-b; ip -n e2e-b link set e2es-b up
  ip -n e2e-s addr add 10.99.0.2/24 dev eth0; ip -n e2e-s link set eth0 up; ip -n e2e-s route add default via 10.99.0.1

  local ctlbin; ctlbin=$(binof b)
  local PASS TOKEN; PASS="pw-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n')"; TOKEN="tok-$(head -c24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  GRAPHNET_ADMIN_PASSWORD=$PASS GRAPHNET_API_TOKEN=$TOKEN "$ctlbin" server --data-dir $D/ctl --listen 10.253.0.1:8443 --tls-hosts 10.253.0.1 >$D/ctl.log 2>&1 &
  echo $! > $D/ctl.pid; echo "$TOKEN" > $D/token
  for _ in $(seq 100); do [ -s $D/ctl/ca.pem ] && curl -s --cacert $D/ctl/ca.pem $API/api/v1/health >/dev/null && break; sleep 0.2; done
  get() { curl -s --cacert $D/ctl/ca.pem -H "Authorization: Bearer $TOKEN" "$API$1"; }
  rev() { get /api/v1/state | jq -r .revision; }
  call() { local out; for _ in $(seq 20); do
    out=$(curl -s --cacert $D/ctl/ca.pem -X "$1" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H "If-Match: \"$(rev)\"" -d "$3" "$API$2")
    [ -z "$out" ] && { sleep 0.5; continue; }
    echo "$out" | grep -q 'invalid If-Match\|configuration changed' && { sleep 0.3; continue; }; break; done; echo "$out"; }
  id() { head -c16 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

  declare -A AID NID
  local i=1
  for n in $nodes; do
    local key pub; key=$("$ctlbin" agent genkey); echo "$key" > $D/key-$n
    pub=$(GRAPHNET_PRIVATE_KEY=$key "$ctlbin" agent key 2>/dev/null)
    call POST /api/v1/agents "{\"name\":\"$n\",\"public_key\":\"$pub\"}" | jq -e .revision >/dev/null || { echo "register $n failed" >&2; return 1; }
    agent $n "$(binof $n)"
    NID[$n]=$(printf 'dddddddddddddddddddddddddddddd%02x' $i); i=$((i+1))
  done
  for _ in $(seq 100); do [ "$(get /api/v1/state | jq '[.agents[]] | length')" = "$(echo $nodes | wc -w)" ] && break; sleep 0.2; done
  for n in $nodes; do
    AID[$n]=$(get /api/v1/state | jq -r ".agents[] | select(.name==\"$n\") | .id")
    call PATCH /api/v1/agents/${AID[$n]} "{\"manual_endpoints\":[{\"id\":\"$(id)\",\"transport\":\"tcp\",\"url\":\"tcp://$(ip4 $n):24752\",\"source\":\"manual\"}]}" >/dev/null
  done
  local nodejs="" edgesjs="" addr=1
  for n in $nodes; do
    local extra=""
    [ $n = b ] && extra=",\"advertised_subnets\":[{\"prefix\":\"10.99.0.0/24\",\"gateway_mode\":\"snat\"}]"
    nodejs="$nodejs${nodejs:+,}{\"id\":\"${NID[$n]}\",\"agent_id\":\"${AID[$n]}\",\"name\":\"$n\",\"address\":\"100.98.0.$addr\"$extra}"
    addr=$((addr+1))
  done
  edge() { edgesjs="$edgesjs${edgesjs:+,}{\"id\":\"$(id)\",\"a\":\"${NID[$1]}\",\"b\":\"${NID[$2]}\",\"weight\":$3,\"enabled\":true,\"transports\":[\"tcp\"],\"methods\":{\"ipv4_direct\":true,\"ipv6_direct\":false,\"hole_punch\":false}}"; }
  if [ "$topo" = relay ]; then edge a c 1; edge c b 1; edge a d 3; edge d b 3; else edge a b 1; fi
  local out; out=$(call POST /api/v1/networks "{\"id\":\"$(id)\",\"name\":\"e2e\",\"cidr\":\"100.98.0.0/24\",\"mtu\":1400,\"tcp_proxy\":true,\"key_exchange\":\"x25519-mlkem768\",\"cipher\":\"aes-128-gcm\",\"nodes\":[$nodejs],\"edges\":[$edgesjs]}")
  echo "$out" | jq -e .revision >/dev/null || { echo "network: $out" >&2; return 1; }
  ready
}

case "${1:-}" in
  up) up "${2:-direct}" ;;
  down) down ;;
  restart) agent "$2" "$3"; ready ;;
  *) echo "usage: $0 up direct|relay | restart NODE BIN | down" >&2; exit 2 ;;
esac
