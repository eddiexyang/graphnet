# GraphNet

GraphNet is a centrally managed overlay network. Administrators define nodes
and the weighted edges between them; Agents maintain encrypted Links on those
edges, exchange link-state advertisements with their neighbours, route over the
shortest healthy paths, and fail over to the next path when a Link fails.

## Features

- **Encryption**: Noise IK handshakes authenticated by node identity keys and
renewed hourly. Supports `X25519`, `ML-KEM-768`, `ML-KEM-1024` and hybrid key
derivation (`X25519` + `ML-KEM-768` by default), and `AES-128-GCM`,
`AES-256-GCM` and `ChaCha20-Poly1305` cipher suites.
- **Connectivity**: Supports `UDP`, `TCP`, `WebSocket` and `WSS` over IPv4 and
IPv6, including through CDNs and reverse proxies, and NAT traversal with STUN
and UDP and TCP hole punching.
- **Routing**: Weighted multi-hop shortest paths with optional ECMP, computed by
the Agents from link state and independent of the controller.
- **Failover**: Agents probe every Link with heartbeats. A Link silent for half of the configurable failover time (6 s by default) is failed, and traffic moves to the next path within the rest. An edge that keeps failing is held out of routing for a while to keep a flapping Link from moving routes.
- **TCP proxy**: Optionally terminates TCP at the edge of the network and
carries its bytes to the exit as a reliable byte stream, with the overlay
providing reliability. This avoids TCP-over-TCP meltdown, and connections
survive Link failures and route changes.
- **High availability**: Controller state is replicated with Raft and survives
the loss of a minority of controllers. Agents fail over between controllers
and reach them through the overlay when no direct path works. Without any
controller, Agents keep routing from link state and restore their last
configuration from disk after a restart.
- **Performance**: On Linux, TUN offload (TSO and GRO) for TCP and batched UDP
with GSO; gather writes and compact framing on Links; zero-copy relaying of
stream data through each hop; and Links sized to the kernel's socket buffer
limits.
- **Subnets**: Nodes advertise external subnets and forward traffic to them with
SNAT, or leave forwarding to the host's own configuration.
- **Embedding**: Provides the Go package `github.com/eddiexyang/graphnet/client`
for running a client node inside an application, with a user-space network
stack instead of a TUN interface.
- **Observability**: The controller exports Prometheus metrics for Agents,
edges, Links and sessions, including RTT, loss, traffic, flaps and failures.
The web UI shows live topology and traffic, the active path between two
nodes with its latency, Link health and an event timeline; `graphnet agent status` shows an Agent's link-state database and routes.
- **Management**: Provides a web UI, a CLI, and Agent self-update with
rollback.

## Run the controller

`compose.yaml`:

```yaml
services:
  graphnet:
    image: ghcr.io/eddiexyang/graphnet:v0.2.13
    command: server --listen=0.0.0.0:8443 --data-dir=/data --tls-hosts=controller.example.com,203.0.113.10
    environment:
      - GRAPHNET_ADMIN_PASSWORD
    ports:
      - "8443:8443"
    volumes:
      - graphnet-data:/data
    restart: unless-stopped

volumes:
  graphnet-data:
```

```sh
GRAPHNET_ADMIN_PASSWORD='…' docker compose up -d
```

The `graphnet-data` volume holds the CA key and the configuration. The admin
password is read on first start only.

## Run a Linux agent

Create an invitation in **Agents → Enroll agent**, then:

```sh
sudo curl -fLo /usr/local/bin/graphnet \
  https://github.com/eddiexyang/graphnet/releases/download/v0.2.13/graphnet-v0.2.13-linux-amd64
sudo chmod +x /usr/local/bin/graphnet
GRAPHNET_PRIVATE_KEY="$(graphnet agent genkey)"
sudo GRAPHNET_PRIVATE_KEY="$GRAPHNET_PRIVATE_KEY" graphnet agent enroll \
  --invitation-file ./agent-invitation.txt --name laptop --data-dir /var/lib/graphnet-agent
sudo GRAPHNET_PRIVATE_KEY="$GRAPHNET_PRIVATE_KEY" graphnet agent service install --data-dir /var/lib/graphnet-agent
sudo graphnet agent service start
```

## Operations guide

### Performance

The kernel gives a Link the same share of a fair qdisc and of the shared TCP
memory as any other TCP connection. On hosts that carry Links, the following
settings keep Links from being starved:

- Place the Agent's port (24752) in a higher-priority qdisc band and use `fq`
  for the rest.
- Raise `net.core.rmem_max` and `wmem_max`, which Links use in full, to about
  1.5 times the Links' bandwidth-delay product (BDP), for example 16 MiB
  for 1 Gbit/s at 86 ms.
- Lower the `net.ipv4.tcp_rmem` and `tcp_wmem` autotuning maximum, particularly
  on hosts with little memory.

### Routing traffic into a GraphNet interface

GraphNet never installs routes to advertised subnets on hosts.
Packets that would loop are dropped and counted in
`graphnet_agent_loop_dropped_packets_total`.

To route traffic such as `0.0.0.0/0` into a GraphNet interface, keep the
Agent's own sockets out of it with one of:

- `--fwmark <mark>` (`GRAPHNET_FWMARK`) on Linux marks every socket the Agent
  opens.
- `--bind-interface auto|<name>` (`GRAPHNET_BIND_INTERFACE`) on macOS and
  Windows binds every socket to an interface; `auto` picks the interface of
  the default route outside GraphNet.

On Linux, with mark `0xca6c` and table `51820`:

```sh
ip route add default dev gn<id> table 51820
ip rule add not fwmark 0xca6c table 51820
ip rule add table main suppress_prefixlength 0
```

and the same with `ip -6` for IPv6.
