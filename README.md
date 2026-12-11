# weave

[![ci](https://github.com/Yashbhu/weave/actions/workflows/ci.yml/badge.svg)](https://github.com/Yashbhu/weave/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

Weave is a peer-to-peer Layer-3 overlay network written in Rust. Peers build a
virtual network on top of the physical one and exchange IP packets without a
direct link between them.

It ships the UDP transport, a two-node TUN overlay, multi-hop routing with
static routes, topology-driven routing with automatic failover, authenticated
endpoint migration with relay fallback, and a hardening pass (correctness and
security fixes, fault injection, lifecycle probing, rate limiting, fuzzing,
benchmarks). Peers exchange link state, calculate routes with Dijkstra, switch
to an alternate path when a link fails, authenticate each other with a Noise IK
handshake, encrypt control messages, migrate a peer's UDP endpoint when an
authenticated message says it moved, and fall back to a relay when a direct
path is dead.

## Performance

Measured on Apple Silicon with macOS 15.8.3 and Rust 1.95.0 at `196bdee`.
The tables report the median of five runs of `cargo bench --locked --bench baseline`.

### Hot paths (ns/op)

| Path | 64 B | 512 B | 1,400 B |
| --- | ---: | ---: | ---: |
| Wire encode + decode | 35.0 | 75.2 | 50.4 |
| Wire decode only | 3.1 | 2.7 | 2.0 |
| Packet validation | 2.7 | 2.3 | 2.2 |
| Hop-limit decrement | 28.2 | 63.1 | 41.6 |

Lookup in a table of 1,000 host routes took 652.3 ns. The Noise record
layer sealed a 96-byte control message in 1.28 µs and opened it in
0.47 µs. Route recomputation on a 128-node chain took 28.7 µs.

### Loopback forwarding

At a packet size of 1,400 bytes, Weave forwarded **2.62 Gbps direct** and
**691 Mbps over two hops**. The benchmark uses UDP loopback and simulated TUN
interfaces, with one forwarding peer in the two-hop path. Latency is one-way
from packet injection to delivery. Throughput counts delivered IP packet bytes
and excludes UDP and overlay headers.

| Path | IP packet size | One-way median | One-way p95 | Packets/s | Mbps |
| --- | ---: | ---: | ---: | ---: | ---: |
| Direct | 64 B | 21.7 µs | 51.3 µs | 272,932 | 139.7 |
| Direct | 512 B | 19.0 µs | 33.6 µs | 238,539 | 977.1 |
| Direct | 1,400 B | 18.5 µs | 32.1 µs | 234,230 | 2,623.4 |
| Two hops | 64 B | 31.3 µs | 46.5 µs | 59,952 | 30.7 |
| Two hops | 512 B | 32.1 µs | 84.2 µs | 57,211 | 234.3 |
| Two hops | 1,400 B | 35.2 µs | 108.5 µs | 61,696 | 691.0 |

Across the five runs with 1,400-byte packets, throughput ranged from
1,714.6 to 2,735.0 Mbps direct and 556.8 to 711.3 Mbps over two hops. See
[the benchmark runbook](BENCHMARKING.md) for methodology and real-network tests.

## Quick start

```sh
cargo build --release
```

Two nodes on loopback (message mode):

```sh
# terminal 1
cargo run --release -- --bind 127.0.0.1:4000 --peer 127.0.0.1:4001

# terminal 2
cargo run --release -- --bind 127.0.0.1:4001 --peer 127.0.0.1:4000
```

Two nodes with a TUN overlay (root required for the TUN device):

```sh
# terminal 1
sudo ./target/release/weave \
  --bind 0.0.0.0:4000 \
  --tun --address 10.77.0.1 --peer-address 10.77.0.2

# terminal 2
sudo ./target/release/weave \
  --bind 0.0.0.0:4001 \
  --tun --address 10.77.0.2 --peer-address 10.77.0.1

# then, from either side
ping 10.77.0.1
```

### Authenticated, encrypted control sessions

Generate a keypair per node, then pass each node its own private key
(`--identity`) and every neighbour's public key (`--peer-key`):

```sh
cargo run --release --bin weave -- --tun ... --identity <HEX>
cargo run --release --bin weave -- --tun ... --peer-key 10.77.0.1=<HEX>
```

With `--identity` set, every neighbour must have a `--peer-key` entry. Control
messages are encrypted with Noise IK; session keys are rotated. Data-plane
packets are not yet encrypted.

### Multi-hop and failover

Static routes:

```sh
--route 10.77.0.3=203.0.113.7:4000
```

Dynamic topology (link-state, Dijkstra, automatic failover):

```sh
--neighbor 10.77.0.2=203.0.113.9:4000
```

Relay fallback (run any reachable node as a relay with `--serve-relay`, and
point unreachable neighbours at it with `--relay <ADDR:PORT>`).

## Benchmarks

### Loopback micro-benchmarks

```sh
cargo bench --bench baseline
```

### weave-netbench (application-level, real or emulated networks)

An echo benchmark that measures RTT, throughput, and loss end-to-end. When run
through the overlay it traverses the TUN data plane, so it reflects what a real
application sees:

```sh
# echo server on its overlay address (root)
sudo ./target/release/weave --bind 0.0.0.0:4000 \
  --tun --address 10.77.0.1 --peer-address 10.77.0.2

# probe (root not required)
./target/release/weave-netbench probe \
  --target 10.77.0.1:4000 \
  --sizes 64,512,1200,1400 \
  --runs 5 --warmup 1 --csv results.csv
```

```text
payload   rtt_median     rtt_p95  rtt_loss    thr_pkt/s   thr_mbps  thr_loss
   64B      40.0us      77.6us     0.00%     105776.7      54.16     0.00%
  512B      33.8us     157.3us     0.00%      92560.0     379.13     0.00%
 1400B      31.6us      97.5us     0.00%      92476.7    1035.74     0.00%
```

See [BENCHMARKING.md](BENCHMARKING.md) for the full methodology: baselines
(iperf3, ping), multi-hop and relay scenarios, `tc netem` impairment tests
(1%/5% loss, 50/100 ms delay, partition-and-heal), and the reproducibility
checklist.

## CLI

```text
--bind <ADDR:PORT>      local UDP address to bind (required)
--peer <ADDR:PORT>      peer endpoint, repeatable (message mode)
--tun                   run the TUN overlay instead of message mode
--tun-name <NAME>       requested TUN interface name (with --tun)
--address <IP>          this node's overlay address (with --tun)
--peer-address <IP>     the peer's overlay address (with --tun)
--route <P=ADDR:PORT>   static route, repeatable (with --tun)
--neighbor <IP=ADDR:PORT> topology neighbour, repeatable; enables dynamic
                        routing and automatic failover (with --tun)
--heartbeat-ms <N>      control-plane heartbeat interval (with --tun)
--link-timeout-ms <N>   how long a silent neighbour is trusted (with --tun)
--identity <HEX>        this node's long-term private key; enables
                        authenticated, encrypted control sessions (with --tun)
--peer-key <IP=HEX>     a neighbour's static public key, repeatable; required
                        for every neighbour when --identity is set (with --tun)
--relay <ADDR:PORT>     relay to fall back to when a neighbour is unreachable
                        (with --tun)
--serve-relay           forward relay envelopes; run as a relay (with --tun)
--control-rate-limit <N> control messages per second accepted from one source
                        (default 32; 0 disables; with --tun)
--mtu <N>               overlay MTU (default 1420; with --tun)
--queue-depth <N>       packets buffered per direction (default 1024; with --tun)
-h, --help              print help
-V, --version           print version
```

## Wire format

Each datagram is a small frame: a 3-byte header (version + 16-bit big-endian
payload length) followed by the payload. Largest datagram: 1500 bytes
(`MAX_DATAGRAM_SIZE`); largest payload: 1497 bytes. On receive, anything that
isn't a valid frame is dropped, not fatal.

## Development

```sh
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo bench --bench baseline
```

Tests live beside the modules in `src/` and in `tests/` (`transport.rs`,
`routing.rs`, `topology.rs`, `connectivity.rs`, `fuzz.rs`, and the root-only
`tun_open.rs`). They use random free ports, a fake TUN, and short timeouts.
`topology.rs` includes deterministic no-sleep simulations of failover and of a
full partition-and-heal; `fuzz.rs` is a deterministic mutational fuzzer over
every wire-facing decoder.

## Not done yet

- data-plane packets are not encrypted; only control-plane traffic is
- authentication is per-peer Noise IK, but a compromised long-term key is not
  detected (no rotation or revocation)
- no delivery, ordering, or duplicate protection
- peer addresses are set by hand, no discovery
- convergence is eventual, not instantaneous or strongly consistent
- NAT traversal is heuristic (advertised endpoint candidates plus relay
  fallback), not a full ICE-style negotiation

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
