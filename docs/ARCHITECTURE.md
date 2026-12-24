# ProbeForge Architecture

ProbeForge follows **Hexagonal (Ports & Adapters)** architecture inside a Rust Cargo workspace so scanning precision, UI polish, and future protocol support (e.g., WARP, HTTP/3, additional cores) evolve independently.

## Design Principles
- **Composition & Traits over Inheritance:** Core contracts live in `nf-core` as traits (`IpSource`, `Probe`, `ProxyEngine`, `Scorer`, `Exporter`).
- **DRY Pipeline Orchestration:** A single funnel orchestrator in `nf-scanner` drives every scan mode using configured stages.
- **Explicit Cancellation & Bounded Resources:** Every stage receives a `tokio_util::sync::CancellationToken` and runs under an adaptive concurrency limiter (token bucket + AIMD backoff).

## Multi-Stage Scanning Funnel

```text
Candidate Generator (IPv4 /24 stratified, IPv6 /48-/64 random, Adaptive Subnet Pruner)
   │
   ▼
Stage 0 — Pre-flight Calibration (IPv6 reachability, baseline latency)
   │
   ▼
Stage 1 — L4 Reachability (TCP SYN-ACK RTT on configured ports; ICMP optional)
   │
   ▼
Stage 2 — TLS Handshake (target SNI, ALPN, cipherSuites, optional fragmentation)
   │
   ▼
Stage 3 — Config-less Deep Probes
   ├─ /cdn-cgi/trace (colo code extraction + colo allow/block filtering)
   ├─ Keep-Alive RTT stability (p50, p95, jitter/MAD, drop rate)
   ├─ Micro Download + Micro Upload throughput (detects zero-upload / throttling)
   └─ Optional WebSocket Upgrade (HTTP 101) / HTTP/3 QUIC probe
   │
   ▼
Stage 4 — Real-Core Verification (Optional, via `patterniha/Xray-core` Pool)
   ├─ Pooled multi-inbound process (N local SOCKS5/HTTP -> N IP-bound outbounds)
   ├─ Preserves VLESS / VMess / Trojan, transport, Fragment, FinalMask, cipherSuites
   └─ Measures end-to-end TTFB, download, upload, and stability
   │
   ▼
Stage 5 — Drift Recheck & Composite Scoring (0–100)
```

## Composite Scoring Formula
Scores combine normalized weighted metrics so presets (*Balanced*, *Low Latency*, *High Throughput*, *Upload Stability*) simply swap weight profiles:

`score = w_latency * norm(p50_ms) + w_jitter * norm(jitter_ms) + w_dl * norm(dl_mbps) + w_ul * norm(ul_mbps) + w_stability * success_rate`

## Core Pool Strategy (`nf-engines`)
Spawning one `xray` process per IP wastes RAM/CPU and adds startup jitter. `nf-engines` batches top candidates into a managed shard pool (1–2 running processes) with dynamic multi-inbound/outbound routing rules, isolating failures per outbound without restarting the host process for every probe.

## Future Extension Points
- **Cloudflare WARP:** Implement a `warp` probe inside `nf-probes` (WireGuard handshake RTT / endpoint reachability) plus a dedicated preset in `nf-config`.
- **Additional Cores:** Implement `ProxyEngine` in `nf-engines` (e.g., `sing-box`).
- **Auto-Tuning:** Add a parameter matrix runner over Stage 4 to optimize Fragment / FinalMask / `cipherSuites` per ISP.
- **Additional Exporters:** Implement `Exporter` in `nf-export`.