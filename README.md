# ProbeForge

High-precision, modular network & edge IP scanner (IPv4 & IPv6; starting with Cloudflare) built with **Rust** and **Tauri v2**, designed for accuracy under real-world network conditions, low resource usage, and clean future extensibility.

> Repository: [`NetForgeDev/ProbeForge`](https://github.com/NetForgeDev/ProbeForge)

## Highlights
- **Multi-Stage Funnel Accuracy:** TCP L4 -> TLS/SNI -> `/cdn-cgi/trace` (with `colo` filtering) -> Keep-Alive jitter -> **download & upload** micro-throughput -> optional WebSocket upgrade.
- **Config-less & Real-Core Modes:** Run fast accurate scans without any server config, or verify top candidates end-to-end with **VLESS / VMess / Trojan** through a pooled **`patterniha/Xray-core`** engine.
- **IPv4 & IPv6 Smart Sampling:** Stratified `/24` sampling, `/48`–`/64` IPv6 prefix sampling, and adaptive subnet pruning.
- **Weighted Composite Scoring:** Presets for *Balanced*, *Low Latency*, *High Throughput*, and *Upload Stability*, plus drift rechecks.
- **Modern UI:** Tauri v2 + React 19 + TypeScript + Tailwind CSS + shadcn/ui (Dark/Light, RTL/LTR ready for Persian & English).
- **Extensible Workspace:** Trait-based Rust architecture ready for future modules like **Cloudflare WARP** and additional proxy engines.

## Repository Layout
See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full design and [`AGENTS.md`](AGENTS.md) for AI coding agent conventions.

## Quick Start

### CLI
```bash
# Config-less multi-stage scan (IPv4/IPv6)
cargo run -p nf-cli -- scan --ip-version dual --max-candidates 200 --top 20

# Download & SHA-256 verify patterniha/Xray-core automatically
cargo run -p nf-cli -- update-core

# Real-core scan and export ready-to-import share URIs
cargo run -p nf-cli -- scan \
  --mode real-core \
  --uri "vless://..." \
  --xray-bin cores/xray-patterniha/xray.exe \
  --format share-uri \
  --output clean.txt
```

### Desktop App (Tauri v2)
```bash
cd ui && npm install && npm run build && cd ..
cargo run -p nf-desktop
```

### Verification
```bash
cargo fmt --all -- --check
cargo clippy --workspace --exclude nf-desktop --all-targets -- -D warnings
cargo test --workspace --exclude nf-desktop
```

## Credits & License
- External core integration supports [`patterniha/Xray-core`](https://github.com/patterniha/Xray-core) (external binary invocation; respect its upstream MPL-2.0 license if redistributed).
- ProbeForge is released under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)** — see [`LICENSE`](LICENSE).