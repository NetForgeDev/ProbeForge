<div align="center">

# ProbeForge

**Modular, high-precision network & edge IP scanner (IPv4 & IPv6) built with Rust, Tauri v2, and React.**

[![Release](https://img.shields.io/github/v/release/NetForgeDev/ProbeForge?style=flat-square&color=10b981)](https://github.com/NetForgeDev/ProbeForge/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/NetForgeDev/ProbeForge/ci.yml?style=flat-square&label=CI)](https://github.com/NetForgeDev/ProbeForge/actions)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg?style=flat-square)](LICENSE)
[![Built with Rust](https://img.shields.io/badge/Rust-Workspace-orange.svg?style=flat-square)](Cargo.toml)
[![Tauri v2](https://img.shields.io/badge/Tauri-v2-24C8DB.svg?style=flat-square)](crates/nf-desktop)

**English** · [فارسی (Persian)](README.fa.md)

</div>

---

## Overview

**ProbeForge** goes beyond naive ICMP pings or TCP port checks. It verifies candidate edge endpoints through a multi-stage funnel pipeline—measuring real TLS/SNI handshakes, `/cdn-cgi/trace` Keep-Alive jitter & PoP location, bidirectional download/upload throughput, WebSocket `HTTP 101` upgrades, and optional live verification through a pooled **`patterniha/Xray-core`** engine.

Designed with a **plugin-first architecture**, ProbeForge is ready to host additional scanner engines (such as WARP, DNS/DoH, or other CDN providers) as standalone crates without modifying the core orchestrator or UI.

---

## Key Features

- **Multi-Stage Funnel Accuracy**
  - **L4 TCP SYN-ACK RTT** (without relying on ICMP)
  - **TLS / SNI / ALPN** handshake verification using pure-Rust `rustls`
  - **`/cdn-cgi/trace` Keep-Alive Probes** measuring `p50`, `p95`, MAD jitter, drop rate, and PoP (`colo`) filtering (`Allow` / `Block` lists)
  - **Bidirectional Micro-Throughput** (streaming download & upload tests to catch throttled or zero-upload IPs)
  - **WebSocket Upgrade (`HTTP 101`)** verification without needing a full proxy config
- **Streaming Live `patterniha/Xray-core` Verification**
  - Runs a bounded background pooled Xray worker **concurrently** with Stages 1–3, streaming live `Core: OK` / `Fail` badges and tunnel TTFB/DL/UL metrics into the table
  - Supports **Xray-core v26.x** simplified flat `address`/`port` outbounds (`VLESS`, `VMess`, `Trojan`), `ws`, `httpupgrade`, `grpc`, `xhttp`/`splithttp`, `tcp`, plus `finalmask` (`fm`, `merge`, `oob`), `cipherSuites`, versioned `fp`, and `dialMode`
  - **Dual-Mode Outbound Editor:** Paste a share URI, convert `URI → JSON`, edit **Full Raw Outbound JSON** verbatim (preserving `decoy`, `xmux`, etc.), and test natively with `xray run -test`
  - **One-Click Core Installer:** Downloads `patterniha/Xray-core` directly from GitHub Releases with SHA-256 checksum verification
- **Whitelist Hunt & Continuous Scan Modes**
  - **1-per-`/24` coverage** across IPv4 CIDRs and active Cloudflare IPv6 `/48` prefixes
  - **Automatic `/24` neighbor expansion** upon finding a live IP, configurable `Stop After N Hits`, optional **`L4 Only`** fallback tagging when no SNI is allowlisted, and **Continuous Scan** until stopped
- **Modern Bilingual Desktop UI**
  - **English (`LTR`)** & **Persian (`RTL`)**, **6 curated themes** (*Linear Dark*, *Midnight Blue*, *Obsidian Emerald*, *Nord Frost*, *Crisp Light*, *Warm Paper*)
  - Quick status/PoP filters, export to **TXT**, **CSV**, **JSON**, and ready-to-import **Share URIs**, SQLite scan history (`nf-storage`), and non-intrusive GitHub update checker

---

## Architecture

ProbeForge is organized as a modular Cargo workspace following **Hexagonal (Ports & Adapters)** principles—see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/PLUGIN_SDK.md`](docs/PLUGIN_SDK.md):

| Crate / Folder | Responsibility |
| :--- | :--- |
| `crates/nf-core` | Domain models, events, errors, core traits (`Probe`, `IpSource`, `ProxyEngine`, `Scorer`, `Exporter`), and Plugin SDK (`ScannerPlugin`) |
| `crates/nf-config` | Settings schemas, presets, validation, and lossless `vless://`, `vmess://`, `trojan://` parser |
| `crates/nf-targets` | IPv4/IPv6 CIDR parsing, stratified & full-`/24` sampling, adaptive subnet pruning |
| `crates/nf-probes` | Modular probes (TCP, TLS, Edge Trace, Throughput, WS Upgrade, Multi-SNI pre-flight) |
| `crates/nf-scanner` | Multi-stage orchestrator, AIMD concurrency limiter, weighted scoring, and streaming Xray pipeline |
| `crates/nf-engines` | Pooled `patterniha/Xray-core` adapter, SHA-256 updater, and `xray -test` validator |
| `crates/nf-storage` | Namespaced SQLite persistence (`scan_sessions`, `hot_targets`, `plugin_kv`) |
| `crates/nf-export` | TXT, CSV, JSON, and Share URI exporters |
| `crates/nf-cli` | Cross-platform CLI (`probeforge scan`, `probeforge update-core`) |
| `crates/nf-desktop` | Thin Tauri v2 IPC bridge + native GitHub Releases updater |
| `ui/` | React 19 + TypeScript + Tailwind CSS v4 frontend |

---

## Quick Start

### Desktop App
Download the latest installer (`-setup.exe`, `.AppImage`, `.deb`, `.dmg`) or Windows portable `.exe` from [**Releases**](https://github.com/NetForgeDev/ProbeForge/releases).

### Build From Source
Prerequisites: **Rust** (stable), **Node.js 20+**, and Tauri v2 OS dependencies (`WebView2` on Windows, `libwebkit2gtk-4.1-dev` on Ubuntu/Debian).

```bash
# 1. Build frontend assets
cd ui && npm install && npm run build && cd ..

# 2. Run desktop app
cargo run -p nf-desktop --release
```

### CLI Usage
```bash
# Config-less multi-stage scan (IPv4 + IPv6)
cargo run -p nf-cli -- scan --ip-version dual --max-candidates 200 --top 20

# Download & SHA-256 verify patterniha/Xray-core
cargo run -p nf-cli -- update-core

# Real-core scan and export ready-to-import share URIs
cargo run -p nf-cli -- scan \
  --mode real-core \
  --uri "vless://..." \
  --xray-bin cores/xray-patterniha/xray.exe \
  --format share-uri \
  --output clean.txt
```

### Verification
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cd ui && npm run typecheck && npm run build
```

---

## Extending ProbeForge (Plugin SDK)

Want to add a new scanner engine (e.g., WARP, DNS/DoH, Fastly)? Read [`docs/PLUGIN_SDK.md`](docs/PLUGIN_SDK.md) and implement `nf_core::ScannerPlugin`—the UI form, table columns, exports, and SQLite storage namespace are generated automatically.

---

## Credits & License

- Optional real-core verification integrates [`patterniha/Xray-core`](https://github.com/patterniha/Xray-core) via external binary invocation (please respect its upstream `MPL-2.0` license when redistributing).
- **ProbeForge** is licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)** — see [`LICENSE`](LICENSE).