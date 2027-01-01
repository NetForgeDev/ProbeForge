# AGENTS.md

ProbeForge (`NetForgeDev/ProbeForge`) is a high-precision, low-overhead extensible network & edge IP scanner (IPv4 & IPv6; starting with Cloudflare) built with a modular Rust Cargo workspace and a Tauri v2 desktop UI.

## Architecture & Workspace Map
- `crates/nf-core`: Domain models, errors, events, and core traits (`Probe`, `IpSource`, `ProxyEngine`, `Scorer`, `Exporter`). Zero UI or OS-process assumptions.
- `crates/nf-config`: Scan settings (`serde`), presets, validation, and share-link URI parsers (`vless://`, `vmess://`, `trojan://`).
- `crates/nf-targets`: Cloudflare IPv4/IPv6 CIDR parsing, stratified sampling, and adaptive subnet pruning.
- `crates/nf-probes`: Modular pipeline probes implementing `Probe` (TCP, TLS/SNI, `/cdn-cgi/trace`, download/upload throughput, WebSocket upgrade; future: QUIC/H3, WARP).
- `crates/nf-engines`: External proxy core adapters implementing `ProxyEngine` (default: `patterniha/Xray-core`).
- `crates/nf-scanner`: Multi-stage funnel orchestrator, AIMD concurrency limiter, drift recheck, and weighted scoring.
- `crates/nf-storage`: SQLite persistence for profiles, custom ranges, and scan history.
- `crates/nf-export`: Export adapters implementing `Exporter` (TXT, CSV, JSON, updated share URIs; future: Clash/Sing-box).
- `crates/nf-cli`: Thin CLI/TUI front-end over the shared engine.
- `crates/nf-desktop`: Tauri v2 IPC adapter (`scan_id`/`plugin_id`-tagged events, per-plugin `cancel_scan(plugin_id)`, `ResultsReplaced`, `get_default_settings`, `export_plugin_results`), plugin registry (`src/plugins.rs`), shared offline range store (`src/range_store.rs`), and GitHub Releases updater (`src/updater.rs`).
- `ui/`: React 19 + TypeScript + Tailwind CSS v4 frontend (6 themes, RTL/LTR i18n, dynamic `PluginView` + `DynamicSettingsForm` for registered plugins).

## Commands
- Rust format check: `cargo fmt --all -- --check`
- Rust strict lint: `cargo clippy --workspace --exclude nf-desktop --all-targets -- -D warnings`
- Rust tests: `cargo test --workspace --exclude nf-desktop`
- Frontend checks (in `ui/`): `npm run typecheck && npm run build`

## Invariants (Do / Don't)
- **DO** keep all networking, URI parsing, scoring, and process orchestration inside `crates/*`, never in `nf-desktop` or `ui/`.
- **DO** extend features (e.g., WARP, new proxy cores, new exporters) by implementing traits in `nf-core` rather than editing pipeline orchestration.
- **DO** build new scanner modules as standalone crates implementing `nf_core::ScannerPlugin` following `docs/PLUGIN_SDK.md`, and register them in `crates/nf-desktop/src/plugins.rs` (one line). `AppRail` and `PluginView` auto-render registered plugins and custom exports.
- **DO** thread `CancellationToken` through every async task, socket operation, and external subprocess.
- **DO** batch/throttle scan progress events before sending them over Tauri IPC and implement `ScannerPlugin::sanitize_settings_for_history` to strip any nested secrets before SQLite persistence.
- **DO** test both download and upload directions when scoring candidates; never sort solely by ICMP/TCP ping.
- **DON'T** spawn one `xray` process per candidate IP; use the pooled multi-inbound architecture inside `nf-engines`.
- **DON'T** drop advanced `patterniha/Xray-core` parameters (`finalmask`, `cipherSuites`, TLS fingerprint options) during config import/export.
- **DON'T** commit real proxy configs, UUIDs, personal domains, or downloaded core binaries.

## Code & Security Rules
- Use `thiserror` in library crates; never call `.unwrap()` / `.expect()` on runtime network or user input.
- Verify SHA-256 checksums before executing any auto-downloaded proxy core binary.
- Prefer flat early returns, data-driven enums/tables, and focused modules (~150–400 lines).
- Add unit tests for URI parsers, CIDR samplers, subnet pruning, scoring, and exporters.
- Run `cargo fmt`, `cargo clippy`, and `cargo test` after code changes and report exact results.