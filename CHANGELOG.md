# Changelog

All notable changes to **ProbeForge** will be documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.5.0] - 2026-12-30

### Added
- **WARP / AmneziaWG / MASQUE Plugin (`crates/plugin-warp`):**
  - Pure-Rust **WireGuard `Noise_IKpsk2`** handshake verification (zero false positives) with full **AmneziaWG (`Jc/Jmin/Jmax`, `I1–I5`)** CPS packet injection, **12 categorized presets** (`Junk Light/Balanced/Heavy`, `QUIC + SNI`, `QUIC Multi-Cycle`, `DNS Query`, `STUN + RTP`, `SIP`, `DTLS / Discord`, `Gaming / Source`, `Full Mimic Chain`, `Plain WG`), and custom allowlisted **Cover Domain** (`RFC 1035` DNS & `TLS ClientHello SNI`) generation.
  - Pure-Rust **MASQUE (`RFC 9484 CONNECT-IP`)** probing (`QUIC v1 Initial` H3 + `TLS/ALPN` H2) with concurrent SNI fallback auto-selection.
  - **Auto-Tuner (`run_warp_autotune`):** Parallel benchmark matrix across `(Preset × Port)` ranked by handshake pass rate, `RTT`, `Jitter`, and decoy byte overhead with 1-click apply.
  - **Live Single-Endpoint Diagnostics** (`Current`, `Zero-Reserved`, and `Plain-WG` side-by-side testing) and built-in **X25519** + **two-step `secp256r1` MASQUE** account registration.
  - **Universal Config Importer (`importer.rs`):** Auto-detects `wg://`, `awg://` (preserving literal `+` in base64 keys), `.conf`, `usque config.json`, `Xray` JSON, `sing-box` JSON (`wireguard`/`masque`), `Mihomo / Clash.Meta` YAML, and plain `ip:port` endpoints.
  - **Multi-Format Exporters:** Bulk and per-row export to `WG .conf`, `AWG .conf` (`S1=0, S2=0, H1=1..H4=4`, Go-safe without `<c>`), `Xray JSON` (with `WARP-in-WARP`), `sing-box JSON`, `usque JSON`, and shareable `Mihomo MASQUE YAML`.
- **Multi-Core Manager & Extensible Core SDK:**
  - Added one-click download & SHA-256 verification for **`Diniboy1123/usque`** alongside `patterniha/Xray-core` and real-tunnel `UsqueMasqueEngine` verification (`colo`/`loc`/TTFB/DL/UL).
  - Added `ExternalCoreDef` to `PluginManifest` so any future plugin can declare and auto-manage its own GitHub Release binary core via `CoreManagerView` without editing host code.
- **Full Plugin-First Modularization (`crates/plugin-edge`):**
  - Migrated the Edge/CDN scanner into standalone `crates/plugin-edge` registered in one line, added `load_ranges` to `PluginStorage`, plugin-scoped `HistoryView`, modular target-plugin routing in `RangesManagerView`, and automatic `SettingFieldKind::Secret` redaction before SQLite persistence.

### Fixed
- **Streaming Xray Pool batching (`nf-scanner::streaming`):** Fixed timer tick logic so the first Stage-3 hit waits to coalesce into a pooled batch instead of spawning a single-IP `xray` process.
- **Dual-Stack `Whitelist Hunt` sampling (`nf-targets`):** Replaced sequential greedy CIDR draining with round-robin sampling across IPv4/IPv6 ranges so `104.16.0.0/13` no longer starves other IPv4 CIDRs or IPv6 prefixes.
- **Protocol & probe accuracy:** Percent-encoded `userinfo` in share URIs (`nf-config`), added EOF fallback for `Connection: close` HTTP responses (`nf-probes`), stripped TTFB/HTTP header bytes from throughput measurements, preserved custom domain-fronting `Host` headers during Auto-SNI, and added `scan_id`/`plugin_id` event isolation.
- **Security & reliability:** Replaced `cmd /C start` shell invocation with direct/safe launching (`updater.rs`), enabled strict WebView CSP (`tauri.conf.json`), validated fetched CIDRs in `range_store.rs`, fixed `tauri.conf.json` `../../ui` build paths, and reordered `AppRail` so plugins appear above system sections.

## [1.4.0] - 2026-12-25

### Added
- **Offline-first Shared IP Range Manager (`IP Ranges` tab):** Manage built-in CDN snapshots (`Cloudflare`, `Fastly`, `Gcore`, `CloudFront`, `Akamai`) and create **unlimited custom range lists** with an optional HTTPS auto-update `source_url`, `.txt` Import/Export, `Update` / `Update All`, and one-click `Use` in scanner. Stored in namespaced SQLite (`__ranges__`) so all current and future plugins share the same store.
- **Bundled offline snapshots in every release:** Embedded `data/ranges/default_ranges.json` via `include_str!` and added a best-effort refresh step inside `.github/workflows/release.yml` so every release ships fresh official CDN ranges automatically.

### Fixed
- **Instant offline CDN profile switching:** Switching CDN profiles now applies optimal settings and local/bundled ranges immediately without failing or waiting on blocked external endpoints.

## [1.3.0] - 2026-12-25

### Added
- **1-Click Full CDN Profiles (`cdnProfiles.ts`):** Switch seamlessly between **Cloudflare**, **Fastly**, **Gcore**, **AWS CloudFront**, and **Akamai** inside the `Targets` tab—each profile fetches live official CIDR ranges and automatically applies optimal `SNI`, `Host`, `SNI Fallback Pool`, `Edge Trace`, `Throughput`, ports, timeout, and PoP filter settings.
- **Akamai Edge support:** Added live official TechDocs IPv4/IPv6 CIDR fetcher with verified 6-CIDR stable-edge fallback (`2.16.0.0/13`, `23.0.0.0/12`, `23.32.0.0/11`, `23.192.0.0/11`, `95.100.0.0/15`, `184.24.0.0/13`), ideal for domain fronting workflows such as Psiphon.

### Fixed
- **Release CI & clean notes:** Added a dedicated `prepare-release` job in GitHub Actions to create releases via `gh release create` prior to matrix builds and automatically strip SSH/PGP signature blocks from annotated tag notes.

## [1.2.0] - 2026-12-25

### Added
- **Protected `Core: OK` hits:** Both `nf-scanner` and the UI (`mergeResults`) now always retain every `verified_by_core` entry first, preventing unverified or failed rows from ever evicting good IPs during continuous scans.
- **Cumulative continuous-scan counters:** Added `round`, `cumulative_scanned`, `total_space`, and `has_ipv6_space` to `ScanProgress` (plus `count_ipv4_space` in `nf-targets`) and displayed live `R# · scanned · left` progress alongside the Xray Pool strip.
- **Bulk copy & scoped export:** Added one-click **`Copy OK` / `Copy List`** in `ResultsTable` and an **`All / Core OK`** scope toggle inside `ExportModal`.
- **Live CDN range fetchers:** Added `cdn_lists.rs` (`fetch_cdn_ranges`) and quick loader buttons for **Cloudflare**, **Fastly**, **Gcore**, and **AWS CloudFront** right inside the `Targets` tab.

## [1.1.1] - 2026-12-24

### Fixed
- **`Verifying Core` deadlock:** Properly dropped `StreamingCoreHandle::tx` (not only its clone) before awaiting `join` so the background Xray worker always drains its final batch, transitions cleanly to `Completed`, and persists results to SQLite history.

### Added
- **Live Xray Pool progress strip:** Added `#[serde(default)]` atomic counters (`core_queued`, `core_in_flight`, `core_checked`, `core_ok`, `core_failed`) to `ScanProgress` and a compact live progress bar below the KPI strip showing exactly how many candidates are testing, queued, passed (`OK`), and failed (`Fail`).

## [1.1.0] - 2026-12-24

### Added
- **Streaming Live Xray Verification:** A bounded background pooled `patterniha/Xray-core` worker (`nf-scanner::streaming`) now runs **concurrently** with Stages 1–3, flushing batches immediately as they fill or every 1.5s so `Core: OK` / `Fail` results and tunnel metrics stream live into the UI.
- **Continuous / Infinite Scan Mode:** Keep scanning new rounds continuously until manually stopped (or until `Stop After N` **verified** `Core OK` hits are reached), with global cross-round deduplication, configurable `max_kept_results` cap, and graceful Stop that preserves and saves all collected hits into SQLite history.

### Fixed
- **Hidden console windows on Windows:** Applied `CREATE_NO_WINDOW` (`0x0800_0000`) when spawning `xray.exe` (pool & validator) and OS shell launchers so black CMD windows no longer flash during scans or update actions.

### Added
- **Clear All history:** Added `clear_sessions` in `nf-storage`, `clear_history` IPC command in `nf-desktop`, and a **Clear All** button inside the History view.
- **Confirmation dialogs:** Added a theme-aware bilingual `ConfirmModal` guarding single/bulk history deletion, plugin settings **Reset**, **Reset CF** CIDR ranges, and **Clear Raw Outbound JSON**.

## [1.0.2] - 2026-12-24

### Fixed
- **Xray-core v26.x flat outbound format:** Emit simplified flat `address`/`port`/`id|password` settings for `VLESS`, `VMess` (without deprecated `alterId`), and `Trojan`, and parse `fm` (`finalmask`) and pipe-delimited `wsSettings.headers`.
- **Trojan URI password decoding:** Percent-decode RFC 3986 `%XX` sequences (such as `%3D` → `=`) in URI usernames while preserving literal `+` characters.
- **Stage 4 Real-Core results sync:** Run drift recheck before real-core verification, emit the final verified `ResultBatch` to the UI, and log a concise summary (`X/Y passed`).
- **Xray startup error reporting:** Capture both `stdout` and `stderr` (since Xray writes fatal exit-23 config errors to `stdout`).

### Added
- **Results quick filters:** Added `All` / `Core OK` / `L4` status pills and dynamic PoP dropdown across from the search input.
- **URI & JSON convenience actions:** Added `Paste` and `Clear` buttons on `Test URI` and `Raw Outbound JSON` inputs, and enlarged the `Test URI` editor inside Core Manager.

### Changed
- **Compact status strip:** Replaced the bulky orange Diagnostics banner with a slim, severity-aware 1-line status bar with expandable history (`+N`).
- **macOS release runner:** Switched from `macos-latest` to `macos-15-intel` (cross-compiling `aarch64-apple-darwin`) to reduce runner queue timeouts.

## [1.0.1] - 2026-12-24

### Fixed
- **Xray-core startup diagnostics:** Capture child `stderr`, detect early exits immediately via `try_wait()`, and extend startup deadline from 4s to 10s so real configuration errors are surfaced clearly.
- **Filter input icon overlap:** Move `.pf-input` into Tailwind v4 `@layer components` so start padding (`ps-9`) renders cleanly without overlapping the search icon, and tighten filter bar spacing.

### Added
- **Per-plugin settings persistence:** Modular `pluginStorage` layer namespaced by `plugin_id` (`pf_plugin_settings_<id>`) with one-click **Reset** to plugin defaults.
- **Windows portable build:** Single-file `ProbeForge-<tag>-windows-x64-portable.exe` published alongside the NSIS `-setup.exe` installer (dropped redundant `.msi`).

### Changed
- Upgraded GitHub Actions workflows to Node 24-native `actions/checkout@v5` and `actions/setup-node@v5`.
- Re-enabled `macos-latest` (ARM64) as a non-blocking release job (`continue-on-error: true`) and added manual `workflow_dispatch` support for re-running individual tags.

## [1.0.0] - 2026-12-24

### Added
- Multi-stage edge & network scanner written as a modular Rust Cargo workspace (`nf-core`, `nf-config`, `nf-targets`, `nf-probes`, `nf-scanner`, `nf-engines`, `nf-export`, `nf-storage`, `nf-cli`, `nf-desktop`).
- IPv4 stratified `/24` sampling, active Cloudflare IPv6 `/48` prefix sampling, and adaptive subnet pruning.
- Config-less deep probes: TCP L4, TLS/SNI/ALPN, `/cdn-cgi/trace` Keep-Alive jitter & PoP filtering, streaming download/upload throughput, and WebSocket `HTTP 101` upgrade check.
- Multi-SNI pre-flight domain auto-selection with safe fallback for restricted networks.
- **Whitelist Hunt** mode: 1-per-`/24` coverage, fixed safe concurrency, neighbor `/24` expansion, stop-after-N hits, and `L4 Only` fallback tagging.
- Lossless `vless://`, `vmess://`, and `trojan://` URI parser/exporter preserving `patterniha/Xray-core` extensions (`finalmask`, `cipherSuites`, versioned `fp`, `dialMode`).
- Pooled multi-inbound `patterniha/Xray-core` verification engine with one-click GitHub download, SHA-256 verification, full Raw Outbound JSON editor, and native `xray run -test` validation.
- Plugin SDK (`nf_core::ScannerPlugin`, `docs/PLUGIN_SDK.md`), dynamic bilingual form renderer, and namespaced SQLite persistence (`nf-storage`) with History view and Hot Targets.
- Bilingual desktop UI (English LTR primary / Persian RTL secondary) with 6 curated themes, About section, and configurable non-intrusive GitHub update checker.
- Automated tag-driven GitHub Actions CI & multi-platform release workflows.