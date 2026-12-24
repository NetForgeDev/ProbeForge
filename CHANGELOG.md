# Changelog

All notable changes to **ProbeForge** will be documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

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