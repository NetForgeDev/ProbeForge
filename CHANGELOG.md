# Changelog

All notable changes to **ProbeForge** will be documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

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