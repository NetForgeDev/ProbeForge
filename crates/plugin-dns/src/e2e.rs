//! Optional Stage 4 E2E DNS tunnel verification (SOCKS5+Auth, HTTP CONNECT, SSH Banner, DL/UL,
//! Chained DNS -> Xray, and Multi-Resolver Combo Benchmark).

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nf_config::ProxyEndpoint;
use nf_core::{
    CoreError, CoreResult, HostServices, ProbeContext, ScanEvent, ScanPhase, ScanResult,
};
use nf_engines::verify_sha256;
use nf_engines::xray_config::build_outbound;
use nf_probes::tls_util::{
    build_tls_config, read_http_response, stream_http_download, stream_http_upload,
};
use rustls::pki_types::ServerName;
use serde::Serialize;
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::task::JoinSet;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::models::{DnsE2eEngine, DnsLocalProto, DnsSettings, DnsTransport};

const STARTUP_WAIT: Duration = Duration::from_secs(7);
const DNS_TUNNEL_DL_BYTES: usize = 32 * 1024;
const DNS_TUNNEL_UL_BYTES: usize = 16 * 1024;
const USER_AGENT: &str = concat!("ProbeForge/", env!("CARGO_PKG_VERSION"));

struct TempGuard(Vec<PathBuf>);

impl Drop for TempGuard {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Result returned by `run_combo_benchmark` when testing N top resolvers simultaneously.
#[derive(Debug, Clone, Serialize)]
pub struct ComboBenchmarkReport {
    pub resolvers_count: usize,
    pub ttfb_ms: f64,
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    pub elapsed_ms: u64,
    pub summary: String,
}

#[derive(Debug, Default)]
struct E2eProbeMetrics {
    ttfb_ms: f64,
    download_mbps: Option<f64>,
    upload_mbps: Option<f64>,
}

/// Builds CLI arguments for `vaydns-client` (with optional `-dnstt-compat`).
pub fn build_vaydns_args(
    ip: IpAddr,
    port: u16,
    settings: &DnsSettings,
    local_listen: &str,
    dnstt_compat: bool,
) -> Vec<String> {
    let ep = match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    };
    let mut args = Vec::new();
    match settings.transport {
        DnsTransport::Tcp => args.extend(["-tcp".to_string(), ep]),
        DnsTransport::Dot => args.extend(["-dot".to_string(), ep]),
        DnsTransport::Doh | DnsTransport::Doh3 => {
            let host = if settings.doh_sni.trim().is_empty() {
                ip.to_string()
            } else {
                settings.doh_sni.trim().to_string()
            };
            let url = crate::transports::build_doh_url(&host, port, &settings.doh_path);
            args.extend(["-doh".to_string(), url]);
        }
        _ => args.extend(["-udp".to_string(), ep]),
    }
    if dnstt_compat {
        args.push("-dnstt-compat".to_string());
    }
    if !settings.e2e_pubkey.trim().is_empty() {
        args.extend([
            "-pubkey".to_string(),
            settings.e2e_pubkey.trim().to_string(),
        ]);
    }
    args.push(settings.tunnel_domain.trim().to_string());
    args.push(local_listen.to_string());
    args
}

/// Generates a minimal `MasterDnsVPN` TOML config, preserving raw user TOML options if supplied.
/// Maps MasterDnsVPN encryption names or numeric codes to official `DATA_ENCRYPTION_METHOD` (`0..=5`).
pub fn masterdns_encrypt_code(raw: &str) -> u8 {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "none" => 0,
        "1" | "xor" => 1,
        "2" | "chacha20" => 2,
        "3" | "aes-128-gcm" | "aes128" => 3,
        "4" | "aes-192-gcm" | "aes192" => 4,
        "5" | "aes-256-gcm" | "aes-gcm" | "aes256" => 5,
        _ => 2,
    }
}

pub fn build_masterdns_toml(
    settings: &DnsSettings,
    local_port: u16,
    resolvers_file: &Path,
    auto_test_resolvers: bool,
) -> String {
    let res_path = resolvers_file.to_string_lossy().replace('\\', "/");
    let raw = settings.e2e_raw_config.trim();
    if !raw.is_empty()
        && !raw.starts_with('{')
        && !raw.to_ascii_lowercase().starts_with("masterdns://")
        && raw.to_ascii_uppercase().contains("DOMAIN")
    {
        let mut lines = Vec::new();
        let mut in_resolvers = false;
        let skip_keys = [
            "RESOLVERS_FILE",
            "RESOLVERS",
            "LISTEN_IP",
            "LISTEN_PORT",
            "AUTO_TEST_RESOLVERS",
        ];
        for line in raw.lines() {
            let trimmed = line.trim();
            if in_resolvers {
                if trimmed.contains(']') {
                    in_resolvers = false;
                }
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim().to_ascii_uppercase();
                if skip_keys.contains(&key.as_str()) {
                    if key == "RESOLVERS" && v.contains('[') && !v.contains(']') {
                        in_resolvers = true;
                    }
                    continue;
                }
            }
            lines.push(line.to_string());
        }
        lines.push(format!("RESOLVERS_FILE = \"{res_path}\""));
        lines.push("LISTEN_IP = \"127.0.0.1\"".to_string());
        lines.push(format!("LISTEN_PORT = {local_port}"));
        lines.push(format!("AUTO_TEST_RESOLVERS = {auto_test_resolvers}"));
        return format!("{}\n", lines.join("\n"));
    }

    let method_code = masterdns_encrypt_code(&settings.e2e_encrypt_method);
    let mut out = format!(
        "DOMAINS = [\"{}\"]\n\
         DATA_ENCRYPTION_METHOD = {}\n\
         ENCRYPTION_KEY = \"{}\"\n\
         PROTOCOL_TYPE = \"SOCKS5\"\n\
         RESOLVERS_FILE = \"{}\"\n\
         LISTEN_IP = \"127.0.0.1\"\n\
         LISTEN_PORT = {}\n\
         AUTO_TEST_RESOLVERS = {}\n",
        settings.tunnel_domain.trim().replace('"', ""),
        method_code,
        settings.e2e_pubkey.trim().replace('"', ""),
        res_path,
        local_port,
        auto_test_resolvers
    );
    if !settings.e2e_socks_user.trim().is_empty() {
        out.push_str(&format!(
            "SOCKS5_USER = \"{}\"\nSOCKS5_PASS = \"{}\"\n",
            settings.e2e_socks_user.trim().replace('"', ""),
            settings.e2e_socks_pass.trim().replace('"', "")
        ));
    }
    out
}

/// Expands placeholder tokens inside a custom client argument template safely (no shell).
pub fn expand_custom_args(
    template: &str,
    ip: IpAddr,
    port: u16,
    domain: &str,
    pubkey: &str,
    listen: &str,
) -> Vec<String> {
    template
        .split_whitespace()
        .map(|tok| {
            tok.replace("{ip}", &ip.to_string())
                .replace("{port}", &port.to_string())
                .replace("{domain}", domain.trim())
                .replace("{pubkey}", pubkey.trim())
                .replace("{listen}", listen)
        })
        .collect()
}

/// Builds a chained Xray config routing `xray_in_port` -> `proxy_uri` -> `dns_socks_port`.
pub fn build_chained_xray_config(
    xray_in_port: u16,
    dns_socks_port: u16,
    proxy_uri: &str,
    socks_user: &str,
    socks_pass: &str,
) -> CoreResult<Value> {
    let ep = ProxyEndpoint::parse(proxy_uri)?;
    let ctx = ProbeContext::default();
    let mut outbound = build_outbound(&ep, "proxy-over-dns", &ctx)?;
    let obj = outbound
        .as_object_mut()
        .ok_or_else(|| CoreError::Engine("outbound is not an object".to_string()))?;
    let stream = obj
        .entry("streamSettings".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(s_obj) = stream.as_object_mut() {
        let sockopt = s_obj
            .entry("sockopt".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(so) = sockopt.as_object_mut() {
            so.insert(
                "dialerProxy".to_string(),
                Value::String("dns-hop".to_string()),
            );
        }
    }

    let mut server = json!({
        "address": "127.0.0.1",
        "port": dns_socks_port
    });
    if !socks_user.trim().is_empty() {
        server["users"] = json!([{
            "user": socks_user.trim(),
            "pass": socks_pass.trim()
        }]);
    }
    let dns_hop = json!({
        "tag": "dns-hop",
        "protocol": "socks",
        "settings": { "servers": [server] }
    });

    Ok(json!({
        "log": { "loglevel": "none" },
        "inbounds": [{
            "tag": "chain-in",
            "listen": "127.0.0.1",
            "port": xray_in_port,
            "protocol": "socks",
            "settings": { "udp": false }
        }],
        "outbounds": [outbound, dns_hop],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{
                "type": "field",
                "inboundTag": ["chain-in"],
                "outboundTag": "proxy-over-dns"
            }]
        }
    }))
}

/// Encodes an RFC 1929 SOCKS5 Username/Password sub-negotiation packet.
pub fn encode_rfc1929_auth(user: &str, pass: &str) -> CoreResult<Vec<u8>> {
    let ub = user.as_bytes();
    let pb = pass.as_bytes();
    if ub.len() > 255 || pb.len() > 255 {
        return Err(CoreError::InvalidConfig(
            "SOCKS5 username/password exceeds 255 bytes".to_string(),
        ));
    }
    let mut pkt = Vec::with_capacity(3 + ub.len() + pb.len());
    pkt.push(0x01); // subnegotiation version
    pkt.push(ub.len() as u8);
    pkt.extend_from_slice(ub);
    pkt.push(pb.len() as u8);
    pkt.extend_from_slice(pb);
    Ok(pkt)
}

async fn reserve_local_port() -> CoreResult<u16> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

async fn write_private_file(path: &Path, bytes: &[u8]) -> CoreResult<()> {
    #[cfg(unix)]
    {
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .await?;
        file.write_all(bytes).await?;
        file.flush().await?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::fs::write(path, bytes).await?;
        Ok(())
    }
}

fn parse_test_url(url: &str) -> CoreResult<(String, u16, String)> {
    let rest = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))
        .ok_or_else(|| CoreError::InvalidConfig(format!("invalid e2e test URL: '{url}'")))?;
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'?' => (&rest[..idx], format!("/{}", &rest[idx..])),
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(parsed) = p.parse::<u16>() {
            (h.trim_matches(['[', ']']).to_string(), parsed)
        } else {
            (authority.trim_matches(['[', ']']).to_string(), 443)
        }
    } else {
        (authority.trim_matches(['[', ']']).to_string(), 443)
    };
    Ok((host, port, path))
}

async fn socks_io<T, F>(timeout: Duration, cancel: &CancellationToken, fut: F) -> CoreResult<T>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    tokio::select! {
        _ = cancel.cancelled() => Err(CoreError::Cancelled),
        res = tokio::time::timeout(timeout, fut) => {
            res.map_err(|_| CoreError::Timeout(timeout.as_millis() as u64))?
                .map_err(|e| CoreError::Network(e.to_string()))
        }
    }
}

async fn socks5_tls_connect(
    socks_port: u16,
    host: &str,
    port: u16,
    user: &str,
    pass: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<TlsStream<TcpStream>> {
    let addr = SocketAddr::from(([127, 0, 0, 1], socks_port));
    let mut tcp = socks_io(timeout, cancel, TcpStream::connect(addr)).await?;

    let has_auth = !user.trim().is_empty();
    let methods: &[u8] = if has_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    socks_io(timeout, cancel, tcp.write_all(methods)).await?;
    let mut greet = [0u8; 2];
    socks_io(timeout, cancel, tcp.read_exact(&mut greet)).await?;
    if greet[0] != 0x05 || greet[1] == 0xff {
        return Err(CoreError::Network("SOCKS5 greeting rejected".to_string()));
    }
    if greet[1] == 0x02 {
        let auth_pkt = encode_rfc1929_auth(user.trim(), pass)?;
        socks_io(timeout, cancel, tcp.write_all(&auth_pkt)).await?;
        let mut auth_rep = [0u8; 2];
        socks_io(timeout, cancel, tcp.read_exact(&mut auth_rep)).await?;
        if auth_rep[1] != 0x00 {
            return Err(CoreError::Network("SOCKS5 auth failed".to_string()));
        }
    } else if greet[1] != 0x00 {
        return Err(CoreError::Network(format!(
            "unsupported SOCKS5 auth method={}",
            greet[1]
        )));
    }

    let hb = host.as_bytes();
    if hb.len() > u8::MAX as usize {
        return Err(CoreError::InvalidConfig("test host too long".to_string()));
    }
    let mut req = Vec::with_capacity(7 + hb.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, hb.len() as u8]);
    req.extend_from_slice(hb);
    req.extend_from_slice(&port.to_be_bytes());
    socks_io(timeout, cancel, tcp.write_all(&req)).await?;

    let mut head = [0u8; 4];
    socks_io(timeout, cancel, tcp.read_exact(&mut head)).await?;
    if head[1] != 0x00 {
        return Err(CoreError::Network(format!(
            "SOCKS5 connect failed (rep={})",
            head[1]
        )));
    }
    match head[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            socks_io(timeout, cancel, tcp.read_exact(&mut skip)).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            socks_io(timeout, cancel, tcp.read_exact(&mut skip)).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            socks_io(timeout, cancel, tcp.read_exact(&mut len)).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            socks_io(timeout, cancel, tcp.read_exact(&mut skip)).await?;
        }
        other => {
            return Err(CoreError::Network(format!("unknown SOCKS5 atyp={other}")));
        }
    }

    let tls_cfg = build_tls_config(&["http/1.1"], false)?;
    let sni = ServerName::try_from(host.to_string())
        .map_err(|e| CoreError::InvalidConfig(format!("invalid TLS host: {e}")))?;
    socks_io(
        timeout,
        cancel,
        TlsConnector::from(tls_cfg).connect(sni, tcp),
    )
    .await
}

async fn http_proxy_tls_connect(
    proxy_port: u16,
    host: &str,
    port: u16,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<TlsStream<TcpStream>> {
    let addr = SocketAddr::from(([127, 0, 0, 1], proxy_port));
    let mut tcp = socks_io(timeout, cancel, TcpStream::connect(addr)).await?;
    let connect_req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
    socks_io(timeout, cancel, tcp.write_all(connect_req.as_bytes())).await?;
    let resp = read_http_response(&mut tcp, 2048, timeout).await?;
    if !(200..300).contains(&resp.status) {
        return Err(CoreError::Network(format!(
            "HTTP CONNECT returned {}",
            resp.status
        )));
    }
    let tls_cfg = build_tls_config(&["http/1.1"], false)?;
    let sni = ServerName::try_from(host.to_string())
        .map_err(|e| CoreError::InvalidConfig(format!("invalid TLS host: {e}")))?;
    socks_io(
        timeout,
        cancel,
        TlsConnector::from(tls_cfg).connect(sni, tcp),
    )
    .await
}

async fn probe_ssh_banner(
    local_port: u16,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<f64> {
    let addr = SocketAddr::from(([127, 0, 0, 1], local_port));
    let started = Instant::now();
    let mut tcp = socks_io(timeout, cancel, TcpStream::connect(addr)).await?;
    let mut buf = [0u8; 64];
    let n = socks_io(timeout, cancel, tcp.read(&mut buf)).await?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    if n >= 4 && buf[..n].starts_with(b"SSH-") {
        Ok(elapsed_ms)
    } else {
        Err(CoreError::Network(
            "expected SSH-2.0 banner over tunnel".to_string(),
        ))
    }
}

async fn run_tls_204_and_throughput(
    local_port: u16,
    use_http_proxy: bool,
    settings: &DnsSettings,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<E2eProbeMetrics> {
    let (host, port, path) = parse_test_url(&settings.e2e_test_url)?;
    let mut tls = if use_http_proxy {
        http_proxy_tls_connect(local_port, &host, port, timeout, cancel).await?
    } else {
        socks5_tls_connect(
            local_port,
            &host,
            port,
            &settings.e2e_socks_user,
            &settings.e2e_socks_pass,
            timeout,
            cancel,
        )
        .await?
    };

    let http_req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n"
    );
    let started = Instant::now();
    socks_io(timeout, cancel, tls.write_all(http_req.as_bytes())).await?;
    let resp = read_http_response(&mut tls, 4096, timeout).await?;
    let ttfb_ms = started.elapsed().as_secs_f64() * 1000.0;
    drop(tls);
    if !(200..300).contains(&resp.status) {
        return Err(CoreError::Network(format!("HTTP {}", resp.status)));
    }

    let mut download_mbps = None;
    let mut upload_mbps = None;
    if settings.e2e_throughput_test {
        let dl_stream = if use_http_proxy {
            http_proxy_tls_connect(local_port, "speed.cloudflare.com", 443, timeout, cancel).await
        } else {
            socks5_tls_connect(
                local_port,
                "speed.cloudflare.com",
                443,
                &settings.e2e_socks_user,
                &settings.e2e_socks_pass,
                timeout,
                cancel,
            )
            .await
        };
        if let Ok(mut s) = dl_stream {
            let dl_path = format!("/__down?bytes={DNS_TUNNEL_DL_BYTES}");
            download_mbps = stream_http_download(
                &mut s,
                "speed.cloudflare.com",
                &dl_path,
                DNS_TUNNEL_DL_BYTES,
                timeout,
                cancel,
            )
            .await
            .ok();
        }

        let ul_stream = if use_http_proxy {
            http_proxy_tls_connect(local_port, "speed.cloudflare.com", 443, timeout, cancel).await
        } else {
            socks5_tls_connect(
                local_port,
                "speed.cloudflare.com",
                443,
                &settings.e2e_socks_user,
                &settings.e2e_socks_pass,
                timeout,
                cancel,
            )
            .await
        };
        if let Ok(mut s) = ul_stream {
            upload_mbps = stream_http_upload(
                &mut s,
                "speed.cloudflare.com",
                "/__up",
                DNS_TUNNEL_UL_BYTES,
                timeout,
                cancel,
            )
            .await
            .ok();
        }
    }

    Ok(E2eProbeMetrics {
        ttfb_ms,
        download_mbps,
        upload_mbps,
    })
}

async fn probe_local_tunnel(
    local_port: u16,
    xray_bin: Option<&Path>,
    settings: &DnsSettings,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<E2eProbeMetrics> {
    if !settings.e2e_chain_xray_uri.trim().is_empty() {
        let bin = xray_bin.ok_or_else(|| {
            CoreError::Engine(
                "Chained DNS->Xray requires Xray-core. Download it in Core Manager.".to_string(),
            )
        })?;
        let xray_port = reserve_local_port().await?;
        let cfg = build_chained_xray_config(
            xray_port,
            local_port,
            &settings.e2e_chain_xray_uri,
            &settings.e2e_socks_user,
            &settings.e2e_socks_pass,
        )?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let cfg_path =
            std::env::temp_dir().join(format!("pf-dns-xray-{}-{nanos}.json", std::process::id()));
        let bytes = serde_json::to_vec(&cfg).map_err(|e| CoreError::Engine(e.to_string()))?;
        write_private_file(&cfg_path, &bytes).await?;
        let _guard = TempGuard(vec![cfg_path.clone()]);

        let mut cmd = Command::new(bin);
        cmd.args(["run", "-c"])
            .arg(&cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);
        let mut child = cmd
            .spawn()
            .map_err(|e| CoreError::Engine(format!("failed launching Xray chain: {e}")))?;
        if let Err(err) = wait_for_listener(&mut child, xray_port, cancel).await {
            let _ = child.kill().await;
            return Err(err);
        }
        // Chained Xray exposes a local unauthenticated SOCKS5 inbound on `xray_port`.
        let mut chain_settings = settings.clone();
        chain_settings.e2e_socks_user.clear();
        chain_settings.e2e_socks_pass.clear();
        let res =
            run_tls_204_and_throughput(xray_port, false, &chain_settings, timeout, cancel).await;
        let _ = child.kill().await;
        let _ = child.wait().await;
        return res;
    }

    match settings.e2e_local_proto {
        DnsLocalProto::Socks5 => {
            run_tls_204_and_throughput(local_port, false, settings, timeout, cancel).await
        }
        DnsLocalProto::HttpProxy => {
            run_tls_204_and_throughput(local_port, true, settings, timeout, cancel).await
        }
        DnsLocalProto::SshBanner => {
            let ttfb_ms = probe_ssh_banner(local_port, timeout, cancel).await?;
            Ok(E2eProbeMetrics {
                ttfb_ms,
                ..E2eProbeMetrics::default()
            })
        }
        DnsLocalProto::Auto => {
            if let Ok(m) =
                run_tls_204_and_throughput(local_port, false, settings, timeout, cancel).await
            {
                return Ok(m);
            }
            if let Ok(ttfb_ms) = probe_ssh_banner(local_port, timeout, cancel).await {
                return Ok(E2eProbeMetrics {
                    ttfb_ms,
                    ..E2eProbeMetrics::default()
                });
            }
            run_tls_204_and_throughput(local_port, true, settings, timeout, cancel).await
        }
    }
}

async fn wait_for_listener(
    child: &mut tokio::process::Child,
    port: u16,
    cancel: &CancellationToken,
) -> CoreResult<()> {
    let deadline = Instant::now() + STARTUP_WAIT;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    loop {
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(CoreError::Engine(format!("client exited early ({status})")));
        }
        if TcpStream::connect(addr).await.is_ok() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(CoreError::Engine("client listener timed out".to_string()));
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

async fn resolve_e2e_binary(settings: &DnsSettings, host: &HostServices) -> CoreResult<PathBuf> {
    if !settings.e2e_custom_bin.trim().is_empty() {
        let p = PathBuf::from(settings.e2e_custom_bin.trim());
        if !p.is_file() {
            return Err(CoreError::Engine(format!(
                "custom binary not found: '{}'",
                p.display()
            )));
        }
        return Ok(p);
    }
    let engine_id = match settings.e2e_engine {
        DnsE2eEngine::Vaydns | DnsE2eEngine::DnsttCompat => "vaydns-client",
        DnsE2eEngine::MasterDns => "masterdnsvpn",
        DnsE2eEngine::Custom | DnsE2eEngine::Off => {
            return Err(CoreError::InvalidConfig(
                "custom binary path is required for Custom E2E engine".to_string(),
            ));
        }
    };
    let info = host.cores.get_core(engine_id).await?.ok_or_else(|| {
        CoreError::Engine(format!(
            "'{engine_id}' is not installed. Download it from Core Manager first."
        ))
    })?;
    if !info.sha256.trim().is_empty() {
        verify_sha256(&info.binary_path, &info.sha256).await?;
    }
    Ok(info.binary_path)
}

async fn resolve_xray_for_chain(
    settings: &DnsSettings,
    host: &HostServices,
) -> CoreResult<Option<PathBuf>> {
    if settings.e2e_chain_xray_uri.trim().is_empty() {
        return Ok(None);
    }
    let info = host
        .cores
        .get_core("xray-patterniha")
        .await?
        .ok_or_else(|| {
            CoreError::Engine(
                "Chained Xray test requires downloading Xray-core in Core Manager.".to_string(),
            )
        })?;
    if !info.sha256.trim().is_empty() {
        verify_sha256(&info.binary_path, &info.sha256).await?;
    }
    Ok(Some(info.binary_path))
}

async fn verify_one(
    idx: usize,
    bin: PathBuf,
    xray_bin: Option<PathBuf>,
    candidate: ScanResult,
    settings: DnsSettings,
    cancel: CancellationToken,
) -> (usize, CoreResult<E2eProbeMetrics>) {
    let local_port = match reserve_local_port().await {
        Ok(p) => p,
        Err(e) => return (idx, Err(e)),
    };
    let listen = format!("127.0.0.1:{local_port}");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut temp_files = Vec::new();
    let args = match settings.e2e_engine {
        DnsE2eEngine::Vaydns | DnsE2eEngine::DnsttCompat => build_vaydns_args(
            candidate.candidate.ip,
            candidate.candidate.port,
            &settings,
            &listen,
            settings.e2e_engine == DnsE2eEngine::DnsttCompat,
        ),
        DnsE2eEngine::MasterDns => {
            let res_file = std::env::temp_dir().join(format!(
                "pf-mdns-res-{}-{idx}-{nanos}.txt",
                std::process::id()
            ));
            let cfg_file = std::env::temp_dir().join(format!(
                "pf-mdns-cfg-{}-{idx}-{nanos}.toml",
                std::process::id()
            ));
            let ip_line = format!("{}\n", candidate.candidate.ip);
            if let Err(e) = write_private_file(&res_file, ip_line.as_bytes()).await {
                return (idx, Err(e));
            }
            let toml = build_masterdns_toml(&settings, local_port, &res_file, false);
            if let Err(e) = write_private_file(&cfg_file, toml.as_bytes()).await {
                let _ = std::fs::remove_file(&res_file);
                return (idx, Err(e));
            }
            temp_files.push(res_file);
            temp_files.push(cfg_file.clone());
            vec![
                "-config".to_string(),
                cfg_file.to_string_lossy().into_owned(),
            ]
        }
        DnsE2eEngine::Custom => expand_custom_args(
            &settings.e2e_custom_args,
            candidate.candidate.ip,
            candidate.candidate.port,
            &settings.tunnel_domain,
            &settings.e2e_pubkey,
            &listen,
        ),
        DnsE2eEngine::Off => {
            return (
                idx,
                Err(CoreError::InvalidConfig("E2E disabled".to_string())),
            )
        }
    };
    let _guard = TempGuard(temp_files);

    let mut cmd = Command::new(&bin);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return (
                idx,
                Err(CoreError::Engine(format!("failed launching client: {e}"))),
            );
        }
    };

    if let Err(e) = wait_for_listener(&mut child, local_port, &cancel).await {
        let _ = child.kill().await;
        return (idx, Err(e));
    }

    let timeout = Duration::from_secs(settings.e2e_timeout_secs.clamp(3, 45));
    let outcome =
        probe_local_tunnel(local_port, xray_bin.as_deref(), &settings, timeout, &cancel).await;
    let _ = child.kill().await;
    let _ = child.wait().await;
    (idx, outcome)
}

/// Runs bounded parallel Stage 4 E2E verification on the top `e2e_top_n` candidates.
pub async fn run_e2e_verification(
    results: &mut [ScanResult],
    settings: &DnsSettings,
    host: &HostServices,
) {
    if results.is_empty() || !settings.e2e_enabled || settings.e2e_engine == DnsE2eEngine::Off {
        return;
    }
    if settings.tunnel_domain.trim().is_empty() {
        host.emit(ScanEvent::Warning {
            message: "E2E skipped: enter your Tunnel Domain first.".to_string(),
        })
        .await;
        return;
    }
    let bin = match resolve_e2e_binary(settings, host).await {
        Ok(p) => p,
        Err(err) => {
            host.emit(ScanEvent::Warning {
                message: format!("E2E skipped: {err}"),
            })
            .await;
            return;
        }
    };
    let xray_bin = match resolve_xray_for_chain(settings, host).await {
        Ok(opt) => opt,
        Err(err) => {
            host.emit(ScanEvent::Warning {
                message: format!("E2E skipped: {err}"),
            })
            .await;
            return;
        }
    };

    host.emit(ScanEvent::PhaseChanged {
        phase: ScanPhase::VerifyingCore,
    })
    .await;

    let limit = settings.e2e_top_n.clamp(1, 50).min(results.len());
    let max_parallel = settings.e2e_concurrency.clamp(1, 8);
    let mut pending: Vec<usize> = (0..limit).collect();
    let mut set = JoinSet::new();
    let mut ok_count = 0usize;
    let mut fail_count = 0usize;
    let mut first_err: Option<String> = None;

    loop {
        if host.cancel.is_cancelled() {
            set.abort_all();
            break;
        }
        while set.len() < max_parallel {
            let Some(idx) = pending.pop() else {
                break;
            };
            set.spawn(verify_one(
                idx,
                bin.clone(),
                xray_bin.clone(),
                results[idx].clone(),
                settings.clone(),
                host.cancel.clone(),
            ));
        }
        if set.is_empty() && pending.is_empty() {
            break;
        }
        let maybe = tokio::select! {
            _ = host.cancel.cancelled() => {
                set.abort_all();
                break;
            }
            next = set.join_next() => next,
        };
        if let Some(Ok((idx, outcome))) = maybe {
            match outcome {
                Ok(m) => {
                    ok_count += 1;
                    results[idx].verified_by_core = true;
                    results[idx].metrics.core_ttfb_ms = Some(m.ttfb_ms);
                    results[idx].metrics.core_download_mbps = m.download_mbps;
                    results[idx].metrics.core_upload_mbps = m.upload_mbps;
                }
                Err(CoreError::Cancelled) => {
                    set.abort_all();
                    break;
                }
                Err(err) => {
                    fail_count += 1;
                    results[idx].verified_by_core = false;
                    results[idx].failure_reason = Some(err.to_string());
                    if first_err.is_none() {
                        first_err = Some(err.to_string());
                    }
                }
            }
        }
    }

    let sample = first_err
        .as_deref()
        .map(|e| format!(" | sample error: {e}"))
        .unwrap_or_default();
    host.emit(ScanEvent::Warning {
        message: format!(
            "DNS E2E verification: {ok_count}/{} passed ({fail_count} failed){sample}",
            ok_count + fail_count
        ),
    })
    .await;
}

/// Benchmarks N top resolvers simultaneously in one multi-resolver tunnel (MasterDnsVPN).
pub async fn run_combo_benchmark(
    resolvers: &[String],
    settings: &DnsSettings,
    cores: &dyn nf_core::CoreProvider,
    cancel: CancellationToken,
) -> CoreResult<ComboBenchmarkReport> {
    if resolvers.is_empty() {
        return Err(CoreError::InvalidTarget(
            "at least one resolver IP is required for combo benchmark".to_string(),
        ));
    }
    if settings.tunnel_domain.trim().is_empty() {
        return Err(CoreError::InvalidConfig(
            "Tunnel Domain is required for combo benchmark".to_string(),
        ));
    }
    if settings.e2e_engine != DnsE2eEngine::MasterDns && settings.e2e_custom_bin.trim().is_empty() {
        return Err(CoreError::InvalidConfig(
            "Multi-resolver combo benchmark requires MasterDnsVPN engine (or Custom binary)."
                .to_string(),
        ));
    }

    let started = Instant::now();
    let bin = if !settings.e2e_custom_bin.trim().is_empty() {
        PathBuf::from(settings.e2e_custom_bin.trim())
    } else {
        let info = cores.get_core("masterdnsvpn").await?.ok_or_else(|| {
            CoreError::Engine("MasterDnsVPN is not installed in Core Manager.".to_string())
        })?;
        if !info.sha256.trim().is_empty() {
            verify_sha256(&info.binary_path, &info.sha256).await?;
        }
        info.binary_path
    };

    let xray_bin = if !settings.e2e_chain_xray_uri.trim().is_empty() {
        let info = cores.get_core("xray-patterniha").await?.ok_or_else(|| {
            CoreError::Engine("Xray-core not installed in Core Manager.".to_string())
        })?;
        if !info.sha256.trim().is_empty() {
            verify_sha256(&info.binary_path, &info.sha256).await?;
        }
        Some(info.binary_path)
    } else {
        None
    };

    let local_port = reserve_local_port().await?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let res_file = std::env::temp_dir().join(format!(
        "pf-mdns-combo-res-{}-{nanos}.txt",
        std::process::id()
    ));
    let cfg_file = std::env::temp_dir().join(format!(
        "pf-mdns-combo-cfg-{}-{nanos}.toml",
        std::process::id()
    ));
    let res_body = format!("{}\n", resolvers.join("\n"));
    write_private_file(&res_file, res_body.as_bytes()).await?;
    let toml = build_masterdns_toml(settings, local_port, &res_file, true);
    write_private_file(&cfg_file, toml.as_bytes()).await?;
    let _guard = TempGuard(vec![res_file, cfg_file.clone()]);

    let mut cmd = Command::new(&bin);
    cmd.args(["-config", &cfg_file.to_string_lossy()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    let mut child = cmd
        .spawn()
        .map_err(|e| CoreError::Engine(format!("failed launching combo client: {e}")))?;

    if let Err(err) = wait_for_listener(&mut child, local_port, &cancel).await {
        let _ = child.kill().await;
        return Err(err);
    }

    let mut bench_cfg = settings.clone();
    bench_cfg.e2e_throughput_test = true;
    let timeout = Duration::from_secs(settings.e2e_timeout_secs.clamp(8, 45));
    let metrics = probe_local_tunnel(
        local_port,
        xray_bin.as_deref(),
        &bench_cfg,
        timeout,
        &cancel,
    )
    .await;
    let _ = child.kill().await;
    let _ = child.wait().await;
    let metrics = metrics?;

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let dl_txt = metrics
        .download_mbps
        .map(|v| format!(" · DL {v:.2} Mbps"))
        .unwrap_or_default();
    let ul_txt = metrics
        .upload_mbps
        .map(|v| format!(" · UL {v:.2} Mbps"))
        .unwrap_or_default();
    let summary = format!(
        "Combo ({} resolvers) OK · TTFB {:.0} ms{dl_txt}{ul_txt}",
        resolvers.len(),
        metrics.ttfb_ms
    );

    Ok(ComboBenchmarkReport {
        resolvers_count: resolvers.len(),
        ttfb_ms: metrics.ttfb_ms,
        download_mbps: metrics.download_mbps,
        upload_mbps: metrics.upload_mbps,
        elapsed_ms,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn builds_vaydns_and_dnstt_compat_args() {
        let settings = DnsSettings {
            tunnel_domain: "t.example.com".to_string(),
            e2e_pubkey: "deadbeef".to_string(),
            ..DnsSettings::default()
        };
        let args = build_vaydns_args(
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            53,
            &settings,
            "127.0.0.1:1080",
            true,
        );
        assert_eq!(args[0], "-udp");
        assert_eq!(args[1], "1.1.1.1:53");
        assert!(args.contains(&"-dnstt-compat".to_string()));
        assert!(args.contains(&"-pubkey".to_string()));
    }

    #[test]
    fn patches_raw_masterdns_toml_and_builds_chained_xray_config() -> CoreResult<()> {
        let settings = DnsSettings {
            tunnel_domain: "z.example.org".to_string(),
            e2e_raw_config: "DOMAIN = \"z.example.org\"\nMTU = 180\nLISTEN_PORT = 1080\n"
                .to_string(),
            ..DnsSettings::default()
        };
        let toml = build_masterdns_toml(&settings, 20999, Path::new("/tmp/res.txt"), false);
        assert!(toml.contains("MTU = 180"));
        assert!(toml.contains("LISTEN_PORT = 20999"));
        assert!(!toml.contains("LISTEN_PORT = 1080"));

        let uri = "vless://00000000-0000-0000-0000-000000000001@cdn.example.com:443?type=ws&security=tls#N";
        let xray = build_chained_xray_config(30001, 20999, uri, "alice", "secret")?;
        assert_eq!(
            xray["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"],
            "dns-hop"
        );
        assert_eq!(
            xray["outbounds"][1]["settings"]["servers"][0]["port"],
            20999
        );
        assert_eq!(
            xray["outbounds"][1]["settings"]["servers"][0]["users"][0]["user"],
            "alice"
        );
        Ok(())
    }

    #[test]
    fn encodes_rfc1929_socks5_auth_packet() -> CoreResult<()> {
        let pkt = encode_rfc1929_auth("ab", "xyz")?;
        assert_eq!(pkt, vec![0x01, 2, b'a', b'b', 3, b'x', b'y', b'z']);
        Ok(())
    }
}
