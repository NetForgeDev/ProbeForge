use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use nf_config::ProxyEndpoint;
use nf_core::{CoreError, CoreResult, ProbeContext, ProxyEngine, ScanResult};
use nf_probes::tls_util::{
    build_tls_config, parse_cf_trace, read_http_response, stream_http_download, stream_http_upload,
};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::task::JoinSet;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::checksum::verify_sha256;
use crate::xray_config::{build_pooled_config, build_pooled_config_from_raw, PoolSlot};

/// Template source used to generate per-candidate outbounds inside a pooled Xray process.
#[derive(Debug, Clone)]
pub enum OutboundTemplate {
    Uri(Box<ProxyEndpoint>),
    RawJson(serde_json::Value),
}

const STARTUP_DEADLINE: Duration = Duration::from_secs(10);
const USER_AGENT: &str = concat!("ProbeForge/", env!("CARGO_PKG_VERSION"));

/// Writes sensitive temporary core configs with owner-only permissions on Unix.
pub(crate) async fn write_private_file(path: &Path, bytes: &[u8]) -> CoreResult<()> {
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

/// Removes temporary generated Xray configs automatically when dropped.
pub(crate) struct TempConfigGuard(pub(crate) PathBuf);

impl Drop for TempConfigGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Pooled `patterniha/Xray-core` adapter implementing [`ProxyEngine`].
///
/// Packs `batch_size` candidate outbounds into a single managed Xray process to keep
/// RAM/CPU usage low and eliminate per-IP process startup jitter.
pub struct XrayPatternihaEngine {
    binary_path: PathBuf,
    expected_sha256: Option<String>,
    template: OutboundTemplate,
    batch_size: usize,
    test_url_204: String,
}

impl XrayPatternihaEngine {
    pub fn new(
        binary_path: impl Into<PathBuf>,
        expected_sha256: Option<String>,
        template: ProxyEndpoint,
        batch_size: usize,
        test_url_204: impl Into<String>,
    ) -> Self {
        Self {
            binary_path: binary_path.into(),
            expected_sha256,
            template: OutboundTemplate::Uri(Box::new(template)),
            batch_size: batch_size.max(1),
            test_url_204: test_url_204.into(),
        }
    }

    /// Creates a pooled engine directly from a user-supplied raw Xray outbound JSON.
    pub fn from_raw_json(
        binary_path: impl Into<PathBuf>,
        expected_sha256: Option<String>,
        raw_outbound: serde_json::Value,
        batch_size: usize,
        test_url_204: impl Into<String>,
    ) -> Self {
        Self {
            binary_path: binary_path.into(),
            expected_sha256,
            template: OutboundTemplate::RawJson(raw_outbound),
            batch_size: batch_size.max(1),
            test_url_204: test_url_204.into(),
        }
    }

    async fn preflight_binary(&self) -> CoreResult<()> {
        if !self.binary_path.is_file() {
            return Err(CoreError::Engine(format!(
                "Xray binary not found at '{}'",
                self.binary_path.display()
            )));
        }
        if let Some(ref digest) = self.expected_sha256 {
            if !digest.trim().is_empty() {
                verify_sha256(&self.binary_path, digest).await?;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl ProxyEngine for XrayPatternihaEngine {
    fn engine_id(&self) -> &str {
        "xray-patterniha"
    }

    async fn verify_batch(
        &self,
        candidates: &mut [ScanResult],
        ctx: &ProbeContext,
    ) -> CoreResult<()> {
        if candidates.is_empty() {
            return Ok(());
        }
        self.preflight_binary().await?;

        for (batch_idx, chunk) in candidates.chunks_mut(self.batch_size).enumerate() {
            if ctx.cancel.is_cancelled() {
                return Err(CoreError::Cancelled);
            }

            let ports = reserve_local_ports(chunk.len()).await?;
            let slots: Vec<PoolSlot> = chunk
                .iter()
                .zip(ports.iter().copied())
                .enumerate()
                .map(|(index, (res, local_port))| PoolSlot {
                    index,
                    local_port,
                    ip: res.candidate.ip,
                    remote_port: res.candidate.port,
                })
                .collect();

            let config_val = match &self.template {
                OutboundTemplate::Uri(ep) => build_pooled_config(ep, &slots, ctx)?,
                OutboundTemplate::RawJson(val) => build_pooled_config_from_raw(val, &slots)?,
            };
            let config_bytes = serde_json::to_vec(&config_val)
                .map_err(|e| CoreError::Engine(format!("failed to encode Xray config: {e}")))?;

            let cfg_path = unique_config_path(batch_idx);
            let _guard = TempConfigGuard(cfg_path.clone());
            write_private_file(&cfg_path, &config_bytes).await?;

            let mut cmd = Command::new(&self.binary_path);
            cmd.args(["run", "-c"])
                .arg(&cfg_path)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            #[cfg(windows)]
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW

            let mut child = cmd
                .spawn()
                .map_err(|e| CoreError::Engine(format!("failed to launch Xray: {e}")))?;

            let ready = wait_for_ports(&mut child, &ports, STARTUP_DEADLINE, ctx, "Xray").await;
            if let Err(err) = ready {
                let _ = child.kill().await;
                return Err(err);
            }

            let mut set: JoinSet<(usize, CoreResult<TunnelMetrics>)> = JoinSet::new();
            for slot in &slots {
                let local_port = slot.local_port;
                let idx = slot.index;
                let url_204 = self.test_url_204.clone();
                let probe_ctx = ctx.clone();
                set.spawn(async move {
                    let res = probe_through_socks(local_port, &url_204, &probe_ctx).await;
                    (idx, res)
                });
            }

            while let Some(joined) = tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    set.abort_all();
                    let _ = child.kill().await;
                    return Err(CoreError::Cancelled);
                }
                item = set.join_next() => item,
            } {
                if let Ok((idx, outcome)) = joined {
                    if let Some(target) = chunk.get_mut(idx) {
                        match outcome {
                            Ok(m) => {
                                target.verified_by_core = true;
                                target.metrics.core_ttfb_ms = Some(m.ttfb_ms);
                                target.metrics.core_download_mbps = m.download_mbps;
                                target.metrics.core_upload_mbps = m.upload_mbps;
                                if let Some(edge) = m.edge {
                                    let target_edge =
                                        target.metrics.edge.get_or_insert_with(Default::default);
                                    if edge.pop_code.is_some() {
                                        target_edge.pop_code = edge.pop_code;
                                    }
                                    if edge.country.is_some() {
                                        target_edge.country = edge.country;
                                    }
                                }
                            }
                            Err(CoreError::Cancelled) => {
                                set.abort_all();
                                let _ = child.kill().await;
                                return Err(CoreError::Cancelled);
                            }
                            Err(err) => {
                                target.verified_by_core = false;
                                target.failure_reason =
                                    Some(format!("core verification failed: {err}"));
                            }
                        }
                    }
                }
            }

            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
pub(crate) struct TunnelMetrics {
    pub(crate) ttfb_ms: f64,
    pub(crate) download_mbps: Option<f64>,
    pub(crate) upload_mbps: Option<f64>,
    pub(crate) edge: Option<nf_core::EdgeMeta>,
}

/// Allocates ephemeral localhost ports by binding and releasing listeners before launching a core.
pub(crate) async fn reserve_local_ports(count: usize) -> CoreResult<Vec<u16>> {
    let mut listeners = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        ports.push(listener.local_addr()?.port());
        listeners.push(listener);
    }
    drop(listeners);
    Ok(ports)
}

fn unique_config_path(batch_idx: usize) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    std::env::temp_dir().join(format!("probeforge-xray-{pid}-{batch_idx}-{nanos}.json"))
}

// Xray-core writes fatal config errors (exit code 23) to stdout, not only stderr.
async fn read_child_output(child: &mut tokio::process::Child) -> String {
    let mut parts = Vec::new();
    if let Some(mut stdout) = child.stdout.take() {
        let mut buf = Vec::with_capacity(2048);
        let _ = tokio::time::timeout(Duration::from_millis(400), async {
            let _ = (&mut stdout).take(4096).read_to_end(&mut buf).await;
        })
        .await;
        let text = String::from_utf8_lossy(&buf).trim().to_string();
        if !text.is_empty() {
            parts.push(text);
        }
    }
    if let Some(mut stderr) = child.stderr.take() {
        let mut buf = Vec::with_capacity(2048);
        let _ = tokio::time::timeout(Duration::from_millis(400), async {
            let _ = (&mut stderr).take(4096).read_to_end(&mut buf).await;
        })
        .await;
        let text = String::from_utf8_lossy(&buf).trim().to_string();
        if !text.is_empty() {
            parts.push(text);
        }
    }
    parts.join(" | ")
}

pub(crate) async fn wait_for_ports(
    child: &mut tokio::process::Child,
    ports: &[u16],
    deadline_dur: Duration,
    ctx: &ProbeContext,
    core_name: &str,
) -> CoreResult<()> {
    let deadline = Instant::now() + deadline_dur;
    let mut pending: Vec<u16> = ports.to_vec();
    loop {
        if ctx.cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        if let Ok(Some(status)) = child.try_wait() {
            let detail = read_child_output(child).await;
            let msg = if detail.is_empty() {
                format!("{core_name} exited early with status {status}")
            } else {
                format!("{core_name} exited early ({status}): {detail}")
            };
            return Err(CoreError::Engine(msg));
        }
        let mut still_waiting = Vec::with_capacity(pending.len());
        for port in pending {
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            if TcpStream::connect(addr).await.is_err() {
                still_waiting.push(port);
            }
        }
        pending = still_waiting;
        if pending.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let detail = read_child_output(child).await;
            let msg = if detail.is_empty() {
                format!(
                    "{core_name} inbound(s) {:?} did not become ready within {} ms",
                    pending,
                    deadline_dur.as_millis()
                )
            } else {
                format!("{core_name} startup timeout: {detail}")
            };
            return Err(CoreError::Engine(msg));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Parsed `(host, port, path_and_query)` target for HTTPS tunnel probes.
#[derive(Debug, PartialEq, Eq)]
struct HttpTarget {
    host: String,
    port: u16,
    path: String,
}

fn parse_https_target(url: &str) -> CoreResult<HttpTarget> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| CoreError::InvalidConfig(format!("invalid core test URL: '{trimmed}'")))?;
    let default_port = if trimmed.starts_with("http://") {
        80
    } else {
        443
    };

    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'?' => (&rest[..idx], format!("/{}", &rest[idx..])),
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(parsed_port) = p.parse::<u16>() {
            (h.trim_matches(['[', ']']).to_string(), parsed_port)
        } else {
            (authority.trim_matches(['[', ']']).to_string(), default_port)
        }
    } else {
        (authority.trim_matches(['[', ']']).to_string(), default_port)
    };
    if host.is_empty() {
        return Err(CoreError::InvalidConfig(format!(
            "missing host in core test URL: '{trimmed}'"
        )));
    }
    Ok(HttpTarget { host, port, path })
}

async fn socks5_io<T, F>(ctx: &ProbeContext, label: &str, fut: F) -> CoreResult<T>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    tokio::select! {
        _ = ctx.cancel.cancelled() => Err(CoreError::Cancelled),
        res = tokio::time::timeout(ctx.timeout, fut) => {
            res.map_err(|_| CoreError::Timeout(ctx.timeout.as_millis() as u64))?
                .map_err(|e| CoreError::Network(format!("{label}: {e}")))
        }
    }
}

async fn socks5_tls_connect(
    socks_port: u16,
    target: &HttpTarget,
    ctx: &ProbeContext,
) -> CoreResult<TlsStream<TcpStream>> {
    let socks_addr = SocketAddr::from(([127, 0, 0, 1], socks_port));
    let mut tcp = socks5_io(ctx, "socks5 dial failed", TcpStream::connect(socks_addr)).await?;

    // RFC 1928 greeting (no-auth).
    socks5_io(
        ctx,
        "socks5 greeting write failed",
        tcp.write_all(&[0x05, 0x01, 0x00]),
    )
    .await?;
    let mut greet_reply = [0u8; 2];
    socks5_io(
        ctx,
        "socks5 greeting read failed",
        tcp.read_exact(&mut greet_reply),
    )
    .await?;
    if greet_reply != [0x05, 0x00] {
        return Err(CoreError::Engine("socks5 greeting rejected".to_string()));
    }

    let host_bytes = target.host.as_bytes();
    if host_bytes.len() > u8::MAX as usize {
        return Err(CoreError::InvalidConfig(
            "host name exceeds 255 bytes".to_string(),
        ));
    }
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&target.port.to_be_bytes());
    socks5_io(ctx, "socks5 connect write failed", tcp.write_all(&req)).await?;

    let mut head = [0u8; 4];
    socks5_io(ctx, "socks5 connect read failed", tcp.read_exact(&mut head)).await?;
    if head[1] != 0x00 {
        return Err(CoreError::Network(format!(
            "socks5 connect failed (rep={})",
            head[1]
        )));
    }
    // Drain variable-length bound address from SOCKS5 reply.
    match head[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            socks5_io(ctx, "socks5 reply read failed", tcp.read_exact(&mut skip)).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            socks5_io(ctx, "socks5 reply read failed", tcp.read_exact(&mut skip)).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            socks5_io(
                ctx,
                "socks5 reply len read failed",
                tcp.read_exact(&mut len),
            )
            .await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            socks5_io(ctx, "socks5 reply read failed", tcp.read_exact(&mut skip)).await?;
        }
        other => {
            return Err(CoreError::Network(format!("unknown socks5 atyp={other}")));
        }
    }

    let tls_cfg = build_tls_config(&["http/1.1"], false)?;
    let sni = ServerName::try_from(target.host.clone()).map_err(|e| {
        CoreError::InvalidConfig(format!("invalid TLS host '{}': {e}", target.host))
    })?;
    socks5_io(
        ctx,
        "tunnel TLS handshake failed",
        TlsConnector::from(tls_cfg).connect(sni, tcp),
    )
    .await
}

pub(crate) async fn probe_through_socks(
    socks_port: u16,
    url_204: &str,
    ctx: &ProbeContext,
) -> CoreResult<TunnelMetrics> {
    let target = parse_https_target(url_204)?;
    let mut stream = socks5_tls_connect(socks_port, &target, ctx).await?;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n",
        target.path, target.host
    );
    let started = Instant::now();
    tokio::time::timeout(ctx.timeout, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| CoreError::Timeout(ctx.timeout.as_millis() as u64))??;
    let resp = read_http_response(&mut stream, 4096, ctx.timeout).await?;
    let ttfb_ms = started.elapsed().as_secs_f64() * 1000.0;
    drop(stream);

    if !(200..300).contains(&resp.status) {
        return Err(CoreError::Network(format!(
            "tunnel health check returned HTTP {}",
            resp.status
        )));
    }

    let download_mbps = match ctx.download_url.as_deref() {
        Some(url) if ctx.download_bytes > 0 && !url.trim().is_empty() => {
            tunnel_download(socks_port, url, ctx.download_bytes, ctx)
                .await
                .ok()
        }
        _ => None,
    };

    let upload_mbps = match ctx.upload_url.as_deref() {
        Some(url) if ctx.upload_bytes > 0 && !url.trim().is_empty() => {
            tunnel_upload(socks_port, url, ctx.upload_bytes, ctx)
                .await
                .ok()
        }
        _ => None,
    };

    let edge = probe_cf_trace_through_socks(socks_port, ctx).await;

    Ok(TunnelMetrics {
        ttfb_ms,
        download_mbps,
        upload_mbps,
        edge,
    })
}

async fn probe_cf_trace_through_socks(
    socks_port: u16,
    ctx: &ProbeContext,
) -> Option<nf_core::EdgeMeta> {
    let target = HttpTarget {
        host: "cp.cloudflare.com".to_string(),
        port: 443,
        path: "/cdn-cgi/trace".to_string(),
    };
    let mut stream = socks5_tls_connect(socks_port, &target, ctx).await.ok()?;
    let req = format!("GET /cdn-cgi/trace HTTP/1.1\r\nHost: cp.cloudflare.com\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n");
    tokio::time::timeout(ctx.timeout, stream.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;
    let resp = read_http_response(&mut stream, 8192, ctx.timeout)
        .await
        .ok()?;
    drop(stream);
    if !(200..300).contains(&resp.status) {
        return None;
    }
    let body = String::from_utf8_lossy(&resp.body);
    let parsed = parse_cf_trace(&body);
    (parsed.pop_code.is_some() || parsed.country.is_some()).then_some(parsed)
}

async fn tunnel_download(
    socks_port: u16,
    url: &str,
    target_bytes: usize,
    ctx: &ProbeContext,
) -> CoreResult<f64> {
    let target = parse_https_target(url)?;
    let sep = if target.path.contains('?') { '&' } else { '?' };
    let mut stream = socks5_tls_connect(socks_port, &target, ctx).await?;
    let full_path = format!("{}{sep}bytes={target_bytes}", target.path);
    stream_http_download(
        &mut stream,
        &target.host,
        &full_path,
        target_bytes,
        ctx.timeout,
        &ctx.cancel,
    )
    .await
}

async fn tunnel_upload(
    socks_port: u16,
    url: &str,
    payload_bytes: usize,
    ctx: &ProbeContext,
) -> CoreResult<f64> {
    let target = parse_https_target(url)?;
    let mut stream = socks5_tls_connect(socks_port, &target, ctx).await?;
    stream_http_upload(
        &mut stream,
        &target.host,
        &target.path,
        payload_bytes,
        ctx.timeout,
        &ctx.cancel,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_https_target_with_and_without_port() -> CoreResult<()> {
        let t1 = parse_https_target("https://cp.cloudflare.com/generate_204")?;
        assert_eq!(t1.host, "cp.cloudflare.com");
        assert_eq!(t1.port, 443);
        assert_eq!(t1.path, "/generate_204");

        let t2 = parse_https_target("https://example.org:8443/up")?;
        assert_eq!(t2.host, "example.org");
        assert_eq!(t2.port, 8443);
        assert_eq!(t2.path, "/up");
        Ok(())
    }

    #[test]
    fn temp_config_guard_deletes_file_on_drop() -> CoreResult<()> {
        let path = unique_config_path(999);
        std::fs::write(&path, b"{}")?;
        assert!(path.exists());
        {
            let _guard = TempConfigGuard(path.clone());
        }
        assert!(!path.exists());
        Ok(())
    }
}
