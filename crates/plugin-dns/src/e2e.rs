//! Optional Stage 4 E2E DNS tunnel verification (VayDNS, DNSTT-compat, MasterDnsVPN, Custom).

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nf_core::{CoreError, CoreResult, HostServices, ScanEvent, ScanPhase, ScanResult};
use nf_engines::verify_sha256;
use nf_probes::tls_util::{build_tls_config, read_http_response};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::models::{DnsE2eEngine, DnsSettings, DnsTransport};

const STARTUP_WAIT: Duration = Duration::from_secs(6);
const USER_AGENT: &str = concat!("ProbeForge/", env!("CARGO_PKG_VERSION"));

struct TempGuard(Vec<PathBuf>);

impl Drop for TempGuard {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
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

/// Generates a minimal temporary `MasterDnsVPN` TOML client config for one resolver.
pub fn build_masterdns_toml(
    domain: &str,
    encrypt_key: &str,
    encrypt_method: &str,
    local_port: u16,
    resolvers_file: &Path,
) -> String {
    let res_path = resolvers_file.to_string_lossy().replace('\\', "/");
    let method = if encrypt_method.trim().is_empty() {
        "chacha20"
    } else {
        encrypt_method.trim()
    };
    format!(
        "DOMAIN = \"{}\"\n\
         ENCRYPTION_KEY = \"{}\"\n\
         ENCRYPTION_METHOD = \"{}\"\n\
         RESOLVERS_FILE = \"{}\"\n\
         LISTEN_IP = \"127.0.0.1\"\n\
         LISTEN_PORT = {}\n\
         AUTO_TEST_RESOLVERS = false\n",
        domain.trim().replace('"', ""),
        encrypt_key.trim().replace('"', ""),
        method.replace('"', ""),
        res_path,
        local_port
    )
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

async fn probe_socks_204(
    socks_port: u16,
    test_url: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> CoreResult<f64> {
    let (host, port, path) = parse_test_url(test_url)?;
    let addr = SocketAddr::from(([127, 0, 0, 1], socks_port));
    let mut tcp = socks_io(timeout, cancel, TcpStream::connect(addr)).await?;

    socks_io(timeout, cancel, tcp.write_all(&[0x05, 0x01, 0x00])).await?;
    let mut greet = [0u8; 2];
    socks_io(timeout, cancel, tcp.read_exact(&mut greet)).await?;
    if greet != [0x05, 0x00] {
        return Err(CoreError::Network("SOCKS5 greeting rejected".to_string()));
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
    let sni = ServerName::try_from(host.clone())
        .map_err(|e| CoreError::InvalidConfig(format!("invalid TLS host: {e}")))?;
    let mut tls = socks_io(
        timeout,
        cancel,
        TlsConnector::from(tls_cfg).connect(sni, tcp),
    )
    .await?;

    let http_req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n"
    );
    let started = Instant::now();
    socks_io(timeout, cancel, tls.write_all(http_req.as_bytes())).await?;
    let resp = read_http_response(&mut tls, 4096, timeout).await?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    if !(200..300).contains(&resp.status) {
        return Err(CoreError::Network(format!("HTTP {}", resp.status)));
    }
    Ok(elapsed_ms)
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

async fn resolve_e2e_binary(
    settings: &DnsSettings,
    host: &HostServices,
) -> CoreResult<(PathBuf, Option<String>)> {
    if !settings.e2e_custom_bin.trim().is_empty() {
        let p = PathBuf::from(settings.e2e_custom_bin.trim());
        if !p.is_file() {
            return Err(CoreError::Engine(format!(
                "custom binary not found: '{}'",
                p.display()
            )));
        }
        return Ok((p, None));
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
    Ok((info.binary_path, Some(info.sha256)))
}

async fn verify_one(
    idx: usize,
    bin: PathBuf,
    candidate: ScanResult,
    settings: DnsSettings,
    cancel: CancellationToken,
) -> (usize, CoreResult<f64>) {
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
            let toml = build_masterdns_toml(
                &settings.tunnel_domain,
                &settings.e2e_pubkey,
                &settings.e2e_encrypt_method,
                local_port,
                &res_file,
            );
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
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW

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
    let outcome = probe_socks_204(local_port, &settings.e2e_test_url, timeout, &cancel).await;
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
    let (bin, _sha) = match resolve_e2e_binary(settings, host).await {
        Ok(pair) => pair,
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
                Ok(ttfb_ms) => {
                    ok_count += 1;
                    results[idx].verified_by_core = true;
                    results[idx].metrics.core_ttfb_ms = Some(ttfb_ms);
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
        assert_eq!(args[args.len() - 2], "t.example.com");
        assert_eq!(args[args.len() - 1], "127.0.0.1:1080");
    }

    #[test]
    fn expands_custom_placeholders_and_masterdns_toml() {
        let args = expand_custom_args(
            "-r {ip}:{port} -d {domain} -k {pubkey} -l {listen}",
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            53,
            "z.example.org",
            "abc",
            "127.0.0.1:9000",
        );
        assert_eq!(args[1], "8.8.8.8:53");
        assert_eq!(args[3], "z.example.org");
        assert_eq!(args[7], "127.0.0.1:9000");

        let toml = build_masterdns_toml(
            "z.example.org",
            "secret",
            "chacha20",
            1080,
            Path::new("/tmp/res.txt"),
        );
        assert!(toml.contains("DOMAIN = \"z.example.org\""));
        assert!(toml.contains("LISTEN_PORT = 1080"));
    }
}
