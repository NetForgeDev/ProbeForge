use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nf_core::{CoreError, CoreResult, EdgeMeta, ProbeContext, TargetCandidate};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

// Kept on `ring` to avoid requiring NASM on Windows builds; `aws-lc-rs` can be added later as an optional feature.
#[allow(deprecated)]
fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Permissive certificate verifier used only when the user explicitly opts into `allow_insecure`.
#[derive(Debug)]
struct NoCertificateVerifier;

impl ServerCertVerifier for NoCertificateVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a pure-Rust `ring`-backed TLS client configuration without mutating global state.
pub fn build_tls_config(alpn: &[&str], allow_insecure: bool) -> CoreResult<Arc<ClientConfig>> {
    let provider = Arc::new(crypto_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| CoreError::Network(format!("tls protocol init failed: {e}")))?;

    let mut config = if allow_insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerifier))
            .with_no_client_auth()
    } else {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    if !alpn.is_empty() {
        config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    }
    Ok(Arc::new(config))
}

/// Determines whether insecure certificates were explicitly enabled in `ctx`.
pub fn allow_insecure(ctx: &ProbeContext) -> bool {
    ctx.options
        .get("allow_insecure")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// Resolves the SNI / Host header target for a candidate probe.
pub fn resolve_host(candidate: &TargetCandidate, ctx: &ProbeContext) -> String {
    if let Some(ref sni) = ctx.sni {
        if !sni.trim().is_empty() {
            return sni.trim().to_string();
        }
    }
    if let Some(ref host) = ctx.host_header {
        if !host.trim().is_empty() {
            return host.trim().to_string();
        }
    }
    candidate.ip.to_string()
}

/// Opens a TCP+TLS connection directly to `(candidate.ip, candidate.port)` with explicit SNI.
pub async fn connect_tls(
    candidate: &TargetCandidate,
    ctx: &ProbeContext,
    alpn: &[&str],
) -> CoreResult<(TlsStream<TcpStream>, f64)> {
    let host = resolve_host(candidate, ctx);
    let server_name = ServerName::try_from(host.clone())
        .map_err(|e| CoreError::InvalidConfig(format!("invalid TLS server name '{host}': {e}")))?;
    let config = build_tls_config(alpn, allow_insecure(ctx))?;
    let connector = TlsConnector::from(config);
    let addr = SocketAddr::new(candidate.ip, candidate.port);

    let tcp = tokio::select! {
        _ = ctx.cancel.cancelled() => return Err(CoreError::Cancelled),
        res = tokio::time::timeout(ctx.timeout, TcpStream::connect(addr)) => {
            res.map_err(|_| CoreError::Timeout(ctx.timeout.as_millis() as u64))?
                .map_err(|e| CoreError::Network(format!("tcp connect failed: {e}")))?
        }
    };
    let _ = tcp.set_nodelay(true);

    let tls_started = Instant::now();
    let tls = tokio::select! {
        _ = ctx.cancel.cancelled() => return Err(CoreError::Cancelled),
        res = tokio::time::timeout(ctx.timeout, connector.connect(server_name, tcp)) => {
            res.map_err(|_| CoreError::Timeout(ctx.timeout.as_millis() as u64))?
                .map_err(|e| CoreError::Network(format!("tls handshake failed: {e}")))?
        }
    };

    Ok((tls, tls_started.elapsed().as_secs_f64() * 1000.0))
}

/// Parsed HTTP/1.1 response head and bounded body.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Reads a single HTTP/1.1 response while preserving keep-alive framing when possible.
pub async fn read_http_response<S: AsyncRead + Unpin>(
    stream: &mut S,
    max_body_bytes: usize,
    timeout: Duration,
) -> CoreResult<HttpResponse> {
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 32 * 1024 {
            return Err(CoreError::Network(
                "HTTP header exceeded 32 KiB".to_string(),
            ));
        }
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            return Err(CoreError::Timeout(timeout.as_millis() as u64));
        }
        let n = tokio::time::timeout(remain, stream.read(&mut chunk))
            .await
            .map_err(|_| CoreError::Timeout(timeout.as_millis() as u64))?
            .map_err(|e| CoreError::Network(format!("HTTP read failed: {e}")))?;
        if n == 0 {
            return Err(CoreError::Network(
                "connection closed before HTTP headers".to_string(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let (status, headers) = parse_http_head(&head)?;
    let mut body = buf[header_end + 4..].to_vec();

    if status == 101 || status == 204 || status == 304 {
        body.clear();
        return Ok(HttpResponse {
            status,
            headers,
            body,
        });
    }

    if let Some(len) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        let target = len.min(max_body_bytes);
        while body.len() < target {
            let remain = deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                return Err(CoreError::Timeout(timeout.as_millis() as u64));
            }
            let n = tokio::time::timeout(remain, stream.read(&mut chunk))
                .await
                .map_err(|_| CoreError::Timeout(timeout.as_millis() as u64))?
                .map_err(|e| CoreError::Network(format!("HTTP body read failed: {e}")))?;
            if n == 0 {
                break;
            }
            let take = (target - body.len()).min(n);
            body.extend_from_slice(&chunk[..take]);
        }
    } else if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        while !body.ends_with(b"0\r\n\r\n") && body.len() < max_body_bytes {
            let remain = deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                return Err(CoreError::Timeout(timeout.as_millis() as u64));
            }
            let n = tokio::time::timeout(remain, stream.read(&mut chunk))
                .await
                .map_err(|_| CoreError::Timeout(timeout.as_millis() as u64))?
                .map_err(|e| CoreError::Network(format!("chunked read failed: {e}")))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body = decode_chunked(&body);
        body.truncate(max_body_bytes);
    }

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn parse_http_head(head: &str) -> CoreResult<(u16, BTreeMap<String, String>)> {
    let mut lines = head.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| CoreError::Network("empty HTTP status line".to_string()))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| CoreError::Network(format!("invalid HTTP status line: {status_line}")))?;

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Ok((status, headers))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decode_chunked(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < input.len() {
        let Some(rel_end) = find_subslice(&input[pos..], b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&input[pos..pos + rel_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        if size == 0 {
            break;
        }
        let start = pos + rel_end + 2;
        let end = start.saturating_add(size).min(input.len());
        out.extend_from_slice(&input[start..end]);
        pos = end.saturating_add(2);
    }
    out
}

/// Parses Cloudflare `/cdn-cgi/trace` key=value text into [`EdgeMeta`].
pub fn parse_cf_trace(body: &str) -> EdgeMeta {
    let mut meta = EdgeMeta {
        provider: Some("cloudflare".to_string()),
        ..EdgeMeta::default()
    };
    for line in body.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match key {
            "colo" => meta.pop_code = Some(val.to_ascii_uppercase()),
            "http" => meta.http_version = Some(val.to_string()),
            "tls" => meta.tls_version = Some(val.to_string()),
            "loc" => meta.country = Some(val.to_ascii_uppercase()),
            _ => {
                meta.extra.insert(key.to_string(), val.to_string());
            }
        }
    }
    meta
}

/// Returns `(p50_ms, p95_ms, jitter_mad_ms)` for a non-empty RTT sample slice.
pub fn compute_latency_stats(samples: &[f64]) -> (f64, f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let p50 = percentile(&sorted, 0.50);
    let p95 = percentile(&sorted, 0.95);

    let mut abs_devs: Vec<f64> = sorted.iter().map(|v| (v - p50).abs()).collect();
    abs_devs.sort_by(|a, b| a.total_cmp(b));
    let jitter_mad = percentile(&abs_devs, 0.50);
    (p50, p95, jitter_mad)
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cf_trace_fields() {
        let raw = "fl=123\nh=speed.cloudflare.com\ncolo=fra\nhttp=http/2\ntls=TLSv1.3\nloc=DE\nwarp=off\n";
        let meta = parse_cf_trace(raw);
        assert_eq!(meta.pop_code.as_deref(), Some("FRA"));
        assert_eq!(meta.http_version.as_deref(), Some("http/2"));
        assert_eq!(meta.tls_version.as_deref(), Some("TLSv1.3"));
        assert_eq!(meta.country.as_deref(), Some("DE"));
        assert_eq!(meta.extra.get("warp").map(String::as_str), Some("off"));
    }

    #[test]
    fn computes_p50_p95_and_jitter() {
        let (p50, p95, jitter) = compute_latency_stats(&[100.0, 102.0, 104.0, 106.0, 140.0]);
        assert!((p50 - 104.0).abs() < f64::EPSILON);
        assert!(p95 >= 106.0);
        assert!(jitter > 0.0);
    }

    #[test]
    fn decodes_chunked_body_cleanly() {
        let raw = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw), b"Wikipedia");
    }
}
