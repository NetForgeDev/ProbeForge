use async_trait::async_trait;
use nf_core::{
    CoreError, CoreResult, Probe, ProbeContext, ProbeMetrics, ProbeStage, StageOutcome,
    TargetCandidate,
};

use crate::edge_trace::format_host_header;
use crate::tls_util::{connect_tls, stream_http_download, stream_http_upload};

/// Measures real bidirectional download and upload throughput directly against a candidate IP.
///
/// Helps catch candidates with healthy ping that suffer from throttling or zero-upload issues.
#[derive(Debug, Default)]
pub struct ThroughputProbe;

impl ThroughputProbe {
    pub const fn new() -> Self {
        Self
    }
}

/// Extracts `(host, path_and_query)` from an `http://` or `https://` URL without extra crates.
fn split_http_target(url: &str) -> CoreResult<(String, String)> {
    let trimmed = url.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| CoreError::InvalidConfig(format!("invalid throughput URL: '{trimmed}'")))?;

    let (authority, rest) = match without_scheme.find(['/', '?']) {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, "/"),
    };
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .map(|h| format!("{h}]"))
            .unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or("").to_string()
    };
    if host.is_empty() {
        return Err(CoreError::InvalidConfig(format!(
            "throughput URL missing host: '{trimmed}'"
        )));
    }
    Ok((host, rest.to_string()))
}

fn context_with_endpoint_host(base: &ProbeContext, url_host: &str) -> ProbeContext {
    let mut ctx = base.clone();
    // Respect user-supplied SNI/Host overrides; otherwise default to the throughput URL host.
    if ctx.sni.as_deref().is_none_or(|s| s.trim().is_empty()) {
        ctx.sni = Some(url_host.to_string());
    }
    if ctx
        .host_header
        .as_deref()
        .is_none_or(|s| s.trim().is_empty())
    {
        ctx.host_header = Some(url_host.to_string());
    }
    ctx
}

async fn run_download(
    candidate: &TargetCandidate,
    url: &str,
    target_bytes: usize,
    base_ctx: &ProbeContext,
) -> CoreResult<f64> {
    let (host, path) = split_http_target(url)?;
    let ctx = context_with_endpoint_host(base_ctx, &host);
    let separator = if path.contains('?') { '&' } else { '?' };
    let full_path = format!("{path}{separator}bytes={target_bytes}");
    let host_header = format_host_header(candidate, &ctx);

    let (mut stream, _) = connect_tls(candidate, &ctx, &["http/1.1"]).await?;
    let mbps = stream_http_download(
        &mut stream,
        &host_header,
        &full_path,
        target_bytes,
        ctx.timeout,
        &ctx.cancel,
    )
    .await;
    drop(stream);
    mbps
}

async fn run_upload(
    candidate: &TargetCandidate,
    url: &str,
    payload_bytes: usize,
    base_ctx: &ProbeContext,
) -> CoreResult<f64> {
    let (host, path) = split_http_target(url)?;
    let ctx = context_with_endpoint_host(base_ctx, &host);
    let host_header = format_host_header(candidate, &ctx);

    let (mut stream, _) = connect_tls(candidate, &ctx, &["http/1.1"]).await?;
    let mbps = stream_http_upload(
        &mut stream,
        &host_header,
        &path,
        payload_bytes,
        ctx.timeout,
        &ctx.cancel,
    )
    .await;
    drop(stream);
    mbps
}

#[async_trait]
impl Probe for ThroughputProbe {
    fn stage(&self) -> ProbeStage {
        ProbeStage::Throughput
    }

    fn name(&self) -> &str {
        "throughput-dl-ul"
    }

    async fn execute(
        &self,
        candidate: &TargetCandidate,
        metrics: &mut ProbeMetrics,
        ctx: &ProbeContext,
    ) -> CoreResult<StageOutcome> {
        let mut dl_err: Option<String> = None;
        let mut ul_err: Option<String> = None;
        let mut attempted = 0usize;
        let mut succeeded = 0usize;

        if let Some(ref dl_url) = ctx.download_url {
            if ctx.download_bytes > 0 && !dl_url.trim().is_empty() {
                attempted += 1;
                match run_download(candidate, dl_url, ctx.download_bytes, ctx).await {
                    Ok(mbps) => {
                        metrics.download_mbps = Some(mbps);
                        succeeded += 1;
                    }
                    Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                    Err(err) => {
                        metrics.download_mbps = Some(0.0);
                        dl_err = Some(format!("dl: {err}"));
                    }
                }
            }
        }

        if let Some(ref ul_url) = ctx.upload_url {
            if ctx.upload_bytes > 0 && !ul_url.trim().is_empty() {
                attempted += 1;
                match run_upload(candidate, ul_url, ctx.upload_bytes, ctx).await {
                    Ok(mbps) => {
                        metrics.upload_mbps = Some(mbps);
                        succeeded += 1;
                    }
                    Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                    Err(err) => {
                        metrics.upload_mbps = Some(0.0);
                        ul_err = Some(format!("ul: {err}"));
                    }
                }
            }
        }

        // Only reject when every attempted direction failed; single-direction drops stay visible with 0.0 Mbps.
        if attempted > 0 && succeeded == 0 {
            let reason = dl_err
                .or(ul_err)
                .unwrap_or_else(|| "throughput failed".to_string());
            return Ok(StageOutcome::Rejected { reason });
        }

        Ok(StageOutcome::Passed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_https_target_cleanly() -> CoreResult<()> {
        let (host, path) = split_http_target("https://speed.cloudflare.com/__down?foo=1")?;
        assert_eq!(host, "speed.cloudflare.com");
        assert_eq!(path, "/__down?foo=1");

        let (v6_host, v6_path) = split_http_target("https://[2606:4700::1]:443/test")?;
        assert_eq!(v6_host, "[2606:4700::1]");
        assert_eq!(v6_path, "/test");
        Ok(())
    }

    #[test]
    fn calculates_mbps_accurately() {
        use std::time::Duration;
        let mbps = crate::tls_util::bytes_to_mbps(125_000, Duration::from_secs(1));
        assert!((mbps - 1.0).abs() < 1e-6);
        assert_eq!(crate::tls_util::bytes_to_mbps(100, Duration::ZERO), 0.0);
    }
}
