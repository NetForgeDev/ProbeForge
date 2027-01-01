use std::net::Ipv6Addr;
use std::time::Instant;

use async_trait::async_trait;
use nf_core::{
    CoreError, CoreResult, Probe, ProbeContext, ProbeMetrics, ProbeStage, StageOutcome,
    TargetCandidate,
};
use tokio::io::AsyncWriteExt;

use crate::tls_util::{
    compute_latency_stats, connect_tls, parse_cf_trace, read_http_response, resolve_host,
};

const MAX_TRACE_BODY: usize = 16 * 1024;
const USER_AGENT: &str = concat!("ProbeForge/", env!("CARGO_PKG_VERSION"));

/// Keep-Alive HTTP/1.1 edge verification probe (default path: `/cdn-cgi/trace`).
///
/// Measures median latency (`p50`), tail latency (`p95`), jitter (MAD), and drop rate
/// across multiple sequential requests on one TLS session, and enforces PoP/colo filters.
#[derive(Debug, Default)]
pub struct EdgeTraceProbe;

impl EdgeTraceProbe {
    pub const fn new() -> Self {
        Self
    }
}

pub(crate) fn format_host_header(candidate: &TargetCandidate, ctx: &ProbeContext) -> String {
    let raw = ctx
        .host_header
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| resolve_host(candidate, ctx));
    if raw.parse::<Ipv6Addr>().is_ok() {
        format!("[{raw}]")
    } else {
        raw
    }
}

fn trace_path(ctx: &ProbeContext) -> String {
    let raw = ctx
        .options
        .get("trace_path")
        .map(String::as_str)
        .unwrap_or("/cdn-cgi/trace")
        .trim();
    if raw.is_empty() {
        "/cdn-cgi/trace".to_string()
    } else if raw.starts_with('/') {
        raw.to_string()
    } else {
        format!("/{raw}")
    }
}

fn check_pop_policy(pop_code: Option<&str>, ctx: &ProbeContext) -> Option<String> {
    if ctx.allowed_pops.is_empty() && ctx.blocked_pops.is_empty() {
        return None;
    }
    let normalized = pop_code.map(|p| p.trim().to_ascii_uppercase());
    if let Some(ref code) = normalized {
        if ctx.blocked_pops.iter().any(|b| b == code) {
            return Some(format!("blocked PoP/colo: {code}"));
        }
    }
    if !ctx.allowed_pops.is_empty() {
        match normalized {
            Some(ref code) if ctx.allowed_pops.iter().any(|a| a == code) => {}
            Some(code) => return Some(format!("PoP/colo {code} not in allowed list")),
            None => return Some("missing PoP/colo code while allowlist is active".to_string()),
        }
    }
    None
}

#[async_trait]
impl Probe for EdgeTraceProbe {
    fn stage(&self) -> ProbeStage {
        ProbeStage::EdgeHttp
    }

    fn name(&self) -> &str {
        "edge-trace"
    }

    async fn execute(
        &self,
        candidate: &TargetCandidate,
        metrics: &mut ProbeMetrics,
        ctx: &ProbeContext,
    ) -> CoreResult<StageOutcome> {
        // Negotiate HTTP/1.1 explicitly so framed keep-alive requests parse deterministically.
        let (mut stream, _) = match connect_tls(candidate, ctx, &["http/1.1"]).await {
            Ok(pair) => pair,
            Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
            Err(err) => {
                return Ok(StageOutcome::Rejected {
                    reason: format!("trace-connect: {err}"),
                });
            }
        };

        let host = format_host_header(candidate, ctx);
        let path = trace_path(ctx);
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nConnection: keep-alive\r\n\r\n"
        );
        let samples_target = ctx.sample_count.max(1);
        let mut samples_attempted: usize = 0;
        let mut rtts: Vec<f64> = Vec::with_capacity(samples_target);
        let mut last_error: Option<String> = None;

        for idx in 0..samples_target {
            if ctx.cancel.is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            samples_attempted += 1;
            let started = Instant::now();
            if let Err(err) = tokio::time::timeout(ctx.timeout, stream.write_all(req.as_bytes()))
                .await
                .map_err(|_| CoreError::Timeout(ctx.timeout.as_millis() as u64))
                .and_then(|r| r.map_err(|e| CoreError::Network(format!("trace write failed: {e}"))))
            {
                last_error = Some(format!("trace: {err}"));
                break;
            }
            let resp = match read_http_response(&mut stream, MAX_TRACE_BODY, ctx.timeout).await {
                Ok(r) => r,
                Err(err) => {
                    last_error = Some(format!("trace: {err}"));
                    break;
                }
            };
            if !(200..300).contains(&resp.status) {
                last_error = Some(format!("unexpected HTTP status {}", resp.status));
                break;
            }
            rtts.push(started.elapsed().as_secs_f64() * 1000.0);

            if idx == 0 {
                let body = String::from_utf8_lossy(&resp.body);
                let parsed = parse_cf_trace(&body);
                let pop_ref = parsed.pop_code.as_deref();
                if let Some(reason) = check_pop_policy(pop_ref, ctx) {
                    metrics.edge = Some(parsed);
                    return Ok(StageOutcome::Rejected { reason });
                }
                if parsed.pop_code.is_some() || parsed.country.is_some() || !parsed.extra.is_empty()
                {
                    let edge = metrics.edge.get_or_insert_with(Default::default);
                    if edge.provider.is_none() {
                        edge.provider = parsed.provider;
                    }
                    if parsed.pop_code.is_some() {
                        edge.pop_code = parsed.pop_code;
                    }
                    if parsed.country.is_some() {
                        edge.country = parsed.country;
                    }
                    if edge.http_version.is_none() {
                        edge.http_version = parsed.http_version;
                    }
                    if edge.tls_version.is_none() {
                        edge.tls_version = parsed.tls_version;
                    }
                    edge.extra.extend(parsed.extra);
                }
            }
            // Honor server-requested `Connection: close` so it is never counted as a drop.
            let server_closing = resp
                .headers
                .get("connection")
                .is_some_and(|v| v.to_ascii_lowercase().contains("close"));
            if server_closing {
                break;
            }
        }

        drop(stream);

        if rtts.is_empty() {
            return Ok(StageOutcome::Rejected {
                reason: last_error.unwrap_or_else(|| "no valid edge-trace samples".to_string()),
            });
        }

        let (p50, p95, jitter) = compute_latency_stats(&rtts);
        let denom = samples_attempted.max(1);
        let drop_rate = (denom.saturating_sub(rtts.len())) as f64 / denom as f64;
        metrics.http_p50_ms = Some(p50);
        metrics.http_p95_ms = Some(p95);
        metrics.jitter_ms = Some(jitter);
        metrics.drop_rate = Some(drop_rate);
        Ok(StageOutcome::Passed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pop_policy_enforces_allow_and_block_lists() {
        let mut ctx = ProbeContext {
            blocked_pops: vec!["DXB".to_string()],
            ..ProbeContext::default()
        };
        assert!(check_pop_policy(Some("DXB"), &ctx).is_some());
        assert!(check_pop_policy(Some("FRA"), &ctx).is_none());

        ctx.blocked_pops.clear();
        ctx.allowed_pops = vec!["FRA".to_string(), "AMS".to_string()];
        assert!(check_pop_policy(Some("FRA"), &ctx).is_none());
        assert!(check_pop_policy(Some("IST"), &ctx).is_some());
        assert!(check_pop_policy(None, &ctx).is_some());
    }
}
