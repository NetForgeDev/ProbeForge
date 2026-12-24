use async_trait::async_trait;
use nf_core::{
    CoreError, CoreResult, EdgeMeta, Probe, ProbeContext, ProbeMetrics, ProbeStage, StageOutcome,
    TargetCandidate,
};
use rustls::ProtocolVersion;

use crate::tls_util::connect_tls;

/// Layer-5/6 TLS handshake probe validating SNI reachability, ALPN, and TLS version.
#[derive(Debug, Default)]
pub struct TlsProbe;

impl TlsProbe {
    pub const fn new() -> Self {
        Self
    }
}

fn requested_alpn(ctx: &ProbeContext) -> Vec<&str> {
    if let Some(raw) = ctx.options.get("alpn") {
        let parsed: Vec<&str> = raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !parsed.is_empty() {
            return parsed;
        }
    }
    vec!["h2", "http/1.1"]
}

fn format_tls_version(ver: Option<ProtocolVersion>) -> Option<String> {
    match ver {
        Some(ProtocolVersion::TLSv1_3) => Some("TLSv1.3".to_string()),
        Some(ProtocolVersion::TLSv1_2) => Some("TLSv1.2".to_string()),
        Some(other) => Some(format!("{other:?}")),
        None => None,
    }
}

#[async_trait]
impl Probe for TlsProbe {
    fn stage(&self) -> ProbeStage {
        ProbeStage::Tls
    }

    fn name(&self) -> &str {
        "tls-handshake"
    }

    async fn execute(
        &self,
        candidate: &TargetCandidate,
        metrics: &mut ProbeMetrics,
        ctx: &ProbeContext,
    ) -> CoreResult<StageOutcome> {
        let alpn = requested_alpn(ctx);
        match connect_tls(candidate, ctx, &alpn).await {
            Ok((stream, rtt_ms)) => {
                metrics.tls_rtt_ms = Some(rtt_ms);
                let conn = stream.get_ref().1;
                let meta = metrics.edge.get_or_insert_with(EdgeMeta::default);
                meta.tls_version = format_tls_version(conn.protocol_version());
                if let Some(proto) = conn.alpn_protocol() {
                    meta.http_version = Some(String::from_utf8_lossy(proto).into_owned());
                }
                drop(stream);
                Ok(StageOutcome::Passed)
            }
            Err(CoreError::Cancelled) => Err(CoreError::Cancelled),
            Err(err) => Ok(StageOutcome::Rejected {
                reason: format!("tls: {err}"),
            }),
        }
    }
}
