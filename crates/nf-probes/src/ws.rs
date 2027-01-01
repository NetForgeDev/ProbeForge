use async_trait::async_trait;
use nf_core::{
    CoreError, CoreResult, Probe, ProbeContext, ProbeMetrics, ProbeStage, StageOutcome,
    TargetCandidate,
};
use tokio::io::AsyncWriteExt;

use crate::edge_trace::format_host_header;
use crate::tls_util::{connect_tls, read_http_response};

const MAX_WS_HANDSHAKE_BODY: usize = 4 * 1024;
// Valid RFC 6455 16-byte base64 Sec-WebSocket-Key used for upgrade verification.
const WS_PROBE_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const USER_AGENT: &str = concat!("ProbeForge/", env!("CARGO_PKG_VERSION"));

/// Verifies an HTTP/1.1 WebSocket Upgrade (`101 Switching Protocols`) without needing a UUID.
#[derive(Debug, Default)]
pub struct WsUpgradeProbe;

impl WsUpgradeProbe {
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Probe for WsUpgradeProbe {
    fn stage(&self) -> ProbeStage {
        ProbeStage::WsUpgrade
    }

    fn name(&self) -> &str {
        "ws-upgrade"
    }

    async fn execute(
        &self,
        candidate: &TargetCandidate,
        metrics: &mut ProbeMetrics,
        ctx: &ProbeContext,
    ) -> CoreResult<StageOutcome> {
        let Some(raw_path) = ctx
            .ws_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(StageOutcome::Passed);
        };
        let path = if raw_path.starts_with('/') {
            raw_path.to_string()
        } else {
            format!("/{raw_path}")
        };

        let (mut stream, _) = match connect_tls(candidate, ctx, &["http/1.1"]).await {
            Ok(pair) => pair,
            Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
            Err(err) => {
                metrics.ws_upgrade_ok = Some(false);
                return Ok(StageOutcome::Rejected {
                    reason: format!("ws connect failed: {err}"),
                });
            }
        };

        let host = format_host_header(candidate, ctx);
        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {WS_PROBE_KEY}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             User-Agent: {USER_AGENT}\r\n\r\n"
        );

        let write_res = tokio::time::timeout(ctx.timeout, stream.write_all(req.as_bytes()))
            .await
            .map_err(|_| CoreError::Timeout(ctx.timeout.as_millis() as u64))
            .and_then(|r| r.map_err(|e| CoreError::Network(format!("ws write failed: {e}"))));

        if let Err(err) = write_res {
            metrics.ws_upgrade_ok = Some(false);
            return Ok(StageOutcome::Rejected {
                reason: err.to_string(),
            });
        }

        let resp = match read_http_response(&mut stream, MAX_WS_HANDSHAKE_BODY, ctx.timeout).await {
            Ok(r) => r,
            Err(err) => {
                metrics.ws_upgrade_ok = Some(false);
                return Ok(StageOutcome::Rejected {
                    reason: format!("ws handshake failed: {err}"),
                });
            }
        };
        drop(stream);

        let upgraded = resp.status == 101
            && resp
                .headers
                .get("upgrade")
                .is_some_and(|v| v.to_ascii_lowercase().contains("websocket"));

        metrics.ws_upgrade_ok = Some(upgraded);
        if upgraded {
            Ok(StageOutcome::Passed)
        } else {
            Ok(StageOutcome::Rejected {
                reason: format!("ws upgrade rejected with HTTP {}", resp.status),
            })
        }
    }
}
