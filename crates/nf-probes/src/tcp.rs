use std::net::SocketAddr;
use std::time::Instant;

use async_trait::async_trait;
use nf_core::{
    CoreError, CoreResult, Probe, ProbeContext, ProbeMetrics, ProbeStage, StageOutcome,
    TargetCandidate,
};
use tokio::net::TcpStream;

/// Layer-4 TCP connect probe measuring true SYN-ACK RTT without relying on ICMP.
#[derive(Debug, Default)]
pub struct TcpProbe;

impl TcpProbe {
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Probe for TcpProbe {
    fn stage(&self) -> ProbeStage {
        ProbeStage::L4
    }

    fn name(&self) -> &str {
        "tcp-connect"
    }

    async fn execute(
        &self,
        candidate: &TargetCandidate,
        metrics: &mut ProbeMetrics,
        ctx: &ProbeContext,
    ) -> CoreResult<StageOutcome> {
        let addr = SocketAddr::new(candidate.ip, candidate.port);
        let started = Instant::now();

        let connect_result = tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(CoreError::Cancelled),
            res = tokio::time::timeout(ctx.timeout, TcpStream::connect(addr)) => res,
        };

        match connect_result {
            Ok(Ok(stream)) => {
                metrics.tcp_rtt_ms = Some(started.elapsed().as_secs_f64() * 1000.0);
                // Explicitly drop immediately to release ephemeral ports quickly.
                drop(stream);
                Ok(StageOutcome::Passed)
            }
            Ok(Err(err)) => Ok(StageOutcome::Rejected {
                reason: format!("tcp connect failed: {err}"),
            }),
            Err(_) => Ok(StageOutcome::Rejected {
                reason: format!("tcp timeout after {} ms", ctx.timeout.as_millis()),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tcp_probe_passes_on_open_local_socket() -> CoreResult<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let candidate = TargetCandidate::new(addr.ip(), addr.port(), "127.0.0.0/24");
        let mut metrics = ProbeMetrics::default();
        let ctx = ProbeContext::default();

        let outcome = TcpProbe::new()
            .execute(&candidate, &mut metrics, &ctx)
            .await?;
        assert_eq!(outcome, StageOutcome::Passed);
        assert!(metrics.tcp_rtt_ms.is_some());
        Ok(())
    }
}
