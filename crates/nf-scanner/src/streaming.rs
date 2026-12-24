use std::sync::Arc;
use std::time::Duration;

use nf_core::{ProbeContext, ProxyEngine, ScanEvent, ScanResult, Scorer};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const STREAM_CHANNEL_CAPACITY: usize = 64;
const STREAM_FLUSH_INTERVAL: Duration = Duration::from_millis(1500);

/// Summary produced by the background streaming proxy-core verifier when drained.
#[derive(Debug, Default)]
pub struct CoreStreamStats {
    pub verified_results: Vec<ScanResult>,
    pub total_checked: usize,
    pub total_ok: usize,
    pub first_error: Option<String>,
}

/// Handle to a single background pooled `ProxyEngine` worker running alongside Stages 1–3.
pub struct StreamingCoreHandle {
    pub tx: mpsc::Sender<ScanResult>,
    pub join: JoinHandle<CoreStreamStats>,
}

/// Spawns a bounded background verifier that drains Stage 3 hits into pooled Xray batches
/// and emits updated `ResultBatch` events immediately so `Core: OK` rows appear live.
#[allow(clippy::too_many_arguments)]
pub fn spawn_core_verifier(
    engine: Arc<dyn ProxyEngine>,
    scorer: Arc<dyn Scorer>,
    ctx: ProbeContext,
    batch_size: usize,
    stop_after_ok: usize,
    max_kept: usize,
    stop_signal: CancellationToken,
    event_tx: Option<mpsc::Sender<ScanEvent>>,
) -> StreamingCoreHandle {
    let (tx, mut rx) = mpsc::channel::<ScanResult>(STREAM_CHANNEL_CAPACITY);
    let effective_batch = batch_size.max(1);
    let keep_cap = max_kept.max(10);

    let join = tokio::spawn(async move {
        let mut stats = CoreStreamStats::default();
        let mut pending: Vec<ScanResult> = Vec::with_capacity(effective_batch);
        let mut tick = tokio::time::interval(STREAM_FLUSH_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut closed = false;

        loop {
            if ctx.cancel.is_cancelled() {
                break;
            }

            if !closed {
                tokio::select! {
                    _ = ctx.cancel.cancelled() => break,
                    maybe_item = rx.recv() => {
                        match maybe_item {
                            Some(item) => pending.push(item),
                            None => closed = true,
                        }
                    }
                    _ = tick.tick(), if !pending.is_empty() => {}
                }
            }

            let should_flush = pending.len() >= effective_batch || (closed && !pending.is_empty());
            let timed_flush = !pending.is_empty() && !closed;

            if !(should_flush || timed_flush) {
                if closed {
                    break;
                }
                continue;
            }

            // Wait briefly to coalesce bursts into one Xray process when the channel is still active.
            if timed_flush && !should_flush && rx.is_empty() {
                // Flush the partial batch immediately on timer tick.
            } else if !should_flush {
                continue;
            }

            let take = pending.len().min(effective_batch);
            let mut batch: Vec<ScanResult> = pending.drain(..take).collect();

            match engine.verify_batch(&mut batch, &ctx).await {
                Ok(()) => {
                    for item in &mut batch {
                        stats.total_checked = stats.total_checked.saturating_add(1);
                        if item.verified_by_core {
                            stats.total_ok = stats.total_ok.saturating_add(1);
                        } else if stats.first_error.is_none() {
                            stats.first_error = item.failure_reason.clone();
                        }
                        item.score = scorer.score(item);
                    }

                    if let Some(ref etx) = event_tx {
                        let _ = etx
                            .send(ScanEvent::ResultBatch {
                                results: batch.clone(),
                            })
                            .await;
                    }

                    stats.verified_results.extend(batch);
                    // Keep only the top-scoring verified items in long continuous runs.
                    if stats.verified_results.len() > keep_cap.saturating_mul(2) {
                        stats
                            .verified_results
                            .sort_by(|a, b| b.score.total_cmp(&a.score));
                        stats.verified_results.truncate(keep_cap);
                    }

                    if stop_after_ok > 0 && stats.total_ok >= stop_after_ok {
                        stop_signal.cancel();
                        break;
                    }
                }
                Err(err) => {
                    if stats.first_error.is_none() {
                        stats.first_error = Some(err.to_string());
                    }
                    if let Some(ref etx) = event_tx {
                        let _ = etx
                            .send(ScanEvent::Warning {
                                message: format!("Real-core batch error: {err}"),
                            })
                            .await;
                    }
                }
            }

            if closed && pending.is_empty() {
                break;
            }
        }

        stats
    });

    StreamingCoreHandle { tx, join }
}
