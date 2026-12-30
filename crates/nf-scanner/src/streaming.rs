use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nf_core::{ProbeContext, ProxyEngine, ScanEvent, ScanPhase, ScanProgress, ScanResult, Scorer};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const STREAM_CHANNEL_CAPACITY: usize = 256;
const STREAM_FLUSH_INTERVAL: Duration = Duration::from_millis(1500);

/// Thread-safe live counters shared between Stages 1–3 and the background Xray worker.
#[derive(Debug, Default)]
pub struct CoreLiveCounters {
    pub submitted: AtomicUsize,
    pub in_flight: AtomicUsize,
    pub checked: AtomicUsize,
    pub ok: AtomicUsize,
    pub failed: AtomicUsize,
}

impl CoreLiveCounters {
    /// Copies live core progress fields into a [`ScanProgress`] snapshot.
    pub fn apply_to(&self, progress: &mut ScanProgress) {
        let submitted = self.submitted.load(Ordering::Relaxed);
        let in_flight = self.in_flight.load(Ordering::Relaxed);
        let checked = self.checked.load(Ordering::Relaxed);
        progress.core_in_flight = in_flight;
        progress.core_checked = checked;
        progress.core_ok = self.ok.load(Ordering::Relaxed);
        progress.core_failed = self.failed.load(Ordering::Relaxed);
        progress.core_queued = submitted.saturating_sub(checked).saturating_sub(in_flight);
    }
}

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
    pub counters: Arc<CoreLiveCounters>,
}

/// Spawns a bounded background verifier that drains Stage 3 hits into pooled Xray batches
/// and emits updated `Progress` and `ResultBatch` events immediately so `Core: OK` rows
/// and Xray queue status appear live.
#[allow(clippy::too_many_arguments)]
pub fn spawn_core_verifier(
    engine: Arc<dyn ProxyEngine>,
    scorer: Arc<dyn Scorer>,
    ctx: ProbeContext,
    started: Instant,
    batch_size: usize,
    stop_after_ok: usize,
    max_kept: usize,
    stop_signal: CancellationToken,
    event_tx: Option<mpsc::Sender<ScanEvent>>,
) -> StreamingCoreHandle {
    let (tx, mut rx) = mpsc::channel::<ScanResult>(STREAM_CHANNEL_CAPACITY);
    let counters = Arc::new(CoreLiveCounters::default());
    let worker_counters = counters.clone();
    let effective_batch = batch_size.max(1);
    let keep_cap = max_kept.max(10);

    let join = tokio::spawn(async move {
        let mut stats = CoreStreamStats::default();
        let mut pending: Vec<ScanResult> = Vec::with_capacity(effective_batch);
        let mut tick = tokio::time::interval(STREAM_FLUSH_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut closed = false;
        let mut consecutive_batch_errors: usize = 0;

        loop {
            if ctx.cancel.is_cancelled() {
                break;
            }

            let mut tick_fired = false;
            if !closed {
                let was_empty = pending.is_empty();
                tokio::select! {
                    _ = ctx.cancel.cancelled() => break,
                    maybe_item = rx.recv() => {
                        match maybe_item {
                            Some(item) => {
                                pending.push(item);
                                if was_empty {
                                    // Reset timer so partial batches wait the full window to coalesce.
                                    tick.reset();
                                }
                            }
                            None => closed = true,
                        }
                    }
                    _ = tick.tick(), if !pending.is_empty() => {
                        tick_fired = true;
                    }
                }
            }

            let should_flush = pending.len() >= effective_batch
                || (closed && !pending.is_empty())
                || (tick_fired && !pending.is_empty());

            if !should_flush {
                if closed {
                    break;
                }
                continue;
            }

            let take = pending.len().min(effective_batch);
            let mut batch: Vec<ScanResult> = pending.drain(..take).collect();
            worker_counters
                .in_flight
                .store(batch.len(), Ordering::Relaxed);
            emit_core_progress(&event_tx, &worker_counters, started, closed).await;

            match engine.verify_batch(&mut batch, &ctx).await {
                Ok(()) => {
                    consecutive_batch_errors = 0;
                    worker_counters.in_flight.store(0, Ordering::Relaxed);
                    for item in &mut batch {
                        stats.total_checked = stats.total_checked.saturating_add(1);
                        worker_counters.checked.fetch_add(1, Ordering::Relaxed);
                        if item.verified_by_core {
                            stats.total_ok = stats.total_ok.saturating_add(1);
                            worker_counters.ok.fetch_add(1, Ordering::Relaxed);
                        } else {
                            worker_counters.failed.fetch_add(1, Ordering::Relaxed);
                            if stats.first_error.is_none() {
                                stats.first_error = item.failure_reason.clone();
                            }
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
                    emit_core_progress(&event_tx, &worker_counters, started, closed).await;

                    stats.verified_results.extend(batch);
                    // Always protect verified `Core: OK` hits from eviction in continuous scans.
                    if stats.verified_results.len() > keep_cap.saturating_mul(2) {
                        stats.verified_results.sort_by(|a, b| {
                            b.verified_by_core
                                .cmp(&a.verified_by_core)
                                .then_with(|| b.score.total_cmp(&a.score))
                        });
                        let ok_count = stats
                            .verified_results
                            .iter()
                            .filter(|r| r.verified_by_core)
                            .count();
                        stats.verified_results.truncate(keep_cap.max(ok_count));
                    }

                    if stop_after_ok > 0 && stats.total_ok >= stop_after_ok {
                        stop_signal.cancel();
                        break;
                    }
                }
                Err(nf_core::CoreError::Cancelled) => {
                    worker_counters.in_flight.store(0, Ordering::Relaxed);
                    break;
                }
                Err(err) => {
                    consecutive_batch_errors = consecutive_batch_errors.saturating_add(1);
                    let err_msg = err.to_string();
                    worker_counters.in_flight.store(0, Ordering::Relaxed);
                    for item in &mut batch {
                        stats.total_checked = stats.total_checked.saturating_add(1);
                        worker_counters.checked.fetch_add(1, Ordering::Relaxed);
                        worker_counters.failed.fetch_add(1, Ordering::Relaxed);
                        item.verified_by_core = false;
                        item.failure_reason = Some(format!("core batch error: {err_msg}"));
                        item.score = scorer.score(item);
                    }
                    if stats.first_error.is_none() {
                        stats.first_error = Some(err_msg.clone());
                    }
                    if let Some(ref etx) = event_tx {
                        let _ = etx
                            .send(ScanEvent::ResultBatch {
                                results: batch.clone(),
                            })
                            .await;
                        if consecutive_batch_errors <= 3 {
                            let _ = etx
                                .send(ScanEvent::Warning {
                                    message: format!("Real-core batch error: {err_msg}"),
                                })
                                .await;
                        }
                    }
                    emit_core_progress(&event_tx, &worker_counters, started, closed).await;
                    if consecutive_batch_errors >= 3 {
                        tokio::select! {
                            _ = ctx.cancel.cancelled() => break,
                            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                        }
                    }
                }
            }

            if closed && pending.is_empty() {
                break;
            }
        }

        worker_counters.in_flight.store(0, Ordering::Relaxed);
        stats
    });

    StreamingCoreHandle { tx, join, counters }
}

async fn emit_core_progress(
    event_tx: &Option<mpsc::Sender<ScanEvent>>,
    counters: &CoreLiveCounters,
    started: Instant,
    draining: bool,
) {
    if let Some(ref etx) = event_tx {
        let mut progress = ScanProgress {
            phase: Some(if draining {
                ScanPhase::VerifyingCore
            } else {
                ScanPhase::Probing
            }),
            elapsed_ms: started.elapsed().as_millis() as u64,
            ..ScanProgress::default()
        };
        counters.apply_to(&mut progress);
        let _ = etx.try_send(ScanEvent::Progress(progress));
    }
}
