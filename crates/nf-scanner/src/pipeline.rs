use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nf_config::{ScanMode, ScanSettings};
use nf_core::{
    CoreError, CoreResult, IpSource, Probe, ProbeContext, ProbeStage, ProxyEngine, ScanEvent,
    ScanPhase, ScanProgress, ScanResult, Scorer, StageOutcome, TargetCandidate,
};
use nf_probes::{EdgeTraceProbe, TcpProbe, ThroughputProbe, TlsProbe, WsUpgradeProbe};
use nf_targets::SubnetPruner;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::limiter::AimdLimiter;
use crate::scorer::WeightedScorer;
use crate::streaming::{spawn_core_verifier, CoreLiveCounters, StreamingCoreHandle};

const EVENT_FLUSH_INTERVAL: Duration = Duration::from_millis(100);
const EVENT_BATCH_LIMIT: usize = 16;

/// Builds the ordered default probe list from [`ScanSettings`].
pub fn build_default_probes(settings: &ScanSettings) -> Vec<Arc<dyn Probe>> {
    let mut probes: Vec<Arc<dyn Probe>> = vec![Arc::new(TcpProbe::new())];
    if settings.enable_tls_probe {
        probes.push(Arc::new(TlsProbe::new()));
    }
    if settings.enable_edge_trace {
        probes.push(Arc::new(EdgeTraceProbe::new()));
    }
    if settings.enable_throughput {
        probes.push(Arc::new(ThroughputProbe::new()));
    }
    if settings.enable_ws_upgrade {
        probes.push(Arc::new(WsUpgradeProbe::new()));
    }
    probes
}

/// Multi-stage funnel orchestrator driving any `IpSource`, `Probe` chain, optional
/// `ProxyEngine`, and `Scorer` while keeping resource usage bounded.
pub struct ScanOrchestrator {
    settings: ScanSettings,
    probes: Vec<Arc<dyn Probe>>,
    engine: Option<Arc<dyn ProxyEngine>>,
    scorer: Arc<dyn Scorer>,
}

impl ScanOrchestrator {
    pub fn new(
        settings: ScanSettings,
        probes: Vec<Arc<dyn Probe>>,
        engine: Option<Arc<dyn ProxyEngine>>,
        scorer: Arc<dyn Scorer>,
    ) -> Self {
        Self {
            settings,
            probes,
            engine,
            scorer,
        }
    }

    /// Convenience constructor wiring default probes and [`WeightedScorer`] from settings.
    pub fn with_defaults(settings: ScanSettings, engine: Option<Arc<dyn ProxyEngine>>) -> Self {
        let probes = build_default_probes(&settings);
        let scorer = Arc::new(WeightedScorer::new("weighted", settings.weights));
        Self::new(settings, probes, engine, scorer)
    }

    /// Executes a complete scan session and returns passed candidates sorted by score descending.
    pub async fn run(
        &self,
        source: &dyn IpSource,
        cancel: CancellationToken,
        event_tx: Option<mpsc::Sender<ScanEvent>>,
    ) -> CoreResult<Vec<ScanResult>> {
        self.settings.validate()?;
        let started = Instant::now();

        emit_event(
            &event_tx,
            ScanEvent::PhaseChanged {
                phase: ScanPhase::GeneratingTargets,
            },
        )
        .await;

        let mut ctx = self.settings.to_probe_context();
        ctx.cancel = cancel.clone();

        let continuous = self.settings.continuous_scan;
        let max_kept = self.settings.max_kept_results.max(10);
        let stream_core_engine = if self.settings.mode == ScanMode::RealCore {
            self.engine.clone()
        } else {
            None
        };

        if self.settings.mode == ScanMode::RealCore && stream_core_engine.is_none() {
            emit_event(
                &event_tx,
                ScanEvent::Warning {
                    message: "real_core mode requested without a registered ProxyEngine; keeping config-less results".to_string(),
                },
            )
            .await;
        }

        // Stop signal triggered when `stop_after_n` is reached inside the streaming core worker.
        let stop_signal = cancel.child_token();
        let mut core_ctx = ctx.clone();
        core_ctx.cancel = cancel.clone();

        let core_handle = stream_core_engine.map(|engine| {
            spawn_core_verifier(
                engine,
                self.scorer.clone(),
                core_ctx,
                started,
                self.settings.core.pool_batch_size,
                self.settings.stop_after_n,
                max_kept,
                stop_signal.clone(),
                event_tx.clone(),
            )
        });
        let core_tx = core_handle.as_ref().map(|h| h.tx.clone());
        let core_counters = core_handle.as_ref().map(|h| h.counters.clone());
        let core_submit_limit = if continuous {
            usize::MAX
        } else {
            self.settings.core.top_candidates
        };
        let mut core_submitted: usize = 0;
        let mut core_dropped: usize = 0;

        let mut seen_global: HashSet<(IpAddr, u16)> = HashSet::new();
        let mut passed: Vec<ScanResult> = Vec::new();
        let mut round: usize = 0;
        let mut cumulative_scanned: usize = 0;
        let (total_space, has_ipv6_space) = if self.settings.custom_cidrs.is_empty() {
            let defaults: Vec<String> = nf_targets::CLOUDFLARE_IPV4_CIDRS
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            let (v4_space, _) = nf_targets::count_ipv4_space(&defaults, self.settings.ports.len());
            (
                v4_space,
                !matches!(self.settings.ip_version, nf_config::IpVersionMode::V4Only),
            )
        } else {
            let (v4_space, has_v6) = nf_targets::count_ipv4_space(
                &self.settings.custom_cidrs,
                self.settings.ports.len(),
            );
            let show_v4 = !matches!(self.settings.ip_version, nf_config::IpVersionMode::V6Only);
            let show_v6 =
                has_v6 && !matches!(self.settings.ip_version, nf_config::IpVersionMode::V4Only);
            (if show_v4 { v4_space } else { 0 }, show_v6)
        };

        loop {
            if cancel.is_cancelled() || stop_signal.is_cancelled() {
                break;
            }
            round = round.saturating_add(1);

            emit_event(
                &event_tx,
                ScanEvent::PhaseChanged {
                    phase: ScanPhase::GeneratingTargets,
                },
            )
            .await;

            let generated = match source.generate(cancel.clone()).await {
                Ok(list) => list,
                Err(CoreError::Cancelled) if continuous && !passed.is_empty() => break,
                Err(err) => return Err(err),
            };

            // Skip already-scanned endpoints across continuous rounds (reset if cache grows large).
            if seen_global.len() > 100_000 {
                seen_global.clear();
            }
            let candidates: Vec<TargetCandidate> = if continuous {
                generated
                    .into_iter()
                    .filter(|c| seen_global.insert((c.ip, c.port)))
                    .collect()
            } else {
                generated
            };

            if candidates.is_empty() {
                if !continuous {
                    break;
                }
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = stop_signal.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(600)) => continue,
                }
            }

            if continuous && round > 1 {
                emit_event(
                    &event_tx,
                    ScanEvent::Warning {
                        message: format!(
                            "Continuous round #{round} ({} new candidates, {} kept)",
                            candidates.len(),
                            passed.len()
                        ),
                    },
                )
                .await;
            }

            emit_event(
                &event_tx,
                ScanEvent::PhaseChanged {
                    phase: ScanPhase::Probing,
                },
            )
            .await;

            let mut funnel_ctx = ctx.clone();
            funnel_ctx.cancel = stop_signal.clone();
            let round_res = self
                .run_funnel_stage(
                    candidates,
                    &funnel_ctx,
                    &cancel,
                    started,
                    &event_tx,
                    &core_tx,
                    &core_counters,
                    &mut core_submitted,
                    &mut core_dropped,
                    core_submit_limit,
                    round,
                    &mut cumulative_scanned,
                    total_space,
                    has_ipv6_space,
                )
                .await;

            match round_res {
                Ok(round_passed) => {
                    merge_verified_into(&mut passed, round_passed);
                    self.score_and_sort(&mut passed);
                    truncate_protecting_verified(&mut passed, max_kept);
                }
                Err(CoreError::Cancelled) if (continuous || stop_signal.is_cancelled()) => break,
                Err(err) => return Err(err),
            }

            if !continuous {
                break;
            }
            if self.settings.stop_after_n > 0
                && core_tx.is_none()
                && passed.len() >= self.settings.stop_after_n
            {
                break;
            }
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = stop_signal.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            }
        }

        // Drop ALL senders (both clone and handle.tx) so the worker drains its final batch instead of deadlocking.
        drop(core_tx);
        if let Some(StreamingCoreHandle { tx, join, counters }) = core_handle {
            if core_dropped > 0 {
                emit_event(
                &event_tx,
                ScanEvent::Warning {
                    message: format!(
                        "Real-core queue full: dropped {core_dropped} candidate(s) during peak probing."
                    ),
                },
            )
            .await;
            }
            drop(tx);
            let remaining = counters
                .submitted
                .load(std::sync::atomic::Ordering::Relaxed)
                .saturating_sub(counters.checked.load(std::sync::atomic::Ordering::Relaxed));
            if remaining > 0 && !cancel.is_cancelled() {
                emit_event(
                    &event_tx,
                    ScanEvent::PhaseChanged {
                        phase: ScanPhase::VerifyingCore,
                    },
                )
                .await;
            }
            if let Ok(stats) = join.await {
                if !stats.verified_results.is_empty() {
                    merge_verified_into(&mut passed, stats.verified_results);
                }
                if stats.total_checked > 0 {
                    let first_err = stats
                        .first_error
                        .as_deref()
                        .map(|e| format!(" | sample error: {e}"))
                        .unwrap_or_default();
                    emit_event(
                        &event_tx,
                        ScanEvent::Warning {
                            message: format!(
                                "Real-core verification: {}/{} passed{first_err}",
                                stats.total_ok, stats.total_checked
                            ),
                        },
                    )
                    .await;
                }
            }
        }

        // Optional drift recheck runs only in config-less single-pass scans so core metrics stay intact.
        if !continuous
            && self.settings.mode != ScanMode::RealCore
            && self.settings.recheck_top_n > 0
            && self.settings.recheck_delay_secs > 0
            && !passed.is_empty()
            && !cancel.is_cancelled()
        {
            emit_event(
                &event_tx,
                ScanEvent::PhaseChanged {
                    phase: ScanPhase::Rechecking,
                },
            )
            .await;
            self.recheck_top(&mut passed, &ctx).await?;
        }

        self.score_and_sort(&mut passed);
        truncate_protecting_verified(&mut passed, max_kept);

        emit_event(
            &event_tx,
            ScanEvent::PhaseChanged {
                phase: ScanPhase::Scoring,
            },
        )
        .await;
        self.score_and_sort(&mut passed);

        // Emit the final updated batch so UI replaces stale pre-core rows with verified results.
        if !passed.is_empty() {
            emit_event(
                &event_tx,
                ScanEvent::ResultBatch {
                    results: passed.clone(),
                },
            )
            .await;
        }

        let elapsed_ms = started.elapsed().as_millis() as u64;
        emit_event(
            &event_tx,
            ScanEvent::Finished {
                total_passed: passed.len(),
                elapsed_ms,
            },
        )
        .await;
        emit_event(
            &event_tx,
            ScanEvent::PhaseChanged {
                phase: ScanPhase::Completed,
            },
        )
        .await;

        Ok(passed)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_funnel_stage(
        &self,
        candidates: Vec<TargetCandidate>,
        ctx: &ProbeContext,
        user_cancel: &CancellationToken,
        started: Instant,
        event_tx: &Option<mpsc::Sender<ScanEvent>>,
        core_tx: &Option<mpsc::Sender<ScanResult>>,
        core_counters: &Option<Arc<CoreLiveCounters>>,
        core_submitted: &mut usize,
        core_dropped: &mut usize,
        core_submit_limit: usize,
        round: usize,
        cumulative_scanned: &mut usize,
        total_space: u64,
        has_ipv6_space: bool,
    ) -> CoreResult<Vec<ScanResult>> {
        let mut total = candidates.len();
        let use_pruner = self.settings.enable_pruner && !self.settings.whitelist_hunt;
        let expand_neighbors = self.settings.enable_neighbor_expansion;
        let allow_l4_only = self.settings.allow_l4_only_fallback;
        let stop_after = self.settings.stop_after_n;

        let mut seen: HashSet<(IpAddr, u16)> = candidates.iter().map(|c| (c.ip, c.port)).collect();
        let mut expanded_subnets: HashSet<(String, u16)> = HashSet::new();
        let mut l4_core_candidates: Vec<ScanResult> = Vec::new();
        let mut queue: VecDeque<TargetCandidate> = candidates.into();
        let mut limiter = if self.settings.whitelist_hunt {
            AimdLimiter::fixed(self.settings.initial_concurrency)
        } else {
            AimdLimiter::new(
                self.settings.min_concurrency,
                self.settings.initial_concurrency,
                self.settings.max_concurrency,
                24,
            )
        };
        let mut pruner = SubnetPruner::new(self.settings.subnet_prune_threshold);
        let mut join_set: JoinSet<CoreResult<(ScanResult, bool)>> = JoinSet::new();

        let mut passed: Vec<ScanResult> = Vec::new();
        let mut pending_batch: Vec<ScanResult> = Vec::with_capacity(EVENT_BATCH_LIMIT);
        let mut failure_reasons: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        let mut last_flush = Instant::now();
        let mut processed: usize = 0;
        let mut rejected: usize = 0;
        let mut stopped_early = false;

        loop {
            if ctx.cancel.is_cancelled() {
                join_set.abort_all();
                if user_cancel.is_cancelled() {
                    emit_event(
                        event_tx,
                        ScanEvent::PhaseChanged {
                            phase: ScanPhase::Cancelled,
                        },
                    )
                    .await;
                }
                return Err(CoreError::Cancelled);
            }

            while join_set.len() < limiter.current() {
                let Some(candidate) = queue.pop_front() else {
                    break;
                };
                if use_pruner && pruner.is_pruned(&candidate.subnet_key) {
                    processed = processed.saturating_add(1);
                    rejected = rejected.saturating_add(1);
                    continue;
                }
                let probes = self.probes.clone();
                let probe_ctx = ctx.clone();
                join_set.spawn(async move {
                    run_candidate(candidate, &probes, &probe_ctx, allow_l4_only).await
                });
            }

            if join_set.is_empty() && queue.is_empty() {
                break;
            }

            let joined = tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    join_set.abort_all();
                    if user_cancel.is_cancelled() {
                        emit_event(
                            event_tx,
                            ScanEvent::PhaseChanged {
                                phase: ScanPhase::Cancelled,
                            },
                        )
                        .await;
                    }
                    return Err(CoreError::Cancelled);
                }
                res = join_set.join_next() => res,
            };

            let Some(join_result) = joined else {
                continue;
            };
            let task_result = match join_result {
                Ok(inner) => inner,
                Err(err) => {
                    processed = processed.saturating_add(1);
                    rejected = rejected.saturating_add(1);
                    limiter.record(true);
                    emit_event(
                        event_tx,
                        ScanEvent::Warning {
                            message: format!("probe task aborted: {err}"),
                        },
                    )
                    .await;
                    continue;
                }
            };

            let (mut res, early_failure) = match task_result {
                Ok(pair) => pair,
                Err(CoreError::Cancelled) => {
                    join_set.abort_all();
                    return Err(CoreError::Cancelled);
                }
                Err(err) => return Err(err),
            };

            processed = processed.saturating_add(1);
            if res.candidate.ip.is_ipv4() || total_space == 0 {
                *cumulative_scanned = cumulative_scanned.saturating_add(1);
            }
            limiter.record(early_failure);

            if res.failure_reason.is_none() {
                if use_pruner {
                    pruner.record_pass(&res.candidate.subnet_key);
                }
                if expand_neighbors
                    && res.passed_stages.contains(&ProbeStage::L4)
                    && expanded_subnets
                        .insert((res.candidate.subnet_key.clone(), res.candidate.port))
                {
                    let added = queue_ipv4_neighbors(
                        res.candidate.ip,
                        res.candidate.port,
                        &res.candidate.subnet_key,
                        &mut seen,
                        &mut queue,
                    );
                    if added > 0 {
                        total = total.saturating_add(added);
                        emit_event(
                            event_tx,
                            ScanEvent::Warning {
                                message: format!(
                                    "Expanded {added} neighbors in {} after live hit {}",
                                    res.candidate.subnet_key, res.candidate.ip
                                ),
                            },
                        )
                        .await;
                    }
                }
                res.score = self.scorer.score(&res);
                if let Some(ref tx) = core_tx {
                    let is_l4_only = res.candidate.tags.iter().any(|t| t == "l4_only");
                    if is_l4_only {
                        // Defer L4-only fallbacks so they never starve full-probe hits in Xray's quota.
                        if l4_core_candidates.len() < core_submit_limit.min(250) {
                            l4_core_candidates.push(res.clone());
                        }
                    } else if *core_submitted < core_submit_limit {
                        let _ = submit_to_core(
                            tx,
                            res.clone(),
                            core_counters,
                            core_submitted,
                            core_dropped,
                        );
                    }
                }
                passed.push(res.clone());
                pending_batch.push(res);
                // When streaming Xray is active, `stop_after_n` counts verified `Core OK` hits instead.
                if stop_after > 0 && core_tx.is_none() && passed.len() >= stop_after {
                    join_set.abort_all();
                    queue.clear();
                    stopped_early = true;
                }
            } else {
                rejected = rejected.saturating_add(1);
                if use_pruner && early_failure {
                    pruner.record_failure(&res.candidate.subnet_key);
                }
                if let Some(reason) = res.failure_reason.as_deref() {
                    let bucket = reason
                        .split(':')
                        .take(2)
                        .map(str::trim)
                        .collect::<Vec<_>>()
                        .join(": ");
                    *failure_reasons.entry(bucket).or_insert(0) += 1;
                }
            }

            if stopped_early {
                emit_event(
                    event_tx,
                    ScanEvent::Warning {
                        message: format!("Stopped early after collecting {stop_after} hits."),
                    },
                )
                .await;
                break;
            }

            if pending_batch.len() >= EVENT_BATCH_LIMIT
                || last_flush.elapsed() >= EVENT_FLUSH_INTERVAL
            {
                let mut prog = ScanProgress {
                    phase: Some(ScanPhase::Probing),
                    active_stage: None,
                    total_candidates: total,
                    processed,
                    passed: passed.len(),
                    rejected,
                    in_flight: join_set.len(),
                    current_concurrency: limiter.current(),
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    round,
                    cumulative_scanned: *cumulative_scanned,
                    total_space,
                    has_ipv6_space,
                    ..ScanProgress::default()
                };
                if let Some(ref c) = core_counters {
                    c.apply_to(&mut prog);
                }
                flush_updates(event_tx, &mut pending_batch, prog).await;
                last_flush = Instant::now();
            }
        }

        let mut final_prog = ScanProgress {
            phase: Some(ScanPhase::Probing),
            active_stage: None,
            total_candidates: total,
            processed,
            passed: passed.len(),
            rejected,
            in_flight: 0,
            current_concurrency: limiter.current(),
            elapsed_ms: started.elapsed().as_millis() as u64,
            round,
            cumulative_scanned: *cumulative_scanned,
            total_space,
            has_ipv6_space,
            ..ScanProgress::default()
        };
        if let Some(ref c) = core_counters {
            c.apply_to(&mut final_prog);
        }
        flush_updates(event_tx, &mut pending_batch, final_prog).await;
        if let Some(ref tx) = core_tx {
            if *core_submitted < core_submit_limit && !l4_core_candidates.is_empty() {
                l4_core_candidates.sort_by(|a, b| b.score.total_cmp(&a.score));
                for item in l4_core_candidates {
                    if *core_submitted >= core_submit_limit {
                        break;
                    }
                    if !submit_to_core(tx, item, core_counters, core_submitted, core_dropped) {
                        break;
                    }
                }
            }
        }
        if passed.is_empty() && !failure_reasons.is_empty() {
            let mut ranked: Vec<(String, usize)> = failure_reasons.into_iter().collect();
            ranked.sort_by_key(|a| std::cmp::Reverse(a.1));
            let top = ranked
                .into_iter()
                .take(3)
                .map(|(k, v)| format!("{k} ({v})"))
                .collect::<Vec<_>>()
                .join(", ");
            emit_event(
                event_tx,
                ScanEvent::Warning {
                    message: format!("top rejection reasons: {top}"),
                },
            )
            .await;
        }

        Ok(passed)
    }

    async fn recheck_top(
        &self,
        passed: &mut Vec<ScanResult>,
        ctx: &ProbeContext,
    ) -> CoreResult<()> {
        let delay = Duration::from_secs(self.settings.recheck_delay_secs);
        tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(CoreError::Cancelled),
            _ = tokio::time::sleep(delay) => {}
        }

        let count = self.settings.recheck_top_n.min(passed.len());
        let to_recheck: Vec<ScanResult> = passed.drain(..count).collect();
        let mut verified = Vec::with_capacity(to_recheck.len());
        let mut pending = VecDeque::from(to_recheck);
        let mut set: JoinSet<CoreResult<(ScanResult, bool)>> = JoinSet::new();
        let max_parallel = self.settings.min_concurrency.clamp(1, 8);

        loop {
            while set.len() < max_parallel {
                let Some(prev) = pending.pop_front() else {
                    break;
                };
                let probes = self.probes.clone();
                let probe_ctx = ctx.clone();
                let allow_l4 = self.settings.allow_l4_only_fallback;
                set.spawn(async move {
                    run_candidate(prev.candidate, &probes, &probe_ctx, allow_l4).await
                });
            }
            if set.is_empty() && pending.is_empty() {
                break;
            }
            let joined = tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    set.abort_all();
                    return Err(CoreError::Cancelled);
                }
                res = set.join_next() => res,
            };
            if let Some(Ok(Ok((fresh, _)))) = joined {
                if fresh.failure_reason.is_none() {
                    verified.push(fresh);
                }
            } else if let Some(Ok(Err(CoreError::Cancelled))) = joined {
                set.abort_all();
                return Err(CoreError::Cancelled);
            }
        }

        verified.append(passed);
        *passed = verified;
        Ok(())
    }

    fn score_and_sort(&self, results: &mut [ScanResult]) {
        for res in results.iter_mut() {
            res.score = self.scorer.score(res);
        }
        results.sort_by(|a, b| {
            let a_l4 = !a.verified_by_core && a.candidate.tags.iter().any(|t| t == "l4_only");
            let b_l4 = !b.verified_by_core && b.candidate.tags.iter().any(|t| t == "l4_only");
            b.verified_by_core
                .cmp(&a.verified_by_core)
                .then_with(|| a_l4.cmp(&b_l4))
                .then_with(|| b.score.total_cmp(&a.score))
        });
    }
}

/// Truncates `results` to `max_kept` while never dropping `verified_by_core` entries.
/// Submits a candidate into the streaming core queue; returns `false` when the receiver closed.
fn submit_to_core(
    tx: &mpsc::Sender<ScanResult>,
    item: ScanResult,
    core_counters: &Option<Arc<CoreLiveCounters>>,
    core_submitted: &mut usize,
    core_dropped: &mut usize,
) -> bool {
    match tx.try_send(item) {
        Ok(()) => {
            *core_submitted = core_submitted.saturating_add(1);
            if let Some(ref c) = core_counters {
                c.submitted
                    .store(*core_submitted, std::sync::atomic::Ordering::Relaxed);
            }
            true
        }
        Err(mpsc::error::TrySendError::Full(_)) => {
            *core_dropped = core_dropped.saturating_add(1);
            true
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

fn truncate_protecting_verified(results: &mut Vec<ScanResult>, max_kept: usize) {
    let ok_count = results.iter().filter(|r| r.verified_by_core).count();
    let keep = max_kept.max(ok_count);
    if results.len() > keep {
        results.truncate(keep);
    }
}

fn merge_verified_into(target: &mut Vec<ScanResult>, verified: Vec<ScanResult>) {
    let mut map: std::collections::HashMap<(IpAddr, u16), ScanResult> = target
        .drain(..)
        .map(|r| ((r.candidate.ip, r.candidate.port), r))
        .collect();
    for item in verified {
        map.insert((item.candidate.ip, item.candidate.port), item);
    }
    *target = map.into_values().collect();
}

/// Executes all configured probes sequentially for one candidate.
///
/// Returns `(ScanResult, early_l4_or_tls_failure)` so callers avoid pruning healthy
/// subnets due to downstream policy filters (like PoP allowlists).
fn queue_ipv4_neighbors(
    ip: IpAddr,
    port: u16,
    subnet_key: &str,
    seen: &mut HashSet<(IpAddr, u16)>,
    queue: &mut VecDeque<TargetCandidate>,
) -> usize {
    let IpAddr::V4(v4) = ip else {
        return 0;
    };
    let [a, b, c, _] = v4.octets();
    let mut added = 0usize;
    for host in (1u8..=254u8).rev() {
        let neighbor = IpAddr::V4(Ipv4Addr::new(a, b, c, host));
        if seen.insert((neighbor, port)) {
            queue.push_front(TargetCandidate::new(neighbor, port, subnet_key));
            added += 1;
        }
    }
    added
}

async fn run_candidate(
    candidate: TargetCandidate,
    probes: &[Arc<dyn Probe>],
    ctx: &ProbeContext,
    allow_l4_only: bool,
) -> CoreResult<(ScanResult, bool)> {
    let mut result = ScanResult::new(candidate);
    for probe in probes {
        if ctx.cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        match probe
            .execute(&result.candidate, &mut result.metrics, ctx)
            .await?
        {
            StageOutcome::Passed => result.passed_stages.push(probe.stage()),
            StageOutcome::Rejected { reason } => {
                let stage = probe.stage();
                let l4_passed = result.passed_stages.contains(&ProbeStage::L4);
                if allow_l4_only && l4_passed {
                    result.candidate.tags.push("l4_only".to_string());
                    result
                        .metrics
                        .edge
                        .get_or_insert_with(Default::default)
                        .extra
                        .insert("fallback_reason".to_string(), reason);
                    return Ok((result, false));
                }
                let early = matches!(stage, ProbeStage::L4 | ProbeStage::Tls);
                result.failure_reason = Some(reason);
                return Ok((result, early));
            }
        }
    }
    Ok((result, false))
}

async fn emit_event(event_tx: &Option<mpsc::Sender<ScanEvent>>, event: ScanEvent) {
    if let Some(ref tx) = event_tx {
        let _ = tx.send(event).await;
    }
}

async fn flush_updates(
    event_tx: &Option<mpsc::Sender<ScanEvent>>,
    pending_batch: &mut Vec<ScanResult>,
    progress: ScanProgress,
) {
    if let Some(ref tx) = event_tx {
        if !pending_batch.is_empty() {
            let results = std::mem::take(pending_batch);
            let _ = tx.send(ScanEvent::ResultBatch { results }).await;
        }
        let _ = tx.try_send(ScanEvent::Progress(progress));
    } else {
        pending_batch.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use tokio::net::TcpListener;

    struct StaticSource(Vec<TargetCandidate>);

    #[async_trait]
    impl IpSource for StaticSource {
        fn name(&self) -> &str {
            "static-test"
        }

        async fn generate(&self, _cancel: CancellationToken) -> CoreResult<Vec<TargetCandidate>> {
            Ok(self.0.clone())
        }
    }

    #[tokio::test]
    async fn orchestrator_runs_local_tcp_scan_and_emits_finished() -> CoreResult<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let settings = ScanSettings {
            enable_tls_probe: false,
            enable_edge_trace: false,
            enable_throughput: false,
            enable_ws_upgrade: false,
            recheck_top_n: 0,
            min_concurrency: 2,
            initial_concurrency: 4,
            max_concurrency: 8,
            ..ScanSettings::default()
        };

        let src = StaticSource(vec![TargetCandidate::new(
            addr.ip(),
            addr.port(),
            "127.0.0.0/24",
        )]);
        let (tx, mut rx) = mpsc::channel(32);
        let orchestrator = ScanOrchestrator::with_defaults(settings, None);
        let results = orchestrator
            .run(&src, CancellationToken::new(), Some(tx))
            .await?;

        assert_eq!(results.len(), 1);
        assert!(results[0].score > 0.0);

        let mut saw_finished = false;
        while let Ok(ev) = rx.try_recv() {
            if matches!(
                ev,
                ScanEvent::Finished {
                    total_passed: 1,
                    ..
                }
            ) {
                saw_finished = true;
            }
        }
        assert!(saw_finished);
        Ok(())
    }
}
