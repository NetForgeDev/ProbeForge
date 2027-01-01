use nf_core::{ScanResult, ScoreWeights, Scorer};

/// Weighted composite scorer producing normalized scores in `0.0..=100.0`.
///
/// Prefers end-to-end real-core metrics when present, falling back cleanly to
/// config-less multi-stage measurements.
#[derive(Debug, Clone)]
pub struct WeightedScorer {
    name: String,
    weights: ScoreWeights,
}

impl WeightedScorer {
    pub fn new(name: impl Into<String>, weights: ScoreWeights) -> Self {
        Self {
            name: name.into(),
            weights,
        }
    }
}

fn latency_component(result: &ScanResult) -> f64 {
    let m = &result.metrics;
    let ms = m
        .core_ttfb_ms
        .or(m.http_p50_ms)
        .or(m.tls_rtt_ms)
        .or(m.tcp_rtt_ms);
    match ms {
        Some(v) if v >= 0.0 => 100.0 / (1.0 + v / 150.0),
        _ => 0.0,
    }
}

fn jitter_component(result: &ScanResult) -> f64 {
    match result.metrics.jitter_ms {
        Some(v) if v >= 0.0 => 100.0 / (1.0 + v / 40.0),
        _ => 50.0,
    }
}

fn throughput_component(mbps: Option<f64>, half_saturation_mbps: f64) -> f64 {
    match mbps {
        Some(v) if v > 0.0 => 100.0 * (v / (v + half_saturation_mbps)),
        Some(_) => 0.0,
        None => 25.0,
    }
}

fn stability_component(result: &ScanResult) -> f64 {
    match result.metrics.drop_rate {
        Some(d) => (1.0 - d).clamp(0.0, 1.0) * 100.0,
        None if result.failure_reason.is_none() => 50.0,
        None => 0.0,
    }
}

impl Scorer for WeightedScorer {
    fn name(&self) -> &str {
        &self.name
    }

    fn score(&self, result: &ScanResult) -> f64 {
        if result.failure_reason.is_some() {
            return 0.0;
        }
        let weight_sum = self.weights.sum();
        if weight_sum <= 0.0 {
            return 0.0;
        }

        // Keep L4-only fallback hits strictly ranked below full-probe candidates.
        let is_l4_only =
            !result.verified_by_core && result.candidate.tags.iter().any(|t| t == "l4_only");
        if is_l4_only {
            let tcp_score = result
                .metrics
                .tcp_rtt_ms
                .filter(|&v| v >= 0.0)
                .map(|v| 20.0 / (1.0 + v / 150.0))
                .unwrap_or(0.0);
            return tcp_score.clamp(0.0, 20.0);
        }

        let dl = result
            .metrics
            .core_download_mbps
            .or(result.metrics.download_mbps);
        let ul = result
            .metrics
            .core_upload_mbps
            .or(result.metrics.upload_mbps);

        let weighted = self.weights.latency * latency_component(result)
            + self.weights.jitter * jitter_component(result)
            + self.weights.download * throughput_component(dl, 10.0)
            + self.weights.upload * throughput_component(ul, 5.0)
            + self.weights.stability * stability_component(result);

        (weighted / weight_sum).clamp(0.0, 100.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nf_core::{ProbeMetrics, TargetCandidate};
    use std::net::{IpAddr, Ipv4Addr};

    fn sample_result(metrics: ProbeMetrics) -> ScanResult {
        let candidate = TargetCandidate::new(
            IpAddr::V4(Ipv4Addr::new(104, 16, 1, 1)),
            443,
            "104.16.1.0/24",
        );
        ScanResult {
            candidate,
            passed_stages: Vec::new(),
            metrics,
            score: 0.0,
            verified_by_core: false,
            failure_reason: None,
        }
    }

    #[test]
    fn zero_upload_scores_lower_than_balanced_upload() {
        let scorer = WeightedScorer::new("upload", ScoreWeights::upload_stability());
        let good = sample_result(ProbeMetrics {
            http_p50_ms: Some(120.0),
            jitter_ms: Some(8.0),
            drop_rate: Some(0.0),
            download_mbps: Some(25.0),
            upload_mbps: Some(12.0),
            ..ProbeMetrics::default()
        });
        let zero_ul = sample_result(ProbeMetrics {
            http_p50_ms: Some(120.0),
            jitter_ms: Some(8.0),
            drop_rate: Some(0.0),
            download_mbps: Some(25.0),
            upload_mbps: Some(0.0),
            ..ProbeMetrics::default()
        });
        assert!(scorer.score(&good) > scorer.score(&zero_ul));
    }

    #[test]
    fn failed_candidate_scores_zero() {
        let scorer = WeightedScorer::new("balanced", ScoreWeights::balanced());
        let mut res = sample_result(ProbeMetrics {
            http_p50_ms: Some(50.0),
            ..ProbeMetrics::default()
        });
        res.failure_reason = Some("timeout".to_string());
        assert_eq!(scorer.score(&res), 0.0);
    }

    #[test]
    fn l4_only_candidate_never_outscores_full_probe_hit() {
        let scorer = WeightedScorer::new("balanced", ScoreWeights::balanced());
        let mut l4_only = sample_result(ProbeMetrics {
            tcp_rtt_ms: Some(15.0),
            ..ProbeMetrics::default()
        });
        l4_only.candidate.tags.push("l4_only".to_string());

        let working = sample_result(ProbeMetrics {
            http_p50_ms: Some(280.0),
            jitter_ms: Some(25.0),
            drop_rate: Some(0.1),
            download_mbps: Some(2.0),
            upload_mbps: Some(1.0),
            ..ProbeMetrics::default()
        });
        assert!(scorer.score(&working) > scorer.score(&l4_only));
        assert!(scorer.score(&l4_only) <= 20.0);
    }
}
