//! IPv4/IPv6 target generation, stratified sampling, and adaptive subnet pruning.

pub mod cidr;
pub mod pruner;

use std::collections::HashSet;
use std::net::IpAddr;

use async_trait::async_trait;
use ipnet::IpNet;
use nf_core::{CoreError, CoreResult, IpSource, TargetCandidate};
use rand::seq::SliceRandom;
use rand::SeedableRng;
use tokio_util::sync::CancellationToken;

pub use cidr::{
    count_ipv4_space, parse_cidrs, sample_ipv4, sample_ipv4_all_slash24s, sample_ipv4_stratified,
    sample_ipv6, subnet_bucket_key, CLOUDFLARE_IPV4_CIDRS, CLOUDFLARE_IPV6_ACTIVE_PREFIXES,
    CLOUDFLARE_IPV6_CIDRS,
};
pub use pruner::SubnetPruner;

/// Sampling parameters for [`CidrIpSource`].
#[derive(Debug, Clone)]
pub struct SamplerConfig {
    pub name: String,
    pub cidrs: Vec<String>,
    pub ports: Vec<u16>,
    pub include_v4: bool,
    pub include_v6: bool,
    pub max_candidates: usize,
    pub ipv4_per_slash24: usize,
    pub ipv6_per_prefix: usize,
    /// When true, samples one host from every distinct IPv4 `/24` before repeating subnets.
    pub one_per_slash24_first: bool,
    /// Optional deterministic seed for repeatable testing.
    pub seed: Option<u64>,
}

impl SamplerConfig {
    /// Returns a ready-to-use configuration seeded with official Cloudflare IPv4/IPv6 CIDRs.
    pub fn cloudflare_default(ports: Vec<u16>, max_candidates: usize) -> Self {
        let mut cidrs =
            Vec::with_capacity(CLOUDFLARE_IPV4_CIDRS.len() + CLOUDFLARE_IPV6_ACTIVE_PREFIXES.len());
        cidrs.extend(CLOUDFLARE_IPV4_CIDRS.iter().map(|s| (*s).to_string()));
        cidrs.extend(
            CLOUDFLARE_IPV6_ACTIVE_PREFIXES
                .iter()
                .map(|s| (*s).to_string()),
        );
        Self {
            name: "cloudflare-official".to_string(),
            cidrs,
            ports,
            include_v4: true,
            include_v6: true,
            max_candidates,
            ipv4_per_slash24: 4,
            ipv6_per_prefix: 16,
            one_per_slash24_first: false,
            seed: None,
        }
    }
}

/// Generates shuffled, deduplicated candidate endpoints from IPv4/IPv6 CIDR lists.
pub struct CidrIpSource {
    config: SamplerConfig,
}

impl CidrIpSource {
    pub fn new(config: SamplerConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl IpSource for CidrIpSource {
    fn name(&self) -> &str {
        &self.config.name
    }

    async fn generate(&self, cancel: CancellationToken) -> CoreResult<Vec<TargetCandidate>> {
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        if self.config.ports.is_empty() || self.config.ports.contains(&0) {
            return Err(CoreError::InvalidTarget(
                "ports must contain at least one non-zero port".to_string(),
            ));
        }

        let nets = parse_cidrs(&self.config.cidrs)?;
        let filtered: Vec<IpNet> = nets
            .into_iter()
            .filter(|n| match n {
                IpNet::V4(_) => self.config.include_v4,
                IpNet::V6(_) => self.config.include_v6,
            })
            .collect();

        if filtered.is_empty() || self.config.max_candidates == 0 {
            return Ok(Vec::new());
        }

        let mut rng = match self.config.seed {
            Some(seed) => rand::rngs::StdRng::seed_from_u64(seed),
            None => rand::rngs::StdRng::from_entropy(),
        };

        let mut seen: HashSet<(IpAddr, u16)> = HashSet::new();
        let mut results: Vec<TargetCandidate> = Vec::with_capacity(self.config.max_candidates);
        let per_net_budget = self.config.max_candidates.div_ceil(filtered.len()).max(1);

        for net in &filtered {
            if cancel.is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            if results.len() >= self.config.max_candidates {
                break;
            }
            let remaining = self.config.max_candidates - results.len();
            let ips: Vec<IpAddr> = match *net {
                IpNet::V4(v4) => {
                    if self.config.one_per_slash24_first {
                        sample_ipv4_all_slash24s(v4, remaining, &mut rng)
                    } else {
                        sample_ipv4_stratified(
                            v4,
                            self.config.ipv4_per_slash24.max(1),
                            per_net_budget.min(remaining),
                            &mut rng,
                        )
                    }
                }
                .into_iter()
                .map(IpAddr::V4)
                .collect(),
                IpNet::V6(v6) => {
                    let count = self.config.ipv6_per_prefix.max(1).min(remaining);
                    (0..count)
                        .map(|_| IpAddr::V6(sample_ipv6(v6, &mut rng)))
                        .collect()
                }
            };

            for ip in ips {
                let bucket = subnet_bucket_key(ip);
                for &port in &self.config.ports {
                    if results.len() >= self.config.max_candidates {
                        break;
                    }
                    if seen.insert((ip, port)) {
                        results.push(TargetCandidate::new(ip, port, bucket.clone()));
                    }
                }
            }
        }

        results.shuffle(&mut rng);
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_cloudflare_cidrs_parse_cleanly() -> CoreResult<()> {
        let cfg = SamplerConfig::cloudflare_default(vec![443], 100);
        let parsed = parse_cidrs(&cfg.cidrs)?;
        assert_eq!(
            parsed.len(),
            CLOUDFLARE_IPV4_CIDRS.len() + CLOUDFLARE_IPV6_ACTIVE_PREFIXES.len()
        );
        Ok(())
    }

    #[test]
    fn pruner_resets_on_pass_and_prunes_on_threshold() {
        let mut pruner = SubnetPruner::new(3);
        let bucket = "104.16.1.0/24";
        pruner.record_failure(bucket);
        pruner.record_failure(bucket);
        assert!(!pruner.is_pruned(bucket));
        pruner.record_pass(bucket);
        pruner.record_failure(bucket);
        assert!(!pruner.is_pruned(bucket));
        pruner.record_failure(bucket);
        pruner.record_failure(bucket);
        assert!(pruner.is_pruned(bucket));
        assert_eq!(pruner.pruned_count(), 1);
    }

    #[tokio::test]
    async fn deterministic_source_respects_budget_and_family_filter() -> CoreResult<()> {
        let mut cfg = SamplerConfig::cloudflare_default(vec![443], 30);
        cfg.include_v6 = false;
        cfg.seed = Some(42);
        let src = CidrIpSource::new(cfg);
        let targets = src.generate(CancellationToken::new()).await?;
        assert!(!targets.is_empty());
        assert!(targets.len() <= 30);
        assert!(targets.iter().all(|t| t.ip.is_ipv4()));
        Ok(())
    }
}
