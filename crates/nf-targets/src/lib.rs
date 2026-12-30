//! IPv4/IPv6 target generation, stratified sampling, and adaptive subnet pruning.

pub mod cidr;
pub mod pruner;

use std::collections::HashSet;
use std::collections::VecDeque;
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

        let mut v4_nets = Vec::new();
        let mut v6_nets = Vec::new();
        for net in filtered {
            match net {
                IpNet::V4(v4) => v4_nets.push(v4),
                IpNet::V6(v6) => v6_nets.push(v6),
            }
        }
        v4_nets.shuffle(&mut rng);
        v6_nets.shuffle(&mut rng);

        let port_count = self.config.ports.len().max(1);
        let max_ips = self.config.max_candidates.div_ceil(port_count);
        let (v4_ip_budget, v6_ip_budget) = match (!v4_nets.is_empty(), !v6_nets.is_empty()) {
            (true, true) => {
                let v6_target = (max_ips / 4).max(v6_nets.len()).min(max_ips / 2);
                (max_ips.saturating_sub(v6_target), v6_target)
            }
            (true, false) => (max_ips, 0),
            (false, true) => (0, max_ips),
            (false, false) => (0, 0),
        };

        let mut v4_pools: Vec<VecDeque<IpAddr>> = Vec::with_capacity(v4_nets.len());
        let v4_per_net = if v4_nets.is_empty() {
            0
        } else {
            v4_ip_budget.div_ceil(v4_nets.len()).max(1)
        };
        for net in v4_nets {
            if cancel.is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            let cap = if self.config.one_per_slash24_first {
                // Sample across every CIDR first via round-robin instead of starving later nets.
                v4_ip_budget.max(1)
            } else {
                v4_per_net
            };
            let ips = if self.config.one_per_slash24_first {
                sample_ipv4_all_slash24s(net, cap, &mut rng)
            } else {
                sample_ipv4_stratified(net, self.config.ipv4_per_slash24.max(1), cap, &mut rng)
            };
            v4_pools.push(ips.into_iter().map(IpAddr::V4).collect());
        }

        let mut v6_pools: Vec<VecDeque<IpAddr>> = Vec::with_capacity(v6_nets.len());
        let v6_per_net = if v6_nets.is_empty() {
            0
        } else {
            v6_ip_budget
                .div_ceil(v6_nets.len())
                .max(self.config.ipv6_per_prefix.max(1))
        };
        for net in v6_nets {
            if cancel.is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            let ips: VecDeque<IpAddr> = (0..v6_per_net)
                .map(|_| IpAddr::V6(sample_ipv6(net, &mut rng)))
                .collect();
            v6_pools.push(ips);
        }

        let mut seen: HashSet<(IpAddr, u16)> = HashSet::new();
        let mut results: Vec<TargetCandidate> = Vec::with_capacity(self.config.max_candidates);
        drain_round_robin(
            &mut v4_pools,
            &self.config.ports,
            v4_ip_budget.saturating_mul(port_count),
            &mut seen,
            &mut results,
        );
        drain_round_robin(
            &mut v6_pools,
            &self.config.ports,
            self.config.max_candidates,
            &mut seen,
            &mut results,
        );
        // Spill any unused IPv6 budget back into remaining IPv4 pools (and vice versa).
        drain_round_robin(
            &mut v4_pools,
            &self.config.ports,
            self.config.max_candidates,
            &mut seen,
            &mut results,
        );
        drain_round_robin(
            &mut v6_pools,
            &self.config.ports,
            self.config.max_candidates,
            &mut seen,
            &mut results,
        );

        results.shuffle(&mut rng);
        Ok(results)
    }
}

fn drain_round_robin(
    pools: &mut [VecDeque<IpAddr>],
    ports: &[u16],
    limit: usize,
    seen: &mut HashSet<(IpAddr, u16)>,
    out: &mut Vec<TargetCandidate>,
) {
    if pools.is_empty() || out.len() >= limit {
        return;
    }
    loop {
        let mut progressed = false;
        for pool in pools.iter_mut() {
            if out.len() >= limit {
                return;
            }
            let Some(ip) = pool.pop_front() else {
                continue;
            };
            progressed = true;
            let bucket = subnet_bucket_key(ip);
            for &port in ports {
                if out.len() >= limit {
                    return;
                }
                if seen.insert((ip, port)) {
                    out.push(TargetCandidate::new(ip, port, bucket.clone()));
                }
            }
        }
        if !progressed {
            break;
        }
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
    #[tokio::test]
    async fn whitelist_hunt_dual_stack_balances_v4_and_v6_without_starvation() -> CoreResult<()> {
        let mut cfg = SamplerConfig::cloudflare_default(vec![443], 120);
        cfg.one_per_slash24_first = true;
        cfg.seed = Some(99);
        let src = CidrIpSource::new(cfg);
        let targets = src.generate(CancellationToken::new()).await?;
        let v4_count = targets.iter().filter(|t| t.ip.is_ipv4()).count();
        let v6_count = targets.iter().filter(|t| t.ip.is_ipv6()).count();
        let unique_v4_first_octets: HashSet<u8> = targets
            .iter()
            .filter_map(|t| match t.ip {
                IpAddr::V4(v4) => Some(v4.octets()[0]),
                IpAddr::V6(_) => None,
            })
            .collect();
        assert!(v4_count > 0 && v6_count > 0);
        assert!(unique_v4_first_octets.len() > 2);
        Ok(())
    }
}
