use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use nf_core::{CoreError, CoreResult};
use rand::seq::SliceRandom;
use rand::Rng;

/// Official Cloudflare IPv4 edge ranges (`https://www.cloudflare.com/ips-v4`).
pub const CLOUDFLARE_IPV4_CIDRS: &[&str] = &[
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "108.162.192.0/18",
    "131.0.72.0/22",
    "141.101.64.0/18",
    "162.158.0.0/15",
    "172.64.0.0/13",
    "173.245.48.0/20",
    "188.114.96.0/20",
    "190.93.240.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
];

/// Official Cloudflare IPv6 edge ranges (`https://www.cloudflare.com/ips-v6`).
pub const CLOUDFLARE_IPV6_CIDRS: &[&str] = &[
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// Commonly responsive Cloudflare IPv6 `/48` edge sub-prefixes for higher hit rates
/// compared to blind sampling across huge `/32` space.
pub const CLOUDFLARE_IPV6_ACTIVE_PREFIXES: &[&str] = &[
    "2606:4700:9c60::/48",
    "2606:4700:3030::/48",
    "2606:4700:3031::/48",
    "2606:4700:3032::/48",
    "2606:4700:3033::/48",
    "2606:4700:3034::/48",
    "2606:4700:3035::/48",
    "2606:4700:20::/48",
    "2606:4700:10::/48",
    "2803:f800:50::/48",
    "2a06:98c1:3120::/48",
    "2a06:98c1:3121::/48",
    "2400:cb00:2048::/48",
];

/// Computes `(usable_ipv4_endpoints, has_ipv6)` across `cidrs` multiplied by `port_count`.
///
/// Uses saturating arithmetic so large prefixes never overflow.
pub fn count_ipv4_space(cidrs: &[String], port_count: usize) -> (u64, bool) {
    let Ok(nets) = parse_cidrs(cidrs) else {
        return (0, false);
    };
    let mut total_v4: u64 = 0;
    let mut has_v6 = false;
    for net in nets {
        match net {
            IpNet::V4(v4) => {
                let prefix = v4.prefix_len();
                let hosts = if prefix >= 32 {
                    1u64
                } else if prefix == 31 {
                    2u64
                } else {
                    (1u64 << (32 - prefix)).saturating_sub(2)
                };
                total_v4 = total_v4.saturating_add(hosts);
            }
            IpNet::V6(_) => {
                has_v6 = true;
            }
        }
    }
    let multiplier = port_count.max(1) as u64;
    (total_v4.saturating_mul(multiplier), has_v6)
}

/// Parses CIDR strings (or bare IP literals normalized to `/32` or `/128`).
pub fn parse_cidrs(entries: &[String]) -> CoreResult<Vec<IpNet>> {
    let mut nets = Vec::with_capacity(entries.len());
    for raw in entries {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Ok(net) = trimmed.parse::<IpNet>() {
            nets.push(net.trunc());
        } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
            nets.push(IpNet::from(ip));
        } else {
            return Err(CoreError::InvalidTarget(format!(
                "invalid CIDR or IP literal: '{trimmed}'"
            )));
        }
    }
    Ok(nets)
}

/// Returns the bucket key used by adaptive pruning (`/24` for IPv4, `/48` for IPv6).
pub fn subnet_bucket_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            let mask = !((1u128 << (128 - 48)) - 1);
            let prefix = Ipv6Addr::from(u128::from(v6) & mask);
            format!("{prefix}/48")
        }
    }
}

/// Samples a random usable IPv4 address from `net` without enumerating large prefixes.
pub fn sample_ipv4<R: Rng + ?Sized>(net: Ipv4Net, rng: &mut R) -> Ipv4Addr {
    let prefix = net.prefix_len();
    let base = u32::from(net.network());
    if prefix >= 32 {
        return net.network();
    }
    let host_bits = 32 - prefix;
    let max_offset = (1u32 << host_bits) - 1;
    // Avoid network (.0) and broadcast (.255) for prefixes with usable host space.
    let offset = if host_bits >= 2 {
        rng.gen_range(1..max_offset)
    } else {
        rng.gen_range(0..=max_offset)
    };
    Ipv4Addr::from(base | offset)
}

/// Samples a random IPv6 address from `net` directly in `u128` space.
pub fn sample_ipv6<R: Rng + ?Sized>(net: Ipv6Net, rng: &mut R) -> Ipv6Addr {
    let prefix = net.prefix_len();
    if prefix >= 128 {
        return net.network();
    }
    let host_bits = 128 - prefix;
    let mask = if host_bits == 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    };
    let random_host: u128 = rng.gen();
    let base = u128::from(net.network()) & !mask;
    Ipv6Addr::from(base | (random_host & mask))
}

/// Picks up to `per_slash24` hosts per sampled `/24` bucket inside `net`.
fn sample_distinct_ipv4<R: Rng + ?Sized>(net: Ipv4Net, count: usize, rng: &mut R) -> Vec<Ipv4Addr> {
    let prefix = net.prefix_len();
    let max_hosts = if prefix >= 32 {
        1usize
    } else if prefix == 31 {
        2usize
    } else {
        (1usize << (32 - prefix)).saturating_sub(2)
    };
    let target = count.min(max_hosts);
    let mut seen = HashSet::with_capacity(target);
    let mut out = Vec::with_capacity(target);
    let max_attempts = target.saturating_mul(4).max(8);
    for _ in 0..max_attempts {
        if out.len() >= target {
            break;
        }
        let ip = sample_ipv4(net, rng);
        if seen.insert(ip) {
            out.push(ip);
        }
    }
    out
}

pub fn sample_ipv4_stratified<R: Rng + ?Sized>(
    net: Ipv4Net,
    per_slash24: usize,
    budget: usize,
    rng: &mut R,
) -> Vec<Ipv4Addr> {
    if budget == 0 || per_slash24 == 0 {
        return Vec::new();
    }
    let prefix = net.prefix_len();
    let mut out = Vec::with_capacity(budget.min(64));

    if prefix >= 24 {
        return sample_distinct_ipv4(net, per_slash24.min(budget), rng);
    }

    let bucket_count = 1u32 << (24 - prefix);
    let base = u32::from(net.network());
    let buckets_needed = budget.div_ceil(per_slash24).min(bucket_count as usize);

    let bucket_indices: Vec<u32> = if bucket_count <= MAX_ENUMERATED_SLASH24S {
        let mut all: Vec<u32> = (0..bucket_count).collect();
        all.shuffle(rng);
        all.truncate(buckets_needed);
        all
    } else {
        let mut picked = HashSet::with_capacity(buckets_needed);
        let mut list = Vec::with_capacity(buckets_needed);
        let max_attempts = buckets_needed.saturating_mul(4).max(8);
        for _ in 0..max_attempts {
            if list.len() >= buckets_needed {
                break;
            }
            let idx = rng.gen_range(0..bucket_count);
            if picked.insert(idx) {
                list.push(idx);
            }
        }
        list
    };

    for idx in bucket_indices {
        if out.len() >= budget {
            break;
        }
        let slash24_base = base | (idx << 8);
        if let Ok(bucket) = Ipv4Net::new(Ipv4Addr::from(slash24_base), 24) {
            let take = per_slash24.min(budget - out.len());
            out.extend(sample_distinct_ipv4(bucket, take, rng));
        }
    }
    out
}

const MAX_ENUMERATED_SLASH24S: u32 = 65_536;

/// Samples up to one random usable IPv4 address from every `/24` bucket inside `net`.
///
/// Guarantees wide `/24` coverage for allowlist hunting without repeating subnets.
/// Shuffles buckets before slicing to `budget` and caps enumeration at 65,536 `/24`s per CIDR.
pub fn sample_ipv4_all_slash24s<R: Rng + ?Sized>(
    net: Ipv4Net,
    budget: usize,
    rng: &mut R,
) -> Vec<Ipv4Addr> {
    if budget == 0 {
        return Vec::new();
    }
    let prefix = net.prefix_len();
    if prefix >= 24 {
        return vec![sample_ipv4(net, rng)];
    }

    let total_buckets = 1u32 << (24 - prefix);
    let base = u32::from(net.network());
    let mut indices: Vec<u32> = if total_buckets <= MAX_ENUMERATED_SLASH24S {
        (0..total_buckets).collect()
    } else {
        (0..budget.min(MAX_ENUMERATED_SLASH24S as usize))
            .map(|_| rng.gen_range(0..total_buckets))
            .collect()
    };
    indices.shuffle(rng);

    let take = indices.len().min(budget);
    let mut out = Vec::with_capacity(take);
    for idx in indices.into_iter().take(take) {
        let slash24_base = base | (idx << 8);
        if let Ok(bucket) = Ipv4Net::new(Ipv4Addr::from(slash24_base), 24) {
            out.push(sample_ipv4(bucket, rng));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use std::collections::HashSet;

    #[test]
    fn all_slash24s_covers_distinct_buckets() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        let net = Ipv4Net::new(Ipv4Addr::new(103, 21, 244, 0), 22);
        assert!(net.is_ok());
        if let Ok(cidr) = net {
            let ips = sample_ipv4_all_slash24s(cidr, 10, &mut rng);
            assert_eq!(ips.len(), 4);
            let buckets: HashSet<u8> = ips.iter().map(|ip| ip.octets()[2]).collect();
            assert_eq!(buckets.len(), 4);
        }
    }
}
