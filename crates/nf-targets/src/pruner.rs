use std::collections::HashMap;

/// Tracks consecutive early-stage failures per subnet bucket (`/24` or `/48`).
///
/// Once a bucket reaches `threshold` consecutive failures without a single pass,
/// callers can skip or deprioritize remaining candidates from that bucket.
#[derive(Debug, Clone)]
pub struct SubnetPruner {
    threshold: usize,
    consecutive_failures: HashMap<String, usize>,
}

impl SubnetPruner {
    pub fn new(threshold: usize) -> Self {
        Self {
            threshold: threshold.max(1),
            consecutive_failures: HashMap::new(),
        }
    }

    pub fn record_pass(&mut self, subnet_key: &str) {
        self.consecutive_failures.insert(subnet_key.to_string(), 0);
    }

    pub fn record_failure(&mut self, subnet_key: &str) {
        let count = self
            .consecutive_failures
            .entry(subnet_key.to_string())
            .or_insert(0);
        *count = count.saturating_add(1);
    }

    pub fn is_pruned(&self, subnet_key: &str) -> bool {
        self.consecutive_failures
            .get(subnet_key)
            .is_some_and(|&count| count >= self.threshold)
    }

    pub fn pruned_count(&self) -> usize {
        self.consecutive_failures
            .values()
            .filter(|&&count| count >= self.threshold)
            .count()
    }
}
