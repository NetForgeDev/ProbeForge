/// Adaptive concurrency controller using AIMD (Additive Increase / Multiplicative Decrease).
///
/// Reacts to elevated failure/timeout ratios over sliding windows so router NAT saturation
/// or transient ISP throttling temporarily lowers concurrency instead of falsely rejecting IPs.
#[derive(Debug, Clone)]
pub struct AimdLimiter {
    min: usize,
    max: usize,
    current: usize,
    window_size: usize,
    window_total: usize,
    window_failures: usize,
    fixed: bool,
}

impl AimdLimiter {
    pub fn new(min: usize, initial: usize, max: usize, window_size: usize) -> Self {
        let min_clamped = min.max(1);
        let max_clamped = max.max(min_clamped);
        let initial_clamped = initial.clamp(min_clamped, max_clamped);
        Self {
            min: min_clamped,
            max: max_clamped,
            current: initial_clamped,
            window_size: window_size.max(8),
            window_total: 0,
            window_failures: 0,
            fixed: false,
        }
    }

    /// Creates a fixed-concurrency limiter suited for allowlist sweeps over mostly dead space.
    pub fn fixed(concurrency: usize) -> Self {
        let val = concurrency.max(1);
        Self {
            min: val,
            max: val,
            current: val,
            window_size: 8,
            window_total: 0,
            window_failures: 0,
            fixed: true,
        }
    }

    pub const fn current(&self) -> usize {
        self.current
    }

    /// Records a single probe outcome and returns the updated concurrency target if adjusted.
    pub fn record(&mut self, congested: bool) -> Option<usize> {
        if self.fixed {
            return None;
        }
        self.window_total = self.window_total.saturating_add(1);
        if congested {
            self.window_failures = self.window_failures.saturating_add(1);
        }
        if self.window_total < self.window_size {
            return None;
        }

        let failure_ratio = self.window_failures as f64 / self.window_total as f64;
        self.window_total = 0;
        self.window_failures = 0;

        let previous = self.current;
        if failure_ratio >= 0.85 {
            let reduced = ((self.current as f64) * 0.7).floor() as usize;
            self.current = reduced.max(self.min);
        } else if failure_ratio < 0.55 {
            let step = (self.max / 16).clamp(1, 4);
            self.current = self.current.saturating_add(step).min(self.max);
        }

        (self.current != previous).then_some(self.current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backs_off_on_congestion_and_ramps_up_when_healthy() {
        let mut limiter = AimdLimiter::new(4, 20, 40, 10);
        for _ in 0..10 {
            limiter.record(true);
        }
        assert!(limiter.current() < 20);
        let lowered = limiter.current();

        for _ in 0..10 {
            limiter.record(false);
        }
        assert!(limiter.current() > lowered);
    }

    #[test]
    fn clamps_to_bounds() {
        let mut limiter = AimdLimiter::new(4, 4, 8, 8);
        for _ in 0..16 {
            limiter.record(true);
        }
        assert_eq!(limiter.current(), 4);

        for _ in 0..64 {
            limiter.record(false);
        }
        assert_eq!(limiter.current(), 8);
    }
}
