//! Configurable token-bucket TX pacer so bulk UDP transfers leave Wi-Fi airtime
//! headroom for concurrent interactive/internet traffic.

use std::time::{Duration, Instant};

/// Token-bucket byte pacer for outgoing UDP wire bytes.
///
/// When `max_mbps == 0`, pacing is disabled (uncapped).
pub struct TokenBucketPacer {
    max_mbps: u32,
    bytes_per_sec: f64,
    burst_bytes: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucketPacer {
    /// Creates a new pacer capped at `max_mbps` megabits/sec (`0` = uncapped).
    pub fn new(max_mbps: u32) -> Self {
        if max_mbps == 0 {
            return Self {
                max_mbps: 0,
                bytes_per_sec: 0.0,
                burst_bytes: 0.0,
                tokens: 0.0,
                last_refill: Instant::now(),
            };
        }
        let bytes_per_sec = (max_mbps as f64) * 1_000_000.0 / 8.0;
        // Allow ~5 ms of burst or at least 128 KiB so one sendmmsg batch (~90 KiB) flows smoothly.
        let burst_bytes = (bytes_per_sec * 0.005).max(131_072.0);
        Self {
            max_mbps,
            bytes_per_sec,
            burst_bytes,
            tokens: burst_bytes,
            last_refill: Instant::now(),
        }
    }

    pub fn max_mbps(&self) -> u32 {
        self.max_mbps
    }

    pub fn is_enabled(&self) -> bool {
        self.max_mbps > 0
    }

    /// Consumes `wire_bytes` from the bucket, sleeping only as needed to maintain the rate limit.
    pub fn consume_and_wait(&mut self, wire_bytes: usize) {
        if self.max_mbps == 0 || wire_bytes == 0 {
            return;
        }
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.bytes_per_sec).min(self.burst_bytes);
            self.last_refill = now;
        }

        self.tokens -= wire_bytes as f64;
        if self.tokens < 0.0 {
            let deficit_secs = (-self.tokens) / self.bytes_per_sec;
            if deficit_secs > 0.000_05 {
                let sleep_start = Instant::now();
                std::thread::sleep(Duration::from_secs_f64(deficit_secs));
                let actual = sleep_start.elapsed().as_secs_f64();
                self.tokens =
                    (self.tokens + actual * self.bytes_per_sec).min(self.burst_bytes);
                self.last_refill = Instant::now();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uncapped_pacer_does_not_sleep() {
        let mut pacer = TokenBucketPacer::new(0);
        assert!(!pacer.is_enabled());
        let t0 = Instant::now();
        for _ in 0..100 {
            pacer.consume_and_wait(1_000_000);
        }
        assert!(t0.elapsed() < Duration::from_millis(20));
    }

    #[test]
    fn rate_limited_pacer_throttles_sustained_bytes() {
        // 80 Mbps = 10 MB/s. Burst starts at max(131_072, 50_000) = 131_072 B.
        // Sending 1_131_072 B total consumes the burst + 1,000,000 B => ~100 ms expected.
        let mut pacer = TokenBucketPacer::new(80);
        assert!(pacer.is_enabled());
        let t0 = Instant::now();
        pacer.consume_and_wait(131_072); // initial burst should not sleep
        assert!(t0.elapsed() < Duration::from_millis(25));

        for _ in 0..10 {
            pacer.consume_and_wait(100_000);
        }
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(
            elapsed_ms >= 75.0 && elapsed_ms <= 250.0,
            "expected ~100 ms for 1 MB at 80 Mbps, got {elapsed_ms:.1} ms"
        );
    }
}
