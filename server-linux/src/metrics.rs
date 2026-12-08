//! Live throughput, NACK retransmission, security drop, and session fingerprint metrics.

use std::time::Instant;

#[derive(Debug, Clone, Default)]
pub struct MetricsSnapshot {
    pub bytes_read: u64,
    pub blocks_read: u64,
    pub bytes_written: u64,
    pub blocks_written: u64,
    pub data_chunks_sent: u64,
    pub nack_retransmits: u64,
    pub ring_misses: u64,
    pub auth_failures: u64,
    pub replays_dropped: u64,
    pub active_sessions: usize,
    pub active_fingerprint: String,
}

pub struct ServerMetrics {
    pub total: MetricsSnapshot,
    prev_bytes_read: u64,
    prev_bytes_written: u64,
    prev_chunks_sent: u64,
    prev_nacks: u64,
    last_print: Instant,
}

impl Default for ServerMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerMetrics {
    pub fn new() -> Self {
        Self {
            total: MetricsSnapshot::default(),
            prev_bytes_read: 0,
            prev_bytes_written: 0,
            prev_chunks_sent: 0,
            prev_nacks: 0,
            last_print: Instant::now(),
        }
    }

    pub fn maybe_print(&mut self, interval_ms: u64) {
        if interval_ms == 0 {
            return;
        }
        let elapsed = self.last_print.elapsed();
        let elapsed_ms = elapsed.as_millis() as u64;
        if elapsed_ms < interval_ms {
            return;
        }
        let secs = elapsed.as_secs_f64().max(0.001);

        let d_read = self.total.bytes_read.saturating_sub(self.prev_bytes_read);
        let d_write = self.total.bytes_written.saturating_sub(self.prev_bytes_written);
        let d_chunks = self
            .total
            .data_chunks_sent
            .saturating_sub(self.prev_chunks_sent);
        let d_nacks = self.total.nack_retransmits.saturating_sub(self.prev_nacks);

        let read_mb_s = (d_read as f64) / (1024.0 * 1024.0) / secs;
        let write_mb_s = (d_write as f64) / (1024.0 * 1024.0) / secs;
        let total_sent = d_chunks + d_nacks;
        let nack_pct = if total_sent > 0 {
            (d_nacks as f64) * 100.0 / (total_sent as f64)
        } else {
            0.0
        };

        let fp = if self.total.active_fingerprint.is_empty() {
            "none".to_string()
        } else {
            self.total.active_fingerprint.clone()
        };

        println!(
            "[WBLK] Read: {read_mb_s:6.2} MB/s | Write: {write_mb_s:6.2} MB/s | \
             NACK Retx: {d_nacks} ({nack_pct:5.2}%) | Ring Miss: {} | \
             Auth/Replay Drop: {}/{} | Sessions: {} | KeyFP: {fp}",
            self.total.ring_misses,
            self.total.auth_failures,
            self.total.replays_dropped,
            self.total.active_sessions,
        );

        self.prev_bytes_read = self.total.bytes_read;
        self.prev_bytes_written = self.total.bytes_written;
        self.prev_chunks_sent = self.total.data_chunks_sent;
        self.prev_nacks = self.total.nack_retransmits;
        self.last_print = Instant::now();
    }
}
