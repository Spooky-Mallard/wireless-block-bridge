//! Pre-allocated 128-block sliding read window, 4,096-byte aligned reassembly buffers,
//! per-`seq_id` chunk bitmask tracking, and RTT-aware deduplicated `NACK_BITMAP` generation.

use std::time::{Duration, Instant};

use crate::protocol::{
    chunk_range, AlignedBlock, NackBitmap, CHUNKS_PER_BLOCK, MAX_WINDOW_BLOCKS,
};

const GAP_REORDER_TOLERANCE: usize = 3; // 1 block of UDP/A-MPDU reordering tolerance
const MAX_CHUNKS_IN_WINDOW: usize = MAX_WINDOW_BLOCKS * CHUNKS_PER_BLOCK;

#[derive(Clone, Copy)]
struct WindowSlot {
    block: AlignedBlock,
    seq_id: u32,
    lba: u32,
    chunk_mask: u8,
}

impl Default for WindowSlot {
    fn default() -> Self {
        Self {
            block: AlignedBlock::zeroed(),
            seq_id: 0,
            lba: 0,
            chunk_mask: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkInsertResult {
    Ignored,
    Duplicate,
    Inserted {
        block_completed: bool,
        gap_detected: bool,
    },
}

/// Zero-allocation (post-init) 128-block read reassembly window with 4KB aligned buffers.
pub struct ReadWindow {
    slots: Box<[WindowSlot; MAX_WINDOW_BLOCKS]>,
    last_nacked: Box<[Option<Instant>; MAX_CHUNKS_IN_WINDOW]>,
    base_seq: u32,
    base_lba: u32,
    count: usize,
    completed_blocks: usize,
    received_chunks: usize,
    highest_linear_chunk: Option<usize>,
    last_chunk_rx: Option<Instant>,
    nack_interval: Duration,
}

impl ReadWindow {
    pub fn new(nack_interval: Duration) -> Self {
        let vec = vec![WindowSlot::default(); MAX_WINDOW_BLOCKS];
        let slots: Box<[WindowSlot; MAX_WINDOW_BLOCKS]> = vec
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("fixed length matches MAX_WINDOW_BLOCKS"));
        let last_nacked: Box<[Option<Instant>; MAX_CHUNKS_IN_WINDOW]> =
            vec![None; MAX_CHUNKS_IN_WINDOW]
                .into_boxed_slice()
                .try_into()
                .unwrap_or_else(|_| unreachable!("fixed length matches MAX_CHUNKS_IN_WINDOW"));
        Self {
            slots,
            last_nacked,
            base_seq: 0,
            base_lba: 0,
            count: 0,
            completed_blocks: 0,
            received_chunks: 0,
            highest_linear_chunk: None,
            last_chunk_rx: None,
            nack_interval,
        }
    }

    pub fn reset(&mut self, base_seq: u32, base_lba: u32, count: usize) {
        debug_assert!(count > 0 && count <= MAX_WINDOW_BLOCKS);
        self.base_seq = base_seq;
        self.base_lba = base_lba;
        self.count = count;
        self.completed_blocks = 0;
        self.received_chunks = 0;
        self.highest_linear_chunk = None;
        self.last_chunk_rx = None;
        for i in 0..count {
            self.slots[i].seq_id = base_seq.wrapping_add(i as u32);
            self.slots[i].lba = base_lba + i as u32;
            self.slots[i].chunk_mask = 0;
        }
        let total_chunks = count * CHUNKS_PER_BLOCK;
        self.last_nacked[..total_chunks].fill(None);
    }

    pub fn base_seq(&self) -> u32 {
        self.base_seq
    }

    pub fn base_lba(&self) -> u32 {
        self.base_lba
    }

    pub fn count(&self) -> usize {
        self.count
    }

    pub fn received_chunks(&self) -> usize {
        self.received_chunks
    }

    pub fn is_complete(&self) -> bool {
        self.completed_blocks == self.count
    }

    /// Inserts a decrypted `DATA_CHUNK` payload directly into the pre-allocated 4KB aligned slot.
    pub fn insert_chunk(
        &mut self,
        seq_id: u32,
        lba: u32,
        chunk_idx: u16,
        payload: &[u8],
        now: Instant,
    ) -> ChunkInsertResult {
        let offset = seq_id.wrapping_sub(self.base_seq) as usize;
        if offset >= self.count {
            return ChunkInsertResult::Ignored;
        }
        let slot = &mut self.slots[offset];
        if slot.seq_id != seq_id || slot.lba != lba {
            return ChunkInsertResult::Ignored;
        }
        let Ok((byte_off, expected_len)) = chunk_range(chunk_idx) else {
            return ChunkInsertResult::Ignored;
        };
        if payload.len() != expected_len {
            return ChunkInsertResult::Ignored;
        }

        let bit = 1u8 << chunk_idx;
        if (slot.chunk_mask & bit) != 0 {
            return ChunkInsertResult::Duplicate;
        }

        slot.block.data[byte_off..byte_off + expected_len].copy_from_slice(payload);
        slot.chunk_mask |= bit;
        self.received_chunks += 1;
        self.last_chunk_rx = Some(now);

        let block_completed = slot.chunk_mask == 0b111;
        if block_completed {
            self.completed_blocks += 1;
        }

        let linear = offset * CHUNKS_PER_BLOCK + chunk_idx as usize;
        let gap_detected = match self.highest_linear_chunk {
            None => linear >= GAP_REORDER_TOLERANCE,
            Some(prev_max) => {
                let expected_next = prev_max + 1;
                let jump_gap = linear >= expected_next + GAP_REORDER_TOLERANCE;
                let last_block_eob_gap =
                    offset + 1 == self.count && chunk_idx == 2 && (slot.chunk_mask & 0b011) != 0b011;
                jump_gap || last_block_eob_gap
            }
        };

        self.highest_linear_chunk = Some(
            self.highest_linear_chunk
                .map_or(linear, |m| m.max(linear)),
        );

        ChunkInsertResult::Inserted {
            block_completed,
            gap_detected,
        }
    }

    /// Returns `true` if chunks started arriving, the stream has gone idle for `nack_interval`,
    /// and the window is still incomplete.
    pub fn idle_timer_due(&self, now: Instant) -> bool {
        if self.is_complete() || self.received_chunks == 0 {
            return false;
        }
        let Some(last_rx) = self.last_chunk_rx else {
            return false;
        };
        now.duration_since(last_rx) >= self.nack_interval
    }

    /// Builds a deduplicated `NACK_BITMAP` covering missing chunks up to the confirmed frontier
    /// (`frontier_only = true`) or across the entire window (`frontier_only = false`).
    /// Each missing chunk is suppressed until `retransmit_cooldown` has elapsed since its last NACK.
    pub fn build_nack_bitmap(
        &mut self,
        frontier_only: bool,
        now: Instant,
        retransmit_cooldown: Duration,
    ) -> Option<NackBitmap> {
        if self.is_complete() || self.count == 0 {
            return None;
        }
        let max_linear = if frontier_only {
            let highest = self.highest_linear_chunk?;
            if (self.slots[self.count - 1].chunk_mask & 0b100) != 0 {
                highest
            } else {
                highest.checked_sub(GAP_REORDER_TOLERANCE)?
            }
        } else {
            self.count * CHUNKS_PER_BLOCK - 1
        };

        let mut bm = NackBitmap::new(self.count as u16).ok()?;
        let mut any = false;
        for b in 0..self.count {
            let mask = self.slots[b].chunk_mask;
            if mask == 0b111 {
                continue;
            }
            for c in 0..(CHUNKS_PER_BLOCK as u16) {
                let linear = b * CHUNKS_PER_BLOCK + c as usize;
                if linear > max_linear {
                    break;
                }
                if (mask & (1u8 << c)) == 0 {
                    let cooled = match self.last_nacked[linear] {
                        None => true,
                        Some(prev) => now.duration_since(prev) >= retransmit_cooldown,
                    };
                    if cooled {
                        bm.set_missing(b as u16, c);
                        self.last_nacked[linear] = Some(now);
                        any = true;
                    }
                }
            }
        }
        if any {
            Some(bm)
        } else {
            None
        }
    }

    pub fn copy_into(&self, out: &mut [AlignedBlock]) {
        debug_assert!(out.len() >= self.count);
        for (dst, slot) in out.iter_mut().zip(self.slots[..self.count].iter()) {
            *dst = slot.block;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{CHUNK0_SIZE, CHUNK1_SIZE, CHUNK2_SIZE};

    #[test]
    fn gap_detection_and_nack_cooldown_dedup() {
        let mut win = ReadWindow::new(Duration::from_millis(2));
        win.reset(10, 100, 4);
        let t0 = Instant::now();
        let cooldown = Duration::from_millis(12);

        // Insert block 0 chunk 0
        let r0 = win.insert_chunk(10, 100, 0, &[1u8; CHUNK0_SIZE], t0);
        assert_eq!(
            r0,
            ChunkInsertResult::Inserted {
                block_completed: false,
                gap_detected: false
            }
        );

        // Skip block 0 chunks 1,2 and insert block 1 chunk 1 (linear=4 >= 0+1+3 -> gap!)
        let r4 = win.insert_chunk(11, 101, 1, &[2u8; CHUNK1_SIZE], t0);
        assert_eq!(
            r4,
            ChunkInsertResult::Inserted {
                block_completed: false,
                gap_detected: true
            }
        );

        // Frontier NACK covers missing chunk (0, 1) (max_linear = 4 - 3 = 1)
        let bm_frontier = win.build_nack_bitmap(true, t0, cooldown).unwrap();
        let mut missing = Vec::new();
        bm_frontier.for_each_missing(|b, c| missing.push((b, c)));
        assert_eq!(missing, vec![(0, 1)]);

        // Immediate repeat within cooldown must NOT re-NACK (0, 1)
        assert!(win.build_nack_bitmap(true, t0 + Duration::from_millis(1), cooldown).is_none());

        // Full idle NACK at t0+2ms skips (0, 1) (still on cooldown) and NACKs (0,2), (1,0), (1,2), blocks 2..3
        let bm_idle = win
            .build_nack_bitmap(false, t0 + Duration::from_millis(2), cooldown)
            .unwrap();
        assert!(!bm_idle.is_missing(0, 1));
        assert!(bm_idle.is_missing(0, 2));

        // After cooldown elapses, (0, 1) is eligible again
        let bm_retry = win
            .build_nack_bitmap(false, t0 + Duration::from_millis(15), cooldown)
            .unwrap();
        assert!(bm_retry.is_missing(0, 1));

        // Complete block 0 chunk 2 -> check no panic
        let _ = win.insert_chunk(10, 100, 2, &[3u8; CHUNK2_SIZE], t0 + Duration::from_millis(16));
    }
}
