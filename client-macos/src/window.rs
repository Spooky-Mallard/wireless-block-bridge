//! Pre-allocated 128-block sliding read window, 4,096-byte aligned reassembly buffers,
//! per-`seq_id` chunk bitmask tracking, and gap/timer `NACK_BITMAP` generation.

use std::time::{Duration, Instant};

use crate::protocol::{
    chunk_range, AlignedBlock, NackBitmap, CHUNKS_PER_BLOCK, MAX_WINDOW_BLOCKS,
};

const GAP_REORDER_TOLERANCE: usize = 2;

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
    base_seq: u32,
    base_lba: u32,
    count: usize,
    completed_blocks: usize,
    received_chunks: usize,
    highest_linear_chunk: Option<usize>,
    last_nack_sent: Option<Instant>,
    nack_interval: Duration,
}

impl ReadWindow {
    pub fn new(nack_interval: Duration) -> Self {
        let vec = vec![WindowSlot::default(); MAX_WINDOW_BLOCKS];
        let slots: Box<[WindowSlot; MAX_WINDOW_BLOCKS]> = vec
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("fixed length matches MAX_WINDOW_BLOCKS"));
        Self {
            slots,
            base_seq: 0,
            base_lba: 0,
            count: 0,
            completed_blocks: 0,
            received_chunks: 0,
            highest_linear_chunk: None,
            last_nack_sent: None,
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
        self.last_nack_sent = None;
        for i in 0..count {
            self.slots[i].seq_id = base_seq.wrapping_add(i as u32);
            self.slots[i].lba = base_lba + i as u32;
            self.slots[i].chunk_mask = 0;
        }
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
                let eob_gap = chunk_idx == 2 && (slot.chunk_mask & 0b011) != 0b011;
                jump_gap || eob_gap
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

    /// Returns `true` if the NACK timer (`2ms` default) has elapsed while incomplete.
    pub fn timer_due(&self, now: Instant, reference_start: Instant) -> bool {
        if self.is_complete() {
            return false;
        }
        let last = self.last_nack_sent.unwrap_or(reference_start);
        now.duration_since(last) >= self.nack_interval
    }

    pub fn mark_nack_sent(&mut self, now: Instant) {
        self.last_nack_sent = Some(now);
    }

    pub fn can_send_gap_nack(&self, now: Instant) -> bool {
        match self.last_nack_sent {
            None => true,
            Some(last) => now.duration_since(last) >= Duration::from_micros(500),
        }
    }

    /// Builds a `NACK_BITMAP` covering missing chunks up to `max_linear` (for immediate gap NACKs)
    /// or across the entire `[0..count)` window (for timer NACKs).
    pub fn build_nack_bitmap(&self, frontier_only: bool) -> Option<NackBitmap> {
        if self.is_complete() || self.count == 0 {
            return None;
        }
        let max_linear = if frontier_only {
            self.highest_linear_chunk?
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
                    bm.set_missing(b as u16, c);
                    any = true;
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
    fn gap_detection_and_nack_bitmap() {
        let mut win = ReadWindow::new(Duration::from_millis(2));
        win.reset(10, 100, 4);

        // Insert block 0 chunk 0, skip chunk 1, insert chunk 2 -> immediate gap!
        let r0 = win.insert_chunk(10, 100, 0, &[1u8; CHUNK0_SIZE]);
        assert_eq!(
            r0,
            ChunkInsertResult::Inserted {
                block_completed: false,
                gap_detected: false
            }
        );

        let r2 = win.insert_chunk(10, 100, 2, &[3u8; CHUNK2_SIZE]);
        assert_eq!(
            r2,
            ChunkInsertResult::Inserted {
                block_completed: false,
                gap_detected: true
            }
        );

        let bm_frontier = win.build_nack_bitmap(true).unwrap();
        let mut missing = Vec::new();
        bm_frontier.for_each_missing(|b, c| missing.push((b, c)));
        assert_eq!(missing, vec![(0, 1)]);

        // Fill missing chunk 1 -> block 0 completes
        let r1 = win.insert_chunk(10, 100, 1, &[2u8; CHUNK1_SIZE]);
        assert_eq!(
            r1,
            ChunkInsertResult::Inserted {
                block_completed: true,
                gap_detected: false
            }
        );

        // Timer NACK covers remaining blocks 1..4
        let bm_full = win.build_nack_bitmap(false).unwrap();
        assert_eq!(bm_full.count_missing(), 9);
    }
}
