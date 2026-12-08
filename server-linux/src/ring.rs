//! Zero-allocation 256-block TX ring buffer and 256-slot write reassembler.
//! Both structures use 4,096-byte aligned blocks so `O_DIRECT` I/O writes/reads
//! directly into/from slots without intermediate copies.

use crate::protocol::{
    chunk_range, NackBitmap, WriteAckStatus, CHUNKS_PER_BLOCK, FLAG_SYNC_FLUSH, MAX_WINDOW_BLOCKS,
    SERVER_RING_BLOCKS,
};
use crate::storage::AlignedBlock;

#[derive(Clone, Copy, Default)]
pub struct TxSlot {
    pub block: AlignedBlock,
    pub seq_id: u32,
    pub lba: u32,
    pub valid: bool,
}

/// Direct-mapped 256-block (`1 MiB`) RAM ring buffer storing recently transmitted plaintext blocks.
/// Enables `NACK_BITMAP` retransmissions to re-encrypt directly from memory without touching the SSD.
pub struct TxRingBuffer {
    slots: Box<[TxSlot; SERVER_RING_BLOCKS]>,
}

impl Default for TxRingBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl TxRingBuffer {
    pub fn new() -> Self {
        let vec = vec![TxSlot::default(); SERVER_RING_BLOCKS];
        let slots: Box<[TxSlot; SERVER_RING_BLOCKS]> = vec
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("fixed length matches SERVER_RING_BLOCKS"));
        Self { slots }
    }

    #[inline]
    fn index(seq_id: u32) -> usize {
        (seq_id as usize) & (SERVER_RING_BLOCKS - 1)
    }

    /// Reserves the ring slot for `seq_id` + `lba` and returns its aligned buffer so
    /// `O_DIRECT` `pread` can read straight into the ring. Marks slot invalid until `commit()`.
    pub fn prepare_slot(&mut self, seq_id: u32, lba: u32) -> &mut AlignedBlock {
        let slot = &mut self.slots[Self::index(seq_id)];
        slot.valid = false;
        slot.seq_id = seq_id;
        slot.lba = lba;
        &mut slot.block
    }

    pub fn commit(&mut self, seq_id: u32, lba: u32) {
        let slot = &mut self.slots[Self::index(seq_id)];
        if slot.seq_id == seq_id && slot.lba == lba {
            slot.valid = true;
        }
    }

    pub fn get(&self, seq_id: u32) -> Option<&TxSlot> {
        let slot = &self.slots[Self::index(seq_id)];
        if slot.valid && slot.seq_id == seq_id {
            Some(slot)
        } else {
            None
        }
    }

    pub fn clear(&mut self) {
        for slot in self.slots.iter_mut() {
            slot.valid = false;
        }
    }

    /// Reads `count` contiguous blocks (`count <= MAX_WINDOW_BLOCKS < SERVER_RING_BLOCKS`)
    /// directly into the ring slots `[base_seq .. base_seq + count)` with zero slot aliasing.
    pub fn read_contiguous_from<E, F>(
        &mut self,
        base_seq: u32,
        base_lba: u32,
        count: usize,
        read_fn: F,
    ) -> Result<(), E>
    where
        F: FnOnce(&mut [&mut AlignedBlock]) -> Result<(), E>,
    {
        if count == 0 {
            return Ok(());
        }
        debug_assert!(count <= MAX_WINDOW_BLOCKS && MAX_WINDOW_BLOCKS < SERVER_RING_BLOCKS);

        let start_idx = Self::index(base_seq);
        let first_len = (SERVER_RING_BLOCKS - start_idx).min(count);
        let wrap_len = count - first_len;

        let (front, back) = self.slots.split_at_mut(start_idx);
        let mut ptrs: Vec<&mut AlignedBlock> = Vec::with_capacity(count);

        for (offset, slot) in back[..first_len].iter_mut().enumerate() {
            slot.valid = false;
            slot.seq_id = base_seq.wrapping_add(offset as u32);
            slot.lba = base_lba + offset as u32;
            ptrs.push(&mut slot.block);
        }
        for (offset, slot) in front[..wrap_len].iter_mut().enumerate() {
            let b = first_len + offset;
            slot.valid = false;
            slot.seq_id = base_seq.wrapping_add(b as u32);
            slot.lba = base_lba + b as u32;
            ptrs.push(&mut slot.block);
        }

        read_fn(&mut ptrs)?;
        drop(ptrs);

        for b in 0..count {
            let seq = base_seq.wrapping_add(b as u32);
            let lba = base_lba + b as u32;
            self.commit(seq, lba);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct WriteSlot {
    pub block: AlignedBlock,
    pub seq_id: u32,
    pub lba: u32,
    pub chunk_mask: u8,
    pub sync_flush: bool,
    pub active: bool,
    pub committed: bool,
    pub committed_status: WriteAckStatus,
}

impl Default for WriteSlot {
    fn default() -> Self {
        Self {
            block: AlignedBlock::zeroed(),
            seq_id: 0,
            lba: 0,
            chunk_mask: 0,
            sync_flush: false,
            active: false,
            committed: false,
            committed_status: WriteAckStatus::Ok,
        }
    }
}

pub enum WriteChunkOutcome {
    Pending,
    MissingChunks(NackBitmap),
    Complete {
        lba: u32,
        sync_flush: bool,
    },
    AlreadyCommitted {
        lba: u32,
        status: WriteAckStatus,
    },
    InvalidChunkLen,
}

/// Zero-allocation 256-slot reassembly buffer for multi-chunk `WRITE_CHUNK` blocks.
pub struct WriteReassembler {
    slots: Box<[WriteSlot; SERVER_RING_BLOCKS]>,
}

impl Default for WriteReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl WriteReassembler {
    pub fn new() -> Self {
        let vec = vec![WriteSlot::default(); SERVER_RING_BLOCKS];
        let slots: Box<[WriteSlot; SERVER_RING_BLOCKS]> = vec
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("fixed length matches SERVER_RING_BLOCKS"));
        Self { slots }
    }

    #[inline]
    fn index(seq_id: u32) -> usize {
        (seq_id as usize) & (SERVER_RING_BLOCKS - 1)
    }

    pub fn insert_chunk(
        &mut self,
        seq_id: u32,
        lba: u32,
        chunk_idx: u16,
        flags: u8,
        payload: &[u8],
    ) -> WriteChunkOutcome {
        let Ok((off, expected_len)) = chunk_range(chunk_idx) else {
            return WriteChunkOutcome::InvalidChunkLen;
        };
        if payload.len() != expected_len {
            return WriteChunkOutcome::InvalidChunkLen;
        }

        let slot = &mut self.slots[Self::index(seq_id)];
        if slot.committed && slot.seq_id == seq_id && slot.lba == lba {
            return WriteChunkOutcome::AlreadyCommitted {
                lba,
                status: slot.committed_status,
            };
        }
        if !slot.active || slot.seq_id != seq_id || slot.lba != lba {
            slot.seq_id = seq_id;
            slot.lba = lba;
            slot.chunk_mask = 0;
            slot.sync_flush = false;
            slot.active = true;
            slot.committed = false;
        }

        slot.block.data[off..off + expected_len].copy_from_slice(payload);
        slot.chunk_mask |= 1u8 << chunk_idx;
        if (flags & FLAG_SYNC_FLUSH) != 0 {
            slot.sync_flush = true;
        }

        if slot.chunk_mask == 0b111 {
            return WriteChunkOutcome::Complete {
                lba: slot.lba,
                sync_flush: slot.sync_flush,
            };
        }

        if chunk_idx == (CHUNKS_PER_BLOCK as u16 - 1) {
            let mut bm = NackBitmap::new(1).expect("block_count=1 is valid");
            for c in 0..(CHUNKS_PER_BLOCK as u16) {
                if (slot.chunk_mask & (1u8 << c)) == 0 {
                    bm.set_missing(0, c);
                }
            }
            return WriteChunkOutcome::MissingChunks(bm);
        }

        WriteChunkOutcome::Pending
    }

    pub fn block_for_commit(&self, seq_id: u32) -> Option<&AlignedBlock> {
        let slot = &self.slots[Self::index(seq_id)];
        if slot.active && slot.seq_id == seq_id && slot.chunk_mask == 0b111 {
            Some(&slot.block)
        } else {
            None
        }
    }

    pub fn mark_committed(&mut self, seq_id: u32, lba: u32, status: WriteAckStatus) {
        let slot = &mut self.slots[Self::index(seq_id)];
        if slot.seq_id == seq_id && slot.lba == lba {
            slot.active = false;
            slot.chunk_mask = 0;
            slot.committed = true;
            slot.committed_status = status;
        }
    }

    pub fn clear_slot(&mut self, seq_id: u32) {
        let slot = &mut self.slots[Self::index(seq_id)];
        if slot.seq_id == seq_id {
            slot.active = false;
            slot.committed = false;
            slot.chunk_mask = 0;
        }
    }

    pub fn clear(&mut self) {
        for slot in self.slots.iter_mut() {
            slot.active = false;
            slot.committed = false;
            slot.chunk_mask = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{CHUNK0_SIZE, CHUNK1_SIZE, CHUNK2_SIZE};

    #[test]
    fn tx_ring_stores_256_blocks_and_wraps() {
        let mut ring = TxRingBuffer::new();
        for seq in 0..256u32 {
            let buf = ring.prepare_slot(seq, seq + 1000);
            buf.data.fill((seq & 0xFF) as u8);
            ring.commit(seq, seq + 1000);
        }
        assert_eq!(ring.get(42).unwrap().block.data[0], 42);
        assert_eq!(ring.get(42).unwrap().lba, 1042);

        // Writing seq 256 overwrites slot 0 (seq 0)
        let buf = ring.prepare_slot(256, 2000);
        buf.data.fill(0xAA);
        ring.commit(256, 2000);
        assert!(ring.get(0).is_none());
        assert_eq!(ring.get(256).unwrap().block.data[0], 0xAA);
    }

    #[test]
    fn write_reassembler_detects_missing_chunk_and_completes() {
        let mut wr = WriteReassembler::new();
        assert!(matches!(
            wr.insert_chunk(10, 50, 0, 0, &[1u8; CHUNK0_SIZE]),
            WriteChunkOutcome::Pending
        ));
        // Send chunk 2 while chunk 1 is missing -> MissingChunks bitmap for chunk 1
        match wr.insert_chunk(10, 50, 2, 0x01, &[3u8; CHUNK2_SIZE]) {
            WriteChunkOutcome::MissingChunks(bm) => {
                let mut missing = Vec::new();
                bm.for_each_missing(|b, c| missing.push((b, c)));
                assert_eq!(missing, vec![(0, 1)]);
            }
            _ => panic!("expected MissingChunks"),
        }
        // Now supply missing chunk 1 -> Complete!
        match wr.insert_chunk(10, 50, 1, FLAG_SYNC_FLUSH, &[2u8; CHUNK1_SIZE]) {
            WriteChunkOutcome::Complete { lba, sync_flush } => {
                assert_eq!(lba, 50);
                assert!(sync_flush);
            }
            _ => panic!("expected Complete"),
        }
        let blk = wr.block_for_commit(10).unwrap();
        assert_eq!(blk.data[0], 1);
        assert_eq!(blk.data[CHUNK0_SIZE], 2);
        assert_eq!(blk.data[CHUNK0_SIZE + CHUNK1_SIZE], 3);
        wr.clear_slot(10);
        assert!(wr.block_for_commit(10).is_none());
    }

    #[test]
    fn write_reassembler_deduplicates_already_committed_retries() {
        let mut wr = WriteReassembler::new();
        assert!(matches!(
            wr.insert_chunk(10, 50, 0, 0, &[1u8; CHUNK0_SIZE]),
            WriteChunkOutcome::Pending
        ));
        assert!(matches!(
            wr.insert_chunk(10, 50, 1, 0, &[2u8; CHUNK1_SIZE]),
            WriteChunkOutcome::Pending
        ));
        assert!(matches!(
            wr.insert_chunk(10, 50, 2, FLAG_SYNC_FLUSH, &[3u8; CHUNK2_SIZE]),
            WriteChunkOutcome::Complete {
                lba: 50,
                sync_flush: true
            }
        ));

        wr.mark_committed(10, 50, WriteAckStatus::Ok);

        // Retried chunks for the same (seq_id, lba) must short-circuit to AlreadyCommitted.
        for (c, len, val) in [
            (0u16, CHUNK0_SIZE, 9u8),
            (1u16, CHUNK1_SIZE, 9u8),
            (2u16, CHUNK2_SIZE, 9u8),
        ] {
            let buf = vec![val; len];
            assert!(matches!(
                wr.insert_chunk(10, 50, c, FLAG_SYNC_FLUSH, &buf),
                WriteChunkOutcome::AlreadyCommitted {
                    lba: 50,
                    status: WriteAckStatus::Ok
                }
            ));
        }

        // Wrapping seq_id (10 + 256) reuses the slot cleanly as a fresh write.
        let next_seq = 10 + (SERVER_RING_BLOCKS as u32);
        assert!(matches!(
            wr.insert_chunk(next_seq, 50, 0, 0, &[4u8; CHUNK0_SIZE]),
            WriteChunkOutcome::Pending
        ));
        assert!(matches!(
            wr.insert_chunk(next_seq, 50, 1, 0, &[5u8; CHUNK1_SIZE]),
            WriteChunkOutcome::Pending
        ));
        assert!(matches!(
            wr.insert_chunk(next_seq, 50, 2, 0x01, &[6u8; CHUNK2_SIZE]),
            WriteChunkOutcome::Complete {
                lba: 50,
                sync_flush: false
            }
        ));
    }

    #[test]
    fn tx_ring_read_contiguous_wraps_cleanly() {
        let mut ring = TxRingBuffer::new();
        ring.read_contiguous_from::<(), _>(240, 1000, 64, |bufs| {
            assert_eq!(bufs.len(), 64);
            for (i, b) in bufs.iter_mut().enumerate() {
                b.data.fill((i as u8).wrapping_add(1));
            }
            Ok(())
        })
        .unwrap();

        for i in 0..64u32 {
            let slot = ring.get(240 + i).expect("wrapped slot must be valid");
            assert_eq!(slot.lba, 1000 + i);
            assert_eq!(slot.block.data[0], (i as u8).wrapping_add(1));
        }
    }
}
