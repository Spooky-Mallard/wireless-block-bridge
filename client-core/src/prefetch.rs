//! 32-block sequential read-ahead prefetcher and 4,096-byte aligned write-coherent cache.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

use crate::protocol::{AlignedBlock, MAX_WINDOW_BLOCKS};
use crate::storage::{BlockStore, ClientError, ClientStats, DriveInfo};

pub const PREFETCH_BLOCKS: usize = 64;
pub const CACHE_CAPACITY_BLOCKS: usize = 1024; // 4 MiB of 4KB aligned blocks

struct CacheState {
    slots: Vec<AlignedBlock>,
    free_list: Vec<usize>,
    lru_order: VecDeque<u32>,
    index: HashMap<u32, usize>,
    last_read_end: Option<u32>,
    sequential_streak: u32,
}

impl CacheState {
    fn new(capacity: usize) -> Self {
        let slots = vec![AlignedBlock::zeroed(); capacity];
        let free_list = (0..capacity).rev().collect();
        Self {
            slots,
            free_list,
            lru_order: VecDeque::with_capacity(capacity),
            index: HashMap::with_capacity(capacity),
            last_read_end: None,
            sequential_streak: 0,
        }
    }

    fn get(&mut self, lba: u32) -> Option<AlignedBlock> {
        let &slot_idx = self.index.get(&lba)?;
        if let Some(pos) = self.lru_order.iter().position(|&x| x == lba) {
            self.lru_order.remove(pos);
        }
        self.lru_order.push_back(lba);
        Some(self.slots[slot_idx])
    }

    fn contains(&self, lba: u32) -> bool {
        self.index.contains_key(&lba)
    }

    fn insert(&mut self, lba: u32, block: &AlignedBlock) {
        if let Some(&slot_idx) = self.index.get(&lba) {
            self.slots[slot_idx] = *block;
            if let Some(pos) = self.lru_order.iter().position(|&x| x == lba) {
                self.lru_order.remove(pos);
            }
            self.lru_order.push_back(lba);
            return;
        }

        let slot_idx = if let Some(idx) = self.free_list.pop() {
            idx
        } else if let Some(evict_lba) = self.lru_order.pop_front() {
            self.index.remove(&evict_lba).unwrap_or(0)
        } else {
            0
        };

        self.slots[slot_idx] = *block;
        self.index.insert(lba, slot_idx);
        self.lru_order.push_back(lba);
    }
}

struct PrefetchJob {
    start_lba: u32,
    count: usize,
}

/// Wraps any `BlockStore` with a 256-block 4KB-aligned cache and a 32-block sequential
/// read-ahead prefetcher (both request coalescing and asynchronous lookahead).
pub struct PrefetchBlockStore<S: BlockStore + 'static> {
    inner: Arc<S>,
    info_snapshot: DriveInfo,
    cache: Arc<Mutex<CacheState>>,
    pending_job: Arc<(Mutex<Option<PrefetchJob>>, Condvar)>,
    shutdown: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    prefetch_blocks: AtomicU64,
}

impl<S: BlockStore + 'static> PrefetchBlockStore<S> {
    pub fn new(inner: Arc<S>) -> Self {
        let info_snapshot = inner.info();
        let cache = Arc::new(Mutex::new(CacheState::new(CACHE_CAPACITY_BLOCKS)));
        let pending_job: Arc<(Mutex<Option<PrefetchJob>>, Condvar)> =
            Arc::new((Mutex::new(None), Condvar::new()));
        let shutdown = Arc::new(AtomicBool::new(false));

        let w_inner = Arc::clone(&inner);
        let w_cache = Arc::clone(&cache);
        let w_job = Arc::clone(&pending_job);
        let w_shutdown = Arc::clone(&shutdown);
        let total_blocks = info_snapshot.total_blocks;

        let worker = thread::Builder::new()
            .name("wblk-prefetch".to_string())
            .spawn(move || {
                let mut scratch = vec![AlignedBlock::zeroed(); PREFETCH_BLOCKS];
                loop {
                    let job = {
                        let (lock, cv) = &*w_job;
                        let mut guard = lock.lock().unwrap();
                        while guard.is_none() && !w_shutdown.load(Ordering::Relaxed) {
                            guard = cv.wait(guard).unwrap();
                        }
                        if w_shutdown.load(Ordering::Relaxed) {
                            return;
                        }
                        guard.take()
                    };

                    let Some(job) = job else { continue };
                    let avail = total_blocks.saturating_sub(job.start_lba as u64) as usize;
                    let count = job.count.min(PREFETCH_BLOCKS).min(avail);
                    if count == 0 {
                        continue;
                    }

                    // Skip network fetch if the entire ahead range is already cached.
                    let all_cached = {
                        let guard = w_cache.lock().unwrap();
                        (0..count).all(|i| guard.contains(job.start_lba + i as u32))
                    };
                    if all_cached {
                        continue;
                    }

                    if w_inner
                        .read_blocks(job.start_lba, &mut scratch[..count])
                        .is_ok()
                    {
                        let mut guard = w_cache.lock().unwrap();
                        for (i, blk) in scratch[..count].iter().enumerate() {
                            guard.insert(job.start_lba + i as u32, blk);
                        }
                    }
                }
            })
            .ok();

        Self {
            inner,
            info_snapshot,
            cache,
            pending_job,
            shutdown,
            worker,
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            prefetch_blocks: AtomicU64::new(0),
        }
    }

    fn schedule_prefetch(&self, start_lba: u32, count: usize) {
        if (start_lba as u64) >= self.info_snapshot.total_blocks || count == 0 {
            return;
        }
        let (lock, cv) = &*self.pending_job;
        if let Ok(mut guard) = lock.lock() {
            *guard = Some(PrefetchJob { start_lba, count });
            cv.notify_one();
        }
    }
}

impl<S: BlockStore + 'static> Drop for PrefetchBlockStore<S> {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let (_, cv) = &*self.pending_job;
        cv.notify_all();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl<S: BlockStore + 'static> BlockStore for PrefetchBlockStore<S> {
    fn info(&self) -> DriveInfo {
        self.info_snapshot.clone()
    }

    fn read_blocks(&self, start_lba: u32, out: &mut [AlignedBlock]) -> Result<(), ClientError> {
        if out.is_empty() {
            return Ok(());
        }
        let total = self.info_snapshot.total_blocks;
        let end_lba_u64 = (start_lba as u64).saturating_add(out.len() as u64);
        if end_lba_u64 > total {
            return Err(ClientError::OutOfRange {
                lba: end_lba_u64.saturating_sub(1),
                total_blocks: total,
            });
        }
        let end_lba = end_lba_u64 as u32;

        let (all_hit, is_sequential) = {
            let mut cache = self.cache.lock().unwrap();
            let seq = cache.last_read_end == Some(start_lba);
            if seq {
                cache.sequential_streak = cache.sequential_streak.saturating_add(1);
            } else {
                cache.sequential_streak = 0;
            }
            cache.last_read_end = Some(end_lba);

            let mut hits = 0usize;
            for (i, dst) in out.iter_mut().enumerate() {
                if let Some(blk) = cache.get(start_lba + i as u32) {
                    *dst = blk;
                    hits += 1;
                } else {
                    break;
                }
            }
            (hits == out.len(), seq)
        };

        if all_hit {
            self.cache_hits.fetch_add(out.len() as u64, Ordering::Relaxed);
            // Trigger background read-ahead when halfway into or at end of prefetched region.
            if is_sequential {
                let lookahead_start = end_lba;
                let need_ahead = {
                    let cache = self.cache.lock().unwrap();
                    !cache.contains(lookahead_start.saturating_add((PREFETCH_BLOCKS / 2) as u32))
                };
                if need_ahead {
                    self.schedule_prefetch(lookahead_start, PREFETCH_BLOCKS);
                }
            }
            return Ok(());
        }

        self.cache_misses
            .fetch_add(out.len() as u64, Ordering::Relaxed);

        let avail = (total - start_lba as u64) as usize;
        if is_sequential && out.len() <= MAX_WINDOW_BLOCKS - PREFETCH_BLOCKS {
            let fetch_len = (out.len() + PREFETCH_BLOCKS)
                .min(MAX_WINDOW_BLOCKS)
                .min(avail);
            let mut tmp = vec![AlignedBlock::zeroed(); fetch_len];
            self.inner.read_blocks(start_lba, &mut tmp)?;

            out.copy_from_slice(&tmp[..out.len()]);
            let prefetched = fetch_len - out.len();
            self.prefetch_blocks
                .fetch_add(prefetched as u64, Ordering::Relaxed);

            let mut cache = self.cache.lock().unwrap();
            for (i, blk) in tmp.iter().enumerate() {
                cache.insert(start_lba + i as u32, blk);
            }
            drop(cache);

            // Also kick asynchronous lookahead past the coalesced window.
            self.schedule_prefetch(start_lba.saturating_add(fetch_len as u32), PREFETCH_BLOCKS);
        } else {
            self.inner.read_blocks(start_lba, out)?;
            if out.len() <= CACHE_CAPACITY_BLOCKS {
                let mut cache = self.cache.lock().unwrap();
                for (i, blk) in out.iter().enumerate() {
                    cache.insert(start_lba + i as u32, blk);
                }
            }
            if is_sequential {
                self.schedule_prefetch(end_lba, PREFETCH_BLOCKS);
            }
        }

        Ok(())
    }

    fn write_blocks(
        &self,
        start_lba: u32,
        data: &[AlignedBlock],
        sync_flush: bool,
    ) -> Result<(), ClientError> {
        self.inner.write_blocks(start_lba, data, sync_flush)?;
        if !data.is_empty() {
            let mut cache = self.cache.lock().unwrap();
            for (i, blk) in data.iter().enumerate() {
                cache.insert(start_lba + i as u32, blk);
            }
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), ClientError> {
        self.inner.flush()
    }

    fn stats(&self) -> ClientStats {
        let mut s = self.inner.stats();
        s.cache_hits = self.cache_hits.load(Ordering::Relaxed);
        s.cache_misses = self.cache_misses.load(Ordering::Relaxed);
        s.prefetch_blocks = self.prefetch_blocks.load(Ordering::Relaxed);
        s
    }
}
