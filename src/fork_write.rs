// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The classic HFS fork writer core: new forks, and freeing them again.
//!
//! This is the part of writing a file that does not depend on the catalog:
//! take blocks from the allocator, stream the data into them, and describe
//! the runs the way classic HFS does, with three extents in the file record
//! and further extents in records of the extents overflow B-tree. The
//! writable mount (unit C3) builds the catalog records, the commit and the
//! volume header around it.
//!
//! Nothing here reaches the disk but the data blocks: the allocator's bitmap
//! pieces and the extents tree's nodes stay in memory (`dirty_pieces`,
//! `dirty_nodes`) until the caller commits them in the order of the design
//! (data, bitmap, nodes, volume header). A failed or cancelled write leaves
//! the allocator and the extents tree exactly as they were; the data blocks
//! it already wrote are free blocks and hold garbage.

use std::cmp::Ordering;
use std::io::Read;
use std::ops::ControlFlow;

use atlas_fs_core::error::{CorruptKind, Corruption, Error, IoContext, Location, Result};
use atlas_fs_core::io::block::BlockTarget;
use atlas_hfsplus::alloc::{Allocator, Run};
use atlas_hfsplus::btree_write::{TreeWriter, no_growth};
use atlas_hfsplus::extents::{ForkMap, ForkType, Geometry};

use crate::extents::{
    EXTENT_RECORD_LEN, EXTENTS_PER_RECORD, ExtentKey, HfsExtent, HfsExtentRecord,
    write_extent_record,
};

/// Most runs one fork may use (design §3.1). More is "too fragmented".
pub const MAX_RUNS: usize = 512;

/// The growth hook of [`write_new_fork`]: asked for `min_bytes` more room in
/// the extents overflow tree file, with the allocator it must take the blocks
/// from (the fork writer holds the allocator, so it hands it on). Returns the
/// tree file's new length in bytes.
pub type GrowWith<'a> = &'a mut dyn FnMut(&mut Allocator, u64) -> Result<u64>;

/// The growth hook for a tree that cannot grow: always `NoSpace`.
pub fn no_growth_with(_alloc: &mut Allocator, min_bytes: u64) -> Result<u64> {
    no_growth(min_bytes)
}

/// Bytes streamed to the target per write.
pub const PIECE: usize = 1 << 20;

/// A fork written by [`write_new_fork`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewFork {
    /// The first three extents, for the file record (`drFilExtents`).
    pub first: HfsExtentRecord,
    /// Bytes of data (`filLgLen`).
    pub logical_size: u64,
    /// Bytes of blocks held (`filPyLen`).
    pub physical_size: u64,
    /// Every run, in fork order. Runs past the third are also in the
    /// extents tree writer, three to a record.
    pub runs: Vec<Run>,
}

/// Orders extents overflow keys (the bytes after the length byte): file id,
/// then fork type, then start block, as the reader seeks.
pub fn compare_extent_keys(a: &[u8], b: &[u8]) -> Result<Ordering> {
    let parse = |key: &[u8]| {
        ExtentKey::parse(key).ok_or_else(|| {
            Error::Corrupt(Corruption::new(
                "extents overflow B-tree",
                Location::Unspecified,
                CorruptKind::Truncated {
                    needed: 7,
                    available: u64::try_from(key.len()).unwrap_or(u64::MAX),
                },
            ))
        })
    };
    Ok(parse(a)?.order().cmp(&parse(b)?.order()))
}

/// The runs of a fork map as allocator runs, in fork order.
pub fn runs_of(map: &ForkMap) -> Vec<Run> {
    map.runs()
        .map(|(_, extent)| Run {
            start: extent.start_block,
            count: extent.block_count,
        })
        .collect()
}

fn fork_type_byte(t: ForkType) -> u8 {
    match t {
        ForkType::Data => 0x00,
        ForkType::Resource => 0xFF,
    }
}

fn too_big() -> Error {
    Error::unsupported("allocation block number does not fit an HFS extent")
}

/// A run as an on-disk extent: both fields are 16 bits.
pub(crate) fn extent_of(run: Run) -> Result<HfsExtent> {
    Ok(HfsExtent {
        start_block: u16::try_from(run.start).map_err(|_| too_big())?,
        block_count: u16::try_from(run.count).map_err(|_| too_big())?,
    })
}

/// The overflow record for `extents` (up to three), keyed by `first_block`,
/// the fork-relative block it starts at: the key bytes after the length byte
/// and the 12 data bytes.
pub(crate) fn overflow_record(
    file_id: u32,
    fork_type: ForkType,
    first_block: u32,
    extents: &[HfsExtent],
) -> Result<([u8; 7], [u8; EXTENT_RECORD_LEN])> {
    let key = ExtentKey {
        fork_type: fork_type_byte(fork_type),
        file_id,
        start_block: u16::try_from(first_block).map_err(|_| too_big())?,
    }
    .encode();
    let mut record = [HfsExtent::default(); EXTENTS_PER_RECORD];
    for (slot, extent) in record.iter_mut().zip(extents) {
        *slot = *extent;
    }
    let mut data = [0u8; EXTENT_RECORD_LEN];
    write_extent_record(&record, &mut data).ok_or_else(too_big)?;
    let mut key_bytes = [0u8; 7];
    key_bytes.copy_from_slice(key.get(1..).ok_or_else(too_big)?);
    Ok((key_bytes, data))
}

/// Writes a new fork of `len` bytes read from `data`.
///
/// All `ceil(len / block size)` blocks are taken from `alloc` first (at most
/// [`MAX_RUNS`] runs), so a full or too fragmented volume fails before
/// anything is written. The overflow records for runs past the third go into
/// `extents` (the extents overflow tree) next, so a full tree fails before
/// any data is written either; `grow` is its growth hook. The data is then
/// streamed to the runs in pieces of [`PIECE`] bytes, the tail of the last
/// block zero-filled, and `progress` gets the bytes done after each piece;
/// `Break` cancels.
///
/// `target` is addressed like the allocation blocks: block `b` at byte
/// `b * block_size`. On any error, including `Cancelled` and a `data` that
/// ends before `len` bytes, the allocator and the extents tree writer are
/// rolled back to the state they had on entry.
#[allow(clippy::too_many_arguments)]
pub fn write_new_fork<C>(
    target: &dyn BlockTarget,
    geometry: Geometry,
    alloc: &mut Allocator,
    extents: &mut TreeWriter<C>,
    file_id: u32,
    fork_type: ForkType,
    data: &mut dyn Read,
    len: u64,
    progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    grow: GrowWith<'_>,
) -> Result<NewFork>
where
    C: Fn(&[u8], &[u8]) -> Result<Ordering>,
{
    write_new_fork_in(
        target, geometry, alloc, extents, file_id, fork_type, data, len, progress, grow, PIECE,
    )
}

/// [`write_new_fork`] with the piece size given: the bytes streamed to the
/// target per write, rounded up to whole blocks. Tests and the fuzz target
/// use small ones to cancel half-way.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn write_new_fork_in<C>(
    target: &dyn BlockTarget,
    geometry: Geometry,
    alloc: &mut Allocator,
    extents: &mut TreeWriter<C>,
    file_id: u32,
    fork_type: ForkType,
    data: &mut dyn Read,
    len: u64,
    progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    grow: GrowWith<'_>,
    piece: usize,
) -> Result<NewFork>
where
    C: Fn(&[u8], &[u8]) -> Result<Ordering>,
{
    let cp_alloc = alloc.checkpoint();
    let cp_tree = extents.checkpoint();
    let result = write_inner(
        target, geometry, alloc, extents, file_id, fork_type, data, len, progress, grow, piece,
    );
    if result.is_err() {
        alloc.rollback(cp_alloc);
        extents.rollback(cp_tree);
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn write_inner<C>(
    target: &dyn BlockTarget,
    geometry: Geometry,
    alloc: &mut Allocator,
    extents: &mut TreeWriter<C>,
    file_id: u32,
    fork_type: ForkType,
    data: &mut dyn Read,
    len: u64,
    progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    grow: GrowWith<'_>,
    piece: usize,
) -> Result<NewFork>
where
    C: Fn(&[u8], &[u8]) -> Result<Ordering>,
{
    let bs = u64::from(geometry.block_size);
    if bs == 0 {
        return Err(Error::unsupported("allocation block size is zero"));
    }
    let blocks = len.div_ceil(bs);
    let blocks = u32::try_from(blocks).map_err(|_| Error::NoSpace {
        needed: blocks,
        free: u64::from(alloc.free_blocks()),
        what: "volume full",
    })?;
    let runs = alloc.allocate(blocks, MAX_RUNS)?;
    let on_disk: Vec<HfsExtent> = runs
        .iter()
        .map(|&r| extent_of(r))
        .collect::<Result<Vec<_>>>()?;

    // The first record is the file record's; the rest go to the tree.
    let mut first = [HfsExtent::default(); EXTENTS_PER_RECORD];
    let mut mapped: u32 = 0;
    for (i, chunk) in on_disk.chunks(EXTENTS_PER_RECORD).enumerate() {
        if i == 0 {
            for (slot, extent) in first.iter_mut().zip(chunk) {
                *slot = *extent;
            }
        } else {
            let (key, record) = overflow_record(file_id, fork_type, mapped, chunk)?;
            extents.insert(&key, &record, &mut |min| grow(&mut *alloc, min))?;
        }
        for extent in chunk {
            mapped = mapped.saturating_add(u32::from(extent.block_count));
        }
    }

    // The data, a run at a time, in pieces of whole blocks.
    let block = usize::try_from(bs).map_err(|_| too_big())?;
    let piece = piece.max(block).checked_div(block).unwrap_or(1).max(1);
    let piece = piece.checked_mul(block).ok_or_else(too_big)?;
    let mut buf = vec![0u8; piece];
    let mut remaining = len;
    let mut done: u64 = 0;
    for run in &runs {
        let mut at = u64::from(run.start).checked_mul(bs).ok_or_else(too_big)?;
        let mut left = u64::from(run.count).checked_mul(bs).ok_or_else(too_big)?;
        // Bounded: every turn writes at least one block of the run.
        while left > 0 {
            let n = usize::try_from(left).unwrap_or(usize::MAX).min(piece);
            let want = usize::try_from(remaining).unwrap_or(usize::MAX).min(n);
            let (head, tail) = buf
                .get_mut(..n)
                .and_then(|b| b.split_at_mut_checked(want))
                .ok_or_else(too_big)?;
            data.read_exact(head).map_err(|e| {
                Error::io(
                    IoContext::Read {
                        offset: done,
                        len: u64::try_from(want).unwrap_or(u64::MAX),
                    },
                    e,
                )
            })?;
            tail.fill(0);
            let out = buf.get(..n).ok_or_else(too_big)?;
            target.write_at(at, out)?;
            let n64 = u64::try_from(n).unwrap_or(u64::MAX);
            let want64 = u64::try_from(want).unwrap_or(u64::MAX);
            at = at.saturating_add(n64);
            left = left.saturating_sub(n64);
            remaining = remaining.saturating_sub(want64);
            done = done.saturating_add(want64);
            if progress(done).is_break() {
                return Err(Error::Cancelled);
            }
        }
    }
    Ok(NewFork {
        first,
        logical_size: len,
        physical_size: u64::from(blocks).saturating_mul(bs),
        runs,
    })
}

/// Frees a fork: removes its overflow records from `extents` and returns
/// every run to `alloc`. `runs` is the whole fork in fork order (from
/// [`NewFork::runs`], or [`runs_of`] a fork map). Atomic: on an error (a
/// record that is missing, a run that is already free) nothing has changed.
pub fn free_fork<C>(
    alloc: &mut Allocator,
    extents: &mut TreeWriter<C>,
    file_id: u32,
    fork_type: ForkType,
    runs: &[Run],
) -> Result<()>
where
    C: Fn(&[u8], &[u8]) -> Result<Ordering>,
{
    let cp_alloc = alloc.checkpoint();
    let cp_tree = extents.checkpoint();
    let result = free_inner(alloc, extents, file_id, fork_type, runs);
    if result.is_err() {
        alloc.rollback(cp_alloc);
        extents.rollback(cp_tree);
    }
    result
}

fn free_inner<C>(
    alloc: &mut Allocator,
    extents: &mut TreeWriter<C>,
    file_id: u32,
    fork_type: ForkType,
    runs: &[Run],
) -> Result<()>
where
    C: Fn(&[u8], &[u8]) -> Result<Ordering>,
{
    remove_overflow(extents, file_id, fork_type, runs)?;
    alloc.free(runs)
}

/// Removes the overflow records of a fork from `extents` without freeing any
/// block: the records past the third run of `runs` (the whole fork in fork
/// order), three runs to a record, as [`write_new_fork`] wrote them. The caller
/// rolls the tree back on an error (a record that is missing).
pub fn remove_overflow<C>(
    extents: &mut TreeWriter<C>,
    file_id: u32,
    fork_type: ForkType,
    runs: &[Run],
) -> Result<()>
where
    C: Fn(&[u8], &[u8]) -> Result<Ordering>,
{
    let on_disk: Vec<HfsExtent> = runs
        .iter()
        .map(|&r| extent_of(r))
        .collect::<Result<Vec<_>>>()?;
    let mut mapped: u32 = 0;
    for (i, chunk) in on_disk.chunks(EXTENTS_PER_RECORD).enumerate() {
        if i > 0 {
            let (key, _) = overflow_record(file_id, fork_type, mapped, chunk)?;
            extents.delete(&key)?;
        }
        for extent in chunk {
            mapped = mapped.saturating_add(u32::from(extent.block_count));
        }
    }
    Ok(())
}

/// The blocks of a fork as the volume holds them: every run in fork order and
/// the keys of the overflow records they came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkRuns {
    /// Every run, in fork order.
    pub runs: Vec<Run>,
    /// The overflow records read, as extents tree key bytes (after the
    /// length byte), in the order read.
    pub overflow_keys: Vec<[u8; 7]>,
}

fn bad_fork(file_id: u32, what: &'static str) -> Error {
    Error::Corrupt(Corruption::new(
        "extents overflow B-tree",
        Location::Object(u64::from(file_id)),
        CorruptKind::Other(what),
    ))
}

/// Reads the runs of one fork of file `file_id` from its file record's first
/// three extents (`first`) and the overflow records of `extents`, the writer's
/// own view of the tree (so a change made earlier in the same operation is
/// seen). `physical` is the fork's physical size in bytes.
///
/// The runs must add up to exactly `physical / block_size` blocks: a size that
/// is not a whole number of blocks, a record that is missing, one that adds
/// nothing, or a fork with more blocks than its size says is `Corrupt`. The
/// loop is bounded by the largest number of records a fork can have.
pub fn read_fork_runs<C>(
    extents: &mut TreeWriter<C>,
    block_size: u32,
    file_id: u32,
    fork_type: ForkType,
    first: &HfsExtentRecord,
    physical: u32,
) -> Result<ForkRuns>
where
    C: Fn(&[u8], &[u8]) -> Result<Ordering>,
{
    let bs = u64::from(block_size);
    let physical = u64::from(physical);
    let (total, rest) = match (physical.checked_div(bs), physical.checked_rem(bs)) {
        (Some(total), Some(rest)) => (total, rest),
        _ => return Err(bad_fork(file_id, "the block size is zero")),
    };
    if rest != 0 {
        return Err(bad_fork(
            file_id,
            "fork size is not a whole number of blocks",
        ));
    }
    let mut runs: Vec<Run> = Vec::new();
    let mut mapped: u64 = 0;
    for extent in first {
        if extent.block_count == 0 {
            break;
        }
        runs.push(Run {
            start: u32::from(extent.start_block),
            count: u32::from(extent.block_count),
        });
        mapped = mapped.saturating_add(u64::from(extent.block_count));
    }
    let mut overflow_keys = Vec::new();
    let mut guard: u32 = 0;
    while mapped < total {
        guard = guard.saturating_add(1);
        if guard > crate::extents::MAX_EXTENT_RECORDS {
            return Err(bad_fork(file_id, "fork has too many overflow records"));
        }
        let at = u32::try_from(mapped).map_err(|_| bad_fork(file_id, "fork is too long"))?;
        let (key, _) = overflow_record(file_id, fork_type, at, &[])?;
        let data = extents
            .get(&key)?
            .ok_or_else(|| bad_fork(file_id, "an overflow extent record is missing"))?;
        let record = crate::extents::parse_extent_record(&data)
            .ok_or_else(|| bad_fork(file_id, "an overflow extent record is too short"))?;
        let before = mapped;
        for extent in &record {
            if extent.block_count == 0 {
                break;
            }
            runs.push(Run {
                start: u32::from(extent.start_block),
                count: u32::from(extent.block_count),
            });
            mapped = mapped.saturating_add(u64::from(extent.block_count));
        }
        if mapped == before {
            return Err(bad_fork(file_id, "an overflow extent record is empty"));
        }
        overflow_keys.push(key);
    }
    if mapped != total {
        return Err(bad_fork(
            file_id,
            "the fork's extents do not add up to its size",
        ));
    }
    Ok(ForkRuns {
        runs,
        overflow_keys,
    })
}

/// Deletes the overflow records named by `keys` (from [`read_fork_runs`]).
pub fn remove_overflow_keys<C>(extents: &mut TreeWriter<C>, keys: &[[u8; 7]]) -> Result<()>
where
    C: Fn(&[u8], &[u8]) -> Result<Ordering>,
{
    for key in keys {
        extents.delete(key)?;
    }
    Ok(())
}

/// A volume held in memory, wired up enough to exercise the fork writer: the
/// block area, the bitmap through an allocator, and writers over the
/// extents and catalog trees. The writable mount of C3 replaces this; the
/// tests and the fuzz target build on it.
#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
#[allow(missing_docs)]
pub mod testing {
    use std::sync::Arc;

    use atlas_fs_core::error::Result;
    use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemTarget, Slice, WritableSlice};
    use atlas_hfsplus::alloc::{Allocator, Run};
    use atlas_hfsplus::btree::BTree;
    use atlas_hfsplus::btree_write::{TreeWriter, write_dirty_nodes};
    use atlas_hfsplus::extents::{ForkMap, ForkSource, ForkType, Geometry};

    use super::{Cmp, compare_extent_keys, runs_of};
    use crate::catalog::CatalogKey;
    use crate::extents::{CATALOG_FILE_ID, EXTENTS_FILE_ID, fork_map};
    use crate::mdb::{Mdb, read_mdb};
    use crate::order::compare_catalog_keys;

    /// Orders raw catalog keys (the bytes after the length byte).
    pub fn compare_raw_catalog_keys(a: &[u8], b: &[u8]) -> Result<std::cmp::Ordering> {
        fn parse(key: &[u8]) -> Result<CatalogKey<'_>> {
            CatalogKey::parse(key).ok_or_else(|| {
                atlas_fs_core::error::Error::unsupported("catalog key does not parse")
            })
        }
        let (a, b) = (parse(a)?, parse(b)?);
        Ok(compare_catalog_keys(
            a.parent_id,
            a.name,
            b.parent_id,
            b.name,
        ))
    }

    pub struct MemVolume {
        pub target: Arc<MemTarget>,
        pub area: WritableSlice,
        pub mdb: Mdb,
        pub geometry: Geometry,
        pub alloc: Allocator,
        pub extents: TreeWriter<Cmp>,
        pub extents_map: ForkMap,
        pub catalog: TreeWriter<Cmp>,
        pub catalog_map: ForkMap,
    }

    impl MemVolume {
        /// Opens the volume in `image`. The allocator's free count is
        /// counted from the bitmap, not taken from the master directory block.
        pub fn open(image: Vec<u8>) -> Result<Self> {
            let target = Arc::new(MemTarget::new(image));
            let mdb = read_mdb(&*target)?.mdb;
            let geometry = mdb.geometry();
            let len = u64::from(geometry.total_blocks) * u64::from(geometry.block_size);
            let as_target: Arc<dyn BlockTarget> = target.clone();
            let area = WritableSlice::new(as_target, mdb.alloc_start(), len)?;
            let area_source: Arc<dyn BlockSource> = Arc::new(area.clone());

            let extents_map = fork_map(
                geometry,
                EXTENTS_FILE_ID,
                ForkType::Data,
                u64::from(mdb.xt_file_size),
                &mdb.xt_extents,
                None,
            )?;
            let extents_tree = BTree::open(
                Arc::new(ForkSource::new(
                    area_source.clone(),
                    Arc::new(extents_map.clone()),
                )),
                "extents overflow B-tree",
            )?;
            let catalog_map = fork_map(
                geometry,
                CATALOG_FILE_ID,
                ForkType::Data,
                u64::from(mdb.ct_file_size),
                &mdb.ct_extents,
                Some(&extents_tree),
            )?;
            let catalog_tree = BTree::open(
                Arc::new(ForkSource::new(area_source, Arc::new(catalog_map.clone()))),
                "catalog B-tree",
            )?;

            let as_source: Arc<dyn BlockSource> = target.clone();
            let bitmap: Arc<dyn BlockSource> = Arc::new(Slice::new(
                as_source,
                mdb.bitmap_offset(),
                mdb.bitmap_len(),
            )?);
            let free = count_free(&*bitmap, geometry.total_blocks)?;
            let mut reserved: Vec<Run> = runs_of(&extents_map);
            reserved.extend(runs_of(&catalog_map));
            let alloc = Allocator::new(
                bitmap,
                geometry.total_blocks,
                free,
                u32::from(mdb.alloc_ptr),
                reserved,
            )?;
            let extents = TreeWriter::open(&extents_tree, compare_extent_keys as Cmp)?;
            let catalog = TreeWriter::open(&catalog_tree, compare_raw_catalog_keys as Cmp)?;
            Ok(Self {
                target,
                area,
                mdb,
                geometry,
                alloc,
                extents,
                extents_map,
                catalog,
                catalog_map,
            })
        }

        /// Writes the dirty bitmap pieces, then the extents nodes, then the
        /// catalog nodes, with a flush after each step, and marks them clean.
        /// (The master directory block is the mount's business.)
        pub fn commit(&mut self) -> Result<()> {
            let base = self.mdb.bitmap_offset();
            for (offset, bytes) in self.alloc.dirty_pieces() {
                self.target.write_at(base + offset, bytes)?;
            }
            self.target.flush()?;
            write_dirty_nodes(&self.area, &self.extents_map, &self.extents.dirty_nodes())?;
            write_dirty_nodes(&self.area, &self.catalog_map, &self.catalog.dirty_nodes())?;
            self.target.flush()?;
            self.alloc.mark_clean();
            self.extents.mark_clean();
            self.catalog.mark_clean();
            Ok(())
        }

        fn area_source(&self) -> Arc<dyn BlockSource> {
            Arc::new(self.area.clone())
        }

        /// The extents tree as it is on disk.
        pub fn extents_reader(&self) -> Result<BTree> {
            BTree::open(
                Arc::new(ForkSource::new(
                    self.area_source(),
                    Arc::new(self.extents_map.clone()),
                )),
                "extents overflow B-tree",
            )
        }

        /// The catalog tree as it is on disk.
        pub fn catalog_reader(&self) -> Result<BTree> {
            BTree::open(
                Arc::new(ForkSource::new(
                    self.area_source(),
                    Arc::new(self.catalog_map.clone()),
                )),
                "catalog B-tree",
            )
        }

        /// Free blocks counted in the bitmap on disk.
        pub fn free_on_disk(&self) -> Result<u32> {
            let as_source: Arc<dyn BlockSource> = self.target.clone();
            let bitmap = Slice::new(as_source, self.mdb.bitmap_offset(), self.mdb.bitmap_len())?;
            count_free(&bitmap, self.geometry.total_blocks)
        }

        /// The content of a fork as the disk describes it: mapped through
        /// the committed extents tree and read from the block area.
        pub fn read_fork(
            &self,
            file_id: u32,
            fork_type: ForkType,
            first: &crate::extents::HfsExtentRecord,
            len: u64,
        ) -> Result<Vec<u8>> {
            let reader = self.extents_reader()?;
            let map = fork_map(self.geometry, file_id, fork_type, len, first, Some(&reader))?;
            let source = ForkSource::new(self.area_source(), Arc::new(map));
            let mut out = vec![0u8; usize::try_from(len).unwrap_or(0)];
            source.read_at(0, &mut out)?;
            Ok(out)
        }
    }

    /// Blocks whose bit is clear in `bitmap`, of the first `total`.
    pub fn count_free(bitmap: &dyn BlockSource, total: u32) -> Result<u32> {
        let mut bytes = vec![0u8; usize::try_from(total.div_ceil(8)).unwrap_or(0)];
        bitmap.read_at(0, &mut bytes)?;
        let mut free = 0u32;
        for block in 0..total {
            let byte = bytes.get(usize::try_from(block >> 3).unwrap_or(usize::MAX));
            if byte.is_some_and(|b| b & (0x80 >> (block & 7)) == 0) {
                free += 1;
            }
        }
        Ok(free)
    }
}

/// The comparator type the test volume's tree writers use.
#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
pub type Cmp = fn(&[u8], &[u8]) -> Result<Ordering>;

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use crate::test_volume::{FileSpec, VolumeBuilder, fork_bytes};
    use atlas_hfsplus::btree_write::verify_tree;

    const BS: u32 = 2048;
    /// File id the tests give their new forks.
    const NEW_ID: u32 = 200;

    /// A volume with a 40-block filler file; the tests free its blocks and
    /// leave the pattern they want.
    fn base(block_size: u32) -> (Vec<u8>, Vec<u32>) {
        let mut b = VolumeBuilder::new("T");
        b.block_size(block_size);
        b.file(2, "Filler", 100, FileSpec::new(u64::from(block_size) * 40));
        let built = b.finish();
        let entry = built.manifest.by_id(100).unwrap();
        let blocks: Vec<u32> = entry
            .data_extents
            .iter()
            .flat_map(|&(start, count)| start..start + count)
            .collect();
        (built.image, blocks)
    }

    /// Sets the bitmap bit of every block of `blocks` to `used(i)`.
    fn set_bits(image: &mut [u8], bitmap_at: usize, blocks: &[u32], used: impl Fn(usize) -> bool) {
        for (i, &block) in blocks.iter().enumerate() {
            let at = bitmap_at + block as usize / 8;
            let bit = 0x80u8 >> (block % 8);
            if used(i) {
                image[at] |= bit;
            } else {
                image[at] &= !bit;
            }
        }
    }

    fn bitmap_at() -> usize {
        // The test volume's bitmap starts at sector 3.
        3 * 512
    }

    /// A volume whose filler blocks are free in the pattern `used`.
    fn volume(block_size: u32, used: impl Fn(usize) -> bool) -> (MemVolume, Vec<u32>) {
        let (mut image, blocks) = base(block_size);
        set_bits(&mut image, bitmap_at(), &blocks, used);
        (MemVolume::open(image).unwrap(), blocks)
    }

    fn payload(len: usize) -> Vec<u8> {
        fork_bytes(NEW_ID, false, len as u64)
    }

    fn write(v: &mut MemVolume, bytes: &[u8]) -> Result<NewFork> {
        write_new_fork(
            &v.area,
            v.geometry,
            &mut v.alloc,
            &mut v.extents,
            NEW_ID,
            ForkType::Data,
            &mut &bytes[..],
            bytes.len() as u64,
            &mut |_| ControlFlow::Continue(()),
            &mut no_growth_with,
        )
    }

    #[test]
    fn five_runs_make_one_overflow_record() {
        // Every other filler block free: 20 one-block holes.
        let (mut v, _) = volume(BS, |i| i % 2 == 0);
        v.commit().unwrap();
        let free_before = v.alloc.free_blocks();
        assert_eq!(free_before, 22, "20 holes and the 2 spare blocks");
        // 6 blocks: the 2 contiguous spare blocks and four one-block holes.
        let bytes = payload(6 * BS as usize - 100);
        let fork = write(&mut v, &bytes).unwrap();
        assert_eq!(fork.runs.len(), 5, "{:?}", fork.runs);
        assert_eq!(fork.logical_size, bytes.len() as u64);
        assert_eq!(fork.physical_size, 6 * u64::from(BS));
        assert_eq!(v.alloc.free_blocks(), free_before - 6);
        // Runs 4 and 5 are in the tree, keyed by the 3 blocks before them.
        let mut keys = Vec::new();
        v.extents
            .scan(&mut |k, d| {
                keys.push((k.to_vec(), d.to_vec()));
                ControlFlow::Continue(())
            })
            .unwrap();
        let ours: Vec<_> = keys
            .iter()
            .filter(|(k, _)| ExtentKey::parse(k).unwrap().file_id == NEW_ID)
            .collect();
        assert_eq!(ours.len(), 1);
        let key = ExtentKey::parse(&ours[0].0).unwrap();
        let start = (key.fork_type, key.start_block);
        let want_start = fork.runs.iter().take(3).map(|r| r.count).sum::<u32>() as u16;
        assert_eq!(start, (0, want_start));

        v.commit().unwrap();
        verify_tree(&v.extents_reader().unwrap(), compare_extent_keys).unwrap();
        assert_eq!(v.free_on_disk().unwrap(), free_before - 6);
        let back = v
            .read_fork(NEW_ID, ForkType::Data, &fork.first, fork.logical_size)
            .unwrap();
        assert_eq!(back, bytes);

        // Freeing removes the record and gives the blocks back.
        free_fork(
            &mut v.alloc,
            &mut v.extents,
            NEW_ID,
            ForkType::Data,
            &fork.runs,
        )
        .unwrap();
        assert_eq!(v.alloc.free_blocks(), free_before);
        v.commit().unwrap();
        verify_tree(&v.extents_reader().unwrap(), compare_extent_keys).unwrap();
        assert_eq!(v.free_on_disk().unwrap(), free_before);
        let mut left = 0;
        v.extents
            .scan(&mut |k, _| {
                left += u32::from(ExtentKey::parse(k).unwrap().file_id == NEW_ID);
                ControlFlow::Continue(())
            })
            .unwrap();
        assert_eq!(left, 0);
        // Freeing twice is refused, changing nothing.
        let err = free_fork(
            &mut v.alloc,
            &mut v.extents,
            NEW_ID,
            ForkType::Data,
            &fork.runs,
        );
        assert!(err.is_err());
        assert!(v.alloc.dirty_pieces().is_empty());
        assert!(v.extents.dirty_nodes().is_empty());
    }

    #[test]
    fn a_contiguous_fork_and_a_long_one_with_many_records() {
        // Everything free: one run, no overflow record.
        let (mut v, _) = volume(BS, |_| false);
        let bytes = payload(3 * BS as usize);
        let fork = write(&mut v, &bytes).unwrap();
        assert_eq!(fork.runs.len(), 1);
        assert!(v.extents.dirty_nodes().is_empty());
        v.commit().unwrap();
        assert_eq!(
            v.read_fork(NEW_ID, ForkType::Data, &fork.first, fork.logical_size)
                .unwrap(),
            bytes
        );
        // Empty forks take nothing.
        let empty = write(&mut v, &[]).unwrap();
        assert!(empty.runs.is_empty());
        assert_eq!((empty.logical_size, empty.physical_size), (0, 0));
        assert_eq!(empty.first, [HfsExtent::default(); 3]);
    }

    /// Everything in the image that is not a data block of `blocks`.
    fn assert_same_outside(
        before: &[u8],
        after: &[u8],
        alloc_start: usize,
        bs: usize,
        free: &[u32],
    ) {
        assert_eq!(before.len(), after.len());
        let mut changed = 0;
        for (at, (a, b)) in before.iter().zip(after).enumerate() {
            if a == b {
                continue;
            }
            changed += 1;
            let in_free_block = at
                .checked_sub(alloc_start)
                .map(|o| (o / bs) as u32)
                .is_some_and(|block| free.contains(&block));
            assert!(in_free_block, "byte {at} changed outside the free blocks");
        }
        assert!(changed > 0, "nothing was written before the cancel");
    }

    #[test]
    fn cancel_halfway_leaves_only_data_blocks_changed() {
        for fragmented in [false, true] {
            let (mut v, _) = volume(BS, |i| fragmented && i % 2 == 1);
            v.commit().unwrap();
            let before = v.target.snapshot();
            let (free_blocks, hint) = (v.alloc.free_blocks(), v.alloc.hint());
            let bytes = payload(6 * BS as usize);
            let mut calls = 0;
            let result = write_new_fork_in(
                &v.area,
                v.geometry,
                &mut v.alloc,
                &mut v.extents,
                NEW_ID,
                ForkType::Data,
                &mut &bytes[..],
                bytes.len() as u64,
                &mut |_| {
                    calls += 1;
                    if calls == 3 {
                        ControlFlow::Break(())
                    } else {
                        ControlFlow::Continue(())
                    }
                },
                &mut no_growth_with,
                BS as usize,
            );
            assert!(matches!(result, Err(Error::Cancelled)), "{result:?}");
            assert_eq!(calls, 3);
            assert_eq!((v.alloc.free_blocks(), v.alloc.hint()), (free_blocks, hint));
            assert!(v.alloc.dirty_pieces().is_empty());
            assert!(v.extents.dirty_nodes().is_empty());
            let after = v.target.snapshot();
            // The only allocated-to-be blocks are free ones in the bitmap.
            let truly_free: Vec<u32> = (0..v.geometry.total_blocks)
                .filter(|&b| !is_used(&before, v.mdb.bitmap_offset() as usize, b))
                .collect();
            assert_same_outside(
                &before,
                &after,
                v.mdb.alloc_start() as usize,
                BS as usize,
                &truly_free,
            );
            // The state is as it was: the same write now succeeds.
            let again = write(&mut v, &bytes).unwrap();
            assert_eq!(again.logical_size, bytes.len() as u64);
        }
    }

    fn is_used(image: &[u8], bitmap_at: usize, block: u32) -> bool {
        image[bitmap_at + block as usize / 8] & (0x80 >> (block % 8)) != 0
    }

    #[test]
    fn failures_before_any_data_leave_the_image_untouched() {
        // Volume full: only the 2 spare blocks are free.
        let (mut v, _) = volume(BS, |_| true);
        let before = v.target.snapshot();
        let result = write(&mut v, &payload(3 * BS as usize));
        assert!(matches!(
            result,
            Err(Error::NoSpace {
                what: "volume full",
                ..
            })
        ));
        assert_eq!(v.target.snapshot(), before);

        // Too many runs: one-block holes, more than the cap, 600 wanted.
        let (mut image, blocks) = {
            let mut b = VolumeBuilder::new("T");
            b.block_size(512);
            b.file(2, "Filler", 100, FileSpec::new(512 * 1400));
            let built = b.finish();
            let e = built.manifest.by_id(100).unwrap().clone();
            let blocks: Vec<u32> = e.data_extents.iter().flat_map(|&(s, c)| s..s + c).collect();
            (built.image, blocks)
        };
        set_bits(&mut image, bitmap_at(), &blocks, |i| i % 2 == 1);
        let mut v = MemVolume::open(image).unwrap();
        let before = v.target.snapshot();
        let result = write(&mut v, &payload(600 * 512));
        assert!(matches!(
            result,
            Err(Error::NoSpace {
                what: "too fragmented",
                ..
            })
        ));
        assert_eq!(v.target.snapshot(), before);
        assert!(v.alloc.dirty_pieces().is_empty());
    }

    #[test]
    fn a_full_extents_tree_fails_before_any_data_is_written() {
        // 512-byte blocks: the extents file is one node, the header, so the
        // first overflow record has nowhere to go.
        let (mut image, blocks) = {
            let mut b = VolumeBuilder::new("T");
            b.block_size(512).catalog_fragments(1);
            b.file(2, "Filler", 100, FileSpec::new(512 * 40));
            let built = b.finish();
            let e = built.manifest.by_id(100).unwrap().clone();
            let blocks: Vec<u32> = e.data_extents.iter().flat_map(|&(s, c)| s..s + c).collect();
            (built.image, blocks)
        };
        set_bits(&mut image, bitmap_at(), &blocks, |i| i % 2 == 1);
        let mut v = MemVolume::open(image).unwrap();
        let before = v.target.snapshot();
        let free = v.alloc.free_blocks();
        let result = write(&mut v, &payload(6 * 512));
        assert!(matches!(
            result,
            Err(Error::NoSpace {
                what: "catalog full",
                ..
            })
        ));
        assert_eq!(v.target.snapshot(), before);
        assert_eq!(v.alloc.free_blocks(), free);
        assert!(v.alloc.dirty_pieces().is_empty());
        assert!(v.extents.dirty_nodes().is_empty());
    }

    #[test]
    fn short_input_and_a_corrupt_tree_roll_back() {
        let (mut v, _) = volume(BS, |i| i % 2 == 0);
        let free = v.alloc.free_blocks();
        // The reader ends before `len` bytes.
        let bytes = payload(4 * BS as usize);
        let result = write_new_fork(
            &v.area,
            v.geometry,
            &mut v.alloc,
            &mut v.extents,
            NEW_ID,
            ForkType::Data,
            &mut &bytes[..BS as usize],
            bytes.len() as u64,
            &mut |_| ControlFlow::Continue(()),
            &mut no_growth_with,
        );
        assert!(matches!(result, Err(Error::Io { .. })), "{result:?}");
        assert_eq!(v.alloc.free_blocks(), free);
        assert!(v.alloc.dirty_pieces().is_empty());

        // A damaged node in the extents tree, reached by the insert: a first
        // fork puts a record in node 1, then node 1 is damaged.
        let (image, blocks) = base(BS);
        let mut image = image;
        set_bits(&mut image, bitmap_at(), &blocks, |i| i % 2 == 0);
        let mut v = MemVolume::open(image).unwrap();
        write(&mut v, &payload(6 * BS as usize)).unwrap();
        v.commit().unwrap();
        let first = v.mdb.xt_extents[0].start_block as usize;
        let node1 = v.mdb.alloc_start() as usize + first * BS as usize + 512;
        let mut bytes = v.target.snapshot();
        assert_eq!(bytes[node1 + 8], 0xFF, "node 1 is a leaf");
        bytes[node1 + 10] = 0xFF;
        bytes[node1 + 11] = 0xFF;
        let mut v = MemVolume::open(bytes).unwrap();
        let free = v.alloc.free_blocks();
        let result = write(&mut v, &payload(6 * BS as usize));
        assert!(matches!(result, Err(Error::Corrupt(_))), "{result:?}");
        assert_eq!(v.alloc.free_blocks(), free);
        assert!(v.alloc.dirty_pieces().is_empty());
        assert!(v.extents.dirty_nodes().is_empty());
    }
}
