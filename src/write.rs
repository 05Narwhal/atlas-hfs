// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The classic HFS volume mounted for writing: [`mount_writable`] and
//! [`HfsWrite`].
//!
//! [`HfsWrite`] owns a reader ([`Hfs`], re-mounted after every committed
//! operation, behind an `RwLock` so a listing never sees half an operation)
//! and the writer state (the volume bitmap through an [`Allocator`], writers
//! over the extents overflow and catalog trees, the master directory block),
//! behind one `Mutex` that serialises operations.
//!
//! # Mounting
//!
//! [`mount_writable`] first does the normal read mount, then refuses with
//! [`Error::ReadOnly`] (and a reason a person can read) when the volume is
//! locked, was not cleanly unmounted, is shorter than its block count says,
//! has no room for the alternate master directory block, wraps an HFS Plus
//! volume, marks a block free that the catalog file, the extents file or the
//! volume's own structures use, or has a B-tree this writer will not edit.
//!
//! # Commit order
//!
//! An operation builds every change in memory, then commits in one step:
//! data blocks (already written to free blocks) -> flush -> when blocks were
//! taken, the bitmap pieces with the taken blocks set and the blocks freed by
//! the operation still set -> flush -> extents tree nodes, then catalog nodes
//! (new nodes before the nodes that point at them) -> flush -> when blocks were
//! freed, the final bitmap pieces -> flush -> master directory block -> flush.
//! A crash at any point leaves leaked blocks at worst, never a freed block a
//! record still points at. The first
//! operation after a mount (or after [`close`](FileSystemWrite::close))
//! clears the "unmounted cleanly" bit (8) and writes that block before
//! anything else. `close` flushes, sets bit 8 and writes the master directory
//! block and its alternate copy. The alternate copy is also written whenever
//! the extents of the catalog or extents file change (tree growth).

#[path = "write_repair.rs"]
mod write_repair;

use std::borrow::Cow;
use std::cmp::Ordering;
use std::io::Read;
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard};

use atlas_fs_core::capability::Capabilities;
use atlas_fs_core::error::{CorruptKind, Corruption, Error, Location, Result};
use atlas_fs_core::fs::{
    AllocationMap, Allowed, DirBatch, DirStream, Extent, FileSystem, FileSystemWrite, HealthFlag,
    Metadata, NewTimes, NodeId, NodeKind, ScanEntry, ScanSummary, Stream, Timestamp, VolumeHealth,
    VolumeIdentity, VolumeInfo, WriteSupport,
};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, Slice, WritableSlice};
use atlas_fs_core::repair::RepairJournal;
use atlas_hfsplus::alloc::{Allocator, Checkpoint, Run};
use atlas_hfsplus::btree_write::{TreeCheckpoint, TreeWriter, write_dirty_nodes};
use atlas_hfsplus::extents::{ExtentDescriptor, ForkMap, ForkSource, ForkType, Geometry};

use crate::catalog::{
    Catalog, CatalogKey, CatalogRecord, FIRST_USER_ID, FileRecord, FolderRecord, MAX_NAME_LEN,
    ROOT_FOLDER_ID, ThreadKind, ThreadRecord, encode_key,
};
use crate::encoding::Encoding;
use crate::extents::{
    CATALOG_FILE_ID, EXTENTS_FILE_ID, EXTENTS_PER_RECORD, HfsExtent, HfsExtentRecord, fork_map,
};
use crate::fork_write::{
    compare_extent_keys, extent_of, overflow_record, read_fork_runs, remove_overflow_keys, runs_of,
    write_new_fork,
};
use crate::mdb::{MDB_OFFSET, Mdb, MdbCopy, SECTOR, alternate_offset, read_mdb};
use crate::order::compare_catalog_keys;
use crate::{Hfs, cnid, mount_judged, mount_with};

/// `drAtrb` bit 7: locked by hardware.
pub const ATTR_HARDWARE_LOCK: u16 = 0x0080;
/// `drAtrb` bit 8: the volume was unmounted cleanly.
pub const ATTR_CLEAN: u16 = 0x0100;
/// `drAtrb` bit 15: locked by software.
pub const ATTR_SOFTWARE_LOCK: u16 = 0x8000;
/// `drEmbedSigWord` of a volume that wraps an HFS Plus volume.
const EMBED_HFS_PLUS: u16 = 0x482B;

/// `filFlags` bit 7: the record is in use (Mac OS sets it on every file).
const FILE_USED: u8 = 0x80;
/// `filFlags` bit 1: the file has a thread record.
pub const FILE_THREAD_EXISTS: u8 = 0x02;

/// Seconds from 1904-01-01 to 1970-01-01.
const HFS_EPOCH_TO_UNIX: i64 = 2_082_844_800;

/// Most runs a growth of the catalog or extents file may use.
const GROWTH_RUNS: usize = 4;
/// Bytes zeroed per write when a tree file grows.
const ZERO_PIECE: usize = 64 * 1024;

/// The comparator type of both tree writers.
type Cmp = fn(&[u8], &[u8]) -> Result<Ordering>;

/// What a writable mount needs from its surroundings.
#[derive(Clone)]
pub struct WriteOptions {
    /// Seconds to add to UTC to get the volume's local time. Classic HFS
    /// stores local time; the crate has no time-zone code, so the caller
    /// says what it is.
    pub utc_offset_secs: i32,
    /// The clock. Tests inject a fixed one.
    pub now: Arc<dyn Fn() -> Timestamp + Send + Sync>,
    /// Keeps the old bytes of a repair, and allows one: with a journal the mount checks the
    /// whole volume, and the first write puts the space map right (see [`atlas_fs_core::repair`]).
    pub repair: Option<Arc<dyn RepairJournal>>,
}

impl WriteOptions {
    /// UTC offset `utc_offset_secs`, the system clock.
    pub fn new(utc_offset_secs: i32) -> Self {
        Self {
            utc_offset_secs,
            now: Arc::new(|| Timestamp::from_system_time(std::time::SystemTime::now())),
            repair: None,
        }
    }

    /// The same options with a journal for repairs, which allows them.
    pub fn with_repair(mut self, journal: Arc<dyn RepairJournal>) -> Self {
        self.repair = Some(journal);
        self
    }
}

impl Default for WriteOptions {
    fn default() -> Self {
        Self::new(0)
    }
}

impl std::fmt::Debug for WriteOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteOptions")
            .field("utc_offset_secs", &self.utc_offset_secs)
            .finish_non_exhaustive()
    }
}

/// Why a writer refuses everything after a commit failed part-way.
const FAILED_REASON: &str = "a write to this volume failed; open it again (run First Aid on a Mac)";

const HARDWARE_LOCKED: &str = "the volume is locked by hardware";
const SOFTWARE_LOCKED: &str = "the volume is locked by software";
const NOT_UNMOUNTED: &str = "not cleanly unmounted: run First Aid";
const WRAPPER: &str = "the volume wraps an HFS Plus volume";

/// What the write mount needs from the master directory block once it has passed every check.
struct Gate {
    mdb: Mdb,
    /// Where the alternate master directory block is.
    alt_offset: u64,
    bitmap_offset: u64,
    bitmap_end: u64,
}

/// The checks of the master directory block that decide whether the volume may be written.
/// The write mount stops at the first refusal and [`health_of`] reports it. Reads only.
fn write_gate(source: &Arc<dyn BlockSource>) -> Result<Gate> {
    let located = read_mdb(&**source)?;
    let mdb = located.mdb;
    if located.copy != MdbCopy::Primary {
        return Err(refuse(
            "the master directory block is damaged: run First Aid",
        ));
    }
    if mdb.attributes & ATTR_HARDWARE_LOCK != 0 {
        return Err(refuse(HARDWARE_LOCKED));
    }
    if mdb.attributes & ATTR_SOFTWARE_LOCK != 0 {
        return Err(refuse(SOFTWARE_LOCKED));
    }
    if mdb.attributes & ATTR_CLEAN == 0 {
        return Err(refuse(NOT_UNMOUNTED));
    }
    if mdb.embed_sig == EMBED_HFS_PLUS {
        return Err(refuse(WRAPPER));
    }

    let geometry = mdb.geometry();
    let volume_len = source.len();
    let area_len = u64::from(geometry.total_blocks).saturating_mul(u64::from(geometry.block_size));
    let area_end = mdb.alloc_start().saturating_add(area_len);
    if area_end > volume_len {
        return Err(refuse(
            "the device or image is shorter than the volume's block count says",
        ));
    }
    let alt_offset = alternate_offset(volume_len)
        .filter(|&alt| alt >= area_end)
        .ok_or_else(|| {
            refuse("there is no room after the allocation blocks for the alternate master directory block")
        })?;
    let bitmap_offset = mdb.bitmap_offset();
    let bitmap_end = bitmap_offset.saturating_add(mdb.bitmap_len());
    if bitmap_offset < MDB_OFFSET.saturating_add(SECTOR) || bitmap_end > volume_len {
        return Err(refuse(
            "the volume bitmap overlaps the volume's own structures or lies outside it",
        ));
    }
    Ok(Gate {
        mdb,
        alt_offset,
        bitmap_offset,
        bitmap_end,
    })
}

/// What a write mount would say about the volume, from the checks of its master directory
/// block ([`write_gate`]); a check that cannot be made leaves the verdict unknown. The write
/// mount also reads the bitmap and opens the B-trees for editing: what only those find
/// (damage, or a tree this writer cannot edit) is left to it.
pub(crate) fn health_of(source: &Arc<dyn BlockSource>) -> VolumeHealth {
    match write_gate(source) {
        Ok(_) => VolumeHealth::clean(),
        Err(Error::ReadOnly { reason }) => VolumeHealth::refused(match &*reason {
            NOT_UNMOUNTED => HealthFlag::Dirty,
            HARDWARE_LOCKED | SOFTWARE_LOCKED | WRAPPER => HealthFlag::ReadOnlyFeature,
            _ => HealthFlag::ErrorsRecorded,
        }),
        Err(_) => VolumeHealth::unknown(),
    }
}

fn refuse(reason: impl Into<Cow<'static, str>>) -> Error {
    Error::ReadOnly {
        reason: reason.into(),
    }
}

fn corrupt_kind(kind: CorruptKind) -> Error {
    Error::Corrupt(Corruption::new(
        "catalog B-tree",
        Location::Unspecified,
        kind,
    ))
}

fn invalid_name(reason: &'static str) -> Error {
    Error::InvalidName {
        reason: Cow::Borrowed(reason),
    }
}

/// Orders raw catalog keys (the bytes after the length byte).
pub(crate) fn compare_catalog_key_bytes(a: &[u8], b: &[u8]) -> Result<Ordering> {
    fn parse(key: &[u8]) -> Result<CatalogKey<'_>> {
        CatalogKey::parse(key)
            .ok_or_else(|| corrupt_kind(CorruptKind::Other("catalog key does not parse")))
    }
    let (a, b) = (parse(a)?, parse(b)?);
    Ok(compare_catalog_keys(
        a.parent_id,
        a.name,
        b.parent_id,
        b.name,
    ))
}

/// A special file: where its blocks are and how long its content is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Special {
    id: u32,
    /// Every run, in fork order (the first three are in the master
    /// directory block, the rest in records of the extents tree).
    runs: Vec<Run>,
    /// Bytes: `drXTFlSize` / `drCTFlSize`.
    size: u64,
}

impl Special {
    fn map(&self, geometry: Geometry) -> Result<ForkMap> {
        let runs = self
            .runs
            .iter()
            .map(|r| ExtentDescriptor {
                start_block: r.start,
                block_count: r.count,
            })
            .collect();
        ForkMap::from_runs(self.id, self.size, runs, geometry)
    }
}

/// The master directory block and the two special files it describes: what a
/// tree-growth hook changes.
#[derive(Clone)]
struct Meta {
    mdb: Mdb,
    xt: Special,
    ct: Special,
    /// The extents of a special file changed: write the alternate master
    /// directory block with the next commit.
    alt_pending: bool,
    geometry: Geometry,
    area: WritableSlice,
}

/// Everything an operation can undo.
struct Snapshot {
    alloc: Checkpoint,
    extents: TreeCheckpoint,
    catalog: TreeCheckpoint,
    meta: Meta,
}

/// A folder found through its thread.
#[derive(Clone)]
struct Folder {
    id: u32,
    /// The key of its own record: parent id and name.
    key_parent: u32,
    key_name: Vec<u8>,
    rec: FolderRecord,
    /// Its thread record, as stored.
    thread: ThreadRecord,
}

/// A file found through its thread, or by a scan of the catalog when it has
/// none (Mac OS wrote such files).
struct FileItem {
    id: u32,
    /// The key of its own record: parent id and name.
    key_parent: u32,
    key_name: Vec<u8>,
    rec: FileRecord,
    /// Its thread record, when it has one.
    thread: Option<ThreadRecord>,
}

/// What a node is, for the operations that change or remove it.
enum Item {
    Folder(Folder),
    File(FileItem),
}

impl Item {
    /// The parent folder id and name bytes of the item's own record.
    fn key(&self) -> (u32, &[u8]) {
        match self {
            Self::Folder(f) => (f.key_parent, &f.key_name),
            Self::File(f) => (f.key_parent, &f.key_name),
        }
    }

    fn record(&self) -> CatalogRecord {
        match self {
            Self::Folder(f) => CatalogRecord::Folder(f.rec),
            Self::File(f) => CatalogRecord::File(f.rec),
        }
    }

    fn thread(&self) -> Option<&ThreadRecord> {
        match self {
            Self::Folder(f) => Some(&f.thread),
            Self::File(f) => f.thread.as_ref(),
        }
    }
}

/// How the valence of a folder changes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Valence {
    /// Only the modification date.
    Same,
    /// One item added.
    Add,
    /// One item removed.
    Sub,
}

/// Why the root cannot be renamed, moved or removed.
const ROOT_REASON: &str = "the root folder of a volume cannot be renamed, moved or deleted";
/// Why a locked file cannot be changed.
const LOCKED_REASON: &str = "the file is locked";
/// The most steps up the folder tree a move looks at before it gives up.
const MAX_ANCESTORS: u32 = 65_536;

/// The writer state, behind the mount's mutex.
struct Volume {
    target: Arc<dyn BlockTarget>,
    meta: Meta,
    alloc: Allocator,
    extents: TreeWriter<Cmp>,
    catalog: TreeWriter<Cmp>,
    encoding: Encoding,
    opts: WriteOptions,
    /// Where the alternate master directory block is.
    alt_offset: u64,
    /// The block on disk has bit 8 clear: operations have run since mount or
    /// `close`.
    dirty: bool,
    /// A commit failed part-way: the disk may hold some of its writes while
    /// the in-memory state was put back, so the two no longer agree. Every
    /// later operation is refused and `close` leaves the volume marked dirty
    /// (bit 8 clear), so First Aid runs on it.
    failed: bool,
    /// What the mount found to put right, until the first write has seen to it.
    repair: Option<write_repair::Repair>,
}

// ---------------------------------------------------------------------
// Runs and growth.
// ---------------------------------------------------------------------

fn record_of_runs(runs: &[Run]) -> Result<HfsExtentRecord> {
    let mut record = [HfsExtent::default(); EXTENTS_PER_RECORD];
    for (slot, run) in record.iter_mut().zip(runs) {
        *slot = extent_of(*run)?;
    }
    Ok(record)
}

/// `new` appended to `old`, a run that continues the one before it merged
/// into it (while the count fits an HFS extent).
fn merge_runs(old: &[Run], new: &[Run]) -> Vec<Run> {
    let mut out: Vec<Run> = old.to_vec();
    for run in new {
        if let Some(last) = out.last_mut()
            && last.start.checked_add(last.count) == Some(run.start)
            && let Some(count) = last.count.checked_add(run.count)
            && count <= u32::from(u16::MAX)
        {
            last.count = count;
            continue;
        }
        out.push(*run);
    }
    out
}

fn gcd(a: u64, b: u64) -> u64 {
    let (mut a, mut b) = (a, b);
    // Euclid: b shrinks every turn.
    while b != 0 {
        let t = a.checked_rem(b).unwrap_or(0);
        a = b;
        b = t;
    }
    a
}

fn round_up(n: u64, unit: u64) -> u64 {
    if unit == 0 {
        return n;
    }
    n.div_ceil(unit).saturating_mul(unit)
}

fn full(needed: u64, what: &'static str) -> Error {
    Error::NoSpace {
        needed,
        free: 0,
        what,
    }
}

/// Zeroes the blocks of `runs` (the new tail of a tree file: unused nodes
/// read as zeros).
fn zero_runs(meta: &Meta, runs: &[Run]) -> Result<()> {
    let bs = u64::from(meta.geometry.block_size);
    let zeros = vec![0u8; ZERO_PIECE];
    for run in runs {
        let mut at = u64::from(run.start).saturating_mul(bs);
        let mut left = u64::from(run.count).saturating_mul(bs);
        // Bounded: every turn writes at least one byte of the run.
        while left > 0 {
            let n = usize::try_from(left).unwrap_or(usize::MAX).min(ZERO_PIECE);
            let piece = zeros.get(..n).unwrap_or(&zeros);
            meta.area.write_at(at, piece)?;
            let n64 = u64::try_from(piece.len()).unwrap_or(u64::MAX).max(1);
            at = at.saturating_add(n64);
            left = left.saturating_sub(n64);
        }
    }
    Ok(())
}

/// Takes the blocks for a tree file to grow by at least `node` bytes, in
/// whole units of `lcm(block size, node size)` so the file stays a multiple of
/// both. Asks for the clump size first (at most 1/32 of the volume) and falls
/// back to the smallest growth.
fn take_growth(alloc: &mut Allocator, meta: &Meta, node: u64, clump: u32) -> Result<Vec<Run>> {
    let bs = u64::from(meta.geometry.block_size);
    let unit = node
        .checked_div(gcd(bs, node).max(1))
        .and_then(|n| n.checked_mul(bs))
        .filter(|&u| u > 0)
        .ok_or_else(|| full(node, "catalog full"))?;
    let area = u64::from(meta.geometry.total_blocks).saturating_mul(bs);
    let wanted = u64::from(clump)
        .min(area.checked_div(32).unwrap_or(0))
        .max(node);
    let smallest = round_up(node, unit);
    let preferred = round_up(wanted, unit);
    let blocks = |bytes: u64| u32::try_from(bytes.checked_div(bs).unwrap_or(0)).unwrap_or(u32::MAX);
    if preferred > smallest {
        match alloc.allocate(blocks(preferred), GROWTH_RUNS) {
            Ok(runs) => return Ok(runs),
            Err(Error::NoSpace { .. }) => {}
            Err(e) => return Err(e),
        }
    }
    alloc.allocate(blocks(smallest), GROWTH_RUNS)
}

/// The new length of a special file after its runs became `merged`: all the
/// mapped bytes, down to whole nodes.
fn grown_len(meta: &Meta, merged: &[Run], node: u64) -> Result<u64> {
    let blocks: u64 = merged.iter().map(|r| u64::from(r.count)).sum();
    let physical = blocks.saturating_mul(u64::from(meta.geometry.block_size));
    let len = physical
        .checked_div(node)
        .and_then(|n| n.checked_mul(node))
        .ok_or_else(|| full(node, "catalog full"))?;
    if u32::try_from(len).is_err() {
        return Err(full(node, "catalog full"));
    }
    Ok(len)
}

/// Growth hook of the extents overflow tree. The extents file keeps its
/// extents in the master directory block, so it can have three at most.
fn grow_extents_file(alloc: &mut Allocator, meta: &mut Meta, node: u64) -> Result<u64> {
    let cp = alloc.checkpoint();
    let result = (|| {
        let new = take_growth(alloc, meta, node, meta.mdb.xt_clump_size)?;
        let merged = merge_runs(&meta.xt.runs, &new);
        if merged.len() > EXTENTS_PER_RECORD {
            return Err(full(node, "catalog full"));
        }
        let len = grown_len(meta, &merged, node)?;
        if len <= meta.xt.size {
            return Err(full(node, "catalog full"));
        }
        let record = record_of_runs(&merged)?;
        zero_runs(meta, &new)?;
        meta.mdb.xt_extents = record;
        meta.mdb.xt_file_size = u32::try_from(len).map_err(|_| full(node, "catalog full"))?;
        meta.xt.runs = merged;
        meta.xt.size = len;
        meta.alt_pending = true;
        Ok(len)
    })();
    if result.is_err() {
        alloc.rollback(cp);
    }
    result
}

/// Keeps the extents overflow records of file `file_id` in step with its new
/// runs: runs past the third are three to a record, keyed by the fork-relative
/// block they start at. Growth only appends or extends the last run, so
/// records are inserted or replaced, never removed.
fn sync_overflow(
    extents: &mut TreeWriter<Cmp>,
    alloc: &mut Allocator,
    meta: &mut Meta,
    file_id: u32,
    old: &[Run],
    new: &[Run],
) -> Result<()> {
    let old_chunks: Vec<&[Run]> = old.chunks(EXTENTS_PER_RECORD).collect();
    let mut mapped: u32 = 0;
    for (i, chunk) in new.chunks(EXTENTS_PER_RECORD).enumerate() {
        if i > 0 && old_chunks.get(i).copied() != Some(chunk) {
            let on_disk: Vec<HfsExtent> = chunk
                .iter()
                .map(|&r| extent_of(r))
                .collect::<Result<Vec<_>>>()?;
            let (key, data) = overflow_record(file_id, ForkType::Data, mapped, &on_disk)?;
            let mut hook = |min: u64| grow_extents_file(alloc, meta, min);
            if i < old_chunks.len() {
                extents.replace(&key, &key, &data, &mut hook)?;
            } else {
                extents.insert(&key, &data, &mut hook)?;
            }
        }
        for run in chunk {
            mapped = mapped.saturating_add(run.count);
        }
    }
    Ok(())
}

/// Growth hook of the catalog tree: more blocks for the catalog file, its
/// extents in the master directory block (three) and the extents tree
/// (the rest).
fn grow_catalog_file(
    alloc: &mut Allocator,
    meta: &mut Meta,
    extents: &mut TreeWriter<Cmp>,
    node: u64,
) -> Result<u64> {
    let cp_alloc = alloc.checkpoint();
    let cp_tree = extents.checkpoint();
    let result = (|| {
        let new = take_growth(alloc, meta, node, meta.mdb.ct_clump_size)?;
        let old = meta.ct.runs.clone();
        let merged = merge_runs(&old, &new);
        let len = grown_len(meta, &merged, node)?;
        if len <= meta.ct.size {
            return Err(full(node, "catalog full"));
        }
        let record = record_of_runs(&merged)?;
        let size32 = u32::try_from(len).map_err(|_| full(node, "catalog full"))?;
        zero_runs(meta, &new)?;
        sync_overflow(extents, alloc, meta, CATALOG_FILE_ID, &old, &merged)?;
        meta.mdb.ct_extents = record;
        meta.mdb.ct_file_size = size32;
        meta.ct.runs = merged;
        meta.ct.size = len;
        meta.alt_pending = true;
        Ok(len)
    })();
    if result.is_err() {
        alloc.rollback(cp_alloc);
        extents.rollback(cp_tree);
    }
    result
}

// ---------------------------------------------------------------------
// The writer state.
// ---------------------------------------------------------------------

impl Volume {
    fn snapshot(&self) -> Snapshot {
        Snapshot {
            alloc: self.alloc.checkpoint(),
            extents: self.extents.checkpoint(),
            catalog: self.catalog.checkpoint(),
            meta: self.meta.clone(),
        }
    }

    fn restore(&mut self, snap: Snapshot) {
        self.alloc.rollback(snap.alloc);
        self.extents.rollback(snap.extents);
        self.catalog.rollback(snap.catalog);
        let regrown = snap.meta.xt != self.meta.xt || snap.meta.ct != self.meta.ct;
        self.meta = snap.meta;
        self.sync_clean_bit();
        if regrown {
            // The tree files are as they were before the growth.
            let _ = self.resync_sources();
        }
    }

    /// Makes `drAtrb` bit 8 follow `dirty`.
    fn sync_clean_bit(&mut self) {
        if self.dirty {
            self.meta.mdb.attributes &= !ATTR_CLEAN;
        } else {
            self.meta.mdb.attributes |= ATTR_CLEAN;
        }
    }

    /// Points both tree writers at the files as the special files' runs
    /// describe them now.
    fn resync_sources(&mut self) -> Result<()> {
        let area: Arc<dyn BlockSource> = Arc::new(self.meta.area.clone());
        let xt = self.meta.xt.map(self.meta.geometry)?;
        self.extents
            .set_source(Arc::new(ForkSource::new(Arc::clone(&area), Arc::new(xt))));
        let ct = self.meta.ct.map(self.meta.geometry)?;
        self.catalog
            .set_source(Arc::new(ForkSource::new(area, Arc::new(ct))));
        Ok(())
    }

    fn hfs_seconds(&self, time: Timestamp) -> u32 {
        let secs = time
            .unix_seconds()
            .saturating_add(HFS_EPOCH_TO_UNIX)
            .saturating_add(i64::from(self.opts.utc_offset_secs));
        u32::try_from(secs.clamp(1, i64::from(u32::MAX))).unwrap_or(u32::MAX)
    }

    fn now(&self) -> u32 {
        self.hfs_seconds((self.opts.now)())
    }

    fn write_mdb_at(&self, offset: u64) -> Result<()> {
        let mut sector = [0u8; 512];
        self.target.read_at(offset, &mut sector)?;
        self.meta
            .mdb
            .encode_into(&mut sector)
            .ok_or_else(|| Error::unsupported("master directory block does not fit its sector"))?;
        self.target.write_at(offset, &sector)
    }

    /// Clears bit 8 and writes the master directory block, before anything
    /// else of an operation reaches the disk.
    fn ensure_dirty(&mut self) -> Result<()> {
        if self.dirty {
            return Ok(());
        }
        self.dirty = true;
        self.sync_clean_bit();
        let result = self
            .write_mdb_at(MDB_OFFSET)
            .and_then(|()| self.target.flush());
        if result.is_err() {
            self.dirty = false;
            self.sync_clean_bit();
        }
        result
    }

    /// Writes the pending changes (see the module documentation) and marks
    /// every writer clean. The reader is swapped for a fresh mount while the
    /// lock is held, so no reader sees the disk half-written.
    fn commit(&mut self, reader: &RwLock<Hfs>, source: &Arc<dyn BlockSource>) -> Result<()> {
        let mut guard = reader.write().unwrap_or_else(PoisonError::into_inner);
        // Data blocks first.
        self.target.flush()?;
        let base = self.meta.mdb.bitmap_offset();
        let allocated = self.alloc.allocated_since_clean();
        let freed = self.alloc.freed_since_clean();
        // The bitmap with the new blocks taken and the old ones still held:
        // a crash after this leaks blocks at worst. (With no frees it is the
        // final bitmap.)
        if allocated {
            for (offset, bytes) in self.alloc.dirty_pieces_before_frees() {
                let at = base
                    .checked_add(offset)
                    .ok_or_else(|| Error::unsupported("bitmap offset overflows"))?;
                self.target.write_at(at, &bytes)?;
            }
            self.target.flush()?;
        }
        // The trees: extents first (a catalog record may need its records).
        let xt_map = self.meta.xt.map(self.meta.geometry)?;
        write_dirty_nodes(&self.meta.area, &xt_map, &self.extents.dirty_nodes())?;
        let ct_map = self.meta.ct.map(self.meta.geometry)?;
        write_dirty_nodes(&self.meta.area, &ct_map, &self.catalog.dirty_nodes())?;
        self.target.flush()?;
        // Only now are freed blocks let go: no record points at them any more.
        if freed {
            for (offset, bytes) in self.alloc.dirty_pieces() {
                let at = base
                    .checked_add(offset)
                    .ok_or_else(|| Error::unsupported("bitmap offset overflows"))?;
                self.target.write_at(at, bytes)?;
            }
            self.target.flush()?;
        }
        // The master directory block.
        let now = self.now();
        self.meta.mdb.free_blocks =
            u16::try_from(self.alloc.free_blocks()).unwrap_or(self.meta.mdb.free_blocks);
        self.meta.mdb.alloc_ptr = u16::try_from(self.alloc.hint()).unwrap_or(0);
        self.meta.mdb.write_count = self.meta.mdb.write_count.wrapping_add(1);
        self.meta.mdb.modify_date = now;
        self.sync_clean_bit();
        self.write_mdb_at(MDB_OFFSET)?;
        self.target.flush()?;
        if self.meta.alt_pending {
            self.write_mdb_at(self.alt_offset)?;
            self.target.flush()?;
            self.meta.alt_pending = false;
        }
        self.alloc.mark_clean();
        self.extents.mark_clean();
        self.catalog.mark_clean();
        // A fresh view of what is now on disk. A failure leaves the old one
        // (stale, not wrong about structure); the next commit tries again.
        if let Ok(fresh) = mount_judged(Arc::clone(source), self.encoding, false) {
            *guard = fresh;
        }
        Ok(())
    }

    /// Runs `f`, then commits; any error puts the writer state back.
    fn transact<T>(
        &mut self,
        reader: &RwLock<Hfs>,
        source: &Arc<dyn BlockSource>,
        f: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        if self.failed {
            return Err(refuse(FAILED_REASON));
        }
        if self.repair.is_some() {
            self.run_repair(reader, source)?;
        }
        let snap = self.snapshot();
        let result = f(self).and_then(|value| {
            self.commit(reader, source)
                .map(|()| value)
                .inspect_err(|_| {
                    self.failed = true;
                })
        });
        if result.is_err() {
            self.restore(snap);
        }
        result
    }

    // ---- names and lookups ----

    fn get_record(&mut self, parent: u32, name: &[u8]) -> Result<Option<CatalogRecord>> {
        let key = encode_key(parent, name);
        let Some(data) = self.catalog.get(key.get(1..).unwrap_or(&[]))? else {
            return Ok(None);
        };
        CatalogRecord::parse(&data).map(Some).map_err(corrupt_kind)
    }

    /// The folder `node`, found through its thread.
    fn folder(&mut self, node: NodeId) -> Result<Folder> {
        let id = cnid(node)?;
        let thread = match self.get_record(id, b"")? {
            Some(CatalogRecord::FolderThread(t)) => t,
            Some(CatalogRecord::FileThread(_)) => {
                return Err(Error::NotADirectory { node: node.0 });
            }
            None if id >= FIRST_USER_ID && self.threadless_file(id)?.is_some() => {
                // A file Mac OS wrote without a thread.
                return Err(Error::NotADirectory { node: node.0 });
            }
            _ => return Err(Error::NotFound { node: node.0 }),
        };
        match self.get_record(thread.parent_id, &thread.name)? {
            Some(CatalogRecord::Folder(rec)) if rec.folder_id == id => Ok(Folder {
                id,
                key_parent: thread.parent_id,
                key_name: thread.name.clone(),
                rec,
                thread,
            }),
            Some(CatalogRecord::File(_)) => Err(Error::NotADirectory { node: node.0 }),
            _ => Err(corrupt_kind(CorruptKind::Other(
                "folder thread names a record that is not the folder",
            ))),
        }
    }

    /// The name as stored, after the format's rules (design §4.2).
    fn encode_name(&self, name: &str) -> Result<Vec<u8>> {
        if name.is_empty() {
            return Err(invalid_name("the name is empty"));
        }
        if name.chars().any(|c| c == ':' || c == '\0') {
            return Err(invalid_name("names cannot contain ':' or a NUL"));
        }
        // `fsck_hfs` (540.1) calls a name of just "." illegal and repairs it
        // to "dot"; "..", the folder above, is refused with it.
        if name == "." || name == ".." {
            return Err(invalid_name("'.' and '..' are not valid names"));
        }
        let bytes = self.encoding.encode(name).ok_or_else(|| {
            invalid_name("the name has characters this volume's text encoding cannot store")
        })?;
        if bytes.len() > MAX_NAME_LEN {
            return Err(invalid_name("names are limited to 31 bytes"));
        }
        Ok(bytes)
    }

    /// Checks `name` for `folder` and that it is free there.
    fn checked_name(&mut self, folder: u32, name: &str) -> Result<Vec<u8>> {
        let bytes = self.encode_name(name)?;
        let key = encode_key(folder, &bytes);
        if self.catalog.get(key.get(1..).unwrap_or(&[]))?.is_some() {
            return Err(Error::AlreadyExists {
                name: name.to_owned(),
            });
        }
        Ok(bytes)
    }

    fn insert_record(
        &mut self,
        parent: u32,
        name: &[u8],
        record: &CatalogRecord,
        shown: &str,
    ) -> Result<()> {
        let key = encode_key(parent, name);
        let data = record.encode();
        let result = self
            .catalog
            .insert(key.get(1..).unwrap_or(&[]), &data, &mut |min| {
                grow_catalog_file(&mut self.alloc, &mut self.meta, &mut self.extents, min)
            });
        match result {
            Err(Error::AlreadyExists { .. }) => Err(Error::AlreadyExists {
                name: shown.to_owned(),
            }),
            other => other,
        }
    }

    /// A new folder or file id from `drNxtCNID`, which moves on.
    fn new_id(&mut self) -> Result<u32> {
        let id = self.meta.mdb.next_cnid;
        if id < FIRST_USER_ID {
            return Err(refuse(
                "the next catalog node id is below 16: run First Aid",
            ));
        }
        let next = id
            .checked_add(1)
            .ok_or_else(|| Error::unsupported("the volume has used every catalog node id"))?;
        if self.get_record(id, b"")?.is_some() {
            return Err(refuse(
                "the next catalog node id is already in use: run First Aid",
            ));
        }
        self.meta.mdb.next_cnid = next;
        Ok(id)
    }

    /// Valence +1 and modify date = now on the parent folder, and the
    /// volume's counters for an item added to it.
    fn add_child(&mut self, parent: &Folder, now: u32, is_dir: bool) -> Result<()> {
        let mut rec = parent.rec;
        rec.valence = rec
            .valence
            .checked_add(1)
            .ok_or_else(|| Error::unsupported("a folder holds at most 65,535 items"))?;
        rec.modified = now;
        let key = encode_key(parent.key_parent, &parent.key_name);
        let key = key.get(1..).unwrap_or(&[]);
        let data = CatalogRecord::Folder(rec).encode();
        self.catalog.replace(key, key, &data, &mut |min| {
            grow_catalog_file(&mut self.alloc, &mut self.meta, &mut self.extents, min)
        })?;
        let mdb = &mut self.meta.mdb;
        let in_root = parent.id == ROOT_FOLDER_ID;
        let overflow = || Error::unsupported("a volume holds at most 4,294,967,295 items");
        if is_dir {
            mdb.dir_count = mdb.dir_count.checked_add(1).ok_or_else(overflow)?;
            if in_root {
                mdb.root_dir_count = mdb
                    .root_dir_count
                    .checked_add(1)
                    .ok_or_else(|| Error::unsupported("the root holds at most 65,535 folders"))?;
            }
        } else {
            mdb.file_count = mdb.file_count.checked_add(1).ok_or_else(overflow)?;
            if in_root {
                mdb.root_file_count = mdb
                    .root_file_count
                    .checked_add(1)
                    .ok_or_else(|| Error::unsupported("the root holds at most 65,535 files"))?;
            }
        }
        Ok(())
    }

    fn times(&self, times: &NewTimes, now: u32) -> (u32, u32) {
        let created = times.created.map_or(now, |t| self.hfs_seconds(t));
        let modified = times.modified.map_or(now, |t| self.hfs_seconds(t));
        (created, modified)
    }

    // ---- operations ----

    fn do_create_dir(&mut self, parent: NodeId, name: &str, times: &NewTimes) -> Result<NodeId> {
        let folder = self.folder(parent)?;
        let bytes = self.checked_name(folder.id, name)?;
        self.ensure_dirty()?;
        let id = self.new_id()?;
        let now = self.now();
        let (created, modified) = self.times(times, now);
        let record = FolderRecord {
            flags: 0,
            valence: 0,
            folder_id: id,
            created,
            modified,
            backed_up: 0,
            finder_info: [0; 16],
            ext_finder_info: [0; 16],
            reserved: [0; 16],
        };
        let thread = ThreadRecord {
            kind: ThreadKind::Folder,
            reserved: [0; 8],
            parent_id: folder.id,
            name: bytes.clone(),
        };
        self.insert_record(id, b"", &CatalogRecord::FolderThread(thread), name)?;
        self.insert_record(folder.id, &bytes, &CatalogRecord::Folder(record), name)?;
        self.add_child(&folder, now, true)?;
        Ok(NodeId(u64::from(id)))
    }

    #[allow(clippy::too_many_arguments)]
    fn do_create_file(
        &mut self,
        parent: NodeId,
        name: &str,
        data: &mut dyn Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        let folder = self.folder(parent)?;
        let bytes = self.checked_name(folder.id, name)?;
        let geometry = self.meta.geometry;
        let bs = u64::from(geometry.block_size);
        let blocks = len.div_ceil(bs);
        let physical = blocks.saturating_mul(bs);
        let free = u64::from(self.alloc.free_blocks());
        if u32::try_from(physical).is_err() || blocks > free {
            return Err(Error::NoSpace {
                needed: blocks,
                free,
                what: "volume full",
            });
        }
        self.ensure_dirty()?;
        let id = self.new_id()?;
        let area = self.meta.area.clone();
        let fork = write_new_fork(
            &area,
            geometry,
            &mut self.alloc,
            &mut self.extents,
            id,
            ForkType::Data,
            data,
            len,
            progress,
            &mut |alloc, min| grow_extents_file(alloc, &mut self.meta, min),
        )?;
        let now = self.now();
        let (created, modified) = self.times(times, now);
        let record = FileRecord {
            flags: FILE_USED | FILE_THREAD_EXISTS,
            file_kind: 0,
            finder_info: [0; 16],
            file_id: id,
            data_start_block: 0,
            data_logical: u32::try_from(fork.logical_size)
                .map_err(|_| Error::unsupported("file too large for classic HFS"))?,
            data_physical: u32::try_from(fork.physical_size)
                .map_err(|_| Error::unsupported("file too large for classic HFS"))?,
            rsrc_start_block: 0,
            rsrc_logical: 0,
            rsrc_physical: 0,
            created,
            modified,
            backed_up: 0,
            ext_finder_info: [0; 16],
            clump_size: 0,
            data_extents: fork.first,
            rsrc_extents: [HfsExtent::default(); EXTENTS_PER_RECORD],
            reserved: 0,
        };
        let thread = ThreadRecord {
            kind: ThreadKind::File,
            reserved: [0; 8],
            parent_id: folder.id,
            name: bytes.clone(),
        };
        self.insert_record(id, b"", &CatalogRecord::FileThread(thread), name)?;
        self.insert_record(folder.id, &bytes, &CatalogRecord::File(record), name)?;
        self.add_child(&folder, now, false)?;
        Ok(NodeId(u64::from(id)))
    }

    // ---- looking items up ----

    /// A file record with no thread: found by walking the catalog's leaves
    /// for the record that carries `id`. Slow (the whole catalog in the worst
    /// case), and only used for files Mac OS wrote without a thread.
    fn threadless_file(&mut self, id: u32) -> Result<Option<FileItem>> {
        let mut found: Option<(u32, Vec<u8>, FileRecord)> = None;
        self.catalog.scan(&mut |key, data| {
            if let Ok(rec) = FileRecord::parse(data)
                && rec.file_id == id
                && let Some(k) = CatalogKey::parse(key)
            {
                found = Some((k.parent_id, k.name.to_vec(), rec));
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        })?;
        Ok(found.map(|(key_parent, key_name, rec)| FileItem {
            id,
            key_parent,
            key_name,
            rec,
            thread: None,
        }))
    }

    /// The folder or file `node`, found through its thread (a file without
    /// one through a scan).
    fn item(&mut self, node: NodeId) -> Result<Item> {
        let id = cnid(node)?;
        match self.get_record(id, b"")? {
            Some(CatalogRecord::FolderThread(_)) => self.folder(node).map(Item::Folder),
            Some(CatalogRecord::FileThread(thread)) => {
                match self.get_record(thread.parent_id, &thread.name)? {
                    Some(CatalogRecord::File(rec)) if rec.file_id == id => {
                        Ok(Item::File(FileItem {
                            id,
                            key_parent: thread.parent_id,
                            key_name: thread.name.clone(),
                            rec,
                            thread: Some(thread),
                        }))
                    }
                    _ => Err(corrupt_kind(CorruptKind::Other(
                        "file thread names a record that is not the file",
                    ))),
                }
            }
            Some(_) => Err(corrupt_kind(CorruptKind::Other(
                "the record at (id, \"\") is not a thread",
            ))),
            None if id < FIRST_USER_ID => Err(Error::NotFound { node: node.0 }),
            None => self
                .threadless_file(id)?
                .map(Item::File)
                .ok_or(Error::NotFound { node: node.0 }),
        }
    }

    /// Refuses (with a reason) an item that must not be changed: the root and
    /// a locked file.
    fn check_changeable(item: &Item) -> Result<()> {
        match item {
            Item::Folder(f) if f.id == ROOT_FOLDER_ID => Err(refuse(ROOT_REASON)),
            Item::File(f) if f.rec.locked() => Err(refuse(LOCKED_REASON)),
            _ => Ok(()),
        }
    }

    /// Fails when folder `moving` is `target` or one of its ancestors, so
    /// moving it into `target` would put it inside itself. Walks the folder
    /// threads up from `target`; bounded by [`MAX_ANCESTORS`] and by a repeated
    /// id (a loop in a damaged catalog is `Corrupt`).
    fn check_not_inside(&mut self, moving: u32, target: u32) -> Result<()> {
        let mut seen = std::collections::HashSet::new();
        let mut cur = target;
        for _ in 0..MAX_ANCESTORS {
            if cur == moving {
                return Err(refuse(
                    "a folder cannot be moved into itself or one of its own subfolders",
                ));
            }
            if cur == ROOT_FOLDER_ID {
                return Ok(());
            }
            if !seen.insert(cur) {
                return Err(corrupt_kind(CorruptKind::Other(
                    "the folder tree has a loop",
                )));
            }
            cur = match self.get_record(cur, b"")? {
                Some(CatalogRecord::FolderThread(t)) => t.parent_id,
                _ => {
                    return Err(corrupt_kind(CorruptKind::Other(
                        "a folder has no folder thread",
                    )));
                }
            };
        }
        Err(corrupt_kind(CorruptKind::LimitExceeded {
            what: "folder depth",
            limit: u64::from(MAX_ANCESTORS),
        }))
    }

    // ---- editing catalog records ----

    /// Rewrites the record at `key` as `new_key` (which compares equal) with
    /// `data`.
    fn replace_record(&mut self, key: &[u8], new_key: &[u8], data: &[u8]) -> Result<()> {
        self.catalog.replace(key, new_key, data, &mut |min| {
            grow_catalog_file(&mut self.alloc, &mut self.meta, &mut self.extents, min)
        })
    }

    /// The valence and modification date of `folder` after `change`.
    fn touch_folder(&mut self, folder: &Folder, change: Valence, now: u32) -> Result<()> {
        let mut rec = folder.rec;
        rec.valence = match change {
            Valence::Same => rec.valence,
            Valence::Add => rec
                .valence
                .checked_add(1)
                .ok_or_else(|| Error::unsupported("a folder holds at most 65,535 items"))?,
            Valence::Sub => rec.valence.checked_sub(1).ok_or_else(|| {
                corrupt_kind(CorruptKind::Other("a folder's valence is already zero"))
            })?,
        };
        rec.modified = now;
        let key = encode_key(folder.key_parent, &folder.key_name);
        let key = key.get(1..).unwrap_or(&[]);
        let data = CatalogRecord::Folder(rec).encode();
        self.replace_record(key, key, &data)
    }

    /// `drNmFls` / `drNmRtDirs` after an item moved into (`add`) or out of the
    /// root.
    fn count_in_root(&mut self, is_dir: bool, add: bool) -> Result<()> {
        let mdb = &mut self.meta.mdb;
        let counter = if is_dir {
            &mut mdb.root_dir_count
        } else {
            &mut mdb.root_file_count
        };
        let next = if add {
            counter.checked_add(1)
        } else {
            counter.checked_sub(1)
        };
        *counter = next.ok_or_else(|| {
            corrupt_kind(CorruptKind::Other(
                "a counter of the items in the root over- or underflows",
            ))
        })?;
        Ok(())
    }

    /// `drFilCnt` / `drDirCnt` after an item was removed.
    fn count_removed(&mut self, is_dir: bool) -> Result<()> {
        let mdb = &mut self.meta.mdb;
        let counter = if is_dir {
            &mut mdb.dir_count
        } else {
            &mut mdb.file_count
        };
        *counter = counter.checked_sub(1).ok_or_else(|| {
            corrupt_kind(CorruptKind::Other(
                "a counter of the volume's items is already zero",
            ))
        })?;
        Ok(())
    }

    // ---- rename, remove, overwrite ----

    /// Whether renaming `node` to `new_name` in `new_parent` changes nothing:
    /// the same folder and the same stored name. Refuses the root.
    fn rename_is_noop(&mut self, node: NodeId, new_parent: NodeId, new_name: &str) -> Result<bool> {
        let item = self.item(node)?;
        if matches!(&item, Item::Folder(f) if f.id == ROOT_FOLDER_ID) {
            return Err(refuse(ROOT_REASON));
        }
        let bytes = self.encode_name(new_name)?;
        let (parent, name) = item.key();
        Ok(u64::from(parent) == new_parent.0 && name == bytes.as_slice())
    }

    fn do_rename(&mut self, node: NodeId, new_parent: NodeId, new_name: &str) -> Result<()> {
        let item = self.item(node)?;
        Self::check_changeable(&item)?;
        let dest = self.folder(new_parent)?;
        let new_bytes = self.encode_name(new_name)?;
        let id = cnid(node)?;
        let (old_parent, old_name) = {
            let (parent, name) = item.key();
            (parent, name.to_vec())
        };
        let is_dir = matches!(item, Item::Folder(_));
        if is_dir {
            self.check_not_inside(id, dest.id)?;
        }
        // A name the catalog already has in the folder, unless it is this
        // very item under another spelling (a case-only rename).
        if let Some(existing) = self.get_record(dest.id, &new_bytes)? {
            let existing_id = match existing {
                CatalogRecord::Folder(f) => f.folder_id,
                CatalogRecord::File(f) => f.file_id,
                _ => {
                    return Err(corrupt_kind(CorruptKind::Other(
                        "a thread record has a name key",
                    )));
                }
            };
            if existing_id != id {
                return Err(Error::AlreadyExists {
                    name: new_name.to_owned(),
                });
            }
        }
        let old_folder = if dest.id == old_parent {
            dest.clone()
        } else {
            self.folder(NodeId(u64::from(old_parent)))?
        };
        self.ensure_dirty()?;
        let now = self.now();

        let old_key = encode_key(old_parent, &old_name);
        let old_key = old_key.get(1..).unwrap_or(&[]).to_vec();
        let new_key = encode_key(dest.id, &new_bytes);
        let new_key = new_key.get(1..).unwrap_or(&[]).to_vec();
        let record = item.record();
        let same_slot = dest.id == old_parent
            && compare_catalog_key_bytes(&old_key, &new_key)? == Ordering::Equal;
        if same_slot {
            self.replace_record(&old_key, &new_key, &record.encode())?;
        } else {
            self.catalog.delete(&old_key)?;
            self.insert_record(dest.id, &new_bytes, &record, new_name)?;
        }
        if let Some(thread) = item.thread() {
            let mut moved = thread.clone();
            moved.parent_id = dest.id;
            moved.name = new_bytes;
            let data = match thread.kind {
                ThreadKind::Folder => CatalogRecord::FolderThread(moved),
                ThreadKind::File => CatalogRecord::FileThread(moved),
            }
            .encode();
            let key = encode_key(id, b"");
            let key = key.get(1..).unwrap_or(&[]);
            self.replace_record(key, key, &data)?;
        }
        if dest.id == old_parent {
            self.touch_folder(&dest, Valence::Same, now)?;
        } else {
            self.touch_folder(&old_folder, Valence::Sub, now)?;
            self.touch_folder(&dest, Valence::Add, now)?;
            if old_parent == ROOT_FOLDER_ID {
                self.count_in_root(is_dir, false)?;
            }
            if dest.id == ROOT_FOLDER_ID {
                self.count_in_root(is_dir, true)?;
            }
        }
        Ok(())
    }

    /// The runs of a fork of `file`, read through the extents tree writer.
    fn runs_of_fork(
        &mut self,
        file: &FileRecord,
        fork_type: ForkType,
    ) -> Result<crate::fork_write::ForkRuns> {
        let (first, physical) = match fork_type {
            ForkType::Data => (&file.data_extents, file.data_physical),
            ForkType::Resource => (&file.rsrc_extents, file.rsrc_physical),
        };
        read_fork_runs(
            &mut self.extents,
            self.meta.geometry.block_size,
            file.file_id,
            fork_type,
            first,
            physical,
        )
    }

    fn do_remove(&mut self, node: NodeId, reader_catalog: &Catalog) -> Result<()> {
        let item = self.item(node)?;
        Self::check_changeable(&item)?;
        let (parent_id, key_name) = {
            let (parent, name) = item.key();
            (parent, name.to_vec())
        };
        let forks = match &item {
            Item::Folder(f) => {
                // The valence, and the catalog itself: no record may have this
                // folder as its parent.
                if f.rec.valence != 0 {
                    return Err(Error::NotEmpty);
                }
                let mut listing = reader_catalog.list(f.id)?;
                let mut batch = DirBatch::new();
                listing.next_batch(&mut batch, 1)?;
                if batch.iter().next().is_some() {
                    return Err(Error::NotEmpty);
                }
                None
            }
            Item::File(f) => {
                let data = self.runs_of_fork(&f.rec, ForkType::Data)?;
                let rsrc = self.runs_of_fork(&f.rec, ForkType::Resource)?;
                Some((data, rsrc))
            }
        };
        let parent = self.folder(NodeId(u64::from(parent_id)))?;
        self.ensure_dirty()?;
        let now = self.now();

        let id = cnid(node)?;
        if let Some((data, rsrc)) = &forks {
            remove_overflow_keys(&mut self.extents, &data.overflow_keys)?;
            remove_overflow_keys(&mut self.extents, &rsrc.overflow_keys)?;
        }
        let key = encode_key(parent_id, &key_name);
        self.catalog.delete(key.get(1..).unwrap_or(&[]))?;
        if item.thread().is_some() {
            let key = encode_key(id, b"");
            self.catalog.delete(key.get(1..).unwrap_or(&[]))?;
        }
        self.touch_folder(&parent, Valence::Sub, now)?;
        let is_dir = forks.is_none();
        self.count_removed(is_dir)?;
        if parent_id == ROOT_FOLDER_ID {
            self.count_in_root(is_dir, false)?;
        }
        // The blocks last: the records that pointed at them are gone.
        if let Some((data, rsrc)) = &forks {
            self.alloc.free(&data.runs)?;
            self.alloc.free(&rsrc.runs)?;
        }
        Ok(())
    }

    fn do_overwrite(
        &mut self,
        node: NodeId,
        data: &mut dyn Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        let item = self.item(node)?;
        Self::check_changeable(&item)?;
        let Item::File(file) = item else {
            return Err(refuse("folders have no data to overwrite"));
        };
        let geometry = self.meta.geometry;
        let bs = u64::from(geometry.block_size);
        let blocks = len.div_ceil(bs.max(1));
        let physical = blocks.saturating_mul(bs);
        let free = u64::from(self.alloc.free_blocks());
        // The old blocks are freed last, so they do not count.
        if u32::try_from(physical).is_err() || blocks > free {
            return Err(Error::NoSpace {
                needed: blocks,
                free,
                what: "volume full",
            });
        }
        let old = self.runs_of_fork(&file.rec, ForkType::Data)?;
        self.ensure_dirty()?;

        remove_overflow_keys(&mut self.extents, &old.overflow_keys)?;
        // Fresh blocks: the old ones are still marked used.
        let area = self.meta.area.clone();
        let fork = write_new_fork(
            &area,
            geometry,
            &mut self.alloc,
            &mut self.extents,
            file.id,
            ForkType::Data,
            data,
            len,
            progress,
            &mut |alloc, min| grow_extents_file(alloc, &mut self.meta, min),
        )?;
        self.alloc.free(&old.runs)?;

        let now = self.now();
        let modified = times.modified.map_or(now, |t| self.hfs_seconds(t));
        let too_large = || Error::unsupported("file too large for classic HFS");
        let mut rec = file.rec;
        rec.data_extents = fork.first;
        rec.data_logical = u32::try_from(fork.logical_size).map_err(|_| too_large())?;
        rec.data_physical = u32::try_from(fork.physical_size).map_err(|_| too_large())?;
        rec.modified = modified;
        let key = encode_key(file.key_parent, &file.key_name);
        let key = key.get(1..).unwrap_or(&[]);
        self.replace_record(key, key, &CatalogRecord::File(rec).encode())
    }

    fn close(&mut self) -> Result<()> {
        if self.failed {
            return Err(refuse(FAILED_REASON));
        }
        if !self.dirty {
            return Ok(());
        }
        self.target.flush()?;
        self.dirty = false;
        self.sync_clean_bit();
        let result = self
            .write_mdb_at(MDB_OFFSET)
            .and_then(|()| self.target.flush())
            .and_then(|()| self.write_mdb_at(self.alt_offset))
            .and_then(|()| self.target.flush());
        if result.is_err() {
            self.dirty = true;
            self.sync_clean_bit();
        } else {
            self.meta.alt_pending = false;
        }
        result
    }
}

// ---------------------------------------------------------------------
// Mounting.
// ---------------------------------------------------------------------

/// A classic HFS volume mounted for writing.
///
/// Reads (the [`FileSystem`] side) and operations (the [`FileSystemWrite`]
/// side) can come from any thread.
pub struct HfsWrite {
    volume: Mutex<Volume>,
    reader: RwLock<Hfs>,
    source: Arc<dyn BlockSource>,
}

// `FileSystem` requires it; this names the failure here if a field breaks it.
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<HfsWrite>();
};

/// Mounts the classic HFS volume in `target` for writing, with names in Mac
/// OS Roman. See [`mount_writable_with`].
pub fn mount_writable(target: Arc<dyn BlockTarget>, opts: WriteOptions) -> Result<HfsWrite> {
    mount_writable_with(target, opts, Encoding::Roman)
}

/// Mounts the classic HFS volume in `target` for writing, with names in
/// `encoding`.
///
/// Does the normal read mount first. Then fails with [`Error::ReadOnly`] and a
/// reason when the volume must not be written (see the module
/// documentation); nothing is written to `target` by the mount.
pub fn mount_writable_with(
    target: Arc<dyn BlockTarget>,
    opts: WriteOptions,
    encoding: Encoding,
) -> Result<HfsWrite> {
    let source: Arc<dyn BlockSource> = target.clone();
    let reader = mount_with(Arc::clone(&source), encoding)?;
    let Gate {
        mdb,
        alt_offset,
        bitmap_offset,
        bitmap_end,
    } = write_gate(&source)?;
    let geometry = mdb.geometry();
    let bs = u64::from(geometry.block_size);
    let volume_len = target.len();
    let area_start = mdb.alloc_start();
    let area_len = u64::from(geometry.total_blocks).saturating_mul(bs);

    // The special files' blocks, and the blocks the volume's own areas touch.
    let xt_map = fork_map(
        geometry,
        EXTENTS_FILE_ID,
        ForkType::Data,
        u64::from(mdb.xt_file_size),
        &mdb.xt_extents,
        None,
    )?;
    let ct_map = fork_map(
        geometry,
        CATALOG_FILE_ID,
        ForkType::Data,
        u64::from(mdb.ct_file_size),
        &mdb.ct_extents,
        Some(&reader.extents),
    )?;
    let xt_runs = runs_of(&xt_map);
    let ct_runs = runs_of(&ct_map);
    let mut reserved: Vec<Run> = xt_runs.iter().chain(&ct_runs).copied().collect();
    // [lo, hi) byte ranges of the volume that are not file data.
    for (lo, hi) in [
        (0, MDB_OFFSET.saturating_add(SECTOR)),
        (bitmap_offset, bitmap_end),
        (alt_offset, volume_len),
    ] {
        let first = lo.saturating_sub(area_start).checked_div(bs).unwrap_or(0);
        let last = hi
            .saturating_sub(area_start)
            .div_ceil(bs)
            .min(u64::from(geometry.total_blocks));
        if hi > area_start && first < last {
            reserved.push(Run {
                start: u32::try_from(first).unwrap_or(u32::MAX),
                count: u32::try_from(last.saturating_sub(first)).unwrap_or(u32::MAX),
            });
        }
    }
    let bitmap: Arc<dyn BlockSource> = Arc::new(
        Slice::new(Arc::clone(&source), bitmap_offset, mdb.bitmap_len())
            .map_err(|_| refuse("the volume bitmap lies outside the volume"))?,
    );
    let free = count_free(&*bitmap, geometry.total_blocks)?;
    let mut alloc = Allocator::new(
        bitmap,
        geometry.total_blocks,
        free,
        u32::from(mdb.alloc_ptr),
        reserved,
    )?;
    if let Some(block) = alloc.reserved_marked_free()? {
        return Err(refuse(format!(
            "the volume bitmap marks block {block} free, but the catalog, the extents file or the volume's own structures use it: run First Aid"
        )));
    }
    let tree_error = |tree: &str, e: Error| {
        refuse(format!(
            "the {tree} B-tree is not one this writer can edit: {e}"
        ))
    };
    let extents = TreeWriter::open(&reader.extents, compare_extent_keys as Cmp)
        .map_err(|e| tree_error("extents overflow", e))?;
    let catalog = TreeWriter::open(reader.catalog.tree(), compare_catalog_key_bytes as Cmp)
        .map_err(|e| tree_error("catalog", e))?;

    let area = WritableSlice::new(Arc::clone(&target), area_start, area_len)?;
    let meta = Meta {
        xt: Special {
            id: EXTENTS_FILE_ID,
            runs: xt_runs,
            size: u64::from(mdb.xt_file_size),
        },
        ct: Special {
            id: CATALOG_FILE_ID,
            runs: ct_runs,
            size: u64::from(mdb.ct_file_size),
        },
        mdb,
        alt_pending: false,
        geometry,
        area,
    };
    let repair = match &opts.repair {
        Some(journal) => write_repair::plan(&source, Arc::clone(journal), reader.info().name)?,
        None => None,
    };
    let volume = Volume {
        target,
        meta,
        alloc,
        extents,
        catalog,
        encoding,
        opts,
        alt_offset,
        dirty: false,
        failed: false,
        repair,
    };
    Ok(HfsWrite {
        volume: Mutex::new(volume),
        reader: RwLock::new(reader),
        source,
    })
}

/// Blocks whose bit is clear in `bitmap`, of the first `total`.
fn count_free(bitmap: &dyn BlockSource, total: u32) -> Result<u32> {
    let mut bytes = vec![0u8; usize::try_from(total.div_ceil(8)).unwrap_or(0)];
    bitmap.read_at(0, &mut bytes)?;
    let mut free: u32 = 0;
    for block in 0..total {
        let byte = bytes.get(usize::try_from(block >> 3).unwrap_or(usize::MAX));
        if byte.is_some_and(|b| b & (0x80 >> (block & 7)) == 0) {
            free = free.saturating_add(1);
        }
    }
    Ok(free)
}

impl HfsWrite {
    fn lock(&self) -> MutexGuard<'_, Volume> {
        self.volume.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn read(&self) -> RwLockReadGuard<'_, Hfs> {
        self.reader.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the volume has been written since the mount (or since
    /// [`close`](FileSystemWrite::close)): its bit 8 is clear on disk.
    pub fn is_dirty(&self) -> bool {
        self.lock().dirty
    }
}

impl FileSystem for HfsWrite {
    fn info(&self) -> VolumeInfo {
        self.read().info()
    }

    fn root(&self) -> NodeId {
        self.read().root()
    }

    fn capabilities(&self) -> Option<&'static Capabilities> {
        self.read().capabilities()
    }

    /// The mount passed every check. After a write failed the volume is left marked as not
    /// cleanly unmounted.
    fn health(&self) -> VolumeHealth {
        let failed = match self.volume.try_lock() {
            Ok(volume) => volume.failed,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner().failed,
            Err(std::sync::TryLockError::WouldBlock) => false,
        };
        if failed {
            VolumeHealth::refused(HealthFlag::Dirty)
        } else {
            VolumeHealth::clean()
        }
    }

    fn metadata(&self, node: NodeId) -> Result<Metadata> {
        self.read().metadata(node)
    }

    fn lookup(&self, dir: NodeId, name: &str) -> Result<Option<NodeId>> {
        self.read().lookup(dir, name)
    }

    fn read_dir(&self, dir: NodeId) -> Result<Box<dyn DirStream>> {
        self.read().read_dir(dir)
    }

    fn extents(&self, node: NodeId, stream: Stream) -> Result<Vec<Extent>> {
        self.read().extents(node, stream)
    }

    fn open(&self, node: NodeId, stream: Stream) -> Result<Arc<dyn BlockSource>> {
        self.read().open(node, stream)
    }

    fn allocation_map(&self, buckets: usize) -> Result<AllocationMap> {
        self.read().allocation_map(buckets)
    }

    fn scan(&self, visit: &mut dyn FnMut(ScanEntry<'_>) -> ControlFlow<()>) -> Result<ScanSummary> {
        self.read().scan(visit)
    }

    fn identity(&self) -> Option<VolumeIdentity> {
        self.read().identity()
    }

    fn writer(&self) -> Option<&dyn FileSystemWrite> {
        Some(self)
    }
}

impl FileSystemWrite for HfsWrite {
    fn write_support(&self, node: NodeId) -> WriteSupport {
        // A running operation holds the lock: it is not a failed writer, and
        // the answer must not wait for it.
        let failed = match self.volume.try_lock() {
            Ok(volume) => volume.failed,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner().failed,
            Err(std::sync::TryLockError::WouldBlock) => false,
        };
        if failed {
            return WriteSupport::none(FAILED_REASON);
        }
        let reader = self.read();
        let meta = match reader.metadata(node) {
            Ok(meta) => meta,
            Err(_) => return WriteSupport::none("the item is not on the volume"),
        };
        let no = |reason: &'static str| Allowed::No(Cow::Borrowed(reason));
        match meta.kind {
            NodeKind::Directory => {
                let root = node.0 == u64::from(ROOT_FOLDER_ID);
                let change = || if root { no(ROOT_REASON) } else { Allowed::Yes };
                WriteSupport {
                    create: Allowed::Yes,
                    rename: change(),
                    remove: change(),
                    overwrite: no("folders have no data to overwrite"),
                    ..WriteSupport::all()
                }
            }
            _ => {
                let locked = reader.file_of(node).is_ok_and(|f| f.locked());
                let change = || {
                    if locked {
                        no(LOCKED_REASON)
                    } else {
                        Allowed::Yes
                    }
                };
                WriteSupport {
                    create: no("only folders can hold items"),
                    rename: change(),
                    remove: change(),
                    overwrite: change(),
                    ..WriteSupport::all()
                }
            }
        }
    }

    fn create_dir(&self, parent: NodeId, name: &str, times: &NewTimes) -> Result<NodeId> {
        let mut volume = self.lock();
        volume.transact(&self.reader, &self.source, |v| {
            v.do_create_dir(parent, name, times)
        })
    }

    fn create_file(
        &self,
        parent: NodeId,
        name: &str,
        data: &mut dyn Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        let mut volume = self.lock();
        volume.transact(&self.reader, &self.source, |v| {
            v.do_create_file(parent, name, data, len, times, progress)
        })
    }

    fn overwrite(
        &self,
        node: NodeId,
        data: &mut dyn Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        let mut volume = self.lock();
        volume.transact(&self.reader, &self.source, |v| {
            v.do_overwrite(node, data, len, times, progress)
        })
    }

    fn rename(&self, node: NodeId, new_parent: NodeId, new_name: &str) -> Result<()> {
        let mut volume = self.lock();
        if volume.failed {
            return Err(refuse(FAILED_REASON));
        }
        // The same folder and name: nothing to write, not even a commit.
        if volume.rename_is_noop(node, new_parent, new_name)? {
            return Ok(());
        }
        volume.transact(&self.reader, &self.source, |v| {
            v.do_rename(node, new_parent, new_name)
        })
    }

    fn remove(&self, node: NodeId) -> Result<()> {
        let mut volume = self.lock();
        // The reader shows the last commit, which is the state now: every
        // operation commits before the lock is released.
        let catalog = self.read().catalog.clone();
        volume.transact(&self.reader, &self.source, |v| v.do_remove(node, &catalog))
    }

    fn check_name(&self, parent: NodeId, name: &str) -> Result<()> {
        let mut volume = self.lock();
        let folder = volume.folder(parent)?;
        volume.checked_name(folder.id, name).map(|_| ())
    }

    fn close(&self) -> Result<()> {
        self.lock().close()
    }
}
