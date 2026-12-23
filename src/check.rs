// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A structural checker for classic HFS volumes: [`check`].
//!
//! It reads the volume the way `fsck_hfs` does and reports what is wrong
//! instead of repairing it. It is the first of the two bars a written volume
//! must pass (the second is `fsck.hfs -fn`): both B-trees go through
//! [`verify_tree`] with the classic key orders; the catalog is checked for
//! threads, parents, valences, node ids and the volume's counters; and the
//! space is checked for forks that share a block, a bitmap that is not the
//! union of every fork plus the volume's own areas, and the free count.
//!
//! Everything read from the disk is hostile: every loop is bounded by a count
//! the structure itself carries and checked against its size, and a failing
//! read or an impossible value is a problem in the report, never a panic.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use atlas_hfsplus::alloc::Run;

use atlas_fs_core::error::Result;
use atlas_fs_core::io::block::BlockSource;
use atlas_hfsplus::btree::BTree;
use atlas_hfsplus::btree_write::verify_tree;
use atlas_hfsplus::extents::{ForkMap, ForkSource, ForkType, Geometry};

use crate::catalog::{CatalogKey, CatalogRecord, ROOT_FOLDER_ID, ROOT_PARENT_ID};
use crate::extents::{CATALOG_FILE_ID, EXTENTS_FILE_ID, EXTENTS_PER_RECORD, fork_map};
use crate::fork_write::{compare_extent_keys, runs_of};
use crate::mdb::{MDB_OFFSET, Mdb, MdbCopy, SECTOR, alternate_offset, block_area, read_mdb};
use crate::write::{ATTR_CLEAN, FILE_THREAD_EXISTS};

/// Most problems a report lists; the count of the rest is in `omitted`.
pub const MAX_PROBLEMS: usize = 100;

/// What [`check`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckReport {
    /// One line per problem, the first [`MAX_PROBLEMS`] of them.
    pub problems: Vec<String>,
    /// Problems found past the cap.
    pub omitted: u64,
    /// Files in the catalog.
    pub files: u64,
    /// Folders in the catalog, the root not counted.
    pub folders: u64,
    /// Allocation blocks the forks and the special files hold.
    pub used_blocks: u32,
    /// What the space check found, when the check got that far.
    space: Option<(u64, SpaceFaults)>,
    /// A B-tree or a special file cannot be read, or two owners share a block.
    broken: bool,
}

/// Where the volume bitmap and the free count disagree with what the volume holds. A
/// classic HFS volume has at most 65,535 blocks, which bounds the lists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SpaceFaults {
    /// Marked used in the bitmap, held by no fork and no structure.
    pub lost: Vec<Run>,
    /// Held by a fork or a structure, marked free.
    pub missing: Vec<Run>,
    /// `(header, bitmap)` free counts, when they differ.
    pub free_count: Option<(u32, u32)>,
}

impl SpaceFaults {
    pub(crate) fn is_empty(&self) -> bool {
        self.lost.is_empty() && self.missing.is_empty() && self.free_count.is_none()
    }
}

/// What a writer learns about a volume before it repairs anything on it.
#[derive(Debug)]
pub(crate) struct Survey {
    pub faults: SpaceFaults,
    /// The first problem that is not about space, or why the space could not
    /// be checked: nothing is freed on such a volume.
    pub damage: Option<String>,
    /// A B-tree or a special file cannot be read, or two owners share a block:
    /// the volume is not to be written.
    pub broken: bool,
}

/// [`check`], sorted into what a repair may fix and what it may not.
pub(crate) fn survey(source: Arc<dyn BlockSource>) -> Survey {
    let mut report = check(source);
    let broken = report.broken;
    match report.space.take() {
        Some((0, faults)) => Survey {
            faults,
            damage: None,
            broken,
        },
        other => Survey {
            faults: other.map(|(_, faults)| faults).unwrap_or_default(),
            damage: Some(
                report
                    .problems
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| "the check could not finish".to_owned()),
            ),
            broken,
        },
    }
}

/// Adds `block` to the stretches in `runs`; blocks come in ascending order.
fn extend(runs: &mut Vec<Run>, block: u32) {
    if let Some(last) = runs.last_mut()
        && last.start.saturating_add(last.count) == block
    {
        last.count = last.count.saturating_add(1);
    } else {
        runs.push(Run {
            start: block,
            count: 1,
        });
    }
}

impl CheckReport {
    /// True when nothing was found.
    pub fn is_clean(&self) -> bool {
        self.problems.is_empty() && self.omitted == 0
    }

    fn add(&mut self, problem: impl Into<String>) {
        if self.problems.len() < MAX_PROBLEMS {
            self.problems.push(problem.into());
        } else {
            self.omitted = self.omitted.saturating_add(1);
        }
    }
}

impl std::fmt::Display for CheckReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_clean() {
            return write!(
                f,
                "clean: {} files, {} folders, {} blocks used",
                self.files, self.folders, self.used_blocks
            );
        }
        for problem in &self.problems {
            writeln!(f, "{problem}")?;
        }
        if self.omitted > 0 {
            writeln!(f, "... and {} more", self.omitted)?;
        }
        Ok(())
    }
}

/// Checks the classic HFS volume in `source` (the whole volume, boot blocks
/// first). Never panics, whatever the bytes are.
///
/// `source` is an `Arc` rather than a plain reference because the B-tree
/// readers hold their source.
pub fn check(source: Arc<dyn BlockSource>) -> CheckReport {
    let mut report = CheckReport::default();
    if let Err(e) = run(&source, &mut report) {
        report.add(format!("the check stopped on an error: {e}"));
    }
    report
}

struct FolderInfo {
    parent: u32,
    name: Vec<u8>,
    valence: u16,
}

struct FileInfo {
    parent: u32,
    name: Vec<u8>,
    flags: u8,
    data_logical: u32,
    data_physical: u32,
    rsrc_logical: u32,
    rsrc_physical: u32,
    data_extents: crate::extents::HfsExtentRecord,
    rsrc_extents: crate::extents::HfsExtentRecord,
}

struct ThreadInfo {
    is_folder: bool,
    parent: u32,
    name: Vec<u8>,
}

fn show(name: &[u8]) -> String {
    let mut out = String::new();
    crate::encoding::Encoding::Roman.decode_into(name, &mut out);
    out
}

fn run(source: &Arc<dyn BlockSource>, report: &mut CheckReport) -> Result<()> {
    let located = match read_mdb(&**source) {
        Ok(located) => located,
        Err(e) => {
            report.add(format!("no valid master directory block: {e}"));
            return Ok(());
        }
    };
    if located.copy != MdbCopy::Primary {
        report.add("the master directory block at byte 1024 is damaged; the alternate is valid");
    }
    let mdb = located.mdb;
    if mdb.attributes & ATTR_CLEAN == 0 {
        report.add("the volume was not cleanly unmounted (drAtrb bit 8 is clear)");
    }
    check_alternate(&**source, &mdb, report);

    let geometry = mdb.geometry();
    let bs = u64::from(geometry.block_size);
    let area_len = u64::from(geometry.total_blocks).saturating_mul(bs);
    let area = Arc::new(block_area(Arc::clone(source), &mdb)?);
    if area.len() < area_len {
        report.add("the volume is shorter than its block count says");
    }
    let area: Arc<dyn BlockSource> = area;

    // The extents overflow tree.
    let Some(xt_map) = guard(
        report,
        "extents overflow file",
        fork_map(
            geometry,
            EXTENTS_FILE_ID,
            ForkType::Data,
            u64::from(mdb.xt_file_size),
            &mdb.xt_extents,
            None,
        ),
    ) else {
        return Ok(());
    };
    let Some(extents) = guard(
        report,
        "extents overflow B-tree",
        BTree::open(
            Arc::new(ForkSource::new(Arc::clone(&area), Arc::new(xt_map.clone()))),
            "extents overflow B-tree",
        ),
    ) else {
        return Ok(());
    };
    let extents_ok = guard(
        report,
        "extents overflow B-tree",
        verify_tree(&extents, compare_extent_keys),
    )
    .is_some();
    check_tree_size(
        report,
        "extents overflow",
        &extents,
        u64::from(mdb.xt_file_size),
    );

    // The catalog tree.
    let Some(ct_map) = guard(
        report,
        "catalog file",
        fork_map(
            geometry,
            CATALOG_FILE_ID,
            ForkType::Data,
            u64::from(mdb.ct_file_size),
            &mdb.ct_extents,
            if extents_ok { Some(&extents) } else { None },
        ),
    ) else {
        return Ok(());
    };
    let Some(catalog) = guard(
        report,
        "catalog B-tree",
        BTree::open(
            Arc::new(ForkSource::new(Arc::clone(&area), Arc::new(ct_map.clone()))),
            "catalog B-tree",
        ),
    ) else {
        return Ok(());
    };
    let catalog_ok = guard(
        report,
        "catalog B-tree",
        verify_tree(&catalog, crate::write::compare_catalog_key_bytes),
    )
    .is_some();
    check_tree_size(report, "catalog", &catalog, u64::from(mdb.ct_file_size));

    let mut forks = Forks::new(geometry);
    forks.add(
        "extents overflow file",
        EXTENTS_FILE_ID,
        ForkType::Data,
        &xt_map,
        report,
    );
    forks.add(
        "catalog file",
        CATALOG_FILE_ID,
        ForkType::Data,
        &ct_map,
        report,
    );

    if catalog_ok && extents_ok {
        walk_catalog(&catalog, &extents, &mdb, geometry, &mut forks, report)?;
    }
    forks.check_overflow_records(&extents, extents_ok, report)?;
    check_space(&**source, &mdb, &forks, report)?;
    Ok(())
}

/// The value of a result, or a problem in the report.
fn guard<T>(report: &mut CheckReport, what: &str, result: Result<T>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(e) => {
            report.add(format!("{what}: {e}"));
            report.broken = true;
            None
        }
    }
}

fn check_tree_size(report: &mut CheckReport, what: &str, tree: &BTree, file_size: u64) {
    let h = tree.header();
    let nodes = u64::from(h.total_nodes).saturating_mul(u64::from(h.node_size));
    if nodes != file_size {
        report.add(format!(
            "the {what} file is {file_size} bytes but its {} nodes of {} bytes make {nodes}",
            h.total_nodes, h.node_size
        ));
    }
}

/// The alternate master directory block: valid, and describing the same
/// special files.
fn check_alternate(source: &dyn BlockSource, mdb: &Mdb, report: &mut CheckReport) {
    let Some(offset) = alternate_offset(source.len()) else {
        report.add("the volume is too small for an alternate master directory block");
        return;
    };
    let mut sector = [0u8; 512];
    if let Err(e) = source.read_at(offset, &mut sector) {
        report.add(format!(
            "the alternate master directory block cannot be read: {e}"
        ));
        return;
    }
    let Some(alt) = Mdb::parse(&sector) else {
        report.add("the alternate master directory block is short");
        return;
    };
    if alt.signature != crate::mdb::SIGNATURE {
        report.add("the alternate master directory block has no signature");
        return;
    }
    if alt.total_blocks != mdb.total_blocks
        || alt.block_size != mdb.block_size
        || alt.xt_extents != mdb.xt_extents
        || alt.xt_file_size != mdb.xt_file_size
        || alt.ct_extents != mdb.ct_extents
        || alt.ct_file_size != mdb.ct_file_size
    {
        report.add("the alternate master directory block describes other special files");
    }
}

/// Every fork's blocks, claimed one by one.
struct Forks {
    geometry: Geometry,
    /// Block to the first claimant's description.
    owner: HashMap<u32, String>,
    claimed: Vec<bool>,
    used: u32,
    /// `(file id, fork type byte, fork-relative start block)` of every
    /// overflow record the forks need, with the record's runs.
    overflow: HashMap<(u32, u8, u16), Vec<(u32, u32)>>,
}

impl Forks {
    fn new(geometry: Geometry) -> Self {
        Self {
            geometry,
            owner: HashMap::new(),
            claimed: vec![false; usize::try_from(geometry.total_blocks).unwrap_or(0)],
            used: 0,
            overflow: HashMap::new(),
        }
    }

    /// Claims the runs of `map` for `who`.
    fn add(&mut self, who: &str, id: u32, fork: ForkType, map: &ForkMap, report: &mut CheckReport) {
        let runs = runs_of(map);
        let mut mapped: u32 = 0;
        let fork_byte = match fork {
            ForkType::Data => 0u8,
            ForkType::Resource => 0xFF,
        };
        for (i, chunk) in runs.chunks(EXTENTS_PER_RECORD).enumerate() {
            if i > 0
                && let Ok(first) = u16::try_from(mapped)
            {
                self.overflow.insert(
                    (id, fork_byte, first),
                    chunk.iter().map(|r| (r.start, r.count)).collect(),
                );
            }
            for run in chunk {
                mapped = mapped.saturating_add(run.count);
            }
        }
        for run in runs {
            let end = run.start.saturating_add(run.count);
            for block in run.start..end.min(self.geometry.total_blocks) {
                let Some(slot) = usize::try_from(block)
                    .ok()
                    .and_then(|i| self.claimed.get_mut(i))
                else {
                    continue;
                };
                if *slot {
                    let first = self.owner.get(&block).map_or("?", String::as_str);
                    report.add(format!("block {block} is used by {who} and by {first}"));
                    report.broken = true;
                } else {
                    *slot = true;
                    self.used = self.used.saturating_add(1);
                    self.owner.insert(block, who.to_owned());
                }
            }
        }
    }

    /// Every record of the extents tree belongs to a fork that needs it, and
    /// says what the fork says.
    fn check_overflow_records(
        &self,
        extents: &BTree,
        extents_ok: bool,
        report: &mut CheckReport,
    ) -> Result<()> {
        if !extents_ok {
            return Ok(());
        }
        let limit = u64::from(extents.header().leaf_records).saturating_add(1);
        let mut seen: u64 = 0;
        let mut cursor = extents.first()?;
        while let Some(record) = cursor.next_record()? {
            seen = seen.saturating_add(1);
            if seen > limit {
                report.add("the extents overflow tree has more records than its header says");
                break;
            }
            let Some(key) = crate::extents::ExtentKey::parse(record.key) else {
                report.add("an extents overflow record has a short key");
                continue;
            };
            let id = (key.file_id, key.fork_type, key.start_block);
            match self.overflow.get(&id) {
                None => report.add(format!(
                    "extents overflow record of file {} (fork {:#04x}, from block {}) belongs to no fork",
                    key.file_id, key.fork_type, key.start_block
                )),
                Some(runs) => {
                    let stored = crate::extents::parse_extent_record(record.data);
                    let want: Vec<(u32, u32)> = stored
                        .iter()
                        .flatten()
                        .take_while(|e| e.block_count != 0)
                        .map(|e| (u32::from(e.start_block), u32::from(e.block_count)))
                        .collect();
                    if &want != runs {
                        report.add(format!(
                            "extents overflow record of file {} from block {} disagrees with the fork",
                            key.file_id, key.start_block
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Walks the catalog: items, threads, parents, valences, ids and counters;
/// then claims every file's blocks.
fn walk_catalog(
    catalog: &BTree,
    extents: &BTree,
    mdb: &Mdb,
    geometry: Geometry,
    forks: &mut Forks,
    report: &mut CheckReport,
) -> Result<()> {
    let mut folders: HashMap<u32, FolderInfo> = HashMap::new();
    let mut files: HashMap<u32, FileInfo> = HashMap::new();
    let mut threads: HashMap<u32, ThreadInfo> = HashMap::new();

    let limit = u64::from(catalog.header().leaf_records).saturating_add(1);
    let mut seen: u64 = 0;
    let mut cursor = catalog.first()?;
    while let Some(record) = cursor.next_record()? {
        seen = seen.saturating_add(1);
        if seen > limit {
            report.add("the catalog has more records than its header says");
            break;
        }
        let Some(key) = CatalogKey::parse(record.key) else {
            report.add("a catalog record has a malformed key");
            continue;
        };
        let parsed = match CatalogRecord::parse(record.data) {
            Ok(parsed) => parsed,
            Err(e) => {
                report.add(format!(
                    "the catalog record of {:?} in folder {} is damaged: {e:?}",
                    show(key.name),
                    key.parent_id
                ));
                continue;
            }
        };
        match parsed {
            CatalogRecord::Folder(f) => {
                if key.name.is_empty() {
                    report.add(format!("folder {} has a key with no name", f.folder_id));
                }
                let info = FolderInfo {
                    parent: key.parent_id,
                    name: key.name.to_vec(),
                    valence: f.valence,
                };
                if folders.insert(f.folder_id, info).is_some() || files.contains_key(&f.folder_id) {
                    report.add(format!("catalog id {} is used by two items", f.folder_id));
                }
            }
            CatalogRecord::File(f) => {
                if key.name.is_empty() {
                    report.add(format!("file {} has a key with no name", f.file_id));
                }
                let info = FileInfo {
                    parent: key.parent_id,
                    name: key.name.to_vec(),
                    flags: f.flags,
                    data_logical: f.data_logical,
                    data_physical: f.data_physical,
                    rsrc_logical: f.rsrc_logical,
                    rsrc_physical: f.rsrc_physical,
                    data_extents: f.data_extents,
                    rsrc_extents: f.rsrc_extents,
                };
                if files.insert(f.file_id, info).is_some() || folders.contains_key(&f.file_id) {
                    report.add(format!("catalog id {} is used by two items", f.file_id));
                }
            }
            CatalogRecord::FolderThread(t) | CatalogRecord::FileThread(t) => {
                let is_folder = t.kind == crate::catalog::ThreadKind::Folder;
                if !key.name.is_empty() {
                    report.add(format!("thread {} has a key with a name", key.parent_id));
                }
                let info = ThreadInfo {
                    is_folder,
                    parent: t.parent_id,
                    name: t.name,
                };
                if threads.insert(key.parent_id, info).is_some() {
                    report.add(format!("catalog id {} has two threads", key.parent_id));
                }
            }
        }
    }

    // The root.
    match folders.get(&ROOT_FOLDER_ID) {
        None => report.add("the root folder has no record"),
        Some(root) if root.parent != ROOT_PARENT_ID => {
            report.add("the root folder's key is not under parent id 1");
        }
        Some(_) => {}
    }

    // Parents, threads, ids.
    let mut valence: HashMap<u32, u64> = HashMap::new();
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    let (mut root_files, mut root_dirs) = (0u64, 0u64);
    for (&id, f) in &folders {
        if id >= mdb.next_cnid {
            report.add(format!(
                "folder {id} is at or past the next catalog id ({})",
                mdb.next_cnid
            ));
        }
        if id != ROOT_FOLDER_ID {
            match folders.get(&f.parent) {
                Some(_) => {
                    let count = valence.entry(f.parent).or_insert(0);
                    *count = count.saturating_add(1);
                    children.entry(f.parent).or_default().push(id);
                    if f.parent == ROOT_FOLDER_ID {
                        root_dirs = root_dirs.saturating_add(1);
                    }
                }
                None => report.add(format!(
                    "folder {id} ({:?}) is in {}, which is not a folder",
                    show(&f.name),
                    f.parent
                )),
            }
        }
        match threads.get(&id) {
            Some(t) if t.is_folder && t.parent == f.parent && t.name == f.name => {}
            Some(_) => report.add(format!(
                "the thread of folder {id} does not match its record"
            )),
            None => report.add(format!("folder {id} ({:?}) has no thread", show(&f.name))),
        }
    }
    for (&id, f) in &files {
        if id >= mdb.next_cnid {
            report.add(format!(
                "file {id} is at or past the next catalog id ({})",
                mdb.next_cnid
            ));
        }
        if folders.contains_key(&f.parent) {
            let count = valence.entry(f.parent).or_insert(0);
            *count = count.saturating_add(1);
            if f.parent == ROOT_FOLDER_ID {
                root_files = root_files.saturating_add(1);
            }
        } else {
            report.add(format!(
                "file {id} ({:?}) is in {}, which is not a folder",
                show(&f.name),
                f.parent
            ));
        }
        match threads.get(&id) {
            Some(t) if !t.is_folder && t.parent == f.parent && t.name == f.name => {}
            Some(_) => report.add(format!("the thread of file {id} does not match its record")),
            None if f.flags & FILE_THREAD_EXISTS != 0 => {
                report.add(format!("file {id} ({:?}) has no thread", show(&f.name)));
            }
            None => {}
        }
        if f.flags & FILE_THREAD_EXISTS == 0 && threads.contains_key(&id) {
            report.add(format!(
                "file {id} has a thread but its flag says it has none"
            ));
        }
    }
    for &id in threads.keys() {
        if !folders.contains_key(&id) && !files.contains_key(&id) {
            report.add(format!("the thread of id {id} belongs to no item"));
        }
    }

    // Valences.
    for (&id, f) in &folders {
        let counted = valence.get(&id).copied().unwrap_or(0);
        if u64::from(f.valence) != counted {
            report.add(format!(
                "folder {id} ({:?}) says it holds {} items but holds {counted}",
                show(&f.name),
                f.valence
            ));
        }
    }

    // Every folder is reachable from the root (no loops, no orphans).
    let mut reached: HashSet<u32> = HashSet::new();
    let mut queue = vec![ROOT_FOLDER_ID];
    // Bounded: a folder is queued once, and there are `folders.len()` of them.
    while let Some(id) = queue.pop() {
        if !reached.insert(id) {
            continue;
        }
        if let Some(kids) = children.get(&id) {
            queue.extend(kids.iter().copied());
        }
    }
    if folders.contains_key(&ROOT_FOLDER_ID) {
        let lost = folders.keys().filter(|id| !reached.contains(id)).count();
        if lost > 0 {
            report.add(format!("{lost} folders cannot be reached from the root"));
        }
    }

    // Counters.
    let folder_total = u64::try_from(folders.len().saturating_sub(1)).unwrap_or(u64::MAX);
    let file_total = u64::try_from(files.len()).unwrap_or(u64::MAX);
    report.files = file_total;
    report.folders = folder_total;
    if u64::from(mdb.dir_count) != folder_total {
        report.add(format!(
            "drDirCnt is {} but the catalog has {folder_total} folders",
            mdb.dir_count
        ));
    }
    if u64::from(mdb.file_count) != file_total {
        report.add(format!(
            "drFilCnt is {} but the catalog has {file_total} files",
            mdb.file_count
        ));
    }
    if u64::from(mdb.root_file_count) != root_files {
        report.add(format!(
            "drNmFls is {} but the root holds {root_files} files",
            mdb.root_file_count
        ));
    }
    if u64::from(mdb.root_dir_count) != root_dirs {
        report.add(format!(
            "drNmRtDirs is {} but the root holds {root_dirs} folders",
            mdb.root_dir_count
        ));
    }

    // The files' blocks.
    let bs = u64::from(geometry.block_size);
    for (&id, f) in &files {
        let who = format!("file {id} ({:?})", show(&f.name));
        for (fork, logical, physical, first) in [
            (
                ForkType::Data,
                f.data_logical,
                f.data_physical,
                &f.data_extents,
            ),
            (
                ForkType::Resource,
                f.rsrc_logical,
                f.rsrc_physical,
                &f.rsrc_extents,
            ),
        ] {
            let name = match fork {
                ForkType::Data => "data fork",
                ForkType::Resource => "resource fork",
            };
            if u64::from(physical) < u64::from(logical) {
                report.add(format!(
                    "{who}: the {name} is {logical} bytes but its physical size is {physical}"
                ));
            }
            if !u64::from(physical).is_multiple_of(bs) {
                report.add(format!(
                    "{who}: the {name}'s physical size {physical} is not whole blocks"
                ));
            }
            match fork_map(geometry, id, fork, u64::from(logical), first, Some(extents)) {
                Ok(map) => {
                    let mapped: u64 = runs_of(&map).iter().map(|r| u64::from(r.count)).sum();
                    if mapped.saturating_mul(bs) < u64::from(physical) {
                        report.add(format!(
                            "{who}: the {name} claims {physical} bytes but its extents map fewer"
                        ));
                    }
                    forks.add(&format!("{who} {name}"), id, fork, &map, report);
                }
                Err(e) => report.add(format!("{who}: the {name} cannot be mapped: {e}")),
            }
        }
    }
    Ok(())
}

/// The bitmap against the claimed blocks, and the free count.
fn check_space(
    source: &dyn BlockSource,
    mdb: &Mdb,
    forks: &Forks,
    report: &mut CheckReport,
) -> Result<()> {
    report.used_blocks = forks.used;
    let total = mdb.total_blocks;
    let len = mdb.bitmap_len();
    let offset = mdb.bitmap_offset();
    if offset < MDB_OFFSET.saturating_add(SECTOR) {
        report.add("the volume bitmap starts inside the boot blocks or the master directory block");
    }
    if offset.saturating_add(len) > source.len() {
        report.add("the volume bitmap lies outside the volume");
        return Ok(());
    }
    let mut bitmap = vec![0u8; usize::try_from(len).unwrap_or(0)];
    source.read_at(offset, &mut bitmap)?;

    // Blocks the volume's own areas touch must be marked used.
    let bs = u64::from(mdb.block_size);
    let area_start = mdb.alloc_start();
    let mut structural = vec![false; usize::from(total)];
    let tail = alternate_offset(source.len()).unwrap_or(source.len());
    for (lo, hi) in [
        (0, MDB_OFFSET.saturating_add(SECTOR)),
        (offset, offset.saturating_add(len)),
        (tail, source.len()),
    ] {
        if hi <= area_start || bs == 0 {
            continue;
        }
        let first = lo.saturating_sub(area_start).checked_div(bs).unwrap_or(0);
        let last = hi.saturating_sub(area_start).div_ceil(bs);
        let last = last.min(u64::from(total));
        let mut block = first;
        // Bounded by the block count.
        while block < last {
            if let Some(slot) = usize::try_from(block)
                .ok()
                .and_then(|i| structural.get_mut(i))
            {
                *slot = true;
            }
            block = block.saturating_add(1);
        }
    }

    let others = u64::try_from(report.problems.len())
        .unwrap_or(u64::MAX)
        .saturating_add(report.omitted);
    let mut faults = SpaceFaults::default();
    let mut free: u32 = 0;
    let mut wrong: u32 = 0;
    for block in 0..u32::from(total) {
        let index = usize::try_from(block).unwrap_or(usize::MAX);
        let used_in_bitmap = bitmap
            .get(usize::try_from(block >> 3).unwrap_or(usize::MAX))
            .is_some_and(|b| b & (0x80 >> (block & 7)) != 0);
        if !used_in_bitmap {
            free = free.saturating_add(1);
        }
        let wanted = forks.claimed.get(index).copied() == Some(true)
            || structural.get(index).copied() == Some(true);
        if used_in_bitmap != wanted {
            if wanted {
                extend(&mut faults.missing, block);
            } else {
                extend(&mut faults.lost, block);
            }
            wrong = wrong.saturating_add(1);
            if wrong <= 10 {
                report.add(if wanted {
                    format!("block {block} is in use but the bitmap marks it free")
                } else {
                    format!("block {block} is marked used in the bitmap but no fork holds it")
                });
            }
        }
    }
    if wrong > 10 {
        report.add(format!(
            "... {} more blocks disagree with the bitmap",
            wrong.saturating_sub(10)
        ));
    }
    if u32::from(mdb.free_blocks) != free {
        report.add(format!(
            "drFreeBks is {} but the bitmap has {free} free blocks",
            mdb.free_blocks
        ));
        faults.free_count = Some((u32::from(mdb.free_blocks), free));
    }
    report.space = Some((others, faults));
    Ok(())
}
