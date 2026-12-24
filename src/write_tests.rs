// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Tests of the writable mount ([`crate::write`]) and the checker
//! ([`crate::check`]): the refusals, names, a failed or cancelled operation
//! leaving the image as it was, a long sequence that splits and grows the
//! catalog, and (ignored, needs WSL with `hfsprogs`) the outside checker.

use std::collections::BTreeMap;
use std::io::Read;
use std::ops::ControlFlow;
use std::sync::Arc;

use atlas_fs_core::error::Error;
use atlas_fs_core::fs::WriteVerdict;
use atlas_fs_core::fs::{
    DirBatch, DirProgress, FileSystem, FileSystemWrite, NewTimes, NodeId, NodeKind, Stream,
    Timestamp,
};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemSource, MemTarget};

use crate::check::check;
use crate::mdb::Mdb;
use crate::test_volume::VolumeBuilder;
use crate::write::{HfsWrite, WriteOptions, mount_writable};

#[path = "native_tests.rs"]
mod native_tests;

const ROOT: NodeId = NodeId(2);
/// The fixed clock of the tests.
const NOW_UNIX: i64 = 1_700_000_000;
const OFFSET: i32 = 3600;

fn opts() -> WriteOptions {
    WriteOptions {
        utc_offset_secs: OFFSET,
        repair: None,
        now: Arc::new(|| Timestamp::from_unix(NOW_UNIX, 0)),
    }
}

/// A volume with `spare` free blocks, one folder and one file in it, and the
/// clump sizes of the two trees set to `clump` bytes (patched into both
/// copies of the master directory block).
fn base(block_size: u32, spare: u32, clump: u32) -> Vec<u8> {
    base_with(block_size, spare, clump, 0)
}

/// [`base`] with `extra` more files in the folder, so the catalog is bigger.
fn base_with(block_size: u32, spare: u32, clump: u32, extra: u32) -> Vec<u8> {
    let mut b = VolumeBuilder::new("Atlas");
    b.block_size(block_size).spare_blocks(spare);
    b.folder(2, "Docs", 16);
    b.file(16, "ReadMe", 17, crate::test_volume::FileSpec::new(1000));
    for i in 0..extra {
        b.file(
            16,
            &format!("extra {i:03}"),
            100 + i,
            crate::test_volume::FileSpec::new(100),
        );
    }
    let mut image = b.build();
    let end = image.len();
    for at in [1024, end - 1024] {
        image[at + 74..at + 78].copy_from_slice(&clump.to_be_bytes());
        image[at + 78..at + 82].copy_from_slice(&clump.to_be_bytes());
    }
    image
}

fn mdb_of(image: &[u8]) -> Mdb {
    Mdb::parse(&image[1024..]).expect("mdb")
}

fn mount(image: Vec<u8>) -> (Arc<MemTarget>, HfsWrite) {
    let target = Arc::new(MemTarget::new(image));
    if let Ok(reader) = crate::mount(target.clone()) {
        // What the write mount accepts, health() said it would.
        assert_eq!(reader.health().write, WriteVerdict::Allowed);
    }
    let fs = mount_writable(target.clone(), opts()).expect("mount_writable");
    assert_eq!(fs.health().write, WriteVerdict::Allowed);
    assert!(fs.capabilities().is_some());
    (target, fs)
}

fn refusal(image: Vec<u8>) -> String {
    let target = Arc::new(MemTarget::new(image.clone()));
    let result = mount_writable(target.clone(), opts());
    assert_eq!(target.snapshot(), image, "a refused mount wrote something");
    match result {
        Err(Error::ReadOnly { reason }) => {
            // health() says so too, except for what only reading the bitmap and the trees
            // for editing finds.
            let deep = [
                "bitmap marks block",
                "B-tree is not one",
                "allocation file is not one",
            ]
            .iter()
            .any(|w| reason.contains(w));
            if let Ok(reader) = crate::mount(Arc::new(MemSource::new(image))) {
                let health = reader.health();
                assert!(
                    deep || matches!(health.write, WriteVerdict::Refused(_)),
                    "{reason}: {health:?}"
                );
            }
            reason.into_owned()
        }
        Err(other) => panic!("expected ReadOnly, got {other:?}"),
        Ok(_) => panic!("the mount was not refused"),
    }
}

fn dir(fs: &HfsWrite, parent: NodeId, name: &str) -> NodeId {
    fs.create_dir(parent, name, &NewTimes::default())
        .unwrap_or_else(|e| panic!("create_dir {name:?}: {e}"))
}

fn file(fs: &HfsWrite, parent: NodeId, name: &str, data: &[u8]) -> NodeId {
    fs.create_file(
        parent,
        name,
        &mut &data[..],
        data.len() as u64,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
    .unwrap_or_else(|e| panic!("create_file {name:?}: {e}"))
}

fn bytes_of(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            (i as u8)
                .wrapping_mul(31)
                .wrapping_add(seed)
                .wrapping_add((i >> 8) as u8)
        })
        .collect()
}

/// `(name, kind, size)` of every entry of `dir`, by name.
fn list(fs: &dyn FileSystem, dir: NodeId) -> BTreeMap<String, (NodeId, NodeKind, Option<u64>)> {
    let mut stream = fs.read_dir(dir).expect("read_dir");
    let mut batch = DirBatch::new();
    let mut out = BTreeMap::new();
    loop {
        batch.clear();
        let progress = stream.next_batch(&mut batch, 64).expect("next_batch");
        for e in batch.iter() {
            assert!(
                out.insert(e.name.to_owned(), (e.node, e.kind, e.size))
                    .is_none()
            );
        }
        if progress == DirProgress::Done {
            return out;
        }
    }
}

fn read_all(fs: &dyn FileSystem, node: NodeId) -> Vec<u8> {
    let src = fs.open(node, Stream::Data).expect("open");
    let mut out = vec![0u8; src.len() as usize];
    src.read_at(0, &mut out).expect("read");
    out
}

fn assert_clean(image: &[u8]) {
    let report = check(Arc::new(MemSource::new(image.to_vec())));
    assert!(report.is_clean(), "check found problems:\n{report}");
}

// ---------------------------------------------------------------------
// Refusals.
// ---------------------------------------------------------------------

#[test]
fn the_base_volume_is_clean_and_mounts() {
    let image = base(512, 200, 4096);
    assert_clean(&image);
    let (_, fs) = mount(image);
    assert!(!fs.is_dirty());
    assert!(fs.writer().is_some());
}

#[test]
fn each_refusal_says_why_and_writes_nothing() {
    let image = base_with(512, 200, 4096, 60);
    let mdb = mdb_of(&image);
    let alloc_start = mdb.alloc_start() as usize;
    let bs = mdb.block_size as usize;
    let attr = 1024 + 10;

    let mut hw = image.clone();
    hw[attr..attr + 2].copy_from_slice(&(mdb.attributes | 0x0080).to_be_bytes());
    assert!(refusal(hw).contains("hardware"));

    let mut sw = image.clone();
    sw[attr..attr + 2].copy_from_slice(&(mdb.attributes | 0x8000).to_be_bytes());
    assert!(refusal(sw).contains("software"));

    let mut dirty = image.clone();
    dirty[attr..attr + 2].copy_from_slice(&(mdb.attributes & !0x0100).to_be_bytes());
    assert!(refusal(dirty).contains("not cleanly unmounted"));

    let mut wrapped = image.clone();
    wrapped[1024 + 124..1024 + 126].copy_from_slice(&0x482Bu16.to_be_bytes());
    assert!(refusal(wrapped).contains("HFS Plus"));

    // Shorter than the block count: the last blocks are cut off (the
    // alternate master directory block goes with them, so the primary is used).
    let mut short = image.clone();
    short.truncate(alloc_start + bs * (mdb.total_blocks as usize - 10));
    assert!(refusal(short).contains("shorter"));

    // One more block than the volume has: it would reach over the alternate
    // master directory block.
    let mut over = image.clone();
    over[1024 + 18..1024 + 20].copy_from_slice(&(mdb.total_blocks + 1).to_be_bytes());
    assert!(refusal(over).contains("alternate"));

    // The bitmap marks free the first block of the catalog, of the extents
    // file, and a block of the catalog's overflow extents.
    let bitmap_at = 3 * 512;
    let ct_first = mdb.ct_extents[0].start_block as usize;
    let xt_first = mdb.xt_extents[0].start_block as usize;
    let overflow = {
        let target = Arc::new(MemTarget::new(image.clone()));
        let fs = mount_writable(target, opts()).unwrap();
        let reader = fs.extents(ROOT, Stream::Data);
        drop(reader);
        // The catalog has five runs: the fourth is in the overflow tree.
        let ct = crate::extents::fork_map(
            mdb.geometry(),
            4,
            atlas_hfsplus::extents::ForkType::Data,
            u64::from(mdb.ct_file_size),
            &mdb.ct_extents,
            Some(
                &atlas_hfsplus::btree::BTree::open(
                    Arc::new(atlas_hfsplus::extents::ForkSource::new(
                        Arc::new(
                            crate::mdb::block_area(Arc::new(MemSource::new(image.clone())), &mdb)
                                .unwrap(),
                        ),
                        Arc::new(
                            crate::extents::fork_map(
                                mdb.geometry(),
                                3,
                                atlas_hfsplus::extents::ForkType::Data,
                                u64::from(mdb.xt_file_size),
                                &mdb.xt_extents,
                                None,
                            )
                            .unwrap(),
                        ),
                    )),
                    "extents overflow B-tree",
                )
                .unwrap(),
            ),
        )
        .unwrap();
        let runs: Vec<_> = ct.runs().collect();
        assert!(
            runs.len() > 3,
            "the fixture's catalog has an overflow extent"
        );
        runs[3].1.start_block as usize
    };
    for block in [ct_first, xt_first, overflow] {
        let mut free = image.clone();
        free[bitmap_at + block / 8] &= !(0x80 >> (block % 8));
        let reason = refusal(free);
        assert!(reason.contains(&format!("block {block}")), "{reason}");
    }

    // A catalog whose header claims more nodes than the file has.
    let mut tree = image.clone();
    let header = alloc_start + ct_first * bs;
    tree[header + 14 + 22..header + 14 + 26].copy_from_slice(&0xFFFFu32.to_be_bytes());
    assert!(refusal(tree).contains("catalog"));

    // And a volume that is fine after all.
    drop(mount(image));
}

// ---------------------------------------------------------------------
// Names.
// ---------------------------------------------------------------------

#[test]
fn names_follow_the_classic_rules() {
    let (_, fs) = mount(base(512, 200, 4096));
    let invalid = |name: &str| matches!(fs.check_name(ROOT, name), Err(Error::InvalidName { .. }));
    let long31 = "n".repeat(31);
    assert!(fs.check_name(ROOT, &long31).is_ok());
    assert!(invalid(&"n".repeat(32)));
    assert!(invalid(""));
    assert!(invalid("a:b"));
    assert!(invalid("a\0b"));
    assert!(invalid("snow \u{2603}man"), "not in Mac OS Roman");
    // 31 bytes of Mac OS Roman, two bytes each in UTF-8.
    assert!(fs.check_name(ROOT, &"\u{e9}".repeat(31)).is_ok());
    assert!(invalid(&"\u{e9}".repeat(32)));

    let id = dir(&fs, ROOT, &long31);
    assert_eq!(fs.lookup(ROOT, &long31).unwrap(), Some(id));
    dir(&fs, ROOT, "abc");
    match fs.check_name(ROOT, "ABC") {
        Err(Error::AlreadyExists { name }) => assert_eq!(name, "ABC"),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        fs.create_dir(ROOT, "abc", &NewTimes::default()),
        Err(Error::AlreadyExists { .. })
    ));
    // The accent counts: the order is diacritic-sensitive.
    assert!(fs.check_name(ROOT, "abc\u{e9}").is_ok());
    // A file is not a folder.
    let f = file(&fs, ROOT, "f", b"x");
    assert!(matches!(
        fs.create_dir(f, "inside", &NewTimes::default()),
        Err(Error::NotADirectory { .. })
    ));
    assert!(matches!(
        fs.create_dir(NodeId(9999), "x", &NewTimes::default()),
        Err(Error::NotFound { .. })
    ));
}

#[test]
fn write_support_says_what_is_allowed() {
    let (_, fs) = mount(base(512, 200, 4096));
    // The root can have items made in it and nothing else.
    let w = fs.write_support(ROOT);
    assert!(w.create.is_yes());
    assert!(!w.rename.is_yes() && !w.remove.is_yes() && !w.overwrite.is_yes());
    // A folder: create, rename and remove; no data to overwrite.
    let w = fs.write_support(NodeId(16));
    assert!(w.create.is_yes() && w.rename.is_yes() && w.remove.is_yes());
    assert!(!w.overwrite.is_yes());
    // A file: everything but create.
    let readme = fs.lookup(NodeId(16), "ReadMe").unwrap().unwrap();
    let w = fs.write_support(readme);
    assert!(!w.create.is_yes());
    assert!(w.rename.is_yes() && w.remove.is_yes() && w.overwrite.is_yes());
    assert!(!fs.write_support(NodeId(12345)).create.is_yes());
    // A locked file says why.
    let mut b = VolumeBuilder::new("Atlas");
    b.block_size(512).spare_blocks(50);
    b.file(
        2,
        "Locked",
        20,
        crate::test_volume::FileSpec::new(10).locked(),
    );
    let (_, locked_fs) = mount(b.build());
    let locked = locked_fs.lookup(ROOT, "Locked").unwrap().unwrap();
    let w = locked_fs.write_support(locked);
    for allowed in [&w.rename, &w.remove, &w.overwrite] {
        match allowed {
            atlas_fs_core::fs::Allowed::No(reason) => {
                assert_eq!(reason.as_ref(), "the file is locked");
            }
            atlas_fs_core::fs::Allowed::Yes => panic!("a locked file allows a change"),
        }
    }
    // The root's reason is given, too.
    assert!(matches!(
        fs.write_support(ROOT).rename,
        atlas_fs_core::fs::Allowed::No(ref r) if r.contains("root")
    ));
}

// ---------------------------------------------------------------------
// Failures leave the image as it was.
// ---------------------------------------------------------------------

/// The byte positions two images differ at.
fn diff(a: &[u8], b: &[u8]) -> Vec<usize> {
    assert_eq!(a.len(), b.len());
    (0..a.len()).filter(|&i| a[i] != b[i]).collect()
}

#[test]
fn no_space_leaves_the_image_byte_equal() {
    let image = base(512, 100, 4096);
    let big = vec![7u8; 512 * 400];

    // The very first operation: nothing at all is written, not even the bit.
    let (target, fs) = mount(image.clone());
    let result = fs.create_file(
        ROOT,
        "big",
        &mut &big[..],
        big.len() as u64,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    );
    assert!(
        matches!(
            result,
            Err(Error::NoSpace {
                what: "volume full",
                ..
            })
        ),
        "{result:?}"
    );
    assert_eq!(target.snapshot(), image);
    assert!(!fs.is_dirty());

    // After another operation, too.
    dir(&fs, ROOT, "first");
    let before = target.snapshot();
    let result = fs.create_file(
        ROOT,
        "big",
        &mut &big[..],
        big.len() as u64,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    );
    assert!(matches!(result, Err(Error::NoSpace { .. })));
    assert_eq!(target.snapshot(), before);
    // The volume still works.
    file(&fs, ROOT, "small", &big[..512 * 10]);
    fs.close().unwrap();
    assert_clean(&target.snapshot());
}

#[test]
fn cancel_halfway_changes_only_data_blocks_and_the_dirty_bit() {
    let image = base(512, 4000, 4096);
    let mdb = mdb_of(&image);
    // Two pieces of 1 MiB: cancel after the first.
    let data = vec![9u8; 3 * 512 * 1024 / 2];
    let cancel = |fs: &HfsWrite| {
        let mut calls = 0;
        fs.create_file(
            ROOT,
            "cancelled",
            &mut &data[..],
            data.len() as u64,
            &NewTimes::default(),
            &mut |_| {
                calls += 1;
                ControlFlow::Break(())
            },
        )
    };
    let free_blocks: Vec<usize> = {
        let bitmap = &image[3 * 512..];
        (0..mdb.total_blocks as usize)
            .filter(|&b| bitmap[b / 8] & (0x80 >> (b % 8)) == 0)
            .collect()
    };
    let in_free_block = |at: usize| {
        at.checked_sub(mdb.alloc_start() as usize)
            .map(|o| o / 512)
            .is_some_and(|b| free_blocks.contains(&b))
    };

    // As the first operation: the data blocks and bit 8 of drAtrb.
    let (target, fs) = mount(image.clone());
    assert!(matches!(cancel(&fs), Err(Error::Cancelled)));
    for at in diff(&image, &target.snapshot()) {
        assert!(
            in_free_block(at) || (1024 + 10..1024 + 12).contains(&at),
            "byte {at} changed"
        );
    }
    assert!(fs.is_dirty());
    // The volume is still usable and checks clean once closed.
    file(&fs, ROOT, "after", b"hello");
    fs.close().unwrap();
    assert_clean(&target.snapshot());

    // As a later operation: the data blocks only.
    let (target, fs) = mount(image.clone());
    dir(&fs, ROOT, "first");
    let before = target.snapshot();
    assert!(matches!(cancel(&fs), Err(Error::Cancelled)));
    for at in diff(&before, &target.snapshot()) {
        assert!(in_free_block(at), "byte {at} changed");
    }
    fs.close().unwrap();
    assert_clean(&target.snapshot());
}

#[test]
fn a_reader_that_ends_early_is_an_error_and_rolls_back() {
    let (target, fs) = mount(base(512, 400, 4096));
    dir(&fs, ROOT, "first");
    let before = target.snapshot();
    let result = fs.create_file(
        ROOT,
        "short",
        &mut &[1u8, 2, 3][..],
        5000,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    );
    assert!(matches!(result, Err(Error::Io { .. })), "{result:?}");
    let free_before = mdb_of(&before).free_blocks;
    let after = target.snapshot();
    for at in diff(&before, &after) {
        assert!(at >= mdb_of(&before).alloc_start() as usize, "byte {at}");
    }
    fs.close().unwrap();
    let image = target.snapshot();
    assert_eq!(mdb_of(&image).free_blocks, free_before);
    assert_clean(&image);
}

// ---------------------------------------------------------------------
// A long sequence.
// ---------------------------------------------------------------------

fn run_sequence(block_size: u32) {
    let image = base(block_size, 9000 * 512 / block_size, 16 * 1024);
    let (target, fs) = mount(image);
    let mut expected: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut folders: Vec<(String, NodeId)> = vec![(String::new(), ROOT)];

    // Enough folders to split catalog leaves and add index levels.
    for i in 0..300u32 {
        let (path, parent) = folders[(i as usize * 7) % folders.len()].clone();
        let name = format!("Folder {i:03}");
        let id = dir(&fs, parent, &name);
        folders.push((format!("{path}/{name}"), id));
    }
    let bs = block_size as usize;
    let sizes = [0, 1, bs - 1, bs, bs + 1, 3 * 1024 * 1024 + 17];
    for (i, &size) in sizes.iter().enumerate() {
        let (path, parent) = folders[(i * 53) % folders.len()].clone();
        let name = format!("file {i}");
        let data = bytes_of(size, i as u8);
        file(&fs, parent, &name, &data);
        expected.insert(format!("{path}/{name}"), data);
    }
    // Many small files into one folder: more leaves, more overflow records.
    let (path, parent) = folders[5].clone();
    for i in 0..150usize {
        let name = format!("small {i:03}");
        let data = bytes_of(i * 13, i as u8);
        file(&fs, parent, &name, &data);
        expected.insert(format!("{path}/{name}"), data);
    }

    // Before close: the reader already shows everything, and the volume is dirty.
    assert!(fs.is_dirty());
    let root_list = list(&fs, ROOT);
    assert!(root_list.contains_key("Docs") && root_list.contains_key("Folder 000"));
    fs.close().unwrap();
    assert!(!fs.is_dirty());
    let image = target.snapshot();
    let report = check(Arc::new(MemSource::new(image.clone())));
    assert!(report.is_clean(), "{report}");
    assert_eq!(report.folders, 301);
    assert_eq!(report.files, 1 + sizes.len() as u64 + 150);

    // A read-only mount lists every item and reads every file back.
    let ro = crate::mount(Arc::new(MemSource::new(image.clone()))).expect("read-only mount");
    let mut seen = 0usize;
    let mut stack = vec![(String::new(), ROOT)];
    while let Some((path, dir_node)) = stack.pop() {
        for (name, (node, kind, _)) in list(&ro, dir_node) {
            let full = format!("{path}/{name}");
            match kind {
                NodeKind::Directory => stack.push((full, node)),
                _ => {
                    if let Some(want) = expected.get(&full) {
                        assert_eq!(&read_all(&ro, node), want, "{full}");
                        seen += 1;
                    }
                }
            }
        }
    }
    assert_eq!(seen, expected.len());

    // The tree grew a level and its file grew.
    let mdb = mdb_of(&image);
    assert!(
        mdb.ct_file_size
            > mdb_of(&base(block_size, 9000 * 512 / block_size, 16 * 1024)).ct_file_size
    );
    assert_eq!(mdb.attributes & 0x0100, 0x0100, "bit 8 is set again");

    // And it mounts writable again.
    let again = mount_writable(Arc::new(MemTarget::new(image)), opts());
    assert!(again.is_ok(), "{:?}", again.err());
}

#[test]
fn many_folders_and_files_check_clean_and_read_back() {
    run_sequence(512);
}

#[test]
fn the_same_with_larger_allocation_blocks() {
    run_sequence(2048);
}

#[test]
fn a_full_catalog_stops_with_no_space_and_keeps_the_volume_sound() {
    // A small volume with one-block clumps: the catalog grows a block at a
    // time (so in pieces) until the volume has no block left.
    let image = base(512, 300, 512);
    let (target, fs) = mount(image);
    let mut made = Vec::new();
    let mut stopped = None;
    for i in 0..3000u32 {
        let name = format!("Item {i:04}");
        match fs.create_dir(ROOT, &name, &NewTimes::default()) {
            Ok(_) => made.push(name),
            Err(e) => {
                stopped = Some(e);
                break;
            }
        }
    }
    let stopped = stopped.expect("the catalog should fill");
    assert!(
        matches!(stopped, Error::NoSpace { .. }),
        "stopped with {stopped:?} after {} folders",
        made.len()
    );
    // Nothing of the failed operation is visible, and everything else is.
    let listing = list(&fs, ROOT);
    for name in &made {
        assert!(listing.contains_key(name));
    }
    assert_eq!(listing.len(), made.len() + 1);
    fs.close().unwrap();
    assert_clean(&target.snapshot());
}

#[test]
fn dates_and_counters_follow_the_clock() {
    let (target, fs) = mount(base(512, 400, 4096));
    let t = Timestamp::from_unix(1_000_000_000, 0);
    let times = NewTimes {
        created: Some(t),
        modified: None,
    };
    let sub = fs.create_dir(ROOT, "Sub", &times).unwrap();
    let meta = fs.metadata(sub).unwrap();
    assert_eq!(
        meta.created.unwrap().unix_seconds(),
        1_000_000_000 + i64::from(OFFSET)
    );
    assert_eq!(
        meta.modified.unwrap().unix_seconds(),
        NOW_UNIX + i64::from(OFFSET)
    );
    fs.close().unwrap();
    let image = target.snapshot();
    let mdb = mdb_of(&image);
    assert_eq!(
        mdb.modify_date as i64,
        NOW_UNIX + i64::from(OFFSET) + 2_082_844_800
    );
    assert!(mdb.write_count >= 2);
    assert_eq!(mdb.next_cnid, 19);
    assert_eq!((mdb.dir_count, mdb.root_dir_count), (2, 2));
    assert_clean(&image);
}

#[test]
fn a_wrapping_catalog_id_is_refused() {
    let mut image = base(512, 400, 4096);
    for at in [1024, image.len() - 1024] {
        image[at + 30..at + 34].copy_from_slice(&u32::MAX.to_be_bytes());
    }
    let (target, fs) = mount(image);
    let before = target.snapshot();
    let result = fs.create_dir(ROOT, "x", &NewTimes::default());
    assert!(matches!(result, Err(Error::Unsupported(_))), "{result:?}");
    // The bit was cleared before the refusal; nothing else changed.
    for at in diff(&before, &target.snapshot()) {
        assert!((1024 + 10..1024 + 12).contains(&at), "byte {at} changed");
    }
}

#[test]
fn the_checker_finds_what_is_wrong() {
    let image = base(512, 200, 4096);
    assert_clean(&image);
    let mdb = mdb_of(&image);
    let patch = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut copy = image.clone();
        f(&mut copy);
        check(Arc::new(MemSource::new(copy)))
    };
    // Counters.
    let r = patch(&|i| i[1024 + 84..1024 + 88].copy_from_slice(&7u32.to_be_bytes()));
    assert!(r.problems.iter().any(|p| p.contains("drFilCnt")), "{r}");
    let r = patch(&|i| i[1024 + 34..1024 + 36].copy_from_slice(&5u16.to_be_bytes()));
    assert!(r.problems.iter().any(|p| p.contains("drFreeBks")), "{r}");
    let r = patch(&|i| i[1024 + 30..1024 + 34].copy_from_slice(&17u32.to_be_bytes()));
    assert!(
        r.problems.iter().any(|p| p.contains("next catalog id")),
        "{r}"
    );
    // A block marked used that no fork holds, and one in use but marked free.
    let r = patch(&|i| i[3 * 512 + 12] |= 0x08);
    assert!(
        r.problems.iter().any(|p| p.contains("no fork holds")),
        "{r}"
    );
    let first = mdb.ct_extents[0].start_block as usize;
    let r = patch(&|i| i[3 * 512 + first / 8] &= !(0x80 >> (first % 8)));
    assert!(
        r.problems.iter().any(|p| p.contains("marks it free")),
        "{r}"
    );
    // The alternate copy and the clean bit.
    let r = patch(&|i| {
        let at = i.len() - 1024;
        i[at + 146..at + 150].copy_from_slice(&1u32.to_be_bytes());
    });
    assert!(r.problems.iter().any(|p| p.contains("alternate")), "{r}");
    let r = patch(&|i| i[1024 + 10] &= !0x01);
    assert!(r.problems.iter().any(|p| p.contains("cleanly")), "{r}");
    // Garbage and nothing at all do not panic.
    for len in [0usize, 100, 2000, 5000] {
        let _ = check(Arc::new(MemSource::new(vec![0xA5u8; len])));
    }
    let r = patch(&|i| i.truncate(1500));
    assert!(!r.is_clean());
    // A wild catalog: random bytes through the first catalog block.
    let at = mdb.alloc_start() as usize + first * 512;
    let r = patch(&|i| {
        for (k, b) in i[at..at + 512].iter_mut().enumerate() {
            *b = (k as u8).wrapping_mul(97).wrapping_add(13);
        }
    });
    assert!(!r.is_clean());
}

#[test]
fn reads_during_and_after_writes_agree() {
    let (_, fs) = mount(base(512, 400, 4096));
    let data = bytes_of(5000, 3);
    let id = file(&fs, NodeId(16), "new", &data);
    assert_eq!(fs.lookup(NodeId(16), "new").unwrap(), Some(id));
    assert_eq!(read_all(&fs, id), data);
    assert_eq!(fs.metadata(id).unwrap().size, Some(5000));
    let names: Vec<_> = list(&fs, NodeId(16)).into_keys().collect();
    assert_eq!(names, ["ReadMe", "new"]);
    let mut buf = [0u8; 4];
    let mut r = &data[..];
    r.read_exact(&mut buf).unwrap();
    assert!(fs.info().free_bytes.unwrap() < 400 * 512);
}

// ---------------------------------------------------------------------
// Rename, move, remove, overwrite.
// ---------------------------------------------------------------------

use crate::test_volume::FileSpec;

/// `b`'s image with the clump sizes of both trees set (both MDB copies).
fn clumped(b: &VolumeBuilder, clump: u32) -> Vec<u8> {
    let mut image = b.build();
    let end = image.len();
    for at in [1024, end - 1024] {
        image[at + 74..at + 78].copy_from_slice(&clump.to_be_bytes());
        image[at + 78..at + 82].copy_from_slice(&clump.to_be_bytes());
    }
    image
}

/// `drNmFls`, `drNmRtDirs`, `drFilCnt`, `drDirCnt`.
fn counts(image: &[u8]) -> (u16, u16, u32, u32) {
    let m = mdb_of(image);
    (
        m.root_file_count,
        m.root_dir_count,
        m.file_count,
        m.dir_count,
    )
}

/// The free block count the last commit wrote.
fn free_of(target: &MemTarget) -> u16 {
    mdb_of(&target.snapshot()).free_blocks
}

fn read_stream(fs: &dyn FileSystem, node: NodeId, stream: Stream) -> Vec<u8> {
    let src = fs.open(node, stream).expect("open");
    let mut out = vec![0u8; src.len() as usize];
    src.read_at(0, &mut out).expect("read");
    out
}

fn proceed() -> impl FnMut(u64) -> ControlFlow<()> {
    |_| ControlFlow::Continue(())
}

fn overwrite(fs: &HfsWrite, node: NodeId, data: &[u8]) -> atlas_fs_core::error::Result<()> {
    fs.overwrite(
        node,
        &mut &data[..],
        data.len() as u64,
        &NewTimes::default(),
        &mut proceed(),
    )
}

/// Leaves the free space as 30 one-block holes and (about) `tail` blocks in
/// one piece, so a file of more blocks than the tail has several extents.
fn fragment_free_space(fs: &HfsWrite, target: &MemTarget, tail: u32) {
    let pad = dir(fs, ROOT, "Pad");
    let ids: Vec<NodeId> = (0..60u8)
        .map(|i| file(fs, pad, &format!("pad {i:02}"), &[i; 512]))
        .collect();
    for id in ids.iter().skip(1).step_by(2) {
        fs.remove(*id).unwrap();
    }
    let free = u32::from(free_of(target));
    let filler = (free - 30 - tail) as usize * 512;
    file(fs, ROOT, "filler", &vec![5u8; filler]);
}

#[test]
fn rename_in_place_covers_case_only_and_duplicates() {
    let (target, fs) = mount(base(512, 200, 4096));
    let docs = NodeId(16);
    let readme = NodeId(17);

    // The same folder and the same name: nothing is written, not even a bit.
    let before = target.snapshot();
    fs.rename(readme, docs, "ReadMe").unwrap();
    assert_eq!(target.snapshot(), before);
    assert!(!fs.is_dirty());

    // Case only, on a file with no thread (Mac OS wrote many like it).
    fs.rename(readme, docs, "README").unwrap();
    let names: Vec<_> = list(&fs, docs).into_keys().collect();
    assert_eq!(names, ["README"]);
    assert_eq!(fs.lookup(docs, "readme").unwrap(), Some(readme));
    assert_eq!(
        fs.metadata(docs).unwrap().modified.unwrap().unix_seconds(),
        NOW_UNIX + i64::from(OFFSET)
    );
    // Case only on a file and a folder that have threads, then a new name.
    let a = file(&fs, docs, "a", b"x");
    fs.rename(a, docs, "A").unwrap();
    let sub = dir(&fs, docs, "sub");
    fs.rename(sub, docs, "SUB").unwrap();
    assert!(list(&fs, docs).contains_key("A") && list(&fs, docs).contains_key("SUB"));
    fs.rename(a, docs, "b").unwrap();
    assert_eq!(fs.lookup(docs, "B").unwrap(), Some(a));
    assert_eq!(read_all(&fs, a), b"x");

    // A name in use, under another spelling: refused with the name shown,
    // and the image stays as it was.
    let c = file(&fs, docs, "c", b"yy");
    let before = target.snapshot();
    match fs.rename(c, docs, "B") {
        Err(Error::AlreadyExists { name }) => assert_eq!(name, "B"),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        fs.rename(c, docs, "a:b"),
        Err(Error::InvalidName { .. })
    ));
    assert!(matches!(
        fs.rename(c, docs, &"n".repeat(32)),
        Err(Error::InvalidName { .. })
    ));
    assert_eq!(target.snapshot(), before);

    fs.close().unwrap();
    assert_clean(&target.snapshot());
}

#[test]
fn moves_keep_the_counters_and_refuse_loops() {
    let mut b = VolumeBuilder::new("Atlas");
    b.block_size(512).spare_blocks(200);
    b.folder(2, "Docs", 16);
    b.file(16, "ReadMe", 17, FileSpec::new(1000));
    b.file(2, "Locked", 18, FileSpec::new(10).locked());
    let image = clumped(&b, 4096);
    assert_clean(&image);
    let (target, fs) = mount(image);
    let docs = NodeId(16);
    let readme = NodeId(17);
    let locked = NodeId(18);
    let inner = dir(&fs, docs, "Inner");
    let deeper = dir(&fs, inner, "Deeper");
    let made = file(&fs, docs, "made", b"hello");
    fs.close().unwrap();
    let image = target.snapshot();
    assert_clean(&image);
    // (root files, root folders, files, folders)
    assert_eq!(counts(&image), (1, 1, 3, 3));

    // A threadless and a threaded file out of Docs and into the root.
    fs.rename(readme, ROOT, "ReadMe").unwrap();
    fs.rename(made, ROOT, "made").unwrap();
    // A folder with children, into the root and then into a sibling.
    fs.rename(inner, ROOT, "Inner").unwrap();
    fs.close().unwrap();
    let image = target.snapshot();
    assert_clean(&image);
    assert_eq!(counts(&image), (3, 2, 3, 3));
    assert_eq!(fs.lookup(ROOT, "ReadMe").unwrap(), Some(readme));
    assert_eq!(read_all(&fs, made), b"hello");
    assert!(fs.lookup(inner, "Deeper").unwrap().is_some());
    fs.rename(inner, docs, "Inner2").unwrap();
    fs.rename(readme, deeper, "ReadMe back").unwrap();
    fs.rename(made, inner, "made").unwrap();
    fs.close().unwrap();
    let image = target.snapshot();
    assert_clean(&image);
    assert_eq!(counts(&image), (1, 1, 3, 3));
    assert_eq!(fs.lookup(deeper, "ReadMe back").unwrap(), Some(readme));
    assert_eq!(fs.lookup(inner, "made").unwrap(), Some(made));

    // A folder into itself, into a child, into a grandchild: refused, and the
    // image is byte-equal. (`inner` is now in Docs, `deeper` in `inner`.)
    let before = target.snapshot();
    for (node, into) in [(docs, docs), (docs, inner), (docs, deeper), (inner, deeper)] {
        let result = fs.rename(node, into, "loop");
        assert!(
            matches!(result, Err(Error::ReadOnly { .. })),
            "{node:?} into {into:?}: {result:?}"
        );
    }
    // A file is not a folder; the root cannot move; a locked file cannot.
    assert!(matches!(
        fs.rename(inner, readme, "x"),
        Err(Error::NotADirectory { .. })
    ));
    assert!(matches!(
        fs.rename(ROOT, docs, "x"),
        Err(Error::ReadOnly { .. })
    ));
    match fs.rename(locked, docs, "x") {
        Err(Error::ReadOnly { reason }) => assert!(reason.contains("locked")),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        fs.rename(NodeId(999), docs, "x"),
        Err(Error::NotFound { .. })
    ));
    assert_eq!(target.snapshot(), before);
    assert_eq!(fs.lookup(ROOT, "Docs").unwrap(), Some(docs));
}

#[test]
fn remove_refuses_what_it_must_and_writes_nothing() {
    let mut b = VolumeBuilder::new("Atlas");
    b.block_size(512).spare_blocks(200);
    b.folder(2, "Docs", 16);
    b.file(16, "ReadMe", 17, FileSpec::new(1000));
    b.file(2, "Locked", 18, FileSpec::new(10).locked());
    b.folder(2, "Empty", 19);
    let (target, fs) = mount(clumped(&b, 4096));
    let before = target.snapshot();
    assert!(matches!(fs.remove(NodeId(16)), Err(Error::NotEmpty)));
    match fs.remove(ROOT) {
        Err(Error::ReadOnly { reason }) => assert!(reason.contains("root")),
        other => panic!("{other:?}"),
    }
    match fs.remove(NodeId(18)) {
        Err(Error::ReadOnly { reason }) => assert!(reason.contains("locked")),
        other => panic!("{other:?}"),
    }
    for id in [9999, 3, 1] {
        assert!(matches!(fs.remove(NodeId(id)), Err(Error::NotFound { .. })));
    }
    assert_eq!(target.snapshot(), before);
    assert!(!fs.is_dirty());

    // An empty folder goes; so does a file (no thread), then its folder.
    fs.remove(NodeId(19)).unwrap();
    assert!(fs.lookup(ROOT, "Empty").unwrap().is_none());
    assert!(matches!(fs.remove(NodeId(16)), Err(Error::NotEmpty)));
    fs.remove(NodeId(17)).unwrap();
    fs.remove(NodeId(16)).unwrap();
    assert!(matches!(fs.remove(NodeId(16)), Err(Error::NotFound { .. })));
    fs.close().unwrap();
    let image = target.snapshot();
    assert_clean(&image);
    // Only the locked file is left.
    assert_eq!(counts(&image), (1, 0, 1, 0));
    assert_eq!(list(&fs, ROOT).len(), 1);
}

#[test]
fn remove_notices_a_folder_with_a_record_its_valence_does_not_count() {
    // The valence says empty; the catalog has a child.
    let (target, fs) = mount(base(512, 200, 4096));
    let folder = dir(&fs, ROOT, "Liar");
    file(&fs, folder, "child", b"x");
    fs.close().unwrap();
    drop(fs);
    let mut image = target.snapshot();
    // Find the folder record by its id and zero its valence.
    let id = folder.0 as u32;
    let mdb = mdb_of(&image);
    let start = mdb.alloc_start() as usize;
    let end = image.len() - 1024;
    let mut patched = false;
    for at in start..end - 12 {
        // cdrDirRec: type 1, reserved 0, flags (2), valence (2), dirID (4).
        if image[at] == 1
            && image[at + 1] == 0
            && image[at + 6..at + 10] == id.to_be_bytes()
            && image[at + 4..at + 6] == 1u16.to_be_bytes()
        {
            image[at + 4..at + 6].copy_from_slice(&0u16.to_be_bytes());
            patched = true;
            break;
        }
    }
    assert!(patched, "the folder record was not found");
    let (target, fs) = mount(image);
    let before = target.snapshot();
    assert!(matches!(fs.remove(folder), Err(Error::NotEmpty)));
    assert!(!fs.is_dirty());
    assert_eq!(target.snapshot(), before);
}

#[test]
fn remove_frees_a_file_built_with_overflow_extents_in_both_forks() {
    let mut b = VolumeBuilder::new("Atlas");
    b.block_size(512).spare_blocks(300);
    b.folder(2, "Docs", 16);
    b.file(
        16,
        "Frag",
        20,
        FileSpec::new(20 * 512)
            .fragments(8)
            .rsrc(6 * 512)
            .rsrc_fragments(5),
    );
    b.file(16, "Other", 21, FileSpec::new(700));
    let image = clumped(&b, 4096);
    assert_clean(&image);
    let free0 = mdb_of(&image).free_blocks;
    let (target, fs) = mount(image);
    let frag = fs.lookup(NodeId(16), "Frag").unwrap().unwrap();
    assert!(fs.extents(frag, Stream::Data).unwrap().len() > 3);
    assert!(fs.extents(frag, Stream::Resource).unwrap().len() > 3);
    fs.remove(frag).unwrap();
    fs.close().unwrap();
    let after = target.snapshot();
    assert_eq!(mdb_of(&after).free_blocks, free0 + 26);
    assert_clean(&after);
    assert!(fs.lookup(NodeId(16), "Frag").unwrap().is_none());
    let other = fs.lookup(NodeId(16), "Other").unwrap().unwrap();
    assert_eq!(read_all(&fs, other).len(), 700);
}

#[test]
fn removing_a_file_the_writer_fragmented_gives_every_block_back() {
    let (target, fs) = mount(base(512, 200, 4096));
    fragment_free_space(&fs, &target, 12);
    fs.close().unwrap();
    assert_clean(&target.snapshot());
    let before = free_of(&target);
    let data = bytes_of(25 * 512 + 100, 4);
    let id = file(&fs, NodeId(16), "Frag", &data);
    assert!(
        fs.extents(id, Stream::Data).unwrap().len() > 3,
        "the file should have overflow extents"
    );
    assert_eq!(read_all(&fs, id), data);
    fs.close().unwrap();
    assert_clean(&target.snapshot());

    fs.remove(id).unwrap();
    fs.close().unwrap();
    let image = target.snapshot();
    assert_eq!(mdb_of(&image).free_blocks, before);
    assert_clean(&image);
}

#[test]
fn overwrite_grows_and_shrinks_across_the_extent_boundary() {
    let (target, fs) = mount(base(512, 200, 4096));
    fragment_free_space(&fs, &target, 12);
    let threaded = file(&fs, NodeId(16), "threaded", b"small");
    for name in ["ReadMe", "threaded"] {
        for (i, len) in [24 * 512 + 7, 1, 0, 512, 24 * 512, 3]
            .into_iter()
            .enumerate()
        {
            // A file with no thread is found through a lookup, which the
            // reader forgets with every commit.
            let node = fs.lookup(NodeId(16), name).unwrap().unwrap();
            let data = bytes_of(len, 40 + i as u8);
            overwrite(&fs, node, &data).unwrap_or_else(|e| panic!("{node:?} to {len}: {e}"));
            let node = fs.lookup(NodeId(16), name).unwrap().unwrap();
            assert_eq!(read_all(&fs, node), data, "{node:?} at {len}");
            assert_eq!(fs.metadata(node).unwrap().size, Some(len as u64));
            if i == 0 {
                assert!(
                    fs.extents(node, Stream::Data).unwrap().len() > 3,
                    "the grown file should have overflow extents"
                );
            }
            fs.close().unwrap();
            assert_clean(&target.snapshot());
        }
    }
    // Dates: the modification date follows `times`; the creation date stays.
    let t = Timestamp::from_unix(1_000_000_000, 0);
    let created = fs.metadata(threaded).unwrap().created;
    fs.overwrite(
        threaded,
        &mut &b"x"[..],
        1,
        &NewTimes {
            created: Some(Timestamp::from_unix(5, 0)),
            modified: Some(t),
        },
        &mut proceed(),
    )
    .unwrap();
    let meta = fs.metadata(threaded).unwrap();
    assert_eq!(meta.created, created);
    assert_eq!(
        meta.modified.unwrap().unix_seconds(),
        1_000_000_000 + i64::from(OFFSET)
    );
    // A folder, a locked file and a missing node are refused.
    assert!(matches!(
        overwrite(&fs, NodeId(16), b"x"),
        Err(Error::ReadOnly { .. })
    ));
    assert!(matches!(
        overwrite(&fs, NodeId(9999), b"x"),
        Err(Error::NotFound { .. })
    ));
}

#[test]
fn overwrite_leaves_the_resource_fork_and_refuses_a_locked_file() {
    let mut b = VolumeBuilder::new("Atlas");
    b.block_size(512).spare_blocks(200);
    b.file(
        2,
        "Both",
        20,
        FileSpec::new(2000)
            .fragments(2)
            .rsrc(1500)
            .rsrc_fragments(2),
    );
    b.file(2, "Locked", 21, FileSpec::new(10).locked());
    let (target, fs) = mount(clumped(&b, 4096));
    let both = fs.lookup(ROOT, "Both").unwrap().unwrap();
    let resource = read_stream(&fs, both, Stream::Resource);
    assert_eq!(resource.len(), 1500);
    let data = bytes_of(5000, 8);
    overwrite(&fs, both, &data).unwrap();
    let both = fs.lookup(ROOT, "Both").unwrap().unwrap();
    assert_eq!(read_all(&fs, both), data);
    assert_eq!(read_stream(&fs, both, Stream::Resource), resource);
    let before = target.snapshot();
    match overwrite(&fs, NodeId(21), b"x") {
        Err(Error::ReadOnly { reason }) => assert!(reason.contains("locked")),
        other => panic!("{other:?}"),
    }
    assert_eq!(target.snapshot(), before);
    fs.close().unwrap();
    assert_clean(&target.snapshot());
}

#[test]
fn overwrite_with_too_little_room_writes_nothing() {
    let (target, fs) = mount(base(512, 100, 4096));
    let readme = NodeId(17);
    let big = vec![7u8; 512 * 400];
    // As the very first operation: not even the dirty bit.
    let before = target.snapshot();
    let result = overwrite(&fs, readme, &big);
    assert!(
        matches!(
            result,
            Err(Error::NoSpace {
                what: "volume full",
                ..
            })
        ),
        "{result:?}"
    );
    assert_eq!(target.snapshot(), before);
    assert!(!fs.is_dirty());
    // The old blocks do not count as room: the new file needs as many free
    // blocks as it has, however big the old one is.
    let filler = file(&fs, ROOT, "filler", &vec![1u8; 512 * 60]);
    let free = u32::from(free_of(&target));
    let before = target.snapshot();
    let want = vec![2u8; (free as usize + 1) * 512];
    assert!(matches!(
        overwrite(&fs, filler, &want),
        Err(Error::NoSpace { .. })
    ));
    assert_eq!(target.snapshot(), before);
    // Exactly the free blocks fit.
    let fits = vec![3u8; free as usize * 512];
    overwrite(&fs, filler, &fits).unwrap();
    assert_eq!(read_all(&fs, filler), fits);
    fs.close().unwrap();
    assert_clean(&target.snapshot());
}

#[test]
fn overwrite_cancelled_halfway_changes_only_data_blocks() {
    let image = base(512, 4000, 4096);
    let (target, fs) = mount(image);
    dir(&fs, ROOT, "first");
    let before = target.snapshot();
    let mdb = mdb_of(&before);
    let free_blocks: Vec<usize> = {
        let bitmap = &before[3 * 512..];
        (0..mdb.total_blocks as usize)
            .filter(|&b| bitmap[b / 8] & (0x80 >> (b % 8)) == 0)
            .collect()
    };
    let readme = fs.lookup(NodeId(16), "ReadMe").unwrap().unwrap();
    let old = read_all(&fs, readme);
    // Two pieces of 1 MiB: cancel after the first.
    let data = vec![9u8; 3 * 1024 * 1024 / 2];
    let result = fs.overwrite(
        readme,
        &mut &data[..],
        data.len() as u64,
        &NewTimes::default(),
        &mut |_| ControlFlow::Break(()),
    );
    assert!(matches!(result, Err(Error::Cancelled)), "{result:?}");
    for at in diff(&before, &target.snapshot()) {
        let block = at
            .checked_sub(mdb.alloc_start() as usize)
            .map(|o| o / 512)
            .unwrap_or(usize::MAX);
        assert!(free_blocks.contains(&block), "byte {at} changed");
    }
    // The old content is still there, and the volume still works.
    assert_eq!(read_all(&fs, readme), old);
    overwrite(&fs, readme, b"after").unwrap();
    fs.close().unwrap();
    assert_clean(&target.snapshot());
}

/// A target that logs every write.
struct Recorder {
    inner: MemTarget,
    writes: std::sync::Mutex<Vec<(u64, Vec<u8>)>>,
}

impl Recorder {
    fn new(image: Vec<u8>) -> Self {
        Self {
            inner: MemTarget::new(image),
            writes: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn take(&self) -> Vec<(u64, Vec<u8>)> {
        std::mem::take(&mut *self.writes.lock().unwrap())
    }
}

impl BlockSource for Recorder {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> atlas_fs_core::error::Result<()> {
        self.inner.read_at(offset, buf)
    }
}

impl BlockTarget for Recorder {
    fn write_at(&self, offset: u64, buf: &[u8]) -> atlas_fs_core::error::Result<()> {
        self.writes.lock().unwrap().push((offset, buf.to_vec()));
        self.inner.write_at(offset, buf)
    }
    fn flush(&self) -> atlas_fs_core::error::Result<()> {
        self.inner.flush()
    }
}

/// The indexes of the writes into the bitmap and into the catalog file (the
/// extents in `mdb`, which must be the master directory block as it stands).
fn bitmap_and_catalog_writes(writes: &[(u64, Vec<u8>)], mdb: &Mdb) -> (Vec<usize>, Vec<usize>) {
    let bitmap = mdb.bitmap_offset()..mdb.bitmap_offset() + mdb.bitmap_len();
    let catalog: Vec<std::ops::Range<u64>> = mdb
        .ct_extents
        .iter()
        .filter(|e| e.block_count > 0)
        .map(|e| {
            let start = mdb.alloc_start() + u64::from(e.start_block) * 512;
            start..start + u64::from(e.block_count) * 512
        })
        .collect();
    let at = |ranges: &[std::ops::Range<u64>]| -> Vec<usize> {
        writes
            .iter()
            .enumerate()
            .filter(|(_, (offset, _))| ranges.iter().any(|r| r.contains(offset)))
            .map(|(i, _)| i)
            .collect()
    };
    (at(&[bitmap]), at(&catalog))
}

#[test]
fn a_remove_lets_go_of_blocks_only_after_the_catalog_is_written() {
    let image = base(512, 200, 4096);
    let target = Arc::new(Recorder::new(image));
    let fs = mount_writable(target.clone(), opts()).unwrap();
    let id = file(&fs, NodeId(16), "f", &bytes_of(2000, 1));
    let mdb = mdb_of(&target.inner.snapshot());
    target.take();
    fs.remove(id).unwrap();
    let writes = target.take();
    let (bitmap, catalog) = bitmap_and_catalog_writes(&writes, &mdb);
    assert!(!catalog.is_empty() && !bitmap.is_empty(), "{writes:?}");
    let last_catalog = *catalog.last().unwrap();
    assert!(
        bitmap.iter().all(|&b| b > last_catalog),
        "a bitmap write before the catalog: bitmap {bitmap:?}, catalog {catalog:?}"
    );
    // And the master directory block is the last thing written.
    assert_eq!(writes.last().unwrap().0, 1024);
}

#[test]
fn an_overwrite_takes_new_blocks_first_and_clears_the_old_bits_last() {
    let image = base(512, 200, 4096);
    let target = Arc::new(Recorder::new(image));
    let fs = mount_writable(target.clone(), opts()).unwrap();
    let id = file(&fs, NodeId(16), "f", &bytes_of(2000, 1));
    let mdb = mdb_of(&target.inner.snapshot());
    let old_blocks: Vec<usize> = fs
        .extents(id, Stream::Data)
        .unwrap()
        .iter()
        .flat_map(|e| {
            let first = (e.offset - mdb.alloc_start()) as usize / 512;
            first..first + e.len as usize / 512
        })
        .collect();
    assert_eq!(old_blocks.len(), 4);
    target.take();
    overwrite(&fs, id, &bytes_of(3000, 2)).unwrap();
    let writes = target.take();
    let (bitmap, catalog) = bitmap_and_catalog_writes(&writes, &mdb);
    assert!(!catalog.is_empty());
    let (first_catalog, last_catalog) = (catalog[0], *catalog.last().unwrap());
    let before: Vec<usize> = bitmap
        .iter()
        .copied()
        .filter(|&i| i < first_catalog)
        .collect();
    let after: Vec<usize> = bitmap
        .iter()
        .copied()
        .filter(|&i| i > last_catalog)
        .collect();
    assert_eq!(
        before.len() + after.len(),
        bitmap.len(),
        "no bitmap write between the catalog's"
    );
    assert!(!before.is_empty() && !after.is_empty());
    let set = |write: usize, block: usize| {
        let (offset, bytes) = &writes[write];
        assert_eq!(*offset, mdb.bitmap_offset(), "the bitmap piece is at 0");
        bytes[block / 8] & (0x80 >> (block % 8)) != 0
    };
    for &block in &old_blocks {
        assert!(set(before[0], block), "block {block} is let go too early");
        assert!(
            !set(*after.last().unwrap(), block),
            "block {block} is never freed"
        );
    }
    // The new blocks are taken from the first write on.
    let now = fs.extents(id, Stream::Data).unwrap();
    for e in &now {
        let first = (e.offset - mdb.alloc_start()) as usize / 512;
        for block in first..first + e.len as usize / 512 {
            assert!(set(before[0], block));
        }
    }
    fs.close().unwrap();
    assert_clean(&target.inner.snapshot());
}

// ---------------------------------------------------------------------
// The outside checker.
// ---------------------------------------------------------------------

/// Runs `wsl -d kali-linux -- bash -c script`; the output, or a panic.
fn wsl(script: &str) -> String {
    let out = std::process::Command::new("wsl")
        .args(["-d", "kali-linux", "--", "bash", "-c", script])
        .output()
        .expect("wsl is not available");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "wsl failed ({script}):\n{text}");
    text
}

/// Names covering every kind of Mac OS Roman byte: ASCII, accented letters
/// (upper and lower case), symbols, the 0xE0-0xFF range, spaces.
fn roman_names() -> Vec<String> {
    let mut names: Vec<String> = [
        "plain",
        "Plain",
        "A",
        "a",
        "B",
        "b",
        "Z",
        "z",
        "0",
        "9",
        "_",
        "~",
        "!",
        "{",
        "}",
        "[",
        "]",
        "@",
        "#",
        "&",
        "^",
        "(",
        ")",
        "-",
        "=",
        "+",
        ";",
        ",",
        ".",
        "<",
        ">",
        "?",
        "/",
        "\"",
        "'",
        "|",
        "%",
        "$",
        "*",
        "\\",
        "`",
        "\u{e4}",
        "\u{c4}",
        "\u{e5}",
        "\u{c5}",
        "\u{e7}",
        "\u{c7}",
        "\u{e9}",
        "\u{c9}",
        "\u{f1}",
        "\u{d1}",
        "\u{f6}",
        "\u{d6}",
        "\u{fc}",
        "\u{dc}",
        "\u{df}",
        "\u{e6}",
        "\u{c6}",
        "\u{f8}",
        "\u{d8}",
        "\u{153}",
        "\u{152}",
        "\u{2020}",
        "\u{b0}",
        "\u{a2}",
        "\u{a3}",
        "\u{a7}",
        "\u{2022}",
        "\u{b6}",
        "\u{ae}",
        "\u{a9}",
        "\u{2122}",
        "\u{b4}",
        "\u{a8}",
        "\u{2260}",
        "\u{221e}",
        "\u{b1}",
        "\u{2264}",
        "\u{2265}",
        "\u{a5}",
        "\u{b5}",
        "\u{2202}",
        "\u{2211}",
        "\u{220f}",
        "\u{3c0}",
        "\u{222b}",
        "\u{aa}",
        "\u{ba}",
        "\u{3a9}",
        "\u{bf}",
        "\u{a1}",
        "\u{ac}",
        "\u{221a}",
        "\u{192}",
        "\u{2248}",
        "\u{2206}",
        "\u{ab}",
        "\u{bb}",
        "\u{2026}",
        "\u{a0}",
        "\u{c0}",
        "\u{e0}",
        "\u{c3}",
        "\u{e3}",
        "\u{d5}",
        "\u{f5}",
        "\u{2013}",
        "\u{2014}",
        "\u{201c}",
        "\u{201d}",
        "\u{2018}",
        "\u{2019}",
        "\u{f7}",
        "\u{25ca}",
        "\u{ff}",
        "\u{178}",
        "\u{2044}",
        "\u{20ac}",
        "\u{2039}",
        "\u{203a}",
        "\u{fb01}",
        "\u{fb02}",
        "\u{2021}",
        "\u{b7}",
        "\u{201a}",
        "\u{201e}",
        "\u{2030}",
        "\u{c2}",
        "\u{ca}",
        "\u{c1}",
        "\u{cb}",
        "\u{c8}",
        "\u{cd}",
        "\u{ce}",
        "\u{cf}",
        "\u{cc}",
        "\u{d3}",
        "\u{d4}",
        "\u{d2}",
        "\u{da}",
        "\u{db}",
        "\u{d9}",
        "\u{131}",
        "\u{2c6}",
        "\u{2dc}",
        "\u{af}",
        "\u{2d8}",
        "\u{2d9}",
        "\u{2da}",
        "\u{b8}",
        "\u{2dd}",
        "\u{2db}",
        "\u{2c7}",
        "two words",
        "Two Words",
        "ab",
        "aB",
        "Ab",
        "AB",
        "\u{e9}a",
        "e\u{301}",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    // Keep only names the encoding stores, once each by order.
    names.retain(|n| crate::encoding::Encoding::Roman.encode(n).is_some() && !n.contains(':'));
    names.sort();
    names.dedup();
    names
}

#[test]
#[ignore = "needs WSL kali-linux with hfsprogs (fsck.hfs, mkfs.hfs)"]
#[allow(clippy::print_stdout)]
fn fsck_hfs_accepts_what_the_writer_wrote() {
    use atlas_fs_core::io::file::FileTarget;

    let scratch = std::env::var("ATLAS_HFS_SCRATCH")
        .map_or_else(|_| std::env::temp_dir(), std::path::PathBuf::from)
        .join("atlas-hfs-c3a");
    std::fs::create_dir_all(&scratch).unwrap();
    let image = scratch.join("harness.img");
    let win = image.to_string_lossy().replace('\\', "/");

    // A fresh classic image from mkfs.hfs, made in WSL's own /tmp, then copied.
    let wsl_path = wsl(&format!("wslpath -a '{win}'")).trim().to_owned();
    wsl(&format!(
        "rm -f /tmp/atlas-c3a-base.img && dd if=/dev/zero of=/tmp/atlas-c3a-base.img bs=1M count=16 2>/dev/null \
         && mkfs.hfs -h -v AtlasTest /tmp/atlas-c3a-base.img && fsck.hfs -fn /tmp/atlas-c3a-base.img \
         && cp /tmp/atlas-c3a-base.img '{wsl_path}'"
    ));

    // The scripted sequence.
    let before = {
        let source = atlas_fs_core::io::file::FileSource::open(&image).unwrap();
        crate::mdb::read_mdb(&source).unwrap().mdb.ct_file_size
    };
    let target: Arc<dyn BlockTarget> = Arc::new(FileTarget::open(&image).unwrap());
    let fs = mount_writable(target, WriteOptions::new(3600)).expect("mount_writable");
    let mut expected: Vec<(NodeId, String, Vec<u8>)> = Vec::new();
    let mut parents = vec![ROOT];
    for (i, name) in roman_names().iter().enumerate() {
        let parent = parents[i % parents.len().min(6)];
        let folder = match fs.create_dir(parent, name, &NewTimes::default()) {
            Ok(folder) => folder,
            // A case variant of a name already in this folder.
            Err(Error::AlreadyExists { .. }) => continue,
            // "." is not a valid name, and refused as such.
            Err(Error::InvalidName { .. }) if name == "." => continue,
            Err(e) => panic!("create_dir {name:?}: {e}"),
        };
        parents.push(folder);
        let data = bytes_of(i * 211 % 5000, i as u8);
        let fname = format!("{name} file");
        let fname = fname.chars().take(20).collect::<String>();
        let node = file(&fs, folder, &fname, &data);
        assert_eq!(fs.lookup(folder, &fname).unwrap(), Some(node));
        expected.push((folder, fname, data));
    }
    // Sizes around block boundaries and several MiB.
    for (i, size) in [0usize, 1, 511, 512, 513, 4095, 4096, 4097, 2_500_000]
        .iter()
        .enumerate()
    {
        let data = bytes_of(*size, 99 + i as u8);
        let name = format!("size {size}");
        file(&fs, ROOT, &name, &data);
        expected.push((ROOT, name, data));
    }
    // Every name in one folder (the order is checked within a folder), as
    // folders and as files.
    let all = dir(&fs, ROOT, "AllNames");
    for (i, name) in roman_names().iter().enumerate() {
        let made = if i % 2 == 0 {
            fs.create_dir(all, name, &NewTimes::default()).map(|_| ())
        } else {
            let data = bytes_of(i, i as u8);
            fs.create_file(
                all,
                name,
                &mut &data[..],
                data.len() as u64,
                &NewTimes::default(),
                &mut |_| ControlFlow::Continue(()),
            )
            .map(|_| ())
        };
        match made {
            Ok(()) => {}
            Err(Error::AlreadyExists { .. }) => {}
            Err(Error::InvalidName { .. }) if name == "." => {}
            Err(e) => panic!("{name:?}: {e}"),
        }
    }
    // Many folders in one place, to split and grow the catalog.
    let many = dir(&fs, ROOT, "Many");
    let many_ids: Vec<NodeId> = (0..3500)
        .map(|i| dir(&fs, many, &format!("Folder number {i:04}")))
        .collect();

    // ---- rename, move, overwrite, remove ----
    let bs = {
        let source = atlas_fs_core::io::file::FileSource::open(&image).unwrap();
        crate::mdb::read_mdb(&source).unwrap().mdb.block_size as usize
    };
    let cont = || |_: u64| ControlFlow::Continue(());
    let ops = dir(&fs, ROOT, "Ops");
    let sub = dir(&fs, ops, "Sub");
    let inner = dir(&fs, sub, "Inner");
    let empty = dir(&fs, ops, "Empty");
    let data_a = bytes_of(3000, 1);
    let data_b = bytes_of(10, 2);
    let data_c = bytes_of(700, 3);
    let a = file(&fs, ops, "alpha", &data_a);
    let b = file(&fs, ops, "Beta", &data_b);
    let c = file(&fs, inner, "deep", &data_c);
    // In place, and case only, on files and folders.
    fs.rename(a, ops, "Alpha two").unwrap();
    fs.rename(b, ops, "BETA").unwrap();
    fs.rename(sub, ops, "SUB").unwrap();
    fs.rename(empty, ops, "EMPTY").unwrap();
    // Moves: into a subfolder, up to the root and back, folders as well.
    fs.rename(a, inner, "Alpha moved").unwrap();
    fs.rename(c, ROOT, "deep in root").unwrap();
    fs.rename(inner, ROOT, "Inner in root").unwrap();
    fs.rename(b, ROOT, "Beta in root").unwrap();
    fs.rename(b, ops, "BETA again").unwrap();
    fs.rename(inner, ops, "Inner back").unwrap();
    fs.rename(c, inner, "deep back").unwrap();
    assert!(matches!(
        fs.rename(ops, inner, "loop"),
        Err(Error::ReadOnly { .. })
    ));
    // Overwrite: bigger, smaller, empty, bigger again.
    let big = bytes_of(200_000, 4);
    fs.overwrite(
        a,
        &mut &big[..],
        big.len() as u64,
        &NewTimes::default(),
        &mut cont(),
    )
    .unwrap();
    let small = bytes_of(100, 5);
    fs.overwrite(
        a,
        &mut &small[..],
        small.len() as u64,
        &NewTimes::default(),
        &mut cont(),
    )
    .unwrap();
    fs.overwrite(c, &mut &[][..], 0, &NewTimes::default(), &mut cont())
        .unwrap();
    let data_c = Vec::new();
    // Fragmented free space: 60 one-block files, all but a tail of 24 blocks
    // taken by a filler, every other one removed.
    let frag = dir(&fs, ROOT, "Frag");
    let pads: Vec<NodeId> = (0..60u8)
        .map(|i| file(&fs, frag, &format!("pad {i:02}"), &vec![i; bs]))
        .collect();
    let free_blocks = fs.info().free_bytes.unwrap() as usize / bs;
    let filler = file(&fs, ROOT, "filler", &vec![7u8; (free_blocks - 24) * bs]);
    for pad in pads.iter().skip(1).step_by(2) {
        fs.remove(*pad).unwrap();
    }
    // A file grown into the holes has overflow extents; shrunk, it has none.
    let wide = file(&fs, ops, "wide", b"tiny");
    let wide_data = bytes_of(40 * bs + 5, 6);
    fs.overwrite(
        wide,
        &mut &wide_data[..],
        wide_data.len() as u64,
        &NewTimes::default(),
        &mut cont(),
    )
    .unwrap();
    let runs = fs.extents(wide, Stream::Data).unwrap().len();
    assert!(
        runs > 3,
        "the file should be fragmented, has {runs} extents"
    );
    fs.close().unwrap();
    {
        let source: Arc<dyn BlockSource> =
            Arc::new(atlas_fs_core::io::file::FileSource::open(&image).unwrap());
        let report = check(source);
        assert!(report.is_clean(), "our checker, mid-way:\n{report}");
    }
    let wide2 = bytes_of(2 * bs, 9);
    fs.overwrite(
        wide,
        &mut &wide2[..],
        wide2.len() as u64,
        &NewTimes::default(),
        &mut cont(),
    )
    .unwrap();
    let wide3 = file(&fs, ops, "wide too", &bytes_of(40 * bs, 7));
    assert!(fs.extents(wide3, Stream::Data).unwrap().len() > 3);
    // Remove: the fragmented file, the filler, the rest of the pads and
    // their folder, an empty folder and half of the many folders.
    fs.remove(wide3).unwrap();
    fs.remove(filler).unwrap();
    for pad in pads.iter().step_by(2) {
        fs.remove(*pad).unwrap();
    }
    fs.remove(frag).unwrap();
    fs.remove(empty).unwrap();
    for id in many_ids.iter().step_by(2) {
        fs.remove(*id).unwrap();
    }
    assert!(matches!(fs.remove(many), Err(Error::NotEmpty)));
    // What should be left of these, by path.
    let kept = [
        (inner, "Alpha moved", small.clone(), a),
        (inner, "deep back", data_c, c),
        (ops, "BETA again", data_b.clone(), b),
        (ops, "wide", wide2.clone(), wide),
    ];
    for (parent, name, data, node) in &kept {
        assert_eq!(fs.lookup(*parent, name).unwrap(), Some(*node), "{name}");
        assert_eq!(&read_all(&fs, *node), data, "{name}");
    }
    for (i, id) in many_ids.iter().enumerate() {
        let name = format!("Folder number {i:04}");
        let found = fs.lookup(many, &name).unwrap();
        assert_eq!(found, (i % 2 == 1).then_some(*id), "{name}");
    }
    for (parent, name, data, _) in kept {
        expected.push((parent, name.to_owned(), data));
    }
    fs.close().unwrap();
    drop(fs);

    // Our checker, then fsck.hfs.
    let source: Arc<dyn BlockSource> =
        Arc::new(atlas_fs_core::io::file::FileSource::open(&image).unwrap());
    let report = check(source);
    assert!(report.is_clean(), "our checker:\n{report}");
    let after = {
        let source = atlas_fs_core::io::file::FileSource::open(&image).unwrap();
        crate::mdb::read_mdb(&source).unwrap().mdb.ct_file_size
    };
    println!("catalog file: {before} -> {after} bytes; {report}");
    assert!(after > before, "the catalog should have grown");
    // A 512-byte-node catalog holds 2,048 nodes in the header map alone: past
    // 1 MiB the tree has a map node.
    assert!(
        after > 1 << 20,
        "the catalog should pass 2,048 nodes ({after})"
    );
    let fsck = wsl(&format!(
        "cp '{wsl_path}' /tmp/atlas-c3a-out.img && fsck.hfs -fn /tmp/atlas-c3a-out.img; echo exit=$?"
    ));
    println!("{fsck}");
    assert!(fsck.contains("exit=0"), "fsck.hfs said:\n{fsck}");
    assert!(fsck.contains("appears to be OK"), "fsck.hfs said:\n{fsck}");

    // And the files read back through a read-only mount.
    let ro = crate::mount(Arc::new(
        atlas_fs_core::io::file::FileSource::open(&image).unwrap(),
    ))
    .unwrap();
    for (parent, name, data) in &expected {
        let node = ro
            .lookup(*parent, name)
            .unwrap()
            .unwrap_or_else(|| panic!("{name}"));
        assert_eq!(&read_all(&ro, node), data, "{name}");
    }
}

/// A target that fails every write to the primary master directory block once
/// armed: an I/O error in the last step of a commit.
struct FailMdb {
    inner: MemTarget,
    armed: std::sync::atomic::AtomicBool,
}

impl BlockSource for FailMdb {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> atlas_fs_core::error::Result<()> {
        self.inner.read_at(offset, buf)
    }
}

impl BlockTarget for FailMdb {
    fn write_at(&self, offset: u64, buf: &[u8]) -> atlas_fs_core::error::Result<()> {
        if offset == 1024 && self.armed.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Error::unsupported("test: the write failed"));
        }
        self.inner.write_at(offset, buf)
    }
    fn flush(&self) -> atlas_fs_core::error::Result<()> {
        self.inner.flush()
    }
}

#[test]
fn a_commit_that_fails_part_way_refuses_everything_after_and_stays_dirty() {
    let target = Arc::new(FailMdb {
        inner: MemTarget::new(base(512, 64, 4096)),
        armed: std::sync::atomic::AtomicBool::new(false),
    });
    let fs = mount_writable(target.clone(), opts()).expect("mount_writable");
    dir(&fs, ROOT, "first");
    target
        .armed
        .store(true, std::sync::atomic::Ordering::SeqCst);
    // The catalog nodes reach the disk, the master directory block does not.
    assert!(fs.create_dir(ROOT, "second", &NewTimes::default()).is_err());
    target
        .armed
        .store(false, std::sync::atomic::Ordering::SeqCst);
    // Disk and memory no longer agree: nothing more is written, not even
    // the clean bit.
    for result in [
        fs.create_dir(ROOT, "third", &NewTimes::default())
            .map(|_| ()),
        fs.close(),
    ] {
        assert!(
            matches!(result, Err(Error::ReadOnly { .. })),
            "expected ReadOnly, got {result:?}"
        );
    }
    // Nothing is allowed any more, and the support says why.
    let w = fs.write_support(NodeId(16));
    for allowed in [&w.create, &w.rename, &w.remove, &w.overwrite] {
        assert!(!allowed.is_yes());
    }
    let image = target.inner.snapshot();
    assert_eq!(mdb_of(&image).attributes & 0x0100, 0, "bit 8 stays clear");
    assert!(
        matches!(
            mount_writable(Arc::new(MemTarget::new(image)), opts()),
            Err(Error::ReadOnly { .. })
        ),
        "a reopen asks for First Aid"
    );
}

// ---------------------------------------------------------------------
// Crash cuts (Y4 Z, the release bar): every operation kind, cut at every
// count of writes (`cut_points`) in each of the three modes.
// ---------------------------------------------------------------------

use atlas_fs_core::testkit::{CutMode, run_crash_cuts};

/// Every path of the volume with its kind and size, read with a fresh reader; what goes wrong is
/// the `Err`, never a panic.
fn tree_of(image: &[u8]) -> Result<BTreeMap<String, (NodeKind, Option<u64>)>, String> {
    let fs = crate::mount(Arc::new(MemSource::new(image.to_vec())))
        .map_err(|e| format!("a cut volume does not mount: {e}"))?;
    let mut out = BTreeMap::new();
    let mut todo = vec![(String::new(), ROOT)];
    while let Some((path, dir)) = todo.pop() {
        let mut stream = fs
            .read_dir(dir)
            .map_err(|e| format!("listing {path:?}: {e}"))?;
        let mut batch = DirBatch::new();
        loop {
            batch.clear();
            let progress = stream
                .next_batch(&mut batch, 64)
                .map_err(|e| format!("listing {path:?}: {e}"))?;
            for e in batch.iter() {
                let here = format!("{path}/{}", e.name);
                if e.kind == NodeKind::Directory {
                    todo.push((here.clone(), e.node));
                }
                out.insert(here, (e.kind, e.size));
            }
            if progress == DirProgress::Done {
                break;
            }
        }
    }
    Ok(out)
}

/// The image each operation starts from: `Docs` holding `ReadMe`, a second folder, a file to
/// overwrite and one to remove. The volume is the builder's, or (`ATLAS_HFS_BASE=<image>`) one
/// `mkfs.hfs -h` made, so that `fsck.hfs` can judge the cuts too.
fn cut_base() -> Vec<u8> {
    let image = match std::env::var_os("ATLAS_HFS_BASE") {
        Some(path) => std::fs::read(path).expect("the base image reads"),
        None => base(512, 400, 4096),
    };
    let (target, fs) = mount(image);
    let docs = match list(&fs, ROOT).get("Docs") {
        Some((n, _, _)) => *n,
        None => dir(&fs, ROOT, "Docs"),
    };
    if !list(&fs, docs).contains_key("ReadMe") {
        file(&fs, docs, "ReadMe", &bytes_of(1000, 2));
    }
    dir(&fs, ROOT, "Dest");
    file(&fs, docs, "Old", &bytes_of(5000, 3));
    file(&fs, docs, "Gone", &bytes_of(1500, 4));
    fs.close().expect("close");
    target.snapshot()
}

/// With `ATLAS_HFS_FINAL_DUMP=<folder>`: the finished volume of an operation as `final-<op>.img`
/// and what our reader shows in it as the folder `final-<op>.tree`, for an outside reader
/// (7-Zip) to extract and compare.
fn dump_final(label: &str, image: &[u8]) {
    let Ok(dir) = std::env::var("ATLAS_HFS_FINAL_DUMP") else {
        return;
    };
    let root = std::path::Path::new(&dir);
    std::fs::create_dir_all(root).expect("dump folder");
    std::fs::write(root.join(format!("final-{label}.img")), image).expect("dump");
    let fs = crate::mount(Arc::new(MemSource::new(image.to_vec()))).expect("mounts");
    let mut todo = vec![(root.join(format!("final-{label}.tree")), ROOT)];
    while let Some((path, folder)) = todo.pop() {
        std::fs::create_dir_all(&path).expect("tree folder");
        for (name, (node, kind, _)) in list(&fs, folder) {
            if kind == NodeKind::Directory {
                todo.push((path.join(&name), node));
            } else {
                std::fs::write(path.join(&name), read_all(&fs, node)).expect("tree file");
            }
        }
    }
}

type CutOp = fn(&HfsWrite) -> bool;

fn make(fs: &HfsWrite, parent: NodeId, name: &str, data: &[u8]) -> bool {
    fs.create_file(
        parent,
        name,
        &mut &data[..],
        data.len() as u64,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
    .is_ok()
}
fn find(fs: &HfsWrite, parent: NodeId, name: &str) -> NodeId {
    list(fs, parent).get(name).map(|(n, _, _)| *n).expect(name)
}

fn op_create_file(fs: &HfsWrite) -> bool {
    make(fs, find(fs, ROOT, "Docs"), "Created", &bytes_of(9000, 7))
}
fn op_create_folder(fs: &HfsWrite) -> bool {
    match fs.create_dir(ROOT, "Brand new folder", &NewTimes::default()) {
        Ok(sub) => make(fs, sub, "Inside", &bytes_of(700, 8)),
        Err(_) => false,
    }
}
fn op_overwrite(fs: &HfsWrite) -> bool {
    let old = find(fs, find(fs, ROOT, "Docs"), "Old");
    let data = bytes_of(12_000, 9);
    fs.overwrite(
        old,
        &mut &data[..],
        data.len() as u64,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
    .is_ok()
}
fn op_rename_move(fs: &HfsWrite) -> bool {
    let readme = find(fs, find(fs, ROOT, "Docs"), "ReadMe");
    fs.rename(readme, find(fs, ROOT, "Dest"), "Moved").is_ok()
}
fn op_remove(fs: &HfsWrite) -> bool {
    fs.remove(find(fs, find(fs, ROOT, "Docs"), "Gone")).is_ok()
}

/// The volume left by a cut is the old tree or the new one, mounts, and `check` finds nothing but
/// the dirty bit (the "not cleanly unmounted" flag is the documented sign of a cut: the writer
/// refuses such a volume until `fsck.hfs` has run). With `ATLAS_HFS_CUT_DUMP=<folder>` a few of
/// the cuts are kept for `fsck.hfs`.
#[test]
fn every_operation_cut_in_every_mode_leaves_a_flagged_volume_or_the_old_or_the_new_tree() {
    let before = cut_base();
    let ops: [(&str, CutOp); 5] = [
        ("create-file", op_create_file),
        ("create-folder", op_create_folder),
        ("overwrite", op_overwrite),
        ("rename-move", op_rename_move),
        ("remove", op_remove),
    ];
    let mut cuts = 0usize;
    for (label, op) in ops {
        let old = tree_of(&before).expect("the base lists");
        let new = {
            let (target, fs) = mount(before.clone());
            assert!(op(&fs), "{label}: the uncut run succeeds");
            fs.close().expect("close");
            dump_final(label, &target.snapshot());
            tree_of(&target.snapshot()).expect("the finished volume lists")
        };
        assert_ne!(old, new, "{label}: the operation changes the tree");
        for mode in [CutMode::Fail, CutMode::DropSilently, CutMode::TearSector] {
            let mut judge = |after: u64, image: &[u8]| -> Result<(), String> {
                // Classic HFS has no journal. A cut leaves a volume that says so (the writer clears
                // the "unmounted cleanly" bit before it writes anything else, and the app refuses
                // such a volume until `fsck.hfs` has run) with leaked blocks, stale counters or a
                // half-inserted catalog record, all of which `fsck.hfs -y` puts right (the shell
                // script of Y4 Z checks that on the kept images). What no cut may leave: a block
                // two forks share, a used block the bitmap calls free, an id used twice. A volume
                // that is not flagged must be whole: no problem and the old or the new tree.
                const NEVER: [&str; 4] = [
                    "is used by",
                    "is in use but the bitmap marks it free",
                    "is used by two items",
                    "has two threads",
                ];
                let report = check(Arc::new(MemSource::new(image.to_vec())));
                if let Some(p) = report
                    .problems
                    .iter()
                    .find(|p| NEVER.iter().any(|n| p.contains(n)))
                {
                    return Err(format!("check: {p}"));
                }
                let flagged = report
                    .problems
                    .iter()
                    .any(|p| p.contains("not cleanly unmounted"));
                // Every cut, flagged or not, opens for reading: the reader reports an error for a
                // half-inserted record, it never panics or refuses the whole volume.
                crate::mount(Arc::new(MemSource::new(image.to_vec())))
                    .map_err(|e| format!("a cut volume does not mount: {e}"))?;
                if !flagged {
                    if !report.is_clean() {
                        return Err(format!(
                            "a volume that is not flagged has problems: {report}"
                        ));
                    }
                    let tree = tree_of(image)?;
                    if tree != old && tree != new {
                        return Err("the tree is neither the old nor the new one".into());
                    }
                }
                if let Ok(dir) = std::env::var("ATLAS_HFS_CUT_DUMP") {
                    std::fs::create_dir_all(&dir).expect("dump folder");
                    std::fs::write(format!("{dir}/{label}-{mode:?}-{after}.img"), image)
                        .expect("dump");
                }
                Ok(())
            };
            let result = run_crash_cuts(
                mode,
                &mut || before.clone(),
                &mut |target| {
                    let fs = mount_writable(target, opts())?;
                    let _ = op(&fs);
                    fs.close()
                },
                &mut judge,
            )
            .unwrap_or_else(|e| panic!("{label} {mode:?}: the uncut run failed: {e}"));
            assert!(result.is_clean(), "{label} {mode:?}: {result}");
            cuts += result.points.len();
        }
    }
    assert!(cuts > 30, "{cuts} cuts ran");
}
