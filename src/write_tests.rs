// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Tests of the writable mount ([`crate::write`]) and the checker
//! ([`crate::check`]): the refusals, names, a failed or cancelled operation
//! leaving the image as it was, a long sequence that splits and grows the
//! catalog, and (ignored, needs WSL with `hfsprogs`) the outside checker.

use std::collections::BTreeMap;
use std::io::Read;
use std::ops::ControlFlow;
use std::sync::Arc;

use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{
    DirBatch, DirProgress, FileSystem, FileSystemWrite, NewTimes, NodeId, NodeKind, Stream,
    Timestamp,
};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemSource, MemTarget};

use crate::check::check;
use crate::mdb::Mdb;
use crate::test_volume::VolumeBuilder;
use crate::write::{HfsWrite, WriteOptions, mount_writable};

const ROOT: NodeId = NodeId(2);
/// The fixed clock of the tests.
const NOW_UNIX: i64 = 1_700_000_000;
const OFFSET: i32 = 3600;

fn opts() -> WriteOptions {
    WriteOptions {
        utc_offset_secs: OFFSET,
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
    let fs = mount_writable(target.clone(), opts()).expect("mount_writable");
    (target, fs)
}

fn refusal(image: Vec<u8>) -> String {
    let target = Arc::new(MemTarget::new(image.clone()));
    let result = mount_writable(target.clone(), opts());
    assert_eq!(target.snapshot(), image, "a refused mount wrote something");
    match result {
        Err(Error::ReadOnly { reason }) => reason.into_owned(),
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
    let w = fs.write_support(ROOT);
    assert!(w.create.is_yes());
    assert!(!w.rename.is_yes() && !w.remove.is_yes() && !w.overwrite.is_yes());
    let readme = fs.lookup(NodeId(16), "ReadMe").unwrap().unwrap();
    let w = fs.write_support(readme);
    assert!(!w.create.is_yes());
    assert!(matches!(
        fs.rename(readme, ROOT, "x"),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(fs.remove(readme), Err(Error::Unsupported(_))));
    assert!(!fs.write_support(NodeId(12345)).create.is_yes());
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
    // One-block clumps and a fragmented catalog: the extents file cannot hold
    // the catalog's extents for long, so the tree stops growing.
    let image = base(512, 3000, 512);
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
        "rm -f /tmp/atlas-c3a-base.img && dd if=/dev/zero of=/tmp/atlas-c3a-base.img bs=1M count=32 2>/dev/null \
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
    for i in 0..2000 {
        dir(&fs, many, &format!("Folder number {i:04}"));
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
