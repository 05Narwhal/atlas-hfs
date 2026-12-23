// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Repair inside a write on classic HFS ([`crate::write`]).

use std::ops::ControlFlow;
use std::sync::{Arc, Mutex};

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes, NodeId, Stream};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemSource, MemTarget};
use atlas_fs_core::repair::{RepairJournal, Saved};

use crate::check::check;
use crate::mdb::Mdb;
use crate::test_volume::VolumeBuilder;
use crate::write::{HfsWrite, WriteOptions, mount_writable};

#[derive(Debug, Default)]
struct Kept {
    saved: Mutex<Vec<Saved>>,
    notes: Mutex<Vec<String>>,
}

impl RepairJournal for Kept {
    fn save(&self, _: &str, saved: &[Saved]) -> Result<()> {
        self.saved.lock().unwrap().extend_from_slice(saved);
        Ok(())
    }

    fn note(&self, _: &str, line: &str) {
        self.notes.lock().unwrap().push(line.to_owned());
    }
}

const ROOT: NodeId = NodeId(2);
const FILE: usize = 40_000;

fn opts() -> WriteOptions {
    WriteOptions::new(0)
}

fn bits_at(image: &[u8]) -> (usize, usize) {
    let mdb = Mdb::parse(&image[1024..]).expect("mdb");
    (
        usize::from(mdb.bitmap_start) * 512,
        usize::from(mdb.total_blocks),
    )
}

fn bitmap_of(image: &[u8]) -> Vec<bool> {
    let (at, total) = bits_at(image);
    (0..total)
        .map(|b| image[at + b / 8] & (0x80 >> (b % 8)) != 0)
        .collect()
}

/// Flips the bitmap bits of `blocks`; with `count` the free count follows.
fn flip(image: &mut [u8], blocks: &[usize], count: bool) {
    let (at, _) = bits_at(image);
    let mut free = u16::from_be_bytes([image[1024 + 34], image[1024 + 35]]);
    for &b in blocks {
        let mask = 0x80u8 >> (b % 8);
        image[at + b / 8] ^= mask;
        if image[at + b / 8] & mask == 0 {
            free += 1;
        } else {
            free -= 1;
        }
    }
    if count {
        image[1024 + 34..1024 + 36].copy_from_slice(&free.to_be_bytes());
    }
}

fn add(fs: &HfsWrite, name: &str, data: &[u8]) {
    fs.create_file(
        ROOT,
        name,
        &mut &data[..],
        data.len() as u64,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
    .unwrap_or_else(|e| panic!("create_file {name:?}: {e}"));
}

fn data(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn reads_back(fs: &dyn FileSystem) {
    let node = fs.lookup(ROOT, "keep").unwrap().expect("keep");
    let source = fs.open(node, Stream::Data).unwrap();
    let mut out = vec![0u8; source.len() as usize];
    source.read_at(0, &mut out).unwrap();
    assert_eq!(out, data(3, FILE));
}

/// A volume with one file written, and the blocks that file holds.
fn volume() -> (Vec<u8>, Vec<usize>) {
    let mut b = VolumeBuilder::new("Atlas");
    b.block_size(512).spare_blocks(4000);
    let empty = b.build();
    let target = Arc::new(MemTarget::new(empty.clone()));
    let fs = mount_writable(target.clone(), opts()).unwrap();
    add(&fs, "keep", &data(3, FILE));
    fs.close().unwrap();
    let image = target.snapshot();
    let held = bitmap_of(&empty)
        .iter()
        .zip(bitmap_of(&image))
        .enumerate()
        .filter(|(_, (was, is))| !**was && *is)
        .map(|(block, _)| block)
        .collect();
    (image, held)
}

fn free_blocks(image: &[u8], n: usize) -> Vec<usize> {
    let used = bitmap_of(image);
    (used.len() / 2..used.len())
        .filter(|&b| !used[b])
        .take(n)
        .collect()
}

fn clean(image: &[u8]) {
    let report = check(Arc::new(MemSource::new(image.to_vec())));
    assert!(report.is_clean(), "{report}");
}

fn repairing(image: Vec<u8>, journal: &Arc<Kept>) -> (Arc<MemTarget>, HfsWrite) {
    let target = Arc::new(MemTarget::new(image));
    let fs = mount_writable(target.clone(), opts().with_repair(journal.clone())).unwrap();
    (target, fs)
}

#[test]
fn lost_blocks_and_blocks_marked_free_are_put_right_by_the_first_write() {
    let (mut image, held) = volume();
    let lost = free_blocks(&image, 5);
    flip(&mut image, &held, true);
    flip(&mut image, &lost, false);
    let journal = Arc::new(Kept::default());
    let (target, fs) = repairing(image.clone(), &journal);
    assert_eq!(target.snapshot(), image, "the mount wrote something");
    assert!(journal.saved.lock().unwrap().is_empty());

    add(&fs, "big", &data(9, 600_000));
    reads_back(&fs);
    fs.close().unwrap();
    clean(&target.snapshot());
    let used = bitmap_of(&target.snapshot());
    assert!(lost.iter().all(|&b| !used[b]));
    let notes = journal.notes.lock().unwrap().join("\n");
    assert!(
        notes.contains("freed 5 blocks") && notes.contains("marked free"),
        "{notes}"
    );
    for s in journal.saved.lock().unwrap().iter() {
        let at = s.offset as usize;
        assert_eq!(
            s.bytes,
            image[at..at + s.bytes.len()],
            "kept after a change"
        );
    }
}

#[test]
fn other_damage_stops_the_repair_and_refuses_a_volume_that_could_lose_data() {
    let (mut image, held) = volume();
    // drFilCnt is wrong: something this does not repair.
    image[1024 + 84..1024 + 88].copy_from_slice(&7u32.to_be_bytes());
    let lost = free_blocks(&image, 3);
    let mut leaked = image.clone();
    flip(&mut leaked, &lost, true);
    let journal = Arc::new(Kept::default());
    let (target, fs) = repairing(leaked, &journal);
    fs.create_dir(ROOT, "new", &NewTimes::default()).unwrap();
    fs.close().unwrap();
    let used = bitmap_of(&target.snapshot());
    assert!(lost.iter().all(|&b| used[b]), "freed on a damaged volume");
    assert!(journal.saved.lock().unwrap().is_empty());
    assert!(journal.notes.lock().unwrap().join("\n").contains("skipped"));

    flip(&mut image, &held, true);
    let target = Arc::new(MemTarget::new(image.clone()));
    let result = mount_writable(target.clone(), opts().with_repair(journal));
    assert!(matches!(result, Err(Error::ReadOnly { .. })));
    assert_eq!(target.snapshot(), image);
}

/// A journal that cannot keep anything.
#[derive(Debug)]
struct Full;

impl RepairJournal for Full {
    fn save(&self, _: &str, _: &[Saved]) -> Result<()> {
        Err(Error::ReadOnly {
            reason: "no room".into(),
        })
    }

    fn note(&self, _: &str, _: &str) {}
}

#[test]
fn without_the_old_bytes_kept_nothing_is_repaired() {
    let (mut image, held) = volume();
    let lost = free_blocks(&image, 3);
    flip(&mut image, &lost, true);
    let target = Arc::new(MemTarget::new(image.clone()));
    let fs = mount_writable(target.clone(), opts().with_repair(Arc::new(Full))).unwrap();
    fs.create_dir(ROOT, "new", &NewTimes::default()).unwrap();
    fs.close().unwrap();
    let used = bitmap_of(&target.snapshot());
    assert!(lost.iter().all(|&b| used[b]));

    // Going on without the repair would overwrite the file, so the write is refused.
    flip(&mut image, &held, true);
    let target = Arc::new(MemTarget::new(image.clone()));
    let fs = mount_writable(target.clone(), opts().with_repair(Arc::new(Full))).unwrap();
    let made = fs.create_dir(ROOT, "new", &NewTimes::default());
    assert!(matches!(made, Err(Error::ReadOnly { .. })));
    fs.close().unwrap();
    assert_eq!(target.snapshot(), image);
}

#[test]
fn without_a_journal_the_map_is_left_as_it_is() {
    let (mut image, _) = volume();
    let lost = free_blocks(&image, 3);
    flip(&mut image, &lost, true);
    let target = Arc::new(MemTarget::new(image));
    let fs = mount_writable(target.clone(), opts()).unwrap();
    fs.create_dir(ROOT, "new", &NewTimes::default()).unwrap();
    fs.close().unwrap();
    let used = bitmap_of(&target.snapshot());
    assert!(lost.iter().all(|&b| used[b]));
}

/// A target that keeps the image after every write.
struct Cuts {
    inner: MemTarget,
    images: Mutex<Vec<Vec<u8>>>,
}

impl BlockSource for Cuts {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.inner.read_at(offset, buf)
    }
}

impl BlockTarget for Cuts {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        self.inner.write_at(offset, buf)?;
        self.images.lock().unwrap().push(self.inner.snapshot());
        Ok(())
    }
    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }
}

/// Every image a power cut could leave while the repair and the first write run, after the
/// faulty one.
fn cuts(image: &[u8]) -> Vec<Vec<u8>> {
    let target = Arc::new(Cuts {
        inner: MemTarget::new(image.to_vec()),
        images: Mutex::new(vec![image.to_vec()]),
    });
    let journal = Arc::new(Kept::default());
    let fs = mount_writable(target.clone(), opts().with_repair(journal)).unwrap();
    fs.create_dir(ROOT, "new", &NewTimes::default()).unwrap();
    fs.close().unwrap();
    target.images.lock().unwrap().clone()
}

fn both_faults() -> Vec<u8> {
    let (mut image, held) = volume();
    let lost = free_blocks(&image, 4);
    flip(&mut image, &held, true);
    flip(&mut image, &lost, false);
    image
}

#[test]
fn a_cut_during_the_repair_keeps_every_file() {
    for cut in cuts(&both_faults()) {
        let fs = crate::mount(Arc::new(MemSource::new(cut))).unwrap();
        reads_back(&fs);
    }
}

/// Writes the faulty, cut and repaired volumes to `ATLAS_REPAIR_OUT` for `fsck.hfs`; the
/// faulty volume is the one in `ATLAS_REPAIR_CUT_OF`, or one made here.
#[test]
#[ignore = "writes images for the outside checker"]
fn repair_images_for_fsck() {
    let Ok(out) = std::env::var("ATLAS_REPAIR_OUT") else {
        return;
    };
    let out = std::path::PathBuf::from(out);
    std::fs::create_dir_all(&out).unwrap();
    let image = match std::env::var("ATLAS_REPAIR_CUT_OF") {
        Ok(path) => std::fs::read(path).unwrap(),
        Err(_) => both_faults(),
    };
    for (i, cut) in cuts(&image).into_iter().enumerate() {
        std::fs::write(out.join(format!("cut-{i:02}-hfs.img")), cut).unwrap();
    }
}

/// Repairs, with one new folder, every `*.img` in `ATLAS_REPAIR_IN` in place.
#[test]
#[ignore = "repairs volumes another system made"]
#[allow(clippy::print_stdout)]
fn repair_volumes_in_a_folder() {
    let Ok(folder) = std::env::var("ATLAS_REPAIR_IN") else {
        return;
    };
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "img") {
            continue;
        }
        let journal = Arc::new(Kept::default());
        let (target, fs) = repairing(std::fs::read(&path).unwrap(), &journal);
        fs.create_dir(ROOT, "made by the repair run", &NewTimes::default())
            .unwrap();
        fs.close().unwrap();
        std::fs::write(&path, target.snapshot()).unwrap();
        println!(
            "{}: {}",
            path.display(),
            journal.notes.lock().unwrap().join("\n")
        );
    }
}
