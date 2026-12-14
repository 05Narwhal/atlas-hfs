// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fuzzes the classic HFS writer building blocks (the writable mount has its
//! own target, `hfs_write`) on an in-memory volume:
//! the B-tree writer (on a catalog-like tree with the real catalog key
//! order), the allocator and the fork writer (with the extents overflow
//! tree).
//!
//! The input is a script. Six header bytes: flags (bit 0: damage one byte of
//! a tree's first block before the volume is opened), two bytes that choose
//! which of the 48 filler blocks are free (so forks get fragmented), two that
//! place the damaged byte, and its value. Then operations, one opcode byte
//! each: insert, delete, replace (a case-only rename with new data), write a
//! fork (with an optional cancel part-way), free a fork, commit, insert and
//! roll back, and compare the writer's view with the model.
//!
//! After the script everything is committed and the volume reopened: both
//! trees must verify, every key and value must equal the model, the
//! allocator's free count must equal the bitmap's, the runs of live forks
//! must be disjoint and marked used, and every live fork must read back
//! byte for byte through `fork_map`. With a damaged byte the writer must
//! refuse or work; nothing is checked but that it does not panic.

#![no_main]

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::sync::OnceLock;

use atlas_fs_core::error::Error;
use atlas_hfs::catalog::{CatalogKey, encode_key};
use atlas_hfs::fork_write::testing::{MemVolume, compare_raw_catalog_keys};
use atlas_hfs::fork_write::{
    NewFork, compare_extent_keys, free_fork, no_growth_with, write_new_fork_in,
};
use atlas_hfs::mdb::Mdb;
use atlas_hfs::order::weight;
use atlas_hfs::test_volume::{FileSpec, VolumeBuilder, fork_bytes};
use atlas_hfsplus::btree_write::{no_growth, verify_tree};
use atlas_hfsplus::extents::ForkType;
use libfuzzer_sys::fuzz_target;

const BS: u32 = 16384;
const FILLER_BLOCKS: u32 = 48;
const MAX_OPS: usize = 300;

/// The volume image and the filler file's blocks.
fn base() -> &'static (Vec<u8>, Vec<u32>) {
    static BASE: OnceLock<(Vec<u8>, Vec<u32>)> = OnceLock::new();
    BASE.get_or_init(|| {
        let mut b = VolumeBuilder::new("Fuzz");
        b.block_size(BS).catalog_fragments(1);
        b.folder(2, "Docs", 16);
        b.file(16, "ReadMe", 17, FileSpec::new(1000));
        b.file(
            2,
            "Filler",
            18,
            FileSpec::new(u64::from(BS) * u64::from(FILLER_BLOCKS)),
        );
        let built = b.finish();
        let entry = built.manifest.by_id(18).expect("filler").clone();
        let blocks = entry
            .data_extents
            .iter()
            .flat_map(|&(start, count)| start..start + count)
            .collect();
        (built.image, blocks)
    })
}

struct Cur<'a> {
    data: &'a [u8],
    at: usize,
}

impl Cur<'_> {
    fn u8(&mut self) -> u8 {
        let b = self.data.get(self.at).copied().unwrap_or(0);
        self.at = self.at.saturating_add(1);
        b
    }

    fn done(&self) -> bool {
        self.at >= self.data.len()
    }
}

fn name_from(cur: &mut Cur<'_>) -> Vec<u8> {
    const ALPHA: [u8; 12] = [
        b'a', b'A', b'b', b'B', b'z', 0x8A, 0x80, b' ', 0xCA, b'_', 0xE0, 0xFF,
    ];
    let b = cur.u8();
    let len = if b >= 0xF0 {
        31
    } else {
        1 + usize::from(b % 6)
    };
    (0..len)
        .map(|_| ALPHA[usize::from(cur.u8()) % ALPHA.len()])
        .collect()
}

fn data_from(cur: &mut Cur<'_>) -> Vec<u8> {
    let n = 2 * (1 + usize::from(cur.u8() % 50));
    vec![cur.u8(); n]
}

/// The key as the model compares it: the parent and the name's weights.
fn fold(parent: u32, name: &[u8]) -> (u32, Vec<u8>) {
    (parent, name.iter().map(|&b| weight(b)).collect())
}

fn key_bytes(parent: u32, name: &[u8]) -> Vec<u8> {
    encode_key(parent, name)[1..].to_vec()
}

/// Flips the case of ASCII letters: a different spelling of the same key.
fn flipped(name: &[u8]) -> Vec<u8> {
    name.iter()
        .map(|&b| if b.is_ascii_alphabetic() { b ^ 0x20 } else { b })
        .collect()
}

struct Entry {
    parent: u32,
    name: Vec<u8>,
    data: Vec<u8>,
}

struct Live {
    id: u32,
    fork: NewFork,
    len: u64,
}

struct Script {
    v: MemVolume,
    strict: bool,
    model: BTreeMap<(u32, Vec<u8>), Entry>,
    forks: Vec<Live>,
    next_id: u32,
}

impl Script {
    fn fail(&self, what: &str, e: &Error) {
        if self.strict {
            panic!("{what}: {e:?}");
        }
    }

    fn insert(&mut self, parent: u32, name: &[u8], data: Vec<u8>) {
        let key = key_bytes(parent, name);
        let folded = fold(parent, name);
        let header = *self.v.catalog.header();
        match self.v.catalog.insert(&key, &data, &mut no_growth) {
            Ok(()) => {
                if self.strict {
                    assert!(
                        !self.model.contains_key(&folded),
                        "insert of an existing key succeeded"
                    );
                }
                self.model.insert(
                    folded,
                    Entry {
                        parent,
                        name: name.to_vec(),
                        data,
                    },
                );
            }
            Err(Error::AlreadyExists { .. }) => {
                if self.strict {
                    assert!(self.model.contains_key(&folded), "refused a new key");
                }
            }
            Err(Error::NoSpace {
                what: "catalog full",
                ..
            }) => {
                if self.strict {
                    assert_eq!(
                        *self.v.catalog.header(),
                        header,
                        "failed insert changed the header"
                    );
                }
            }
            Err(e) => self.fail("insert", &e),
        }
    }

    fn delete(&mut self, idx: u8) {
        let existing = idx & 1 == 1 && !self.model.is_empty();
        if existing {
            let n = usize::from(idx >> 1) % self.model.len();
            let Some((folded, entry)) = self.model.iter().nth(n) else {
                return;
            };
            let (folded, key) = (folded.clone(), key_bytes(entry.parent, &entry.name));
            match self.v.catalog.delete(&key) {
                Ok(()) => {
                    self.model.remove(&folded);
                }
                Err(e) => self.fail("delete", &e),
            }
        } else {
            let name = [b'q', idx];
            let folded = fold(9, &name);
            match self.v.catalog.delete(&key_bytes(9, &name)) {
                Ok(()) => {
                    if self.strict {
                        panic!("deleted a key that is not there");
                    }
                    self.model.remove(&folded);
                }
                Err(Error::NotFound { .. }) => {
                    if self.strict {
                        assert!(
                            !self.model.contains_key(&folded),
                            "a present key was missing"
                        );
                    }
                }
                Err(e) => self.fail("delete of a missing key", &e),
            }
        }
    }

    fn replace(&mut self, idx: u8, data: Vec<u8>) {
        if self.model.is_empty() {
            return;
        }
        let n = usize::from(idx) % self.model.len();
        let Some((folded, entry)) = self.model.iter().nth(n) else {
            return;
        };
        let folded = folded.clone();
        let old = key_bytes(entry.parent, &entry.name);
        let name = flipped(&entry.name);
        let parent = entry.parent;
        let new = key_bytes(parent, &name);
        match self.v.catalog.replace(&old, &new, &data, &mut no_growth) {
            Ok(()) => {
                self.model.insert(folded, Entry { parent, name, data });
            }
            Err(Error::NoSpace {
                what: "catalog full",
                ..
            }) => {}
            Err(e) => self.fail("replace", &e),
        }
    }

    fn write_fork(&mut self, a: u8, b: u8, cancel: u8) {
        let id = self.next_id;
        self.next_id += 1;
        let limit = u64::from(BS) * 8 + 1;
        let len = (u64::from(a) * 700 + u64::from(b)) % limit;
        let data = fork_bytes(id, false, len);
        let cancel_at = (cancel % 4 == 0).then(|| 1 + u32::from(cancel >> 2) % 3);
        let free = self.v.alloc.free_blocks();
        let hint = self.v.alloc.hint();
        let header = *self.v.extents.header();
        let dirty: Vec<u64> = self.v.extents.dirty_nodes().iter().map(|n| n.0).collect();
        let pieces: Vec<u64> = self.v.alloc.dirty_pieces().iter().map(|p| p.0).collect();
        let mut calls = 0u32;
        let result = write_new_fork_in(
            &self.v.area,
            self.v.geometry,
            &mut self.v.alloc,
            &mut self.v.extents,
            id,
            ForkType::Data,
            &mut &data[..],
            len,
            &mut |_| {
                calls += 1;
                if cancel_at == Some(calls) {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
            &mut no_growth_with,
            BS as usize,
        );
        match result {
            Ok(fork) => {
                assert_eq!(fork.logical_size, len);
                self.forks.push(Live { id, fork, len });
            }
            Err(e) => {
                let allowed = match &e {
                    Error::Cancelled => cancel_at.is_some(),
                    Error::NoSpace { .. } => true,
                    _ => false,
                };
                if self.strict {
                    assert!(allowed, "write_new_fork: {e:?}");
                }
                if self.strict || allowed {
                    assert_eq!(self.v.alloc.free_blocks(), free, "free count after {e:?}");
                    assert_eq!(self.v.alloc.hint(), hint);
                    assert_eq!(*self.v.extents.header(), header);
                    let dirty_now: Vec<u64> =
                        self.v.extents.dirty_nodes().iter().map(|n| n.0).collect();
                    let pieces_now: Vec<u64> =
                        self.v.alloc.dirty_pieces().iter().map(|p| p.0).collect();
                    assert_eq!((dirty_now, pieces_now), (dirty, pieces));
                }
            }
        }
    }

    fn free_fork(&mut self, idx: u8) {
        if self.forks.is_empty() {
            return;
        }
        let n = usize::from(idx) % self.forks.len();
        let live = self.forks.remove(n);
        let result = free_fork(
            &mut self.v.alloc,
            &mut self.v.extents,
            live.id,
            ForkType::Data,
            &live.fork.runs,
        );
        if let Err(e) = result {
            self.fail("free_fork", &e);
        }
    }

    fn commit(&mut self) {
        if let Err(e) = self.v.commit() {
            self.fail("commit", &e);
        }
    }

    /// The writer's catalog equals the model, in order.
    fn compare_view(&mut self) {
        let mut seen: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let scanned = self.v.catalog.scan(&mut |k, d| {
            seen.push((k.to_vec(), d.to_vec()));
            ControlFlow::Continue(())
        });
        if let Err(e) = scanned {
            self.fail("scan", &e);
            return;
        }
        if !self.strict {
            return;
        }
        let want: Vec<(Vec<u8>, Vec<u8>)> = self
            .model
            .values()
            .map(|e| (key_bytes(e.parent, &e.name), e.data.clone()))
            .collect();
        assert_eq!(seen, want, "writer view differs from the model");
    }

    fn rollback_probe(&mut self, cur: &mut Cur<'_>) {
        let cp = self.v.catalog.checkpoint();
        let header = *self.v.catalog.header();
        let before: Vec<u64> = self.v.catalog.dirty_nodes().iter().map(|n| n.0).collect();
        let saved: Vec<(Vec<u8>, Vec<u8>)> = {
            let mut out = Vec::new();
            let _ = self.v.catalog.scan(&mut |k, d| {
                out.push((k.to_vec(), d.to_vec()));
                ControlFlow::Continue(())
            });
            out
        };
        for _ in 0..1 + usize::from(cur.u8() % 3) {
            let parent = 1 + u32::from(cur.u8() % 5);
            let name = name_from(cur);
            let data = data_from(cur);
            let _ = self
                .v
                .catalog
                .insert(&key_bytes(parent, &name), &data, &mut no_growth);
        }
        self.v.catalog.rollback(cp);
        if self.strict {
            assert_eq!(
                *self.v.catalog.header(),
                header,
                "rollback left the header changed"
            );
            let after: Vec<u64> = self.v.catalog.dirty_nodes().iter().map(|n| n.0).collect();
            assert_eq!(after, before, "rollback left dirty nodes");
            let mut now = Vec::new();
            self.v
                .catalog
                .scan(&mut |k, d| {
                    now.push((k.to_vec(), d.to_vec()));
                    ControlFlow::Continue(())
                })
                .expect("scan after rollback");
            assert_eq!(now, saved, "rollback changed the records");
        }
    }

    fn finish(&mut self) {
        self.commit();
        if !self.strict {
            return;
        }
        // Both trees verify, and the catalog holds exactly the model.
        let catalog = self.v.catalog_reader().expect("catalog reader");
        verify_tree(&catalog, compare_raw_catalog_keys).expect("catalog tree");
        let mut cursor = catalog.first().expect("first");
        let mut disk: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        while let Some(r) = cursor.next_record().expect("record") {
            disk.push((r.key.to_vec(), r.data.to_vec()));
        }
        let want: Vec<(Vec<u8>, Vec<u8>)> = self
            .model
            .values()
            .map(|e| (key_bytes(e.parent, &e.name), e.data.clone()))
            .collect();
        assert_eq!(disk, want, "catalog on disk differs from the model");
        verify_tree(
            &self.v.extents_reader().expect("extents reader"),
            compare_extent_keys,
        )
        .expect("extents tree");

        // Space: the free count equals the bitmap's, live forks are disjoint
        // and marked used.
        assert_eq!(
            self.v.alloc.free_blocks(),
            self.v.free_on_disk().expect("bitmap"),
            "allocator and bitmap disagree"
        );
        let mut claimed: BTreeMap<u32, u32> = BTreeMap::new();
        for live in &self.forks {
            for run in &live.fork.runs {
                for block in run.start..run.start + run.count {
                    assert!(
                        claimed.insert(block, live.id).is_none(),
                        "block {block} is in two forks"
                    );
                }
            }
        }
        for run in atlas_hfs::fork_write::runs_of(&self.v.catalog_map)
            .into_iter()
            .chain(atlas_hfs::fork_write::runs_of(&self.v.extents_map))
        {
            for block in run.start..run.start + run.count {
                assert!(!claimed.contains_key(&block), "a fork overlaps a tree file");
            }
        }
        let bitmap_at = usize::try_from(self.v.mdb.bitmap_offset()).expect("offset");
        let image = self.v.target.snapshot();
        for &block in claimed.keys() {
            let byte = image[bitmap_at + block as usize / 8];
            assert!(byte & (0x80 >> (block % 8)) != 0, "block {block} is free");
        }

        // Every live fork reads back byte for byte.
        for live in &self.forks {
            let back = self
                .v
                .read_fork(live.id, ForkType::Data, &live.fork.first, live.len)
                .expect("read_fork");
            assert_eq!(
                back,
                fork_bytes(live.id, false, live.len),
                "fork {}",
                live.id
            );
        }

        // And the volume mounts again with the same free count.
        let again = MemVolume::open(self.v.target.snapshot()).expect("reopen");
        assert_eq!(again.alloc.free_blocks(), self.v.alloc.free_blocks());
    }
}

fuzz_target!(|data: &[u8]| {
    let mut cur = Cur { data, at: 0 };
    let flags = cur.u8();
    let pattern = u16::from_le_bytes([cur.u8(), cur.u8()]);
    let place = usize::from(u16::from_le_bytes([cur.u8(), cur.u8()]));
    let xor = cur.u8() | 1;

    let (image, filler) = base();
    let mut image = image.clone();
    let bitmap_at = {
        let mdb = Mdb::parse(&image[1024..]).expect("mdb");
        usize::try_from(mdb.bitmap_offset()).expect("offset")
    };
    for (i, &block) in filler.iter().enumerate() {
        let at = bitmap_at + block as usize / 8;
        let bit = 0x80u8 >> (block % 8);
        if (pattern >> (i % 16)) & 1 == 1 {
            image[at] |= bit;
        } else {
            image[at] &= !bit;
        }
    }
    let strict = flags & 1 == 0;
    if !strict {
        // Damage one byte in the first block of a tree file.
        let mdb = Mdb::parse(&image[1024..]).expect("mdb");
        let extent = if flags & 2 == 0 {
            mdb.ct_extents[0]
        } else {
            mdb.xt_extents[0]
        };
        let at = mdb.alloc_start() as usize
            + usize::from(extent.start_block) * BS as usize
            + place % BS as usize;
        image[at] ^= xor;
    }

    let Ok(v) = MemVolume::open(image) else {
        return;
    };
    let mut model = BTreeMap::new();
    if strict {
        let mut cursor = v
            .catalog_reader()
            .expect("catalog reader")
            .first()
            .expect("first");
        while let Some(r) = cursor.next_record().expect("record") {
            let key = CatalogKey::parse(r.key).expect("catalog key");
            model.insert(
                fold(key.parent_id, key.name),
                Entry {
                    parent: key.parent_id,
                    name: key.name.to_vec(),
                    data: r.data.to_vec(),
                },
            );
        }
    }
    let mut s = Script {
        v,
        strict,
        model,
        forks: Vec::new(),
        next_id: 1000,
    };
    for _ in 0..MAX_OPS {
        if cur.done() {
            break;
        }
        match cur.u8() % 8 {
            0 => {
                let parent = 1 + u32::from(cur.u8() % 5);
                let name = name_from(&mut cur);
                let data = data_from(&mut cur);
                s.insert(parent, &name, data);
            }
            1 => {
                let idx = cur.u8();
                s.delete(idx);
            }
            2 => {
                let idx = cur.u8();
                let data = data_from(&mut cur);
                s.replace(idx, data);
            }
            3 => {
                let (a, b, c) = (cur.u8(), cur.u8(), cur.u8());
                s.write_fork(a, b, c);
            }
            4 => {
                let idx = cur.u8();
                s.free_fork(idx);
            }
            5 => s.commit(),
            6 => s.rollback_probe(&mut cur),
            _ => s.compare_view(),
        }
    }
    s.finish();
});
