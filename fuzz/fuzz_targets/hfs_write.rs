// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fuzzes the classic HFS writable mount (`mount_writable`,
//! `FileSystemWrite`) on an in-memory volume.
//!
//! The input is a script. The first byte holds flags: bit 0 damages the
//! image (three more triples of position, value follow the flags: two
//! position bytes, one value byte each; bit 1 lets a position reach the whole
//! image, not only its first 12,000 bytes) before it is mounted. Then
//! operations, one opcode byte each (modulo 9): create a folder, create a
//! file, create a file and cancel it, check a name, create a file whose reader
//! ends early, close, rename or move an item, remove an item, overwrite a file
//! (complete, cancelled, or with a reader that ends early). Parents, items,
//! names and sizes come from the bytes after the opcode.
//!
//! On an undamaged image the writer must do what a model says (duplicates
//! by the catalog's order refused, a folder moved into itself refused, a
//! folder with items not removed, everything else done, or `NoSpace`), and
//! after `close` the checker must be clean, a read-only mount must list every
//! item the model has under its name, every file must read back byte for
//! byte, and the volume must mount writable again. On a damaged image the
//! mount must refuse or work; nothing is checked but that nothing panics (and
//! that whatever the writer accepted does not make it panic later).

#![no_main]

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::sync::{Arc, OnceLock};

use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes, NodeId, Stream, Timestamp};
use atlas_fs_core::io::block::{MemSource, MemTarget};
use atlas_hfs::encoding::Encoding;
use atlas_hfs::order::weight;
use atlas_hfs::test_volume::{FileSpec, VolumeBuilder, fork_bytes};
use atlas_hfs::write::WriteOptions;
use atlas_hfs::{check, mount, mount_writable};
use libfuzzer_sys::fuzz_target;

use atlas_fs_core::repair::{RepairJournal, Saved};

const BS: u32 = 512;
const SPARE: u32 = 1500;
const MAX_OPS: usize = 120;
const MAX_FILE: usize = 70_000;
const ROOT: NodeId = NodeId(2);

fn base() -> &'static Vec<u8> {
    static BASE: OnceLock<Vec<u8>> = OnceLock::new();
    BASE.get_or_init(|| {
        let mut b = VolumeBuilder::new("Fuzz");
        b.block_size(BS).spare_blocks(SPARE);
        b.folder(2, "Docs", 16);
        b.file(16, "ReadMe", 17, FileSpec::new(1000));
        b.build()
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

/// A name in bytes of a small alphabet that has near-duplicates (case,
/// accents), mostly short, now and then 31 or 32 bytes long.
fn name_from(cur: &mut Cur<'_>) -> String {
    const ALPHA: [u8; 12] = [
        b'a', b'A', b'b', b'B', b'z', 0x8A, 0x80, b' ', 0xCA, b'_', 0xE0, 0xFF,
    ];
    let b = cur.u8();
    let len = match b {
        0xF0..=0xF7 => 31,
        0xF8..=0xFF => 32,
        _ => 1 + usize::from(b % 5),
    };
    let bytes: Vec<u8> = (0..len)
        .map(|_| ALPHA[usize::from(cur.u8()) % ALPHA.len()])
        .collect();
    let mut name = String::new();
    Encoding::Roman.decode_into(&bytes, &mut name);
    name
}

type Key = (u64, Vec<u8>);

fn key_of(parent: u64, name: &str) -> Key {
    let bytes = Encoding::Roman.encode(name).unwrap_or_default();
    (parent, bytes.iter().map(|&b| weight(b)).collect())
}

fn content(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(7).wrapping_add(seed))
        .collect()
}

fn opts() -> WriteOptions {
    WriteOptions {
        utc_offset_secs: 0,
        now: Arc::new(|| Timestamp::from_unix(1_700_000_000, 0)),
        repair: None,
    }
}

/// Takes every repair.
#[derive(Debug)]
struct Keep;

impl RepairJournal for Keep {
    fn save(&self, _: &str, _: &[Saved]) -> Result<(), Error> {
        Ok(())
    }
    fn note(&self, _: &str, _: &str) {}
}

fn list_names(fs: &dyn FileSystem, dir: NodeId) -> Vec<(String, NodeId)> {
    let mut out = Vec::new();
    let Ok(mut stream) = fs.read_dir(dir) else {
        return out;
    };
    let mut batch = atlas_fs_core::fs::DirBatch::new();
    for _ in 0..100_000 {
        batch.clear();
        let Ok(progress) = stream.next_batch(&mut batch, 64) else {
            break;
        };
        out.extend(batch.iter().map(|e| (e.name.to_owned(), e.node)));
        if progress == atlas_fs_core::fs::DirProgress::Done {
            break;
        }
    }
    out
}

/// One item of the model.
struct Entry {
    id: NodeId,
    parent: NodeId,
    name: String,
    /// `Some` for a file: its content.
    data: Option<Vec<u8>>,
}

impl Entry {
    fn is_dir(&self) -> bool {
        self.data.is_none()
    }
}

/// The model of the volume: its items and the catalog keys in use.
struct Model {
    entries: Vec<Entry>,
    taken: BTreeMap<Key, NodeId>,
}

impl Model {
    fn folders(&self) -> Vec<NodeId> {
        std::iter::once(ROOT)
            .chain(self.entries.iter().filter(|e| e.is_dir()).map(|e| e.id))
            .collect()
    }

    fn position(&self, id: NodeId) -> Option<usize> {
        self.entries.iter().position(|e| e.id == id)
    }

    /// Whether `dest` is `moving` or lies inside it.
    fn inside(&self, moving: NodeId, dest: NodeId) -> bool {
        let mut cur = dest;
        for _ in 0..=self.entries.len() {
            if cur == moving {
                return true;
            }
            if cur == ROOT {
                return false;
            }
            match self.position(cur) {
                Some(at) => cur = self.entries[at].parent,
                None => return false,
            }
        }
        true
    }

    fn has_children(&self, id: NodeId) -> bool {
        self.entries.iter().any(|e| e.parent == id)
    }

    fn add(&mut self, id: NodeId, parent: NodeId, name: String, data: Option<Vec<u8>>) {
        self.taken.insert(key_of(parent.0, &name), id);
        self.entries.push(Entry {
            id,
            parent,
            name,
            data,
        });
    }
}

fuzz_target!(|input: &[u8]| {
    let mut cur = Cur {
        data: input,
        at: 0,
    };
    let flags = cur.u8();
    let damaged = flags & 1 != 0;
    let mut image = base().clone();
    if damaged {
        for _ in 0..3 {
            let pos = usize::from(cur.u8()) | (usize::from(cur.u8()) << 8);
            let value = cur.u8();
            // Mostly the first sectors and the catalog; sometimes anywhere.
            let len = image.len();
            let at = if flags & 2 != 0 { pos % len } else { pos % 12_000 };
            if let Some(b) = image.get_mut(at) {
                *b = value;
            }
        }
    }
    // The same volume with a fault of the space map, and a journal for the repair.
    let repairing = flags & 0x80 != 0;
    let mut options = opts();
    if repairing {
        let start = image
            .get(1038..1040)
            .map_or(0, |b| usize::from(u16::from_be_bytes([b[0], b[1]])) * 512);
        for _ in 0..2 {
            let at = start + usize::from(cur.u8());
            let mask = cur.u8();
            if let Some(b) = image.get_mut(at) {
                *b ^= mask;
            }
        }
        options = options.with_repair(Arc::new(Keep));
    }
    let target = Arc::new(MemTarget::new(image));
    let Ok(fs) = mount_writable(target.clone(), options) else {
        return;
    };

    let mut model = Model {
        entries: Vec::new(),
        taken: BTreeMap::new(),
    };
    model.add(NodeId(16), ROOT, "Docs".to_owned(), None);
    model.add(
        NodeId(17),
        NodeId(16),
        "ReadMe".to_owned(),
        Some(fork_bytes(17, false, 1000)),
    );
    // The repair runs inside the first write: one that always happens.
    if repairing {
        match fs.create_dir(ROOT, "repaired", &NewTimes::default()) {
            Ok(id) => model.add(id, ROOT, "repaired".to_owned(), None),
            Err(e) => {
                assert!(damaged, "the first write after a repair failed: {e}");
                return;
            }
        }
    }

    for _ in 0..MAX_OPS {
        if cur.done() {
            break;
        }
        let op = cur.u8() % 9;
        let folders = model.folders();
        let parent = folders[usize::from(cur.u8()) % folders.len()];
        let name = name_from(&mut cur);
        let key = key_of(parent.0, &name);
        let valid = Encoding::Roman.encode(&name).is_some_and(|b| b.len() <= 31);
        let duplicate = model.taken.contains_key(&key);
        match op {
            0 => match fs.create_dir(parent, &name, &NewTimes::default()) {
                Ok(id) => {
                    if !damaged {
                        assert!(valid && !duplicate, "created {name:?} against the model");
                    }
                    model.add(id, parent, name, None);
                }
                Err(Error::AlreadyExists { .. }) => assert!(damaged || duplicate),
                Err(Error::InvalidName { .. }) => assert!(damaged || !valid),
                Err(_) => {}
            },
            1 | 2 | 4 => {
                let len = (usize::from(cur.u8()) << 8 | usize::from(cur.u8())) % MAX_FILE;
                let cancel = op == 2;
                let data = content(len, cur.u8());
                let short = op == 4 && data.len() >= 2;
                let mut reader: &[u8] = if short {
                    &data[..data.len() / 2]
                } else {
                    &data
                };
                let result = fs.create_file(
                    parent,
                    &name,
                    &mut reader,
                    data.len() as u64,
                    &NewTimes::default(),
                    &mut |_| {
                        if cancel {
                            ControlFlow::Break(())
                        } else {
                            ControlFlow::Continue(())
                        }
                    },
                );
                match result {
                    Ok(id) => {
                        if !damaged {
                            assert!(
                                valid && !duplicate && !short,
                                "created {name:?} against the model"
                            );
                        }
                        model.add(id, parent, name, Some(data));
                    }
                    Err(Error::AlreadyExists { .. }) => assert!(damaged || duplicate),
                    Err(Error::InvalidName { .. }) => assert!(damaged || !valid),
                    Err(_) => {}
                }
            }
            3 => {
                let _ = fs.check_name(parent, &name);
            }
            5 => {
                let _ = fs.close();
            }
            6 => {
                // Rename or move an item to `name` in `parent`.
                if model.entries.is_empty() {
                    continue;
                }
                let at = usize::from(cur.u8()) % model.entries.len();
                let (id, is_dir, old_key) = {
                    let e = &model.entries[at];
                    (e.id, e.is_dir(), key_of(e.parent.0, &e.name))
                };
                let holder = model.taken.get(&key).copied();
                let result = fs.rename(id, parent, &name);
                if damaged {
                    continue;
                }
                match result {
                    Ok(()) => {
                        assert!(valid, "renamed to {name:?}, which is not valid");
                        assert!(
                            !(is_dir && model.inside(id, parent)),
                            "moved a folder into itself"
                        );
                        assert!(
                            holder.is_none() || holder == Some(id),
                            "renamed onto the existing {name:?}"
                        );
                        model.taken.remove(&old_key);
                        model.taken.insert(key, id);
                        let e = &mut model.entries[at];
                        e.parent = parent;
                        e.name = name;
                    }
                    Err(Error::InvalidName { .. }) => assert!(!valid),
                    Err(Error::ReadOnly { .. }) => {
                        assert!(valid && is_dir && model.inside(id, parent));
                    }
                    Err(Error::AlreadyExists { .. }) => {
                        assert!(holder.is_some() && holder != Some(id));
                    }
                    Err(Error::NoSpace { .. }) => {}
                    Err(e) => panic!("rename: {e}"),
                }
            }
            7 => {
                if model.entries.is_empty() {
                    continue;
                }
                let at = usize::from(cur.u8()) % model.entries.len();
                let id = model.entries[at].id;
                let result = fs.remove(id);
                if damaged {
                    continue;
                }
                match result {
                    Ok(()) => {
                        assert!(!model.has_children(id), "removed a folder with items");
                        let e = model.entries.remove(at);
                        model.taken.remove(&key_of(e.parent.0, &e.name));
                    }
                    Err(Error::NotEmpty) => assert!(model.has_children(id)),
                    Err(Error::NoSpace { .. }) => {}
                    Err(e) => panic!("remove: {e}"),
                }
            }
            _ => {
                // Overwrite a file: complete, cancelled, or cut short.
                let files: Vec<usize> = model
                    .entries
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| !e.is_dir())
                    .map(|(i, _)| i)
                    .collect();
                if files.is_empty() {
                    continue;
                }
                let at = files[usize::from(cur.u8()) % files.len()];
                let id = model.entries[at].id;
                let len = (usize::from(cur.u8()) << 8 | usize::from(cur.u8())) % MAX_FILE;
                let mode = cur.u8() % 4;
                let data = content(len, cur.u8());
                let short = mode == 2 && data.len() >= 2;
                let mut reader: &[u8] = if short {
                    &data[..data.len() / 2]
                } else {
                    &data
                };
                let result = fs.overwrite(
                    id,
                    &mut reader,
                    data.len() as u64,
                    &NewTimes::default(),
                    &mut |_| {
                        if mode == 1 {
                            ControlFlow::Break(())
                        } else {
                            ControlFlow::Continue(())
                        }
                    },
                );
                if damaged {
                    continue;
                }
                match result {
                    Ok(()) => {
                        // A cancelled write with no data to write is complete
                        // before `progress` is ever called.
                        assert!(!short, "an overwrite from a short reader succeeded");
                        model.entries[at].data = Some(data);
                    }
                    Err(Error::Cancelled | Error::Io { .. } | Error::NoSpace { .. }) => {}
                    Err(e) => panic!("overwrite: {e}"),
                }
            }
        }
    }

    let closed = fs.close();
    if damaged {
        // Whatever happened, the volume still answers without panicking.
        let _ = list_names(&fs, ROOT);
        return;
    }
    closed.expect("close");
    let image = target.snapshot();
    let report = check(Arc::new(MemSource::new(image.clone())));
    assert!(report.is_clean(), "the checker found problems:\n{report}");

    let ro = mount(Arc::new(MemSource::new(image.clone()))).expect("read-only mount");
    let mut listings: BTreeMap<u64, Vec<(String, NodeId)>> = BTreeMap::new();
    for e in &model.entries {
        let listing = listings
            .entry(e.parent.0)
            .or_insert_with(|| list_names(&ro, e.parent));
        assert!(
            listing.contains(&(e.name.clone(), e.id)),
            "{:?} is not listed under its name",
            e.name
        );
        assert_eq!(
            ro.lookup(e.parent, &e.name).expect("lookup"),
            Some(e.id),
            "{:?}",
            e.name
        );
        if let Some(data) = &e.data {
            let source = ro.open(e.id, Stream::Data).expect("open");
            let mut back = vec![0u8; source.len() as usize];
            source.read_at(0, &mut back).expect("read");
            assert_eq!(&back, data, "{:?} reads back differently", e.name);
        }
    }
    // Nothing else is listed.
    for (parent, listing) in &listings {
        let want = model
            .entries
            .iter()
            .filter(|e| e.parent.0 == *parent)
            .count();
        assert_eq!(listing.len(), want, "folder {parent} lists other items");
    }
    assert!(
        mount_writable(Arc::new(MemTarget::new(image)), opts()).is_ok(),
        "a closed volume mounts writable again"
    );
});
