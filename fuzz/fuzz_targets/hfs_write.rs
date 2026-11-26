// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Fuzzes the classic HFS writable mount (`mount_writable`,
//! `FileSystemWrite`) on an in-memory volume.
//!
//! The input is a script. The first byte holds flags: bit 0 damages the
//! image (three more triples of position, value follow the flags: two
//! position bytes, one value byte each; bit 1 lets a position reach the whole
//! image, not only its first 12,000 bytes) before it is mounted. Then
//! operations, one opcode byte each (modulo 6): create a folder, create a
//! file, create a file and cancel it, check a name, create a file whose reader
//! ends early, close. Parents, names and sizes come from the bytes after the
//! opcode.
//!
//! On an undamaged image the writer must do what a model says (duplicates
//! by the catalog's order refused, everything else created, or `NoSpace`),
//! and after `close` the checker must be clean, a read-only mount must list
//! every created item, every file must read back byte for byte, and the
//! volume must mount writable again. On a damaged image the mount must
//! refuse or work; nothing is checked but that nothing panics (and that
//! whatever the writer accepted does not make it panic later).

#![no_main]

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::sync::{Arc, OnceLock};

use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes, NodeId, Stream, Timestamp};
use atlas_fs_core::io::block::{MemSource, MemTarget};
use atlas_hfs::encoding::Encoding;
use atlas_hfs::order::weight;
use atlas_hfs::test_volume::{FileSpec, VolumeBuilder};
use atlas_hfs::write::WriteOptions;
use atlas_hfs::{check, mount, mount_writable};
use libfuzzer_sys::fuzz_target;

const BS: u32 = 512;
const SPARE: u32 = 1500;
const MAX_OPS: usize = 120;
const MAX_FILE: usize = 70_000;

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

fn key_of(parent: u64, name: &str) -> (u64, Vec<u8>) {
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
    }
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
    let target = Arc::new(MemTarget::new(image));
    let Ok(fs) = mount_writable(target.clone(), opts()) else {
        return;
    };

    // The model: folders (id), the keys in use, the files and their content.
    let mut folders: Vec<NodeId> = vec![NodeId(2), NodeId(16)];
    let mut taken: BTreeMap<(u64, Vec<u8>), ()> = BTreeMap::new();
    taken.insert(key_of(2, "Docs"), ());
    taken.insert(key_of(16, "ReadMe"), ());
    let mut files: Vec<(NodeId, String, Vec<u8>)> = Vec::new();
    let mut made_folders: Vec<(NodeId, String, NodeId)> = Vec::new();

    for _ in 0..MAX_OPS {
        if cur.done() {
            break;
        }
        let op = cur.u8() % 6;
        let parent = folders[usize::from(cur.u8()) % folders.len()];
        let name = name_from(&mut cur);
        let key = key_of(parent.0, &name);
        let valid = Encoding::Roman.encode(&name).is_some_and(|b| b.len() <= 31);
        let duplicate = taken.contains_key(&key);
        match op {
            0 => match fs.create_dir(parent, &name, &NewTimes::default()) {
                Ok(id) => {
                    if !damaged {
                        assert!(valid && !duplicate, "created {name:?} against the model");
                    }
                    taken.insert(key, ());
                    folders.push(id);
                    made_folders.push((parent, name, id));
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
                let mut calls = 0u32;
                let result = fs.create_file(
                    parent,
                    &name,
                    &mut reader,
                    data.len() as u64,
                    &NewTimes::default(),
                    &mut |_| {
                        calls += 1;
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
                        taken.insert(key, ());
                        files.push((parent, name, data));
                        let _ = id;
                    }
                    Err(Error::AlreadyExists { .. }) => assert!(damaged || duplicate),
                    Err(Error::InvalidName { .. }) => assert!(damaged || !valid),
                    Err(_) => {}
                }
            }
            3 => {
                let _ = fs.check_name(parent, &name);
            }
            _ => {
                let _ = fs.close();
            }
        }
    }

    let closed = fs.close();
    if damaged {
        // Whatever happened, the volume still answers without panicking.
        let _ = list_names(&fs, NodeId(2));
        return;
    }
    closed.expect("close");
    let image = target.snapshot();
    let report = check(Arc::new(MemSource::new(image.clone())));
    assert!(report.is_clean(), "the checker found problems:\n{report}");

    let ro = mount(Arc::new(MemSource::new(image.clone()))).expect("read-only mount");
    for (parent, name, data) in &files {
        let node = ro
            .lookup(*parent, name)
            .expect("lookup")
            .expect("the file is listed");
        let source = ro.open(node, Stream::Data).expect("open");
        let mut back = vec![0u8; source.len() as usize];
        source.read_at(0, &mut back).expect("read");
        assert_eq!(&back, data, "{name:?} reads back differently");
    }
    for (parent, name, id) in &made_folders {
        assert_eq!(ro.lookup(*parent, name).expect("lookup"), Some(*id));
    }
    assert!(
        mount_writable(Arc::new(MemTarget::new(image)), opts()).is_ok(),
        "a closed volume mounts writable again"
    );
});
