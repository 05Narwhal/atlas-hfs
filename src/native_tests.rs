// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Our writer on a volume another system made: `mkfs.hfs` and the Linux driver filled it (Disk
//! Atlas's `tools/y5/hfs-populate.sh`), and `fsck.hfs` and the kernel judge the result
//! afterwards (`tools/y5/hfs-native.sh`). Names stay ASCII: the Linux driver has no Mac Roman
//! table, so it could not judge others; the write tests cover them.

use std::path::PathBuf;

use super::*;

fn child(fs: &dyn FileSystem, parent: NodeId, name: &str) -> NodeId {
    fs.lookup(parent, name)
        .unwrap()
        .unwrap_or_else(|| panic!("{name} is missing"))
}

fn at(fs: &dyn FileSystem, path: &[&str]) -> NodeId {
    path.iter()
        .fold(ROOT, |parent, name| child(fs, parent, name))
}

fn overwrite(fs: &HfsWrite, node: NodeId, data: &[u8]) {
    fs.overwrite(
        node,
        &mut &data[..],
        data.len() as u64,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
    .unwrap();
}

#[test]
#[ignore = "needs ATLAS_HFS_NATIVE=<in.img> and ATLAS_HFS_NATIVE_OUT=<out.img>"]
fn writes_on_a_volume_linux_made() {
    let (Some(input), Some(output)) = (
        std::env::var_os("ATLAS_HFS_NATIVE").map(PathBuf::from),
        std::env::var_os("ATLAS_HFS_NATIVE_OUT").map(PathBuf::from),
    ) else {
        panic!("set ATLAS_HFS_NATIVE and ATLAS_HFS_NATIVE_OUT");
    };
    let target = Arc::new(MemTarget::new(std::fs::read(input).unwrap()));
    let options = WriteOptions {
        utc_offset_secs: 0,
        repair: None,
        ..opts()
    };
    let fs = mount_writable(target.clone(), options).expect("mount_writable");
    let native = at(&fs, &["Native"]);
    // What must be in the finished volume, by path under `Native`.
    let mut expected: Vec<(Vec<String>, Vec<u8>)> = Vec::new();
    let mut want = |path: &[&str], data: &[u8]| {
        expected.push((
            path.iter().map(|s| (*s).to_owned()).collect(),
            data.to_vec(),
        ));
    };

    let many = child(&fs, native, "many");
    for (i, (name, (node, ..))) in list(&fs, many).into_iter().enumerate() {
        if i % 3 == 0 {
            fs.remove(node).unwrap();
        } else if i % 5 == 0 {
            fs.rename(node, many, &format!("r {name}")).unwrap();
        }
    }

    // Enough files to split the kernel's catalog nodes and grow the B-tree files.
    let ours = dir(&fs, native, "ours");
    for i in 0..900usize {
        file(
            &fs,
            ours,
            &format!("new {i:04}.bin"),
            &bytes_of(i * 97 % 9000, i as u8),
        );
    }
    for i in [0usize, 1, 450, 899] {
        want(
            &["ours", &format!("new {i:04}.bin")],
            &bytes_of(i * 97 % 9000, i as u8),
        );
    }
    let big = bytes_of(3_000_000, 9);
    file(&fs, ours, "big.bin", &big);
    want(&["ours", "big.bin"], &big);

    let edit = child(&fs, native, "edit");
    overwrite(&fs, child(&fs, edit, "shrink.bin"), b"small now");
    want(&["edit", "shrink.bin"], b"small now");
    let grown = bytes_of(300_000, 1);
    overwrite(&fs, child(&fs, edit, "empty"), &grown);
    want(&["edit", "empty"], &grown);
    let frag = child(&fs, native, "frag");
    overwrite(&fs, child(&fs, frag, "a.bin"), b"a was long");
    want(&["frag", "a.bin"], b"a was long");
    let longer = bytes_of(900_000, 2);
    overwrite(&fs, child(&fs, frag, "b.bin"), &longer);
    want(&["frag", "b.bin"], &longer);

    let deep = at(&fs, &["Native", "deep"]);
    fs.rename(child(&fs, deep, "a"), ours, "a moved").unwrap();
    want(
        &[
            "ours",
            "a moved",
            "b",
            "c",
            "d",
            "e",
            "f",
            "g",
            "h",
            "bottom.txt",
        ],
        b"deep\n",
    );
    fs.remove(deep).unwrap();
    let names = child(&fs, native, "names");
    fs.rename(child(&fs, names, "with space"), names, "moved with space")
        .unwrap();
    want(&["names", "moved with space"], b"with space\n");
    fs.remove(child(&fs, names, "plain")).unwrap();
    // The populate script removed the odd ones; the even ones go now.
    for i in (2..=200).step_by(2) {
        fs.remove(child(&fs, frag, &format!("h{i:03}"))).unwrap();
    }

    fs.close().unwrap();
    let image = target.snapshot();
    assert_clean(&image);
    std::fs::write(&output, &image).unwrap();

    let ro = crate::mount(Arc::new(MemSource::new(image))).unwrap();
    for (path, data) in &expected {
        let mut full = vec!["Native"];
        full.extend(path.iter().map(String::as_str));
        let node = at(&ro, &full);
        assert_eq!(&read_all(&ro, node), data, "{full:?}");
    }
}
