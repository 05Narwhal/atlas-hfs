// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
//! What this crate can do, as data (Y5 A1). The README table is generated from it;
//! `tests/capabilities.rs` fails when the two drift apart.

use atlas_fs_core::capability::{
    Capabilities, Cell, Feature as F, Kind, Level as L, NameRule, NameUnit,
};

const HFS_READ: &[Cell] = &[
    Cell::new(F::Browse, L::GeneratedImages).proof("release:HFS"),
    Cell::new(F::ReadData, L::GeneratedImages).proof("release:HFS"),
    Cell::new(F::ResourceForks, L::GeneratedImages).proof("release:HFS"),
    Cell::new(F::Metadata, L::GeneratedImages)
        .proof("release:HFS")
        .note("Finder type and creator codes, flags, dates"),
    Cell::new(F::Journal, L::NotApplicable),
    Cell::new(F::Acls, L::NotApplicable),
    Cell::new(F::Xattrs, L::NotApplicable),
    Cell::new(F::HardLinks, L::NotApplicable),
    Cell::new(F::SymLinks, L::NotApplicable),
    Cell::new(F::Compression, L::NotApplicable),
    Cell::new(F::Encryption, L::NotApplicable),
];

const HFS_WRITE: &[Cell] = &[
        Cell::new(F::Create, L::GeneratedImages).proof("release:HFS"),
        Cell::new(F::Rename, L::GeneratedImages).proof("release:HFS"),
        Cell::new(F::Remove, L::GeneratedImages).proof("release:HFS"),
        Cell::new(F::Overwrite, L::GeneratedImages).proof("release:HFS"),
        Cell::new(F::ResourceForks, L::GeneratedImages).proof("release:HFS"),
        Cell::new(F::Check, L::GeneratedImages).proof("release:HFS").note("fsck.hfs -fn on the harness images and on mkfs.hfs volumes the Linux driver filled, which that driver then reads identically and writes (tools/y5/hfs-native.sh)"),
        Cell::new(F::CrashSafety, L::Partial).proof("release:HFS").note("168 crash cuts: 153 repair with fsck.hfs -fy, 15 do not; Julian accepted it (e1214144610ea3)"),
        Cell::new(F::VerifyAfterWrite, L::Implemented).proof("test:a_copy_that_reads_back_wrong_stops_and_names_the_file").note("every file copied in is read back after the commit and compared with the source (Y5 A2, in the app's writer); a difference stops the job and names the file; on by default except NTFS on Windows"),
        Cell::new(F::RepairInWrite, L::GeneratedImages)
        .proof("test:lost_blocks_and_blocks_marked_free_are_put_right_by_the_first_write")
        .note("blocks nothing holds are freed, blocks of files marked free are marked used and the free count corrected, as fsck.hfs -fp does, with a repair journal that keeps the old bytes first; nothing is freed when anything else is wrong, and a volume whose used blocks are marked free and cannot be repaired is then refused; judged by fsck.hfs on a volume mkfs.hfs made and the Linux driver filled"),
];

/// What this crate reads and writes, per feature, and how each is known.
pub const CAPABILITIES: &[Capabilities] = &[
    Capabilities::new("hfs", "HFS (classic)", Kind::Filesystem, HFS_READ, HFS_WRITE)
        .crate_name("atlas-hfs")
        .limits(&[
        "Names are stored in the volume's Mac text encoding (Roman by default); a name is at most 31 bytes and holds no colon.",
        "A volume inside an HFS wrapper is HFS+ and is handled by atlas-hfsplus; wrapped volumes are not written.",
        ])
        .name_rule(NameRule::new(31, NameUnit::Bytes, "Mac Roman (or the encoding the volume is mounted with)").forbidden("colon")),
];
