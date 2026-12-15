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
        Cell::new(F::Check, L::GeneratedImages).proof("release:HFS").note("fsck.hfs -fn on the harness images"),
        Cell::new(F::CrashSafety, L::Partial).proof("release:HFS").note("168 crash cuts: 153 repair with fsck.hfs -fy, 15 do not; Julian accepted it (e1214144610ea3)"),
        Cell::new(F::VerifyAfterWrite, L::NotSupported).note("built in Y5 A2"),
        Cell::new(F::RepairInWrite, L::NotSupported).note("contract in Y5 A1, engine work later"),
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
