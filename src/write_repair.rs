// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Repair inside a write: what `fsck.hfs -fp` puts right without asking about the space map,
//! under the contract of [`atlas_fs_core::repair`].
//!
//! * blocks marked used that nothing holds are freed;
//! * blocks a file or a structure holds that are marked free are marked used;
//! * a wrong free count in the master directory block is corrected.
//!
//! The mount reads the whole volume for this, only when the caller gave a journal, and
//! nothing is changed until the first write. What the check finds decides:
//!
//! * a B-tree or a special file it cannot read, or two owners of one block: the volume is
//!   damaged and is not written;
//! * anything else it reports, or a check it could not finish: nothing is repaired (what it
//!   cannot account for might own a block), and the volume is written as without a journal;
//! * blocks of files marked free that cannot be repaired: the volume is not written, because
//!   a write could put new data over them;
//! * blocks nothing holds that cannot be freed: they stay, and the write goes on.

use std::sync::Arc;

use atlas_fs_core::repair::{RepairJournal, Saved};

use super::*;
use crate::check::{self, SpaceFaults};

/// Why a volume with blocks in use marked free is not written when it cannot be repaired.
const UNDER_MARKED: &str =
    "the volume bitmap marks blocks of files as free: run First Aid on a Mac";
/// Why a volume the check finds broken is not written.
const BROKEN: &str = "the volume is damaged: run First Aid on a Mac";

/// What a mount found, for the first write.
pub(super) struct Repair {
    journal: Arc<dyn RepairJournal>,
    /// The volume's name, for the journal.
    volume: String,
    faults: SpaceFaults,
    /// Why nothing is repaired: something else is wrong with the volume.
    skip: Option<String>,
}

/// Looks at the volume in `source` for a writer that may repair it.
pub(super) fn plan(
    source: &Arc<dyn BlockSource>,
    journal: Arc<dyn RepairJournal>,
    volume: String,
) -> Result<Option<Repair>> {
    let survey = check::survey(Arc::clone(source));
    if survey.broken {
        return Err(refuse(BROKEN));
    }
    if !survey.faults.missing.is_empty() && survey.damage.is_some() {
        return Err(refuse(UNDER_MARKED));
    }
    if survey.faults.is_empty() && survey.damage.is_none() {
        return Ok(None);
    }
    Ok(Some(Repair {
        journal,
        volume,
        faults: survey.faults,
        skip: survey.damage,
    }))
}

impl Volume {
    /// Puts right what the mount found, before the first write. A journal that cannot keep
    /// the old bytes skips the repair, unless going on without it could overwrite a file.
    pub(super) fn run_repair(
        &mut self,
        reader: &RwLock<Hfs>,
        source: &Arc<dyn BlockSource>,
    ) -> Result<()> {
        let Some(repair) = self.repair.take() else {
            return Ok(());
        };
        let note = |line: &str| repair.journal.note(&repair.volume, line);
        if let Some(why) = &repair.skip {
            note(&format!(
                "repair skipped, the volume has other faults: {why}"
            ));
            return Ok(());
        }
        let under_marked = !repair.faults.missing.is_empty();
        let saved = match self.bytes_to_change(&repair.faults) {
            Ok(saved) => saved,
            Err(error) if under_marked => {
                self.repair = Some(repair);
                return Err(error);
            }
            Err(error) => {
                note(&format!("repair skipped: {error}"));
                return Ok(());
            }
        };
        if let Err(error) = repair.journal.save(&repair.volume, &saved) {
            note(&format!(
                "repair skipped, the old bytes could not be kept: {error}"
            ));
            if under_marked {
                self.repair = Some(repair);
                return Err(refuse(UNDER_MARKED));
            }
            return Ok(());
        }
        let faults = &repair.faults;
        if let Err(error) = self.transact(reader, source, |v| {
            v.ensure_dirty()?;
            v.alloc.free(&faults.lost)?;
            v.alloc.claim(&faults.missing)?;
            Ok(())
        }) {
            note(&format!("repair failed: {error}"));
            // Lost blocks may stay lost. A volume left half written may not go on.
            if !under_marked && !self.failed {
                return Ok(());
            }
            self.repair = Some(repair);
            return Err(error);
        }
        note(&said(faults));
        Ok(())
    }

    /// What the repair is about to change, as it is on the volume now: the master directory
    /// block and the bitmap pieces the changed bits are in.
    fn bytes_to_change(&mut self, faults: &SpaceFaults) -> Result<Vec<Saved>> {
        let base = self.meta.mdb.bitmap_offset();
        let before = self.alloc.checkpoint();
        let changed = self
            .alloc
            .free(&faults.lost)
            .and_then(|()| self.alloc.claim(&faults.missing));
        let spans: Vec<(u64, usize)> = std::iter::once((MDB_OFFSET, 512))
            .chain(
                self.alloc
                    .dirty_pieces()
                    .into_iter()
                    .map(|(at, bytes)| (base.saturating_add(at), bytes.len())),
            )
            .collect();
        self.alloc.rollback(before);
        changed?;
        spans
            .into_iter()
            .map(|(offset, len)| {
                let mut bytes = vec![0u8; len];
                self.target.read_at(offset, &mut bytes)?;
                Ok(Saved { offset, bytes })
            })
            .collect()
    }
}

/// The line for the journal.
fn said(faults: &SpaceFaults) -> String {
    let blocks = |runs: &[Run]| {
        runs.iter()
            .fold(0u64, |sum, r| sum.saturating_add(u64::from(r.count)))
    };
    let mut parts = Vec::new();
    if !faults.lost.is_empty() {
        parts.push(format!(
            "freed {} blocks nothing held",
            blocks(&faults.lost)
        ));
    }
    if !faults.missing.is_empty() {
        parts.push(format!(
            "marked {} blocks in use that were marked free",
            blocks(&faults.missing)
        ));
    }
    if let Some((header, bitmap)) = faults.free_count {
        parts.push(format!(
            "the header said {header} blocks were free, the bitmap had {bitmap}"
        ));
    }
    parts.join("; ")
}
