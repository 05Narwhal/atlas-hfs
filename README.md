# atlas-hfs

[![crates.io](https://img.shields.io/crates/v/atlas-hfs.svg)](https://crates.io/crates/atlas-hfs) [![docs](https://img.shields.io/badge/docs-disk--atlas.julianloy.com-blue)](https://disk-atlas.julianloy.com/docs) [![CI](https://github.com/05Narwhal/atlas-hfs/actions/workflows/ci.yml/badge.svg)](https://github.com/05Narwhal/atlas-hfs/actions/workflows/ci.yml) ![License](https://img.shields.io/crates/l/atlas-hfs.svg)

**A reader and writer for classic HFS, the Mac OS Standard volume format.**

Classic HFS is the format of System 7, Mac OS 8 and 9 floppies, hard disks and old disk images. `atlas-hfs` mounts such a volume from any `BlockSource` and implements `atlas_fs_core::fs::FileSystem`, with both forks of every file.

## Features

- **Writing**: new folders and files, replace a file's content, rename and move, remove; a checker that reads a volume back.
- **Master directory block** (with its alternate copy), catalog and extents-overflow B-trees.
- **Data and resource forks.**
- Names decoded from the volume's **Mac text encoding**: Roman by default, and `mount_with` picks another.
- **Finder type and creator codes**, flags and dates.
- A whole-catalog scan through the shared trait.

## Quick start

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem};
use atlas_fs_core::io::file::FileSource;

let source = Arc::new(FileSource::open(Path::new("classic.img"))?);
let volume = atlas_hfs::mount(source)?;
println!("{}", volume.info().name);

let mut stream = volume.read_dir(volume.root())?;
let mut batch = DirBatch::new();
while stream.next_batch(&mut batch, 256)? == DirProgress::More {}
for entry in batch.iter() {
    println!("{}", entry.name);
}
```

To choose a text encoding other than Mac Roman, call `mount_with(source, encoding)`.

## How it works

The catalog and extents files are B-trees read through the shared `atlas_hfsplus::btree` reader, and forks map through `atlas_hfsplus::extents::ForkMap`. `mount` cuts the allocation-block area out of the source (block `n` is at byte `n * block_size`, the same geometry as HFS+) and opens the two trees in it.

Classic HFS cannot descend its catalog to a named key, so a file with no thread record is found by id only through the listing of its folder. Every listing and lookup records the pair, and `metadata` falls back on it.

Builds on `atlas-hfsplus` for the B-tree reader and fork mapping.

## Safety and robustness

- **No `unsafe`.** The crate is `#![forbid(unsafe_code)]`.
- **On-disk bytes are hostile.** Every length, offset and count read from a disk is validated before use. Damage is returned as an error, never a panic, an unchecked index or an unbounded loop.
- **Lints enforce it.** Clippy's `indexing_slicing`, `arithmetic_side_effects`, `unwrap_used`, `expect_used` and `panic` lints are on for the library code.
- **Writing is explicit.** `mount` never writes; only `write::mount_writable` does, after its checks: a locked volume or one that was not unmounted cleanly is refused. Classic HFS has no journal, so a write cut short can need `fsck.hfs` (see Capabilities).
- **Repair inside a write.** With a repair journal (`WriteOptions::with_repair`) the mount checks the whole volume and the first change puts the space map right, as `fsck.hfs -fp` does without asking: blocks nothing holds are freed, blocks of files marked free are marked used, and the free count is corrected, after the journal has kept the sectors as they were. Nothing is freed when the check finds anything else wrong, a volume whose used blocks are marked free and cannot be repaired is refused, and without a journal nothing changes and nothing extra is read.
- **Fuzzed.** `cargo-fuzz` targets in `fuzz/` run the parsers and the writer on arbitrary bytes.

## Feature flags

- `test-util`: exposes the synthetic test image builders and fuzz seed inputs this crate's own tests use, for tests of crates built on it. It is not part of the stable API.

## Install

```toml
[dependencies]
atlas-hfs = "26.2.0-a"
```

Versions follow `26.MAJOR.MINOR-STAGE`: the year, the major and minor version, and a stage letter (`a` alpha, `b` beta, `s` stable). Cargo treats a stage suffix as a pre-release, so name the version exactly as above.

Minimum supported Rust version: 1.88 (edition 2024).

## Documentation

Guides and reference live at [disk-atlas.julianloy.com/docs](https://disk-atlas.julianloy.com/docs).

## Licence

MPL-2.0 (see [LICENSE](LICENSE)). Releases before 26.1.1-a were published under MIT OR Apache-2.0 and stay under it.

<!-- atlas-family -->
## The atlas family

`atlas-hfs` is one of the `atlas-*` crates: safe-Rust readers, and for many formats writers, for disks and disk images, built for [Disk Atlas](https://github.com/05Narwhal/DiskAtlas), a fast cross-platform file explorer that reads disks the host OS cannot. They share the traits in [`atlas-fs-core`](https://github.com/05Narwhal/atlas-fs-core).

| Crate | What it reads |
|---|---|
| [`atlas-fs-core`](https://github.com/05Narwhal/atlas-fs-core) | Core traits and types for reading filesystems and disk images: BlockSource, FileSystem, DirStream and one error type |
| [`atlas-partition`](https://github.com/05Narwhal/atlas-partition) | Read GPT, MBR and Apple Partition Map partition tables, with damage reported instead of hidden |
| [`atlas-fat`](https://github.com/05Narwhal/atlas-fat) | Read and write FAT12, FAT16 and FAT32 volumes: boot sector, cluster chains, 8.3 and long names |
| [`atlas-exfat`](https://github.com/05Narwhal/atlas-exfat) | Read and write exFAT volumes: boot sector, allocation bitmap, entry sets, contiguous and chained files |
| [`atlas-ntfs`](https://github.com/05Narwhal/atlas-ntfs) | Read and write NTFS volumes: MFT records, attribute lists, $I30 indexes, LZNT1 compression, alternate data streams and reparse points |
| [`atlas-hfsplus`](https://github.com/05Narwhal/atlas-hfsplus) | Read and write HFS+ and HFSX volumes: catalog and extents B-trees, hard links, decmpfs compression, extended attributes and journal replay |
| [`atlas-hfs`](https://github.com/05Narwhal/atlas-hfs) | Read and write classic HFS (Mac OS Standard) volumes: master directory block, catalog and extents B-trees, forks, Mac text encodings |
| [`atlas-apfs`](https://github.com/05Narwhal/atlas-apfs) | Read APFS containers: checkpoints, object maps, volumes, snapshots, sealed volumes, extended attributes and decmpfs compression |
| [`atlas-btrfs`](https://github.com/05Narwhal/atlas-btrfs) | Read Btrfs volumes: chunk map, subvolumes, inline, regular and sparse extents, zlib, LZO and zstd compression, crc32c checksums |
| [`atlas-xfs`](https://github.com/05Narwhal/atlas-xfs) | Read XFS volumes, versions 4 and 5: shortform, block, leaf and node directories, extent and B-tree data forks |
| [`atlas-iso9660`](https://github.com/05Narwhal/atlas-iso9660) | Read ISO 9660 (ECMA-119) discs with Joliet and Rock Ridge extensions |
| [`atlas-udf`](https://github.com/05Narwhal/atlas-udf) | Read UDF (ECMA-167, OSTA UDF 1.02 to 2.60) discs and images: metadata partitions, extended entries, sparse files |
| [`atlas-dmg`](https://github.com/05Narwhal/atlas-dmg) | Read Apple disk images (UDIF .dmg): zlib, bzip2, LZFSE, LZMA and ADC chunks, plus a bounded property list parser |
| [`atlas-sparsebundle`](https://github.com/05Narwhal/atlas-sparsebundle) | Read Apple sparse bundle and sparse image disk images |
| [`atlas-dc42`](https://github.com/05Narwhal/atlas-dc42) | Read DiskCopy 4.2 floppy disk images |
| [`atlas-vhd`](https://github.com/05Narwhal/atlas-vhd) | Read Microsoft VHD and VHDX virtual disks: fixed, dynamic and differencing images |
| [`atlas-vmdk`](https://github.com/05Narwhal/atlas-vmdk) | Read VMware VMDK virtual disks: monolithic sparse, stream-optimized and descriptor-based images |
| [`atlas-vdi`](https://github.com/05Narwhal/atlas-vdi) | Read VirtualBox VDI virtual disks: dynamic and fixed images |
| [`atlas-luks`](https://github.com/05Narwhal/atlas-luks) | Read LUKS1 and LUKS2 encrypted volumes: keyslot unlock with PBKDF2 or Argon2, AES-XTS and AES-CBC sector decryption |
| [`atlas-bitlocker`](https://github.com/05Narwhal/atlas-bitlocker) | Read BitLocker encrypted volumes: FVE metadata, password and recovery-password unlock, AES-XTS and AES-CBC sector decryption |

Made by Julian A. Loy · [julianloy.com](https://julianloy.com) · [Documentation](https://disk-atlas.julianloy.com/docs)
## Capabilities

<!-- capabilities:hfs -->
**HFS (classic)** (filesystem)

| Feature | Read | Write |
|---|---|---|
| Browse | generated images (`release:HFS`) | - |
| Read data | generated images (`release:HFS`) | - |
| Resource forks | generated images (`release:HFS`) | generated images (`release:HFS`) |
| Times, mode, owner | generated images (`release:HFS`): Finder type and creator codes, flags, dates | - |
| Journal | n/a | n/a |
| ACLs | n/a | n/a |
| Extended attributes | n/a | n/a |
| Hard links | n/a | n/a |
| Symbolic links | n/a | n/a |
| Compression | n/a | n/a |
| Encryption | n/a | n/a |
| Create | - | generated images (`release:HFS`) |
| Rename and move | - | generated images (`release:HFS`) |
| Remove | - | generated images (`release:HFS`) |
| Overwrite | - | generated images (`release:HFS`) |
| Check | - | generated images (`release:HFS`): fsck.hfs -fn on the harness images and on mkfs.hfs volumes the Linux driver filled, which that driver then reads identically and writes (tools/y5/hfs-native.sh) |
| Crash safety | - | partial (`release:HFS`): 168 crash cuts: 153 repair with fsck.hfs -fy, 15 do not; Julian accepted it (e1214144610ea3) |
| Verify after write | - | implemented (`test:a_copy_that_reads_back_wrong_stops_and_names_the_file`): every file copied in is read back after the commit and compared with the source (Y5 A2, in the app's writer); a difference stops the job and names the file; on by default except NTFS on Windows |
| Repair inside a write | - | generated images (`test:lost_blocks_and_blocks_marked_free_are_put_right_by_the_first_write`): blocks nothing holds are freed, blocks of files marked free are marked used and the free count corrected, as fsck.hfs -fp does, with a repair journal that keeps the old bytes first; nothing is freed when anything else is wrong, and a volume whose used blocks are marked free and cannot be repaired is then refused; judged by fsck.hfs on a volume mkfs.hfs made and the Linux driver filled |

Limits and unsupported features:

- Names are stored in the volume's Mac text encoding (Roman by default); a name is at most 31 bytes and holds no colon.
- A volume inside an HFS wrapper is HFS+ and is handled by atlas-hfsplus; wrapped volumes are not written.

Names: up to 31 bytes, Mac Roman (or the encoding the volume is mounted with); refused: colon.
<!-- /capabilities:hfs -->
