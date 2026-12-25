## Opening a volume

[`mount`] opens a classic HFS volume (Mac OS Standard) and returns an [`Hfs`]. It only reads.

The source is the volume itself: a floppy image, a partition of a disk, or an image that holds only the volume. To find partitions in a whole disk image, read its partition table with `atlas-partition` first. DiskCopy 4.2 floppy images are unpacked by `atlas-dc42`.

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::fs::FileSystem;
use atlas_fs_core::io::file::FileSource;

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let source = Arc::new(FileSource::open(Path::new("classic.img"))?);
let volume = atlas_hfs::mount(source)?;
let info = volume.info();
println!("{}, {:?} free", info.name, info.free_bytes);
# Ok(())
# }
```

Opening reads the master directory block, or its alternate copy when the first one is damaged, then opens the catalog and extents overflow B-trees. It fails when neither copy is valid or a tree cannot be opened.

### HFS wrappers

Many HFS+ volumes sit inside a small HFS "wrapper". The volume you want there is HFS+, so open it with `atlas-hfsplus`. This crate would show only the wrapper.

### Text encodings

Classic HFS stores names as single bytes in a Mac text encoding, and the volume does not say reliably which one. [`mount`] uses Mac OS Roman. [`mount_with`] takes another [`Encoding`](encoding::Encoding).

```rust,no_run
# use std::path::Path;
# use std::sync::Arc;
use atlas_fs_core::io::file::FileSource;
use atlas_hfs::encoding::Encoding;

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let source = Arc::new(FileSource::open(Path::new("classic.img"))?);
let volume = atlas_hfs::mount_with(source, Encoding::Cyrillic)?;
# Ok(())
# }
```

Roman, Central European, Cyrillic, Greek, Turkish, Croatian, Icelandic and Romanian are built in. Multi-byte scripts, such as Japanese, are not supported.

## Reading files and folders

[`Hfs`] implements [`FileSystem`](atlas_fs_core::fs::FileSystem). Folders are read in batches. A file's content is a [`BlockSource`](atlas_fs_core::io::block::BlockSource) you read at any offset.

```rust,no_run
use atlas_fs_core::error::Result;
use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem, NodeKind, Stream};
use atlas_fs_core::io::block::BlockSource;

fn print_root(fs: &dyn FileSystem) -> Result<()> {
    let mut listing = fs.read_dir(fs.root())?;
    let mut batch = DirBatch::new();
    loop {
        batch.clear();
        let progress = listing.next_batch(&mut batch, 256)?;
        for entry in batch.iter() {
            println!("{} {:?}", entry.name, entry.size);
            if entry.kind == NodeKind::File {
                let content = fs.open(entry.node, Stream::Data)?;
                let mut head = vec![0; content.len().min(16) as usize];
                content.read_at(0, &mut head)?;
            }
        }
        if progress == DirProgress::Done {
            return Ok(());
        }
    }
}
```

| Question | Call |
|---|---|
| Find one name in a folder | `lookup` |
| Size, dates, Finder codes and flags | `metadata` |
| The resource fork | `open(node, Stream::Resource)` |
| Where a fork's blocks are | `extents` |
| A map of used space | `allocation_map` |
| Every entry of the volume, for an index | `scan` |

### Two forks

A classic Mac file has a data fork and a resource fork. Applications and many documents keep most of their content in the resource fork, so an empty data fork is normal. `Stream::Resource` opens it; a file with none gives `Error::NoSuchStream`.

### Finder information

`metadata` gives the type and creator codes that told the Mac which program opens a file, and the raw Finder information. Invisible files and aliases are marked in the entry's flags.

### Dates

HFS stores local time without a time zone. The dates you read are that wall-clock time, and `info().local_times` says so.

### Ids

A node id is the catalog id of the file or folder. Many files have no thread record on disk, so a file is found by id only after its folder has been listed or searched.

## Writing

[`mount_writable`] takes a [`BlockTarget`](atlas_fs_core::io::block::BlockTarget). The mount writes nothing; it first refuses, with a reason, a volume that should not be written. The result, [`HfsWrite`](write::HfsWrite), implements [`FileSystem`](atlas_fs_core::fs::FileSystem) and [`FileSystemWrite`](atlas_fs_core::fs::FileSystemWrite).

```rust,no_run
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes};
use atlas_fs_core::io::file::FileTarget;
use atlas_hfs::{WriteOptions, mount_writable};

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let target = Arc::new(FileTarget::open(Path::new("classic.img"))?);
// Seconds to add to UTC to get the volume's local time: UTC+1 here.
let volume = mount_writable(target, WriteOptions::new(3600))?;

let times = NewTimes::default();
let folder = volume.create_dir(volume.root(), "Reports", &times)?;
let text = b"Hello from atlas-hfs\r";
volume.create_file(folder, "Read Me", &mut &text[..], text.len() as u64, &times, &mut |_| {
    ControlFlow::Continue(())
})?;
volume.close()?;
# Ok(())
# }
```

[`mount_writable_with`] also takes the text encoding.

### Operations

| Operation | Call | Notes |
|---|---|---|
| New folder | `create_dir` | |
| New file | `create_file` | data fork only |
| Replace a file's content | `overwrite` | keeps the resource fork and Finder codes |
| Rename and move | `rename` | |
| Remove | `remove` | frees both forks; a folder must be empty |
| Would this name be accepted? | `check_name` | 31 bytes in the volume's encoding; no `:` |
| What is allowed on this item? | `write_support` | gives the reason when not |

The writer does not write resource forks, set type and creator codes, change dates or flags of existing items, or change the volume name. Locked files and the root folder are not changed. A file cannot reach 4 GiB.

### When changes reach the disk

Each call is committed before it returns. **Always call `close`**: it marks the volume cleanly unmounted and writes both copies of the master directory block.

Classic HFS has no journal. Writes go in an order where a crash can leak blocks but never free a block that is still used. A crash can still leave a volume that needs `fsck.hfs`, and in crash tests it did not repair every case: 153 of 168 cuts repaired, 15 did not. Keep a backup.

### What is refused

The mount fails with `Error::ReadOnly` when the volume:

- is locked, hardware or software;
- was not unmounted cleanly;
- has a damaged master directory block;
- is an HFS wrapper around HFS+;
- is longer than its device, or has no room for the alternate master directory block;
- marks free a block that a system file uses, or has a B-tree the writer cannot edit.

After a commit fails part way, every later call is refused; open the volume again.

## Checking and repair

[`check()`] reads a volume the way `fsck_hfs` does and lists what is wrong. It never writes.

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::io::file::FileSource;

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let source = Arc::new(FileSource::open(Path::new("classic.img"))?);
let report = atlas_hfs::check(source);
for problem in &report.problems {
    println!("{problem}");
}
println!("clean: {}", report.is_clean());
# Ok(())
# }
```

It checks both B-trees and their key order, catalog threads, parents, folder counts and node ids, the volume's counters, that no two forks share a block, that the bitmap matches everything that holds blocks, and the free count.

### Repair inside a write

There is no separate repair command. A writable mount can put the space map right as part of its first write, if you give it a [`RepairJournal`](atlas_fs_core::repair::RepairJournal) with [`WriteOptions::with_repair`]. The journal keeps the old bytes first. It does what `fsck.hfs -fp` does without asking:

- frees blocks that nothing holds;
- marks used the blocks files hold but the bitmap calls free;
- corrects the free count.

Nothing is freed when anything else is wrong. A volume whose used blocks are marked free and cannot be repaired is refused. Without a journal nothing changes and nothing extra is read.

## Safety and limits

- **No `unsafe`.** The crate forbids it.
- **On-disk bytes are hostile.** Every length, offset and count read from a disk is checked before use. Damage is an error, never a panic, and no walk is unbounded.
- **Writing is explicit.** [`mount`] never writes; only [`mount_writable`] does, after its checks.
- **Verified on generated images.** Writing is judged with `fsck.hfs` on generated images and on `mkfs.hfs` volumes the Linux driver filled. No classic Mac has checked a volume this crate wrote.
- **Name order.** New names are sorted with a table measured against `fsck.hfs`, not against a Mac. See [`order`].
- **Fuzzed.** The parsers and the writer have `cargo-fuzz` targets in `fuzz/`.

[`CAPABILITIES`] is the same information as data: each feature, read and write, and how it is known.

The on-disk layer is public too: [`mdb`], [`catalog`], [`extents`], [`fork_write`], [`order`] and [`encoding`]. The B-tree code is shared with `atlas-hfsplus`.
