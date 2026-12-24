# Changelog

## Unreleased

- `FileSystem::capabilities` and `health`: the mount runs the write mount's checks of the master directory block and keeps what they say. No volume UUID and no link count: the format has neither.

## 26.1.1-a

- Licence: MPL-2.0. The releases up to 26.0.x were published under MIT OR Apache-2.0 and keep that licence; the version moves to 26.1.1-a so the new licence is on crates.io.

## 26.0.3-a

Writing: create, rename, move, remove and overwrite on classic HFS, with honest write_support. Opt in through write::mount_writable.

## 26.0.2-a

Crate metadata: the documentation link now points to https://disk-atlas.julianloy.com/docs and the homepage field is removed. No code changes.

## 26.0.1-a

- Initial release, extracted from Disk Atlas: classic HFS volumes: master directory block, catalog and extents B-trees, data and resource forks, Mac text encodings.
