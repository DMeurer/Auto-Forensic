# File system crates

One crate per file system, named `af-fs-<fs>`, each implementing `af_core::fs::FileSystem` and passing `af_core::fs::check`. A crate reads its volume as an af-core `ByteSource` and knows no host: the same `std` limits as `formats/` apply, and it may depend on af-core, format crates and external crates, never on af-host, af-store or an `os/` crate. `cargo xtask check` enforces this. Tests in `tests/` may use af-host to open real images.

## `af-fs-ntfs` and our `ntfs-core` fork

`af-fs-ntfs` uses `ntfs-core` (Apache-2.0) from our fork, https://github.com/DMeurer/ntfs-forensic, branch `af`, pinned by commit in `Cargo.toml`. The branch starts at upstream's `main` and carries only patches meant to go upstream, made the way upstream's `CONTRIBUTING.md` asks: a failing-test commit, then a separate fix commit, conventional commit messages, `cargo fmt`, and `cargo clippy --all-targets -- -D warnings`.

| Patch | Commits | Why |
|---|---|---|
| Follow `$ATTRIBUTE_LIST` when listing a folder (`directory_entries_by_record`) | `test(fs)` + `fix(fs)` | Large folders keep their `$INDEX_ALLOCATION` in an extension record; on Jean four folders listed 0 to 3 of thousands of names |
| Make `NtfsFs::gather_records` public | `test(fs)` + `feat(fs)` | Names, sizes and streams in extension records (I13, I15) |
| Skip junk in `UsnJournalReader` with a loop | `test(usn)` + `fix(usn)` | It called itself for every 8 bytes it skipped, so a long run of junk in a `$J` overflowed the stack and aborted (M5). `af-fmt-usn` uses the same pin |

Before opening a pull request upstream, still to do: sign the commits with gitsign, run `cargo deny check`, `cargo llvm-cov --lib --show-missing-lines` (100 % line coverage) and the fuzz targets, none of which are installed here.

To take a newer upstream: on branch `af`, `git fetch https://github.com/SecurityRonin/ntfs-forensic main && git rebase FETCH_HEAD`, run upstream's tests, push, and update the pinned commit.

## `af-fs-fat` and our `fat-core` fork

`af-fs-fat` reads FAT12, FAT16, FAT32 and exFAT with `fat-core` (Apache-2.0, imported as `fat`) from our fork, https://github.com/DMeurer/fat-forensic, branch `af`, pinned by commit in `Cargo.toml`, made the same way as the NTFS fork. An entry's ID is the first cluster of its folder and its slot there, so deleted entries keep their own. Times stay raw (`dos_local`, the access time a date); exFAT's offset from UTC makes the zone known.

| Patch | Commits | Why |
|---|---|---|
| Raw timestamps with exFAT UTC offsets (`RawTimestamp` on `Node`) | `test(core)` + `feat(core)` | `FatTimestamp` clamps bad fields and drops exFAT's UtcOffset fields, so neither the raw value nor the zone survived (U1) |
| Deleted files read contiguous clusters up to their size | `test(core)` + `fix(core)` | Deleting frees the FAT entries, so a deleted file read one cluster, or the chain of a later file that took them (U3, as TSK) |
| Deleted long-name pieces bind to their deleted short entry | `test(core)` + `fix(core)` | Windows marks them deleted too and they were skipped. The sequence byte is gone and any checksum fits some first byte, so they bind only if that byte is the long name's first character as Windows derives it (U2) |

| Find and read deleted folders' free directory clusters (`directory_like_clusters`, `read_dir_at`) | `test(core)` + `feat(core)` | Orphans: a folder no walk from the root reaches. Each free cluster is tested as a whole (every slot a valid entry: upper-case 8.3 names, valid bits, dates that exist), one sector first. FAT12/16/32 only: exFAT's free clusters are in its allocation bitmap, which `fat-core` doesn't read (U5) |

| Checked folder reads (`read_dir_checked`) | `test(core)` + `feat(core)` | A deleted folder's clusters, or an earlier file system's, may hold other data now; only clusters that still read as directory entries give entries (U8) |
| Search allocated clusters too (`directory_like_clusters(false)`) | `test(core)` + `feat(core)` | An earlier file system's FAT is no one's now, and its folders may sit in clusters it gave away (U8) |
| Used ranges (`used_ranges`) | `test(core)` + `feat(core)` | System area and allocated clusters, to mark what a file system made on top of an earlier one has written over (U8) |

**Earlier file systems (U8):** `af-host` searches the gaps between partitions for a FAT or exFAT boot sector and lists each as `earlierN`. `Fat::open_earlier` reads it as it was, with nothing allocated, and marks files that the current FAT or exFAT volumes on top use (`fat.overwritten_by_current`). The Android SD card's FAT16 from Windows (sector 135) gives 4,560 entries with their folders, where TSK lists 4,426 orphans flat and reads them 1,408 sectors off. Not yet: a file system reformatted in place (its boot sector is gone; its layout would come from its `.` entries), and checks against an NTFS volume on top.

**Slack and free space (U7):** each current volume gets af's own entries in the `fat.view` scheme, with no times, so no events. `/<unallocated>` is every free cluster and the sectors after the last one, in order, and hashes like TSK's `blkls`. `/<slack>/<path>` is the tail of a live file's last cluster, as the end of TSK's `icat -s` (all 31 slack files of the fixtures and both Windows sticks match); `<slack>` mirrors every live folder. An earlier file system gets neither, as its clusters belong to the volumes on top.

Not read yet: exFAT free space and orphans (both need its allocation bitmap), slack of deleted files.

## `af-fs-archive`

Zip (with ZIP64) and tar (ustar, GNU long names, pax) as file systems, parsed by hand rather than with the `zip` and `tar` crates, so every member keeps its offset in the archive. A source added as `.zip` or `.tar` is referenced in place like an image and read through this crate (I22). Not read yet: member times, tar hard links, `.tar.gz`, split zips, encrypted or non-deflate zip members.
