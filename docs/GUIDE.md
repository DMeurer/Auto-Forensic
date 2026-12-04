# AutoForensic user guide

`af` builds one timeline from disk images and loose files, and links events with labelled, explained links: "moved to", "last connected", "named in log" and so on. Everything goes into a project folder. Your evidence is never written to.

## Build

You need Rust; `rustup` installs the pinned toolchain on first use. The bundled DuckDB is C++ and needs a C++ compiler and about 6 GB of memory to build.

```
cargo build --release
```

The binary is `target/release/af`. Every command and option has `--help`.

## A first case

```
af project new ~/cases/case1 --name "Case 1"
af source add ~/cases/case1 /evidence/disk.E01
af run ~/cases/case1
af status ~/cases/case1
```

1. **`af project new DIR`** makes the project. DIR must not exist or must be empty.
2. **`af source add PROJECT PATH`** adds evidence.
   - **Images** (`.E01`, `.dd`, `.raw`, `.img`, `.000`, `.001`, `.vmdk`, `.vhd`, `.vhdx`) are referenced in place and opened read-only. VMDK images (sparse, streamOptimized, split, flat with a descriptor, snapshot chains) are read as their virtual disk; for a VMDK made of several files, add the descriptor, and keep its extents beside it (only the file you add is hashed). VHDX images (fixed and dynamic) are read as their virtual disk; a differencing VHDX, and a dynamic VHD, are refused with the reason. A fixed VHD reads as raw. `af` hashes them on adding, so a large image takes a while. File systems read: NTFS, and FAT12, FAT16, FAT32 and exFAT (sticks, SD cards, EFI system partitions), deleted files included. FAT times are local time in an unknown zone; exFAT often stores its offset from UTC, which then makes them UTC.
   - **Loose files** are copied into the project. Registry hives are recognised by their content. For anything else, name the kind:

     | File | `--as` |
     |---|---|
     | Event log (`.evtx`) | `windows.evtx` |
     | Prefetch (`.pf`) | `windows.prefetch` |
     | Shortcut (`.lnk`) | `windows.lnk` |
     | Jump List (`.automaticDestinations-ms`, `.customDestinations-ms`) | `windows.jumplist.automatic`, `windows.jumplist.custom` |
     | `$MFT` | `windows.mft` |
     | `$UsnJrnl:$J` | `windows.usn` |
     | A hive it doesn't recognise | `windows.hive.system`, `.software`, `.sam`, `.security`, `.ntuser`, `.usrclass`, `.amcache` |

   - `--as-of "YYYY-MM-DD HH:MM"` (UTC) says when the evidence was captured. Facts read from it, such as "this stick is drive F:", are true as of then.
   - **BitLocker:** `--bitlocker-key FILE` gives a key file, either the 32-byte volume master key (as dislocker's `--vmk` reads it) or a `.BEK` startup key. `--recovery-password` asks for the 48-digit recovery password on the terminal without showing it, or reads one line from piped input; it is never given on the command line. Each flag can be given more than once, and each key is tried on every BitLocker volume of the image. A key that unlocks none of them is refused before the image is hashed. The keys go into `keys.txt` in the project folder, which only you can read. They never go into the database, an export or `af status`. Anyone with that file can decrypt the volumes, so leave it out when you pass the project on. Keys are taken only when the source is added; for another key, remove the source and add it again.
3. **`af run PROJECT`** runs every plugin. Run it again after adding sources or updating `af`: only new or changed inputs are read again.
4. **`af status PROJECT`** says what was read, how much, and what wasn't and why. For example, it lists volumes it can't read and plugins whose input isn't in the project. A BitLocker volume added without its key is reported as locked. One added with its key says "decrypted with the VMK in keys.txt" (or the recovery password or startup key), and is read like any other volume. If `keys.txt` loses that key, the volume is reported as not read.

Each image or loose file becomes its own *system*. `af system list PROJECT` shows them, with pairs that may be the same machine.

## Reading the timeline

```
af events PROJECT --limit 50
af events PROJECT --kind windows.evtx.4624
af explain PROJECT EVENT_ID
af facts PROJECT
af facts PROJECT --kind windows.usb --events
af users PROJECT
```

- **`af events`** prints tab-separated lines in time order, all times in UTC. Event log entries get EvtxECmd's fields (description, user, payloads). The last column is the event's ID. `--kind` takes an exact kind. A file's `$MFT` and change journal events on one day (UTC) show as one `windows.file` line: how many events until when, the file's path and reference, and its event kinds. Its last column is the file group's ID, for `af group show`. `--expand` shows every event instead; `af export` always does. After the rows come notes on the event log maps that were used, as lines starting with `#`, for example why an event may be missing.
- **`af explain ID`** shows an event, group or fact:
  - its links, each with its label, strength (strong before possible) and the reason it exists;
  - the groups it is in;
  - the plugin that made it and where its bytes are, down to the offset in the image, with a hex dump (`--bytes N`, default 512).

  Use explain to check a finding against the evidence.
- **`af facts`** lists things that hold over time rather than happen at one moment: USB devices, drive letters, services, network interfaces, users. Without `--kind` you get each kind with its count. `--kind PREFIX` lists the facts themselves, and `--events` adds the events linked to each.
- **`af users`** lists each system's users with their hives.

## Your own notes

Tags, comments, lists and your own groups are kept when you run again.

```
af tag add PROJECT ID stick
af tag list PROJECT
af comment add PROJECT ID "first time the stick was seen"
af comment list PROJECT
af list new PROJECT Report
af list add PROJECT Report ID ...
af list show PROJECT Report
af group new PROJECT "files copied to the stick"
af group add PROJECT GROUP_ID ID ... --why "same size and name"
af group show PROJECT GROUP_ID
```

- **Earlier file systems:** when a card or stick was partitioned again, the space before the new partition may still hold the old file system's boot sector. `af` lists it as a volume of its own (`earlier1`), reads it as it was, with every entry marked as no longer allocated, and marks files the current file system has written over.
- **Deleted files on FAT and exFAT** are read as contiguous clusters up to their size, as TSK does. When their clusters belong to another file now, a link says so: "moved to" when a live file has the same first cluster and size (Windows moves a file within a stick by writing a new entry and deleting the old one), "overwritten by" when a later file took some or all of them.
- **Jump Lists** (each user's `Recent\AutomaticDestinations` and `CustomDestinations`) give one `windows.jumplist.entry` record per entry, with its app ID, its shortcut's fields and, for automatic lists, the path, place in the list, pin and use count. Events: when an entry was last used (`windows.jumplist.last_used`) and the target times its shortcut stores. On the exam image every value equals JLECmd's.
- **Shellbags** (each user's `UsrClass.dat` and `NTUSER.DAT` `BagMRU`) give one `windows.shellbag` record per folder a user opened in Explorer or a file dialog, with its path from the desktop (`Desktop\This PC\F:\Programs`), MRU place, node slot and, for file-system folders, size and MFT reference. Events: the folder's own times the bag stores (DOS local time), and when it was first and last interacted with, as SBECmd works them out from the keys' last writes. Folders of third-party extensions (Box Sync, Dropbox) and search results show by GUID or without a name, where SBECmd's own table names them.
- **Files on a stick:** a shortcut, Jump List entry or shellbag whose path is on the drive letter `MountedDevices` gives a USB storage device links to that device's fact, "on stick", possible: the letter is the one the device had when the SYSTEM hive was saved, and another device may have had it before. On the exam image the BitLocker key file saved to `F:\` shows this way.
- **Free space and slack on FAT and exFAT** are files of their own: `/<unallocated>` holds every free cluster in order (as TSK's `blkls`; not yet on exFAT), and `/<slack>/<path>` the bytes after a live file's end up to its last cluster's end. They have no times, so they make no events.
- **Who formatted and used a stick:** `af facts <project> --kind fs. --all` lists, for each FAT or exFAT volume, `fs.formatted_by` (from the boot sector's OEM name and boot code: Windows, Linux, Android, macOS) and `fs.used_by` (from folders systems leave in the root, deleted ones too: `System Volume Information`, `.Trash-1000`, `.Spotlight-V100`, `LOST.DIR`), each with its reasons. Cameras and phones may write `MSDOS5.0` as well, so an OEM name alone is a hint.
- **Tags and comments** work on events, groups and facts.
- **Lists** hold events and groups in the order you added them. `af list add` can also copy in a group's members (`--from-group`) or another list (`--from-list`).
- **Groups** are made by the rules (sessions, root keys, one per file, deleted files, program runs and so on) and by you. A program run is a Prefetch run time with the BAM entry of its last run and the journal events, until Windows writes the Prefetch file (at most 60 s), of the program, its Prefetch file and the files it lists. A deleted file is its journal creation and deletion, and its `$MFT` entry where that is left. `af group show` gives the reason for every member. Only your own groups can be changed.

## Export

```
af export PROJECT --format csv --out case1.csv
af export PROJECT --format csv --out report.csv --list Report
af export PROJECT --format jsonl --out case1.jsonl --kind windows.evtx --tag stick
```

- **CSV** opens in Eric Zimmerman's Timeline Explorer. It has UTC times as `yyyy-MM-dd HH:mm:ss.fffffff`, EvtxECmd's columns, and then tags, the number of links, the record and the event ID.
- **JSONL** has one event per line, with its record, tags and links.
- Filters can be combined: `--kind PREFIX`, `--list NAME` (directly or through a group in it) and `--tag NAME`.
- An existing file is never overwritten.

## Good to know

- **Event log maps:** `af` uses EvtxECmd's maps, compiled in. Your own `.map` files in `PROJECT/maps/` come first.
- **One writer at a time:** while `af run` writes a project, other commands wait for up to 30 seconds (`AF_LOCK_WAIT_SECS` changes this).
- **Removing evidence:** `af source remove PROJECT SOURCE_ID` removes a source and everything read from it; the image itself is untouched.
- **Moved images:** `af source relink` points the project at an image's new place after checking it is the same image (`--verify` compares the full SHA-256).
