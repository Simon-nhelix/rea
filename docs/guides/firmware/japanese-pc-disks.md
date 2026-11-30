# Japanese PC disk images and programs

`inspect-artifact` and `extract-artifact` read PC-98, PC-88, X68000 and FM
Towns disk images offline. The image file is inventoried as a container. Its
root `format_metadata` (`kind: "japanese-pc-disk"`) holds the container
header, the disk geometry, the boot sector kind, PC-98 hard disk partitions
and each FAT volume. The linear disk image, the boot sector and every file are
members that can be hashed and extracted. Nothing is executed.

These containers are recognized from their headers:

| `container` | Files                       | Header                                                         |
| ----------- | --------------------------- | -------------------------------------------------------------- |
| `d88`       | `.d88`, `.d77`, `.d98`      | 164-slot track table and a disk size that matches the file     |
| `nfd-r0`    | T98-Next floppy, revision 0 | `T98FDDIMAGE.R0` and a header size inside the file             |
| `nfd-r1`    | T98-Next floppy, revision 1 | `T98FDDIMAGE.R1` and a header size inside the file             |
| `fdi`       | Anex86 floppy               | 32-byte header with geometry that matches the file size        |
| `hdi`       | Anex86 hard disk            | The same 32-byte header with hard disk geometry                |
| `nhd`       | T98-Next hard disk          | `T98HDDIMAGE.R0` and a header size inside the file             |
| `dim`       | DIFC floppy                 | `DIFC HEADER` at `0xAB` and a media type byte                  |
| `raw`       | `.hdm`, `.xdf`              | No header: exactly 1,261,568 bytes (77 × 2 × 8 × 1024 sectors) |

A raw image is claimed only at the 1232 KB 2HD size, and only when its boot
sector declares a FAT volume or starts with an x86 jump or a 68000 branch.
Other raw sizes are common to every PC and carry no Japanese PC marker, so
they are not claimed. Put such a dump in a container first. A D88 file can
hold several disks back to back; each one is decoded. An ELF, Mach-O, PE or
DOS MZ header is left to that format. The disk reader is decided before the
ESP flash image, because a PC-98 boot sector can start with `0xE9`.

## What the root reports

- `container`, and `disks[]` with one entry per disk in the file.
- `media` is `floppy` or `hard-disk`. `media_code` and `media_label` are the
  stored media byte and its name: D88 `2D`, `2DD`, `2HD`, `1D`, `1DD`; DIM
  `2HD`, `2HS`, `2HC`, `2HDE`, `2HQ`, `N88`; the disk BIOS device type for NFD
  and FDI. Raw dumps report `2HD 1232KB`.
- `file_offset`, `file_bytes` and `header_bytes` place the disk in the file.
  `name` is the D88 disk name or the T98 comment, with `text` and `raw_hex`.
  Text uses Shift_JIS. An invalid sequence is U+FFFD in `text`; `raw_hex`
  keeps every byte. `write_protected` is the stored flag, or null.
- `image` tells how the linear disk image was built. `contiguous` is one
  stored range. `assembled` joins per-track sectors in record order.
  `unavailable` means the sectors are not uniform enough to place.
- `image_bytes`, `sector_bytes`, `sectors_per_track`, `heads` and `cylinders`.
  Per-track containers also report `stored_tracks` and `stored_sectors`.
- `boot.kind` classifies sector 0: `dos-bpb`, `human68k-bpb` and
  `pc98-implied-bpb` describe a FAT volume; `x86-jump`, `m68k-branch`,
  `blank` and `unknown` only classify the first bytes. `pc98-implied-bpb` has
  no stored parameter block: media byte `0xFE` in the first FAT implies the
  1232 KB 2HD layout. `boot.oem_name` is bytes 3 through 10 of a DOS boot
  sector.
- `file_system`: `dialect` (`dos`, `human68k` or `pc98-implied`),
  `fat_width` (12 or 16), the boot parameter block fields, `cluster_count`,
  `volume_label`, `directory_count` and `file_count`. It is null when no FAT
  volume was decoded.
- `partitions[]`: PC-98 hard disk partitions, empty otherwise.

## Members

| Path                           | Holds                                                     |
| ------------------------------ | --------------------------------------------------------- |
| `disk.img`                     | The linear disk image                                     |
| `boot/ipl.bin`                 | The first sector; on a hard disk at least 512 bytes       |
| `files/<path>`                 | One file of the FAT volume, as `NAME.EXT` path components |
| `partitions/<i>/partition.img` | One PC-98 hard disk partition                             |
| `partitions/<i>/files/<path>`  | One file of that partition's FAT volume                   |
| `tracks/cNNhH.bin`             | One stored track, when no linear image exists             |

A file with several disks prefixes each path with `diskN/`, and each
limitation starts with `disk N: `. Two members with the same path keep the
first; later ones become `path~2`, `path~3` and so on, with a limitation.
`image_offset` in `kind: "japanese-pc-disk-entry"` is the offset in the linear
disk image. It is null for a track. `source_location` is the file range when
the bytes are one stored range, and null when they were joined from several.
`role` is `disk-image`, `boot-sector`, `track`, `partition-image` or `file`.
A file entry also reports its path bytes, attributes, DOS time and date, first
cluster, declared size, fragment count and `complete`.

## PC-98 hard disks

The PC-98 partition table is the 16 entries of 32 bytes after the first
sector (at offset 512 or the sector size, whichever is larger). It is read
only when bytes `0x1FE` and `0x1FF` are `0x55 0xAA`. Each partition reports
`boot_id` (bit 7 marks it bootable), `system_id` (bit 7 marks it active), its
16-byte `name`, and `start_sector` and `end_sector` in the disk's own sector
size. The end is exclusive: the end cylinder is included whole.
`image_bytes` is less than declared when the disk ends early, with a
limitation. The table needs the heads and sectors per track. A container that
stores no geometry reports that partitions are not decoded.

X68000 SCSI partition tables are recognized and reported as not decoded.

## Per-track fallback

D88 and NFD store sectors per track. The sectors are joined into `disk.img`
when no track slot is missing, every track stores as many sectors as track 0,
all sectors have one size, and each track numbers its sectors in one
consecutive run. Otherwise the disk reports `image: "unavailable"`, a
limitation says why, and each stored track is extracted as
`tracks/cNNhH.bin`. `boot/ipl.bin` is then the first stored sector. Sectors
with a deleted-data mark or a nonzero stored status keep their stored bytes,
and a limitation counts them. Copy protection is not decoded.

## FAT volumes

FAT12 and FAT16 volumes are read. A volume that would need FAT32 is reported
and not read. File names are the stored short names in Shift_JIS. Human68k
continues names longer than 8 bytes in directory entry bytes 12 through 21,
and the reader joins them. VFAT long names are not decoded; a limitation says
so and the short names are used.

Chains follow the first FAT copy. A copy that differs, a chain that loops,
shares a cluster, leaves the data area, or ends before the declared size is a
limitation. The file member then holds only the readable bytes, and its
`complete` field is false. Directories deeper than 64 levels are not read.
N88-BASIC and other non-FAT disk file systems are not decoded; the disk image
and boot sector are still extracted.

## Analysis targets

Extract a member, then open it as an explicit target with
`--target-format` on the CLI or `format` with MCP `open_binary`. Each format
fixes the CPU and the load map, so `--entry-point` is optional.

| Format        | Input                                 | Ghidra language       | Load map                                                               |
| ------------- | ------------------------------------- | --------------------- | ---------------------------------------------------------------------- |
| `pc98-ipl`    | `boot/ipl.bin` or any PC-98 boot code | `x86:LE:16:Real Mode` | Whole file at `0x10000` (`1000:0000`); the BIOS runs it at `1FC0:0000` |
| `pc88-ipl`    | PC-88 boot sector                     | `z80:LE:16:default`   | Whole file at `0xC000`                                                 |
| `x68k-x`      | Human68k `.x` program (`HU` header)   | `68000:BE:32:default` | Text and data at the link base; BSS as RAM                             |
| `pharlap-exp` | FM Towns PharLap `.exp` (`P3`, `MP`)  | `x86:LE:32:default`   | Flat load image at 0, then the minimum data area as zero-filled RAM    |

- `pc98-ipl` maps the whole file at `1000:0000` (linear `0x10000`). The BIOS
  runs the boot sector at `1FC0:0000`, so offsets inside the segment match,
  but linear addresses are `0x10000` + offset. Ghidra takes the CS of
  CS-relative operands and near indirect jumps from the 64 KiB-aligned block
  that holds the instruction; at `0x1FC00`, `CS:[0x75]` would resolve to
  `0x10075` instead of the boot sector. A far pointer or segment value
  `0x1FC0` in the code addresses RAM in this model: translate `1FC0:offset`
  to `0x10000` + offset.
- The BIOS loads only the first boot sector. Code past that sector is mapped
  for reading; it is not proof that the code is in memory at boot.
  Conventional RAM around the file, text VRAM, the graphics planes and the
  system ROM at `0xE8000` are declared as regions without file bytes. A file
  larger than `0x90000` bytes is refused.
- `pc88-ipl` refuses a file larger than `0x4000` bytes. Main RAM below
  `0xC000` and the high RAM after the boot sector are declared as RAM. The
  memory bank selection at boot is not known.
- `x68k-x` is detected from the `HU` header only when the file name ends in
  `.x`. The base and execution address must be even, and the execution
  address must be inside text or data. The program is mapped at its link
  base; relocation is not applied. An image past main RAM (`0xC00000`) is
  refused.
- `pharlap-exp` detects a `P3` header from its contents and an `MP` header
  only when the file name ends in `.exp`. Only P3 level 1 (flat) images are
  admitted. Packed images and level 2 multi-segment images are refused.
  Hardware is reached through selectors, which this flat address space does
  not model.
- PC-98 DOS programs use `dos-mz` or `dos-com`. See
  [DOS MZ and COM analysis](../../providers/ghidra-dos.md).

```sh
rea search-rom-strings ./files/GAME.X --target-format x68k-x --encoding sjis --json
rea find-code-caves ./boot/ipl.bin --target-format pc98-ipl --json
```

Hardware, interrupts, disk BIOS calls, bank switching and self-modifying code
are not modeled.

## Text encodings

Most Japanese PC games store text as Shift_JIS (`sjis`) or EUC-JP (`euc-jp`).
Some store raw JIS X 0208: two bytes from `0x21` through `0x7E` per character,
the EUC-JP code with the high bit cleared, and no single-byte characters.
`--encoding jis` reads that form. A byte outside a pair, or an unassigned
pair, decodes as U+FFFD. Raw JIS shares its byte range with ASCII, and most
pairs of ASCII letters decode as kanji. Use `--min-kana` to keep plain ASCII
out of range scans.
See [console localization](../../console-localization.md).

## Limits

The image ceiling is 2 GiB (`The Japanese PC disk image byte ceiling`,
2147483648 bytes), which holds one FAT16 volume at its 32 KiB cluster limit.
It is a fixed input ceiling. This release has no runtime override. A larger
file is refused before its bytes are buffered.

Coverage is `complete` only when the disk has no limitations. Otherwise
coverage is `unknown` and each limitation names the problem.

FM Towns CD images (`.cue` and `.bin`) are not opened as disks. Extract the
program first, or read a data track with `--target-format data`.

## Comparison

`compare-artifacts` / `compare_artifacts` does not compare these metadata
facts. They come from the file's own bytes, which content comparison covers.
The entry role repeats the member path, and `image_offset` is layout.
