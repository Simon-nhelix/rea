import { readUint16At, readUint32At } from "./binaryContainer.js";
import type { RegionDecodeFailure } from "./firmware/regionDecoder.js";
import { err, ok, type Result } from "./result.js";

/**
 * Disk image containers used by Japanese personal computers: PC-98, PC-88,
 * X68000 and FM Towns. This module is the only place that interprets the
 * container headers and sector maps. File systems inside the disks belong
 * to `japanesePcDiskFat.ts`.
 *
 * Layout sources: MAME `d88_dsk.cpp`, `nfd_dsk.cpp`, `pc98fdi_dsk.cpp` and
 * `dim_dsk.cpp`, and the Neko Project II / Anex86 header definitions for
 * NHD and HDI.
 */

export const JAPANESE_PC_DISK_CONTAINERS = [
  "d88",
  "nfd-r0",
  "nfd-r1",
  "fdi",
  "hdi",
  "nhd",
  "dim",
  "raw",
] as const;

export type JapanesePcDiskContainer =
  (typeof JAPANESE_PC_DISK_CONTAINERS)[number];

export const JAPANESE_PC_DISK_MEDIA = ["floppy", "hard-disk"] as const;

export type JapanesePcDiskMedia = (typeof JAPANESE_PC_DISK_MEDIA)[number];

export type JapanesePcSectorDensity = "fm" | "mfm" | "mfm-high";

/** One stored sector and the ID fields its sector map declares. */
export interface JapanesePcSector {
  /** ID field C, H, R and N as stored; they may differ from the slot. */
  readonly cylinder: number;
  readonly head: number;
  readonly record: number;
  readonly sizeCode: number;
  readonly fileOffset: number;
  readonly length: number;
  readonly deleted: boolean;
  /** The stored controller status byte; null when the container has none. */
  readonly status: number | null;
  readonly density: JapanesePcSectorDensity | null;
}

/** One physical track slot and its sectors in stored order. */
export interface JapanesePcTrack {
  readonly slot: number;
  readonly cylinder: number;
  readonly head: number;
  readonly sectors: readonly JapanesePcSector[];
  /** Container bytes for this track that are not sector data (NFD retry data). */
  readonly extraBytes: number;
}

/** Sector bytes stored as one logical-block-ordered range of the file. */
export interface JapanesePcLinearLayout {
  readonly kind: "linear";
  readonly dataOffset: number;
  readonly dataBytes: number;
  readonly sectorBytes: number;
  readonly sectorsPerTrack: number | null;
  readonly heads: number | null;
  readonly cylinders: number | null;
}

/** Sectors stored per track with their own ID fields. */
export interface JapanesePcSectorLayout {
  readonly kind: "sectors";
  readonly tracks: readonly JapanesePcTrack[];
}

export type JapanesePcDiskLayout =
  | JapanesePcLinearLayout
  | JapanesePcSectorLayout;

/** One disk inside a container file. D88 files may hold several. */
export interface JapanesePcDiskImage {
  readonly container: JapanesePcDiskContainer;
  readonly media: JapanesePcDiskMedia;
  readonly fileOffset: number;
  readonly fileBytes: number;
  readonly headerBytes: number;
  /** Stored label bytes up to the first NUL; null when the container has none. */
  readonly name: Uint8Array | null;
  readonly writeProtected: boolean | null;
  /** Container media byte: D88 media type, NFD/FDI PDA, or DIM type. */
  readonly mediaCode: number | null;
  readonly mediaLabel: string | null;
  readonly layout: JapanesePcDiskLayout;
  readonly limitations: readonly string[];
}

export interface JapanesePcDiskFile {
  readonly container: JapanesePcDiskContainer;
  readonly disks: readonly JapanesePcDiskImage[];
  readonly limitations: readonly string[];
}

const D88_TRACK_TABLE_OFFSET = 0x20;
const D88_HEADER_BYTES = 0x2b0;
/** Some D88 writers keep only 160 track offsets, so data starts at 0x2A0. */
const D88_SHORT_HEADER_BYTES = 0x2a0;
const D88_MAX_TRACK_SLOTS = 164;
const D88_NAME_BYTES = 17;
const D88_WRITE_PROTECT_OFFSET = 0x1a;
const D88_MEDIA_OFFSET = 0x1b;
const D88_DISK_SIZE_OFFSET = 0x1c;
const D88_SECTOR_HEADER_BYTES = 16;
/** vfman writes 0x1000 for a 16-sector track; MAME reads it as 0x10. */
const D88_VFMAN_SECTOR_COUNT = 0x1000;
const D88_MEDIA_LABELS: ReadonlyMap<number, string> = new Map([
  [0x00, "2D"],
  [0x10, "2DD"],
  [0x20, "2HD"],
  [0x30, "1D"],
  [0x40, "1DD"],
]);
const D88_SINGLE_SIDED = new Set([0x30, 0x40]);

const NFD_MAGIC_PREFIX = "T98FDDIMAGE.R";
const NHD_MAGIC = "T98HDDIMAGE.R0";
const T98_HEADER_SIZE_OFFSET = 0x110;
const NFD_WRITE_PROTECT_OFFSET = 0x114;
const NFD_HEADS_OFFSET = 0x115;
const NFD_MAP_OFFSET = 0x120;
const NFD_MAP_ENTRY_BYTES = 16;
const NFD_R0_TRACKS = 163;
const NFD_R0_SECTORS_PER_TRACK = 26;
const NFD_R0_MIN_HEADER_BYTES =
  NFD_MAP_OFFSET +
  NFD_R0_TRACKS * NFD_R0_SECTORS_PER_TRACK * NFD_MAP_ENTRY_BYTES;
const NFD_R1_TRACKS = 164;
const NFD_R1_MIN_HEADER_BYTES = 0x3c0;
const NFD_UNUSED_SECTOR = 0xff;
const NHD_CYLINDERS_OFFSET = 0x114;
const NHD_HEADS_OFFSET = 0x118;
const NHD_SECTORS_OFFSET = 0x11a;
const NHD_SECTOR_BYTES_OFFSET = 0x11c;
const NHD_MIN_HEADER_BYTES = 0x120;

/** Anex86 FDI and HDI share one 32-byte little-endian header. */
const ANEX_HEADER_BYTES = 0x20;
const ANEX_TYPE_OFFSET = 0x04;
const ANEX_HEADER_SIZE_OFFSET = 0x08;
const ANEX_DATA_SIZE_OFFSET = 0x0c;
const ANEX_SECTOR_BYTES_OFFSET = 0x10;
const ANEX_SECTORS_OFFSET = 0x14;
const ANEX_HEADS_OFFSET = 0x18;
const ANEX_CYLINDERS_OFFSET = 0x1c;
/** PC-98 disk BIOS device type (PDA) values that name floppy media. */
const PDA_LABELS: ReadonlyMap<number, string> = new Map([
  [0x10, "640KB 2DD"],
  [0x30, "1.44MB 2HD"],
  [0x90, "1MB 2HD"],
]);
const FLOPPY_MAX_CYLINDERS = 100;
const FLOPPY_MAX_HEADS = 2;

const DIM_TYPE_OFFSET = 0;
const DIM_SIGNATURE_OFFSET = 0xab;
const DIM_SIGNATURE = "DIFC HEADER";
const DIM_DATA_OFFSET = 0x100;
const DIM_TRACK_FLAGS_OFFSET = 1;
const DIM_TRACK_FLAGS = 0xaa;
const DIM_TYPES: ReadonlyMap<
  number,
  {
    readonly label: string;
    readonly sectorsPerTrack: number;
    readonly sectorBytes: number;
  }
> = new Map([
  [0, { label: "2HD", sectorsPerTrack: 8, sectorBytes: 1024 }],
  [1, { label: "2HS", sectorsPerTrack: 9, sectorBytes: 1024 }],
  [2, { label: "2HC", sectorsPerTrack: 15, sectorBytes: 512 }],
  [3, { label: "2HDE", sectorsPerTrack: 9, sectorBytes: 1024 }],
  [9, { label: "2HQ", sectorsPerTrack: 18, sectorBytes: 512 }],
  [17, { label: "N88", sectorsPerTrack: 26, sectorBytes: 256 }],
]);

/**
 * The one raw sector dump without a header that is read: the 1232 KB 2HD
 * layout (PC-98 HDM, X68000 XDF), 77 cylinders, 2 heads, 8 sectors of 1024
 * bytes. Other raw sizes are common to every PC and carry no Japanese PC
 * marker, so they are not claimed.
 */
export const JAPANESE_PC_RAW_2HD_BYTES = 1_261_568;
const RAW_2HD_CYLINDERS = 77;
const RAW_2HD_HEADS = 2;
const RAW_2HD_SECTORS_PER_TRACK = 8;
const RAW_2HD_SECTOR_BYTES = 1024;

const VALID_SECTOR_BYTES = new Set([128, 256, 512, 1024, 2048]);

const u16 = (bytes: Uint8Array, offset: number): number =>
  readUint16At(bytes, offset, true);
const u32 = (bytes: Uint8Array, offset: number): number =>
  readUint32At(bytes, offset, true);

const asciiAt = (bytes: Uint8Array, offset: number, text: string): boolean => {
  if (offset + text.length > bytes.length) return false;
  for (let index = 0; index < text.length; index++)
    if (bytes[offset + index] !== text.charCodeAt(index)) return false;
  return true;
};

const nulTerminated = (bytes: Uint8Array): Uint8Array => {
  const end = bytes.indexOf(0);
  return end < 0 ? bytes : bytes.subarray(0, end);
};

const sizeCodeBytes = (sizeCode: number): number =>
  sizeCode <= 7 ? 128 << sizeCode : 0;

const malformed = (message: string): RegionDecodeFailure => ({
  kind: "malformed",
  message,
});

const truncated = (
  message: string,
  availableBytes: number,
  requiredBytes: number,
): RegionDecodeFailure => ({
  kind: "truncated",
  message,
  extent: { availableBytes, requiredBytes },
});

/* ------------------------------------------------------------------ */
/* D88                                                                 */
/* ------------------------------------------------------------------ */

interface D88Header {
  readonly diskBytes: number;
  readonly headerBytes: number;
  readonly mediaCode: number;
  readonly trackOffsets: readonly number[];
}

/**
 * The D88 header at `base`, when its media byte, declared size and track
 * offsets agree. `available` is the number of bytes the disk may span.
 */
const readD88Header = (
  bytes: Uint8Array,
  base: number,
  available: number,
): D88Header | undefined => {
  if (available < D88_HEADER_BYTES || base + D88_HEADER_BYTES > bytes.length)
    return undefined;
  const mediaCode = bytes[base + D88_MEDIA_OFFSET]!;
  if (!D88_MEDIA_LABELS.has(mediaCode)) return undefined;
  const diskBytes = u32(bytes, base + D88_DISK_SIZE_OFFSET);
  if (diskBytes < D88_SHORT_HEADER_BYTES || diskBytes > available)
    return undefined;
  const offsets: number[] = [];
  for (let slot = 0; slot < D88_MAX_TRACK_SLOTS; slot++)
    offsets.push(u32(bytes, base + D88_TRACK_TABLE_OFFSET + slot * 4));
  const first = offsets.find((value) => value !== 0);
  const headerBytes =
    first === D88_SHORT_HEADER_BYTES
      ? D88_SHORT_HEADER_BYTES
      : D88_HEADER_BYTES;
  const trackOffsets = offsets.slice(
    0,
    (headerBytes - D88_TRACK_TABLE_OFFSET) / 4,
  );
  if (
    trackOffsets.some(
      (value) => value !== 0 && (value < headerBytes || value >= diskBytes),
    )
  )
    return undefined;
  return { diskBytes, headerBytes, mediaCode, trackOffsets };
};

/** The first sector header of the first stored track looks like one. */
const plausibleD88FirstSector = (
  bytes: Uint8Array,
  base: number,
  header: D88Header,
): boolean => {
  const first = header.trackOffsets.find((value) => value !== 0);
  if (first === undefined) return false;
  const position = base + first;
  // The prefix may end before the first track; the header already agreed.
  if (position + D88_SECTOR_HEADER_BYTES > bytes.length) return true;
  const count = u16(bytes, position + 4);
  const dataBytes = u16(bytes, position + 14);
  return (
    count >= 1 &&
    (count <= 0xff || count === D88_VFMAN_SECTOR_COUNT) &&
    bytes[position + 3]! <= 7 &&
    first + D88_SECTOR_HEADER_BYTES + dataBytes <= header.diskBytes
  );
};

const parseD88Disk = (
  bytes: Uint8Array,
  base: number,
  header: D88Header,
): JapanesePcDiskImage => {
  const limitations: string[] = [];
  const end = base + header.diskBytes;
  const heads = D88_SINGLE_SIDED.has(header.mediaCode) ? 1 : 2;
  const tracks: JapanesePcTrack[] = [];
  header.trackOffsets.forEach((trackOffset, slot) => {
    if (trackOffset === 0) return;
    const sectors: JapanesePcSector[] = [];
    let position = base + trackOffset;
    let count = 1;
    for (let index = 0; index < count; index++) {
      if (position + D88_SECTOR_HEADER_BYTES > end) {
        limitations.push(
          `D88 track slot ${String(slot)} ends after ${String(index)} of ${String(count)} sector headers`,
        );
        break;
      }
      const dataBytes = u16(bytes, position + 14);
      if (index === 0) {
        const stored = u16(bytes, position + 4);
        count = stored === D88_VFMAN_SECTOR_COUNT ? 0x10 : stored;
      }
      const dataOffset = position + D88_SECTOR_HEADER_BYTES;
      if (dataOffset + dataBytes > end) {
        limitations.push(
          `D88 track slot ${String(slot)} sector ${String(index)} data extends past the disk`,
        );
        break;
      }
      const densityByte = bytes[position + 6]!;
      sectors.push({
        cylinder: bytes[position]!,
        head: bytes[position + 1]!,
        record: bytes[position + 2]!,
        sizeCode: bytes[position + 3]!,
        fileOffset: dataOffset,
        length: dataBytes,
        deleted: bytes[position + 7] !== 0,
        status: bytes[position + 8]!,
        density:
          densityByte === 0x40
            ? "fm"
            : densityByte === 0x01
              ? "mfm-high"
              : "mfm",
      });
      position = dataOffset + dataBytes;
    }
    tracks.push({
      slot,
      cylinder: Math.floor(slot / heads),
      head: slot % heads,
      sectors,
      extraBytes: 0,
    });
  });
  const protect = bytes[base + D88_WRITE_PROTECT_OFFSET]!;
  return {
    container: "d88",
    media: "floppy",
    fileOffset: base,
    fileBytes: header.diskBytes,
    headerBytes: header.headerBytes,
    name: nulTerminated(bytes.subarray(base, base + D88_NAME_BYTES)),
    writeProtected: protect !== 0,
    mediaCode: header.mediaCode,
    mediaLabel: D88_MEDIA_LABELS.get(header.mediaCode) ?? null,
    layout: { kind: "sectors", tracks },
    limitations,
  };
};

const parseD88File = (
  bytes: Uint8Array,
): Result<JapanesePcDiskFile, RegionDecodeFailure> => {
  const disks: JapanesePcDiskImage[] = [];
  const limitations: string[] = [];
  let base = 0;
  while (base < bytes.length) {
    const header = readD88Header(bytes, base, bytes.length - base);
    if (header === undefined) {
      if (disks.length === 0)
        return err(malformed("D88 header does not describe this file"));
      limitations.push(
        `${String(bytes.length - base)} trailing bytes at 0x${base.toString(16)} are not a D88 disk`,
      );
      break;
    }
    disks.push(parseD88Disk(bytes, base, header));
    base += header.diskBytes;
  }
  return ok({ container: "d88", disks, limitations });
};

/* ------------------------------------------------------------------ */
/* NFD                                                                 */
/* ------------------------------------------------------------------ */

const nfdRevision = (bytes: Uint8Array): "nfd-r0" | "nfd-r1" | undefined => {
  if (!asciiAt(bytes, 0, NFD_MAGIC_PREFIX) || bytes.length < 0x10)
    return undefined;
  if (bytes[0x0e] !== 0 || bytes[0x0f] !== 0) return undefined;
  const revision = bytes[0x0d];
  return revision === 0x30
    ? "nfd-r0"
    : revision === 0x31
      ? "nfd-r1"
      : undefined;
};

const nfdDensity = (mfm: number): JapanesePcSectorDensity =>
  mfm === 0 ? "fm" : "mfm";

const parseNfd = (
  bytes: Uint8Array,
  revision: "nfd-r0" | "nfd-r1",
): Result<JapanesePcDiskFile, RegionDecodeFailure> => {
  const minimum =
    revision === "nfd-r0" ? NFD_R0_MIN_HEADER_BYTES : NFD_R1_MIN_HEADER_BYTES;
  if (bytes.length < NFD_MAP_OFFSET)
    return err(truncated("NFD header", bytes.length, NFD_MAP_OFFSET));
  const headerBytes = u32(bytes, T98_HEADER_SIZE_OFFSET);
  if (headerBytes < minimum || headerBytes > bytes.length)
    return err(
      malformed(
        `NFD header size ${String(headerBytes)} is outside ${String(minimum)} to the file size`,
      ),
    );
  const limitations: string[] = [];
  const tracks: JapanesePcTrack[] = [];
  let pda: number | null = null;
  let position = headerBytes;
  let stop = false;
  const addSector = (
    slot: number,
    entry: number,
    pdaOffset: number,
    sectors: JapanesePcSector[],
  ): void => {
    const sizeCode = bytes[entry + 3]!;
    const length = sizeCodeBytes(sizeCode);
    if (length === 0 || position + length > bytes.length) {
      limitations.push(
        `NFD track slot ${String(slot)} sector data ends past the file`,
      );
      stop = true;
      return;
    }
    pda ??= bytes[entry + pdaOffset]!;
    sectors.push({
      cylinder: bytes[entry]!,
      head: bytes[entry + 1]!,
      record: bytes[entry + 2]!,
      sizeCode,
      fileOffset: position,
      length,
      deleted: bytes[entry + 5] === 1,
      status: bytes[entry + 6]!,
      density: nfdDensity(bytes[entry + 4]!),
    });
    position += length;
  };
  if (revision === "nfd-r0") {
    for (let slot = 0; slot < NFD_R0_TRACKS && !stop; slot++) {
      const sectors: JapanesePcSector[] = [];
      for (let index = 0; index < NFD_R0_SECTORS_PER_TRACK && !stop; index++) {
        const entry =
          NFD_MAP_OFFSET +
          (slot * NFD_R0_SECTORS_PER_TRACK + index) * NFD_MAP_ENTRY_BYTES;
        if (bytes[entry] === NFD_UNUSED_SECTOR) continue;
        addSector(slot, entry, 0x0a, sectors);
      }
      if (sectors.length > 0)
        tracks.push({
          slot,
          cylinder: slot >> 1,
          head: slot & 1,
          sectors,
          extraBytes: 0,
        });
    }
  } else {
    for (let slot = 0; slot < NFD_R1_TRACKS && !stop; slot++) {
      const map = u32(bytes, NFD_MAP_OFFSET + slot * 4);
      if (map === 0) continue;
      if (map + NFD_MAP_ENTRY_BYTES > headerBytes) {
        limitations.push(
          `NFD track slot ${String(slot)} sector map is outside the header`,
        );
        continue;
      }
      const sectorCount = u16(bytes, map);
      const specialCount = u16(bytes, map + 2);
      const mapEnd =
        map + NFD_MAP_ENTRY_BYTES * (1 + sectorCount + specialCount);
      if (mapEnd > headerBytes) {
        limitations.push(
          `NFD track slot ${String(slot)} sector map extends past the header`,
        );
        continue;
      }
      const sectors: JapanesePcSector[] = [];
      for (let index = 0; index < sectorCount && !stop; index++)
        addSector(slot, map + NFD_MAP_ENTRY_BYTES * (1 + index), 0x0b, sectors);
      let extraBytes = 0;
      for (let index = 0; index < specialCount; index++) {
        const entry = map + NFD_MAP_ENTRY_BYTES * (1 + sectorCount + index);
        extraBytes += (bytes[entry + 9]! + 1) * u32(bytes, entry + 0x0a);
      }
      if (position + extraBytes > bytes.length) {
        limitations.push(
          `NFD track slot ${String(slot)} retry data ends past the file`,
        );
        stop = true;
      }
      position += extraBytes;
      tracks.push({
        slot,
        cylinder: slot >> 1,
        head: slot & 1,
        sectors,
        extraBytes,
      });
    }
  }
  if (!stop && position < bytes.length)
    limitations.push(
      `${String(bytes.length - position)} bytes after the last NFD track are not described by the sector map`,
    );
  const comment = nulTerminated(bytes.subarray(0x10, T98_HEADER_SIZE_OFFSET));
  const heads = bytes[NFD_HEADS_OFFSET]!;
  if (heads !== 1 && heads !== 2)
    limitations.push(`NFD head count byte is ${String(heads)}`);
  return ok({
    container: revision,
    disks: [
      {
        container: revision,
        media: "floppy",
        fileOffset: 0,
        fileBytes: bytes.length,
        headerBytes,
        name: comment.length === 0 ? null : comment,
        writeProtected: bytes[NFD_WRITE_PROTECT_OFFSET] !== 0,
        mediaCode: pda,
        mediaLabel: pda === null ? null : (PDA_LABELS.get(pda) ?? null),
        layout: { kind: "sectors", tracks },
        limitations,
      },
    ],
    limitations: [],
  });
};

/* ------------------------------------------------------------------ */
/* NHD, FDI, HDI, DIM and raw                                          */
/* ------------------------------------------------------------------ */

interface AnexHeader {
  readonly type: number;
  readonly headerBytes: number;
  readonly dataBytes: number;
  readonly sectorBytes: number;
  readonly sectorsPerTrack: number;
  readonly heads: number;
  readonly cylinders: number;
}

const readAnexHeader = (
  bytes: Uint8Array,
  fileSize: number,
): AnexHeader | undefined => {
  if (bytes.length < ANEX_HEADER_BYTES || u32(bytes, 0) !== 0) return undefined;
  const header = {
    type: u32(bytes, ANEX_TYPE_OFFSET),
    headerBytes: u32(bytes, ANEX_HEADER_SIZE_OFFSET),
    dataBytes: u32(bytes, ANEX_DATA_SIZE_OFFSET),
    sectorBytes: u32(bytes, ANEX_SECTOR_BYTES_OFFSET),
    sectorsPerTrack: u32(bytes, ANEX_SECTORS_OFFSET),
    heads: u32(bytes, ANEX_HEADS_OFFSET),
    cylinders: u32(bytes, ANEX_CYLINDERS_OFFSET),
  };
  if (
    header.headerBytes < ANEX_HEADER_BYTES ||
    !VALID_SECTOR_BYTES.has(header.sectorBytes) ||
    header.sectorsPerTrack === 0 ||
    header.heads === 0 ||
    header.cylinders === 0 ||
    fileSize !== header.headerBytes + header.dataBytes ||
    header.dataBytes !==
      header.sectorBytes *
        header.sectorsPerTrack *
        header.heads *
        header.cylinders
  )
    return undefined;
  return header;
};

/** FDI names its media with a floppy PDA; anything else is an HDI drive. */
const anexContainer = (header: AnexHeader): "fdi" | "hdi" =>
  PDA_LABELS.has(header.type) &&
  header.heads <= FLOPPY_MAX_HEADS &&
  header.cylinders <= FLOPPY_MAX_CYLINDERS
    ? "fdi"
    : "hdi";

interface NhdHeader {
  readonly headerBytes: number;
  readonly cylinders: number;
  readonly heads: number;
  readonly sectorsPerTrack: number;
  readonly sectorBytes: number;
}

const readNhdHeader = (bytes: Uint8Array): NhdHeader | undefined => {
  if (!asciiAt(bytes, 0, NHD_MAGIC) || bytes.length < NHD_MIN_HEADER_BYTES)
    return undefined;
  if (bytes[NHD_MAGIC.length] !== 0) return undefined;
  const header = {
    headerBytes: u32(bytes, T98_HEADER_SIZE_OFFSET),
    cylinders: u32(bytes, NHD_CYLINDERS_OFFSET),
    heads: u16(bytes, NHD_HEADS_OFFSET),
    sectorsPerTrack: u16(bytes, NHD_SECTORS_OFFSET),
    sectorBytes: u16(bytes, NHD_SECTOR_BYTES_OFFSET),
  };
  if (
    header.headerBytes < NHD_MIN_HEADER_BYTES ||
    !VALID_SECTOR_BYTES.has(header.sectorBytes) ||
    header.cylinders === 0 ||
    header.heads === 0 ||
    header.sectorsPerTrack === 0
  )
    return undefined;
  return header;
};

const hasDimSignature = (bytes: Uint8Array): boolean =>
  asciiAt(bytes, DIM_SIGNATURE_OFFSET, DIM_SIGNATURE) &&
  bytes.length > DIM_DATA_OFFSET - 1 &&
  DIM_TYPES.has(bytes[DIM_TYPE_OFFSET]!);

const linearDisk = (
  container: JapanesePcDiskContainer,
  media: JapanesePcDiskMedia,
  fileBytes: number,
  layout: JapanesePcLinearLayout,
  facts: {
    readonly name?: Uint8Array | null;
    readonly mediaCode?: number | null;
    readonly mediaLabel?: string | null;
    readonly limitations?: readonly string[];
  } = {},
): JapanesePcDiskFile => ({
  container,
  disks: [
    {
      container,
      media,
      fileOffset: 0,
      fileBytes,
      headerBytes: layout.dataOffset,
      name: facts.name ?? null,
      writeProtected: null,
      mediaCode: facts.mediaCode ?? null,
      mediaLabel: facts.mediaLabel ?? null,
      layout,
      limitations: [...(facts.limitations ?? [])],
    },
  ],
  limitations: [],
});

const parseNhd = (
  bytes: Uint8Array,
): Result<JapanesePcDiskFile, RegionDecodeFailure> => {
  const header = readNhdHeader(bytes);
  if (header === undefined)
    return err(malformed("NHD header geometry is not valid"));
  if (header.headerBytes > bytes.length)
    return err(truncated("NHD header", bytes.length, header.headerBytes));
  const declared =
    header.cylinders *
    header.heads *
    header.sectorsPerTrack *
    header.sectorBytes;
  const available = bytes.length - header.headerBytes;
  const limitations: string[] = [];
  if (declared > available)
    limitations.push(
      `NHD geometry declares ${String(declared)} data bytes; the file holds ${String(available)}`,
    );
  else if (declared < available)
    limitations.push(
      `${String(available - declared)} bytes after the declared NHD geometry are not described`,
    );
  const comment = nulTerminated(bytes.subarray(0x10, T98_HEADER_SIZE_OFFSET));
  return ok(
    linearDisk(
      "nhd",
      "hard-disk",
      bytes.length,
      {
        kind: "linear",
        dataOffset: header.headerBytes,
        dataBytes: Math.min(declared, available),
        sectorBytes: header.sectorBytes,
        sectorsPerTrack: header.sectorsPerTrack,
        heads: header.heads,
        cylinders: header.cylinders,
      },
      { name: comment.length === 0 ? null : comment, limitations },
    ),
  );
};

const parseAnex = (
  bytes: Uint8Array,
): Result<JapanesePcDiskFile, RegionDecodeFailure> => {
  const header = readAnexHeader(bytes, bytes.length);
  if (header === undefined)
    return err(
      malformed("FDI/HDI header sizes and geometry do not match the file"),
    );
  const container = anexContainer(header);
  return ok(
    linearDisk(
      container,
      container === "fdi" ? "floppy" : "hard-disk",
      bytes.length,
      {
        kind: "linear",
        dataOffset: header.headerBytes,
        dataBytes: header.dataBytes,
        sectorBytes: header.sectorBytes,
        sectorsPerTrack: header.sectorsPerTrack,
        heads: header.heads,
        cylinders: header.cylinders,
      },
      {
        mediaCode: header.type <= 0xff ? header.type : null,
        mediaLabel: PDA_LABELS.get(header.type) ?? null,
      },
    ),
  );
};

const parseDim = (
  bytes: Uint8Array,
): Result<JapanesePcDiskFile, RegionDecodeFailure> => {
  if (!hasDimSignature(bytes))
    return err(malformed("DIM signature or media type is not valid"));
  const type = bytes[DIM_TYPE_OFFSET]!;
  const geometry = DIM_TYPES.get(type)!;
  const trackBytes = geometry.sectorsPerTrack * geometry.sectorBytes;
  const dataBytes = bytes.length - DIM_DATA_OFFSET;
  const storedTracks = Math.floor(dataBytes / trackBytes);
  const limitations: string[] = [];
  if (dataBytes % trackBytes !== 0)
    limitations.push(
      `${String(dataBytes % trackBytes)} bytes after the last whole DIM track are not described`,
    );
  let flagged = 0;
  for (let index = 0; index < DIM_TRACK_FLAGS; index++)
    if (bytes[DIM_TRACK_FLAGS_OFFSET + index] !== 0) flagged += 1;
  if (flagged !== storedTracks)
    limitations.push(
      `DIM marks ${String(flagged)} tracks as present; the file holds ${String(storedTracks)} whole tracks`,
    );
  if (storedTracks % 2 !== 0)
    limitations.push(
      "DIM holds an odd number of tracks; the last cylinder has one side",
    );
  if (type === 1)
    limitations.push(
      "DIM type 1 (2HS) numbers sectors from 10 except cylinder 0 head 0 sector 0; linear offsets follow stored order",
    );
  return ok(
    linearDisk(
      "dim",
      "floppy",
      bytes.length,
      {
        kind: "linear",
        dataOffset: DIM_DATA_OFFSET,
        dataBytes: storedTracks * trackBytes,
        sectorBytes: geometry.sectorBytes,
        sectorsPerTrack: geometry.sectorsPerTrack,
        heads: 2,
        cylinders: Math.ceil(storedTracks / 2),
      },
      { mediaCode: type, mediaLabel: geometry.label, limitations },
    ),
  );
};

/** A raw 1232 KB 2HD dump; any other headerless size is refused. */
export const parseJapanesePcRawDisk = (
  bytes: Uint8Array,
): Result<JapanesePcDiskFile, RegionDecodeFailure> =>
  bytes.length === JAPANESE_PC_RAW_2HD_BYTES
    ? ok(
        linearDisk(
          "raw",
          "floppy",
          bytes.length,
          {
            kind: "linear",
            dataOffset: 0,
            dataBytes: bytes.length,
            sectorBytes: RAW_2HD_SECTOR_BYTES,
            sectorsPerTrack: RAW_2HD_SECTORS_PER_TRACK,
            heads: RAW_2HD_HEADS,
            cylinders: RAW_2HD_CYLINDERS,
          },
          { mediaLabel: "2HD 1232KB" },
        ),
      )
    : err({
        kind: "unsupported",
        message: `a raw image without a container header must be a ${String(JAPANESE_PC_RAW_2HD_BYTES)}-byte 2HD dump`,
      });

/* ------------------------------------------------------------------ */
/* Recognition and dispatch                                            */
/* ------------------------------------------------------------------ */

/**
 * The container these leading bytes declare, or `undefined`. `prefix` may
 * be shorter than the file; every check stays inside it. Raw dumps are not
 * claimed here; the caller decides them from the boot sector.
 */
export const detectJapanesePcDiskContainer = (
  prefix: Uint8Array,
  fileSize: number,
): Exclude<JapanesePcDiskContainer, "raw"> | undefined => {
  const nfd = nfdRevision(prefix);
  if (nfd !== undefined) {
    if (prefix.length < NFD_MAP_OFFSET) return undefined;
    const headerBytes = u32(prefix, T98_HEADER_SIZE_OFFSET);
    const minimum =
      nfd === "nfd-r0" ? NFD_R0_MIN_HEADER_BYTES : NFD_R1_MIN_HEADER_BYTES;
    return headerBytes >= minimum && headerBytes <= fileSize ? nfd : undefined;
  }
  const nhd = readNhdHeader(prefix);
  if (nhd !== undefined) return nhd.headerBytes <= fileSize ? "nhd" : undefined;
  const anex = readAnexHeader(prefix, fileSize);
  if (anex !== undefined) return anexContainer(anex);
  if (hasDimSignature(prefix) && fileSize >= DIM_DATA_OFFSET) return "dim";
  const d88 = readD88Header(prefix, 0, fileSize);
  if (
    d88 !== undefined &&
    d88.trackOffsets.some((value) => value !== 0) &&
    plausibleD88FirstSector(prefix, 0, d88) &&
    (d88.diskBytes === fileSize ||
      fileSize - d88.diskBytes >= D88_SHORT_HEADER_BYTES)
  )
    return "d88";
  return undefined;
};

/**
 * Parse the container that the whole file declares. Raw dumps go through
 * {@link parseJapanesePcRawDisk}, because the boot sector decides them.
 */
export const parseJapanesePcDiskContainer = (
  bytes: Uint8Array,
  container: Exclude<JapanesePcDiskContainer, "raw">,
): Result<JapanesePcDiskFile, RegionDecodeFailure> => {
  switch (container) {
    case "d88":
      return parseD88File(bytes);
    case "nfd-r0":
    case "nfd-r1":
      return parseNfd(bytes, container);
    case "nhd":
      return parseNhd(bytes);
    case "fdi":
    case "hdi":
      return parseAnex(bytes);
    case "dim":
      return parseDim(bytes);
  }
};
