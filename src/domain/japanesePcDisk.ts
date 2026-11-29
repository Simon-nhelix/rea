import { byteToHex } from "../kernel/byteToHex.js";
import { readUint16At } from "./binaryContainer.js";
import type {
  RegionDecodeFailure,
  RegionDecoder,
} from "./firmware/regionDecoder.js";
import type {
  JapanesePcDiskEntryMetadata,
  JapanesePcDiskMetadata,
} from "./formatMetadata/packageAndGameMetadata.js";
import {
  detectJapanesePcDiskContainer,
  JAPANESE_PC_RAW_2HD_BYTES,
  parseJapanesePcDiskContainer,
  parseJapanesePcRawDisk,
  type JapanesePcDiskImage,
  type JapanesePcSector,
  type JapanesePcTrack,
} from "./japanesePcDiskContainers.js";
import {
  japanesePcPathComponent,
  japanesePcText,
  readJapanesePcBootSector,
  readJapanesePcFatVolume,
  type JapanesePcBootSector,
  type JapanesePcFatVolume,
} from "./japanesePcDiskFat.js";
import { err, ok, type Result } from "./result.js";

/**
 * The reader keeps the whole image in memory. 2 GiB holds one FAT16 volume
 * at its 32 KiB-cluster limit; a larger hard-disk image is refused before
 * allocation.
 */
export const JAPANESE_PC_DISK_MAX_IMAGE_BYTES = 0x8000_0000;

/**
 * Whether these leading bytes start a Japanese PC disk image: a container
 * header (D88, NFD, NHD, FDI, HDI or DIM), or a raw 1232 KB 2HD dump whose
 * boot sector declares a FAT volume or starts with an x86 or 68000 branch.
 * Other raw sizes are common to every PC, so they are not claimed.
 */
export const recognizesJapanesePcDisk = (
  prefix: Uint8Array,
  fileSize: number,
): boolean => {
  if (detectJapanesePcDiskContainer(prefix, fileSize) !== undefined)
    return true;
  if (fileSize !== JAPANESE_PC_RAW_2HD_BYTES) return false;
  const boot = readJapanesePcBootSector(prefix);
  return (
    boot.parameters !== null ||
    boot.kind === "x86-jump" ||
    boot.kind === "m68k-branch"
  );
};

/** One extractable range of a Japanese PC disk image file. */
export interface JapanesePcDiskRegion {
  readonly path: string;
  /** Offset in the image file; null when the bytes were joined from several ranges. */
  readonly fileOffset: number | null;
  readonly metadata: JapanesePcDiskEntryMetadata;
  readonly bytes: Uint8Array;
}

/** A decoded disk image file and the files found in its FAT volumes. */
export interface JapanesePcDisk {
  readonly metadata: JapanesePcDiskMetadata;
  readonly regions: readonly JapanesePcDiskRegion[];
  readonly limitations: readonly string[];
  /** True when nothing was skipped, clamped or left undecoded. */
  readonly complete: boolean;
}

type DiskMetadata = JapanesePcDiskMetadata["disks"][number];
type TextMetadata = NonNullable<DiskMetadata["name"]>;
type BootMetadata = NonNullable<DiskMetadata["boot"]>;
type FileSystemMetadata = NonNullable<DiskMetadata["file_system"]>;
type PartitionMetadata = DiskMetadata["partitions"][number];
type ImageKind = DiskMetadata["image"];

const PC98_PARTITION_ENTRIES = 16;
const PC98_PARTITION_ENTRY_BYTES = 32;
const PC98_PARTITION_NAME_OFFSET = 16;
const PC98_PARTITION_NAME_BYTES = 16;
const IPL_MIN_BYTES = 512;
const IPL_SIGNATURE_OFFSET = 0x1fe;
const X68000_SCSI_SIGNATURE = Uint8Array.from(
  Array.from("X68SCSI1", (character) => character.charCodeAt(0)),
);

const textMetadata = (bytes: Uint8Array): TextMetadata => ({
  text: japanesePcText(bytes),
  raw_hex: Array.from(bytes, byteToHex).join(""),
});

/** Partition names keep their stored bytes; the text drops the padding. */
const paddedTextMetadata = (bytes: Uint8Array): TextMetadata => {
  let end = bytes.length;
  while (end > 0 && (bytes[end - 1] === 0x20 || bytes[end - 1] === 0)) end--;
  return {
    text: japanesePcText(bytes.subarray(0, end)),
    raw_hex: Array.from(bytes, byteToHex).join(""),
  };
};

const bootMetadata = (boot: JapanesePcBootSector): BootMetadata => ({
  kind: boot.kind,
  oem_name: boot.oemName === null ? null : textMetadata(boot.oemName),
});

const fileSystemMetadata = (
  volume: JapanesePcFatVolume,
): FileSystemMetadata => {
  const parameters = volume.parameters;
  return {
    dialect: parameters.dialect,
    fat_width: volume.width,
    sector_bytes: parameters.sectorBytes,
    sectors_per_cluster: parameters.sectorsPerCluster,
    reserved_sectors: parameters.reservedSectors,
    fat_count: parameters.fatCount,
    root_entries: parameters.rootEntries,
    total_sectors: parameters.totalSectors,
    media_descriptor: parameters.mediaDescriptor,
    sectors_per_fat: parameters.sectorsPerFat,
    cluster_count: volume.clusterCount,
    volume_label:
      volume.volumeLabel === null ? null : textMetadata(volume.volumeLabel),
    directory_count: volume.directories,
    file_count: volume.files.length,
  };
};

/* ------------------------------------------------------------------ */
/* Linear image                                                        */
/* ------------------------------------------------------------------ */

/** The disk in logical sector order, with a way back to file offsets. */
interface LinearImage {
  readonly kind: Exclude<ImageKind, "unavailable">;
  readonly bytes: Uint8Array;
  /** File offset of image byte 0 for a contiguous image. */
  readonly fileBase: number;
  /** File offset of each logical sector for an assembled image. */
  readonly sectorOffsets: readonly number[];
  readonly sectorBytes: number;
  readonly sectorsPerTrack: number | null;
  readonly heads: number | null;
  readonly cylinders: number | null;
}

/** The file offset of an image range, or null when the range is split in the file. */
const fileOffsetOf = (
  image: LinearImage,
  imageOffset: number,
  length: number,
): number | null => {
  if (image.kind === "contiguous") return image.fileBase + imageOffset;
  const size = image.sectorBytes;
  const first = Math.floor(imageOffset / size);
  const last = Math.floor((imageOffset + Math.max(length, 1) - 1) / size);
  const start = image.sectorOffsets[first];
  if (start === undefined) return null;
  for (let index = first; index < last; index++) {
    const next = image.sectorOffsets[index + 1];
    if (next !== image.sectorOffsets[index]! + size) return null;
  }
  return start + (imageOffset % size);
};

const sortedByRecord = (track: JapanesePcTrack): JapanesePcSector[] =>
  [...track.sectors].sort((left, right) => left.record - right.record);

/**
 * Join per-track sectors when every track holds the same consecutive record
 * numbers at one sector size. The result is a reason when they do not.
 */
const linearizeSectors = (
  file: Uint8Array,
  tracks: readonly JapanesePcTrack[],
): Result<LinearImage, string> => {
  const firstTrack = tracks[0];
  if (firstTrack === undefined) return err("the image stores no tracks");
  const sectorBytes = firstTrack.sectors[0]?.length;
  const perTrack = firstTrack.sectors.length;
  const baseRecord = sortedByRecord(firstTrack)[0]?.record;
  if (
    sectorBytes === undefined ||
    baseRecord === undefined ||
    sectorBytes === 0
  )
    return err("track 0 stores no sectors");
  const ordered: JapanesePcSector[] = [];
  let heads = 0;
  let cylinders = 0;
  for (const [index, track] of tracks.entries()) {
    if (track.slot !== index)
      return err(`track slot ${String(index)} is missing`);
    if (track.sectors.length !== perTrack)
      return err(
        `track slot ${String(index)} stores ${String(track.sectors.length)} sectors where track 0 stores ${String(perTrack)}`,
      );
    for (const [position, sector] of sortedByRecord(track).entries()) {
      if (sector.length !== sectorBytes)
        return err(
          `track slot ${String(index)} mixes ${String(sector.length)}-byte and ${String(sectorBytes)}-byte sectors`,
        );
      if (sector.record !== baseRecord + position)
        return err(
          `track slot ${String(index)} does not number its sectors ${String(baseRecord)} to ${String(baseRecord + perTrack - 1)}`,
        );
      ordered.push(sector);
    }
    heads = Math.max(heads, track.head + 1);
    cylinders = Math.max(cylinders, track.cylinder + 1);
  }
  const contiguous = ordered.every(
    (sector, index) =>
      index === 0 ||
      sector.fileOffset === ordered[index - 1]!.fileOffset + sectorBytes,
  );
  const fileBase = ordered[0]!.fileOffset;
  const geometry = {
    sectorBytes,
    sectorsPerTrack: perTrack,
    heads,
    cylinders,
    sectorOffsets: ordered.map((sector) => sector.fileOffset),
  };
  if (contiguous)
    return ok({
      kind: "contiguous",
      bytes: file.subarray(fileBase, fileBase + ordered.length * sectorBytes),
      fileBase,
      ...geometry,
    });
  const bytes = new Uint8Array(ordered.length * sectorBytes);
  ordered.forEach((sector, index) => {
    bytes.set(
      file.subarray(sector.fileOffset, sector.fileOffset + sectorBytes),
      index * sectorBytes,
    );
  });
  return ok({ kind: "assembled", bytes, fileBase, ...geometry });
};

/* ------------------------------------------------------------------ */
/* Regions                                                             */
/* ------------------------------------------------------------------ */

/** Collects regions under one disk prefix and keeps their paths unique. */
class RegionSink {
  readonly regions: JapanesePcDiskRegion[] = [];
  readonly #used = new Set<string>();
  readonly #limitations: string[];

  constructor(limitations: string[]) {
    this.#limitations = limitations;
  }

  add(
    path: string,
    fileOffset: number | null,
    metadata: JapanesePcDiskEntryMetadata,
    bytes: Uint8Array,
  ): void {
    let unique = path;
    for (let copy = 2; this.#used.has(unique); copy++)
      unique = `${path}~${String(copy)}`;
    if (unique !== path)
      this.#limitations.push(
        `${path} repeats; the later entry is extracted as ${unique}`,
      );
    this.#used.add(unique);
    this.regions.push({ path: unique, fileOffset, metadata, bytes });
  }
}

interface VolumeResult {
  readonly boot: JapanesePcBootSector;
  readonly fat: JapanesePcFatVolume | null;
}

/** Read the boot sector and, when it declares one, the FAT volume. */
const readVolume = (
  volume: Uint8Array,
  context: string,
  limitations: string[],
): VolumeResult => {
  const boot = readJapanesePcBootSector(volume);
  if (boot.parameters === null) return { boot, fat: null };
  const fat = readJapanesePcFatVolume(volume, boot.parameters);
  if (!fat.ok) {
    limitations.push(`${context}: ${fat.error}`);
    return { boot, fat: null };
  }
  for (const limitation of fat.value.limitations)
    limitations.push(`${context}: ${limitation}`);
  return { boot, fat: fat.value };
};

interface DiskScope {
  readonly disk: number;
  readonly prefix: string;
  readonly image: LinearImage;
  readonly sink: RegionSink;
}

const entryMetadata = (
  scope: DiskScope,
  role: JapanesePcDiskEntryMetadata["role"],
  partition: number | null,
  imageOffset: number | null,
  file: JapanesePcDiskEntryMetadata["file"],
): JapanesePcDiskEntryMetadata => ({
  kind: "japanese-pc-disk-entry",
  role,
  disk: scope.disk,
  partition,
  image_offset: imageOffset,
  track: null,
  file,
});

/** Add one region per FAT file, under `directory`. */
const addFiles = (
  scope: DiskScope,
  volume: JapanesePcFatVolume,
  volumeBase: number,
  partition: number | null,
  directory: string,
): void => {
  for (const file of volume.files) {
    const imageOffset =
      file.volumeOffset === null ? null : volumeBase + file.volumeOffset;
    const fileOffset =
      imageOffset === null
        ? null
        : fileOffsetOf(scope.image, imageOffset, file.bytes.length);
    const path = file.path.map(japanesePcPathComponent).join("/");
    scope.sink.add(
      `${scope.prefix}${directory}${path}`,
      fileOffset,
      entryMetadata(scope, "file", partition, imageOffset, {
        path: file.path.map(textMetadata),
        attributes: file.attributes,
        dos_time: file.time,
        dos_date: file.date,
        first_cluster: file.firstCluster,
        declared_size: file.size,
        fragments: file.fragments,
        complete: file.complete,
      }),
      file.bytes,
    );
  }
};

interface PartitionTable {
  readonly partitions: readonly PartitionMetadata[];
  /** True when the table holds at least one entry. */
  readonly found: boolean;
}

/**
 * Read the PC-98 partition table that follows the IPL sector. Each entry
 * names its start and end as cylinder, head and sector numbers.
 */
const readPc98Partitions = (
  scope: DiskScope,
  limitations: string[],
): PartitionTable => {
  const { image } = scope;
  const bytes = image.bytes;
  const tableOffset = Math.max(image.sectorBytes, IPL_MIN_BYTES);
  const tableBytes = PC98_PARTITION_ENTRIES * PC98_PARTITION_ENTRY_BYTES;
  if (
    bytes.length < tableOffset + tableBytes ||
    bytes[IPL_SIGNATURE_OFFSET] !== 0x55 ||
    bytes[IPL_SIGNATURE_OFFSET + 1] !== 0xaa
  )
    return { partitions: [], found: false };
  const entries: { readonly index: number; readonly entry: Uint8Array }[] = [];
  for (let index = 0; index < PC98_PARTITION_ENTRIES; index++) {
    const start = tableOffset + index * PC98_PARTITION_ENTRY_BYTES;
    const entry = bytes.subarray(start, start + PC98_PARTITION_ENTRY_BYTES);
    if (entry[0] !== 0 || entry[1] !== 0) entries.push({ index, entry });
  }
  if (entries.length === 0) return { partitions: [], found: false };
  const { heads, sectorsPerTrack } = image;
  if (heads === null || sectorsPerTrack === null) {
    limitations.push(
      "the PC-98 partition table needs the disk geometry, which this container does not store; partitions are not decoded",
    );
    return { partitions: [], found: true };
  }
  const partitions: PartitionMetadata[] = [];
  for (const { index, entry } of entries) {
    const context = `partition ${String(index)}`;
    const startSector =
      (readUint16At(entry, 10, true) * heads + entry[9]!) * sectorsPerTrack +
      entry[8]!;
    const endSector =
      (readUint16At(entry, 14, true) + 1) * heads * sectorsPerTrack;
    if (endSector <= startSector) {
      limitations.push(`${context}: its end does not follow its start`);
      continue;
    }
    const imageOffset = startSector * image.sectorBytes;
    const declared = (endSector - startSector) * image.sectorBytes;
    const present = Math.max(0, Math.min(declared, bytes.length - imageOffset));
    if (present < declared)
      limitations.push(
        `${context}: ${String(present)} of ${String(declared)} declared bytes are present in the image`,
      );
    const volume = bytes.subarray(imageOffset, imageOffset + present);
    const { boot, fat } =
      present === 0
        ? { boot: readJapanesePcBootSector(volume), fat: null }
        : readVolume(volume, context, limitations);
    if (present > 0) {
      const directory = `partitions/${String(index)}/`;
      scope.sink.add(
        `${scope.prefix}${directory}partition.img`,
        fileOffsetOf(image, imageOffset, present),
        entryMetadata(scope, "partition-image", index, imageOffset, null),
        volume,
      );
      if (fat !== null)
        addFiles(scope, fat, imageOffset, index, `${directory}files/`);
    }
    partitions.push({
      index,
      boot_id: entry[0]!,
      system_id: entry[1]!,
      name: paddedTextMetadata(
        entry.subarray(
          PC98_PARTITION_NAME_OFFSET,
          PC98_PARTITION_NAME_OFFSET + PC98_PARTITION_NAME_BYTES,
        ),
      ),
      start_sector: startSector,
      end_sector: endSector,
      image_offset: imageOffset,
      image_bytes: present,
      boot: bootMetadata(boot),
      file_system: fat === null ? null : fileSystemMetadata(fat),
    });
  }
  return { partitions, found: true };
};

const startsWith = (bytes: Uint8Array, signature: Uint8Array): boolean =>
  bytes.length >= signature.length &&
  signature.every((byte, index) => bytes[index] === byte);

interface DecodedDisk {
  readonly metadata: DiskMetadata;
  readonly regions: readonly JapanesePcDiskRegion[];
}

interface DecodedLinearDisk {
  readonly boot: BootMetadata;
  readonly fileSystem: FileSystemMetadata | null;
  readonly partitions: PartitionMetadata[];
  readonly regions: readonly JapanesePcDiskRegion[];
}

/** Decode a disk whose sectors form one linear image. */
const decodeLinearDisk = (
  disk: JapanesePcDiskImage,
  index: number,
  prefix: string,
  image: LinearImage,
  limitations: string[],
): DecodedLinearDisk => {
  const sink = new RegionSink(limitations);
  const scope: DiskScope = { disk: index, prefix, image, sink };
  sink.add(
    `${prefix}disk.img`,
    fileOffsetOf(image, 0, image.bytes.length),
    entryMetadata(scope, "disk-image", null, 0, null),
    image.bytes,
  );
  const bootBytes = Math.min(
    image.bytes.length,
    disk.media === "hard-disk"
      ? Math.max(image.sectorBytes, IPL_MIN_BYTES)
      : image.sectorBytes,
  );
  sink.add(
    `${prefix}boot/ipl.bin`,
    fileOffsetOf(image, 0, bootBytes),
    entryMetadata(scope, "boot-sector", null, 0, null),
    image.bytes.subarray(0, bootBytes),
  );
  if (disk.media === "hard-disk") {
    const table = readPc98Partitions(scope, limitations);
    if (table.partitions.length > 0)
      return {
        boot: bootMetadata(readJapanesePcBootSector(image.bytes)),
        fileSystem: null,
        partitions: [...table.partitions],
        regions: sink.regions,
      };
    if (startsWith(image.bytes, X68000_SCSI_SIGNATURE))
      limitations.push("X68000 SCSI partition tables are not decoded");
  }
  const { boot, fat } = readVolume(image.bytes, "file system", limitations);
  if (fat !== null) addFiles(scope, fat, 0, null, "files/");
  else if (boot.parameters === null && disk.media === "floppy")
    limitations.push(
      `the boot sector (${boot.kind}) declares no FAT file system this reader decodes; the disk image and boot sector are still extracted`,
    );
  return {
    boot: bootMetadata(boot),
    fileSystem: fat === null ? null : fileSystemMetadata(fat),
    partitions: [],
    regions: sink.regions,
  };
};

/** Extract each stored track when the sectors do not form a linear image. */
const decodeTracks = (
  file: Uint8Array,
  index: number,
  prefix: string,
  tracks: readonly JapanesePcTrack[],
  limitations: string[],
): readonly JapanesePcDiskRegion[] => {
  const sink = new RegionSink(limitations);
  const trackMetadata = (
    role: JapanesePcDiskEntryMetadata["role"],
    track: JapanesePcDiskEntryMetadata["track"],
  ): JapanesePcDiskEntryMetadata => ({
    kind: "japanese-pc-disk-entry",
    role,
    disk: index,
    partition: null,
    image_offset: null,
    track,
    file: null,
  });
  const first =
    tracks[0] === undefined ? undefined : sortedByRecord(tracks[0])[0];
  if (first !== undefined)
    sink.add(
      `${prefix}boot/ipl.bin`,
      first.fileOffset,
      trackMetadata("boot-sector", null),
      file.subarray(first.fileOffset, first.fileOffset + first.length),
    );
  for (const track of tracks) {
    if (track.sectors.length === 0) continue;
    const start = track.sectors[0]!.fileOffset;
    let end = start;
    let contiguous = true;
    for (const sector of track.sectors) {
      if (sector.fileOffset !== end) contiguous = false;
      end = sector.fileOffset + sector.length;
    }
    let bytes: Uint8Array;
    if (contiguous) bytes = file.subarray(start, end);
    else {
      const total = track.sectors.reduce(
        (sum, sector) => sum + sector.length,
        0,
      );
      bytes = new Uint8Array(total);
      let position = 0;
      for (const sector of track.sectors) {
        bytes.set(
          file.subarray(sector.fileOffset, sector.fileOffset + sector.length),
          position,
        );
        position += sector.length;
      }
    }
    sink.add(
      `${prefix}tracks/c${String(track.cylinder).padStart(2, "0")}h${String(track.head)}.bin`,
      contiguous ? start : null,
      trackMetadata("track", {
        cylinder: track.cylinder,
        head: track.head,
        sectors: track.sectors.length,
      }),
      bytes,
    );
  }
  return sink.regions;
};

const decodeDisk = (
  file: Uint8Array,
  disk: JapanesePcDiskImage,
  index: number,
  prefix: string,
  limitations: string[],
): DecodedDisk => {
  const layout = disk.layout;
  let image: LinearImage | undefined;
  let storedTracks: number | null = null;
  let storedSectors: number | null = null;
  if (layout.kind === "linear") {
    if (layout.dataBytes > 0) {
      const fileBase = disk.fileOffset + layout.dataOffset;
      image = {
        kind: "contiguous",
        bytes: file.subarray(fileBase, fileBase + layout.dataBytes),
        fileBase,
        sectorOffsets: [],
        sectorBytes: layout.sectorBytes,
        sectorsPerTrack: layout.sectorsPerTrack,
        heads: layout.heads,
        cylinders: layout.cylinders,
      };
    } else limitations.push("the image stores no sector data");
  } else {
    storedTracks = layout.tracks.length;
    storedSectors = layout.tracks.reduce(
      (sum, track) => sum + track.sectors.length,
      0,
    );
    const marked = layout.tracks.reduce(
      (sum, track) =>
        sum +
        track.sectors.filter(
          (sector) =>
            sector.deleted || (sector.status !== null && sector.status !== 0),
        ).length,
      0,
    );
    if (marked > 0)
      limitations.push(
        `${String(marked)} sectors carry a deleted-data mark or a nonzero stored status; their bytes are kept as stored`,
      );
    const linear = linearizeSectors(file, layout.tracks);
    if (linear.ok) image = linear.value;
    else
      limitations.push(
        `no linear disk image: ${linear.error}; each stored track is extracted instead`,
      );
  }
  const common = {
    index,
    media: disk.media,
    file_offset: disk.fileOffset,
    file_bytes: disk.fileBytes,
    header_bytes: disk.headerBytes,
    name: disk.name === null ? null : textMetadata(disk.name),
    write_protected: disk.writeProtected,
    media_code: disk.mediaCode,
    media_label: disk.mediaLabel,
    stored_tracks: storedTracks,
    stored_sectors: storedSectors,
  };
  if (image === undefined) {
    const regions =
      layout.kind === "sectors"
        ? decodeTracks(file, index, prefix, layout.tracks, limitations)
        : [];
    return {
      metadata: {
        ...common,
        image: "unavailable",
        image_bytes: null,
        sector_bytes: layout.kind === "linear" ? layout.sectorBytes : null,
        sectors_per_track:
          layout.kind === "linear" ? layout.sectorsPerTrack : null,
        heads: layout.kind === "linear" ? layout.heads : null,
        cylinders: layout.kind === "linear" ? layout.cylinders : null,
        boot: null,
        file_system: null,
        partitions: [],
      },
      regions,
    };
  }
  const decoded = decodeLinearDisk(disk, index, prefix, image, limitations);
  return {
    metadata: {
      ...common,
      image: image.kind,
      image_bytes: image.bytes.length,
      sector_bytes: image.sectorBytes,
      sectors_per_track: image.sectorsPerTrack,
      heads: image.heads,
      cylinders: image.cylinders,
      boot: decoded.boot,
      file_system: decoded.fileSystem,
      partitions: decoded.partitions,
    },
    regions: decoded.regions,
  };
};

/* ------------------------------------------------------------------ */
/* Entry points                                                        */
/* ------------------------------------------------------------------ */

/**
 * Decode a PC-98, PC-88, X68000 or FM Towns disk image file: its container,
 * the linear disk image, the boot sector, PC-98 hard disk partitions and the
 * files of each FAT volume.
 */
export const decodeJapanesePcDisk = (
  bytes: Uint8Array,
): Result<JapanesePcDisk, RegionDecodeFailure> => {
  const container = detectJapanesePcDiskContainer(bytes, bytes.length);
  const parsed =
    container === undefined
      ? parseJapanesePcRawDisk(bytes)
      : parseJapanesePcDiskContainer(bytes, container);
  if (!parsed.ok) return parsed;
  const file = parsed.value;
  const multiple = file.disks.length > 1;
  const limitations: string[] = [...file.limitations];
  const disks: DiskMetadata[] = [];
  const regions: JapanesePcDiskRegion[] = [];
  file.disks.forEach((disk, index) => {
    const diskLimitations: string[] = [...disk.limitations];
    const decoded = decodeDisk(
      bytes,
      disk,
      index,
      multiple ? `disk${String(index)}/` : "",
      diskLimitations,
    );
    disks.push(decoded.metadata);
    regions.push(...decoded.regions);
    for (const limitation of diskLimitations)
      limitations.push(
        multiple ? `disk ${String(index)}: ${limitation}` : limitation,
      );
  });
  const [firstDisk, ...otherDisks] = disks;
  if (firstDisk === undefined)
    return err({ kind: "malformed", message: "the image file holds no disk" });
  return ok({
    metadata: {
      kind: "japanese-pc-disk",
      container: file.container,
      disks: [firstDisk, ...otherDisks],
    },
    regions,
    limitations,
    complete: limitations.length === 0,
  });
};

const imageCeilingFailure = (fileBytes: number): RegionDecodeFailure => ({
  kind: "limit",
  boundary: "file-size",
  ceiling: "image-bytes",
  message: `disk image file is ${String(fileBytes)} bytes, above the ${String(JAPANESE_PC_DISK_MAX_IMAGE_BYTES)}-byte image ceiling`,
});

/**
 * Start a decoder that retains the admitted file and parses it on finish.
 * The ceiling is applied before the buffer is allocated.
 */
export const createJapanesePcDiskDecoder = (
  fileBytes: number,
): Result<RegionDecoder<JapanesePcDisk>, RegionDecodeFailure> =>
  fileBytes > JAPANESE_PC_DISK_MAX_IMAGE_BYTES
    ? err(imageCeilingFailure(fileBytes))
    : ok(new RetainingJapanesePcDiskDecoder(fileBytes));

class RetainingJapanesePcDiskDecoder implements RegionDecoder<JapanesePcDisk> {
  readonly #bytes: Uint8Array;
  #length = 0;

  constructor(fileBytes: number) {
    this.#bytes = new Uint8Array(fileBytes);
  }

  write(chunk: Uint8Array): Result<void, RegionDecodeFailure> {
    if (this.#length + chunk.length > this.#bytes.length)
      return err({
        kind: "limit",
        boundary: "file-size",
        message: "file grew beyond its admitted size while being read",
      });
    this.#bytes.set(chunk, this.#length);
    this.#length += chunk.length;
    return ok(undefined);
  }

  finish(): Result<JapanesePcDisk, RegionDecodeFailure> {
    return decodeJapanesePcDisk(this.#bytes.subarray(0, this.#length));
  }
}
