import { byteToHex } from "../kernel/byteToHex.js";
import { readUint16At, readUint32At } from "./binaryContainer.js";
import { err, ok, type Result } from "./result.js";

/**
 * Boot sectors and FAT file systems on Japanese personal computer disks.
 * PC-98 MS-DOS and FM Towns use the little-endian DOS boot parameter block
 * (BPB). X68000 Human68k stores its BPB big-endian after a 68000 branch,
 * keeps the FAT little-endian, and extends names with ten more bytes in
 * each directory entry. Some PC-98 1232 KB disks have no BPB at all; their
 * geometry is implied by the media byte in the FAT. This module is the
 * only place that interprets those structures.
 */

export const JAPANESE_PC_FAT_DIALECTS = [
  "dos",
  "human68k",
  "pc98-implied",
] as const;

export type JapanesePcFatDialect = (typeof JAPANESE_PC_FAT_DIALECTS)[number];

export const JAPANESE_PC_BOOT_KINDS = [
  "dos-bpb",
  "human68k-bpb",
  "pc98-implied-bpb",
  "x86-jump",
  "m68k-branch",
  "blank",
  "unknown",
] as const;

export type JapanesePcBootKind = (typeof JAPANESE_PC_BOOT_KINDS)[number];

export interface JapanesePcFatParameters {
  readonly dialect: JapanesePcFatDialect;
  readonly sectorBytes: number;
  readonly sectorsPerCluster: number;
  readonly reservedSectors: number;
  readonly fatCount: number;
  readonly rootEntries: number;
  readonly totalSectors: number;
  readonly mediaDescriptor: number;
  readonly sectorsPerFat: number;
}

export interface JapanesePcBootSector {
  readonly kind: JapanesePcBootKind;
  /** Bytes 3 to 10 of an x86 boot sector that carries a DOS BPB. */
  readonly oemName: Uint8Array | null;
  readonly parameters: JapanesePcFatParameters | null;
}

/** One regular file reached from the root directory. */
export interface JapanesePcFatFile {
  /** Stored name bytes for each directory level, ending with the file. */
  readonly path: readonly Uint8Array[];
  readonly attributes: number;
  readonly time: number;
  readonly date: number;
  readonly firstCluster: number;
  readonly size: number;
  /** Runs of consecutive clusters; 0 for an empty file. */
  readonly fragments: number;
  /** Volume offset of the bytes when they are one contiguous run. */
  readonly volumeOffset: number | null;
  readonly bytes: Uint8Array;
  /** False when the cluster chain ended before the declared size. */
  readonly complete: boolean;
}

export interface JapanesePcFatVolume {
  readonly width: 12 | 16;
  readonly parameters: JapanesePcFatParameters;
  readonly clusterCount: number;
  readonly volumeLabel: Uint8Array | null;
  readonly directories: number;
  readonly files: readonly JapanesePcFatFile[];
  readonly limitations: readonly string[];
}

const DIRECTORY_ENTRY_BYTES = 32;
const MAX_DIRECTORY_DEPTH = 64;
const FAT12_MAX_CLUSTERS = 4085;
const FAT16_MAX_CLUSTERS = 65525;
const ATTRIBUTE_VOLUME = 0x08;
const ATTRIBUTE_DIRECTORY = 0x10;
const ATTRIBUTE_LONG_NAME = 0x0f;
const DELETED_ENTRY = 0xe5;
/** A stored first byte of 0x05 stands for a name that starts with 0xE5. */
const ESCAPED_DELETED_LEAD = 0x05;
const DOT = 0x2e;
const SPACE = 0x20;

/** PC-98 1232 KB 2HD geometry that MS-DOS assumes without a BPB. */
const PC98_IMPLIED_2HD: Omit<
  JapanesePcFatParameters,
  "dialect" | "totalSectors"
> = {
  sectorBytes: 1024,
  sectorsPerCluster: 1,
  reservedSectors: 1,
  fatCount: 2,
  rootEntries: 192,
  mediaDescriptor: 0xfe,
  sectorsPerFat: 2,
};
const PC98_IMPLIED_2HD_SECTORS = 1232;

const strictShiftJis = new TextDecoder("shift-jis", { fatal: true });
const lenientShiftJis = new TextDecoder("shift-jis");

/**
 * Display text for stored Shift_JIS bytes. Invalid sequences become U+FFFD;
 * callers keep the stored bytes beside the text.
 */
export const japanesePcText = (bytes: Uint8Array): string =>
  lenientShiftJis.decode(bytes);

const escapeByte = (byte: number): string => `%${byteToHex(byte)}`;

/**
 * One path component for stored name bytes. Valid Shift_JIS is decoded;
 * otherwise printable ASCII is kept and other bytes become `%xx`. Path
 * separators, `%`, control characters and the `.`/`..` names are escaped,
 * so every component is a single safe name.
 */
export const japanesePcPathComponent = (raw: Uint8Array): string => {
  if (raw.length === 0) return "%20";
  let decoded: string | undefined;
  try {
    decoded = strictShiftJis.decode(raw);
  } catch {
    decoded = undefined;
  }
  let text = "";
  if (decoded === undefined) {
    for (const byte of raw)
      text +=
        byte > 0x20 &&
        byte < 0x7f &&
        byte !== 0x25 &&
        byte !== 0x2f &&
        byte !== 0x5c
          ? String.fromCharCode(byte)
          : escapeByte(byte);
  } else {
    for (const char of decoded) {
      const code = char.codePointAt(0)!;
      text +=
        code < 0x20 ||
        code === 0x7f ||
        char === "%" ||
        char === "/" ||
        char === "\\"
          ? escapeByte(code)
          : char;
    }
  }
  if (text === ".") return "%2e";
  if (text === "..") return "%2e%2e";
  return text;
};

const le16 = (bytes: Uint8Array, offset: number): number =>
  readUint16At(bytes, offset, true);
const be16 = (bytes: Uint8Array, offset: number): number =>
  readUint16At(bytes, offset, false);

const isPowerOfTwo = (value: number): boolean =>
  value > 0 && (value & (value - 1)) === 0;

/** Geometry that a FAT volume can have, with the FAT media byte in place. */
const plausibleParameters = (
  volume: Uint8Array,
  parameters: JapanesePcFatParameters,
  firstFatBytes: readonly (number | undefined)[],
): JapanesePcFatParameters | undefined => {
  const {
    sectorBytes,
    sectorsPerCluster,
    reservedSectors,
    fatCount,
    rootEntries,
    totalSectors,
    sectorsPerFat,
  } = parameters;
  if (
    !isPowerOfTwo(sectorBytes) ||
    sectorBytes < 128 ||
    sectorBytes > 4096 ||
    !isPowerOfTwo(sectorsPerCluster) ||
    sectorsPerCluster > 128 ||
    reservedSectors < 1 ||
    fatCount < 1 ||
    fatCount > 4 ||
    rootEntries === 0 ||
    totalSectors === 0 ||
    sectorsPerFat === 0
  )
    return undefined;
  const fatOffset = reservedSectors * sectorBytes;
  if (fatOffset + firstFatBytes.length > volume.length) return undefined;
  for (const [index, expected] of firstFatBytes.entries())
    if (expected !== undefined && volume[fatOffset + index] !== expected)
      return undefined;
  return parameters;
};

const dosParameters = (
  volume: Uint8Array,
): JapanesePcFatParameters | undefined => {
  if (volume.length < 0x24) return undefined;
  const total16 = le16(volume, 0x13);
  const mediaDescriptor = volume[0x15]!;
  return plausibleParameters(
    volume,
    {
      dialect: "dos",
      sectorBytes: le16(volume, 0x0b),
      sectorsPerCluster: volume[0x0d]!,
      reservedSectors: le16(volume, 0x0e),
      fatCount: volume[0x10]!,
      rootEntries: le16(volume, 0x11),
      totalSectors: total16 !== 0 ? total16 : readUint32At(volume, 0x20, true),
      mediaDescriptor,
      sectorsPerFat: le16(volume, 0x16),
    },
    [mediaDescriptor, 0xff],
  );
};

const human68kParameters = (
  volume: Uint8Array,
): JapanesePcFatParameters | undefined => {
  if (volume.length < 0x1e || volume[0] !== 0x60) return undefined;
  return plausibleParameters(
    volume,
    {
      dialect: "human68k",
      sectorBytes: be16(volume, 0x12),
      sectorsPerCluster: volume[0x14]!,
      reservedSectors: be16(volume, 0x16),
      fatCount: volume[0x15]!,
      rootEntries: be16(volume, 0x18),
      totalSectors: be16(volume, 0x1a),
      mediaDescriptor: volume[0x1c]!,
      sectorsPerFat: volume[0x1d]!,
    },
    [undefined, 0xff, 0xff],
  );
};

const pc98ImpliedParameters = (
  volume: Uint8Array,
): JapanesePcFatParameters | undefined =>
  volume.length >= PC98_IMPLIED_2HD.sectorBytes * 8
    ? plausibleParameters(
        volume,
        {
          ...PC98_IMPLIED_2HD,
          dialect: "pc98-implied",
          totalSectors: Math.min(
            PC98_IMPLIED_2HD_SECTORS,
            Math.floor(volume.length / PC98_IMPLIED_2HD.sectorBytes),
          ),
        },
        [PC98_IMPLIED_2HD.mediaDescriptor, 0xff, 0xff],
      )
    : undefined;

/** What the first sector of a volume declares. */
export const readJapanesePcBootSector = (
  volume: Uint8Array,
): JapanesePcBootSector => {
  const dos = dosParameters(volume);
  if (dos !== undefined)
    return {
      kind: "dos-bpb",
      oemName: volume.slice(3, 11),
      parameters: dos,
    };
  const human68k = human68kParameters(volume);
  if (human68k !== undefined)
    return { kind: "human68k-bpb", oemName: null, parameters: human68k };
  const implied = pc98ImpliedParameters(volume);
  if (implied !== undefined)
    return { kind: "pc98-implied-bpb", oemName: null, parameters: implied };
  const first = volume[0];
  const kind: JapanesePcBootKind =
    first === undefined
      ? "unknown"
      : first === 0xeb || first === 0xe9
        ? "x86-jump"
        : first === 0x60
          ? "m68k-branch"
          : volume.subarray(0, 256).every((byte) => byte === first)
            ? "blank"
            : "unknown";
  return { kind, oemName: null, parameters: null };
};

/** The stored name of one directory entry, as `NAME.EXT` bytes. */
const entryName = (
  entry: Uint8Array,
  dialect: JapanesePcFatDialect,
): Uint8Array => {
  const stem = Array.from(entry.subarray(0, 8));
  if (stem[0] === ESCAPED_DELETED_LEAD) stem[0] = DELETED_ENTRY;
  if (dialect === "human68k") {
    // Human68k continues names longer than eight bytes in bytes 12 to 21.
    for (const byte of entry.subarray(12, 22)) {
      if (byte === 0) break;
      stem.push(byte);
    }
  }
  while (stem.length > 0 && stem[stem.length - 1] === SPACE) stem.pop();
  const extension = Array.from(entry.subarray(8, 11));
  while (extension.length > 0 && extension[extension.length - 1] === SPACE)
    extension.pop();
  return Uint8Array.from(
    extension.length === 0 ? stem : [...stem, DOT, ...extension],
  );
};

const isDotEntry = (name: Uint8Array): boolean =>
  (name.length === 1 && name[0] === DOT) ||
  (name.length === 2 && name[0] === DOT && name[1] === DOT);

interface PendingDirectory {
  readonly path: readonly Uint8Array[];
  /** Null for the fixed root directory region. */
  readonly firstCluster: number | null;
  readonly depth: number;
}

/**
 * Walk the FAT volume that `parameters` describes. The result is an
 * unreadable reason when the geometry leaves no room for the root directory
 * or names a FAT width this reader does not decode.
 */
export const readJapanesePcFatVolume = (
  volume: Uint8Array,
  parameters: JapanesePcFatParameters,
): Result<JapanesePcFatVolume, string> => {
  const {
    sectorBytes,
    sectorsPerCluster,
    reservedSectors,
    fatCount,
    rootEntries,
    totalSectors,
    sectorsPerFat,
    dialect,
  } = parameters;
  const limitations: string[] = [];
  const fatOffset = reservedSectors * sectorBytes;
  const fatBytes = sectorsPerFat * sectorBytes;
  const rootOffset = fatOffset + fatCount * fatBytes;
  const rootBytes = rootEntries * DIRECTORY_ENTRY_BYTES;
  const rootSectors = Math.ceil(rootBytes / sectorBytes);
  const dataSector = reservedSectors + fatCount * sectorsPerFat + rootSectors;
  if (dataSector >= totalSectors)
    return err(
      `the boot parameter block places the data area at sector ${String(dataSector)}, beyond its ${String(totalSectors)} sectors`,
    );
  if (rootOffset + rootBytes > volume.length)
    return err(
      `the root directory ends at byte ${String(rootOffset + rootBytes)}, beyond the ${String(volume.length)}-byte volume`,
    );
  const clusterCount = Math.floor(
    (totalSectors - dataSector) / sectorsPerCluster,
  );
  if (clusterCount >= FAT16_MAX_CLUSTERS)
    return err(
      `${String(clusterCount)} clusters need FAT32, which this reader does not decode`,
    );
  const width: 12 | 16 = clusterCount < FAT12_MAX_CLUSTERS ? 12 : 16;
  if (totalSectors * sectorBytes > volume.length)
    limitations.push(
      `the boot parameter block declares ${String(totalSectors * sectorBytes)} bytes; the image holds ${String(volume.length)}, so later clusters are unreadable`,
    );
  const fat = volume.subarray(fatOffset, fatOffset + fatBytes);
  for (let copy = 1; copy < fatCount; copy++) {
    const start = fatOffset + copy * fatBytes;
    const other = volume.subarray(start, start + fatBytes);
    if (
      other.length !== fat.length ||
      other.some((byte, index) => byte !== fat[index])
    ) {
      limitations.push(
        `FAT copy ${String(copy + 1)} differs from the first copy; chains follow the first copy`,
      );
    }
  }
  const clusterBytes = sectorsPerCluster * sectorBytes;
  const endOfChain = width === 12 ? 0xff8 : 0xfff8;
  const badCluster = width === 12 ? 0xff7 : 0xfff7;
  const lastCluster = clusterCount + 1;
  const clusterOffset = (cluster: number): number =>
    (dataSector + (cluster - 2) * sectorsPerCluster) * sectorBytes;
  const fatEntry = (cluster: number): number | undefined => {
    if (width === 16) {
      const offset = cluster * 2;
      return offset + 2 <= fat.length ? le16(fat, offset) : undefined;
    }
    const offset = cluster + (cluster >> 1);
    if (offset + 2 > fat.length) return undefined;
    const pair = le16(fat, offset);
    return (cluster & 1) === 1 ? pair >> 4 : pair & 0xfff;
  };
  /** Cluster owners, so cross-linked chains are reported, not copied twice. */
  const owners = new Map<number, string>();

  /**
   * Follow a chain from `first` for at most `limit` clusters. The stop
   * reason is null when the chain ended normally or reached the limit.
   */
  const followChain = (
    first: number,
    limit: number,
    owner: string,
  ): { readonly clusters: number[]; readonly stop: string | null } => {
    const clusters: number[] = [];
    let cluster = first;
    while (clusters.length < limit) {
      if (cluster < 2 || cluster > lastCluster)
        return {
          clusters,
          stop: `cluster ${String(cluster)} is outside the data area`,
        };
      const previous = owners.get(cluster);
      if (previous !== undefined)
        return {
          clusters,
          stop:
            previous === owner
              ? `the chain loops back to cluster ${String(cluster)}`
              : `cluster ${String(cluster)} is also used by ${previous}`,
        };
      if (clusterOffset(cluster) + clusterBytes > volume.length)
        return {
          clusters,
          stop: `cluster ${String(cluster)} lies past the end of the image`,
        };
      owners.set(cluster, owner);
      clusters.push(cluster);
      const next = fatEntry(cluster);
      if (next === undefined)
        return {
          clusters,
          stop: `cluster ${String(cluster)} has no FAT entry`,
        };
      if (next >= endOfChain) return { clusters, stop: null };
      if (next === badCluster)
        return {
          clusters,
          stop: `cluster ${String(cluster)} links to a bad cluster`,
        };
      if (next === 0)
        return {
          clusters,
          stop: `cluster ${String(cluster)} links to a free cluster`,
        };
      cluster = next;
    }
    return { clusters, stop: null };
  };

  const gather = (
    clusters: readonly number[],
    length: number,
  ): {
    readonly bytes: Uint8Array;
    readonly offset: number | null;
    readonly fragments: number;
  } => {
    let fragments = clusters.length === 0 ? 0 : 1;
    for (let index = 1; index < clusters.length; index++)
      if (clusters[index] !== clusters[index - 1]! + 1) fragments += 1;
    if (fragments <= 1) {
      const offset = clusters.length === 0 ? 0 : clusterOffset(clusters[0]!);
      return {
        bytes: volume.subarray(offset, offset + length),
        offset: clusters.length === 0 ? null : offset,
        fragments,
      };
    }
    const bytes = new Uint8Array(length);
    let written = 0;
    for (const cluster of clusters) {
      if (written >= length) break;
      const start = clusterOffset(cluster);
      const take = Math.min(clusterBytes, length - written);
      bytes.set(volume.subarray(start, start + take), written);
      written += take;
    }
    return { bytes, offset: null, fragments };
  };

  const displayPath = (path: readonly Uint8Array[]): string =>
    path.length === 0
      ? "the root directory"
      : `"${path.map(japanesePcPathComponent).join("/")}"`;

  const files: JapanesePcFatFile[] = [];
  let volumeLabel: Uint8Array | null = null;
  let directories = 0;
  let longNames = false;
  const pending: PendingDirectory[] = [
    { path: [], firstCluster: null, depth: 0 },
  ];
  while (pending.length > 0) {
    const directory = pending.pop()!;
    let table: Uint8Array;
    if (directory.firstCluster === null) {
      table = volume.subarray(rootOffset, rootOffset + rootBytes);
    } else {
      const owner = displayPath(directory.path);
      const chain = followChain(
        directory.firstCluster,
        Number.MAX_SAFE_INTEGER,
        owner,
      );
      if (chain.stop !== null)
        limitations.push(`directory ${owner}: ${chain.stop}`);
      table = gather(
        chain.clusters,
        chain.clusters.length * clusterBytes,
      ).bytes;
    }
    for (
      let offset = 0;
      offset + DIRECTORY_ENTRY_BYTES <= table.length;
      offset += DIRECTORY_ENTRY_BYTES
    ) {
      const entry = table.subarray(offset, offset + DIRECTORY_ENTRY_BYTES);
      const lead = entry[0]!;
      if (lead === 0) break;
      if (lead === DELETED_ENTRY) continue;
      const attributes = entry[11]!;
      if (attributes === ATTRIBUTE_LONG_NAME) {
        longNames = true;
        continue;
      }
      const name = entryName(entry, dialect);
      if ((attributes & ATTRIBUTE_VOLUME) !== 0) {
        if (directory.firstCluster === null && volumeLabel === null)
          volumeLabel = name.filter((byte) => byte !== DOT);
        continue;
      }
      if (isDotEntry(name)) continue;
      const firstCluster = le16(entry, 26);
      const path = [...directory.path, name];
      if ((attributes & ATTRIBUTE_DIRECTORY) !== 0) {
        directories += 1;
        if (directory.depth + 1 > MAX_DIRECTORY_DEPTH) {
          limitations.push(
            `directory ${displayPath(path)} is deeper than ${String(MAX_DIRECTORY_DEPTH)} levels and was not read`,
          );
          continue;
        }
        if (firstCluster === 0) {
          limitations.push(
            `directory ${displayPath(path)} has no first cluster`,
          );
          continue;
        }
        pending.push({ path, firstCluster, depth: directory.depth + 1 });
        continue;
      }
      const size = readUint32At(entry, 28, true);
      const needed = Math.ceil(size / clusterBytes);
      const owner = displayPath(path);
      const chain =
        size === 0 || firstCluster === 0
          ? {
              clusters: [],
              stop: size === 0 ? null : "the entry has no first cluster",
            }
          : followChain(firstCluster, needed, owner);
      const available = Math.min(size, chain.clusters.length * clusterBytes);
      const complete = available === size;
      if (chain.stop !== null || !complete)
        limitations.push(
          `file ${owner}: ${chain.stop ?? "the chain ends early"}; ${String(available)} of ${String(size)} bytes are readable`,
        );
      const gathered = gather(chain.clusters, available);
      files.push({
        path,
        attributes,
        time: le16(entry, 22),
        date: le16(entry, 24),
        firstCluster,
        size,
        fragments: gathered.fragments,
        volumeOffset: gathered.offset,
        bytes: gathered.bytes,
        complete,
      });
    }
  }
  if (longNames)
    limitations.push(
      "VFAT long-name entries are not decoded; files use their short names",
    );
  return ok({
    width,
    parameters,
    clusterCount,
    volumeLabel,
    directories,
    files,
    limitations,
  });
};
