/**
 * Synthetic PC-98, PC-88, X68000 and FM Towns disk images for tests. Every
 * byte is generated here; no game, system or boot code is copied.
 */

const DIRECTORY_ENTRY_BYTES = 32;
const ATTRIBUTE_VOLUME = 0x08;
const ATTRIBUTE_DIRECTORY = 0x10;
const ATTRIBUTE_ARCHIVE = 0x20;
/** 12:00:00 and 2026-11-30 in FAT time and date encoding. */
const ENTRY_TIME = 12 << 11;
const ENTRY_DATE = ((2026 - 1980) << 9) | (11 << 5) | 30;

const ascii = (text: string): Uint8Array =>
  Uint8Array.from(text, (character) => character.charCodeAt(0));

const setLe16 = (bytes: Uint8Array, offset: number, value: number): void => {
  bytes[offset] = value & 0xff;
  bytes[offset + 1] = (value >> 8) & 0xff;
};

const setLe32 = (bytes: Uint8Array, offset: number, value: number): void => {
  setLe16(bytes, offset, value & 0xffff);
  setLe16(bytes, offset + 2, (value >>> 16) & 0xffff);
};

const setBe16 = (bytes: Uint8Array, offset: number, value: number): void => {
  bytes[offset] = (value >> 8) & 0xff;
  bytes[offset + 1] = value & 0xff;
};

const concat = (parts: readonly Uint8Array[]): Uint8Array => {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let position = 0;
  for (const part of parts) {
    out.set(part, position);
    position += part.length;
  }
  return out;
};

/** Deterministic filler bytes that differ per seed. */
export const diskPattern = (length: number, seed: number): Uint8Array =>
  Uint8Array.from({ length }, (_, index) => (seed + index * 7) & 0xff);

/** Shift_JIS bytes of 日本, a double-byte file name stem. */
export const SHIFT_JIS_NIHON = Uint8Array.of(0x93, 0xfa, 0x96, 0x7b);

export interface DiskGeometry {
  readonly cylinders: number;
  readonly heads: number;
  readonly sectorsPerTrack: number;
  readonly sectorBytes: number;
}

/** PC-98, X68000 and FM Towns 1232 KB 2HD floppy geometry. */
export const FLOPPY_2HD: DiskGeometry = {
  cylinders: 77,
  heads: 2,
  sectorsPerTrack: 8,
  sectorBytes: 1024,
};

/** PC-88 2D floppy geometry: 16 sectors of 256 bytes on 40 cylinders. */
export const FLOPPY_2D: DiskGeometry = {
  cylinders: 40,
  heads: 2,
  sectorsPerTrack: 16,
  sectorBytes: 256,
};

export interface FatNode {
  /** Up to eight stem bytes, padded with spaces. */
  readonly stem: Uint8Array | string;
  readonly extension?: string;
  /** Human68k continues a stem longer than eight bytes in entry bytes 12 to 21. */
  readonly nameTail?: string;
  /** File contents. A node with `children` is a directory instead. */
  readonly data?: Uint8Array;
  readonly children?: readonly FatNode[];
  /** Explicit cluster chain, to lay out a fragmented file. */
  readonly clusters?: readonly number[];
}

export type FatBootSector = "dos" | "human68k" | "pc98-implied";

export interface FatVolumeBuild {
  readonly boot: FatBootSector;
  readonly sectorBytes: number;
  readonly sectorsPerCluster: number;
  readonly reservedSectors: number;
  readonly fatCount: number;
  readonly rootEntries: number;
  readonly totalSectors: number;
  readonly mediaDescriptor: number;
  readonly sectorsPerFat: number;
  readonly volumeLabel?: string;
  readonly nodes: readonly FatNode[];
}

/** The FAT parameters MS-DOS uses on a PC-98 1232 KB 2HD floppy. */
export const PC98_2HD_FAT = {
  sectorBytes: 1024,
  sectorsPerCluster: 1,
  reservedSectors: 1,
  fatCount: 2,
  rootEntries: 192,
  totalSectors: 1232,
  mediaDescriptor: 0xfe,
  sectorsPerFat: 2,
} as const;

const directoryEntry = (
  node: FatNode,
  attributes: number,
  firstCluster: number,
  size: number,
): Uint8Array => {
  const entry = new Uint8Array(DIRECTORY_ENTRY_BYTES);
  entry.fill(0x20, 0, 11);
  const stem = typeof node.stem === "string" ? ascii(node.stem) : node.stem;
  entry.set(stem.subarray(0, 8), 0);
  entry.set(ascii(node.extension ?? "").subarray(0, 3), 8);
  entry[11] = attributes;
  if (node.nameTail !== undefined)
    entry.set(ascii(node.nameTail).subarray(0, 10), 12);
  setLe16(entry, 22, ENTRY_TIME);
  setLe16(entry, 24, ENTRY_DATE);
  setLe16(entry, 26, firstCluster);
  setLe32(entry, 28, size);
  return entry;
};

/**
 * A FAT12 or FAT16 volume. The FAT width follows the cluster count, as the
 * reader decides it. Clusters are allocated in directory order unless a node
 * names its own chain.
 */
export const fatVolume = (build: FatVolumeBuild): Uint8Array => {
  const {
    sectorBytes,
    sectorsPerCluster,
    reservedSectors,
    fatCount,
    rootEntries,
    totalSectors,
    mediaDescriptor,
    sectorsPerFat,
  } = build;
  const volume = new Uint8Array(totalSectors * sectorBytes);
  const rootSectors = Math.ceil(
    (rootEntries * DIRECTORY_ENTRY_BYTES) / sectorBytes,
  );
  const dataSector = reservedSectors + fatCount * sectorsPerFat + rootSectors;
  const clusterCount = Math.floor(
    (totalSectors - dataSector) / sectorsPerCluster,
  );
  const width = clusterCount < 4085 ? 12 : 16;
  const clusterBytes = sectorsPerCluster * sectorBytes;
  const fat = new Uint8Array(sectorsPerFat * sectorBytes);
  const setFat = (cluster: number, value: number): void => {
    if (width === 16) {
      setLe16(fat, cluster * 2, value);
      return;
    }
    const offset = cluster + (cluster >> 1);
    const pair = fat[offset]! | (fat[offset + 1]! << 8);
    const next =
      (cluster & 1) === 1
        ? (pair & 0x000f) | (value << 4)
        : (pair & 0xf000) | (value & 0x0fff);
    setLe16(fat, offset, next);
  };
  const endOfChain = width === 12 ? 0xfff : 0xffff;
  setFat(0, (width === 12 ? 0xf00 : 0xff00) | mediaDescriptor);
  setFat(1, endOfChain);

  const used = new Set<number>();
  const reserve = (nodes: readonly FatNode[]): void => {
    for (const node of nodes) {
      for (const cluster of node.clusters ?? []) used.add(cluster);
      if (node.children !== undefined) reserve(node.children);
    }
  };
  reserve(build.nodes);
  let cursor = 2;
  const allocate = (count: number): number[] => {
    const chain: number[] = [];
    while (chain.length < count) {
      while (used.has(cursor)) cursor += 1;
      used.add(cursor);
      chain.push(cursor);
      cursor += 1;
    }
    return chain;
  };
  const clusterOffset = (cluster: number): number =>
    (dataSector + (cluster - 2) * sectorsPerCluster) * sectorBytes;
  const writeChain = (chain: readonly number[], bytes: Uint8Array): void => {
    chain.forEach((cluster, index) => {
      if (cluster - 2 >= clusterCount)
        throw new Error(`cluster ${String(cluster)} is outside the volume`);
      setFat(cluster, chain[index + 1] ?? endOfChain);
      const start = index * clusterBytes;
      volume.set(
        bytes.subarray(start, Math.min(start + clusterBytes, bytes.length)),
        clusterOffset(cluster),
      );
    });
  };
  const dotEntry = (name: string, cluster: number): Uint8Array =>
    directoryEntry({ stem: name }, ATTRIBUTE_DIRECTORY, cluster, 0);
  const writeDirectory = (
    nodes: readonly FatNode[],
    self: number | null,
    parent: number,
  ): Uint8Array => {
    const entries: Uint8Array[] =
      self === null ? [] : [dotEntry(".", self), dotEntry("..", parent)];
    for (const node of nodes) {
      if (node.children !== undefined) {
        const count = Math.max(
          1,
          Math.ceil(
            ((node.children.length + 2) * DIRECTORY_ENTRY_BYTES) / clusterBytes,
          ),
        );
        const chain = node.clusters ?? allocate(count);
        const table = writeDirectory(node.children, chain[0]!, self ?? 0);
        const padded = new Uint8Array(chain.length * clusterBytes);
        padded.set(table);
        writeChain(chain, padded);
        entries.push(directoryEntry(node, ATTRIBUTE_DIRECTORY, chain[0]!, 0));
        continue;
      }
      const data = node.data ?? new Uint8Array();
      const chain =
        node.clusters ?? allocate(Math.ceil(data.length / clusterBytes));
      writeChain(chain, data);
      entries.push(
        directoryEntry(node, ATTRIBUTE_ARCHIVE, chain[0] ?? 0, data.length),
      );
    }
    return concat(entries);
  };
  const label =
    build.volumeLabel === undefined
      ? []
      : [
          directoryEntry(
            {
              stem: build.volumeLabel.slice(0, 8),
              extension: build.volumeLabel.slice(8, 11),
            },
            ATTRIBUTE_VOLUME,
            0,
            0,
          ),
        ];
  const root = concat([...label, writeDirectory(build.nodes, null, 0)]);
  if (root.length > rootEntries * DIRECTORY_ENTRY_BYTES)
    throw new Error("the root directory does not fit its entries");
  volume.set(root, (reservedSectors + fatCount * sectorsPerFat) * sectorBytes);
  for (let copy = 0; copy < fatCount; copy++)
    volume.set(fat, (reservedSectors + copy * sectorsPerFat) * sectorBytes);

  if (build.boot === "dos") {
    volume.set([0xeb, 0x3c, 0x90], 0);
    volume.set(ascii("REA-TEST"), 3);
    setLe16(volume, 0x0b, sectorBytes);
    volume[0x0d] = sectorsPerCluster;
    setLe16(volume, 0x0e, reservedSectors);
    volume[0x10] = fatCount;
    setLe16(volume, 0x11, rootEntries);
    if (totalSectors <= 0xffff) setLe16(volume, 0x13, totalSectors);
    else setLe32(volume, 0x20, totalSectors);
    volume[0x15] = mediaDescriptor;
    setLe16(volume, 0x16, sectorsPerFat);
  } else if (build.boot === "human68k") {
    volume.set([0x60, 0x1c], 0);
    volume.set(ascii("SYNTHETIC X68K"), 2);
    setBe16(volume, 0x12, sectorBytes);
    volume[0x14] = sectorsPerCluster;
    volume[0x15] = fatCount;
    setBe16(volume, 0x16, reservedSectors);
    setBe16(volume, 0x18, rootEntries);
    setBe16(volume, 0x1a, totalSectors);
    volume[0x1c] = mediaDescriptor;
    volume[0x1d] = sectorsPerFat;
  } else {
    // MS-DOS for PC-98 assumes the 2HD parameters when the IPL has no BPB.
    volume.set([0xeb, 0xfe, 0x90], 0);
  }
  return volume;
};

/** Contents of the sample files, by name. */
export const SAMPLE_FILE_BYTES = {
  readme: ascii("SYNTHETIC JAPANESE PC DISK\r\n"),
  nihon: diskPattern(1500, 0x11),
  inner: diskPattern(300, 0x22),
  fragment: diskPattern(1100, 0x33),
} as const;

/**
 * A root with an ASCII file, a Shift_JIS name that spans two clusters, a
 * subdirectory and a file split across clusters 40 and 42.
 */
export const sampleFatNodes = (): readonly FatNode[] => [
  { stem: "README", extension: "TXT", data: SAMPLE_FILE_BYTES.readme },
  { stem: SHIFT_JIS_NIHON, extension: "DAT", data: SAMPLE_FILE_BYTES.nihon },
  {
    stem: "SUB",
    children: [
      { stem: "INNER", extension: "BIN", data: SAMPLE_FILE_BYTES.inner },
    ],
  },
  {
    stem: "FRAG",
    extension: "BIN",
    data: SAMPLE_FILE_BYTES.fragment,
    clusters: [40, 42],
  },
];

/** A raw 1232 KB 2HD dump (PC-98 HDM, X68000 XDF) holding the sample files. */
export const raw2hdFloppy = (
  boot: FatBootSector = "dos",
  nodes: readonly FatNode[] = sampleFatNodes(),
): Uint8Array =>
  fatVolume({
    ...PC98_2HD_FAT,
    boot,
    volumeLabel: "SYNTHDSK",
    nodes,
  });

export interface D88Build {
  readonly name?: string;
  readonly mediaCode?: number;
  readonly writeProtected?: boolean;
  /** Track slots that store only their first five sectors. */
  readonly shortTracks?: readonly number[];
}

/** Wrap a linear image in a D88 container, one track per slot. */
export const d88FromLinear = (
  linear: Uint8Array,
  geometry: DiskGeometry,
  build: D88Build = {},
): Uint8Array => {
  const { cylinders, heads, sectorsPerTrack, sectorBytes } = geometry;
  const headerBytes = 0x2b0;
  const sizeCode = Math.log2(sectorBytes / 128);
  const tracks: Uint8Array[] = [];
  const offsets: number[] = [];
  let position = headerBytes;
  for (let slot = 0; slot < cylinders * heads; slot++) {
    const count = build.shortTracks?.includes(slot) ? 5 : sectorsPerTrack;
    const track = new Uint8Array(count * (16 + sectorBytes));
    for (let index = 0; index < count; index++) {
      const header = index * (16 + sectorBytes);
      track[header] = Math.floor(slot / heads);
      track[header + 1] = slot % heads;
      track[header + 2] = index + 1;
      track[header + 3] = sizeCode;
      setLe16(track, header + 4, count);
      setLe16(track, header + 14, sectorBytes);
      const source = (slot * sectorsPerTrack + index) * sectorBytes;
      track.set(linear.subarray(source, source + sectorBytes), header + 16);
    }
    offsets.push(position);
    tracks.push(track);
    position += track.length;
  }
  const header = new Uint8Array(headerBytes);
  header.set(ascii(build.name ?? "SYNTHETIC").subarray(0, 16), 0);
  header[0x1a] = build.writeProtected === true ? 0x10 : 0;
  header[0x1b] = build.mediaCode ?? 0x20;
  setLe32(header, 0x1c, position);
  offsets.forEach((offset, slot) => setLe32(header, 0x20 + slot * 4, offset));
  return concat([header, ...tracks]);
};

/** Wrap a linear 2HD image in an NFD r0 container with a full sector map. */
export const nfdR0FromLinear = (
  linear: Uint8Array,
  geometry: DiskGeometry,
): Uint8Array => {
  const slots = 163;
  const perSlot = 26;
  const headerBytes = 0x120 + slots * perSlot * 16;
  const header = new Uint8Array(headerBytes);
  header.set(ascii("T98FDDIMAGE.R0"), 0);
  header.set(ascii("SYNTHETIC NFD"), 0x10);
  setLe32(header, 0x110, headerBytes);
  header[0x115] = geometry.heads;
  const used = geometry.cylinders * geometry.heads;
  const sizeCode = Math.log2(geometry.sectorBytes / 128);
  for (let slot = 0; slot < slots; slot++)
    for (let index = 0; index < perSlot; index++) {
      const entry = 0x120 + (slot * perSlot + index) * 16;
      if (slot >= used || index >= geometry.sectorsPerTrack) {
        header[entry] = 0xff;
        continue;
      }
      header[entry] = slot >> 1;
      header[entry + 1] = slot & 1;
      header[entry + 2] = index + 1;
      header[entry + 3] = sizeCode;
      header[entry + 4] = 1;
      header[entry + 0x0a] = 0x90;
    }
  return concat([header, linear]);
};

/**
 * Wrap a linear image in an Anex86 header. A floppy device type (0x90 for
 * 1 MB 2HD) makes it an FDI; any other type makes it an HDI.
 */
export const anexFromLinear = (
  linear: Uint8Array,
  geometry: DiskGeometry,
  type: number,
  headerBytes = 0x1000,
): Uint8Array => {
  const header = new Uint8Array(headerBytes);
  setLe32(header, 0x04, type);
  setLe32(header, 0x08, headerBytes);
  setLe32(header, 0x0c, linear.length);
  setLe32(header, 0x10, geometry.sectorBytes);
  setLe32(header, 0x14, geometry.sectorsPerTrack);
  setLe32(header, 0x18, geometry.heads);
  setLe32(header, 0x1c, geometry.cylinders);
  return concat([header, linear]);
};

/** Wrap a linear 2HD image in an X68000 DIM container of type 0 (2HD). */
export const dimFromLinear = (linear: Uint8Array): Uint8Array => {
  const header = new Uint8Array(0x100);
  const tracks = linear.length / (8 * 1024);
  header[0] = 0;
  header.fill(1, 1, 1 + tracks);
  header.set(ascii("DIFC HEADER"), 0xab);
  return concat([header, linear]);
};

/** SASI hard disk geometry: 256-byte sectors, 33 per track, 4 heads. */
export const SASI_HARD_DISK: DiskGeometry = {
  cylinders: 33,
  heads: 4,
  sectorsPerTrack: 33,
  sectorBytes: 256,
};

export const HARD_DISK_FILE_BYTES = ascii("SYNTHETIC HARD DISK FILE\r\n");

/**
 * A PC-98 hard disk: an IPL sector with the 55 AA signature, a partition
 * table after it and one FAT16 partition on cylinders 1 to 32.
 */
export const pc98HardDisk = (): Uint8Array => {
  const geometry = SASI_HARD_DISK;
  const cylinderSectors = geometry.heads * geometry.sectorsPerTrack;
  const image = new Uint8Array(
    geometry.cylinders * cylinderSectors * geometry.sectorBytes,
  );
  image.set([0xeb, 0x0a, 0x90, 0x90], 0);
  image.set(ascii("IPL1"), 4);
  image[0x1fe] = 0x55;
  image[0x1ff] = 0xaa;
  const entry = 0x200;
  image[entry] = 0xa0;
  image[entry + 1] = 0xa1;
  image[entry + 8] = 0;
  image[entry + 9] = 0;
  setLe16(image, entry + 10, 1);
  image[entry + 12] = geometry.sectorsPerTrack - 1;
  image[entry + 13] = geometry.heads - 1;
  setLe16(image, entry + 14, geometry.cylinders - 1);
  image.set(ascii("SYNTHETIC DOS   "), entry + 16);
  const partition = fatVolume({
    boot: "dos",
    sectorBytes: geometry.sectorBytes,
    sectorsPerCluster: 1,
    reservedSectors: 1,
    fatCount: 2,
    rootEntries: 256,
    totalSectors: (geometry.cylinders - 1) * cylinderSectors,
    mediaDescriptor: 0xf8,
    sectorsPerFat: 33,
    volumeLabel: "HARDDISK",
    nodes: [{ stem: "HDFILE", extension: "TXT", data: HARD_DISK_FILE_BYTES }],
  });
  image.set(partition, cylinderSectors * geometry.sectorBytes);
  return image;
};

/** Wrap a linear hard disk image in a T98-Next NHD container. */
export const nhdFromLinear = (
  linear: Uint8Array,
  geometry: DiskGeometry,
): Uint8Array => {
  const headerBytes = 0x200;
  const header = new Uint8Array(headerBytes);
  header.set(ascii("T98HDDIMAGE.R0"), 0);
  header.set(ascii("SYNTHETIC NHD"), 0x10);
  setLe32(header, 0x110, headerBytes);
  setLe32(header, 0x114, geometry.cylinders);
  setLe16(header, 0x118, geometry.heads);
  setLe16(header, 0x11a, geometry.sectorsPerTrack);
  setLe16(header, 0x11c, geometry.sectorBytes);
  return concat([header, linear]);
};

/**
 * A PC-88 2D floppy with an N88-BASIC style boot sector: no FAT, so only the
 * disk image and the boot sector can be extracted.
 */
export const pc88Floppy = (): Uint8Array => {
  const geometry = FLOPPY_2D;
  const linear = new Uint8Array(
    geometry.cylinders *
      geometry.heads *
      geometry.sectorsPerTrack *
      geometry.sectorBytes,
  );
  linear.set(diskPattern(geometry.sectorBytes, 0xc3), 0);
  return linear;
};
