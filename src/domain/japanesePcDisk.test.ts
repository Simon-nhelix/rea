import { describe, expect, it } from "vitest";

import {
  anexFromLinear,
  d88FromLinear,
  dimFromLinear,
  FLOPPY_2D,
  FLOPPY_2HD,
  HARD_DISK_FILE_BYTES,
  nfdR0FromLinear,
  nhdFromLinear,
  pc88Floppy,
  pc98HardDisk,
  raw2hdFloppy,
  SAMPLE_FILE_BYTES,
  SASI_HARD_DISK,
} from "./japanesePcDisk.fixture.js";
import {
  createJapanesePcDiskDecoder,
  decodeJapanesePcDisk,
  JAPANESE_PC_DISK_MAX_IMAGE_BYTES,
  recognizesJapanesePcDisk,
  type JapanesePcDisk,
  type JapanesePcDiskRegion,
} from "./japanesePcDisk.js";

const decoded = (bytes: Uint8Array): JapanesePcDisk => {
  const result = decodeJapanesePcDisk(bytes);
  if (!result.ok) throw new Error(result.error.message);
  return result.value;
};

const region = (disk: JapanesePcDisk, path: string): JapanesePcDiskRegion => {
  const found = disk.regions.find((candidate) => candidate.path === path);
  if (found === undefined) throw new Error(`missing ${path}`);
  return found;
};

const SAMPLE_PATHS = [
  "disk.img",
  "boot/ipl.bin",
  "files/README.TXT",
  "files/日本.DAT",
  "files/FRAG.BIN",
  "files/SUB/INNER.BIN",
];

const expectSampleFiles = (disk: JapanesePcDisk): void => {
  expect(region(disk, "files/README.TXT").bytes).toEqual(
    SAMPLE_FILE_BYTES.readme,
  );
  expect(region(disk, "files/日本.DAT").bytes).toEqual(SAMPLE_FILE_BYTES.nihon);
  expect(region(disk, "files/SUB/INNER.BIN").bytes).toEqual(
    SAMPLE_FILE_BYTES.inner,
  );
  expect(region(disk, "files/FRAG.BIN").bytes).toEqual(
    SAMPLE_FILE_BYTES.fragment,
  );
};

describe("raw 2HD dumps", () => {
  it("lists a FAT12 volume with Shift_JIS names, a subdirectory and a fragmented file", () => {
    const image = raw2hdFloppy();
    const disk = decoded(image);
    expect(disk.complete).toBe(true);
    expect(disk.limitations).toEqual([]);
    expect(disk.regions.map((entry) => entry.path)).toEqual(SAMPLE_PATHS);
    expectSampleFiles(disk);
    expect(disk.metadata).toMatchObject({
      container: "raw",
      disks: [
        {
          media: "floppy",
          media_label: "2HD 1232KB",
          image: "contiguous",
          sector_bytes: 1024,
          sectors_per_track: 8,
          heads: 2,
          cylinders: 77,
          boot: { kind: "dos-bpb", oem_name: { text: "REA-TEST" } },
          file_system: {
            dialect: "dos",
            fat_width: 12,
            cluster_count: 1221,
            volume_label: { text: "SYNTHDSK" },
            directory_count: 1,
            file_count: 4,
          },
        },
      ],
    });
    // The Shift_JIS stem keeps its source bytes beside the decoded text.
    expect(region(disk, "files/日本.DAT").metadata).toMatchObject({
      role: "file",
      image_offset: 12 * 1024,
      file: {
        path: [{ text: "日本.DAT", raw_hex: "93fa967b2e444154" }],
        first_cluster: 3,
        declared_size: 1500,
        fragments: 1,
        complete: true,
      },
    });
    // A contiguous file in a raw dump is a byte range of the input file.
    expect(region(disk, "files/README.TXT").fileOffset).toBe(11 * 1024);
    expect(region(disk, "disk.img").bytes).toEqual(image);
    // A file split across clusters has no single source range.
    expect(region(disk, "files/FRAG.BIN")).toMatchObject({
      fileOffset: null,
      metadata: {
        image_offset: null,
        file: { first_cluster: 40, fragments: 2 },
      },
    });
  });

  it("assumes the PC-98 2HD parameters when the IPL carries no BPB", () => {
    const disk = decoded(raw2hdFloppy("pc98-implied"));
    expect(disk.complete).toBe(true);
    expect(disk.metadata.disks[0]).toMatchObject({
      boot: { kind: "pc98-implied-bpb", oem_name: null },
      file_system: { dialect: "pc98-implied", file_count: 4 },
    });
    expectSampleFiles(disk);
  });

  it("extracts only the disk and boot sector when the boot sector declares no FAT", () => {
    const image = new Uint8Array(raw2hdFloppy().length);
    image[0] = 0xeb;
    const disk = decoded(image);
    expect(disk.regions.map((entry) => entry.path)).toEqual([
      "disk.img",
      "boot/ipl.bin",
    ]);
    expect(disk.complete).toBe(false);
    expect(disk.metadata.disks[0]).toMatchObject({
      boot: { kind: "x86-jump" },
      file_system: null,
    });
    expect(disk.limitations).toEqual([
      expect.stringContaining("declares no FAT file system"),
    ]);
  });
});

describe("floppy containers", () => {
  it("assembles a D88 image from its sector records", () => {
    const disk = decoded(
      d88FromLinear(raw2hdFloppy(), FLOPPY_2HD, { writeProtected: true }),
    );
    expect(disk.complete).toBe(true);
    expect(disk.regions.map((entry) => entry.path)).toEqual(SAMPLE_PATHS);
    expectSampleFiles(disk);
    expect(disk.metadata).toMatchObject({
      container: "d88",
      disks: [
        {
          header_bytes: 0x2b0,
          name: { text: "SYNTHETIC" },
          write_protected: true,
          media_code: 0x20,
          media_label: "2HD",
          stored_tracks: 154,
          stored_sectors: 1232,
          image: "assembled",
        },
      ],
    });
    // Sector headers sit between sectors, so only the assembled image has
    // no source range; data inside one sector still has one.
    expect(region(disk, "disk.img").fileOffset).toBeNull();
    expect(region(disk, "boot/ipl.bin").fileOffset).toBe(0x2b0 + 16);
    expect(region(disk, "files/README.TXT").fileOffset).toBe(
      0x2b0 + 11 * (16 + 1024) + 16,
    );
    expect(region(disk, "files/日本.DAT").fileOffset).toBeNull();
  });

  it("extracts each stored track when a D88 track is short", () => {
    const disk = decoded(
      d88FromLinear(raw2hdFloppy(), FLOPPY_2HD, { shortTracks: [3] }),
    );
    expect(disk.complete).toBe(false);
    expect(disk.metadata.disks[0]).toMatchObject({
      image: "unavailable",
      stored_sectors: 1229,
      file_system: null,
    });
    expect(
      disk.regions.filter((entry) => entry.metadata.role === "track"),
    ).toHaveLength(154);
    expect(region(disk, "tracks/c01h1.bin")).toMatchObject({
      metadata: { track: { cylinder: 1, head: 1, sectors: 5 } },
    });
    expect(region(disk, "tracks/c01h1.bin").bytes).toHaveLength(5 * 1024);
    expect(disk.limitations).toEqual([
      expect.stringContaining("track slot 3 stores 5 sectors"),
    ]);
  });

  it("reads a PC-88 D88 floppy whose boot sector has no FAT", () => {
    const disk = decoded(
      d88FromLinear(pc88Floppy(), FLOPPY_2D, { mediaCode: 0 }),
    );
    expect(disk.metadata.disks[0]).toMatchObject({
      media_label: "2D",
      sector_bytes: 256,
      sectors_per_track: 16,
      cylinders: 40,
      boot: { kind: "unknown" },
      file_system: null,
    });
    expect(region(disk, "boot/ipl.bin").bytes).toHaveLength(256);
    expect(disk.complete).toBe(false);
  });

  it("reads an NFD r0 image through its sector map", () => {
    const linear = raw2hdFloppy();
    const disk = decoded(nfdR0FromLinear(linear, FLOPPY_2HD));
    const headerBytes = 0x120 + 163 * 26 * 16;
    expect(disk.complete).toBe(true);
    expect(disk.metadata).toMatchObject({
      container: "nfd-r0",
      disks: [
        {
          header_bytes: headerBytes,
          name: { text: "SYNTHETIC NFD" },
          media_label: "1MB 2HD",
          stored_sectors: 1232,
          image: "contiguous",
        },
      ],
    });
    expect(region(disk, "disk.img")).toMatchObject({ fileOffset: headerBytes });
    expectSampleFiles(disk);
  });

  it("reads an FDI image behind its Anex86 header", () => {
    const disk = decoded(anexFromLinear(raw2hdFloppy(), FLOPPY_2HD, 0x90));
    expect(disk.complete).toBe(true);
    expect(disk.metadata).toMatchObject({
      container: "fdi",
      disks: [{ media: "floppy", header_bytes: 0x1000, media_code: 0x90 }],
    });
    expect(region(disk, "files/README.TXT").fileOffset).toBe(
      0x1000 + 11 * 1024,
    );
    expectSampleFiles(disk);
  });

  it("reads an X68000 DIM image with a Human68k volume and a long name", () => {
    const data = Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8, 9, 10);
    const disk = decoded(
      dimFromLinear(
        raw2hdFloppy("human68k", [
          { stem: "LONGNAME", nameTail: "TAIL", extension: "X", data },
        ]),
      ),
    );
    expect(disk.complete).toBe(true);
    expect(disk.metadata).toMatchObject({
      container: "dim",
      disks: [
        {
          header_bytes: 0x100,
          media_label: "2HD",
          boot: { kind: "human68k-bpb" },
          file_system: { dialect: "human68k", file_count: 1 },
        },
      ],
    });
    expect(region(disk, "files/LONGNAMETAIL.X").bytes).toEqual(data);
  });
});

describe("hard disks", () => {
  for (const [label, container, wrap] of [
    [
      "NHD",
      "nhd",
      (linear: Uint8Array) => nhdFromLinear(linear, SASI_HARD_DISK),
    ],
    [
      "HDI",
      "hdi",
      (linear: Uint8Array) => anexFromLinear(linear, SASI_HARD_DISK, 0),
    ],
  ] as const)
    it(`reads the PC-98 partition table and FAT16 partition of an ${label} image`, () => {
      const disk = decoded(wrap(pc98HardDisk()));
      expect(disk.complete).toBe(true);
      expect(disk.regions.map((entry) => entry.path)).toEqual([
        "disk.img",
        "boot/ipl.bin",
        "partitions/0/partition.img",
        "partitions/0/files/HDFILE.TXT",
      ]);
      expect(disk.metadata).toMatchObject({
        container,
        disks: [
          {
            media: "hard-disk",
            sector_bytes: 256,
            sectors_per_track: 33,
            heads: 4,
            cylinders: 33,
            boot: { kind: "x86-jump" },
            file_system: null,
            partitions: [
              {
                index: 0,
                boot_id: 0xa0,
                system_id: 0xa1,
                name: { text: "SYNTHETIC DOS" },
                start_sector: 132,
                end_sector: 4356,
                image_offset: 33792,
                image_bytes: 1081344,
                file_system: { dialect: "dos", fat_width: 16, file_count: 1 },
              },
            ],
          },
        ],
      });
      // The IPL of a 256-byte-sector disk is read as one 512-byte block.
      expect(region(disk, "boot/ipl.bin").bytes).toHaveLength(512);
      expect(region(disk, "partitions/0/files/HDFILE.TXT")).toMatchObject({
        bytes: HARD_DISK_FILE_BYTES,
        metadata: { partition: 0, role: "file" },
      });
    });
});

describe("recognition and limits", () => {
  it("claims containers and raw 2HD dumps only", () => {
    const raw = raw2hdFloppy();
    expect(recognizesJapanesePcDisk(raw.subarray(0, 4096), raw.length)).toBe(
      true,
    );
    // Other raw sizes are shared with every PC and are left unclaimed.
    expect(
      recognizesJapanesePcDisk(raw.subarray(0, 4096), raw.length + 512),
    ).toBe(false);
    expect(recognizesJapanesePcDisk(new Uint8Array(4096), raw.length)).toBe(
      false,
    );
    const d88 = d88FromLinear(raw, FLOPPY_2HD);
    expect(recognizesJapanesePcDisk(d88.subarray(0, 4096), d88.length)).toBe(
      true,
    );
    // A D88 header whose declared size disagrees with the file is not one.
    expect(
      recognizesJapanesePcDisk(d88.subarray(0, 4096), d88.length + 16),
    ).toBe(false);
  });

  it("refuses an image above the ceiling before allocating it", () => {
    const refused = createJapanesePcDiskDecoder(
      JAPANESE_PC_DISK_MAX_IMAGE_BYTES + 1,
    );
    expect(refused).toMatchObject({
      ok: false,
      error: { kind: "limit", boundary: "file-size", ceiling: "image-bytes" },
    });
  });

  it("decodes the bytes written to a retaining decoder", () => {
    const image = raw2hdFloppy();
    const decoder = createJapanesePcDiskDecoder(image.length);
    if (!decoder.ok) throw new Error(decoder.error.message);
    expect(decoder.value.write(image.subarray(0, 5000)).ok).toBe(true);
    expect(decoder.value.write(image.subarray(5000)).ok).toBe(true);
    expect(decoder.value.write(new Uint8Array(1))).toMatchObject({
      ok: false,
      error: { kind: "limit" },
    });
    const finished = decoder.value.finish();
    expect(finished.ok && finished.value.regions.length).toBe(6);
  });
});
