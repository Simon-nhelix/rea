import { describe, expect, it } from "vitest";
import {
  admitConsoleTarget,
  type ConsoleTargetAdmission,
  detectConsoleFormatFromHeader,
  formatConsoleTargetSpecTsv,
} from "./consoleRom.js";

const human68kExecutable = (
  fields: Partial<{
    loadMode: number;
    base: number;
    exec: number;
    text: number;
    data: number;
    bss: number;
  }> = {},
): Buffer => {
  const { loadMode = 0, base = 0, exec = 4, text = 0x10, data = 8 } = fields;
  const bytes = Buffer.alloc(0x40 + text + data);
  bytes.write("HU", 0, "ascii");
  bytes[3] = loadMode;
  bytes.writeUInt32BE(base, 0x04);
  bytes.writeUInt32BE(exec, 0x08);
  bytes.writeUInt32BE(text, 0x0c);
  bytes.writeUInt32BE(data, 0x10);
  bytes.writeUInt32BE(fields.bss ?? 0x20, 0x14);
  return bytes;
};

const p3Executable = (
  fields: Partial<{ level: number; flags: number; entry: number }> = {},
): Buffer => {
  const bytes = Buffer.alloc(0x300);
  bytes.write("P3", 0, "ascii");
  bytes.writeUInt16LE(fields.level ?? 1, 0x02);
  bytes.writeUInt16LE(0x180, 0x04);
  bytes.writeUInt32LE(0x300, 0x06);
  bytes.writeUInt32LE(0x200, 0x26);
  bytes.writeUInt32LE(0x100, 0x2a);
  bytes.writeUInt32LE(0x1000, 0x56);
  bytes.writeUInt32LE(0xffff_f000, 0x5a);
  bytes.writeUInt32LE(0x2000, 0x62);
  bytes.writeUInt32LE(fields.entry ?? 0x24, 0x68);
  bytes.writeUInt16LE(fields.flags ?? 0, 0x72);
  bytes.writeUInt32LE(0x100, 0x74);
  return bytes;
};

const mpExecutable = (): Buffer => {
  const bytes = Buffer.alloc(0x220);
  bytes.write("MP", 0, "ascii");
  bytes.writeUInt16LE(0x20, 0x02);
  bytes.writeUInt16LE(2, 0x04);
  bytes.writeUInt16LE(2, 0x08);
  bytes.writeUInt16LE(1, 0x0a);
  bytes.writeUInt32LE(0x1800, 0x0e);
  bytes.writeUInt32LE(0x10, 0x14);
  return bytes;
};

const admit = (
  format: ConsoleTargetAdmission["format"],
  headerBytes: Buffer,
  fileBytes = headerBytes.length,
  entryPoint?: string,
) => admitConsoleTarget({ format, headerBytes, fileBytes, entryPoint });

const span = (start: string, length: number) => ({
  start: Number(start),
  end: Number(start) + length,
});

/** Ghidra skips a memory region that overlaps a file mapping. */
const expectRegionsBesideMappings = (admission: ConsoleTargetAdmission) => {
  for (const region of admission.memoryRegions) {
    const r = span(region.virtualAddress, region.byteLength);
    for (const map of admission.fileMappings) {
      const m = span(map.virtualAddress, map.byteLength);
      expect(
        r.end <= m.start || m.end <= r.start,
        `${region.name} overlaps ${map.name}`,
      ).toBe(true);
    }
  }
};

describe("Japanese PC boot sectors", () => {
  it("maps a PC-98 IPL at the 64 KiB-aligned 1000:0000 and records the BIOS segment", () => {
    const admitted = admit("pc98-ipl", Buffer.alloc(0x400, 0x90));
    expect(admitted.ok).toBe(true);
    if (!admitted.ok) return;
    expect(admitted.value).toMatchObject({
      architecture: "x86",
      ghidraLanguageId: "x86:LE:16:Real Mode",
      entryPoint: "0x10000",
      realModeSegment: 0x1000,
      fileMappings: [
        { name: "PC98_IPL", virtualAddress: "0x10000", fileOffset: 0 },
      ],
      romMetadata: { load_segment: "0x1000", bios_load_segment: "0x1fc0" },
    });
    expect(
      admitted.value.memoryRegions.map((region) => [
        region.name,
        region.virtualAddress,
        region.byteLength,
      ]),
    ).toEqual(
      expect.arrayContaining([
        ["PC98_LOW_RAM", "0x0", 0x10000],
        ["PC98_RAM", "0x10400", 0x8fc00],
        ["PC98_SYSTEM_ROM", "0xe8000", 0x18000],
      ]),
    );
    expectRegionsBesideMappings(admitted.value);
    const tsv = formatConsoleTargetSpecTsv(admitted.value);
    expect(tsv).toContain(
      "meta\tpc98-ipl\tx86:LE:16:Real Mode\t0x10000\tBinaryLoader",
    );
    expect(tsv).toContain("seg\t0x1000");
  });

  it("honors an explicit PC-98 IPL entry and rejects files past conventional memory", () => {
    const explicit = admit("pc98-ipl", Buffer.alloc(0x400), 0x400, "0x10010");
    expect(explicit.ok && explicit.value.entryPoint).toBe("0x10010");
    const oversized = admit("pc98-ipl", Buffer.alloc(0x400), 0x90001);
    expect(oversized.ok).toBe(false);
    if (oversized.ok) return;
    expect(oversized.error.constraint).toBe("file_format_rejected");
    expect(admit("pc98-ipl", Buffer.alloc(0x400), 0x90000).ok).toBe(true);
  });

  it("maps a PC-88 IPL at 0xC000 in the Z80 address space without a segment", () => {
    const admitted = admit("pc88-ipl", Buffer.alloc(0x100));
    expect(admitted.ok).toBe(true);
    if (!admitted.ok) return;
    expect(admitted.value).toMatchObject({
      architecture: "z80",
      ghidraLanguageId: "z80:LE:16:default",
      entryPoint: "0xc000",
      romMetadata: { runtime_bank_state: "unknown" },
    });
    expect(admitted.value.realModeSegment).toBeUndefined();
    expect(
      admitted.value.memoryRegions.map((region) => [
        region.name,
        region.virtualAddress,
        region.byteLength,
      ]),
    ).toEqual([
      ["PC88_MAIN_RAM", "0x0", 0xc000],
      ["PC88_HIGH_RAM", "0xc100", 0x3f00],
    ]);
    expect(formatConsoleTargetSpecTsv(admitted.value)).not.toContain("seg\t");
    expect(admit("pc88-ipl", Buffer.alloc(0x100), 0x4001).ok).toBe(false);
  });
});

describe("Human68k .X executables", () => {
  it("detects the HU header only with the .x suffix", () => {
    const bytes = human68kExecutable();
    expect(
      detectConsoleFormatFromHeader(bytes, bytes.length, "/game/lagoon.x"),
    ).toBe("x68k-x");
    expect(
      detectConsoleFormatFromHeader(bytes, bytes.length, "/game/lagoon.bin"),
    ).not.toBe("x68k-x");
  });

  it("maps text and data at the link base with BSS as RAM", () => {
    const admitted = admit(
      "x68k-x",
      human68kExecutable({ base: 0x6800, exec: 0x6804 }),
    );
    expect(admitted.ok).toBe(true);
    if (!admitted.ok) return;
    expect(admitted.value).toMatchObject({
      architecture: "68000",
      ghidraLanguageId: "68000:BE:32:default",
      entryPoint: "0x6804",
      fileMappings: [
        {
          name: "X68K_TEXT",
          virtualAddress: "0x6800",
          fileOffset: 0x40,
          byteLength: 0x10,
          executable: true,
          writable: false,
        },
        {
          name: "X68K_DATA",
          virtualAddress: "0x6810",
          fileOffset: 0x50,
          byteLength: 8,
          executable: false,
        },
      ],
      romMetadata: { load_mode: 0, bound_module_offset: null },
    });
    expect(
      admitted.value.memoryRegions.slice(0, 3).map((region) => region.name),
    ).toEqual(["X68K_RAM_LOW", "X68K_BSS", "X68K_RAM"]);
    expectRegionsBesideMappings(admitted.value);
  });

  it.each([
    ["an odd execution address", { exec: 5 }],
    ["an execution address in BSS", { exec: 0x18 }],
    ["an unknown load mode", { loadMode: 3 }],
    ["an image past main RAM", { base: 0xbffff0 }],
  ])("rejects %s", (_label, fields) => {
    const rejected = admit("x68k-x", human68kExecutable(fields));
    expect(rejected.ok).toBe(false);
    if (rejected.ok) return;
    expect(rejected.error.constraint).toBe("file_format_rejected");
  });

  it("rejects text and data that pass the end of the file", () => {
    const bytes = human68kExecutable();
    expect(admit("x68k-x", bytes, bytes.length - 1).ok).toBe(false);
  });
});

describe("PharLap .EXP executables", () => {
  it("detects a P3 header from its contents and an MP header only with .exp", () => {
    const p3 = p3Executable();
    expect(detectConsoleFormatFromHeader(p3, p3.length, "/towns/game")).toBe(
      "pharlap-exp",
    );
    const mp = mpExecutable();
    expect(detectConsoleFormatFromHeader(mp, mp.length, "/towns/run.exp")).toBe(
      "pharlap-exp",
    );
    expect(
      detectConsoleFormatFromHeader(mp, mp.length, "/towns/run.bin"),
    ).not.toBe("pharlap-exp");
  });

  it("maps a flat P3 load image followed by the minimum data area", () => {
    const admitted = admit("pharlap-exp", p3Executable());
    expect(admitted.ok).toBe(true);
    if (!admitted.ok) return;
    expect(admitted.value).toMatchObject({
      architecture: "x86",
      ghidraLanguageId: "x86:LE:32:default",
      compilerSpecId: "gcc",
      entryPoint: "0x24",
      fileMappings: [
        {
          name: "PHARLAP_IMAGE",
          virtualAddress: "0x0",
          fileOffset: 0x200,
          byteLength: 0x100,
        },
      ],
      memoryRegions: [
        {
          name: "PHARLAP_ZERO_DATA",
          virtualAddress: "0x100",
          byteLength: 0x1000,
        },
      ],
      romMetadata: { signature: "P3", level: 1, initial_esp: "0x2000" },
    });
  });

  it("maps an MP load image after its paragraph header", () => {
    const admitted = admit("pharlap-exp", mpExecutable());
    expect(admitted.ok).toBe(true);
    if (!admitted.ok) return;
    expect(admitted.value).toMatchObject({
      entryPoint: "0x10",
      fileMappings: [{ fileOffset: 0x20, byteLength: 0x200 }],
      memoryRegions: [{ virtualAddress: "0x200", byteLength: 0x1000 }],
      romMetadata: { signature: "MP", relocation_count: 0 },
    });
  });

  it.each([
    ["level 2 multi-segment images", { level: 2 }, "level 2"],
    ["packed images", { flags: 1 }, "packed"],
    ["an entry outside the load image", { entry: 0x100 }, "outside"],
  ])("rejects %s", (_label, fields, reason) => {
    const rejected = admit("pharlap-exp", p3Executable(fields));
    expect(rejected.ok).toBe(false);
    if (rejected.ok) return;
    expect(rejected.error.reason).toContain(reason);
  });
});
