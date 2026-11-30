import type {
  ConsoleFileMapping,
  ConsoleMemoryRegion,
  ConsoleTargetAdmission,
} from "./consoleRom.js";
import { readUint16At, readUint32At } from "./binaryContainer.js";
import { err, ok, type Result } from "./result.js";
import type { RawBinaryAdmissionRejection } from "./rawBinary.js";

/**
 * Static load models for Japanese personal computer boot code and native
 * executables: PC-98 and PC-88 boot sectors (IPL), Human68k `.X` programs
 * for the Sharp X68000, and PharLap `.EXP` programs for the Fujitsu FM Towns.
 * PC-98 MS-DOS programs already use the `dos-mz` and `dos-com` targets.
 */

type ExplicitEntry = { readonly canonical: string; readonly source: string };
type Admission = Result<ConsoleTargetAdmission, RawBinaryAdmissionRejection>;

const hex = (value: number): string => `0x${value.toString(16)}`;

const rejectFile = (reason: string): Admission =>
  err({ reason, constraint: "file_format_rejected" });

const withEntry = (
  admission: Omit<ConsoleTargetAdmission, "entryPoint" | "entryPointSource">,
  defaultEntry: number,
  explicitEntry: ExplicitEntry | undefined,
): Admission => {
  const entryPoint = explicitEntry?.canonical ?? hex(defaultEntry);
  return ok({
    ...admission,
    entryPoint,
    entryPointSource: explicitEntry?.source ?? entryPoint,
  });
};

const ramRegion = (
  name: string,
  start: number,
  end: number,
): ConsoleMemoryRegion[] =>
  end > start
    ? [
        {
          name,
          virtualAddress: hex(start),
          byteLength: end - start,
          kind: "ram",
        },
      ]
    : [];

/** The PC-98 BIOS loads the first boot sector to segment 0x1FC0 and jumps to 1FC0:0000. */
const PC98_IPL_BIOS_SEGMENT = 0x1fc0;
/**
 * Ghidra x86 real mode takes the CS of a CS-relative operand or near indirect
 * jump from the 64 KiB-aligned linear block that holds the instruction, not
 * from the CS context register. The IPL is therefore analyzed at the aligned
 * segment 0x1000, like DOS programs, so 1000:offset matches the 1FC0:offset
 * the BIOS runs, including CS-relative data and 16-bit offset wraparound.
 */
const PC98_IPL_SEGMENT = 0x1000;
const PC98_IPL_LINEAR = PC98_IPL_SEGMENT << 4;
/** Conventional memory ends where text VRAM starts. */
const PC98_CONVENTIONAL_END = 0xa0000;

const PC98_HARDWARE_REGIONS: readonly ConsoleMemoryRegion[] = [
  {
    name: "PC98_TVRAM",
    virtualAddress: "0xa0000",
    byteLength: 0x4000,
    kind: "vram",
  },
  {
    name: "PC98_CG_WINDOW",
    virtualAddress: "0xa4000",
    byteLength: 0x1000,
    kind: "vram",
  },
  {
    name: "PC98_PLANE_B",
    virtualAddress: "0xa8000",
    byteLength: 0x8000,
    kind: "vram",
  },
  {
    name: "PC98_PLANE_R",
    virtualAddress: "0xb0000",
    byteLength: 0x8000,
    kind: "vram",
  },
  {
    name: "PC98_PLANE_G",
    virtualAddress: "0xb8000",
    byteLength: 0x8000,
    kind: "vram",
  },
  {
    name: "PC98_PLANE_I",
    virtualAddress: "0xe0000",
    byteLength: 0x8000,
    kind: "vram",
  },
  {
    name: "PC98_SYSTEM_ROM",
    virtualAddress: "0xe8000",
    byteLength: 0x18000,
    kind: "system-rom",
  },
];

/**
 * PC-98 boot sector: the file is mapped at offset 0 of the analysis segment
 * 0x1000 (linear 0x10000) and analyzed in real mode with CS, DS and ES set to
 * that segment. Offsets equal the offsets the BIOS runs at 1FC0:0000.
 */
export const admitPc98Ipl = (
  _headerBytes: Buffer,
  fileBytes: number,
  explicitEntry?: ExplicitEntry,
): Admission => {
  const limit = PC98_CONVENTIONAL_END - PC98_IPL_LINEAR;
  if (fileBytes > limit) {
    return rejectFile(
      `pc98-ipl maps the file at ${hex(PC98_IPL_LINEAR)}; ${fileBytes} bytes would pass the end of conventional memory at ${hex(PC98_CONVENTIONAL_END)} (limit ${limit} bytes)`,
    );
  }
  const mappingEnd = PC98_IPL_LINEAR + fileBytes;
  return withEntry(
    {
      format: "pc98-ipl",
      architecture: "x86",
      ghidraLanguageId: "x86:LE:16:Real Mode",
      compilerSpecId: "default",
      loader: "BinaryLoader",
      loadBase: hex(PC98_IPL_LINEAR),
      realModeSegment: PC98_IPL_SEGMENT,
      fileMappings: [
        {
          name: "PC98_IPL",
          virtualAddress: hex(PC98_IPL_LINEAR),
          fileOffset: 0,
          byteLength: fileBytes,
          executable: true,
          writable: true,
        },
      ],
      memoryRegions: [
        ...ramRegion("PC98_LOW_RAM", 0, PC98_IPL_LINEAR),
        ...ramRegion("PC98_RAM", mappingEnd, PC98_CONVENTIONAL_END),
        ...PC98_HARDWARE_REGIONS,
      ],
      romMetadata: {
        load_segment: hex(PC98_IPL_SEGMENT),
        bios_load_segment: hex(PC98_IPL_BIOS_SEGMENT),
        mapping_scope: "whole-file-at-boot-offset",
        bios_load_scope: "first-boot-sector",
      },
    },
    PC98_IPL_LINEAR,
    explicitEntry,
  );
};

/** The PC-88 boot ROM loads the first boot sector to 0xC000 and jumps there. */
const PC88_IPL_ADDRESS = 0xc000;
const Z80_ADDRESS_SPACE_END = 0x10000;

/**
 * PC-88 boot sector: the file is mapped at 0xC000 in the Z80 address space.
 * The bank state of 0x0000-0x7FFF (BASIC ROM or RAM) at run time is unknown.
 */
export const admitPc88Ipl = (
  _headerBytes: Buffer,
  fileBytes: number,
  explicitEntry?: ExplicitEntry,
): Admission => {
  const limit = Z80_ADDRESS_SPACE_END - PC88_IPL_ADDRESS;
  if (fileBytes > limit) {
    return rejectFile(
      `pc88-ipl maps the file at ${hex(PC88_IPL_ADDRESS)}; ${fileBytes} bytes would pass the end of the 64 KiB Z80 address space (limit ${limit} bytes)`,
    );
  }
  return withEntry(
    {
      format: "pc88-ipl",
      architecture: "z80",
      ghidraLanguageId: "z80:LE:16:default",
      compilerSpecId: "default",
      loader: "BinaryLoader",
      loadBase: hex(PC88_IPL_ADDRESS),
      fileMappings: [
        {
          name: "PC88_IPL",
          virtualAddress: hex(PC88_IPL_ADDRESS),
          fileOffset: 0,
          byteLength: fileBytes,
          executable: true,
          writable: true,
        },
      ],
      memoryRegions: [
        ...ramRegion("PC88_MAIN_RAM", 0, PC88_IPL_ADDRESS),
        ...ramRegion(
          "PC88_HIGH_RAM",
          PC88_IPL_ADDRESS + fileBytes,
          Z80_ADDRESS_SPACE_END,
        ),
      ],
      romMetadata: {
        mapping_scope: "whole-file-at-boot-address",
        bios_load_scope: "first-boot-sector",
        runtime_bank_state: "unknown",
      },
    },
    PC88_IPL_ADDRESS,
    explicitEntry,
  );
};

const HUMAN68K_HEADER_BYTES = 0x40;
/** Main RAM ends where graphic VRAM starts. */
const X68K_RAM_END = 0xc00000;

const X68K_HARDWARE_REGIONS: readonly ConsoleMemoryRegion[] = [
  {
    name: "X68K_GVRAM",
    virtualAddress: "0xc00000",
    byteLength: 0x200000,
    kind: "vram",
  },
  {
    name: "X68K_TVRAM",
    virtualAddress: "0xe00000",
    byteLength: 0x80000,
    kind: "vram",
  },
  {
    name: "X68K_IO",
    virtualAddress: "0xe80000",
    byteLength: 0x30000,
    kind: "mmio",
  },
  {
    name: "X68K_SPRITE_BG",
    virtualAddress: "0xeb0000",
    byteLength: 0x10000,
    kind: "vram",
  },
  {
    name: "X68K_SRAM",
    virtualAddress: "0xed0000",
    byteLength: 0x4000,
    kind: "ram",
  },
  {
    name: "X68K_CGROM",
    virtualAddress: "0xf00000",
    byteLength: 0xc0000,
    kind: "system-rom",
  },
  {
    name: "X68K_IPLROM",
    virtualAddress: "0xfe0000",
    byteLength: 0x20000,
    kind: "system-rom",
  },
];

/**
 * True for a Human68k `.X` executable: `HU` magic, a zero reserved byte, a
 * known load mode, and text and data inside the file.
 */
export const isHuman68kExecutableHeader = (
  bytes: Buffer,
  fileSize: number,
  lowerPath: string,
): boolean =>
  lowerPath.endsWith(".x") &&
  bytes.length >= HUMAN68K_HEADER_BYTES &&
  fileSize >= HUMAN68K_HEADER_BYTES &&
  bytes[0] === 0x48 &&
  bytes[1] === 0x55 &&
  bytes[2] === 0 &&
  bytes[3]! <= 2 &&
  readUint32At(bytes, 0x0c, false) + readUint32At(bytes, 0x10, false) <=
    fileSize - HUMAN68K_HEADER_BYTES;

/**
 * Human68k `.X`: text and data are mapped at the link base address, where
 * absolute references need no relocation. BSS is a RAM region.
 */
export const admitX68kX = (
  headerBytes: Buffer,
  fileBytes: number,
  explicitEntry?: ExplicitEntry,
): Admission => {
  if (
    headerBytes.length < HUMAN68K_HEADER_BYTES ||
    fileBytes < HUMAN68K_HEADER_BYTES
  ) {
    return rejectFile("x68k-x requires the 64-byte Human68k header");
  }
  if (headerBytes[0] !== 0x48 || headerBytes[1] !== 0x55) {
    return rejectFile("x68k-x header does not start with the HU magic");
  }
  if (headerBytes[2] !== 0) {
    return rejectFile(
      `x68k-x header reserved byte is ${hex(headerBytes[2]!)}, not 0`,
    );
  }
  const loadMode = headerBytes[3]!;
  if (loadMode > 2) {
    return rejectFile(
      `x68k-x load mode ${loadMode} is not 0 (normal), 1 (smallest block) or 2 (high address)`,
    );
  }
  const base = readUint32At(headerBytes, 0x04, false);
  const exec = readUint32At(headerBytes, 0x08, false);
  const text = readUint32At(headerBytes, 0x0c, false);
  const data = readUint32At(headerBytes, 0x10, false);
  const bss = readUint32At(headerBytes, 0x14, false);
  const relocation = readUint32At(headerBytes, 0x18, false);
  const symbol = readUint32At(headerBytes, 0x1c, false);
  const boundModule = readUint32At(headerBytes, 0x3c, false);
  if (text + data > fileBytes - HUMAN68K_HEADER_BYTES) {
    return rejectFile(
      `x68k-x text (${text} bytes) and data (${data} bytes) pass the end of the ${fileBytes}-byte file`,
    );
  }
  const dataStart = base + text;
  const bssStart = dataStart + data;
  const imageEnd = bssStart + bss;
  if (imageEnd > X68K_RAM_END) {
    return rejectFile(
      `x68k-x image ${hex(base)}-${hex(imageEnd)} passes the end of main RAM at ${hex(X68K_RAM_END)}`,
    );
  }
  if (base % 2 !== 0 || exec % 2 !== 0) {
    return rejectFile(
      `x68k-x base ${hex(base)} and execution address ${hex(exec)} must be even`,
    );
  }
  if (exec < base || exec >= bssStart) {
    return rejectFile(
      `x68k-x execution address ${hex(exec)} is outside text and data ${hex(base)}-${hex(bssStart)}`,
    );
  }
  const fileMappings: ConsoleFileMapping[] = [];
  if (text > 0) {
    fileMappings.push({
      name: "X68K_TEXT",
      virtualAddress: hex(base),
      fileOffset: HUMAN68K_HEADER_BYTES,
      byteLength: text,
      executable: true,
      writable: false,
    });
  }
  if (data > 0) {
    fileMappings.push({
      name: "X68K_DATA",
      virtualAddress: hex(dataStart),
      fileOffset: HUMAN68K_HEADER_BYTES + text,
      byteLength: data,
      executable: false,
      writable: true,
    });
  }
  return withEntry(
    {
      format: "x68k-x",
      architecture: "68000",
      ghidraLanguageId: "68000:BE:32:default",
      compilerSpecId: "default",
      loader: "BinaryLoader",
      loadBase: hex(base),
      fileMappings,
      memoryRegions: [
        ...ramRegion("X68K_RAM_LOW", 0, base),
        ...ramRegion("X68K_BSS", bssStart, imageEnd),
        ...ramRegion("X68K_RAM", imageEnd, X68K_RAM_END),
        ...X68K_HARDWARE_REGIONS,
      ],
      romMetadata: {
        load_mode: loadMode,
        base_address: hex(base),
        execution_address: hex(exec),
        text_bytes: text,
        data_bytes: data,
        bss_bytes: bss,
        relocation_bytes: relocation,
        symbol_bytes: symbol,
        bound_module_offset: boundModule === 0 ? null : boundModule,
      },
    },
    exec,
    explicitEntry,
  );
};

const P3_HEADER_FIELD_BYTES = 0x80;
const MP_HEADER_FIELD_BYTES = 0x1e;
const ADDRESS_SPACE_32 = 0x1_0000_0000;

const isP3Header = (bytes: Buffer, fileSize: number): boolean => {
  if (bytes.length < P3_HEADER_FIELD_BYTES || bytes[0] !== 0x50) return false;
  if (bytes[1] !== 0x33) return false;
  const level = readUint16At(bytes, 0x02, true);
  const headerSize = readUint16At(bytes, 0x04, true);
  const declaredFileSize = readUint32At(bytes, 0x06, true);
  if (level !== 1 && level !== 2) return false;
  if (headerSize < P3_HEADER_FIELD_BYTES || declaredFileSize > fileSize) {
    return false;
  }
  if (declaredFileSize < headerSize) return false;
  if (level === 2) return true;
  const loadOffset = readUint32At(bytes, 0x26, true);
  const loadSize = readUint32At(bytes, 0x2a, true);
  return loadOffset >= headerSize && loadOffset + loadSize <= declaredFileSize;
};

const mpImageBytes = (bytes: Buffer): number => {
  const lastPage = readUint16At(bytes, 0x02, true);
  const pages = readUint16At(bytes, 0x04, true);
  return lastPage === 0 ? pages * 512 : (pages - 1) * 512 + lastPage;
};

const isMpHeader = (bytes: Buffer, fileSize: number): boolean => {
  if (bytes.length < MP_HEADER_FIELD_BYTES) return false;
  if (bytes[0] !== 0x4d || bytes[1] !== 0x50) return false;
  if (
    readUint16At(bytes, 0x02, true) >= 512 ||
    readUint16At(bytes, 0x04, true) === 0
  ) {
    return false;
  }
  const imageBytes = mpImageBytes(bytes);
  const headerBytes = readUint16At(bytes, 0x08, true) * 16;
  return (
    headerBytes >= MP_HEADER_FIELD_BYTES &&
    headerBytes < imageBytes &&
    imageBytes <= fileSize
  );
};

/**
 * True for a PharLap 386|DOS-Extender executable: a consistent `P3` header,
 * or an `MP` header in a file with the `.exp` suffix.
 */
export const isPharLapExpHeader = (
  bytes: Buffer,
  fileSize: number,
  lowerPath: string,
): boolean =>
  isP3Header(bytes, fileSize) ||
  (lowerPath.endsWith(".exp") && isMpHeader(bytes, fileSize));

/**
 * PharLap `.EXP` (FM Towns native programs): the flat load image is mapped at
 * its offset in the 32-bit program segment, followed by the zero-filled
 * minimum data area. Hardware is reached through selectors, not this space.
 */
export const admitPharLapExp = (
  headerBytes: Buffer,
  fileBytes: number,
  explicitEntry?: ExplicitEntry,
): Admission => {
  if (isP3Header(headerBytes, fileBytes)) {
    return admitP3(headerBytes, explicitEntry);
  }
  if (isMpHeader(headerBytes, fileBytes)) {
    return admitMp(headerBytes, explicitEntry);
  }
  return rejectFile(
    "pharlap-exp requires a consistent PharLap P3 or MP header with the load image inside the file",
  );
};

const pharLapAdmission = (input: {
  readonly base: number;
  readonly fileOffset: number;
  readonly loadSize: number;
  readonly zeroEnd: number;
  readonly entry: number;
  readonly romMetadata: ConsoleTargetAdmission["romMetadata"];
  readonly explicitEntry: ExplicitEntry | undefined;
}): Admission => {
  const { base, fileOffset, loadSize, zeroEnd, entry } = input;
  const loadEnd = base + loadSize;
  if (loadSize === 0) {
    return rejectFile("pharlap-exp load image is empty");
  }
  if (zeroEnd > ADDRESS_SPACE_32) {
    return rejectFile(
      `pharlap-exp image and minimum data end at ${hex(zeroEnd)}, past the 32-bit address space`,
    );
  }
  if (entry < base || entry >= loadEnd) {
    return rejectFile(
      `pharlap-exp entry point ${hex(entry)} is outside the load image ${hex(base)}-${hex(loadEnd)}`,
    );
  }
  return withEntry(
    {
      format: "pharlap-exp",
      architecture: "x86",
      ghidraLanguageId: "x86:LE:32:default",
      compilerSpecId: "gcc",
      loader: "BinaryLoader",
      loadBase: hex(base),
      fileMappings: [
        {
          name: "PHARLAP_IMAGE",
          virtualAddress: hex(base),
          fileOffset,
          byteLength: loadSize,
          executable: true,
          writable: true,
        },
      ],
      memoryRegions: ramRegion("PHARLAP_ZERO_DATA", loadEnd, zeroEnd),
      romMetadata: input.romMetadata,
    },
    entry,
    input.explicitEntry,
  );
};

const admitP3 = (
  bytes: Buffer,
  explicitEntry: ExplicitEntry | undefined,
): Admission => {
  const level = readUint16At(bytes, 0x02, true);
  if (level !== 1) {
    return rejectFile(
      "pharlap-exp P3 level 2 (multi-segment) executables are not supported; only flat level 1 images can be mapped",
    );
  }
  const flags = readUint16At(bytes, 0x72, true);
  if ((flags & 1) !== 0) {
    return rejectFile(
      "pharlap-exp P3 load image is packed; unpack it before analysis",
    );
  }
  const loadSize = readUint32At(bytes, 0x2a, true);
  const minimumData = readUint32At(bytes, 0x56, true);
  const base = readUint32At(bytes, 0x5e, true);
  const memoryImage = Math.max(loadSize, readUint32At(bytes, 0x74, true));
  return pharLapAdmission({
    base,
    fileOffset: readUint32At(bytes, 0x26, true),
    loadSize,
    zeroEnd: base + memoryImage + minimumData,
    entry: readUint32At(bytes, 0x68, true),
    explicitEntry,
    romMetadata: {
      signature: "P3",
      level,
      header_bytes: readUint16At(bytes, 0x04, true),
      relocation_bytes: readUint32At(bytes, 0x18, true),
      minimum_data_bytes: minimumData,
      maximum_data_bytes: readUint32At(bytes, 0x5a, true),
      initial_esp: hex(readUint32At(bytes, 0x62, true)),
    },
  });
};

const admitMp = (
  bytes: Buffer,
  explicitEntry: ExplicitEntry | undefined,
): Admission => {
  const headerBytes = readUint16At(bytes, 0x08, true) * 16;
  const loadSize = mpImageBytes(bytes) - headerBytes;
  const minimumData = readUint16At(bytes, 0x0a, true) * 0x1000;
  return pharLapAdmission({
    base: 0,
    fileOffset: headerBytes,
    loadSize,
    zeroEnd: loadSize + minimumData,
    entry: readUint32At(bytes, 0x14, true),
    explicitEntry,
    romMetadata: {
      signature: "MP",
      header_bytes: headerBytes,
      relocation_count: readUint16At(bytes, 0x06, true),
      minimum_data_bytes: minimumData,
      maximum_data_bytes: readUint16At(bytes, 0x0c, true) * 0x1000,
      initial_esp: hex(readUint32At(bytes, 0x0e, true)),
    },
  });
};
