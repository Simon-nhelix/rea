import type {
  CodeReferenceKind,
  RawReference,
  ScanOptions,
  ScanRegion,
  ScanTarget,
} from "./romCodeReferences.js";
import {
  callerSignatureAt,
  formatBytes,
  makeTargetFinder,
} from "./romCodeReferenceArchScanners.js";

/**
 * Byte-sweep reference scanner for the Toshiba TLCS-900/H (Neo Geo Pocket).
 * Every byte offset is decoded as a possible instruction start, so a hit is a
 * candidate, not a proven instruction boundary. Only encodings that carry an
 * absolute address, an immediate or a 16-bit relative displacement are
 * decoded; everything else is skipped rather than guessed.
 */

const REG8 = ["W", "A", "B", "C", "D", "E", "H", "L"] as const;
const REG16 = ["WA", "BC", "DE", "HL", "IX", "IY", "IZ", "SP"] as const;
const REG32 = ["XWA", "XBC", "XDE", "XHL", "XIX", "XIY", "XIZ", "XSP"] as const;
/** Condition codes 0..15; code 0 (F) never branches. */
const CONDITIONS = [
  "F",
  "LT",
  "LE",
  "ULE",
  "OV",
  "MI",
  "Z",
  "C",
  "T",
  "GE",
  "GT",
  "UGT",
  "NOV",
  "PL",
  "NZ",
  "NC",
] as const;
const ALU = ["add", "adc", "sub", "sbc", "and", "xor", "or", "cp"] as const;
const ROTATES = ["rlc", "rrc", "rl", "rr", "sla", "sra", "sll", "srl"] as const;
const BIT_OPS = [
  "andcf",
  "orcf",
  "xorcf",
  "ldcf",
  "stcf",
  "tset",
  "res",
  "set",
  "chg",
  "bit",
] as const;

const hexAddress = (value: number): string => `0x${(value >>> 0).toString(16)}`;

/** Name of an extended register code (the byte after 0xD7/0xE7). */
const extendedRegister = (code: number, wide: boolean): string => {
  const names = wide ? REG32 : REG16;
  const suffix = wide ? "L" : "W";
  if (code % (wide ? 4 : 2) !== 0)
    return `r${code.toString(16).toUpperCase()}${suffix}`;
  if (code >= 0xe0) {
    if (!wide && code % 4 !== 0) return `Q${names[(code - 0xe0) >> 2]!}`;
    return names[(code - 0xe0) >> 2]!;
  }
  if (code >= 0xd0 && code % 4 === 0) return `${names[(code - 0xd0) >> 2]!}'`;
  if (code < 0x40 && code % 4 === 0)
    return `${names[(code & 0x0f) >> 2]!}${code >> 4}`;
  return `r${code.toString(16).toUpperCase()}${suffix}`;
};

/** Memory operand groups selected by the high nibble of 0xC0-0xF5 prefixes. */
type MemoryGroup = "byte" | "word" | "long" | "destination";

/**
 * Instruction text placeholders: `{m}` is the memory operand, `{n}` a
 * trailing immediate and `{a}` a trailing 16-bit memory address.
 */
interface MemoryOperation {
  readonly kind: CodeReferenceKind;
  readonly text: string;
  readonly register: string | null;
  /** Bytes after the operation byte: an immediate or a 16-bit address. */
  readonly extra: number;
  /** The trailing bytes are a 16-bit memory address (`ld (#16),(mem)`). */
  readonly trailingAddress?: boolean;
}

/** Decode the operation byte after a source (byte/word/long) memory prefix. */
const sourceOperation = (
  group: Exclude<MemoryGroup, "destination">,
  op: number,
): MemoryOperation | undefined => {
  const registers = group === "byte" ? REG8 : group === "word" ? REG16 : REG32;
  const w = group === "word" ? "w" : "";
  const r = registers[op & 7]!;
  const pair = (text: string, register: string | null, extra = 0) => ({
    kind: "address_pair" as const,
    text,
    register,
    extra,
  });
  if (op >= 0x20 && op <= 0x27) return pair(`ld ${r}, {m}`, r);
  if (op >= 0x80) {
    const name = ALU[(op - 0x80) >> 4]!;
    return op & 0x08
      ? pair(`${name} {m}, ${r}`, r)
      : pair(`${name} ${r}, {m}`, r);
  }
  if (group === "long") return undefined;
  if (op === 0x04) return pair(`push${w} {m}`, null);
  if (op === 0x19)
    return {
      ...pair(`ld${w} ({a}), {m}`, null, 2),
      trailingAddress: true,
    };
  if (op >= 0x30 && op <= 0x37) return pair(`ex {m}, ${r}`, r);
  if (op >= 0x38 && op <= 0x3f)
    return pair(
      `${ALU[op - 0x38]!}${w} {m}, {n}`,
      null,
      group === "byte" ? 1 : 2,
    );
  if (op >= 0x40 && op <= 0x5f)
    return pair(
      `${["mul", "muls", "div", "divs"][(op - 0x40) >> 3]!} {m}`,
      null,
    );
  if (op >= 0x60 && op <= 0x6f)
    return pair(`${op < 0x68 ? "inc" : "dec"}${w} ${op & 7 || 8}, {m}`, null);
  if (op >= 0x78 && op <= 0x7f)
    return pair(`${ROTATES[op - 0x78]!}${w} {m}`, null);
  if (group === "byte" && (op === 0x06 || op === 0x07))
    return pair(`${op === 0x06 ? "rld" : "rrd"} A, {m}`, "A");
  return undefined;
};

/** Decode the operation byte after a destination memory prefix (0xF0-0xF5). */
const destinationOperation = (op: number): MemoryOperation | undefined => {
  const pair = (text: string, register: string | null, extra = 0) => ({
    kind: "address_pair" as const,
    text,
    register,
    extra,
  });
  switch (op) {
    case 0x00:
      return pair("ld {m}, {n}", null, 1);
    case 0x02:
      return pair("ldw {m}, {n}", null, 2);
    case 0x04:
      return pair("pop {m}", null);
    case 0x06:
      return pair("popw {m}", null);
    case 0x14:
    case 0x16:
      return {
        ...pair(`ld${op === 0x16 ? "w" : ""} {m}, ({a})`, null, 2),
        trailingAddress: true,
      };
  }
  if (op >= 0x20 && op <= 0x27)
    return pair(`lda ${REG16[op & 7]!}, {m}`, REG16[op & 7]!);
  if (op >= 0x28 && op <= 0x2c)
    return pair(`${BIT_OPS[op - 0x28]!} A, {m}`, "A");
  if (op >= 0x30 && op <= 0x37)
    return pair(`lda ${REG32[op & 7]!}, {m}`, REG32[op & 7]!);
  if (op >= 0x40 && op <= 0x47)
    return pair(`ld {m}, ${REG8[op & 7]!}`, REG8[op & 7]!);
  if (op >= 0x50 && op <= 0x57)
    return pair(`ld {m}, ${REG16[op & 7]!}`, REG16[op & 7]!);
  if (op >= 0x60 && op <= 0x67)
    return pair(`ld {m}, ${REG32[op & 7]!}`, REG32[op & 7]!);
  if (op >= 0x80 && op <= 0xcf)
    return pair(`${BIT_OPS[(op - 0x80) >> 3]!} ${op & 7}, {m}`, null);
  // Condition F never branches, so it references nothing.
  if (op >= 0xd1 && op <= 0xdf)
    return {
      kind: "jump",
      text: `jp ${CONDITIONS[op & 0x0f]!}, {m}`,
      register: null,
      extra: 0,
    };
  if (op >= 0xe1 && op <= 0xef)
    return {
      kind: "call",
      text: `call ${CONDITIONS[op & 0x0f]!}, {m}`,
      register: null,
      extra: 0,
    };
  return undefined;
};

const memoryGroup = (prefix: number): MemoryGroup =>
  prefix < 0xd0
    ? "byte"
    : prefix < 0xe0
      ? "word"
      : prefix < 0xf0
        ? "long"
        : "destination";

/**
 * A 16-bit relative destination, or undefined when it leaves the 64 KiB page
 * of `next`. MAME adds the displacement linearly while the pinned Ghidra
 * module wraps it inside the page; only the destinations both agree on are
 * reported.
 */
const relative16 = (next: number, displacement: number): number | undefined => {
  const destination = (next + ((displacement << 16) >> 16)) & 0xffffff;
  return destination >>> 16 === (next & 0xffffff) >>> 16
    ? destination
    : undefined;
};

/** Scan a TLCS-900/H region for call, jump, operand and pointer references. */
export const scanTlcs900hRegion = (
  region: ScanRegion,
  scanTargets: readonly ScanTarget[],
  kinds: ReadonlySet<CodeReferenceKind>,
  options?: ScanOptions,
): RawReference[] => {
  const findTarget = makeTargetFinder(scanTargets);
  const bytes = region.bytes;
  const results: RawReference[] = [];
  /** File offsets of operands already reported by an instruction. */
  const operandOffsets = new Set<number>();
  const regionEnd = region.fileOffset + region.length;
  const byte = (offset: number): number => bytes[offset] ?? 0;
  const read = (offset: number, width: number): number | undefined => {
    if (offset < region.fileOffset || offset + width > regionEnd)
      return undefined;
    let value = 0;
    for (let i = width - 1; i >= 0; i--) value = value * 256 + byte(offset + i);
    return value;
  };
  const push = (
    kind: CodeReferenceKind,
    fileOffset: number,
    instructionBytes: number,
    instruction: string,
    register: string | null,
    targetAddress: number,
    operandOffset: number | null,
  ): void => {
    if (fileOffset + instructionBytes > regionEnd) return;
    const target = findTarget(targetAddress);
    if (target === undefined || !kinds.has(kind)) return;
    if (operandOffset !== null) operandOffsets.add(operandOffset);
    results.push({
      kind,
      fileOffset,
      address: region.address + (fileOffset - region.fileOffset),
      instruction,
      bytes: formatBytes(bytes, fileOffset, instructionBytes),
      register,
      targetAddress: targetAddress >>> 0,
      targetIndex: target.index,
      sourceLuiAddress: null,
      ...(options?.includeCallerSignatures
        ? {
            callerSignature: callerSignatureAt(
              bytes,
              fileOffset,
              region.fileOffset,
              region.length,
            ),
          }
        : {}),
    });
  };

  /** A memory operand (absolute or PC-relative) and the operation at `opAt`. */
  const memoryOperand = (
    at: number,
    prefix: number,
    address: number,
    operandOffset: number | null,
    opAt: number,
  ): void => {
    if (opAt >= regionEnd) return;
    const group = memoryGroup(prefix);
    const op = byte(opAt);
    const operation =
      group === "destination"
        ? destinationOperation(op)
        : sourceOperation(group, op);
    if (operation === undefined) return;
    const length = opAt + 1 + operation.extra - at;
    if (at + length > regionEnd) return;
    const trailing =
      operation.extra === 0 ? undefined : read(opAt + 1, operation.extra);
    // `lda` forms the address itself; the other operations access memory there.
    const memory = operation.text.startsWith("lda ")
      ? hexAddress(address)
      : `(${hexAddress(address)})`;
    const text = operation.text
      .replace("{m}", memory)
      .replace("{n}", hexAddress(trailing ?? 0))
      .replace("{a}", hexAddress(trailing ?? 0));
    push(
      operation.kind,
      at,
      length,
      text,
      operation.register,
      address,
      operandOffset,
    );
    if (operation.trailingAddress === true && trailing !== undefined)
      push("address_pair", at, length, text, null, trailing, opAt + 1);
  };

  const executable = region.executable !== false;
  for (let at = region.fileOffset; executable && at < regionEnd; at++) {
    const op = byte(at);
    const pc = region.address + (at - region.fileOffset);
    if (op === 0x1a || op === 0x1c) {
      const destination = read(at + 1, 2);
      if (destination === undefined) continue;
      push(
        op === 0x1c ? "call" : "jump",
        at,
        3,
        `${op === 0x1c ? "call" : "jp"} ${hexAddress(destination)}`,
        null,
        destination,
        at + 1,
      );
    } else if (op === 0x1b || op === 0x1d) {
      const destination = read(at + 1, 3);
      if (destination === undefined) continue;
      push(
        op === 0x1d ? "call" : "jump",
        at,
        4,
        `${op === 0x1d ? "call" : "jp"} ${hexAddress(destination)}`,
        null,
        destination,
        at + 1,
      );
    } else if (op === 0x1e || (op >= 0x71 && op <= 0x7f)) {
      const displacement = read(at + 1, 2);
      if (displacement === undefined) continue;
      const destination = relative16(pc + 3, displacement);
      if (destination === undefined) continue;
      push(
        op === 0x1e ? "call" : "jump",
        at,
        3,
        op === 0x1e
          ? `calr ${hexAddress(destination)}`
          : `jrl ${CONDITIONS[op & 0x0f]!}, ${hexAddress(destination)}`,
        null,
        destination,
        null,
      );
    } else if (op >= 0x40 && op <= 0x47) {
      const value = read(at + 1, 4);
      if (value === undefined) continue;
      const register = REG32[op & 7]!;
      push(
        "address_pair",
        at,
        5,
        `ld ${register}, ${hexAddress(value)}`,
        register,
        value,
        at + 1,
      );
    } else if (op >= 0x30 && op <= 0x37) {
      const value = read(at + 1, 2);
      if (value === undefined) continue;
      const register = REG16[op & 7]!;
      push(
        "address_pair",
        at,
        3,
        `ld ${register}, ${hexAddress(value)}`,
        register,
        value,
        at + 1,
      );
    } else if (op === 0xe7 || (op >= 0xe8 && op <= 0xef)) {
      // ld/add/adc/sub/sbc/and/xor/or/cp r32, #imm32
      const extended = op === 0xe7;
      const subAt = at + (extended ? 2 : 1);
      if (subAt >= regionEnd) continue;
      const sub = byte(subAt);
      const name =
        sub === 0x03
          ? "ld"
          : sub >= 0xc8 && sub <= 0xcf
            ? ALU[sub - 0xc8]!
            : undefined;
      if (name === undefined) continue;
      const value = read(subAt + 1, 4);
      if (value === undefined) continue;
      const register = extended
        ? extendedRegister(byte(at + 1), true)
        : REG32[op & 7]!;
      push(
        "address_pair",
        at,
        subAt + 5 - at,
        `${name} ${register}, ${hexAddress(value)}`,
        register,
        value,
        subAt + 1,
      );
    } else if (op === 0xd7 || (op >= 0xd8 && op <= 0xdf)) {
      // ld r16, #imm16 in its register-prefixed encoding
      const extended = op === 0xd7;
      const subAt = at + (extended ? 2 : 1);
      if (subAt >= regionEnd || byte(subAt) !== 0x03) continue;
      const value = read(subAt + 1, 2);
      if (value === undefined) continue;
      const register = extended
        ? extendedRegister(byte(at + 1), false)
        : REG16[op & 7]!;
      push(
        "address_pair",
        at,
        subAt + 3 - at,
        `ld ${register}, ${hexAddress(value)}`,
        register,
        value,
        subAt + 1,
      );
    } else if (op >= 0xc0 && (op & 0x0f) >= 1 && (op & 0x0f) <= 3) {
      // 0xC1-0xF3 memory prefixes: (#16), (#24) and the (PC + d16) form.
      const mode = op & 0x0f;
      if (mode === 1 || mode === 2) {
        const width = mode === 1 ? 2 : 3;
        const address = read(at + 1, width);
        if (address === undefined) continue;
        memoryOperand(at, op, address, at + 1, at + 1 + width);
      } else if (mode === 3 && byte(at + 1) === 0x13) {
        // (PC + d16): relative to the address after the displacement.
        const displacement = read(at + 2, 2);
        if (displacement === undefined) continue;
        const address = relative16(pc + 4, displacement);
        if (address === undefined) continue;
        memoryOperand(at, op, address, null, at + 4);
      }
    }
  }

  if (kinds.has("pointer_word")) {
    // A 32-bit pointer (24-bit address plus a zero high byte) at any byte
    // offset, or a packed 24-bit entry with a neighbouring 24-bit entry that
    // also points into the file's mapped address ranges. A lone 3-byte match
    // is indistinguishable from graphics or table data and is not reported.
    const ranges = region.addressRanges ?? [
      { start: region.address, end: region.address + region.length },
    ];
    const mapped = (value: number): boolean =>
      ranges.some((range) => value >= range.start && value < range.end);
    const packedNeighbour = (at: number): boolean =>
      [at - 3, at + 3].some((slot) => {
        const neighbour = read(slot, 3);
        return neighbour !== undefined && mapped(neighbour);
      });
    for (let at = region.fileOffset; at + 3 <= regionEnd; at++) {
      if (operandOffsets.has(at)) continue;
      const value = read(at, 3)!;
      if (findTarget(value) === undefined) continue;
      const wide = at + 4 <= regionEnd && byte(at + 3) === 0;
      if (!wide && !packedNeighbour(at)) continue;
      push(
        "pointer_word",
        at,
        wide ? 4 : 3,
        `${wide ? "dd" : "d24"} ${hexAddress(value)}`,
        null,
        value,
        null,
      );
    }
  }
  return results;
};
