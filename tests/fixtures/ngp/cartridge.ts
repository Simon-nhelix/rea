/**
 * Synthetic Neo Geo Pocket cartridges for admission and scanner tests. The
 * header follows Beetle NeoPop's rom.h layout: 28-byte license text, start PC
 * (0x1C, 32-bit LE), catalog (0x20), sub-catalog (0x22), mode (0x23, 0x10 =
 * color) and a 12-byte name (0x24). The CPU sees file offset 0 at 0x200000 and
 * offset 0x200000 at 0x800000.
 */

export interface NgpCartridgeOptions {
  readonly bytes?: number;
  readonly startPc?: number;
  readonly color?: boolean;
  readonly name?: string;
  readonly license?: "copyright" | "licensed";
  /** File offset -> bytes written after the header. */
  readonly patches?: ReadonlyMap<number, readonly number[]>;
}

export const NGP_ROM_LOW = 0x200000;
export const NGP_ROM_HIGH = 0x800000;

export const ngpCartridge = (options: NgpCartridgeOptions = {}): Buffer => {
  const rom = Buffer.alloc(options.bytes ?? 0x8000, 0xff);
  rom.fill(0, 0, 0x40);
  rom.write(
    options.license === "copyright"
      ? "COPYRIGHT BY SNK CORPORATION"
      : " LICENSED BY SNK CORPORATION",
    0,
    "ascii",
  );
  rom.writeUInt32LE(options.startPc ?? NGP_ROM_LOW + 0x100, 0x1c);
  rom.writeUInt16LE(0x0042, 0x20);
  rom[0x22] = 0x01;
  rom[0x23] = options.color === false ? 0x00 : 0x10;
  rom.write((options.name ?? "TESTCART").slice(0, 12), 0x24, "ascii");
  for (const [offset, bytes] of options.patches ?? []) rom.set(bytes, offset);
  return rom;
};

/** Little-endian bytes of a 16/24/32-bit value. */
export const le = (value: number, width: 2 | 3 | 4): number[] =>
  Array.from({ length: width }, (_, index) => (value >>> (index * 8)) & 0xff);
