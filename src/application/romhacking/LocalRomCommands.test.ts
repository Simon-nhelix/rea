import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runLocalRomTool } from "./LocalRomCommands.js";
import { inspectDiscImage } from "./LocalByteSource.js";
import { sampleMzProgram } from "../../../tests/fixtures/dos/realMode.js";
import { sampleLinearProgram } from "../../../tests/fixtures/dos/linearExecutable.js";
import { le, ngpCartridge } from "../../../tests/fixtures/ngp/cartridge.js";

/** sjis-le16 words, e.g. どう = 82C7 82A4 stored as C7 82 A4 82. */
const le16 = (...words: number[]): number[] =>
  words.flatMap((word) => [word & 0xff, word >>> 8]);
const DOU = le16(0x82c7, 0x82a4, 0xffff);
const KANA = le16(0x82a9, 0x82c8, 0xfffe, 0x82e6, 0xffff);

const RAW = 2352;
const USER = 2048;

const ascii = (bytes: Uint8Array, text: string, at: number): void =>
  bytes.set(new TextEncoder().encode(text), at);

/** Two data sectors: 0 = text, 1 = PC Engine IPL record. */
const userSectors = (): Uint8Array => {
  const data = new Uint8Array(USER * 3);
  data.set(DOU, 0x10);
  data.set(DOU, USER + 0x400);
  data.set(KANA, USER * 2 + 0x21);
  const ipl = data.subarray(USER, USER * 2);
  ipl.set([0x00, 0x00, 0x02, 0x01, 0x00, 0x30, 0x00, 0x30], 0);
  ascii(ipl, "PC Engine CD-ROM SYSTEM", 0x20);
  ascii(ipl, "TEST GAME", 0x6a);
  return data;
};

const modeOneTrack = (pregap: number, user: Uint8Array): Uint8Array => {
  const sectors = user.length / USER;
  const track = new Uint8Array((pregap + sectors) * RAW);
  for (let i = 0; i < sectors; i++) {
    const base = (pregap + i) * RAW;
    track.set([0x00, ...Array<number>(10).fill(0xff), 0x00], base);
    track[base + 15] = 1;
    track.set(user.subarray(i * USER, (i + 1) * USER), base + 16);
  }
  return track;
};

let root: string;
const signal = new AbortController().signal;
const searchArguments = {
  encoding: "sjis-le16",
  terminator_word: 0xffff,
  newline_word: 0xfffe,
  min_length: 1,
  start_offset: 0,
  length: USER * 3,
  require_terminator: true,
};

beforeAll(async () => {
  root = await mkdtemp(join(tmpdir(), "rea-local-rom-"));
  const user = userSectors();
  await writeFile(join(root, "game.iso"), user);
  // Not a recognized executable or ROM header.
  await writeFile(
    join(root, "blob.dat"),
    Uint8Array.from([0x13, 0x37, ...DOU, 0x00, ...KANA]),
  );
  await writeFile(join(root, "game (Track 01).bin"), new Uint8Array(10 * RAW));
  await writeFile(join(root, "game (Track 02).bin"), modeOneTrack(2, user));
  await writeFile(
    join(root, "game.cue"),
    [
      'FILE "game (Track 01).bin" BINARY',
      "  TRACK 01 AUDIO",
      "    INDEX 01 00:00:00",
      'FILE "game (Track 02).bin" BINARY',
      "  TRACK 02 MODE1/2352",
      "    INDEX 00 00:00:00",
      "    INDEX 01 00:00:02",
    ].join("\n"),
  );
});
afterAll(async () => {
  await rm(root, { recursive: true, force: true });
});

describe("mapped raw and disc reads", () => {
  it("reads GDI data after its declared file offset", async () => {
    const track = join(root, "offset-track.bin");
    const user = new Uint8Array(USER * 2);
    user.set(DOU, USER + 0x10);
    await writeFile(track, modeOneTrack(0, user));
    const descriptor = join(root, "offset.gdi");
    await writeFile(descriptor, `1\n3 45000 4 2352 offset-track.bin 2352\n`);
    const result = await runLocalRomTool({
      path: descriptor,
      tool: "search_rom_strings",
      arguments: { ...searchArguments, length: USER },
      signal,
      localBytes: true,
    });
    expect(result?.ok).toBe(true);
    if (!result?.ok) return;
    expect(result.value.result).toMatchObject({
      matches: [{ file_offset: 0x10, lba: 45000, text: "どう" }],
      source: {
        disc: {
          sectors: 1,
          first_sector_in_image: 1,
          header_mismatched_sectors: 0,
        },
      },
    });
  });

  it.each([
    { base: "0x0", raw: 0x20, width: 2 },
    { base: "0x08000000", raw: 0x20, width: 2 },
    { base: "0x0", raw: 0x08000020, width: 4 },
  ])(
    "preserves pointer base $base with raw pointer $raw separately from the image load address",
    async ({ base, raw, width }) => {
      const bytes = Buffer.alloc(128);
      bytes.writeUInt32LE(raw);
      bytes.write("OK\0", 0x20, "ascii");
      const path = join(root, `raw-${base}-${raw}.bin`);
      await writeFile(path, bytes);
      const result = await runLocalRomTool({
        path,
        tool: "scan_pointer_table",
        arguments: {
          table_offset: 0,
          count: 1,
          pointer_size: width,
          base_address: base,
          encoding: "ascii",
          resolve_xrefs: false,
        },
        signal,
        localBytes: false,
        loadSelection: {
          format: "raw-binary",
          architecture: "arm",
          baseAddress: "0x08000000",
          entryPoint: "0x08000000",
        },
      });
      expect(result?.ok).toBe(true);
      if (!result?.ok) return;
      expect(result.value.result).toMatchObject({
        base_address: `0x${BigInt(base).toString(16)}`,
        table_address: "0x8000000",
        entries: [
          {
            entry_address: "0x8000000",
            target_address: "0x8000020",
            target_file_offset: 0x20,
            preview_text: "OK",
          },
        ],
      });
    },
  );
});

describe("Nintendo 64 local ROM reads", () => {
  const buildRom = (): Buffer => {
    const rom = Buffer.alloc(0x2000, 0);
    rom.set([0x80, 0x37, 0x12, 0x40], 0);
    rom.writeUInt32BE(0x80000400, 0x08);
    rom.write("HELLO N64 WORLD", 0x1014, "ascii");
    return rom;
  };
  const swapBytes16 = (bytes: Buffer): Buffer => {
    const out = Buffer.from(bytes);
    for (let i = 0; i + 1 < out.length; i += 2) {
      const first = out[i]!;
      out[i] = out[i + 1]!;
      out[i + 1] = first;
    }
    return out;
  };

  it("scans admitted z64 and v64 dumps with identical coordinates", async () => {
    const z64 = join(root, "game.z64");
    const v64 = join(root, "game.v64");
    await writeFile(z64, buildRom());
    await writeFile(v64, swapBytes16(buildRom()));
    for (const [path, normalized] of [
      [z64, false],
      [v64, true],
    ] as const) {
      const run = await runLocalRomTool({
        path,
        tool: "search_rom_strings",
        arguments: { query: "HELLO N64", encoding: "ascii" },
        signal,
        localBytes: false,
      });
      expect(run?.ok).toBe(true);
      if (run === undefined || !run.ok) return;
      expect(run.value.result).toMatchObject({
        matches: [
          {
            file_offset: 0x1014,
            address: "0x80000414",
            text: "HELLO N64 WORLD",
          },
        ],
      });
      expect(
        run.value.limitations.join(" ").includes("normalized to native"),
      ).toBe(normalized);
    }
  });

  it("records the undone byte swap in the plain byte source", async () => {
    const v64 = join(root, "plain.v64");
    await writeFile(v64, swapBytes16(buildRom()));
    const run = await runLocalRomTool({
      path: v64,
      tool: "search_rom_strings",
      arguments: { query: "HELLO N64", encoding: "ascii" },
      signal,
      localBytes: true,
    });
    expect(run?.ok).toBe(true);
    if (run === undefined || !run.ok) return;
    expect(run.value.result).toMatchObject({
      matches: [{ file_offset: 0x1014, text: "HELLO N64 WORLD" }],
      source: { mode: "data", byte_swap_undone: 16 },
    });
  });
});

describe("Neo Geo Pocket local ROM reads", () => {
  const text = (value: string): number[] => [
    ...new TextEncoder().encode(value),
    0,
  ];

  it("reads strings and 32-bit and packed 24-bit pointer tables at cartridge addresses", async () => {
    const path = join(root, "game.ngc");
    await writeFile(
      path,
      ngpCartridge({
        bytes: 0x200100,
        patches: new Map([
          [0x2000, text("HELLO NGP")],
          [0x200040, text("HIGH WINDOW")],
          [0x3000, [...le(0x202000, 4), ...le(0x800040, 4)]],
          [0x3010, [...le(0x202000, 3), ...le(0x800040, 3)]],
        ]),
      }),
    );
    const strings = await runLocalRomTool({
      path,
      tool: "search_rom_strings",
      arguments: { query: "HIGH WINDOW", encoding: "ascii" },
      signal,
      localBytes: false,
    });
    expect(strings?.ok).toBe(true);
    if (strings === undefined || !strings.ok) return;
    expect(strings.value.result).toMatchObject({
      matches: [
        { file_offset: 0x200040, address: "0x800040", text: "HIGH WINDOW" },
      ],
    });
    for (const [address, pointerSize] of [
      ["0x203000", 4],
      ["0x203010", 3],
    ] as const) {
      const table = await runLocalRomTool({
        path,
        tool: "scan_pointer_table",
        arguments: {
          address,
          count: 2,
          pointer_size: pointerSize,
          encoding: "ascii",
        },
        signal,
        localBytes: false,
      });
      expect(table?.ok).toBe(true);
      if (table === undefined || !table.ok) return;
      expect(table.value.result).toMatchObject({
        entries: [
          {
            target_address: "0x202000",
            target_file_offset: 0x2000,
            preview_text: "HELLO NGP",
          },
          {
            target_address: "0x800040",
            target_file_offset: 0x200040,
            preview_text: "HIGH WINDOW",
          },
        ],
      });
    }
  });
});

describe("DOS program local reads", () => {
  const strings = { encoding: "ascii", terminator_byte: 0x24 };

  it("reads MZ far and near pointer tables at Ghidra's linear addresses", async () => {
    const path = join(root, "game.exe");
    await writeFile(path, sampleMzProgram(Buffer.from("OVERLAY")));
    const far = await runLocalRomTool({
      path,
      tool: "scan_pointer_table",
      arguments: {
        address: "0x10120",
        count: 3,
        pointer_form: "x86-far",
        ...strings,
      },
      signal,
      localBytes: false,
    });
    expect(far?.ok).toBe(true);
    if (far === undefined || !far.ok) return;
    expect(far.value.result).toMatchObject({
      pointer_form: "x86-far",
      entries: [
        {
          raw_pointer: "0x10100000",
          target_address: "0x10100",
          target_file_offset: 0x130,
          preview_text: "HELLO",
        },
        {
          raw_pointer: "0x10100008",
          target_address: "0x10108",
          preview_text: "BYE",
        },
        {
          raw_pointer: "0x10100010",
          target_address: "0x10110",
          preview_text: "MENU",
        },
      ],
    });
    expect(far.value.limitations.join(" ")).toContain("segment 0x1000");

    const near = await runLocalRomTool({
      path,
      tool: "scan_pointer_table",
      arguments: {
        address: "0x10130",
        count: 3,
        pointer_size: 2,
        base_address: "0x10100",
        ...strings,
      },
      signal,
      localBytes: false,
    });
    expect(near?.ok).toBe(true);
    if (near === undefined || !near.ok) return;
    expect(near.value.result).toMatchObject({
      entries: [
        { target_address: "0x10100", preview_text: "HELLO" },
        { target_address: "0x10108", preview_text: "BYE" },
        { target_address: "0x10110", preview_text: "MENU" },
      ],
    });

    const discovered = await runLocalRomTool({
      path,
      tool: "discover_pointer_tables",
      arguments: { pointer_form: "x86-far", min_entries: 3, ...strings },
      signal,
      localBytes: false,
    });
    expect(discovered?.ok).toBe(true);
    if (discovered === undefined || !discovered.ok) return;
    expect(discovered.value.result).toMatchObject({
      pointer_form: "x86-far",
      tables: [{ table_address: "0x10120", entry_count: 3 }],
    });
  });

  it("refuses x86 far pointers that are not 4-byte address-mode words", async () => {
    const path = join(root, "far.exe");
    await writeFile(path, sampleMzProgram());
    const run = await runLocalRomTool({
      path,
      tool: "scan_pointer_table",
      arguments: {
        address: "0x10120",
        pointer_size: 2,
        pointer_form: "x86-far",
      },
      signal,
      localBytes: false,
    });
    expect(run?.ok).toBe(false);
  });

  it("maps COM files after the program segment prefix", async () => {
    const path = join(root, "tool.com");
    const com = Buffer.alloc(0x40, 0x90);
    com.write("PRESS ANY KEY$", 0x20, "latin1");
    await writeFile(path, com);
    const run = await runLocalRomTool({
      path,
      tool: "search_rom_strings",
      arguments: { query: "PRESS", encoding: "ascii" },
      signal,
      localBytes: false,
      loadSelection: { format: "dos-com" },
    });
    expect(run?.ok).toBe(true);
    if (run === undefined || !run.ok) return;
    expect(run.value.result).toMatchObject({
      matches: [{ file_offset: 0x20, address: "0x10120" }],
    });
  });

  it("reads LE pointer slots through their fixups", async () => {
    const path = join(root, "dos4gw.exe");
    await writeFile(path, sampleLinearProgram({ bound: true }));
    const run = await runLocalRomTool({
      path,
      tool: "scan_pointer_table",
      arguments: { address: "0x20020", count: 3, encoding: "ascii" },
      signal,
      localBytes: false,
    });
    expect(run?.ok).toBe(true);
    if (run === undefined || !run.ok) return;
    expect(run.value.result).toMatchObject({
      entries: [
        { target_address: "0x20000", preview_text: "HELLO" },
        { target_address: "0x20008", preview_text: "BYE" },
        { target_address: "0x20010", preview_text: "MENU" },
      ],
    });
    expect(run.value.limitations.join(" ")).toContain("fixups are applied");
  });
});

describe("local byte sources for ROM text tools", () => {
  it("falls back to plain bytes when the format is not recognized", async () => {
    const run = await runLocalRomTool({
      path: join(root, "blob.dat"),
      tool: "search_rom_strings",
      arguments: {
        query: "どう",
        encoding: "sjis-le16",
        terminator_word: 0xffff,
      },
      signal,
      localBytes: false,
    });
    expect(run?.ok).toBe(true);
    if (run === undefined || !run.ok) return;
    expect(run.value.subject).toMatchObject({ format: "file" });
    expect(run.value.limitations.join(" ")).toContain("not recognized");
    expect(run.value.result).toMatchObject({
      mode: "query_search",
      matches: [{ file_offset: 2, text: "どう", terminated: true }],
      source: { mode: "data", reason: "format_not_recognized" },
    });
  });

  it("reads a cue sheet's data track and reports sectors and LBAs", async () => {
    const run = await runLocalRomTool({
      path: join(root, "game.cue"),
      tool: "search_rom_strings",
      arguments: searchArguments,
      signal,
      localBytes: true,
    });
    expect(run?.ok).toBe(true);
    if (run === undefined || !run.ok) return;
    expect(run.value.result).toMatchObject({
      mode: "range_scan",
      matches: [
        { file_offset: 0x10, sector: 0, offset_in_sector: 0x10, lba: 12 },
        {
          file_offset: USER + 0x400,
          sector: 1,
          offset_in_sector: 0x400,
          lba: 13,
        },
        {
          file_offset: USER * 2 + 0x21,
          sector: 2,
          offset_in_sector: 0x21,
          lba: 14,
          text: "かな\nよ",
        },
      ],
      source: {
        mode: "disc-image",
        reason: "requested",
        sector_size: 2048,
        disc: {
          track: 2,
          // Track 01 holds 10 sectors; INDEX 01 is 2 sectors into Track 02.
          first_lba: 12,
          sectors: 3,
          first_sector_in_image: 2,
          header_mismatched_sectors: 0,
        },
      },
    });
  });

  it("groups identical strings with every occurrence", async () => {
    const run = await runLocalRomTool({
      path: join(root, "game.iso"),
      tool: "search_rom_strings",
      arguments: { ...searchArguments, dedupe: true, include_score: true },
      signal,
      localBytes: true,
    });
    expect(run?.ok).toBe(true);
    if (run === undefined || !run.ok) return;
    const result = run.value.result as {
      matches: { text: string; occurrences: number[]; text_score: number }[];
    };
    expect(
      result.matches.map((match) => [match.text, match.occurrences]),
    ).toEqual([
      ["どう", [0x10, USER + 0x400]],
      ["かな\nよ", [USER * 2 + 0x21]],
    ]);
    expect(result.matches[0]?.text_score).toBe(1);
  });
});

describe("local byte source exports and inspection", () => {
  it("exports every match as JSON Lines and refuses to overwrite silently", async () => {
    const output = join(root, "strings.jsonl");
    const exportRun = (overwrite: boolean) =>
      runLocalRomTool({
        path: join(root, "game.iso"),
        tool: "search_rom_strings",
        arguments: {
          encoding: "sjis-le16",
          terminator_word: 0xffff,
          newline_word: 0xfffe,
          min_length: 1,
          require_terminator: true,
        },
        signal,
        localBytes: true,
        exportTo: { path: output, overwrite },
      });
    const first = await exportRun(false);
    expect(first?.ok).toBe(true);
    if (first === undefined || !first.ok) return;
    expect(first.value.result).toMatchObject({
      mode: "range_scan",
      range: { start_offset: 0, end_offset: USER * 3 },
      output: { path: output, format: "jsonl", records: 3 },
    });
    const lines = (await readFile(output, "utf8")).trim().split("\n");
    expect(lines.map((line) => JSON.parse(line).file_offset)).toEqual([
      0x10,
      USER + 0x400,
      USER * 2 + 0x21,
    ]);
    const again = await exportRun(false);
    expect(again?.ok).toBe(false);
    const replaced = await exportRun(true);
    expect(replaced?.ok).toBe(true);
  });

  it("runs pointer and cave tools on plain bytes with file-offset addresses", async () => {
    const caves = await runLocalRomTool({
      path: join(root, "game.iso"),
      tool: "find_code_caves",
      arguments: { min_size: 512, fill_byte: 0, max_results: 1 },
      signal,
      localBytes: true,
    });
    expect(caves?.ok).toBe(true);
    if (caves === undefined || !caves.ok) return;
    expect(caves.value.result).toMatchObject({
      caves: [{ region_name: "DATA", executable: true }],
      source: { mode: "data", sector_size: 2048 },
    });
  });

  it("parses the PC Engine IPL from a cue sheet or an .iso", async () => {
    for (const name of ["game.cue", "game.iso"]) {
      const inspected = await inspectDiscImage(join(root, name));
      expect(inspected.ok).toBe(true);
      if (!inspected.ok) return;
      expect(inspected.value.result.pce_cd_ipl).toMatchObject({
        iplblk: 2,
        iplsta: "0x3000",
        program_name: "TEST GAME",
      });
    }
    const blob = await inspectDiscImage(join(root, "blob.dat"));
    expect(blob.ok).toBe(false);
  });

  it("exports scan_pointer_table manuscript records as JSON Lines", async () => {
    const ptrBin = new Uint8Array(0x30);
    ptrBin.set([0x10, 0x00, 0x20, 0x00], 0x00);
    ptrBin.set([...DOU], 0x10);
    ptrBin.set([...KANA], 0x20);
    const ptrPath = join(root, "ptr.bin");
    const outPath = join(root, "ptr-manuscript.jsonl");
    await writeFile(ptrPath, ptrBin);

    const exported = await runLocalRomTool({
      path: ptrPath,
      tool: "scan_pointer_table",
      arguments: {
        table_offset: 0,
        count: 2,
        pointer_size: 2,
        endian: "little",
        encoding: "sjis-swap16",
        terminator_word: 0xffff,
        newline_word: 0xfffe,
        manuscript_only: true,
      },
      signal,
      localBytes: true,
      exportTo: { path: outPath, overwrite: true },
    });
    expect(exported?.ok).toBe(true);
    if (exported === undefined || !exported.ok) return;
    expect(exported.value.result).toMatchObject({
      entries_scanned: 2,
      output: { path: outPath, format: "jsonl", records: 2 },
    });
    const rows = (await readFile(outPath, "utf8"))
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as { id: string; jp: string });
    expect(rows.map((r) => [r.id, r.jp])).toEqual([
      ["ptr_0000", "どう"],
      ["ptr_0001", "かな\nよ"],
    ]);
  });
});
