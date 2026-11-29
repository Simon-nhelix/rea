import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { expect, it } from "vitest";

import { scanCanonicalArtifactInventory } from "../../tests/fixtures/artifactInventory.js";
import {
  createTestTempDirectory,
  createTestTempFile,
} from "../../tests/fixtures/temporaryDirectory.js";
import { parseBinaryTarget } from "../application/BinaryTargetResolver.js";
import {
  d88FromLinear,
  FLOPPY_2HD,
  raw2hdFloppy,
  SAMPLE_FILE_BYTES,
} from "../domain/japanesePcDisk.fixture.js";
import { ArtifactResourceScope } from "../resources/ArtifactResourceScope.js";
import { extractArtifact } from "./extraction/ArtifactExtraction.js";

it("inventories the files of a D88 floppy with their source ranges", async () => {
  const path = await createTestTempFile(
    "rea-japanese-pc-disk-",
    "game.d88",
    d88FromLinear(raw2hdFloppy(), FLOPPY_2HD),
  );
  expect(await parseBinaryTarget(path)).toMatchObject({
    ok: true,
    value: { kind: "archive", format: "japanese-pc-disk" },
  });
  const snapshot = await scanCanonicalArtifactInventory(path);
  expect(snapshot.manifest.root_format).toBe("japanese-pc-disk");
  expect(snapshot.coverage.status).toBe("complete");
  expect(
    snapshot.occurrences.find((row) => row.logical_path === "."),
  ).toMatchObject({
    artifact_kind: "container",
    format_metadata: {
      kind: "japanese-pc-disk",
      container: "d88",
      disks: [{ image: "assembled", file_system: { file_count: 4 } }],
    },
  });
  const row = (logicalPath: string) =>
    snapshot.occurrences.find((entry) => entry.logical_path === logicalPath);
  expect(row("disk.img")).toMatchObject({
    source_location: null,
    format_metadata: { role: "disk-image", image_offset: 0 },
  });
  expect(row("files/README.TXT")).toMatchObject({
    source_location: {
      offset: 0x2b0 + 11 * (16 + 1024) + 16,
      length: SAMPLE_FILE_BYTES.readme.length,
    },
    format_metadata: { role: "file", image_offset: 11 * 1024 },
  });
  // The file spans two sector records, so it has no single source range.
  expect(row("files/日本.DAT")).toMatchObject({
    source_location: null,
    format_metadata: {
      file: { path: [{ text: "日本.DAT", raw_hex: "93fa967b2e444154" }] },
    },
  });
  expect(row("files/SUB/INNER.BIN")?.format_metadata).toMatchObject({
    file: { path: [{ text: "SUB" }, { text: "INNER.BIN" }] },
  });
});

it("reports unknown coverage when a D88 track is short", async () => {
  const path = await createTestTempFile(
    "rea-japanese-pc-disk-",
    "protected.d88",
    d88FromLinear(raw2hdFloppy(), FLOPPY_2HD, { shortTracks: [3] }),
  );
  const snapshot = await scanCanonicalArtifactInventory(path);
  expect(snapshot.coverage.status).toBe("unknown");
  expect(
    snapshot.occurrences.find((row) => row.logical_path === "tracks/c01h1.bin"),
  ).toMatchObject({
    format_metadata: {
      role: "track",
      track: { cylinder: 1, head: 1, sectors: 5 },
    },
  });
});

it("extracts the files of a raw 2HD dump", async () => {
  const image = raw2hdFloppy();
  const directory = await createTestTempDirectory(
    "rea-japanese-pc-disk-extract-",
  );
  const inputPath = join(directory, "game.hdm");
  await writeFile(inputPath, image);
  const resourceScope = new ArtifactResourceScope();
  try {
    const out = await extractArtifact({
      inputPath,
      inputFormat: "japanese-pc-disk",
      outputRoot: join(directory, "out"),
      environment: process.env,
      integrityPolicy: "fail",
      resourceScope,
    });
    const read = (path: string) => readFile(join(out.output_root, path));
    expect((await read("disk.img")).equals(image)).toBe(true);
    const expectFile = async (path: string, bytes: Uint8Array) => {
      expect((await read(path)).equals(bytes)).toBe(true);
    };
    await expectFile("files/日本.DAT", SAMPLE_FILE_BYTES.nihon);
    await expectFile("files/FRAG.BIN", SAMPLE_FILE_BYTES.fragment);
    await expectFile("files/SUB/INNER.BIN", SAMPLE_FILE_BYTES.inner);
  } finally {
    await resourceScope.close();
  }
});
