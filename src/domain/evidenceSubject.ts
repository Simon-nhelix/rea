import { z } from "zod";

import {
  BINARY_ARCHITECTURES,
  CONSOLE_ONLY_ARCHITECTURES,
} from "./binaryTargetTypes.js";
import { CONSOLE_TARGET_FORMATS } from "./consoleRom.js";

export const evidenceSubjectFormatSchema = z.enum([
  "hopper",
  "analysis-database",
  "mach-o",
  "elf",
  "pe",
  "dos-mz",
  "dos-com",
  "raw-binary",
  ...CONSOLE_TARGET_FORMATS,
  "gamecube-dol",
  "zip",
  "ipa",
  "apk",
  "msix",
  "appx",
  "hap",
  "hsp",
  "app-pack",
  "asar",
  "ines",
  "godot-pck",
  "unityfs",
  "wxapkg",
  "uimage",
  "dmg",
  "pkg",
  "plist",
  "javascript",
  "source-map",
  "directory",
  "file",
  "unknown",
  "mach-o-universal",
  "javascript-bundle",
  "entitlements",
  "pyinstaller",
  "node-sea",
  "dotnet-bundle",
  "bun-standalone",
  "deno-standalone",
  "intel-hex",
  "srec",
  "esp-image",
  "uf2",
  "dfuse",
  "esp-flash-image",
  "fit",
  "ntfs-mft",
]);

/** Format-owned architecture declarations shared by Evidence and persisted executions. */
const detectedEvidenceSubjectDeclaration = {
  format: evidenceSubjectFormatSchema.exclude([
    "raw-binary",
    ...CONSOLE_TARGET_FORMATS,
    "gamecube-dol",
  ]),
  architecture: z
    .enum(BINARY_ARCHITECTURES)
    .exclude([...CONSOLE_ONLY_ARCHITECTURES])
    .nullable(),
};

const rawEvidenceSubjectDeclaration = {
  format: z.literal("raw-binary"),
  architecture: z.enum(BINARY_ARCHITECTURES).nullable(),
};

const consoleEvidenceSubjectDeclaration = {
  format: z.enum(CONSOLE_TARGET_FORMATS),
  architecture: z.enum(BINARY_ARCHITECTURES).nullable(),
};

const gamecubeEvidenceSubjectDeclaration = {
  format: z.literal("gamecube-dol"),
  architecture: z.literal("powerpc"),
};

/** Add the complete format-owned declaration to a persistence envelope. */
export const withEvidenceSubjectDeclaration = <
  Shape extends z.ZodRawShape,
  Config extends z.core.$ZodObjectConfig,
>(
  base: z.ZodObject<Shape, Config>,
) =>
  z.discriminatedUnion("format", [
    base.extend(detectedEvidenceSubjectDeclaration),
    base.extend(rawEvidenceSubjectDeclaration),
    base.extend(consoleEvidenceSubjectDeclaration),
    base.extend(gamecubeEvidenceSubjectDeclaration),
  ]);
