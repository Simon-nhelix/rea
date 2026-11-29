import {
  ZIP_PACKAGE_FORMATS,
  type ZipPackageFormat,
} from "./zipPackageFormat.js";

/**
 * Console ROM and console or retro-computer executable formats. Each selects
 * a fixed CPU, load map and memory map; header detection admits some of them.
 * `nds-arm9` is the ARM9 executable view; `nds` names the cartridge archive.
 */
export const CONSOLE_TARGET_FORMATS = [
  "gba",
  "psx-exe",
  "ps2-elf",
  "psp",
  "ps3",
  "xbox",
  "dc-bin",
  "saturn",
  "nds-arm9",
  "md",
  "pce",
  "gc-dol",
  "snes",
  "nes",
  "gb",
  "wsc",
  "n64",
  "ngp",
  "dos-le",
  "pc98-ipl",
  "pc88-ipl",
  "x68k-x",
  "pharlap-exp",
] as const;
type ConsoleTargetFormatName = (typeof CONSOLE_TARGET_FORMATS)[number];

/** Canonical classification of resolved binary targets. */
export const BINARY_TARGET_FORMAT_KINDS = {
  "analysis-database": "database",
  "mach-o": "executable",
  "mach-o-universal": "executable",
  elf: "executable",
  pe: "executable",
  "dos-mz": "executable",
  "dos-com": "executable",
  "raw-binary": "executable",
  "gamecube-dol": "executable",
  ...(Object.fromEntries(
    CONSOLE_TARGET_FORMATS.map((format) => [format, "executable"]),
  ) as Record<ConsoleTargetFormatName, "executable">),
  ...(Object.fromEntries(
    ZIP_PACKAGE_FORMATS.map((format) => [format, "archive"]),
  ) as Record<ZipPackageFormat, "archive">),
  asar: "archive",
  ines: "archive",
  nds: "archive",
  "mega-drive-rom": "archive",
  "japanese-pc-disk": "archive",
  "n64-rom": "archive",
  "godot-pck": "archive",
  unityfs: "archive",
  wxapkg: "archive",
  tar: "archive",
  dds: "archive",
  glb: "archive",
  ktx: "archive",
  ktx2: "archive",
  "ogg-opus": "archive",
  "riff-xma2": "archive",
  bink2: "archive",
  "vulkan-pipeline-cache": "archive",
  uimage: "archive",
  nso: "archive",
  nro: "archive",
  "android-boot-image": "archive",
  "android-dtbo": "archive",
  "android-ota-payload": "archive",
  "android-vbmeta": "archive",
  "android-sparse-image": "archive",
  "ubi-image": "archive",
  iso9660: "archive",
  "qualcomm-mbn": "archive",
  "apple-img4": "archive",
  dmg: "archive",
  pkg: "archive",
  "intel-hex": "archive",
  srec: "archive",
  "esp-image": "archive",
  uf2: "archive",
  dfuse: "archive",
  bflt: "archive",
  "esp-flash-image": "archive",
  fit: "archive",
  "ntfs-mft": "archive",
  "systemd-journal": "archive",
  "auditd-log": "archive",
  "kubernetes-audit-log": "archive",
  plist: "artifact",
  javascript: "artifact",
  uefi: "artifact",
  sqlite: "artifact",
  "windows-shortcut": "artifact",
  "python-pyc": "artifact",
  devicetree: "artifact",
  "esp-nvs": "artifact",
  deb: "artifact",
  "labview-rsrc": "artifact",
  "source-map": "artifact",
} as const;

export type TargetFormat = keyof typeof BINARY_TARGET_FORMAT_KINDS;
type TargetKind = (typeof BINARY_TARGET_FORMAT_KINDS)[TargetFormat];
export type TargetFormatsOfKind<Kind extends TargetKind> = {
  [
    Format in TargetFormat
  ]: (typeof BINARY_TARGET_FORMAT_KINDS)[Format] extends Kind ? Format : never;
}[TargetFormat];

export const BINARY_TARGET_FORMATS = Object.keys(
  BINARY_TARGET_FORMAT_KINDS,
) as readonly TargetFormat[];

/**
 * Console view of each cartridge archive whose bytes a console format also
 * admits. Archive recognition keeps the default interpretation; ROM byte tools
 * select this view to report CPU addresses.
 */
export const CARTRIDGE_ARCHIVE_CONSOLE_FORMATS: Partial<
  Readonly<Record<TargetFormatsOfKind<"archive">, ConsoleTargetFormatName>>
> = {
  ines: "nes",
  "mega-drive-rom": "md",
  "n64-rom": "n64",
};

export const targetFormatsOfKind = <Kind extends TargetKind>(
  kind: Kind,
): TargetFormatsOfKind<Kind>[] =>
  BINARY_TARGET_FORMATS.filter(
    (format): format is TargetFormatsOfKind<Kind> =>
      BINARY_TARGET_FORMAT_KINDS[format] === kind,
  );

/** Formats for which the caller may select the interpretation explicitly. */
export const TARGET_FORMAT_HINTS = [
  "dos-com",
  "raw-binary",
  ...CONSOLE_TARGET_FORMATS,
  "gamecube-dol",
  "esp-flash-image",
] as const satisfies readonly TargetFormat[];

export type TargetFormatHint = (typeof TARGET_FORMAT_HINTS)[number];
