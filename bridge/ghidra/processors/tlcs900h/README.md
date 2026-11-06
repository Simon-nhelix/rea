# Toshiba TLCS-900/H language (Neo Geo Pocket)

Language ID: `TLCS900H:LE:32:default`. This is a processor-only snapshot of
[nevesnunes/ghidra-tlcs900h](https://github.com/nevesnunes/ghidra-tlcs900h)
commit `467979627518f1794c25968f277b36122d4b4e91` (MIT; included LICENSE,
copyright 2026 nevesnunes). Only `data/languages` sources are included: the
`.sla` build output, the commented-out `.opinion` example, build files,
screenshots and the upstream emulation/disassembly test scripts are not. The
sources are unmodified. REA selects this language for `ngp` cartridges; there
is no fallback to another processor.

The separate
[ghidra-neogeopocket-loader](https://github.com/nevesnunes/ghidra-neogeopocket-loader)
(commit `88a637de2819eab9e114bec6775d0ed6aa11889a`) declares no license and is
not used. REA's own `ngp` admission maps the cartridge and memory regions from
the Beetle NeoPop memory map (`mem.c`, `rom.h`, `gfx.c`).

## Known limits

- Upstream describes the module as work in progress, tested with Ghidra
  10.3.2. Its disassembly was validated upstream against MAME's disassembler
  and its pcode against ares traces for one CPU test program; REA has not
  repeated those comparisons.
- The `(PC+d16)` memory addressing form (second byte `0x13` after
  `0xC3`/`0xD3`/`0xE3`/`0xF3`, used by `LDAR`) has no constructor, so Ghidra
  stops decoding there. MAME decodes it.
- `JRL` and `CALR` destinations wrap inside the current 64 KiB page in this
  module, while MAME adds the 16-bit displacement linearly. Destinations
  across a page boundary are therefore unverified.
- The compiler spec has no parameter or return registers and an unknown
  stack adjustment, so decompiler output shows explicit return-address stores
  and stack warnings. Flag-dependent conditions can decompile incorrectly.
  Treat pseudocode as provisional and confirm against the listing.
- Interrupt vectors live in RAM (`0x6FB8..`), set by the BIOS and the game;
  REA seeds only the header start PC.

## Rebuild and installation

Use an existing caller-owned Ghidra installation. Copy this entire directory to
its `Ghidra/Processors/ReaTLCS900H` directory, backing up an existing
destination first. Do not also install the upstream module under another
directory: two modules with the same language ID conflict. Compile the
installed source with:

```sh
"$GHIDRA_INSTALL_DIR/support/sleigh" "$GHIDRA_INSTALL_DIR/Ghidra/Processors/ReaTLCS900H/data/languages/tlcs900h.slaspec"
```

Do not compile into the repository or commit generated `.sla` files. Restart
any Ghidra process that had cached its language catalog.

Validation on Ghidra 12.1.4: Sleigh compilation succeeded (warnings only:
one NOP constructor, unsigned comparisons, unused `addr32`/`rel32` tables).
Headless REA analysis of a 1 MiB and a 4 MiB retail cartridge decoded the
header entry flow; the listing matched hand decoding of the instruction bytes,
including `ld XIX,0x20d4ff`, `ld A,(XIX+A)`, `extz WA` and `lda XIX,(XIX+WA)`.
No instruction-set differential or p-code semantic probe has been run.
