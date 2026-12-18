# PS1 games: the route

How to take a PlayStation game from its disc image to what a port, a decompilation or a static
recompilation needs, with the suite's tools in the order they are used. Each step says what its
output decides and feeds next. The tools, the `rea-suite playstation` command and what the community
uses that the suite lacks are in [PLAYSTATION.md](PLAYSTATION.md); this page links them and does not
repeat them. Time to Kill (duke-nukem-ttk, from 2026-11-14) is the first port on this route; most traps
below come from the tools' documentation and the decompilation projects, the rest from that port.

Components: `playstation`, and `decomp` for steps 6 and 7 (`rea-suite select`).

## 1. The disc, as data

```sh
rea-suite disc convert game.chd -o work/game-src/game.cue  # only for a CHD (also .ecm, .ccd, EBOOT.PBP)
sha1sum work/game-src/*.bin                                 # compare with the Redump entry
rea-suite playstation work/game-src/game.cue --project work/game --plan
rea-suite playstation work/game-src/game.cue --project work/game --ghidra
```

- A PS1 disc is a 2352-byte-sector CD: Mode 2 data, often XA audio and video sectors interleaved in
  files, and CD audio tracks. Keep the CUE with every BIN track; a raw BIN alone loses the tracks.
- Compare the track hashes with the [Redump](http://redump.org) entry before anything else, and record
  them in the port's docs. A bad dump makes every later step lie.
- `SYSTEM.CNF` names the boot executable (`BOOT = cdrom:\SLUS_000.00;1`), the stack and the thread
  counts. Without it the BIOS boots `PSX.EXE`; pass `--boot` then.
- Multi-disc games: one project per disc; the executables are often identical, check their hashes.

*Feeds:* `project.json` (the hashes, the inventory, the boot executable), `disc/` and `disc.xml` (the
layout a rebuild needs), the Ghidra project for step 3.

## 2. Identify the executable and its overlays

```sh
jq '.boot_executable, [.executables[] | {path, kind, load, size: .payload_size}]' work/game/project.json
strings -a work/game/disc/SLUS_000.00 | rg -i 'psy-?q|sony computer|lib[a-z]+ ver'
```

- The PS-X EXE header gives the load address, the entry, `gp` and the payload size; the payload starts
  at file offset 0x800. Runtime addresses, executable offsets and disc sectors are three coordinates;
  keep them apart in notes.
- The PsyQ SDK version decides which library signatures apply. Its libraries leave version strings, and
  ghidra_psx_ldr asks for the version at import (Program Information, "PsyQ Version").
- **Overlays.** Most larger games load more code at run time over a fixed region: other PS-X EXEs or
  plain `.BIN`/`.OVL` files on the disc, loaded by the game's own loader. `project.json` lists only the
  files with a PS-X EXE header; the others are found by the code that reads them (step 4 shows the
  load address). Each overlay is imported at its load address with `--overlay PATH@ADDRESS`
  ([PLAYSTATION.md](PLAYSTATION.md#rea-suite-playstation-prepare-a-project)): an overlay block in the boot program.

*Feeds:* the SDK version for step 3, the list of code that is not in the boot executable.

## 3. Ghidra

```sh
rea-ghidra functions --project work/game/ghidra SLUS_000.00 -o work/game/analysis/functions.tsv
rea-ghidra decomp    --project work/game/ghidra SLUS_000.00 0x80012345 -o out.c
rea-ghidra xrefs     --project work/game/ghidra SLUS_000.00 -o out.c -- "MEMCARD"
```

- ghidra_psx_ldr loads the EXE at its address, names the hardware registers, decompiles GTE (the
  geometry coprocessor) instructions through its macro segment, and applies the PsyQ signatures of the
  version found; library functions come out named. Check a few names against their behavior before
  trusting the set: a wrong version names the wrong functions.
- Overlays: `--overlay` adds each one as an overlay memory block at its load address and
  disassembles it from its first byte (a PS-X EXE from its entry); a later one by hand is the same in
  the GUI (the loader's [video tutorial](https://youtu.be/fpijiL1x3Pc)). Ghidra keeps blocks at the
  same addresses apart; a call from the program into the region does not pick one of the overlays
  loaded there by itself, so set such a reference by hand to the overlay meant.
- `rea-suite playstation --ghidra` disables CERT Kaiju's Function Hashing for the import, which throws
  on this processor; other analyzer errors stay as warnings in `logs/ghidra.log`.
- A scan of absolute addresses finds every reader of a global only when the game makes no
  `$gp`-relative accesses: check that, and scan the overlays too (duke-nukem-ttk `docs/research/2026-11-24-subtitles.md`).
- REA does not open PS-X EXEs (REA 7.0.0, 2026-12-01; its MIPS policy, [PLAYSTATION.md](PLAYSTATION.md#rea)): use
  `rea-ghidra` and the Ghidra GUI.

*Feeds:* names and function boundaries for splat (step 6) and a recompiler (step 7), the library
functions a port answers at their API edge.

## 4. Observe the original: PCSX-Redux

```sh
pcsx-redux -portable work/game/redux -iso work/game-src/game.cue -run -gdb -gdb-port 3333
gdb-multiarch -ex 'set architecture mips:3000' -ex 'set endian little' \
  -ex 'target remote :3333'                                  # breakpoints, memory, registers
pcsx-redux -portable work/game/redux -cli -iso work/game-src/game.cue -run -dofile trace.lua
```

- Run with `-portable <dir>` in the work folder so settings, memory cards and save states stay with
  the game's project and out of your home folder.
- PCSX-Redux boots with OpenBIOS when no BIOS is configured. That is enough to observe most games;
  for timing or BIOS-call fidelity give your console's BIOS dump with `-bios`.
- The GDB server (`-gdb`), the web server's REST API (`-webserver`) and Lua (`-dofile`, `-exec`) are
  the scripted routes: breakpoints on a file read show where an overlay is loaded, a memory dump after
  it gives the overlay as loaded, a write watch finds who changes a value.
- **What a run settles**: the order of CD reads up to the first frame, the overlays and their load
  addresses, the BIOS and PsyQ calls actually made, and the frame pacing (VSync callbacks, root
  counters). Those bound the first work of a port.
- `gdb-multiarch` comes with the `build` component on Linux; PCSX-Redux's own debugger windows need
  no GDB.
- **The oracle**: `rea-suite oracle run --target gdb://127.0.0.1:3333 --arch r3000 --regions game.toml`
  reads named regions at sync points (a breakpoint in the game's frame function, say) through the same
  GDB server, for `rea-suite oracle compare` against the port's sequence ([PORT-TOOLS.md](PORT-TOOLS.md#the-oracle-regions-at-sync-points-rea-suite-oracle)). DuckStation
  is the second PS1 oracle, through its own GDB server: `EnableGDBServer = true` and `GDBServerPort`
  (default 2345) under `[Debug]` in its `settings.ini`, then `--target gdb://127.0.0.1:2345 --arch
  r3000`. Two emulators that agree make a difference from the port the port's own. Neither has been
  run with the oracle yet (2026-11-13); both stubs were read in their source.

*Feeds:* overlay load addresses for step 3, the first-frame call list, and the oracle for comparing
the port's runs.

## 5. The media

```sh
jpsxdec -f work/game-src/game.bin -x work/game/media.idx    # index video (STR), XA audio, TIM images
jpsxdec -x work/game/media.idx -a video -dir work/game/media
```

- jPSXdec reads the original sectors, so give it the image, not the extracted files: XA and STR data
  live in Mode 2 Form 2 sectors that a file copy loses.
- An XA clip lasts its sectors / 150 s at double speed with eight channels interleaved; ffmpeg's
  `psxstr` reader decodes it (duke-nukem-ttk `docs/research/2026-11-24-subtitles.md`).
- Formats the game invents (archives, models, levels) need a parser of the port's own; ImHex patterns
  and the code that reads them (step 3) are the route.

*Feeds:* assets the port loads or converts, the formats it must parse.

## 6. Decompilation: splat and objdiff

```sh
cd <decomp project>
splat create_config SLUS_000.00          # a first splat YAML for the PS-X EXE
splat split slus_000.00.yaml              # assembly, data and a linker script
objdiff                                   # GUI: per-function match of the build against the original
```

- `create_config` writes the segments it can infer, with comments on what it could not (the maspsx
  workaround for `INCLUDE_ASM` reordering among them); refine it with the function list from step 3.
- A matching PS1 decompilation needs the compiler the game was built with: one of the GCC 2.x builds
  PsyQ shipped ([decompals/old-gcc](https://github.com/decompals/old-gcc)) and
  [maspsx](https://github.com/mkst/maspsx) in place of PsyQ's ASPSX assembler, plus GNU binutils for
  `mipsel` (`binutils-mipsel-linux-gnu` on Debian). Projects carry these as their own toolchain and
  submodules, as they carry m2c and asm-differ; the suite does not install them
  ([PLAYSTATION.md](PLAYSTATION.md#what-the-communities-use-and-what-the-suite-has)).
- [decomp.me](https://decomp.me) has the PsyQ compiler presets for one function at a time.
- PsyQ library code is linked from the original objects in most projects. For a native build,
  [psyz](https://github.com/Xeeynamo/psyz) replaces the PsyQ libraries with native code (sotn-decomp's
  PC build uses it); it aims at compatibility, not accuracy.

*Feeds:* source that builds back to the original, function by function, which a port compiles natively.

## 7. Static recompilation

What a recompilation of a PS1 executable needs, whichever recompiler is used:

- **The code**: the boot executable and every overlay at its load address (steps 2 to 4), the
  function list from Ghidra or splat as seeds, jump tables found.
- **The hardware the code touches**: GPU (GP0/GP1 command lists), SPU, CD-ROM controller, GTE, DMA,
  root counters, interrupts. A port answers them at a layer, or answers the PsyQ libraries at their
  API edge (`libgpu`, `libcd`, `libspu`) so the hardware is never reached; the signatures of step 3
  name that edge.
- **Seek timing**: libcd's `CdControl` gives a completion that arrives while it runs to the old
  sync callback, so a near seek takes at least Beetle's 20000 cycles, kept out of a fast disc speed's
  division; the paused drive's restart may still scale, so loading stays fast (Time to Kill #150, reproduced
  8 of 8, 2026-11-26).
- **Recompilers**: [psxrecomp](https://github.com/RetroPortingToolKit/psxrecomp) (to C, PolyForm Noncommercial;
  alpha releases with a Windows CLI since v0.3.x, 2026-11) and [RecompOne](https://github.com/BlackLabelHQ/RecompOne)
  (to C#, MIT; source only). Both are taken by a port as its own dependency; the suite does not build them. What each solves and how (overlays
  captured and compiled at run time, the BIOS recompiled, frame rate above the guest's VBlank) is in
  [RECOMPILATION.md](RECOMPILATION.md).

### PSXRecomp's debug server

A PSXRecomp runtime carries a debug server: one JSON object a line over TCP on 127.0.0.1
(`{"cmd": "ping"}`, the reply one line with `"ok"`), about 400 commands (`frame`, `read_ram`,
`write_ram`, `get_registers`, `press`, `screenshot`, the GPU, SPU, CD-ROM and DMA states and
traces). duke-nukem-ttk's `tools/psx_debug.py` sends one command and prints the reply. What trips a
first session (Time to Kill, 2026-11-14):

- A Release build's server is off unless `PSX_DEBUG_SERVER=1`, and a connection to it then hangs
  instead of being refused: it looks like a hung game.
- `{"cmd": "read_ram", "addr": "0x80000000", "len": 2097152}` (`0x200000`) returns all of RAM in one
  hex line: the quick way to find where an overlay loads (search RAM for the file's bytes, also
  without its first word, which the game may overwrite).
- From WSL, a Windows build's server answers on 127.0.0.1, but `timeout` does not stop the Windows
  process: send `{"cmd": "quit"}`, or use `taskkill.exe`.
- `press` takes the pad word active-low (Start is 0xFFF7); menus want about 30 frames held at the
  uncapped rate. `screenshot` is the game's picture, `present_shot` the window's frame with the
  overlay.
- `--headless` needs no display at all: leave xvfb out (under it the game exited after about 35 s
  without a log line), unset `DISPLAY` and `WAYLAND_DISPLAY` and give an empty `XDG_RUNTIME_DIR`.
  `<game> --help` starts the game: read the runtime's flags in its source.

A paced run, past the title and into a level, is a script for `rea-suite playstation drive` (from
duke-nukem-ttk's `tools/drive.py`, same format): one `<seconds> <step>` a line, the steps first-pad
presses (`start 30`, `cross+square`), `host-button a` and `host-key Return` (SDL events, as a
player's; `host-button back down` and `host-button back up` send one edge, so steps at one time
hold a chord of host buttons, such as an SDK's View+LB+RB, that the guest pad line never reaches), `host-text <text>` (the rest of the line, spaces and `#` kept, typed as one SDL text
input event: 1 to 255 UTF-8 bytes, checked when the script is read; Return is a `host-key` step of
its own, and the server's `"ok": false` stops the run with exit 1), `read <addr> <bytes>`, `write <addr> <hex byte>`, `raw <json>` and `wait <addr> <hex
byte> [timeout]`, which polls until the game's state is reached and shifts every later step by the
time waited, so the script keys on the game rather than the clock. The port comes from `--port`
or `REA_PSXRECOMP_PORT`, the host from `--host` or `REA_PSXRECOMP_HOST` (127.0.0.1); `--plan`
prints the parsed steps without connecting; every reply is logged as a `drive:` line.

```sh
PSX_DEBUG_SERVER=1 <game> --debug-port 4500 ... &
rea-suite playstation drive work/runs/title-to-level.txt --port 4500 > work/runs/drive.log
```

The server has no breakpoints and no pause (upstream removed `pause`, `step` and `run_to_frame`;
`host_pause` stops the server too, as the game's main thread pumps it). `rea-suite oracle run
--target psxrecomp://127.0.0.1:PORT` reads it anyway: `frame=N` sync points from the runtime's
frame history (four regions of 128 bytes, recorded every frame), `t=` ones live
([PORT-TOOLS.md](PORT-TOOLS.md#the-oracle-regions-at-sync-points-rea-suite-oracle)). A Release
build (`PSX_NO_DEBUG_TOOLS`) records no frame history, so a port that wants `frame=` sync points
keeps a build without it for its oracle runs.

## 8. Patching and rebuilding the CD

```sh
mkpsxiso work/game/disc.xml -o work/patched.bin -c work/patched.cue
```

- `disc.xml` keeps the file order and LBAs of the original; changing a file's size moves those after it.
  Check the LBAs the game reads directly (some read sectors, not files; `rea-suite playstation
  lba-table` finds a table of them, [PLAYSTATION.md](PLAYSTATION.md#rea-suite-playstation-lba-table-a-games-tables-of-disc-files)),
  XA and CD audio, and compare the rebuilt image's unchanged files with the original hashes.
- Patch code by assembling into the executable at its file offset (load address minus the header's
  address, plus 0x800). armips is not in the suite ([PLAYSTATION.md](PLAYSTATION.md#what-the-communities-use-and-what-the-suite-has)).

## Outputs, kept where they belong

| Output | Where |
|---|---|
| images, extracted tree, project, emulator portable folder, dumps, media | the port's work folder (never git) |
| hashes, overlay table, first-frame list, decisions with evidence | the port's docs/ (no game bytes) |
| names | the port's Ghidra project; splat's `symbol_addrs.txt` in a decompilation |
| tool fixes and generic traps | this suite (PLAYSTATION.md, this page) |

## Still missing

- A PS1 profile in REA (open_binary refuses PS-X EXEs): [REA #6746](https://github.com/morluto/rea/issues/6746).
- armips, maspsx, m2c and asm-differ as installed tools: none has a release for every platform (armips:
  Windows x86 only; maspsx: none of its own); see issue [#17](https://git.falcon-net.nl/FalconNL93/rea-suite/issues/17).
