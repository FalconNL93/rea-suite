# 32-bit Windows games on winrt: the route

How to take a 32-bit Windows game (a PE32 for i386, about 1997-2010) from its installer to a native
port on winrt, the owner's runtime that runs the game's own executable on Linux, macOS and Windows
without Wine: an x86 interpreter and static recompiler, Win32 and DirectX answered in host code, SDL3
underneath. Each step says what its output decides and feeds next. Rogue Spear (games/rogue-spear,
R6BO) took this route first, then Yuri's Revenge (games/cnc); Lost: Via Domus is on it now. The traps
particular to Windows 95 and 98 games, and to 16-bit Windows, are on their own page:
[WIN9X-WIN16.md](WIN9X-WIN16.md).

This page is the route only. Detail has one owner elsewhere, and this page links to it:

- The port's process (the checklist, starting a session, research first, the SDK, releases, achievements,
  and every port's lessons): master-server's `docs/PORTING.md`, "The route" and "Lessons".
- The runtime, what it answers and how to embed it: winrt's `README.md` and `docs/` (Direct3D 8 in
  `d3d8.md`, MFC 4.2 in `mfc42.md`, PhysX 2.x in `physx.md`, a game's launcher dialog in `launchers.md`,
  render backends, content layers, and the dated research pages).
- The suite's tools: the README's [Porting old games](../README.md#porting-old-games) (Wine, rr, perf,
  Tracy), [FunctionID for Visual C++ 6.0](../README.md#functionid-for-visual-c-60),
  [Imports by ordinal](../README.md#imports-by-ordinal-mfc42-and-others),
  [SteamStub](../README.md#steamstub), and [PORT-TOOLS.md](PORT-TOOLS.md) (`rea-suite pe`, `frida`,
  `run`, `pad`).
- Other Win32 recompilations and what they solved: [RECOMPILATION.md](RECOMPILATION.md), "Static
  recompilers for x86 PC and DOS".

## 1. The installer, unpacked as data

```sh
mkdir -p ~/Games/<game>/installer ~/Games/<game>/extract
cd ~/Games/<game>/extract && innoextract -s -d . ../installer/setup_<game>.exe   # Inno Setup (GOG)
unshield x ../installer/data1.cab                                                  # InstallShield 5 and later
```

- Unpack without running the installer, into an empty folder of its own; treat the result as untrusted
  data. The README's "Tools by task" lists innoextract, unshield, cabextract and msitools.
- A retail disc's 16-bit `SETUP.EXE`: [WIN9X-WIN16.md](WIN9X-WIN16.md), "Installers".
- A Steam executable may be wrapped by SteamStub: check first, and unwrap only with the owner's permission
  (the README's "SteamStub").
- Record the installer's hash and each executable's and DLL's hash in the port's docs. The game's folder
  stays read-only for the port.

*Feeds:* the executable and the DLLs the game ships, for step 2.

## 2. Identify the executable

```sh
diec game/Game.exe                                   # compiler, linker, packer, protector
rea-suite pe info game/Game.exe --imports --exports  # base, relocations, entry, sections, imports, TLS
```

- The compiler decides the FunctionID set and the runtime: MSVC 6 for most games around 2000 (Rogue
  Spear), MSVC 8 for Lost: Via Domus (2008), whose C runtime comes from `MSVCR80.DLL`.
- A fixed base without relocations loads where it was linked, which winrt's loader expects.
- A packer or protector (SafeDisc, SecuROM, SteamStub) stops the route here until it is removed; see
  [WIN9X-WIN16.md](WIN9X-WIN16.md), "Copy protection".
- **PECompact 2** (CoD2's Steam build, whose stub also loads `steam.dll` and calls `SteamStartup` before the
  game starts) is undone by running the stub itself to the original entry point, never by unpacking its
  format by hand. The product is winrt's `wrt::win32::UnpackToEntry` (`win32/pe_unpack.h`), which a port calls
  on the player's own file at first start; cod2's `tools/re/unpack_pec2.py` (Unicorn) was the prototype, and
  the two give identical bytes. What made that work:
  - Answer the stub's imports with hooks at addresses of their own. Keep the hook base off any 32-bit value
    that occurs in the image (CoD2 has `0x7E000000` as data, so the hooks moved to an odd offset), or a data
    word looks like a resolved import.
  - Record the import table from the stub's own writes (a memory-write hook, on from its first
    `LoadLibraryA`/`GetModuleHandleA`), not by searching the image for hook values: a search finds chance
    matches.
  - The stub writes the table more than once. Keep only the runs the code refers to, and drop duplicates and
    strays.
  - Zero the stub in the output (for CoD2, all of `.rsrc` after the resources), and zero its extra stores of
    resolved addresses by their exact values, never by an address range: code bytes such as `8b 88 fc 7f`
    look like an address.
  - Answer the Steam calls (`SteamStartup`, `SteamIsAppSubscribed` with the app id, `SteamCleanup`, then
    `FreeLibrary`) so the stub goes on as if Steam ran. Check the result against a known hash.

*Feeds:* the size of the job, the FunctionID set for step 3.

## 3. Ghidra

```sh
rea-ghidra analyze --project <port>/re/ghidra --name <port> game/Game.exe
rea-ghidra functions --project <port>/re/ghidra Game.exe > functions.tsv
```

REA opens a PE itself, so its MCP tools work too (`open_binary`, `inspect_pe_imports`, `xrefs`,
`batch_decompile`); a large executable's first import is started deliberately under `heavy run`, as
master-server's PORTING.md says. Attach a Visual C++ 6.0 FunctionID set built from your own copy of the
libraries (the README's recipe) for an MSVC 6 game; Ghidra's own sets cover later compilers. Name what
the census finds in the port's own project, so it survives (`--project`).

*Feeds:* the function list (the recompiler's seeds), names, and the call sites the census counts.

## 4. The census: the whole import gap at once

List every import of the executable and of every DLL the game ships, and compare them with what winrt
registers, all at once rather than one refusal per run:

```sh
rea-suite pe imports game/Game.exe --used > work/imports.txt         # used IAT slots only
rea-suite pe imports game/Game.exe --dll d3d9.dll                    # every call site of one DLL
```

A port on winrt also has its own check against the runtime's registry (Lost's `lost-via-domus --check`).
Order the gap by when the game reaches it: the C runtime's start-up before `main`, the engine's start,
the window and the first frame, input and sound, movies, the first level, and what is never needed
(online services turned off). Lost: Via Domus is the worked example (its `docs/census.md`): 388 imports
from 22 DLLs, 261 not answered on 2026-11-12. Three censuses go beyond the import table:

- **The CPU.** `rea-suite census isa` counts the instructions by extension (x87, MMX, 3DNow!, SSE to
  SSE4.2, AVX and later) and mnemonic, names the functions with the most SIMD, and lists the CPU-dependent
  paths ([below](#cpu-and-vendor-dependent-paths)). A game built with `/arch:SSE` uses SSE without asking
  CPUID. Lost has about 110,000 of 1.08 million instructions using XMM or MMX registers, SSE1 and MMX
  only, which made SSE winrt's largest item for it, ahead of Direct3D 9. Rogue Spear, an MSVC 6 game, is
  x87 only. Call of Duty 2 (2026-12-01) is x87 (48,000 instructions in SP), with SSE in its renderer
  (203; its skinning was what made it CPU-bound) and the MSVC 7.1 C runtime's SSE2 math in every image.

  ```sh
  rea-suite census isa game/Game.exe --functions re/functions.tsv             # text report
  rea-suite census isa game/renderer.dll --functions re/renderer.tsv --json   # rea-isa-census/1
  ```

  Give Ghidra's function list (`rea-ghidra functions`, with sizes): then only function bodies count. The
  scan is a linear sweep of the code sections, and without bodies it also decodes the data MSVC keeps
  there: in CoD2's renderer 518 of 721 "SSE" instructions were switch tables (`0f 10 11 ...` reads as
  `movups`). It works on 64-bit images and on ELF files too (an ELF's symbols give the bodies).

- **COM interfaces.** One import (`Direct3DCreate9`) hides hundreds of methods. `rea-suite pe census`
  lists them by interface and slot, and `rea-suite census diff` against winrt's answers gives the
  methods still to answer ([census.md](census.md)). Count the calls by
  vtable offset through the object the game keeps (Lost: 804 calls on `IDirect3DDevice9` from 147
  functions, constant uploads second only to render states, `SetStreamSourceFreq` meaning instancing).
  The counts decide whether a fixed-function layer is enough; for Lost it was not.
- **Middleware.** PhysX 2.x is a handful of imports and a vtable surface behind them: Lost's physics
  module makes 111 virtual calls at 48 offsets, plus the character controller. The PhysX 2.6.4 headers
  give the layout (a reference copy in the work folder, never in git); winrt's `docs/physx.md` owns the
  layer.

Declare an import "never called" only with evidence: xrefs to its thunk, or a trace. A guest C runtime
and MFC bring hundreds of imports the game never calls.

*Feeds:* winrt's work list in the order the game needs it, and the decisions only the owner makes
(which runtime piece, which engine behind it).

### CPU and vendor-dependent paths

Before porting, find what the game does differently by CPU, so the runtime's answers choose the path you
want. The census lists, per site and with the function it lies in:

- **CPUID**: the leaf (from the code just before it) and the feature bits the code after it tests
  (`leaf 0x1; tests edx bit 25 SSE`), or `stores` when it keeps the registers to test elsewhere. Follow a
  stored result with `rea-suite pe refs <exe> <the global>` or Ghidra. MSVC's C runtime has its own probe
  (`___sse2_available_init` in CoD2), which picks its SSE2 `memcpy` and math.
- **Vendor checks**: the strings `GenuineIntel`, `AuthenticAMD` and the other vendors' (where they are and
  the code naming them), and immediates that compare with their four-byte parts (`cmp ebx, 0x756e6547`,
  "Genu"). A 3DNow! path or an "Intel only" tuning hides behind them.
- **RDTSC, RDTSCP and XGETBV**: timing loops and CPU-speed calibration (a game measuring the clock against
  `Sleep` misbehaves on a fixed or variable host rate), and the OS check before AVX.

What the runtime reports decides which path runs. winrt reports a Pentium II (FPU, TSC, CX8, CMOV), and a
port turns on MMX or SSE when it wants that path (winrt's `cpu/features.h`), so CoD2's SSE2 runtime paths
and any AMD-only path never run there. A port that reports more must run those instructions first, and
fast (winrt's pitfalls study, 2026-12-01).

### The ISA census against winrt's (CoD2, 2026-12-01)

winrt's recompiler writes its own census of the instructions it analyzed (`wrt_recomp_census`,
`tools/recomp_census.py`, winrt b9d622a), with Zydis's extensions; the suite's uses Capstone's groups. On
CoD2's SP and MP executables (unpacked) and `gfx_d3d_x86_s.dll`, with the port's Ghidra lists for bodies
(winrt's CMOV and RDTSC are counted as base, as its tool does; winrt's rows by distinct address):

| Image | Instructions: sweep / bodies / winrt | x87 | SSE | SSE2 |
|---|---|---|---|---|
| CoD2SP | 501,570 / 367,341 / 394,454 | 54,612 / 47,778 / 48,054 | 9 / 5 / 6 | 454 / 453 / 378 |
| CoD2MP | 574,286 / 420,203 / 442,715 | 47,136 / 41,307 / 39,998 | 18 / 5 / 4 | 454 / 453 / 378 |
| renderer | 367,411 / 282,178 / 272,918 | 23,679 / 19,039 / 17,775 | 721 / 203 / 175 | 516 / 511 / 514 |

- At every address both decoded (393,843, 441,925 and 272,823) the extension is the same, except one
  `lcall` winrt calls invalid.
- The rest is coverage. The sweep alone counts data in `.text` (above). Ghidra's bodies miss code winrt
  reaches (37,000 base instructions in SP). winrt misses code reached only through pointers it did not
  follow: the C runtime's SSE2 math (`FUN_0056794e`, 74 in SP) and the renderer's SSE `memmove` and
  `memcpy` (28), all behind the C runtime's CPUID probe, so they do not run under winrt's CPUID anyway.
- Sweep-only rarities are data: the renderer's 3DNow! (`pi2fw`) and the `fisttp` (SSE3) in MP and the
  renderer lie outside every function body; so do 134,000 of SP's swept instructions, mostly base.

So for "what does this image need" the two agree; for "how much of it the recompiler covers" use winrt's
census, which also says inline, ExecOne or interpreter per site.

## 5. The first stop, and the next

Run the game on winrt headless, with a trace switch for the calls it makes, on a runtime that stops at
each unknown import or method with its name and its caller. Fix the stops one at a time against a run
of the original (step 6). Theme Park on winrt's core reached its title screen through 13 such stops,
each a matter of minutes. An MSVC game also needs its C++ exceptions to work through guest frames
(`RaiseException`/`RtlUnwind`) and its faults handed to its own `__try` handlers: Rogue Spear has 13
`__try` frames and about 2,400 C++ ones (its `docs/00-overview.md`).

*Feeds:* the first frame, then the menu, then a level.

### Console achievements left in a PC build

A PC build of a console game often still calls the console's achievement and presence natives,
answered by one shared stub. Lost's scripts call the same natives on the PC as on the Xbox 360
(unlock, presence mode, context, property); on the PC all four point at one `xor eax, eax; ret`
(the Lost port, 2026-11-13). To find and answer them:

1. In the console build, find the unlock: the callers of `XUserWriteAchievements` (its own thread
   in Lost), up to the script native that queues it. `rea-suite xbox360 spa` gives the achievement
   and context ids from the title's SPA.
2. In the PC build, find the same natives by the script VM's registration (their names or their
   order in its table) and check that they point at one stub:
   `rea-suite pe refs game/Game.exe <stub> --data` lists every data slot holding the stub, with
   how many code pointers stand beside it (the native table). `pe rtti --slots` shows the same for
   vtables.
3. Patch the slots where the script VM is created, putting the port's own functions there, and
   stop the game when a slot no longer holds the expected stub: a changed executable is then
   never patched silently. The ids come straight from the scripts, with nothing matched between
   the two builds.

## 6. The oracle: the original under Wine, or on Windows

- **Wine on Linux** runs the original and logs every call into its DLLs (`WINEDEBUG=+relay,+seh`), file
  and registry access (`+file,+reg`) and which DLLs load (`+loaddll`): the README's "Tracing the
  original binary". Use a Wine prefix per game in `work/`. The suite's Wine runs 32-bit games through
  its new WoW64 mode, no i386 multiarch.
- **Windows** runs the real thing: Process Monitor, `rea-suite run` (a scripted, bounded run with
  captures), `rea-suite frida` (passive observers of import and COM calls), `rea-suite pad`
  (PORT-TOOLS.md).
- **The CPU's semantics** have their own oracle in winrt: instructions recorded on a real x86 CPU
  (`tools/x86_oracle/`), checked by its tests, x87 under six control words. A new instruction family
  (Lost's SSE) gets recorded cases before the interpreter and the recompiler implement it.
- **A fault in generated code**: winrt's per-function switch runs functions interpreted or recompiled
  and compares state that ignores timing (master-server's PORTING.md, "Lessons").

*Feeds:* what each stop should have answered.

## 7. Per-port lessons

Short pointers; each port's repository keeps the detail.

- **Rogue Spear** (MSVC 6, DirectDraw 4 and Direct3D 3, x87): the static recompiler made the main menu
  come up in 8 s instead of 18 and the game run at 40 fps instead of 12 on an M4 Pro (2026-10-19);
  writing out the hot x87 instructions took a level from 28 to 94 fps on Windows. Options through hooks
  on the game's own options wrapper, not an emulated registry key. Its traps from the Win9x era (CD
  music, timers, DirectDraw) are on [WIN9X-WIN16.md](WIN9X-WIN16.md). Its docs `03-recompiler.md` and
  `05-running.md`.
- **Lost: Via Domus** (MSVC 8, Direct3D 9 with shader model 3, PhysX 2.6.4, SSE): the census above.
  Owner's decisions: PhysX 2.x is winrt's layer for every game, on Jolt Physics behind winrt's own
  interface; the Xbox 360 release is only a reference for achievements and presence. Its docs
  `census.md` and `research/2026-11-12-route.md`; winrt's `docs/2026-11-12-d3d9-shaders.md`.
- **Alan Wake II and Alan Wake Remastered** are 64-bit and not on winrt: a verified copy of the original
  with the port's code linked in and the game's DLLs loaded from the player's folder. Their lesson for
  any Direct3D 12 game is the SDK's attach: the port hands `gm_d3d12_attach` the game's
  `CreateDXGIFactory1` (Alan Wake II) or `CreateDXGIFactory` (Remastered) import slot before the swap
  chain exists, and the SDK hooks the chain's present and resize (master-sdk's `sdk/docs/INTEGRATION.md`,
  "Attach"). The factory was made on the render thread before the first tick, so the attach had to come
  at start-up. Remove EOS by master-server's `docs/PORTING-EOS.md`.
- **Call of Duty 2** (MSVC 7.1, Direct3D 9, IW engine): PECompact 2 above. To find what a menu text field
  accepts (CoD2's profile name): the item type is in the game's own `menudefinition.h`
  (`ITEM_TYPE_VALIDFILEFIELD` is 16); find the edit field's key handler by its compare of the item type with
  the numeric field's (9) next to a digit range (`0x30`/`0x39`). The compare with 16 calls the character
  filter (CoD2: `A-Z a-z 0-9 _ -`), and the menu file's `maxchars` gives the length. Engine facts (the master,
  authorize and handshake, the parsers) are on master-server's `docs/ENGINES-IW2.md`.
- **Max Payne** (paused): SteamStub; a menu that reads keys only through a `WH_KEYBOARD` hook
  (master-server's PORTING.md, "Lessons").

## 8. Profiling the port

Where the time goes in a recompiled or translated game, named in the original's functions. How to test
performance across machines (the tiers, frame-time metrics, regressions, `./ci hw run --profile`) is
ci-images' `docs/research/2026-12-01-performance-testing.md`; this is the reverse-engineering side.

```sh
perf record -e cpu-clock --max-size 200M -o /tmp/port.data -- ./cod2sp   # flat samples (WSL2: no -g)
perf report -i /tmp/port.data --stdio --sort sym | head -40              # wrt::gen::F_<guest VA> = recompiled code
rea-suite pe disasm game/Game.exe 0x5666e9 --function --functions re/functions.tsv | head -1  # its name
samply import /tmp/port.data                       # the same samples in the Firefox Profiler
rm /tmp/port.data
```

- **Generated code ahead of time.** winrt's recompiler names each function after the guest address it
  came from: `wrt::gen::F_00401000(wrt::cpu::Cpu&)` (14,584 of them in CoD2 SP's Linux build). A sample
  there is a guest function: look its address up in the port's function index (`rea-suite functions
  re/functions.json find`), with `rea-suite pe disasm --function` and a Ghidra list, or in Ghidra. A build
  that keeps its symbol table is enough; it needs no debug info.
- **The interpreter.** Samples in `wrt::cpu::` functions do not say which guest code ran. winrt's
  `<GAME>_INTERP_PROFILE` does: `tools/interp_profile.py` lists the guest functions the interpreter ran,
  why it was entered there, and the forms generated code handed to `ExecOne`, named with the suite's
  function index (`--names`). Its `--seeds` feeds the code the recompiler never saw back to it. The ISA
  census above tells in advance which extensions will land there.
- **Code generated at run time** (a JIT, a dynamic translator such as FEX or Box64, an interpreter's
  trampolines) has no symbols. The runtime writes `/tmp/perf-<pid>.map`, a text line per function: start
  and size in hex, then the name. perf and samply read it when they report, as long as the process's map
  file is still there. Name the entries after the guest (`guest_5666e9 FUN_005666e9`) and a report reads
  in the game's names. jitdump files (`perf inject --jit`) add the generated code itself, for perf's
  annotate.
- **WSL2** (checked 2026-12-01: kernel 6.18.58.1-microsoft-standard-WSL2, perf 7.0.14,
  `perf_event_paranoid` 2, the host left as it is): `perf stat` and flat sampling (`-e cpu-clock` or
  `cycles:u`) work, and so does naming code from a perf map file: a function in anonymous executable
  memory, named only in `/tmp/perf-<pid>.map`, took 96% of the samples under its map name. Every call graph (`-g`, `--call-graph fp`, `--call-graph dwarf`) fails with "Failure to open
  any events for recording", and `samply record` refuses below `perf_event_paranoid` 1, a host setting we
  do not change. A flat profile ranks guest functions by their own time, which is most of what a port
  needs; take call stacks on the Steam Deck or a bare-metal Linux, or from Tracy zones. `samply import`
  opens a flat `perf.data` in the Firefox Profiler, and hotspot reads it too.
- **Spare the SSD.** Record to `/tmp` (a tmpfs here), bounded (`--max-size`, `-z` for zstd), keep the
  report's text and the run's settings, and delete the recording.
- **CPU limits without touching the host.** ci-images' `./ci hw run --profile <name> -- <command>` runs a
  command in a container with a machine profile's cores and memory and records the settings
  (`hw-settings.json`). Cores and memory only: clocks, caches and the GPU need the real device.

## Outputs, kept where they belong

| Output | Where |
|---|---|
| installer, extracted tree, traces, runs, generated code | the port's work folder (never git) |
| hashes, the census, decisions with evidence | the port's docs/ (no game bytes) |
| names | the port's Ghidra project or REA session |
| runtime behavior (Win32, DirectX, CRT, PhysX) | winrt |
| engine facts | master-server's ENGINES-*.md |
| tool fixes and generic traps | this suite (this page, PORT-TOOLS.md) |

## Sources (read 2026-11-13; the ISA census and profiling 2026-12-01)

- winrt `recomp/census.h`, `tools/recomp_census.py`, `docs/recompiler.md` (b9d622a), `src/cpu/features.h`,
  `tools/interp_profile.py`; its pitfalls study (`docs/research/2026-12-01-pitfalls.md`, branch
  docs/pitfalls-research).
- ci-images `docs/research/2026-12-01-performance-testing.md` (e6e639c); perf-inject(1); samply 0.13.1's
  `record --help`.
- master-server `docs/PORTING.md` ("The route", "Starting a port", "Lessons").
- winrt `README.md`, `docs/physx.md`, `docs/2026-11-04-gap-research.md`.
- rogue-spear `docs/00-overview.md`, `03-recompiler.md`, `05-running.md`.
- lost-via-domus `docs/00-overview.md`, `census.md`, `research/2026-11-12-route.md`.
- alan-wakeii `docs/11-sdk-runtime.md`; alan-wake-rm `docs/00-overview.md`,
  `research/2026-11-11-runs.md`; master-sdk `sdk/docs/INTEGRATION.md`.
