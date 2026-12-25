# The suite's documents

Every page in `docs/`, one line each. The main [README](../README.md) covers setup, the tools and the
commands; [AGENTS.md](../AGENTS.md) the rules for working on the suite.

## Routes, per platform

From an original game to what a port, a decompilation or a recompilation needs.

- [APPLICATIONS.md](APPLICATIONS.md): an ordinary desktop application, from its installer to its code
  and its network traffic (`rea-suite unpack`, the framework, TLS capture), and what is out of scope
  (copy protection, DRM, license checks).
- [PC-WIN32.md](PC-WIN32.md): a 32-bit Windows game onto winrt, from the installer to the first frame.
- [WIN9X-WIN16.md](WIN9X-WIN16.md): the Windows 95, 98 and 16-bit era's traps (installers, CD audio,
  DirectDraw, Glide, palettes, timers, copy protection).
- [DOS-GAMES.md](DOS-GAMES.md): a DOS protected-mode game (Watcom, LE, DOS/4GW), with DOSBox-X as the
  oracle.
- [XBOX-CLASSIC.md](XBOX-CLASSIC.md): an original Xbox game (x86 XBE).
- [XBOX360.md](XBOX360.md): an Xbox 360 game (PowerPC XEX), with Call of Duty 3's lessons and Call of Duty 2's method beside its PC release.
- [PS1.md](PS1.md): a PlayStation game (R3000A, PS-X EXE and overlays).
- [PS2.md](PS2.md): a PlayStation 2 game (R5900 EE, IOP modules, VUs).
- [GAMECUBE-WII.md](GAMECUBE-WII.md): a GameCube or Wii game (PowerPC 750 with paired singles, DOL and
  RELs, disc images), with Dolphin as the oracle.
- [PSP.md](PSP.md): a PSP game (Allegrex MIPS with the VFPU, PRX modules and NIDs, EBOOT.PBP, UMD
  images), with PPSSPP as the oracle.

## Documenting a game

- [RE-ATLAS.md](RE-ATLAS.md): the short map of a game's engine every port keeps ahead of need (one page
  per system, the systems ports usually touch).
- [OLD-ANTICHEAT.md](OLD-ANTICHEAT.md): reading a retired anti-cheat module (its files, how the game loads it,
  how it protects itself), statically and within strict boundaries.

## Tools

- [PORT-TOOLS.md](PORT-TOOLS.md): the suite's own port commands (`pe`, `rmdp`, `bullfrog`, `yetibig`,
  `le`, `frida`, `dosbox`, `pad`, `run`).
- [MEDIA.md](MEDIA.md): game video and audio with `rea-suite media` (FFmpeg and vgmstream, picked by
  the file), the table of formats and the known gaps (Bink 2, CRI USM).
- [DISCS.md](DISCS.md): packed disc images with `rea-suite disc` (CHD, CSO and ZSO, ECM, CCD, a PS1
  EBOOT) and the game discs `rea-suite unpack` opens (a `.zar`, an Xbox disc image, a CHD, a CSO).
- [PLAYSTATION.md](PLAYSTATION.md): the PlayStation tools, the `playstation` command, and what the
  communities use.
- [GAME-ARCHIVES.md](GAME-ARCHIVES.md): Xbox disc images, ZAR and WUA archives, QuickBMS.
- [UNREAL.md](UNREAL.md): Unreal Engine game data with `rea-suite unreal package` (tables, an
  object's properties, a level's actors; packages of Unreal Engine 1, 2, 2.5 and 3, PC and Xbox 360)
  and an Unreal Engine 3 game's Scaleform menus with `rea-suite unreal gfx` (the movies, the placed
  clips with names and boxes, the ActionScript). `rea-suite ue3` is the older name.
- [IDTECH.md](IDTECH.md): id Tech game data with `rea-suite idtech` (pk3, iwd, PAK and WAD archives, a map's
  lumps and entities, MD2 and MD3 models; Doom, Quake 1 to 3, Call of Duty 1 and 2).
- [ACTIVEWORLDS.md](ACTIVEWORLDS.md): Active Worlds family clients (Active Worlds, DeltaWorlds): the route
  (census, RTTI classes, the renderer DLL's interface), the protocol in outline, the files.
- [BUILD.md](BUILD.md): Build engine game data with `rea-suite build` (GRP archives, ART tiles to PNG, a MAP's
  sectors, walls and sprites; Duke Nukem 3D, Shadow Warrior).
- [EPIC-TOOLS.md](EPIC-TOOLS.md): a plan for `rea-suite epic`, an analyzer for Epic Games Store games
  (not built).
- [ANALYZE-EXAMPLES.md](ANALYZE-EXAMPLES.md): `rea-suite analyze` examples on the owner's games (in
  Dutch).
- [LOCAL-MODELS.md](LOCAL-MODELS.md): local models for reverse engineering, a shortlist.
- [REA-KNOWN-ISSUES.md](REA-KNOWN-ISSUES.md): faults found in REA's tools, with their workarounds.

## Research

- [RECOMPILATION.md](RECOMPILATION.md): what static recompilers, decompilations and reimplementations
  already solved, per platform, and what carries over.

## Audits

Dated reports of checks over the whole suite.

- [audits/2026-11-13-gap-analysis.md](audits/2026-11-13-gap-analysis.md): what the suite is missing,
  against the platform's other repositories.
- [audits/2026-11-13-platform-check.md](audits/2026-11-13-platform-check.md): the routes' claims
  checked against their sources, and the platforms not covered yet.
