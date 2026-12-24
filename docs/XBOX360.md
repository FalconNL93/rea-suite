# Xbox 360 games: the route

How to take an Xbox 360 game (2005-2013: a big-endian PowerPC executable, `default.xex`, on an XGD2 or
XGD3 disc) from its disc image to what a static recompilation needs, with the suite's tools in the order
they are used. Each step says what its output decides and feeds next. Call of Duty 3 took this route
first (games/cod3, 2026-10 to 2026-11); its lessons are in the steps, and the detail stays in its own
repository and in the fork games/rexglue-sdk (`docs/xbox360-titles.md`).

What lies around this page:

- The original Xbox, for comparison: [XBOX-CLASSIC.md](XBOX-CLASSIC.md) (x86, so it goes onto winrt
  instead).
- Disc and container tools: [GAME-ARCHIVES.md](GAME-ARCHIVES.md) (`rea-suite zar`, extract-xiso, XGDTool,
  ZArchive).
- What XenonRecomp, Unleashed Recompiled and rexglue-sdk solved, and how:
  [RECOMPILATION.md](RECOMPILATION.md).
- The port's platform work (the master, the SDK, the port checklist): master-server's docs/PORTING.md,
  whose "Lessons" keep the Xbox 360 entries short and point here.

Install: XEXLoaderWV, the XEX loader for Ghidra, is always installed with Ghidra (pinned in
`common/tools.yml`: release 12.2, its build for Ghidra 12.2); `rea-suite doctor` checks that it loads
(`rea-suite xbox360 check`). Reading a game's .zar, disc image, Games on Demand folder or any other
content package needs nothing more; extract-xiso is always installed, and component `game-archives`
brings zarchive for packing. `rea-suite unpack` lists and extracts a .zar or a disc image too
(`--glob default.xex` for the XEX alone, [DISCS.md](DISCS.md)).

## 1. From your .zar (or disc image) to default.xex

A game usually arrives as a Xenia `.zar` (a ZArchive; [GAME-ARCHIVES.md](GAME-ARCHIVES.md)), a disc
image (a Redump XGD2/XGD3 ISO, or an XISO of the game partition) or a Games on Demand package (a
header file with a `<name>.data` folder of `Data0000`, `Data0001`, ... beside it). `rea-suite xbox360
disc` reads all three the same way, without unpacking the rest of the game:

```sh
rea-suite xbox360 disc info game.zar            # container, executables, default.xex's title id
rea-suite xbox360 disc list game.zar > files.tsv
rea-suite xbox360 disc extract game.zar default.xex -o ~/Games/<game>/disc
rea-suite xbox360 spa ~/Games/<game>/disc/default.xex --out ~/Games/<game>/spa
sha256sum game.zar ~/Games/<game>/disc/default.xex
```

The same commands take `game.iso`, and a Games on Demand game by its folder (the one that holds the
header file and the `.data` folder), its `.data` folder or its header file. An arcade game (one LIVE
package file) is read by `disc` too. For the whole data tree, `extract` without a path, or the upstream
tools: `zarchive game.zar <folder>` (component `game-archives`), `extract-xiso -x -d <folder> game.iso`.

- The disc image's game partition is found by itself: its volume descriptor (sector 32, starting with
  `MICROSOFT*XBOX*MEDIA`) is looked for at offset 0 (an XISO), then at XGD2's 0x0FD90000, XGD3's
  0x02080000 and XGD1's 0x18300000, as extract-xiso and xdvdfs do. `info` says which (`layout`).
- `info`'s `default_xex.title_id` names the game (Condemned: `534507D2`); `executables` lists every
  `*.xex` and `*.dll`, `$SystemUpdate/` included, which a port ignores.
- A Games on Demand package sits on a console's drive as `Content/0000000000000000/<title id>/00007000/`
  (`415607E1\00007000` for CoD3; Project 1944's launcher takes that folder too). `info` names its SVOD
  layout; [Content packages](#content-packages-arcade-games-title-updates-profiles) has the format and
  what is not checked yet.
- The disc holds `default.xex`, often further executables (CoD3: `codmp_xenonf.xex` for multiplayer) and
  DLLs (CoD3: 15 level DLLs under `sp/`), the data, movies and `$SystemUpdate/`.
- Record the container's hash and each executable's hash in the port's docs.

*Feeds:* the executables for steps 2 and 3, the data tree the port's file layer serves.

## 2. Identify the executable

Without Ghidra, on an XEX, its extracted image or a raw dump (`--base`, default 0x82000000):

| Command | Gives |
| --- | --- |
| `info <xex>` | the XEX2 headers as JSON: format, execution info, libraries, resources, security info |
| `extract <xex> -o image.bin` | the decrypted (retail or devkit key) image as loaded, the XEX's base written into its PE header (the header keeps the linker's, such as 0x400000); no, basic or normal (LZX) compression |
| `imports <xex>` | import thunks with their names (Xenia's export tables, `common/rea_suite/data/`) |
| `icon <xex> -o title.png\|.ico` | the dashboard title image from the title's XDBF resource |
| `pdata <image> [address...]` | the `.pdata` function table, or the functions containing the addresses |
| `callers <image> <address>...` | `b`/`bl` instructions to the addresses |
| `refs <image> <text\|0xaddr>...` | `lis` + `addi`/load/store pairs building the address of a string or value, which Ghidra often leaves unresolved on 360 code |
| `rtti <image> <Class>...` | MSVC RTTI: type descriptor, complete object locators, vtables |
| `helpers <image>` | the save/restore helpers' first entries, as XenonRecomp's config keys |
| `disasm <image> <address> [count]` | Capstone disassembly; undecoded words are marked (VMX128) |
| `patch <base.xex> <patch.xexp> -o image.bin` | a title update's delta patch applied to its base: the new image (and `--header` the new XEX header); checks the base's key against the patch's and every patch block's SHA-1 |

An extracted image is read by its sections' addresses, a linked PE by its file offsets. The file's
length tells them apart: a linked PE ends where its last section's raw bytes end, an extracted image is
longer or (an XEX that stops before `.reloc`) shorter. `--base` only says where the image loads.

Title updates come as delta patches (`default.xexp`): LZX streams decoded with the base's bytes as a
reference window. The suite's decoder is `lzx.py`. No permissive LZX implementation with a reference
window was found to put behind it (2026-11-27): on PyPI, `pymspack` (BSD) binds only libmspack's archive
API and `cabarchive` (LGPL) reads MSZIP only, and the system's libmspack does not export its `lzxd_*`
functions. So `lzx.py` is written from Microsoft's [MS-PATCH] description and libmspack's behavior (facts,
not code), and tested against libmspack's own test cabinets and cabextract (`REA_LZX_CAB_DIR`, opt-in).
The patch's layout comes from Xenia and XenonRecomp (BSD, MIT; facts). `patch` checks what the format lets it
check: the image key and each patch block's SHA-1. The XEX page descriptors' SHA-1 chain (each page with the
next descriptor) is not used: it reproduces for zero pages but not for pages with data, on a base image as
well as a patched one, so what those hashes cover is still open.

All are `rea-suite xbox360 <command>`. `extract` reads an image stored as it is, with basic compression
or with normal compression: one LZX stream (the same `lzx.py`, without a reference window) cut into a
chain of blocks, the header naming the first block's size and SHA-1 and each block the next one's; every
block's SHA-1 is checked. A delta patch is refused with the `patch` command to use, and the formats
before XEX2 (`XEX1`, `XEX%`, `XEX-`, `XEX?`, `XEX0`: kernels before the console's release) are refused
by name; idaxex's xex1tool reads those. The decoder is pure Python: an image of 25 MB takes about five
seconds.

- `info` gives the title id (CoD3: `415607E1`), the image base and size, the entry point, TLS, and the
  XDK libraries with their build (CoD3: XDK 2.0.3424 for D3D9, XAPILIB, XONLINE, XMEDIA and the rest).
- `.pdata` lists every function with a stack frame (CoD3: about 22,000), the recompiler's first seeds.
- Extra executable sections are worth a note (CoD3's single player has seven `.embsec_` sections; the
  multiplayer executable has none).

*Feeds:* the size of the job, the image for step 3 and the recompiler, the helper addresses for its
config.

## Achievements, strings and presence: the SPA

`rea-suite xbox360 spa <default.xex | .spa | XDBF> [--out DIR] [--format json|declarations] [--lang en-US]`
reads the title's SPA: the XDBF resource the XEX names after its title id. It reads, by section:

| Section | Gives |
| --- | --- |
| XTHD, XSTC, string 0x8000 | title id, type and version; the default language; the title's name |
| XACH | achievements: id, name and description string ids, image id, gamerscore, type, secret |
| XSTR (namespace 3) | every string by id, per language |
| images (namespace 2), XITB | every PNG by id; their source file names |
| XCXT, XPRP, XRPT, XPBM, XMAT | contexts and their highest value, properties, the presence modes with the contexts and properties each uses, matchmaking |
| XVC2 | stats views: the count and their property bags; the rest is kept as hex, not decoded |
| XSRC | the embedded XLAST (gzip, XML): saved, and the source of what the binary sections leave out |

The binary sections hold no presence templates, no context value strings and no friendly names;
the XLAST does, so presence is complete only when the SPA embeds it. It is also compared with the
binary sections (achievements, strings, contexts, properties, mode count) and every difference is
printed. A section, namespace or XLAST element the tool does not read is listed, never dropped.

- `--format json` (default): `spa.json` (everything above, ids kept), `images/<id>.png` and
  `xlast.xml` as the SPA holds it (UTF-16 in shipped titles).
- `--format declarations`: master-sdk's `achievements.json` (`gm-achievements-v1`) and
  `presence.json` (`gm-presence-v1`) in `--lang` (a missing text falls back to the default language,
  said), with the 360's achievement ids, types (the numbers are the same) and pictures as base64
  PNG. A presence mode becomes an entry (its friendly name in snake case), `{cN}` a choice token on
  a list of the context's values, `{pN}` a number or name token. Text is folded to printable ASCII
  (accents dropped, line breaks joined with ` - ` in templates), each change printed; a text over a
  limit stops the run with its place. A picture over 256x256 or 64 KiB is scaled down, said. The
  result goes through master-sdk's `sdk/tools/declarations.py check` when the checkout is at
  `~/Dev/Falcon/master-sdk` (or `--sdk`, `REA_MASTER_SDK`); its limits come from its `limits.json`.

Checked on Lost: Via Domus (2026-11-13): 30 achievements, 1000 G, 17 secret, 3 presence modes, 3 XLAST
contexts with 58 values, 13 XLAST properties (18 in XPRP: the 5 system ones have no string), 5
languages of 145 strings, 4 pictures and the title image, no cross-check difference. XPRP stores a
string property's size as 2 where the XLAST says 0. Code: `common/rea_suite/xdbf.py` (the container),
`spa.py` (one parser per section, the XLAST), `spa_out.py` (one writer per format).

## Content packages: arcade games, title updates, profiles

Everything a console keeps on its storage or Xbox Live delivers is one kind of file, an XContent
package: an arcade game, a title update, downloadable content, a profile, a saved game, a Games on
Demand game. `rea-suite xbox360 package` reads them all:

```sh
rea-suite xbox360 package info    <package> [--thumbnail t.png] [--title-thumbnail tt.png] [--verify]
rea-suite xbox360 package list    <package> > files.tsv
rea-suite xbox360 package extract <package> [path...] -o DIR
rea-suite xbox360 patch default.xex <title update package> -o image.bin    # the .xexp inside
rea-suite xbox360 spa <arcade game package> --out spa/                     # the default.xex inside
rea-suite xbox360 gpd <file.gpd> [-o gpd.json] [--images DIR]
```

- **The header** starts with who signed the package: `CON ` a console (its certificate follows: the
  console's id, part number and type), `LIVE` and `PIRS` Microsoft. `info` prints the signer, the
  content type with its name (`000D0000` Arcade Title, `000B0000` Installer for a title update,
  `00007000` Game on Demand, `00010000` Profile), the title id, media id and versions, the display
  name and description per language, the publisher, and writes the two PNG thumbnails on request.
  Metadata version 2 holds three more languages. Packages are signed, not encrypted: no key is
  needed. A signature is not verified; `info` says `"verified": false`.
- **STFS** is the volume of every package but a Games on Demand game: blocks of 4096 bytes in the
  one file. A hash table of 170 entries stands before each 170 data blocks; an entry holds a block's
  SHA-1 and the number of the file's next block, so the tables are the allocation table too. Level 1
  and level 2 tables hold the SHA-1 of the tables under them (a volume over 170, over 28900 blocks).
  A LIVE or PIRS volume is read-only and has each table once. A CON volume is written by the console
  and has each table twice; a bit in the entry above (for the top table: in the volume descriptor)
  says which copy is in use. The reader follows both. `--verify` checks every file's blocks and the
  tables above them against their SHA-1 and lists what differs.
- **SVOD** is a Games on Demand game's volume: the disc's XDVDFS file system cut into data files of
  0x14388 sectors, each with a level 1 hash table at its start and a level 0 table before each 0x198
  sectors. `info` names the layout found: `enhanced GDF`, `XSF`, `data files` or `single file`. The
  SVOD hash tables are not checked.
- **A title update** is a package holding `default.xexp` (and one `.xexp` per further executable).
  `patch` takes the package as its patch: the `.xexp` named after the base, or the only one.
- **A profile** is a CON package (content type Profile) with one GPD per title played and
  `FFFE07D1.gpd` for the dashboard. `gpd` reads one after `package extract`: each achievement with
  its state (earned, earned online, the unlock time), the settings, the dashboard file's titles
  played with their gamerscore, strings, and the images under `--images`. Avatar award files (PEC)
  are not read.

Code: `common/rea_suite/xcontent.py` (the header, opening), `stfs.py`, `svod.py` (the XDVDFS reader
of `xdvdfs.py` over the data files) and `gpd.py`, behind `containers.py` like the other readers.
Facts: free60's STFS and GPD pages and Xenia Canary's `stfs_xbox.h`, `stfs_container_device.cc` and
`svod_container_device.cc` (BSD-3). Velocity and XGDTool are GPL and were not read.

Checked so far (2026-12-18) on packages built in the tests only, to those sources' layouts: read-only
and read/write volumes, one to three hash levels, every SVOD layout, two data files. On real packages
(2026-12-18): an arcade title (LIVE, 1.4 GB, its files listed) and a marketplace package (LIVE, 1.2 MB,
`--verify`: 292 blocks and 3 tables, none bad). No real Games on Demand (SVOD) folder was at hand. `REA_XBOX360_PACKAGE_SAMPLE=<package or Games on Demand folder>` runs the reader on a
real one (list, read the first file, verify an STFS volume) and, when
[acceleration](https://github.com/landaire/acceleration) (MIT or Apache-2.0, not installed by the
suite) is on PATH, compares that file with its extraction. Run it on the first real package before
relying on the reader, the SVOD layouts above all: their sector arithmetic is Xenia's, taken as it is.

## User interface: scenes and archives (XUI)

```sh
rea-suite xbox360 xui info    <archive.xzp>
rea-suite xbox360 xui list    <archive.xzp> > files.tsv
rea-suite xbox360 xui extract <archive.xzp> [path...] -o DIR
rea-suite xbox360 xui scene   <scene.xur> [--classes own.json] [-o scene.json]
```

- **The archive** (`XUIZ`) holds scenes, pictures and sounds. It is a file, or a resource in an XEX.
- **A scene** (`XUIB` version 5) is a tree of objects. `scene` writes each object with its class, its
  properties, its `children`, the named `frames` of its timeline and its `tracks`. A track moves
  properties of one child through `keys`. Times are in frames. The file does not give the frame rate.
- **The file has no names of properties.** `xui.py` holds them per class. A wrong table shifts every
  later byte, so the reader stops at the first contradiction. The error names the class and the offset.
  `unknownN` is a property with a known type and an unknown name.
- **A title can have classes of its own.** Give them with `--classes`, a JSON file:
  `{"MyScene": ["XuiScene", "Name:str unknown1:bool"]}`. The types are in `xui.TYPES`.

Code: `common/rea_suite/xuiz.py` (behind `containers.py`) and `xui.py`. The layouts come from the
bytes of scenes that the owner has, the names from the texts in the dashboard's program. Its code was not read.

Checked on 2026-12-24 on the scenes of four versions of the console's dashboard: 1115 of 1139 scenes
were read to their last byte. In the 40 files that give a total, the number of objects agreed. The other 24
use three classes for advertisements (`XuiBOTDScene`, `XuiBOTDContainer`, `XuiFall07BOTDScene`) that
the tables do not have. The scenes of a game were not tried. The names of the interpolations and of the
frame commands are read from their use, not from a definition.
`REA_XBOX360_XUI_SAMPLE=<folder>` reads every `.xur` below a folder.

## A game's data: zones, rawfiles, textures and menus

Infinity Ward's engine on the Xbox 360 ships its data in `.ff` fast files (zones). The suite reads them
without the game, through a layout table per game (`iwzone.LAYOUTS`, `iwmenus.LAYOUTS`; `cod2` is the
one checked):

```sh
rea-suite xbox360 zone info     common.ff                     # strings, assets by type, counts
rea-suite xbox360 zone rawfiles snd.ff -o raw/                # scripts, configs, rumble, as stored
rea-suite xbox360 zone images   mp_ui.ff -o img/ --name xenon # 2D images as PNG (base level)
rea-suite xbox360 zone menus    mp_ui.ff -o menus/            # compiled menus as .menu-like text
rea-suite xbox360 zone world    mp_carentan.ff                # a map's collision and render world headers
rea-suite xbox360 texture blob.bin -o t.png --fetch <48 hex digits> [--fetch-order le]
rea-suite xbox360 texture blob.bin -o t.png --format dxt5 --width 128 --height 64 --tiled --endian 8in16
```

| What | How it is read |
| --- | --- |
| The .ff | `{version, unpacked size, ...}` then a zlib stream from byte 20 (CoD2: version 0x68); an unpacked zone is read as it is |
| The zone | `{string count, -1, extra count, -1, asset count, -1}`, the string pointers (-1 each), the strings, an optional second list (bone and tag names), the asset list `{type, -1}`, then the assets depth first. A `char*` is a 1-based index into the string table; -1 means "follows here". Where the asset list does not parse (a header the reader does not know), `info` says so and the scans below still work |
| Rawfiles | a scan for `{name index, length, -1}` followed by the text and a NUL |
| Images | a record ending in its name index, the pixels after it, then a trailer holding the D3D texture header, whose texture fetch constant (six dwords; little-endian in CoD2's zones) gives format, size, tiling, pitch, endian swap and swizzle |
| Textures (`xenos.py`) | untile with `XGAddress2DTiledOffset`, swap (8in16, 8in32, 16in32), decode DXT1, DXT2/3, DXT4/5, DXN, 8, 8_8, 5_6_5, 1_5_5_5, 4_4_4_4, 8_8_8_8; base level only |
| A map's world (`iwworld.py`) | the collision world (col_map_mp) is the map zone's first asset; the render world (gfx_map) is found by its header: the map-name index, a count, two {count, -1} fields, {1, -1}, and the vertex {count, -1} at +0x28 (44 bytes per vertex). Its {count, -1} fields are listed by offset; which array each is, is not named yet |
| A map's collision world (`iwcollision.py`) | the arrays in the loader's order from the materials on (found by their shape: 64-byte NUL-padded names and two flag words), each `count x record` bytes, then the data its records point to; the walk must end at the entity text. Pointers: -1 is "inline here", any other value is (block << 28 \| memory offset) + 1. One memory constant for the world comes from the partitions' lowest triangle pointer (their border pointers and the leaf brush lists must agree); every plane, brush side, leaf brush list, triangle and border pointer resolves with it exactly. The leaf brush tree is decoded: a count > 0 is a brush list, otherwise two children at relative indices, and a count of -1 adds the node after it (the brushes across its split) |
| A zone as the game loads it (`iwload.py`, `xenon.py`) | the title's own zone loader, run in a small interpreter of Xenon's integer PowerPC subset: a hook copies each stream read from the zone, each of the four blocks gets its own region, and the functions that serve the GPU, the script strings or the asset pools return 0. The layout (`iwload.LOAD_LAYOUTS`) holds the loader's addresses and the SHA-256 of the build's `.text`; another build is refused. Every asset is then in memory as the game has it, with its pointers resolved. CoD2 (default_mp.xex): mp_carentan's zone runs to its end in about 50 s |
| A map's render world (`iwgfx.py`) | read from the loaded memory: surfaces with their indices, vertices (vectors packed 10:10:10, /511), light maps (four tiled images each, untiled), the light grid, cull groups, cells with their surface trees, portals and cull group lists, the render leafs' cells and clusters, the submodels, the sun (PC's `.sun` values as the renderer keeps them: cosines, half flare sizes, milliseconds; all zero for a map without one) |
| Menus (`iwmenus.py`) | the menu list (a string ending in `menus.txt`, a count, -1 pointers), each `menuDef` and its `itemDef`s with list box, edit field and multi data and key handlers; inline materials skipped by finding the next struct; materials loaded earlier named by an estimate, printed as a guess |

Checked on Call of Duty 2 (2026-11-27): every image of its common, mp_common, ui and mp_ui zones (771)
decodes, and three of them equal the PC release's own textures pixel for pixel (DXT1 512x512, DXT5
128x64, tiled); all 69 MP and 33 SP menus decode, with the struct offsets the PC release's menu keyword
tables write; every rawfile of its sound zones reads. The world headers: one of each in all 22 map zones (the
disc's 13 MP maps, the 9 DLC maps); each render world's vertex count equals the PC release's vertex
lump size / 68 for the 14 maps both have (2026-12-09). The collision walk ends at the entity text in
all 22 map zones, with every pointer resolved; on the 14 maps both have, the arrays converted back are
what PC's loader makes from its own lumps (the cod2 port's `tools/re/x360_map_convert.py check`). Another game gets its own layout entries, checked
the same way before it is trusted. Names from the zone are made safe for paths (no `..`, no absolute
paths) and for printing (`text.printable`).

## 3. Ghidra

`rea-suite xbox360` runs the suite's Ghidra headless on an XEX (by its `XEX2` magic, through the
XEXLoaderWV extension) or on the PE image extracted from one (COFF machine 0x01f2), both as
`PowerPC:BE:64:A2ALT-32addr` (big-endian 64-bit with Altivec, 32-bit addresses). REA itself does not
open either (its PowerPC lane is ELF32 only; a synthetic XEX: "unsupported binary format", REA 7.0.0, 2026-12-01). The Ghidra project is
yours: pass its folder; the suite keeps nothing in `work/`.

```sh
rea-suite xbox360 analyze game/default.xex --project re/ghidra-project --name game  # once
rea-suite xbox360 decomp --project re/ghidra-project -o out.c 0x82514710 0x8234e2e8
rea-suite xbox360 xrefs --project re/ghidra-project "connect"   # functions using strings
rea-suite xbox360 functions --project re/ghidra-project -o functions.tsv
rea-suite xbox360 names --project re/ghidra-project --program mp --from re/functions.tsv --where game=mp
rea-suite xbox360 check                     # XEXLoaderWV installed and loading (doctor runs it)
```

`names` writes a port's map into the project (the porting rule "map the whole unit once": the names in the
port's docs and in its Ghidra project): a TSV whose header names `address` and `name`, `what` or `comment` the
plate comment, filtered by `--where column=value`. A name Ghidra gave (`FUN_...`) is replaced; one a person or an
import gave, and a different plate comment, are kept and reported (`kept`), so running it again changes nothing
(`same`); `-o` writes the per-entry report. It needs `--program` when the project holds several. `--functions`
says the map lists functions: where Ghidra found none and the code disassembles, one is created before it is
named (reported `created`), else the name goes on a label. Not read-only, it also saves the helpers' repair (as `analyze` does).
The queries open the project read-only and take `--program` when it holds more than one; Ghidra's
logs go to `<project>/logs/`.

- **The save/restore helpers.** `common/ghidra_scripts/XenonHelpers.java` runs before analysis and
  before every query: it finds the register save/restore helpers (`__savegprlr_*`, `__restgprlr_*`,
  `__savefpr_*`, `__restfpr_*`, `__savevmx_*`, `__restvmx_*`) by their instruction pattern, names them
  and gives them a call-fixup without effect, so Ghidra's "Non-Returning Functions - Discovered"
  analyzer leaves them alone. Without it they are marked non-returning and every caller is cut off after
  its prologue; projects analyzed before are repaired in memory.
- **An extracted image** is laid out as loaded while its section table still gives the linker's file
  offsets: `analyze` imports a copy whose section table matches.
- **VMX128.** Each command ends with `Limit:` lines: instructions Ghidra cannot decode (VMX128 is
  missing from Ghidra's PowerPC language; disassembly and decompiles stop there; about 1,400 per CoD3
  image), and for a PE image the XEX import names it lacks. The recompiler's generated code keeps the
  exact disassembly as comments: trust it over a decompile for those spans.
- **Never `analyze --force` on a port's project**: it imports again and loses the names given in it
  (CoD3's rule).

*Feeds:* names and function boundaries, the RTTI class map, the units a change lives in.

## 4. The kernel and XAM census

`imports` lists the edge the game calls: the kernel (`xboxkrnl.exe`) and XAM (`xam.xex`), by ordinal.
CoD3's single player imports 136 kernel functions, 43 XAM functions and 10 kernel variables. Group them
(threads and sync, memory, files, `Vd*` graphics, `XMA*` audio, XAM input, content, profile, sign-in and
UI, `NetDll_*` sockets, `Xex*` module loading) and note which the runtime already answers.

- **Direct3D is linked into the game.** The XDK's D3D9 is static and writes PM4 packets straight into
  the GPU ring buffer (`VdInitializeRingBuffer`, `VdSwap`). The edge is then either the GPU's command
  stream (rexglue's Xenos emulation) or the game's own Direct3D functions found and replaced by address
  (Unleashed's way, one renderer per game). CoD3 took the command stream: replacing hundreds of inlined
  D3D routines was the larger job.
- **Audio**: XMA contexts and `XAudio*`; middleware sits on top (CoD3: FMOD Ex 4.04.18). rexglue decodes
  XMA through FFmpeg.
  To listen to a game's own files, `rea-suite media convert` turns an XMA file or one stream of an XWB or
  FSB bank into WAV with vgmstream (component `media`, [MEDIA.md](MEDIA.md)).
- **`XamLoaderLaunchTitle`** in the list means the game reboots itself to change mission or mode
  (step 6).

*Feeds:* the runtime's work list and the choice of the graphics edge.

## Beside its PC release: an Infinity Ward title (Call of Duty 2)

When the 360 game also shipped on PC from the same engine, the 360 build is an aid to the PC port, not the
port: it holds the code behind what PC left empty (achievements, rumble, ranks, the party), the console's tuning
values and its lobby. Call of Duty 2 took this route (games/cod2, cod2#13, 2026-11-27); the findings are in its
`docs/research/360-vs-pc.md` and `docs/research/re/x360-*.md`. The method, in the order it paid off:

1. **Pair the builds first.** Apply the last title update (`patch`) and compare that image, not the disc's: CoD2's
   MP title update #3 was linked 90 minutes after PC 1.3, moved the 360 from protocol 115 to PC's 118 and shares
   PC 1.3's script revision; the disc is seven months older. PE timestamps, the build-path strings
   (`c:\builds\...`, `e:\trees\...`) and the `protocol` dvar date each build.
2. **Strings as the first diff.** Every string of six or more characters in each image, as sets: what both hold is
   the shared engine (CoD2 MP: 56% of the 360's strings are in PC's executable or renderer); what only the 360
   holds is its Live, party and XNet layer; what only PC holds is what the console cut (the CD-key authorize,
   pure servers, downloads, the master heartbeat, PunkBuster). Read code only where a set says something.
3. **The dispatch tables are the index.** An id Tech 3 engine routes by name: script builtins (rows of a name and its
   handler), client commands (string compares in the game's command dispatcher), menu `uiScript`s, and
   dvar registrations. Find each table on both sides by one name (`refs` on the string), then walk it; matching rows
   by name pairs the functions across builds without a single signature.
4. **A PC stub's code is the 360 row of the same name.** A PC handler that is a bare `ret` and whose 360 handler is
   not is the code to port (CoD2: `giveachievement`, the whole rumble family, `setplayerteamrank`, `sendranks`).
   Check the 360 side before assuming there is code: CoD2's `matchend` is a bare `blr` on the 360 too, and
   `endparty` is not a builtin there at all but a party message.
5. **Dvar defaults by emulating the registration calls.** A registration loads its name (`lis`/`addi`), default,
   minimum and maximum into registers (floats from a constant pool) and calls the register function; reading those
   registers before each call gives every dvar with its default and range (CoD2: 608 MP, 584 SP), the source for
   the console's tuning (aim assist, stick curves, the graphics preset) and its netcode (`rate`, `cl_maxpackets`,
   `sv_timeout`). Config rawfiles in the zones (`default*.cfg`) override some of them; read both.
6. **Data against data.** Zone rawfiles against PC's `.iwd` files byte for byte after line-end normalizing (CoD2:
   219 of 229 scripts identical; 117 of 117 rumble files); decoded menus against PC's `.menu` files by name; zone
   images against PC's `.iwi` headers by name and size (about half of CoD2's shared textures are half size per side
   on the 360: the console's texture budget, not a setting). The SPA's achievement ids against the executable's own
   name table (CoD2's maps the 13 script names to ids 6..18).
7. **PC's scripts carry the console.** IW's PC scripts keep the 360 branches (`level.xenon`, from
   `getcvar("xenonGame")`, which is "" on PC) while PC's executable has no "xenon" string at all; grep the PC
   archives for them to see which console features the scripts already expect.
8. **"Present" is not "reachable".** Before calling a feature usable, run `callers` on it in all four images (disc
   and title update, SP and MP): CoD2's console keystroke wrapper exists and is never called, so no keyboard opens
   its console; a client command no menu or script sends is dead on both platforms.
9. **The network side comes from PC.** The 360 never talks to the master or the authorize server; PC's executable
   and its Linux dedicated server (stripped, the same strings and constants) are the source for that protocol, and
   the 360 for the party and session layer around the same listen server.

Traps: Ghidra leaves most `lis`/`addi` string references unresolved on 360 code (use `refs`, then `pdata` for the
function holding them); an address, count or claim from a teammate or a community tool is a lead until it is read
in the binary (CoD2: a reported squad-command string on PC was not in PC's executable); keep the RE notes as
addresses, names and hashes, and the 360's files out of git unless the owner names an exception.

*Feeds:* the PC port's stubs filled from the console's code, its tuning values, and the lobby design.

## 5. Observe the original: Xenia Canary

Xenia Canary is the oracle: its master branch has had no commit since 2026-02-18, while Canary builds
daily (checked 2026-11-13). The suite does not install it, and its debugger was not checked here.
Compare the port with a Canary run of the same build: kernel and XAM calls, the files read, the first
frames. The CoD3 port's prior-art notes (2026-10-14) record CoD3 as "Playable" in Canary's compatibility
list, with GPU readback issues.

*Feeds:* the expected behavior where the recompiled game diverges.

## 6. The recompilation

The live tool is [rexglue-sdk](https://github.com/rexglue/rexglue-sdk) (BSD-3-Clause, Xenia's runtime
under it); our ports use the fork games/rexglue-sdk (branch `games`) and pin it.
[XenonRecomp](https://github.com/hedge-dev/XenonRecomp) is the reference design, not the maintained tool
(no commit since 2025-08-04). On CoD3 plain XenonRecomp stopped at 2,300 unimplemented VMX instructions
and more than 60 jump tables escaping their functions; rexglue's analyzer needed two boundaries by hand.

Lessons from CoD3 (the fork's `docs/xbox360-titles.md` has each fix):

- **DLLs that share a base address** (CoD3's level DLLs all at 0x89000000) need codegen per module, or
  each analysis reads another module's bytes.
- **Entries only data points to** (a vtable or a callback table, right after an unconditional branch)
  are merged into the function before them; the run stops at "Call to invalid or unregistered
  function". The fork's `find_data_entrypoints.py` lists them (CoD3: 40 in the title, 6 to 13 per level).
- **A module load reset the title's heap** (`XexModule::ReadImage`), fixed in the fork.
- **setjmp/longjmp coroutines**: script threads that copy the guest stack and jump back into a
  suspended call chain cannot resume in translated code. The port runs each on a host fiber.
- **A guest thread's fiber released on another thread** cleared that thread's current fiber, a crash
  seen only in Release builds. Reproduce a crash only the shipped build shows with that build.
- **Title relaunch**: `XamLoaderLaunchTitle` only exits in the runtime. The port writes the launch data
  to a file and starts itself again with it; that file is also a test fixture that boots straight into a
  mission. A test install that lacks it makes a relaunch fail: count such a run as invalid, not red.
- **System Link over plain IPv4 and IPv6**: XNet and XSocket needed byte-order and broadcast fixes, a
  non-zero XNADDR "MAC", and IPv6 peers mapped to virtual IPv4 addresses.
- **No audio device**: a null driver, and a 16th of the real-time mix rate for a dedicated server.
- **The GPU**: Xenos co-issued scalar operands (CoD3's grass drew as stretched strips).
- **Windows builds with llvm-mingw**: `setjmp` without a frame, no Control Flow Guard or CET yet, each
  guest `jmp_buf` in its own allocation.

*Feeds:* the port.

## Other CoD3 ports

The recompiled-games list (2026-11-12) has two more CoD3 ports, and the CoD3 port's own
`docs/02-prior-art.md` two others. They are a map, not code to copy, unless the license allows it.

| Project | License (checked 2026-11-13) | What it is |
|---|---|---|
| [CoD3Recomp](https://github.com/FrankHUN88453/CoD3Recomp) | none (no license file: all rights reserved) | XenonRecomp with its own Direct3D 11 renderer; all 15 levels load, campaign only; release 0.5.0 (2026-10-21) |
| [Project 1944](https://github.com/zenit2893-cmyk/Call-of-Duty-3-PC-Editon) | BSD-3-Clause | rexglue and Direct3D 12, 15 level DLLs, Xenia-derived kernel and graphics; multiplayer with system link in v2.0 by the tracker; its README says only the first mission was verified. Moved from `zenit2893-cmyk/project-1944` (redirects) |
| [cod3_REcomp_](https://github.com/SirCarls/cod3_REcomp_) | MIT | rexglue with llvm-mingw; claims system link and split screen; not verified |
| [cod3pc](https://github.com/alekszverr-jpg/cod3pc) | none | rexglue 0.10.0 |

## Tests

`uv run --no-sync python -m unittest rea_suite.test_xex rea_suite.test_xbox360 rea_suite.test_spa
rea_suite.test_containers rea_suite.test_xcontent rea_suite.test_xenos rea_suite.test_iwzone rea_suite.test_lzx
rea_suite.test_xexpatch rea_suite.test_xenon rea_suite.test_iwload rea_suite.test_iwgfx rea_suite.test_xui` in `common/` (synthetic
samples; `test_containers` builds .zar files and XGD1/2/3 disc images, `test_xcontent` content packages (STFS,
Games on Demand) and GPD files, `test_xex` an XEX of each compression, `test_iwzone` zones, images and menus to
CoD2's layout, `test_xenos` tiled textures); `REA_XBOX360_DISC_SAMPLE=<.zar or image>` runs `disc info` on a real game,
read-only; `REA_XBOX360_PACKAGE_SAMPLE=<package or Games on Demand folder>` reads a real package. `REA_LZX_CAB_DIR=<libmspack>/test/test_files/cabd` checks the LZX decoder against libmspack's
test cabinets and cabextract; `REA_COD2_XEX=<default_mp.xex>` with `REA_COD2_MAP_ZONE=<map .ff>` runs CoD2's own
zone loader on a real map zone; `REA_XBOX360_PATCH_SAMPLE=<base.xex>:<patch.xexp>` applies a real title update.
Opt-in with Ghidra: `REA_XBOX360_INTEGRATION=1` (a synthetic PE) and
`REA_XBOX360_SAMPLE=<file>` with `REA_XBOX360_ADDRESS=<hex>` (a real executable, read-only).
XEXLoaderWV is pinned in `common/tools.yml`; `rea-suite tools reinstall ghidra` puts it back when doctor
reports it missing. Release 12.2 (its Ghidra 12.2 build) is the pin since 2026-11-26: `rea-suite
xbox360 check` and `REA_XBOX360_INTEGRATION=1` passed with it.

## What is still missing

- An `xbox360 info`-style identify step shared with the other platforms, and a census in one schema
  (the platform check of 2026-11-13, Part 3).
- An oracle runner with sync points for Xenia Canary.
- The SVOD reader checked on a real Games on Demand folder; the SVOD hash tables and the packages'
  signatures verified; FATX (a console drive's own file system); PEC files (avatar awards).
- REA cannot open an XEX.

## Outputs, kept where they belong

| Output | Where |
|---|---|
| disc image, extracted tree, images, generated code, runs | the port's work folder (never git) |
| hashes, `info` JSON, the import census, decisions with evidence | the port's docs/ (no game bytes) |
| names | the port's Ghidra project (`--project`) |
| runtime fixes | the fork games/rexglue-sdk and its `docs/xbox360-titles.md` |
| tool fixes and generic traps | this suite (this page) |

## Sources (checked 2026-11-13)

- CoD3: `~/Dev/reverse-engineering/cod3/port` docs `00-overview.md`, `01-binary-analysis.md`,
  `02-prior-art.md`; the fork's `docs/xbox360-titles.md`; master-server's docs/PORTING.md, "Lessons".
- extract-xiso: `extract-xiso.c` at HEAD (the XGD1, XGD2 and XGD3 offsets); xdvdfs:
  `xdvdfs-core/src/blockdev/offset.rs` (the same three).
- ZArchive: `include/zarchive/zarchivecommon.h`, `src/zarchivereader.cpp` and `src/zarchivewriter.cpp`
  at master (2025-08-30).
- Content packages (checked 2026-12-18): free60's [STFS](https://free60.org/System-Software/Formats/STFS/)
  and [GPD](https://free60.org/System-Software/Formats/GPD/) pages; Xenia Canary at `canary_experimental`:
  `src/xenia/vfs/devices/stfs_xbox.h`, `xcontent_devices/stfs_container_device.cc` and
  `svod_container_device.cc`.
- XEX compression and the formats before XEX2 (checked 2026-12-18): Xenia's `xex_module.cc`;
  [idaxex](https://github.com/emoose/idaxex)'s README (XEX2 from kernel 1861, XEX1 1838, XEX% 1746,
  XEX- 1640, XEX? 1529, XEX0 1332).
- XenonRecomp and rexglue-sdk: their `commits.atom` and `releases.atom` feeds.
- Xenia: `xenia-project/xenia` and `xenia-canary/xenia-canary` `commits.atom`.
- The CoD3 ports: their READMEs, LICENSE files and the GitHub API's license field;
  [recompiled-games-list](https://github.com/wangxiaoxiang5599/recompiled-games-list) README.
