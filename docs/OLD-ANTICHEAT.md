# Retired anti-cheat modules: how to read one

A recipe for documenting an anti-cheat module that shipped with an old game and whose vendor no longer supports it
for that game: what it was made of, how the game loaded it and talked to it, and how it protected itself. Ports
need this to remove the hooks cleanly, and to understand an old design before building a new one. The first use was
PunkBuster in Call of Duty 2 (games/cod2, `docs/research/punkbuster.md` and `docs/research/re/pb-game-interface.md`).
The findings about a module belong to that game's project (AGENTS.md); this page holds only the method.

## Boundaries

These come first, and the write-up keeps them:

- **Retired only.**
  - Record the vendor's end of support for that game, with its source, before starting.
  - An anti-cheat that still protects live servers is not analyzed. The suite stops at it, as
    [EPIC-TOOLS.md](EPIC-TOOLS.md) does for Easy Anti-Cheat.
- **Static only.**
  - The module is not run.
  - A dynamic look needs the owner's OK first, and a game run with the module loaded counts as running it.
- **No traffic to the vendor.**
  - No query, update or download from the vendor's masters, update hosts or authentication services. Their names
    and ports are recorded from the binary.
  - Public history comes from the web and archive copies, under the project's single-query rule for third-party
    servers.
- **Described by purpose.**
  - Write a mechanism at the level of a design document: what it checked, what it trusted, where it was weak.
  - Do not write how to get past a check: no patch offsets, no keys or decoded secrets, no steps to evade, no
    working code against it.
  - A weak key is reported as weak (its size), not printed.
- **The player's own copy, read-only.** The module files are never committed; hashes, addresses, names and our own
  descriptions are.
- **Briefing research agents.** Every research agent gets these boundaries in its brief, and is told to note a
  public bypass only as a fact that it happened.

## 1. The inventory

- **Hash every file, then find the copies.**
  - `cmp` shows which files are byte-identical. Anti-cheat folders often hold the same module several times: the
    live one, a copy the server hands to clients that need an update, and a copy filed by version.
  - A size match with a different hash is a different build: the date in the PE header tells which is newer.
- **Read the names.** Version-named folders (a platform letter, a role letter and a version number) show the update
  scheme. A placeholder file (a few bytes of text) can mark a platform that was never built.
- **Decode a transport form statically.** An update sent as text (an HTML page of hex lines, a header with sizes
  and hashes) is usually a compressed copy of a module. Decode it with a short script in its own directory (`python3
  -I`). Check that it is byte for byte the filed module, and note which hash in its header covers what. A field you
  cannot match stays **open**.
- **Look for another platform's build.** The Linux or Mac build of a module of that era often keeps its C++ dynamic
  symbols: `nm -D --defined-only`, then `c++filt` (old g++ 2.9x mangling such as `name__FP6stTypeUl` still
  demangles by eye). Those names label the Windows build's functions by their strings and shapes. An empty function
  in one platform's build (a scan that returns at once) says that feature was Windows only.

## 2. The build

- **The compiler and runtime**: the CRT's messages (`/GS` "Buffer overrun detected!", the runtime error texts),
  the `.pdb` path in the debug directory (it often names the vendor's source tree and the game), the internal
  export name, the PE timestamp.
- **Static libraries**: copyright strings of zlib, libpng and the like give exact versions. Look the version up
  for known CVEs: a module that inflates data from the network with an old zlib carries that zlib's bugs. Whether
  they are reachable stays **open** unless read.
- **Packing**: an entropy profile per 16 KiB block (a short script, or REA's `inspect_byte_entropy`).
  - Ordinary x86 code sits near 6.5; a packed or encrypted section near 7.9.
  - A high block inside `.data` is usually an embedded blob, not packing. Look for its size fields just before it.

## 3. How the game loads it

The game side is the port's to remove, so map it in the game's RE atlas ([RE-ATLAS.md](RE-ATLAS.md)), one page:

- **Find the module names** in the game (`pbcl.dll` style strings), then the `push imm32` references to them. For
  an unpacked executable with one flat section, a 10-line script over the file finds every 4-byte reference to a
  string's address faster than an import.
- **The loader**:
  - `LoadLibraryA` / `dlopen`, then `GetProcAddress` / `dlsym` for short export names (one or two letters is
    common).
  - Before the load there is often an update swap: `fopen` of a `*new` file, then `chmod`, `remove` and `rename`
    into place.
- **The state block and the callback table.** A run of `mov [reg+off], imm32` whose immediates are code addresses
  is the table of game functions the module calls back.
  - Ghidra may not make functions of them, because they are reached only through the table. REA then answers
    "procedure_not_found" and may read the address as a file offset.
  - Read them with objdump, or seed them as functions (REA's `REA_GHIDRA_SEED_FILE`).
- **By-name dispatch**:
  - a chain of `stricmp` calls against command names (`Cvar_Set`, `DropClient`, a "get the CD key" entry) tells
    what the game let the module do;
  - a `switch` over small type numbers tells what it let it read.

  Name each case by what it calls, and mark it **inferred**.
- **The packets**:
  - how the module's traffic travels: through the netchan, or as connectionless packets (the `FF FF FF FF` prefix
    writer is easy to spot);
  - which tokens the game's connectionless handler routes to the module, and to which side.
- **The console and the cvars**: a prefix test (`pb_`, `pb_sv_`) that hands console lines to the module; the
  userinfo and serverinfo keys; the UI's strings.

## 4. Inside the module

- **Imports as a capability map.** Group the imports and count their call sites (objdump plus a grep on the IAT
  slot):
  - other processes: `OpenProcess`, `VirtualQueryEx`, `ReadProcessMemory`;
  - windows: `EnumWindows`, `GetWindowThreadProcessId`;
  - files: `FindFirstFileA`;
  - services and drivers: `StartServiceA`, `DeviceIoControl`;
  - screen capture: DirectDraw, `GetDC`, palettes;
  - process launch: `CreateProcessA`, or `system` through the CRT.

  The map says what the module could do. Purpose needs the call sites.
- **APIs resolved at run time.** Few imports and many `GetProcAddress` calls mean names are built at run time. The
  sign is a shared scratch buffer filled byte by byte just before the call. Record that names are hidden this way.
  The names may be recovered for the write-up's understanding, but the decoding itself is not published.
- **Embedded programs.** A blob in `.data` with a decode loop and an `uncompress` call, then a temp-folder path and
  `CreateServiceA` with a kernel-driver service type, is a driver the module installs itself. Record the sizes,
  the service type and the device calls. Decoding the driver is a separate question with the same boundaries.
- **Self-checks.** A test of an imported function's first byte, or the server's messages about "corrupted API
  functions", are integrity checks. Record that they exist and what they protect, not how they decide.
- **Packet protection.** Identify the algorithm and its key sizes from the arithmetic (a modular exponentiation in
  32-bit registers, a PRNG keystream and XOR, a 4-byte compare). The question is whether it is cryptography or
  obfuscation; the key material stays out of the write-up.
- **The detection data.** Signatures of that era usually came from the vendor's masters as data files. Their names
  are in the request strings. Record the names and the transport, and never fetch them.
- **The server side.** The server module's command table and help strings are the admin manual: bans, kicks,
  screenshots, logs, remote consoles, web tools, scheduled commands. Each listener (HTTP, UDP console) and each
  shell-out hook is attack surface the module added to the game server.

## 5. The public record

- The vendor's timeline, the end of support for the game, the license text (what it said it collected), CVEs and
  advisories, and false-positive episodes.
- Every claim gets its URL and a strength mark (strong: primary record or advisory; medium: press or a sourced
  wiki; weak: forum or list). The binary's build dates check the story: a module built months after the game's
  release came with a patch.
- What a source says about the specific game is checked against the binary. Community posts about other games of
  the same vendor are leads only.

## 6. The write-up

The game's project gets two pages:

- **The design write-up**: a files table (sizes and hashes, which are copies), the architecture (a diagram of the
  modules, the game and the vendor's servers), what the client did, what the server did, privacy and security as
  designed (what it collected, what it trusted, the known weaknesses), the timeline and end of life, and what is
  still open. Marks per claim: checked, lead, open.
- **The interface page** in the RE atlas: the loader, the state blocks, the callback tables with addresses, the
  packet routing, the console routing. A removal works from this page.

## Traps seen

- **A helper misread as a decoder.** A small function called before each name was built turned out to be a
  byte-to-hex helper; the hiding was elsewhere. Read the helper before naming the mechanism.
- **An installed module newer than its filed copy.** The live DLL was a later build than the copy in the version
  folder, and their texts differed. Name which one each claim was read in.
- **A platform's stub.** The Linux build's scan function was empty, so a Linux-only reading would have missed the
  scanner entirely.
- **Table-only callbacks** have no Ghidra function: objdump or a seed (above).
