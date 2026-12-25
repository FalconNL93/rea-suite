# Active Worlds family clients

How to reverse engineer a client of the Active Worlds family: the Active Worlds browser, DeltaWorlds (a
white-label Active Worlds 6.2) and other programs that hold the Active Worlds SDK. This page holds what helps
for any client of the family. It grows with the work on the first one, DeltaWorlds (games/deltaworlds,
started 2026-12).

The details of that one client have their owner in its repository, and this page links to them and does not
copy them:

- `deltaworlds/docs/ARCHITECTURE.md`: how the client is built, with addresses.
- `deltaworlds/docs/PROTOCOL.md` and `docs/protocol/`: the wire format, each message type, the variable ids,
  the 606 attributes.
- `deltaworlds/docs/CLIENT-DECOMP.md`: the plan for a decompile to 64-bit source.
- `deltaworlds/docs/research/`: the binary map, the census, prior art, comparable projects.

Each fact below was seen in DeltaWorlds 6.20 build 1432 (2015) unless the text says otherwise. For another
client of the family it is a lead: confirm it there. A guess is marked as a guess. Nothing here is
decompiled code, and no client file belongs in a repository.

## 1. What the family looks like

| Part | What to expect | How to see it |
|---|---|---|
| A small launcher exe and one large core DLL | The exe loads the DLL, asks one export (`getAppInterface`) for a table of five functions (version, build, start, run, stop) and checks version and build before it runs | `rea inspect-native-exports` on the DLL; the exe's strings ("Version mismatch with core library") |
| The Active Worlds SDK inside the browser | The bot SDK (`aw.dll`) and the browser share one code base. The browser holds the SDK classes with RTTI: `CAWSDK`, `CAWSDKUni`, `CAWSDKWorld`, `CAWProtocol`, `CAWPacket`, `CAWAttrib` | `strings` for `.?AVCAW`; the `AW_...` attribute names as plain text |
| A renderer DLL behind a fixed C interface | Several `rw_*.dll` files (Direct3D 8, Direct3D, OpenGL, software) that export the same set of functions, 412 in build 1432: `rw_atomic_...`, `rw_camera_...`, `rw_hanim_...`, `rw_matfx_...`, and `RwEx...` for Direct3D. RenderWare 3 is inside each of them. The core finds the functions by name at run time, so the DLL is not in its import table | Compare the export lists of the `rw_*.dll` files; count the `rw_` strings in the core |
| MFC, statically linked | The user interface is MFC with the feature pack, plus Prof-UIS (`CExt...` classes) for the bars. No MFC or runtime DLL in the imports | RTTI names; the import table |
| Other libraries in the core | CxImage, TinyXML, RtMidi, STK, libjpeg, libpng, libtiff, zlib; AES, MD5, RSA, a Mersenne Twister | RTTI names and the libraries' texts |
| Add-ons in their own files | CEF (web pages on objects), VLC (media) in a process of its own, PhysX 2.8 DLLs | The install folder |

## 2. The route

1. **Hashes and headers first.** The linker version in the PE header dates the build (12.0 is Visual C++
   2013), and the time stamps show which files were built together.
2. **Strings before code.** The `AW_...` names give the SDK's data model, the `.?AV` names give the classes,
   the `rw_...` names give the renderer interface, format strings give the file names of the cache.
3. **Open the core in REA with a long start limit.** A core of 6.7 MB and 22,000 functions needs
   `ghidra.startup_timeout_ms` 1200000 (`update_analysis_settings`). One binary open at a time.
4. **Census before any deep reading.** Give each function an owner. The linker keeps each library together, so
   a library is one address range:
   - Ghidra's function identification names most of MFC, ATL and the C runtime. A map of named against
     unnamed functions in steps of 64 KB shows where the libraries start.
   - The RTTI vtables give functions to classes. A class family (`CExt...`, `TiXml...`, `CAW...`) marks its
     range.
   - The order of the string data in `.rdata` follows the same link order and confirms the borders.
   - Leave out what Ghidra lists as functions but is not: `Catch` and `Unwind` blocks and switch cases (a
     fifth of the list in build 1432).
   In build 1432 the result was: about 4,900 functions of Active Worlds' own (2 MB), 2,300 of Prof-UIS, 1,300
   of public libraries, 8,600 of MFC, ATL and the runtime (`deltaworlds/docs/research/2026-12-25-census.md`).
5. **Start at the SDK.** It is the best first module: a closed address range, classes with RTTI, one message
   dispatch function with a large `switch`, and about 100 functions that each build one message. A ranged
   `decompile_all` of 200 to 700 functions and `grep` on the output is the fast way to follow it.
6. **Use the seams.** The launcher and the renderer are DLL boundaries, so each can be replaced or logged
   without a hook. A logging DLL with the same exports between core and renderer shows what the browser draws.

REA steps that helped: `inspect_native_exports` and `inspect_pe_imports` (no engine needed),
`inspect_pe_resources` (dialogs and menus), `list_procedures` and `list_names` with `export_evidence_bundle`
to get the lists as files, `search_strings` with `xrefs`, ranged `decompile_all`. Missing on 2026-12-25 (asked
for): a function list with sizes, and the vtable entries of each RTTI class as addresses.

## 3. The protocol in outline

The details and the evidence are in `deltaworlds/docs/PROTOCOL.md`. For a new client, look for these things:

| Topic | What the family does | Where to look |
|---|---|---|
| Transport | TCP only, non-blocking, polled with `select`; no UDP. One connection class with layers: socket, HTTP proxy `CONNECT`, tunnel, protocol | The Winsock imports by ordinal; the `CAWTCP` to `CAWProtocol` classes |
| Servers | A universe server (accounts, world list; port 6670 for Active Worlds, 6671 for DeltaWorlds, in the client's `.ini` file) and one world server at a time. The universe gives address, port and a ticket for each other server | The `.ini` file; the dispatch function |
| Framing | A 10-byte header of five big-endian 16-bit words (length, a word with the value 2, message type, header version, variable count), then tagged variables: a 16-bit id, 4 bits of type, 12 bits of length, the data | The serialize and parse functions of `CAWPacket` |
| Compression | zlib for messages above 159 bytes, carried in a message of type `0xffff` | The send function of `CAWProtocol` |
| Key exchange | RSA: each side sends a public key and gets a stream key encrypted with it. Each connection does its own exchange | The "connected" handler; messages 1, 2 and `0x24` |
| Cipher | AES-256 as a keystream (OFB shape) from version 5.2; RC4 before that (prior art). The key is folded from 256 random bytes by byte addition; the random source is a Mersenne Twister | Rijndael tables in `.rdata`; the constants 624 and 227 |
| Attribute dictionary | The SDK has no arguments for message content. Callers set named attributes (606 in build 1432) and a call copies some into variables. One function registers all attributes in order; the order is the attribute number. Variable ids are a separate number range | The function that holds every `AW_...` string |
| Login | Name, password hash (MD5 without salt), client build, client kind and a version constant | The login sender |
| Version checks | The seam for a server that serves more than one client generation. Known places: the header version word (build 1432 writes 3 and accepts 1 to 3), the build number in variable 68 and the version constant `0x60002` in variable 211 of the login, the version and build that the launcher checks | PROTOCOL.md sections 2 and 11 |

Prior art on the protocol (Axis, awtools) is listed with licenses in
`deltaworlds/docs/research/2026-12-24-prior-art.md`. Use it for leads and confirm each in the client.

## 4. Files

Seen in the install folder of build 1432. **None of these formats is analyzed yet**; this table says where
each is and what it likely holds, and it gets a section of its own when a format is read.

| File | Content | Status |
|---|---|---|
| `<name>.ini` (UTF-16) | Settings; `[universe]` host and port | Read as text |
| `cache/world.dat`, `cache/world.idx` | A guess: the objects of visited cells, with an index | Not analyzed |
| `cache/art/`, `cache/property/` | Downloaded models, textures and sounds for each object path; object properties | Not analyzed |
| `telegram5.dat`, `telegram5.idx` | Stored telegrams, with an index | Not analyzed |
| `Messages/<language>.awm` | The user interface texts, one file for each language | Not analyzed |
| `Help/default.awh` | Help content | Not analyzed |
| The object path | A web address in the world attribute `AW_WORLD_OBJECT_PATH`. The client gets models, textures, avatars and sounds from it over HTTP (WinINet), not from the world server | Static only |
| Models | RWX (RenderWare script), COB, `.x` (through `d3dxof.dll`); zipped on the object path | Not analyzed |
| Propdump, atdump, elevdump | Text dumps of a world's objects, attributes and terrain; documented on the Active Worlds wiki | Public documents |

## 5. Rules that came from this work

- The SDK license of Active Worlds forbids reverse engineering. Keep such a project private until its owner
  decides otherwise.
- RenderWare is proprietary. A new renderer behind the client's own renderer interface (for example on librw,
  MIT) avoids decompiling it.
- Captures against an operator's live servers need the owner's word, the owner's own account and normal use
  only. Captures hold other people's names and chat and stay out of git.
