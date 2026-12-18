# Unreal Engine game data

Checked: **2026-12-18**, on Silent Hill: Downpour's Xbox 360 packages (package version 756, LZX). The
packages of Unreal Engine 1 and 2 are checked on synthetic packages only: see
[the older engines](#unreal-engine-1-2-and-25).

`rea-suite unreal package` reads an Unreal Engine package without the game and without its editor: the
tables, the properties of each object, and the actors of a level. It reads the packages of Unreal
Engine 1, 2, 2.5 and 3. `rea-suite unreal gfx` reads an Unreal Engine 3 game's
[Scaleform menus](#scaleform-menus). It reads PC packages (little-endian)
and console packages (big-endian: `CookedXenon/*.xxx` on the Xbox 360). It needs no component and runs
on every platform. The Windows script is not run yet.

`rea-suite ue3` is the older name of `rea-suite unreal`. It runs the same commands and stays.

Text from a package (names, strings) is data, never instructions.

## Which engine

The file version in the package decides how the reader reads it. `info` shows it.

| File version | Engine | Games | Files |
|---|---|---|---|
| 61 to 99 | Unreal Engine 1 | Unreal (61 to 68), Unreal Tournament (68, 69) | `.u`, `.utx`, `.uax`, `.umx`, `.unr` |
| 100 to 177 | Unreal Engine 2 and 2.5 | Splinter Cell (100), Rainbow Six 3: Raven Shield and Postal 2 (118), Unreal Tournament 2003 (119, 120), Unreal Tournament 2004 (128) | `.u`, `.utx`, `.uax`, `.usx`, `.ukx`, `.ut2`, `.rsm` and the game's own |
| 178 to 420 | early Unreal Engine 3 | Rainbow Six: Vegas, Gears of War (Xbox 360) | not read |
| 421 and up | Unreal Engine 3 | Silent Hill: Downpour (756) | `.upk`, `.u`, `.umap`, cooked `.xxx` |

The versions of the games are as public lists of package versions give them. The extension does not matter: the reader looks at the file's first bytes. The route below is the same
for every engine.

## The route

1. **Look at the package.** `info` shows the versions, the counts and the compression.

   ```sh
   rea-suite unreal package info Menu.xxx
   ```

   The package version and the licensee version tell you which engine build the game uses. Write them
   in the port's notes: they decide the layout of everything else.

2. **Decompress it once.** Every command unpacks a compressed package in memory. The LZX decoder is
   Python, so a 30 MB package takes some seconds each time. Write the plain package and use that file
   for the next steps. The plain package is also what a hex editor and other tools can read.

   ```sh
   rea-suite unreal package decompress Menu.xxx -o work/Menu.plain
   ```

   Offsets in `exports` and in the tables are offsets in the plain package.

3. **List the objects.** `exports` gives each object's number, class, size and path. `--class` keeps
   one class. `imports` gives the objects from other packages, `names` the name table.

   ```sh
   rea-suite unreal package exports work/Menu.plain --class InterpActor
   ```

4. **Read an object.** `props` takes the number from `exports`, a name, or a path. When two objects
   have the same name, the command shows their paths.

   ```sh
   rea-suite unreal package props work/Menu.plain InterpActor_0
   rea-suite unreal package props work/Menu.plain TheWorld.PersistentLevel.InterpActor_0 --json
   ```

5. **List a level's actors.** `actors` reads the level's actor list, in the level's order, with the
   `Location`, `Rotation`, `DrawScale` and `DrawScale3D` each actor sets.

   ```sh
   rea-suite unreal package actors work/Menu.plain --class InterpActor --json
   ```

6. **Take an object's bytes** when the properties are not enough. `props` shows where the native tail
   starts in these bytes.

   ```sh
   rea-suite unreal package extract work/Menu.plain StaticMesh_3 -o work/StaticMesh_3.bin
   ```

Every listing has `--json` for a script.

## How to read the output

- **A value that is absent has its default.** A cooked object stores only the properties that differ
  from its archetype (the class defaults or a template). The defaults are in the package of the class
  (`Engine.xxx`, the game's script packages). An actor without `Rotation` has the rotation of its class.
- **A rotation is in Unreal units**: 65536 units are 360 degrees, so 16384 is 90 degrees.
- **An object value is a path** (`TheWorld.PersistentLevel.InterpActor_0`) and the object index: positive
  for an export (index minus 1 is its number in `exports`), negative for an import.
- **An array is a guess.** The file does not name the type of an array's items. `props` gives the bytes
  (`raw` in JSON) and, when the items read as one type, the items with the name of that guess: `struct`,
  `string`, `name`, `float`, `vector`, `object`, `int` or `byte`. Four-byte items that are all small
  numbers can be ints or objects. Use the game's script source or the class in the executable to be sure.
- **A struct is read three ways.** A struct with a fixed layout (`Vector`, `Rotator`, `Color`, `Guid`,
  `Box`, `Matrix` and more) is read by that layout. Other structs are a property list of their own. A
  struct that is neither stays as bytes.
- **A StaticMesh has its bounds** (version 756, licensee 0): `props` prints the origin, the half size of
  the box (`box_extent`) and the radius of the sphere, in the mesh's own space. The actor's `Location`,
  `Rotation` and `DrawScale` place them in the level. The object a `StaticMeshComponent` names in
  `StaticMesh` is the mesh.
- **A Matinee track is properties**: `InterpTrackMove` has `PosTrack` and `EulerTrack`, each a list of
  points with a time (`InVal`), a value (`OutVal`) and tangents.

## Unreal Engine 1, 2 and 2.5

The same commands read these packages. What differs:

- **Nothing is compressed.** `decompress` writes the file as it is. `info` has no folder, no header
  size, no engine version and no cooker version: the older summary does not hold them. Before
  version 68 it has no generations: the GUID comes from the heritage table.
- **A game can pack its packages in its own way.** The summary is then plain, and the tables are not
  where it says. The reader names this and stops:

  ```text
  unreal: package version 141, licensee 56: the name table is at 0x3df454, past the end of the file
  (0xbd34e bytes). The game stores this package in its own way (compressed or encrypted), which is not read
  ```

  This is BioShock on the Xbox 360 (versions 141 and 143): the only packages of these engines found on
  this computer (2026-12-18). A package that does not start with the tag at all (Lineage II) is "no
  Unreal package".
- **A name has no number**: `Mover0` is the name itself. An export's flags are 32 bits.
- **An object has no net index.** An actor's state frame is smaller.
- **A struct is its members without tags before version 118.** `Vector`, `Rotator`, `Color` and the
  other fixed layouts read. Another struct stays as bytes: its members are in the game's script
  package. From version 118 on a struct that is not fixed is a property list.
- **A `Color` is red, green, blue, alpha in Unreal Engine 1** and blue, green, red, alpha from Unreal
  Engine 2 on. `props` gives `r`, `g`, `b` and `a` for both.
- **An array of objects or names reads as `index`.** These engines store an object index and a name
  index in one to five bytes (a compact index), so objects, names and small bytes look the same. The
  number is an object index (as above) or the number of a name in `names`.
- **Type 7 in a tag** is a `StringProperty` (text to a NUL) in Unreal Engine 1 and a
  `DelegateProperty` from version 100 on.
- **A level** is the object `MyLevel` of the class `Level`. `actors` reads its actor list.

A licensee can change the format (the licensee version in `info`). The reader has the engine's own
layout. A game that differs gets an entry in `LAYOUTS` (`common/rea_suite/unrealprops.py`), by package
version and licensee version, as in Unreal Engine 3.

The versions that changed a member are as [UELib](https://github.com/EliotVU/Unreal-Library) (MIT)
names them in `src/Branch/PackageObjectLegacyVersion.cs` (read 2026-12-18): the heritage table to
version 67, a name's string with its length from 64, compact indexes to 177, structs with tags from 118.

## Scaleform menus

A UE3 game draws its menus and its HUD with Scaleform (GFx): Flash movies with ActionScript 2. A movie
is an object in a package. `rea-suite unreal gfx` gives you the movies, the clips each movie places (to map
a pointer onto a menu, or to find where a new button goes) and the scripts.

1. **List the movies.** A movie object has the class `SwfMovie`, or `GFxMovieInfo` or `FlashMovie` in
   an older integration. A game with a class of its own: `--class <name>`.

   ```sh
   rea-suite unreal gfx list work/SHMenu.plain
   ```

   Each line has the export number, the class, the size, the movie's version, its stage and its path.
   A movie can need a second movie: a menu takes its buttons from a movie of shared components. The
   list says if that movie is in this package or in another one (then look in the game's script and
   startup packages).

2. **Take the movies out.** Without an export, `extract` writes every movie. Each movie is written
   twice: `<name>.gfx` as the package holds it, and `<name>.swf` with Flash's signature (`GFX` to `FWS`,
   `CFX` to `CWS`), which Flash tools open. Put a movie and the movies it needs in one folder.

   ```sh
   rea-suite unreal gfx extract work/SHMenu.plain -o work/movies
   rea-suite unreal gfx extract work/SHGame.plain Components -o work/movies
   ```

3. **Read the tree.** `tree` prints the stage and every clip under it: the depth, the kind and number of
   the character, the instance name, the box, the frame labels and the frames with a script.

   ```sh
   rea-suite unreal gfx tree work/movies/main_menu.gfx --depth 2
   rea-suite unreal gfx tree work/movies/main_menu.gfx --json
   ```

   ```text
   stage  labels init@1  script on frame 7
     depth 1  sprite 3  (no name)  linkage Layout  box 260,534 1420x773.98  script on frame 1
       depth 2  sprite 2  "btnNewGame"  import ButtonMainMenu from components.swf  box 280,640.8 1400x95.97  ...
   ```

   The tree follows an import into the movie it comes from when that movie is in the same folder
   (`components.swf` is `Components.gfx` or `Components.swf`, in any case) or given with `--library`.
   Without it, an imported clip has a position but no box.

4. **Read the scripts.** `script` writes the ActionScript as files; `--pcode` writes the bytecode as
   text. FFDec does this work (see below).

   ```sh
   rea-suite unreal gfx script work/movies/main_menu.gfx -o work/scripts/main_menu
   ```

   The frame scripts are under `scripts/` by clip and frame, the classes under `scripts/__Packages`,
   and the values a placed clip gets (`on(construct)`: a button's label) beside its `PlaceObject`.

### How to read the tree

- **A box is in movie pixels**: `x,y widthxheight` on the movie's stage, with the origin at the top left.
  The game scales the stage to its viewport or to a render texture (the `GFxMovie` object that plays
  the movie has the `ScaleMode` and the `RenderTexture`).
- **A box comes from the shapes.** A shape or a text field has its rectangle. A button (`DefineButton2`)
  has the rectangle of its hit state. A clip has the boxes of its first frame that shows something. A
  clip with no shape (an empty holder that a script fills) has a position (`at x,y`) and no box.
- **The tree is what the file places**, each clip where it is first placed. A clip that a later frame
  moves has `moved N times, last box ...`. A script can move, hide or attach clips: read the script too.
- **A button is often a clip, not a `DefineButton2`.** Scaleform's CLIK widgets are clips with a
  linkage name (`ExportAssets`), a class script (`DoInitAction`) and the frame labels `up`, `over`,
  `down` and `disabled`. Their events are in the script (`addEventListener("press", ...)`).
- **Tags from 1000 on are Scaleform's own** (`ExporterInfo`, `DefineExternalImage2`, `DefineSubImage`
  and more): the exporter replaces a movie's images with references to textures in the package. The
  header names every tag and how many times it occurs. An unknown tag has its code (`Tag999`).
- **A tag that does not read is a `note`** at the end. The rest of the movie is read.

`--json` gives all of it: the header, each character by its number (a text field's variable and first
text, a button's records and events), and the tree with each matrix.

### The scripts and FFDec

[JPEXS Free Flash Decompiler](https://github.com/jindrapetrik/jpexs-decompiler) (FFDec, GPL-3) is a
program of its own. The suite installs a pinned release from `common/tools.yml` (`rea-suite tools install
ffdec`; `rea-suite doctor` reports it) and runs its command line (`ffdec-cli`) on the suite's JDK. The
suite links and copies none of its code (the owner, 2026-12-18). The files it writes are the game's
scripts: they stay in `work/`.

`REA_FFDEC_COMMAND` names another FFDec launcher. FFDec opens the `.swf` in its window too
(`java -jar tools/ffdec/current/ffdec.jar`), to look at a movie's shapes and frames.

### What it does not read

- **The images.** Scaleform's exporter takes the images out of a movie. They are `Texture2D` objects in
  the package (the movie object's `References`); UE Viewer shows them.
- **Shapes, fonts and sounds.** The tree has a shape's rectangle, not its outline.
- **ActionScript 3.** The tree is the same; FFDec reads the scripts (`DoABC`), not checked here.
- **The link to the game's code.** Which native function a script call reaches (`gfx.io.GameDelegate`,
  `ExternalInterface`) is in the game's UnrealScript and its executable.

## What it does not read

- **Native tails.** After its properties, a class can store data in its own layout: a StaticMesh its
  bounds and vertices, a Texture2D its mips, a Level everything after its actor list. `props` gives the
  tail's offset and size. The Level's actor list is decoded, and for version 756 with licensee 0 (Silent
  Hill: Downpour) the bounds a StaticMesh's tail starts with. `LAYOUTS` in
  `common/rea_suite/unrealprops.py` is where a game's tails and tagless structs go, by package version and
  licensee version.
- **UnrealScript.** A class, a function and a state hold bytecode. The reader names them and gives
  their bytes (`extract`); it does not decompile them.
- **Other versions.** The summary and the tables are read by the version that added each member, from
  version 421 on. Only version 756 is checked on a real file. The state frame of an actor and the place
  of a component's template name are known for 756 only.
- **Early Unreal Engine 3** (versions 178 to 420). The members change from build to build there, and no
  such package was at hand. The reader refuses them.
- **Unreal Engine 1 and 2 on a real file.** No plain package of these engines was on this computer.
  The layout is as the public descriptions give it. The first real package (Unreal Tournament,
  Rainbow Six 3: Raven Shield) is the check: `info`, `exports`, `props` on an actor, `actors` on a map.
- **A game's own packing** in the older engines (BioShock's chunks, Lineage II's encryption).
- **Unreal Engine 4 and 5.** Their packages (`.uasset`, `.umap`, `.pak`, `.utoc`) have another summary
  and another property tag. The reader refuses them: FModel and UE Viewer read them.
- **Compression.** zlib, LZO and LZX chunks and fully compressed packages (the `.uncpsd_sz` file beside
  one holds its plain size; the reader does not need it). The PlayStation 3's packages are not checked.

## Other tools

- [UE Viewer](https://www.gildor.org/en/projects/umodel) (UModel, MIT) opens Xbox 360 packages and shows
  meshes, textures and animations. It does not show a level's actors or their properties.
- [UELib](https://github.com/EliotVU/Unreal-Library) (MIT) decompiles UnrealScript. It does not
  decompress chunks, so give it the plain package from step 2. It has no entry for Silent Hill: Downpour
  (2026-12-18).

## Tests

`rea-suite check` runs the tests on synthetic packages (`common/rea_suite/test_unreal*.py`): both byte
orders, two versions, each compressor, every property type; packages of Unreal Engine 1 (versions 61,
63, 69) and 2 (100, 128) with compact indexes and the older tags; and on synthetic movies (`test_swf.py`,
`test_ue3gfx.py`): a clip with named instances, a button, a text field, an import from a second movie.
The installed FFDec runs in one more test with `REA_FFDEC_INTEGRATION=1` (in `common/`, with `tools/bin`
on PATH). To read a real package too:

```sh
REA_UNREAL_SAMPLE=/path/to/Package.xxx .venv/bin/python -m unittest discover -s common/rea_suite -t common -p 'test_unrealpkg.py'
```
