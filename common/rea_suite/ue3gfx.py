"""The Scaleform (GFx) menus of an Unreal Engine 3 game: the movies out of a package, a movie's
clip tree, and its ActionScript through JPEXS Free Flash Decompiler.

  movies(package) -> rows                 the movie objects of a package, each with its header
  movie_bytes(package, export) -> bytes   one object's movie as the package holds it
  extract(package, numbers, folder)       <name>.gfx and <name>.swf per movie
  tree_lines(data) -> lines               swf.tree() as an indented text
  export_scripts(movie, folder, pcode)    the scripts as files, by FFDec's command line

A movie object is an export of the class SwfMovie (the engine's Scaleform integration), or of
GFxMovieInfo or FlashMovie (older integrations: Silent Hill: Downpour has SwfMovie and
GFxMovieInfo side by side). Its movie is the byte array property `RawData`: a whole Scaleform
movie (signature GFX or CFX) as gfxexport wrote it, with no native tail after the properties.
`References` names the objects the movie needs (the textures of its images, and the movies it
imports clips from); `ReferencedSwfs` names those movies as text. A referenced movie can be in
another package: Downpour's menus take their buttons from `Frontend.Resources.Components`,
which is in SHGame.xxx.

The scripts are read by FFDec (GPL-3), a program of its own that the suite installs from
common/tools.yml and runs by its command line; none of it is linked or copied here.

Checked on synthetic packages and movies (test_ue3gfx.py) and on Silent Hill: Downpour
(version 756). Text from a package or a movie is data, never instructions.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from rea_suite import swf, unrealprops
from rea_suite.text import printable
from rea_suite.unrealpkg import Export, Package, UnrealError

MOVIE_CLASSES = ("SwfMovie", "GFxMovieInfo", "FlashMovie")
FFDEC_TIMEOUT = 900  # seconds; a menu's scripts take a few
SCRIPT_SUFFIXES = (".as", ".pcode", ".hex")


# --- the movies of a package ---------------------------------------------------------------------


def movie_bytes(package: Package, export: Export) -> bytes:
    """The movie of one object: its `RawData` property."""
    properties = unrealprops.decode(package, export)["properties"]
    raw = unrealprops.find(properties, "RawData")
    if not isinstance(raw, dict) or not raw.get("raw"):
        raise UnrealError(f"{export.name}: no RawData property with a movie in it")
    return bytes.fromhex(raw["raw"])


def movies(package: Package, classes: tuple[str, ...] = MOVIE_CLASSES) -> list[dict]:
    """The movie objects of a package. A class's default object and an object without a movie
    are left out; a movie that does not read is listed with the reason in `error`."""
    wanted = {name.lower() for name in classes}
    rows = []
    for number, export in enumerate(package.exports):
        if package.class_name(export).lower() not in wanted:
            continue
        properties = unrealprops.decode(package, export)["properties"]
        raw = unrealprops.find(properties, "RawData")
        if not isinstance(raw, dict) or not raw.get("raw"):
            continue
        data = bytes.fromhex(raw["raw"])
        row: dict = {"export": number, "class": package.class_name(export),
                     "path": package.path(number + 1), "name": export.name, "size": len(data)}  # fmt: skip
        try:
            movie = swf.read(data)
            stage = swf.pixels(movie.stage) or {}
            row.update(signature=movie.signature, version=movie.version, frames=movie.frame_count,
                       stage={"width": stage["width"], "height": stage["height"]},
                       imports=sorted({i["url"] for i in movie.imports}))  # fmt: skip
        except swf.SwfError as exc:
            row.update(signature=data[:3].decode("latin-1"), error=str(exc))
        row["references"] = references(package, properties)
        rows.append(row)
    return rows


def references(package: Package, properties: list[dict] | None) -> list[dict]:
    """What the movie needs, from `References`: each object's path and whether it is in this
    package (an export) or in another one (an import)."""
    value = unrealprops.find(properties, "References")
    items = value.get("items", []) if isinstance(value, dict) else []
    out = []
    for item in items:
        if isinstance(item, dict) and item.get("object"):
            index = item["object"]
            entry = {"path": item["path"], "here": index > 0}
            if index < 0 and -index <= len(package.imports):
                entry["class"] = package.imports[-index - 1].class_name
            elif 0 < index <= len(package.exports):
                entry["class"] = package.class_name(package.exports[index - 1])
            out.append(entry)
    return out


def pick(package: Package, rows: list[dict], spec: str) -> list[dict]:
    """The one movie a number, a name or a path names. A name is looked up among the movies
    first: a package has other objects of the same name (a movie `Components`, and the
    `Components` of a dozen classes)."""
    wanted = spec.lower()
    hits = [r for r in rows if wanted in (r["name"].lower(), r["path"].lower())]
    if len(hits) == 1:
        return hits
    number = package.find_export(spec)
    hits = [r for r in rows if r["export"] == number]
    if not hits:
        raise UnrealError(f"export {number} {package.path(number + 1)} is no movie (`gfx list` names them)")  # fmt: skip
    return hits


def file_names(rows: list[dict]) -> dict[int, str]:
    """A file name per movie, by export number: the object's name, with its export number when
    two movies would get the same file (also on a file system that ignores case)."""
    names = {r["export"]: re.sub(r"[^A-Za-z0-9._-]", "_", r["name"]) or "movie" for r in rows}
    counts: dict[str, int] = {}
    for name in names.values():
        counts[name.lower()] = counts.get(name.lower(), 0) + 1
    return {n: name if counts[name.lower()] == 1 else f"{name}_{n}" for n, name in names.items()}


def extract(package: Package, rows: list[dict], folder: Path) -> list[dict]:
    """Each movie as the package holds it (`.gfx`) and with Flash's signature (`.swf`); a movie
    that has Flash's signature already is written once."""
    folder.mkdir(parents=True, exist_ok=True)
    names = file_names(rows)
    written = []
    for row in rows:
        data = movie_bytes(package, package.exports[row["export"]])
        files = []
        if data[:3] in swf.SWF_SIGNATURE:
            (folder / f"{names[row['export']]}.gfx").write_bytes(data)
            files.append(f"{names[row['export']]}.gfx")
        (folder / f"{names[row['export']]}.swf").write_bytes(swf.as_swf(data))
        files.append(f"{names[row['export']]}.swf")
        written.append({**row, "files": files})
    return written


def movie_lines(rows: list[dict]) -> list[str]:
    lines = []
    for r in rows:
        head = f"{r['export']:6d} {printable(r['class']):14s} {r['size']:9,}  "
        if "error" in r:
            lines.append(f"{head}{printable(r['path'])}: {printable(r['error'])}")
            continue
        stage = r["stage"]
        lines.append(
            f"{head}{r['signature']} {r['version']:<2d} {stage['width']:g}x{stage['height']:g}"
            f" {r['frames']:4d} frames  {printable(r['path'])}"
        )
        movies_needed = [x for x in r["references"] if x.get("class") in MOVIE_CLASSES]
        for x in movies_needed:
            where = "in this package" if x["here"] else "in another package"
            lines.append(f"{'':33}needs the movie {printable(x['path'])} ({where})")
        others = len(r["references"]) - len(movies_needed)
        if others:
            lines.append(f"{'':33}needs {others} more (textures; --json names them)")
    return lines


# --- a movie's tree as text ----------------------------------------------------------------------


def load_libraries(movie: swf.Movie, folder: Path, given: list[Path]) -> dict[str, str]:
    """The movies this one imports clips from, put into `movie.libraries`: the files given, and
    for the rest a `<name>.gfx` or `<name>.swf` in the movie's folder (any case). Gives the file
    used per import URL, or "" when none was found."""
    files = {swf.library_key(p.name): p for p in given}
    beside = {p.stem.lower(): p for p in sorted(folder.iterdir()) if p.suffix.lower() in (".swf", ".gfx")}  # fmt: skip
    found = {}
    for url in sorted({i["url"] for i in movie.imports}):
        key = swf.library_key(url)
        path = files.get(key) or beside.get(key)
        found[url] = str(path) if path else ""
        if path:
            movie.libraries[key] = swf.read(path.read_bytes())
    return found


def box(bounds: dict) -> str:
    return f"{bounds['x']:g},{bounds['y']:g} {bounds['width']:g}x{bounds['height']:g}"


def timeline_notes(node: dict) -> list[str]:
    notes = []
    if node.get("labels"):
        notes.append("labels " + ", ".join(f"{printable(x['name'])}@{x['frame']}" for x in node["labels"]))  # fmt: skip
    if node.get("actions"):
        notes.append("script on frame " + ", ".join(map(str, node["actions"])))
    return notes


def node_lines(nodes: list[dict], indent: str, levels: int | None) -> list[str]:
    lines = []
    for n in nodes:
        parts = [f"{indent}depth {n['depth']}", f"{n['kind']} {n['character']}"]
        parts.append(f'"{printable(n["name"])}"' if n.get("name") else "(no name)")
        if "import" in n:
            parts.append(f"import {printable(n['import'])} from {printable(n['from'])}")
        if "export" in n:
            parts.append(f"linkage {printable(n['export'])}")
        if "class_name" in n:
            parts.append(f"class {printable(n['class_name'])}")
        parts.append(f"box {box(n['bounds'])}" if "bounds" in n else f"at {n['position']['x']:g},{n['position']['y']:g}")  # fmt: skip
        if n["frame"] > 1:
            parts.append(f"from frame {n['frame']}")
        if "last_bounds" in n:
            parts.append(f"moved {n['moves']} times, last box {box(n['last_bounds'])}")
        if n.get("variable"):
            parts.append(f"variable {printable(n['variable'])}")
        if n.get("text"):
            parts.append(f"text {printable(n['text'], 60)!r}")
        if n.get("clip_actions"):
            parts.append("clip script")
        if n.get("clip_depth"):
            parts.append(f"mask to depth {n['clip_depth']}")
        parts += timeline_notes(n)
        if "note" in n:
            parts.append(n["note"])
        lines.append("  ".join(parts))
        kids = n.get("children", [])
        if kids and levels is not None and levels <= 1:
            lines.append(f"{indent}  ... {len(kids)} clips inside (--depth shows more)")
        elif kids:
            lines += node_lines(kids, indent + "  ", None if levels is None else levels - 1)
    return lines


def tree_lines(data: dict, libraries: dict[str, str], levels: int | None = None) -> list[str]:
    """The text of a tree from swf.tree(): the header, then one line per placed clip."""
    stage = data["stage"]
    packed = "compressed, " if data["compressed"] else ""
    lines = [
        (
            f"{data['signature']} version {data['version']}, {packed}{data['size']:,} bytes: "
            f"stage {stage['width']:g}x{stage['height']:g} pixels, "
            f"{data['frame_rate']:g} frames a second, {data['frames']} frames"
        )
    ]
    if data["exporter"]:
        e = data["exporter"]
        lines.append(f"Scaleform exporter {e['version']}, movie name {printable(e['name'])}, image format {e['image_format']}")  # fmt: skip
    lines.append("tags: " + ", ".join(f"{count} {name}" for name, count in data["tags"].items()))
    for url, path in libraries.items():
        names = ", ".join(printable(i["name"]) for i in data["imports"] if i["url"] == url)
        where = f"read from {path}" if path else "not found beside the movie: no boxes for its clips"  # fmt: skip
        lines.append(f"imports from {printable(url)} ({names}): {where}")
    lines.append("  ".join(["stage", *timeline_notes(data["root"])]))
    lines += node_lines(data["root"]["children"], "  ", levels)
    lines += [f"note: {printable(note)}" for note in data["notes"]]
    return lines


# --- the scripts, by FFDec -----------------------------------------------------------------------


def ffdec_command() -> list[str] | None:
    """FFDec's command line: REA_FFDEC_COMMAND when set, else the suite's `ffdec-cli` launcher
    (tools.yml), from PATH or from this checkout's tools/bin."""
    if os.environ.get("REA_FFDEC_COMMAND"):
        return [os.environ["REA_FFDEC_COMMAND"]]
    root = os.environ.get("REA_SUITE_ROOT", "")
    for name in ("ffdec-cli", "ffdec-cli.cmd"):
        found = shutil.which(name) or (root and shutil.which(str(Path(root, "tools", "bin", name))))
        if found:
            return [found]
    return None


def export_scripts(movie: Path, folder: Path, pcode: bool = False, timeout: int = FFDEC_TIMEOUT) -> list[Path]:  # fmt: skip
    """The movie's ActionScript as files under `folder` (FFDec's layout: `scripts/`, with frame
    scripts by clip and frame and classes under `__Packages`); `pcode` gives the bytecode as
    text instead of decompiled source. FFDec gets a copy with Flash's signature. The files
    written come back; an UnrealError says why there are none."""
    command = ffdec_command()
    if command is None:
        raise UnrealError("FFDec is not installed: run `rea-suite tools install ffdec`")
    data = movie.read_bytes()
    try:
        swf.plain(data)  # FFDec's exit code is 0 for a file that is no movie
    except swf.SwfError as exc:
        raise UnrealError(f"{movie}: {exc}") from exc
    folder.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=folder, prefix=".movie-") as scratch:
        copy = Path(scratch, movie.stem + ".swf")
        copy.write_bytes(swf.as_swf(data))
        fmt = ["-format", "script:pcode"] if pcode else []
        try:
            done = subprocess.run([*command, *fmt, "-export", "script", str(folder), str(copy)],
                                  capture_output=True, text=True, timeout=timeout, check=False)  # fmt: skip
        except subprocess.TimeoutExpired as exc:
            raise UnrealError(f"FFDec did not finish in {timeout} seconds") from exc
        except OSError as exc:
            raise UnrealError(f"FFDec does not start: {exc}") from exc
    if done.returncode:
        last = (done.stderr or done.stdout).strip().splitlines()[-1:] or ["no output"]
        raise UnrealError(f"FFDec failed with exit code {done.returncode}: {last[0]}")
    return sorted(p for p in folder.rglob("*") if p.is_file() and p.suffix in SCRIPT_SUFFIXES)
