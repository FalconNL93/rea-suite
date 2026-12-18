"""Files of Bullfrog's DOS games (Theme Park, Theme Hospital, Syndicate, Dungeon Keeper) without
the game: RNC-packed files unpacked, and the sprites of a `.TAB` and `.DAT` pair as PNG.

  rea-suite bullfrog rnc info <file> [--json]          the header, and whether both CRCs hold
  rea-suite bullfrog rnc unpack <file> -o <out>        the plain file
  rea-suite bullfrog sprites list <tab> [--dat F] [--encoding E] [--json]
                                                       the sprites: offset, size, bytes used
  rea-suite bullfrog sprites export <tab> -o <dir> [--dat F] [--palette F] [--encoding E]
                                    [--sprite N] [--sheet]
                                                       <number>.png per sprite, or sheet.png

The data file is the table's name with `.DAT` unless --dat names it. A packed table, data or
palette file is unpacked in memory. --encoding is rle (the default), complex (Theme Hospital) or
planar (Syndicate); the file does not say which, so look at the pictures. Without --palette the
colors are shades of gray. The formats are in rnc.py and bfsprites.py.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from rea_suite import bfsprites, rnc
from rea_suite.gxtexture import png


def rnc_info(data: bytes) -> dict:
    fields = rnc.header(data)
    try:
        rnc.unpack(data)
        problem = None
    except rnc.RncError as exc:
        problem = str(exc)
    return {**asdict(fields), "file_size": len(data), "verified": problem is None, "problem": problem}  # fmt: skip


def rnc_lines(row: dict) -> list[str]:
    return [
        f"RNC method {row['method']}, {row['blocks']} blocks, leeway {row['leeway']}",
        f"packed    {row['packed_size']:,} bytes (file {row['file_size']:,}), CRC {row['packed_crc']:#06x}",
        f"unpacked  {row['unpacked_size']:,} bytes, CRC {row['unpacked_crc']:#06x}",
        "unpacks, both CRCs hold" if row["verified"] else f"does not unpack: {row['problem']}",
    ]


def data_file(tab: Path, named: str | None, cwd: Path) -> Path:
    """The table's data file: --dat, else the same name with .DAT in the table's own case."""
    if named:
        return cwd / named
    for suffix in (".DAT", ".dat", ".Dat"):
        if tab.with_suffix(suffix).exists():
            return tab.with_suffix(suffix)
    raise bfsprites.SpriteError(f"no {tab.stem}.DAT beside {tab.name}: name the data file with --dat")  # fmt: skip


def load_sprites(args: argparse.Namespace) -> list[bfsprites.Sprite]:
    tab = args.caller_cwd / args.tab
    dat = rnc.load(data_file(tab, args.dat, args.caller_cwd).read_bytes())
    table = bfsprites.entries(rnc.load(tab.read_bytes()))
    return [bfsprites.decode(dat, entry, args.encoding) for entry in table]


def sprite_row(sprite: bfsprites.Sprite) -> dict:
    return {**asdict(sprite.entry), "pixels": sum(sprite.opaque), "truncated": sprite.truncated}


def sprite_lines(rows: list[dict]) -> list[str]:
    lines = [f"{r['index']:5d} {r['offset']:#10x} {r['width']:3d} x {r['height']:<3d} {r['pixels']:6,} pixels{'  truncated' if r['truncated'] else ''}" for r in rows]  # fmt: skip
    bad = sum(r["truncated"] for r in rows)
    if bad:
        lines.append(f"{bad} of {len(rows)} sprites do not fit their size: wrong data file or --encoding?")  # fmt: skip
    return lines


def export(args: argparse.Namespace, sprites: list[bfsprites.Sprite]) -> int:
    colors = bfsprites.palette(rnc.load((args.caller_cwd / args.palette).read_bytes()) if args.palette else None)  # fmt: skip
    if args.sprite is not None:
        if not 0 <= args.sprite < len(sprites):
            raise bfsprites.SpriteError(f"no sprite {args.sprite}: the table has {len(sprites)}")
        sprites = [sprites[args.sprite]]
    sprites = [s for s in sprites if s.entry.width and s.entry.height]
    out = args.caller_cwd / args.out
    out.mkdir(parents=True, exist_ok=True)
    if args.sheet:
        (out / "sheet.png").write_bytes(png(*bfsprites.sheet(sprites, colors)))
    else:
        for sprite in sprites:
            picture = png(sprite.entry.width, sprite.entry.height, bfsprites.rgba(sprite, colors))
            (out / f"{sprite.entry.index:04d}.png").write_bytes(picture)
    print(f"{len(sprites)} sprites in {args.out}{'/sheet.png' if args.sheet else ''}{'' if args.palette else ' (no palette: gray)'}")  # fmt: skip
    return 0 if sprites else 1


def run(args: argparse.Namespace) -> int:
    if args.area == "sprites":
        sprites = load_sprites(args)
        if args.command == "export":
            return export(args, sprites)
        result: object = [sprite_row(sprite) for sprite in sprites]
        lines = sprite_lines(result)
    else:
        data = (args.caller_cwd / args.file).read_bytes()
        if args.command == "unpack":
            plain = rnc.unpack(data)
            (args.caller_cwd / args.out).write_bytes(plain)
            print(f"RNC method {rnc.header(data).method}: {len(data):,} -> {len(plain):,} bytes in {args.out}")  # fmt: skip
            return 0
        result = rnc_info(data)
        lines = rnc_lines(result)
    print(json.dumps(result, indent=1) if args.json else "\n".join(lines))
    return 0


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="rea-suite bullfrog", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)  # fmt: skip
    top.add_argument("--caller-cwd", type=Path, default=Path.cwd(), help=argparse.SUPPRESS)
    areas = top.add_subparsers(dest="area", required=True)

    packed = areas.add_parser("rnc").add_subparsers(dest="command", required=True)
    info = packed.add_parser("info")
    info.add_argument("file")
    info.add_argument("--json", action="store_true")
    unpack = packed.add_parser("unpack")
    unpack.add_argument("file")
    unpack.add_argument("-o", "--out", required=True)

    sprites = areas.add_parser("sprites").add_subparsers(dest="command", required=True)
    for name in ("list", "export"):
        sub = sprites.add_parser(name)
        sub.add_argument("tab")
        sub.add_argument("--dat")
        sub.add_argument("--encoding", choices=bfsprites.ENCODINGS, default="rle")
        if name == "list":
            sub.add_argument("--json", action="store_true")
        else:
            sub.add_argument("-o", "--out", required=True)
            sub.add_argument("--palette")
            sub.add_argument("--sprite", type=int)
            sub.add_argument("--sheet", action="store_true")
    return top


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return run(args)
    except (rnc.RncError, bfsprites.SpriteError, OSError) as exc:
        print(f"rea-suite bullfrog: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
