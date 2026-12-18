"""CloneCD's control file (.ccd) to a cue sheet, so the .img beside it opens anywhere.

A .ccd is an INI text. `[TRACK n]` gives a track's MODE (0 audio, 1 Mode 1, 2 Mode 2) and its
indexes as sector numbers (`INDEX 1=`, sometimes `INDEX 0=`). An older file has only the disc's
table of contents: `[Entry n]` with Point (the track number, 1 to 99; 0xA0 and up are not
tracks), Control (bit 2 set: data) and PLBA (the first sector); a data track's mode is then
read from its first sector in the .img (byte 15 of 2352).

The .img holds raw 2352-byte sectors, which is what `MODEn/2352` and `AUDIO` in a cue sheet
mean, so the image itself is not rewritten. The .sub file (subchannel data) has no place in a
cue sheet and is left out.
"""

from __future__ import annotations

import configparser
import re
from collections.abc import Callable
from pathlib import Path

SECTOR = 2352
FRAMES = 75  # sectors per second
MODES = {0: "AUDIO", 1: "MODE1/2352", 2: "MODE2/2352"}


class CcdError(ValueError):
    """Not a CloneCD control file, or one with no tracks."""


def looks_like(head: bytes) -> bool:
    return head.lstrip(b"\xef\xbb\xbf\r\n ").startswith(b"[CloneCD]")


def msf(sector: int) -> str:
    return f"{sector // FRAMES // 60:02d}:{sector // FRAMES % 60:02d}:{sector % FRAMES:02d}"


def _number(text: str) -> int:
    return int(text, 0)


def tracks(text: str, mode_at: Callable[[int], int] | None = None) -> list[dict]:
    """Every track: number, mode (a key of MODES) and its indexes {index number: sector}.
    `mode_at(sector)` gives a data track's mode from the image, for a file without [TRACK]."""
    ini = configparser.ConfigParser(strict=False, interpolation=None)
    try:
        ini.read_string(text)
    except configparser.Error as exc:
        raise CcdError(f"not a CloneCD control file: {exc}") from None
    found = []
    try:
        for section in ini.sections():
            if named := re.fullmatch(r"TRACK (\d+)", section, re.IGNORECASE):
                rows = ini[section]
                indexes = {
                    int(key.split()[1]): _number(value)
                    for key, value in rows.items()
                    if re.fullmatch(r"index \d+", key)
                }
                found.append(
                    {"track": int(named[1]), "mode": _number(rows["mode"]), "indexes": indexes}
                )
        if not found:
            found = _from_entries(ini, mode_at)
    except (KeyError, ValueError) as exc:
        raise CcdError(f"the control file's values do not read: {exc}") from None
    if not found:
        raise CcdError("no tracks in the control file")
    return sorted(found, key=lambda row: row["track"])


def _from_entries(ini: configparser.ConfigParser, mode_at) -> list[dict]:
    found = []
    for section in ini.sections():
        if not re.fullmatch(r"Entry \d+", section, re.IGNORECASE):
            continue
        rows = ini[section]
        point = _number(rows["point"])
        if not 1 <= point <= 99:
            continue
        first, mode = _number(rows["plba"]), 0
        if _number(rows["control"]) & 4:
            if mode_at is None:
                raise CcdError("no [TRACK] sections, and no .img beside it to read the modes from")
            mode = mode_at(first)
        found.append({"track": point, "mode": mode, "indexes": {1: first}})
    return found


def cue(found: list[dict], image_name: str) -> str:
    """The cue sheet: one FILE, every track with its indexes."""
    lines = [f'FILE "{image_name}" BINARY']
    for row in found:
        if row["mode"] not in MODES:
            raise CcdError(f"track {row['track']} has mode {row['mode']}, not 0, 1 or 2")
        lines.append(f"  TRACK {row['track']:02d} {MODES[row['mode']]}")
        for index, sector in sorted(row["indexes"].items()):
            lines.append(f"    INDEX {index:02d} {msf(sector)}")
    return "\n".join(lines) + "\n"


def image_beside(path: Path) -> Path | None:
    """The .img of a .ccd: the same name, whatever the case of the extension."""
    for suffix in (".img", ".IMG", ".Img"):
        if path.with_suffix(suffix).is_file():
            return path.with_suffix(suffix)
    return None


def mode_reader(image: Path) -> Callable[[int], int]:
    def mode_at(sector: int) -> int:
        with image.open("rb") as f:
            f.seek(sector * SECTOR + 15)
            mode = f.read(1)
        if mode not in (b"\x01", b"\x02"):
            raise CcdError(f"sector {sector} of {image.name} is not a Mode 1 or Mode 2 sector")
        return mode[0]

    return mode_at
