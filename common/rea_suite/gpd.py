"""GPD, a profile's record of one title (or, as FFFE07D1.gpd, of the dashboard): the achievements
with their state, the title's settings, images and strings. An XDBF file like a title's SPA
(xdbf.py reads the container), with namespaces of its own. A profile package (a CON package of
content type Profile) holds one per title played: `rea-suite xbox360 package extract` gets them.

  read(data) -> dict        everything as JSON-ready data; images by id in ["images"]

Layouts (big-endian; free60's GPD page, Xenia's xdbf structures):

- achievement: struct size (0x1C), id, image id, gamerscore, flags, unlock time (FILETIME), then
  the name, the description and the description while locked, each zero-ended UTF-16.
- title (the dashboard's file): title id, achievements possible and earned, gamerscore possible
  and earned, avatar award counts, flags, last played (FILETIME), the name.
- setting: id, two u16, the type, seven unused bytes, the value at 0x10 (a text or binary value:
  its length there, its bytes at 0x18).

Ids 0x100000000 and 0x200000000 in a namespace are the sync list and sync data of Xbox Live;
they are counted, not decoded.
"""

from __future__ import annotations

import struct
from datetime import UTC, datetime, timedelta

from rea_suite import xdbf
from rea_suite.spa import SHOW_UNACHIEVED, TYPES
from rea_suite.text import decoded

ACHIEVEMENT, IMAGE, SETTING, TITLE, STRING, SECURITY = 1, 2, 3, 4, 5, 6
SYNC_IDS = (0x100000000, 0x200000000)
EARNED, EARNED_ONLINE = 0x20000, 0x10000
SETTING_TYPES = {
    0: "context",
    1: "int32",
    2: "int64",
    3: "double",
    4: "text",
    5: "float",
    6: "binary",
    7: "time",
    0xFF: "none",
}
# The settings a profile most often holds (free60's list); another id is printed as it is.
SETTING_NAMES = {
    0x10040002: "y axis inversion",
    0x10040003: "controller vibration",
    0x10040004: "gamer zone",
    0x10040005: "region",
    0x10040006: "gamerscore",
    0x10040018: "titles played",
    0x10040019: "achievements earned",
    0x10040021: "difficulty",
    0x10040024: "control sensitivity",
    0x10040056: "gamerscore earned in the title",
    0x10040057: "achievements earned in the title",
    0x402C0011: "motto",
    0x40520041: "location",
    0x4064000F: "gamer picture key",
    0x41040040: "gamer name",
    0x63E83FFD: "title specific 3",
    0x63E83FFE: "title specific 2",
    0x63E83FFF: "title specific 1",
}
BINARY_SHOWN = 64


def filetime(value: int) -> str | None:
    """A FILETIME (100 ns since 1601) as UTC text; None for zero or a value out of range."""
    if value <= 0:
        return None
    try:
        when = datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=value // 10)
    except OverflowError:
        return None
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def texts(raw: bytes, count: int) -> list[str]:
    """`count` zero-ended UTF-16 texts one after another; missing ones are empty."""
    found, at = [], 0
    for _ in range(count):
        end = at
        while end + 2 <= len(raw) and raw[end : end + 2] != b"\0\0":
            end += 2
        found.append(decoded(raw[at:end], "utf-16-be"))
        at = end + 2
    return found


def achievement(r: xdbf.Reader) -> dict:
    size, ach_id, image, score, flags, unlocked = struct.unpack(">IIIiIq", r.bytes(0, 0x1C))
    name, description, locked = texts(r.data[max(size, 0x1C) :], 3)
    return {
        "id": ach_id,
        "name": name,
        "description": description,
        "lockedDescription": locked,
        "image": image,
        "gamerscore": score,
        "type": TYPES.get(flags & 7, "None"),
        "secret": not flags & SHOW_UNACHIEVED,
        "earned": bool(flags & EARNED),
        "earnedOnline": bool(flags & EARNED_ONLINE),
        "unlocked": filetime(unlocked),
        "flags": hex(flags),
    }


def title(r: xdbf.Reader) -> dict:
    title_id, possible, earned, score, score_earned = struct.unpack(">Iiiii", r.bytes(0, 20))
    flags, played = struct.unpack(">Iq", r.bytes(0x1C, 12))
    return {
        "titleId": f"{title_id:08X}",
        "name": texts(r.data[0x28:], 1)[0],
        "achievements": possible,
        "achievementsEarned": earned,
        "gamerscore": score,
        "gamerscoreEarned": score_earned,
        "avatarAwards": list(r.bytes(0x16, 6)),
        "lastPlayed": filetime(played),
        "flags": hex(flags),
    }


def setting(r: xdbf.Reader) -> dict:
    setting_id, kind = r.u32(0), r.bytes(8, 1)[0]
    found = {"id": f"{setting_id:08X}", "type": SETTING_TYPES.get(kind, f"type {kind}")}
    if setting_id in SETTING_NAMES:
        found["name"] = SETTING_NAMES[setting_id]
    if kind in (0, 1):
        found["value"] = struct.unpack(">i", r.bytes(0x10, 4))[0]
    elif kind == 2:
        found["value"] = struct.unpack(">q", r.bytes(0x10, 8))[0]
    elif kind == 3:
        found["value"] = struct.unpack(">d", r.bytes(0x10, 8))[0]
    elif kind == 5:
        found["value"] = struct.unpack(">f", r.bytes(0x10, 4))[0]
    elif kind == 7:
        found["value"] = filetime(struct.unpack(">q", r.bytes(0x10, 8))[0])
    elif kind in (4, 6):
        value = r.bytes(0x18, r.u32(0x10))
        if kind == 4:
            found["value"] = texts(value, 1)[0]
        else:
            found["bytes"] = len(value)
            found["value"] = value[:BINARY_SHOWN].hex()
    return found


def read(data: bytes) -> dict:
    """A GPD's entries by kind. An entry that does not read is listed in "unknown", never dropped."""
    try:
        container = xdbf.read(data)
    except xdbf.XdbfError as exc:
        raise ValueError(f"GPD: {exc}") from None
    found: dict = {
        "achievements": [],
        "titles": [],
        "settings": [],
        "strings": {},
        "images": {},
        "syncEntries": 0,
        "unknown": [],
    }
    readers = {ACHIEVEMENT: ("achievements", achievement), TITLE: ("titles", title)}
    readers[SETTING] = ("settings", setting)
    for entry in container.entries:
        if entry.id in SYNC_IDS:
            found["syncEntries"] += 1
        elif entry.namespace == IMAGE:
            found["images"][entry.id] = entry.data
        elif entry.namespace == STRING:
            found["strings"][f"{entry.id:#x}"] = texts(entry.data, 1)[0]
        elif entry.namespace in readers:
            key, reader = readers[entry.namespace]
            try:
                found[key].append(reader(xdbf.Reader(entry.data, f"{key} entry {entry.id:#x}")))
            except (xdbf.XdbfError, struct.error) as exc:
                found["unknown"].append({"namespace": entry.namespace, "why": str(exc)})
        else:
            found["unknown"].append(
                {"namespace": entry.namespace, "id": f"{entry.id:#x}", "bytes": len(entry.data)}
            )
    return found
