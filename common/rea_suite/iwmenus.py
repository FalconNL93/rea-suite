"""Compiled menus in an Xbox 360 zone of Infinity Ward's engine (`iwzone`): the menu list, each
menuDef with its itemDefs (list boxes, edit fields, multi lists, key handlers), printed in a
.menu-like text form. The struct offsets are a `MenuLayout` per game (`LAYOUTS`); the zone rules
are `iwzone`'s. Unnamed non-zero fields are printed with their offset, never dropped. Materials
inline in the stream are skipped by finding the next struct; materials loaded earlier are named by
an estimate, marked as a guess.

  decode(zone) -> (menu list name, [Menu], notes)
  render(zone, menu) -> str

Checked on Call of Duty 2 (Xbox 360): all 69 menus of mp_ui.ff and 33 of ui.ff, against the PC
release's menu keyword tables (the same offsets) and its .menu files.
"""

from __future__ import annotations

import bisect
import math
import struct
from dataclasses import dataclass, field

from rea_suite.iwzone import INLINE, Zone
from rea_suite.text import printable

ITEM_TYPES = {
    0: "TEXT",
    1: "BUTTON",
    2: "RADIOBUTTON",
    3: "CHECKBOX",
    4: "EDITFIELD",
    5: "COMBO",
    6: "LISTBOX",
    7: "MODEL",
    8: "OWNERDRAW",
    9: "NUMERICFIELD",
    10: "SLIDER",
    11: "YESNO",
    12: "MULTI",
    13: "DVARENUM",
    14: "BIND",
    15: "MENUMODEL",
    16: "VALIDFILEFIELD",
    17: "DECIMALFIELD",
    18: "UPREDITFIELD",
}
STYLES = {
    0: "EMPTY",
    1: "FILLED",
    2: "GRADIENT",
    3: "SHADER",
    4: "TEAMCOLOR",
    5: "CINEMATIC",
    6: "DVAR_SHADER",
    7: "LOADBAR",
}
BORDERS = {0: "NONE", 1: "FULL", 2: "HORZ", 3: "VERT", 4: "KCGRADIENT"}
HALIGN = {
    0: "SUBLEFT",
    1: "LEFT",
    2: "CENTER",
    3: "RIGHT",
    4: "FULLSCREEN",
    5: "NOSCALE",
    6: "TO640",
    7: "CENTER_SAFEAREA",
}
VALIGN = {
    0: "SUBTOP",
    1: "TOP",
    2: "CENTER",
    3: "BOTTOM",
    4: "FULLSCREEN",
    5: "NOSCALE",
    6: "TO480",
    7: "CENTER_SAFEAREA",
}
FONTS = {0: "DEFAULT", 1: "NORMAL", 2: "BIG", 3: "SMALL", 4: "BOLD", 5: "CONSOLE"}
TEXTSTYLES = {
    0: "NORMAL",
    1: "BLINK",
    2: "PULSE",
    3: "SHADOWED",
    4: "OUTLINED",
    5: "OUTLINESHADOWED",
    6: "SHADOWEDMORE",
}
TEXTALIGN = {0: "LEFT", 1: "CENTER", 2: "RIGHT", 3: "CENTER2"}
DVARFLAGS = {
    0x1: "enableDvar",
    0x2: "disableDvar",
    0x4: "showDvar",
    0x8: "hideDvar",
    0x10: "focusDvar",
}


@dataclass(frozen=True)
class MenuLayout:
    """Struct sizes and field offsets of one game's compiled menus (big-endian, 32-bit pointers)."""

    menu_size: int
    item_size: int
    listbox_size: int
    editfield_size: int
    multi_size: int
    keyhandler_size: int
    window: dict[str, int]  # offsets in windowDef (the start of both structs)
    menu: dict[str, int]
    item: dict[str, int]
    listbox: dict[str, int]
    editfield_types: frozenset[int]  # item types that carry an editFieldDef
    feeders: dict[int, str] = field(default_factory=dict)
    ownerdraws: dict[int, str] = field(default_factory=dict)
    static_flags: dict[int, str] = field(default_factory=dict)
    keys: dict[int, str] = field(default_factory=dict)


LAYOUTS: dict[str, MenuLayout] = {
    "cod2": MenuLayout(
        menu_size=0x280,
        item_size=0x2F4,
        listbox_size=0x110,
        editfield_size=0x20,
        multi_size=0x188,
        keyhandler_size=0xC,
        window={
            "rect": 0x00,
            "rectClient": 0x60,
            "name": 0xC0,
            "group": 0xC4,
            "cinematic": 0xC8,
            "handle": 0xCC,
            "style": 0xD0,
            "border": 0xD4,
            "ownerDraw": 0xD8,
            "ownerDrawFlags": 0xDC,
            "borderSize": 0xE0,
            "staticFlags": 0xE4,
            "dynamicFlags": 0xE8,
            "runtime": 0xF8,
            "runtime_end": 0x1CC,
            "foreColor": 0x1CC,
            "backColor": 0x1DC,
            "borderColor": 0x1EC,
            "outlineColor": 0x1FC,
            "background": 0x20C,
        },
        menu={
            "font": 0x210,
            "fullScreen": 0x214,
            "itemCount": 0x218,
            "fadeCycle": 0x230,
            "fadeClamp": 0x234,
            "fadeAmount": 0x238,
            "fadeInAmount": 0x23C,
            "blurWorld": 0x240,
            "onOpen": 0x244,
            "onClose": 0x248,
            "onESC": 0x24C,
            "onKey": 0x250,
            "soundLoop": 0x254,
            "focusColor": 0x25C,
            "disableColor": 0x26C,
            "items": 0x27C,
        },
        item={
            "type": 0x270,
            "align": 0x278,
            "textfont": 0x27C,
            "textalign": 0x280,
            "textalignx": 0x284,
            "textaligny": 0x288,
            "textscale": 0x28C,
            "textstyle": 0x290,
            "text": 0x294,
            "parent": 0x29C,
            "mouseEnterText": 0x2A0,
            "mouseExitText": 0x2A4,
            "mouseEnter": 0x2A8,
            "mouseExit": 0x2AC,
            "action": 0x2B0,
            "accept": 0x2B4,
            "onFocus": 0x2B8,
            "leaveFocus": 0x2BC,
            "dvar": 0x2C0,
            "dvarTest": 0x2C4,
            "onKey": 0x2C8,
            "enableDvar": 0x2CC,
            "dvarFlags": 0x2D0,
            "focusSound": 0x2D4,
            "special": 0x2D8,
            "typeData": 0x2EC,
        },
        listbox={
            "elementWidth": 0x34,
            "elementHeight": 0x38,
            "elementStyle": 0x3C,
            "numColumns": 0x40,
            "columns": 0x44,
            "doubleClick": 0x104,
            "notselectable": 0x108,
            "noScrollBars": 0x10C,
        },
        editfield_types=frozenset({0, 4, 9, 10, 11, 14, 16, 17, 18}),
        feeders={
            0x00: "HEADS",
            0x01: "MAPS",
            0x02: "SERVERS",
            0x03: "CLAN_MEMBERS",
            0x04: "ALLMAPS",
            0x05: "REDTEAM_LIST",
            0x06: "BLUETEAM_LIST",
            0x07: "PLAYER_LIST",
            0x08: "TEAM_LIST",
            0x09: "MODS",
            0x0A: "DEMOS",
            0x0B: "SCOREBOARD",
            0x0C: "Q3HEADS",
            0x0D: "SERVERSTATUS",
            0x0E: "FINDPLAYER",
            0x0F: "CINEMATICS",
            0x10: "SAVEGAMES",
            0x11: "PICKSPAWN",
            0x12: "PARTY_MEMBERS",
            0x13: "PARTY_MEMBERS_TALK",
            0x14: "MUTELIST",
            0x15: "PLAYERSTALKING",
            0x16: "SPLITSCREENPLAYERS",
            0x17: "PARTY_MEMBERS_READY",
            0x18: "PLAYER_PROFILES",
        },
        ownerdraws={
            205: "UI_GAMETYPE",
            206: "UI_MAPPREVIEW",
            220: "UI_NETSOURCE",
            221: "UI_NETMAPPREVIEW",
            222: "UI_NETFILTER",
            245: "UI_NETGAMETYPE",
            250: "UI_KEYBINDSTATUS",
            253: "UI_JOINGAMETYPE",
            258: "UI_SAVEGAME_SHOT",
            262: "UI_SAVEGAMENAME",
            263: "UI_SAVEGAMEINFO",
            266: "UI_AMITALKING",
            267: "UI_TALKER1",
            268: "UI_TALKER2",
            269: "UI_TALKER3",
            270: "UI_TALKER4",
            271: "UI_PARTYSTATUS",
            272: "UI_LOGGEDINUSER",
        },
        static_flags={
            0x100000: "decoration",
            0x200000: "horizontalscroll",
            0x400000: "wrapped",
            0x800000: "autowrapped",
            0x1000000: "popup",
        },
        keys={
            1: "BUTTON_A",
            2: "BUTTON_B",
            3: "BUTTON_X",
            4: "BUTTON_Y",
            5: "BUTTON_LSHLDR",
            6: "BUTTON_RSHLDR",
            9: "TAB",
            13: "ENTER",
            14: "BUTTON_START",
            15: "BUTTON_BACK",
            16: "BUTTON_LSTICK",
            17: "BUTTON_RSTICK",
            18: "BUTTON_LTRIG",
            19: "BUTTON_RTRIG",
            20: "DPAD_UP",
            21: "DPAD_DOWN",
            22: "DPAD_LEFT",
            23: "DPAD_RIGHT",
            27: "ESCAPE",
            32: "SPACE",
            127: "BACKSPACE",
            154: "UPARROW",
            155: "DOWNARROW",
            156: "LEFTARROW",
            157: "RIGHTARROW",
            200: "MOUSE1",
            201: "MOUSE2",
        },
    )
}


@dataclass
class Item:
    at: int
    fields: dict
    window: dict
    keys: list[tuple[int, int]]
    typedata: tuple[str, dict] | None
    material: str | None  # an inline material's name
    background_ptr: int  # a material loaded earlier, or 0


@dataclass
class Menu:
    at: int
    fields: dict
    window: dict
    keys: list[tuple[int, int]]
    items: list[Item]


class _Reader:
    def __init__(self, zone: Zone, lay: MenuLayout):
        self.z, self.lay, self.notes = zone, lay, []
        self.d = zone.d
        self.inline_materials: dict[int, tuple[str, int]] = {}  # offset: name, end

    def u(self, at: int) -> int:
        return self.z.u32(at)

    def i(self, at: int) -> int:
        return struct.unpack(">i", struct.pack(">I", self.u(at)))[0]

    def f(self, at: int) -> float:
        return struct.unpack(">f", struct.pack(">I", self.u(at)))[0]

    def rect(self, at: int) -> tuple:
        return (*(self.f(at + 4 * k) for k in range(4)), self.u(at + 16), self.u(at + 20))

    def _rects(self, at: int) -> list[bytes]:
        return [self.d[at + 0x18 * k : at + 0x18 * k + 0x18] for k in range(8)]

    def looks_menu(self, at: int) -> bool:
        if at + self.lay.menu_size > len(self.d):
            return False
        r = self._rects(at)
        w = self.lay.window
        return (
            all(x == r[0] for x in r[1:4])
            and all(x == bytes(24) for x in r[4:8])
            and self.u(at + w["handle"]) == INLINE
            and self.z.is_string(self.u(at + w["name"]))
            and self.u(at + self.lay.menu["itemCount"]) < 1000
        )

    def looks_item(self, at: int, parent: int | None) -> bool:
        if at + self.lay.item_size > len(self.d):
            return False
        r = self._rects(at)
        w = self.lay.window
        if (
            any(x != r[0] for x in r[1:4])
            or any(x != r[4] for x in r[5:8])
            or r[0][8:16] != r[4][8:16]
        ):
            return False
        if self.u(at + w["handle"]) != INLINE or self.u(at + self.lay.item["type"]) > 40:
            return False
        if self.u(at + w["name"]) > len(self.z.strings):
            return False
        return parent is None or self.u(at + self.lay.item["parent"]) == parent

    def scan(self, at: int, pred, limit: int = 0x2000000) -> int | None:
        end = min(len(self.d) - 0x300, at + limit)
        for p in range(at, end):
            if pred(p):
                return p
        return None

    def window(self, at: int) -> dict:
        w = self.lay.window
        out = {
            "rect": [self.rect(at + w["rect"] + 0x18 * k) for k in range(4)],
            "rectClient": [self.rect(at + w["rectClient"] + 0x18 * k) for k in range(4)],
            "dynamicFlags": [self.u(at + w["dynamicFlags"] + 4 * k) for k in range(4)],
            "borderSize": self.f(at + w["borderSize"]),
        }
        for name in (
            "name",
            "group",
            "cinematic",
            "style",
            "border",
            "ownerDraw",
            "ownerDrawFlags",
            "staticFlags",
            "background",
        ):
            out[name] = self.u(at + w[name])
        for name in ("foreColor", "backColor", "borderColor", "outlineColor"):
            out[name] = [self.f(at + w[name] + 4 * k) for k in range(4)]
        out["unknown"] = {
            k: v for k in range(w["runtime"], w["runtime_end"], 4) if (v := self.u(at + k))
        }
        return out

    def keyhandlers(self, at: int) -> tuple[list[tuple[int, int]], int]:
        keys = []
        while True:
            key, action, nxt = self.u(at), self.u(at + 4), self.u(at + 8)
            keys.append((key, action))
            at += self.lay.keyhandler_size
            if nxt != INLINE:
                break
            if len(keys) > 256:
                raise ValueError("a key handler chain longer than 256")
        return keys, at

    def backtrack_keys(self, end: int) -> int | None:
        size = self.lay.keyhandler_size
        for n in range(1, 64):
            s = end - size * n
            ok = all(
                (self.u(s + size * k + 8) == (INLINE if k < n - 1 else 0))
                and self.z.is_string(self.u(s + size * k + 4))
                for k in range(n)
            )
            if ok:
                return n
        return None

    def typedata_size(self, kind: int) -> int | None:
        if kind == 6:
            return self.lay.listbox_size
        if kind == 12:
            return self.lay.multi_size
        return self.lay.editfield_size if kind in self.lay.editfield_types else None

    def typedata(self, at: int, kind: int) -> tuple[str, dict]:
        lb = self.lay.listbox
        if kind == 6:
            n = min(self.u(at + lb["numColumns"]), 16)
            return "listbox", {
                "elementWidth": self.f(at + lb["elementWidth"]),
                "elementHeight": self.f(at + lb["elementHeight"]),
                "elementStyle": self.u(at + lb["elementStyle"]),
                "columns": [
                    tuple(self.i(at + lb["columns"] + 12 * k + 4 * j) for j in range(3))
                    for k in range(n)
                ],
                "doubleClick": self.u(at + lb["doubleClick"]),
                "notselectable": self.u(at + lb["notselectable"]),
                "noScrollBars": self.u(at + lb["noScrollBars"]),
            }
        if kind == 12:
            n = min(self.u(at + 0x180), 32)
            return "multi", {
                "strDef": self.u(at + 0x184),
                "dvarList": [self.u(at + 4 * k) for k in range(n)],
                "dvarStr": [self.u(at + 0x80 + 4 * k) for k in range(n)],
                "dvarValue": [self.f(at + 0x100 + 4 * k) for k in range(n)],
            }
        return "editfield", {
            "min": self.f(at),
            "max": self.f(at + 4),
            "default": self.f(at + 8),
            "maxChars": self.i(at + 16),
            "maxCharsGotoNext": self.i(at + 20),
            "maxPaintChars": self.i(at + 24),
        }

    def item(self, at: int, label: str, last_item: bool, last_menu: bool) -> tuple[Item, int]:
        lay, start = self.lay, at
        fields = {k: self.u(at + off) for k, off in lay.item.items()}
        for k in ("textalignx", "textaligny", "textscale", "special"):
            fields[k] = self.f(at + lay.item[k])
        window = self.window(at)
        at += lay.item_size
        kind = fields["type"]
        tsize = self.typedata_size(kind) if fields["typeData"] == INLINE else 0
        if fields["typeData"] == INLINE and tsize is None:
            raise ValueError(f"{label}: type data for item type {kind} at {at:#x}")
        material, bg_ptr = None, 0
        if window["background"] == INLINE:
            # The material carries its technique set, shaders and pixels inline: read its name,
            # then find its end by the next struct and work back over the item's other children.
            if last_item and last_menu:
                raise ValueError(f"{label}: an inline material on the last item cannot be skipped")
            parent = fields["parent"]
            nxt = self.scan(
                at, self.looks_menu if last_item else lambda q: self.looks_item(q, parent)
            )
            if nxt is None:
                raise ValueError(f"{label}: no struct after the inline material at {at:#x}")
            tail = tsize or 0
            if fields["onKey"] == INLINE:
                n = self.backtrack_keys(nxt - tail)
                if n is None:
                    raise ValueError(f"{label}: cannot size the key handlers after a material")
                tail += lay.keyhandler_size * n
            material = self.z.string(self.u(at)) or "?"
            self.inline_materials[at] = (material, nxt - tail)
            at = nxt - tail
        elif window["background"]:
            bg_ptr = window["background"]
        keys: list[tuple[int, int]] = []
        if fields["onKey"] == INLINE:
            keys, at = self.keyhandlers(at)
        if fields["focusSound"] == INLINE:
            raise ValueError(f"{label}: an inline focus sound at {at:#x}")
        typedata = None
        if fields["typeData"] == INLINE:
            typedata = self.typedata(at, kind)
            at += tsize or 0
        return Item(start, fields, window, keys, typedata, material, bg_ptr), at

    def menu(self, at: int, last_menu: bool) -> tuple[Menu, int]:
        lay, start = self.lay, at
        fields = {k: self.u(at + off) for k, off in lay.menu.items()}
        for k in ("fadeClamp", "fadeAmount", "fadeInAmount", "blurWorld"):
            fields[k] = self.f(at + lay.menu[k])
        for k in ("focusColor", "disableColor"):
            fields[k] = [self.f(at + lay.menu[k] + 4 * j) for j in range(4)]
        window = self.window(at)
        name = self.z.string(window["name"]) or "?"
        at += lay.menu_size
        if window["background"] == INLINE:
            raise ValueError(f"menu {name}: an inline background")
        keys: list[tuple[int, int]] = []
        if fields["onKey"] == INLINE:
            keys, at = self.keyhandlers(at)
        items: list[Item] = []
        count = fields["itemCount"]
        if fields["items"] == INLINE:
            at += 4 * count
            parent = None
            for k in range(count):
                if not self.looks_item(at, parent):
                    raise ValueError(f"menu {name} item {k}: no itemDef at {at:#x}")
                item, at = self.item(at, f"{name}/{k}", k == count - 1, last_menu)
                parent = item.fields["parent"]
                items.append(item)
        return Menu(start, fields, window, keys, items), at


def find_menulist(zone: Zone) -> tuple[int, str, int]:
    for index, name in enumerate(zone.strings, 1):
        if not name.endswith("menus.txt"):
            continue
        pattern = struct.pack(">I", index)
        p = zone.d.find(pattern, zone.data_at)
        while p >= 0:
            try:
                count = zone.u32(p + 4)
                if (
                    0 < count < 4096
                    and zone.u32(p + 8) == INLINE
                    and all(zone.u32(p + 12 + 4 * k) == INLINE for k in range(count))
                ):
                    return p, name, count
            except ValueError:
                pass
            p = zone.d.find(pattern, p + 1)
    raise ValueError("no menu list (a string ending in menus.txt with its header) in this zone")


def decode(zone: Zone, layout: MenuLayout) -> tuple[str, list[Menu], list[str], dict[int, str]]:
    """The menu list's name, its menus, notes, and the names guessed for materials loaded earlier."""
    at, name, count = find_menulist(zone)
    r = _Reader(zone, layout)
    at += 12 + 4 * count
    menus = []
    for k in range(count):
        if not r.looks_menu(at):
            r.notes.append(f"menu {k}: no menuDef at {at:#x}; stopped")
            break
        menu, at = r.menu(at, k == count - 1)
        menus.append(menu)
    r.notes.append(f"the menu list ends at {at:#x}")
    return name, menus, r.notes, _guess_materials(r, menus)


def _guess_materials(r: _Reader, menus: list[Menu]) -> dict[int, str]:
    """Names for material pointers (block 4, offset + 1): each inline material's block offset is
    estimated from its file offset, and an order-keeping match of pointers to materials that best
    agrees on the gaps between them names each pointer. A guess, printed as one."""
    mats = sorted(r.inline_materials.items())
    ptrs = sorted(
        {it.background_ptr - 1 for m in menus for it in m.items if it.background_ptr >> 28 == 4}
    )
    if not mats or not ptrs or len(ptrs) > len(mats):
        return {}
    items = [it.at for m in menus for it in m.items]
    starts = [m.at for m in menus]
    # Pixels and the struct heads do not land in block 4: an empirical fit on CoD2's menus.
    pixels = sorted((im.offset, len(im.pixels)) for im in r.z.images())
    est, before = [], 0
    for at, (_, end) in mats:
        est.append(
            at - before - 0x64 * bisect.bisect(items, at) - 0x280 * bisect.bisect(starts, at)
        )
        before += sum(size for off, size in pixels if at <= off < end)
    n, m = len(ptrs), len(mats)
    inf = float("inf")
    cost = [[inf] * m for _ in range(n)]
    back = [[-1] * m for _ in range(n)]
    cost[0] = [0.0] * m
    for i in range(1, n):
        gap = ptrs[i] - ptrs[i - 1]
        for j in range(i, m):
            for jj in range(i - 1, j):
                if cost[i - 1][jj] == inf:
                    continue
                c = cost[i - 1][jj] + abs((est[j] - est[jj]) - gap) / max(gap, 1)
                if c < cost[i][j]:
                    cost[i][j], back[i][j] = c, jj
    j = min(range(m), key=lambda jj: cost[n - 1][jj])
    names = {}
    for i in range(n - 1, -1, -1):
        names[ptrs[i] + 1] = mats[j][1][0]
        j = back[i][j]
    return names


def _num(v: float) -> str:
    if math.isnan(v):
        return "nan"
    s = f"{v:.4f}".rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


def render(
    zone: Zone, layout: MenuLayout, menu: Menu, guesses: dict[int, str] | None = None
) -> str:
    """One menu as .menu-like text."""
    guesses = guesses or {}

    def s(index: int) -> str:
        v = zone.string(index)
        return "null" if v is None else '"' + printable(v).replace('"', '\\"') + '"'

    def script(ind: str, kw: str, index: int, out: list[str]) -> None:
        v = zone.string(index) if index else None
        if v is None:
            return
        parts = [p.strip().rstrip(";").strip() for p in v.split(" ; ") if p.strip()]
        if len(parts) <= 1:
            out.append(f"{ind}{kw} {{ {printable(v.strip())} }}")
            return
        out += (
            [f"{ind}{kw}", f"{ind}{{"] + [f"{ind}\t{printable(p)};" for p in parts] + [f"{ind}}}"]
        )

    def rect(kw: str, r: tuple) -> str:
        x, y, w, h, ha, va = r
        align = f" {HALIGN.get(ha, ha)} {VALIGN.get(va, va)}" if ha or va else ""
        return f"{kw} {_num(x)} {_num(y)} {_num(w)} {_num(h)}{align}"

    def window(ind: str, w: dict, is_menu: bool, out: list[str], material: str | None) -> None:
        out.append(f"{ind}name {s(w['name'])}")
        if w["group"]:
            out.append(f"{ind}group {s(w['group'])}")
        r = w["rect"] if is_menu else w["rectClient"]
        out.append(f"{ind}{rect('rect', r[0])}")
        for k in range(1, 4):
            if r[k] != r[0]:
                out.append(f"{ind}// rect copy {k}: {rect('', r[k]).strip()}")
        if w["cinematic"]:
            out.append(f"{ind}cinematic {s(w['cinematic'])}")
        if w["style"]:
            out.append(f"{ind}style WINDOW_STYLE_{STYLES.get(w['style'], w['style'])}")
        if w["border"]:
            out.append(f"{ind}border WINDOW_BORDER_{BORDERS.get(w['border'], w['border'])}")
            out.append(f"{ind}bordersize {_num(w['borderSize'])}")
        if w["ownerDraw"]:
            od = w["ownerDraw"]
            out.append(f"{ind}ownerdraw {layout.ownerdraws.get(od, od)}  // {od}")
        if w["ownerDrawFlags"]:
            out.append(f"{ind}ownerdrawflag {w['ownerDrawFlags']:#x}")
        rest = w["staticFlags"]
        for bit, name in layout.static_flags.items():
            if rest & bit:
                out.append(f"{ind}{name}")
                rest &= ~bit
        if rest:
            out.append(f"{ind}// static flags {rest:#x}")
        if w["dynamicFlags"][0] & 4:
            out.append(f"{ind}visible 1")
        for kw, c, default in (
            ("forecolor", w["foreColor"], [1.0] * 4),
            ("backcolor", w["backColor"], [0.0] * 4),
            ("bordercolor", w["borderColor"], [0.0] * 4),
            ("outlinecolor", w["outlineColor"], [0.0] * 4),
        ):
            if c != default:
                out.append(f"{ind}{kw} {' '.join(_num(v) for v in c)}")
        if material:
            out.append(f'{ind}background "{printable(material)}"  // inline material')
        elif w["background"]:
            guess = guesses.get(w["background"])
            out.append(
                f'{ind}background "{printable(guess)}"  // guess; pointer {w["background"]:#010x}'
                if guess
                else f"{ind}background <material {w['background']:#010x}>"
            )
        for k, v in sorted(w["unknown"].items()):
            out.append(f"{ind}// ?window+{k:#05x} = {v:#010x}")

    def keyname(key: int) -> str:
        return layout.keys.get(key) or (f'"{chr(key)}"' if 32 < key < 127 else f"{key}")

    out = ["menuDef", "{"]
    f = menu.fields
    window("\t", menu.window, True, out, None)
    out.append(f"\tfullScreen {f['fullScreen']}")
    for k in ("fadeClamp", "fadeAmount", "fadeInAmount", "blurWorld"):
        if f[k]:
            out.append(f"\t{k} {_num(f[k])}")
    if f["fadeCycle"]:
        out.append(f"\tfadeCycle {f['fadeCycle']}")
    if f["soundLoop"]:
        out.append(f"\tsoundloop {s(f['soundLoop'])}")
    out.append(f"\tfocuscolor {' '.join(_num(v) for v in f['focusColor'])}")
    if any(f["disableColor"]):
        out.append(f"\tdisablecolor {' '.join(_num(v) for v in f['disableColor'])}")
    for kw in ("onOpen", "onClose", "onESC"):
        script("\t", kw, f[kw], out)
    for key, action in menu.keys:
        script("\t", f"execKey {keyname(key)}", action, out)
    for it in menu.items:
        g, ind = it.fields, "\t\t"
        out += ["", "\titemDef", "\t{"]
        window(ind, it.window, False, out, it.material)
        kind = g["type"]
        out.append(f"{ind}type ITEM_TYPE_{ITEM_TYPES.get(kind, kind)}")
        if g["align"]:
            out.append(f"{ind}align {g['align']}")
        if g["text"] or g["textfont"]:
            out.append(f"{ind}textfont UI_FONT_{FONTS.get(g['textfont'], g['textfont'])}")
        if g["textalign"]:
            out.append(f"{ind}textalign ITEM_ALIGN_{TEXTALIGN.get(g['textalign'], g['textalign'])}")
        if g["textalignx"] or g["textaligny"]:
            out.append(f"{ind}textalignx {_num(g['textalignx'])}")
            out.append(f"{ind}textaligny {_num(g['textaligny'])}")
        if g["textscale"]:
            out.append(f"{ind}textscale {_num(g['textscale'])}")
        if g["textstyle"]:
            out.append(
                f"{ind}textstyle ITEM_TEXTSTYLE_{TEXTSTYLES.get(g['textstyle'], g['textstyle'])}"
            )
        if g["text"]:
            out.append(f"{ind}text {s(g['text'])}")
        if g["dvar"]:
            out.append(f"{ind}dvar {s(g['dvar'])}")
        if kind == 6 or g["special"]:
            fid = int(g["special"])
            if kind == 6 or float(fid) == g["special"]:
                out.append(f"{ind}feeder FEEDER_{layout.feeders.get(fid, fid)}  // {fid:#x}")
            else:
                out.append(f"{ind}special {_num(g['special'])}")
        if g["dvarTest"] or g["dvarFlags"]:
            out.append(f"{ind}dvarTest {s(g['dvarTest'])}")
            for bit, kw in DVARFLAGS.items():
                if g["dvarFlags"] & bit:
                    value = printable(zone.string(g["enableDvar"]) or "")
                    out.append(f"{ind}{kw} {{ {value} }}")
        if g["focusSound"]:
            out.append(f"{ind}focusSound {s(g['focusSound'])}")
        if it.typedata:
            what, d = it.typedata
            if what == "listbox":
                out.append(f"{ind}elementwidth {_num(d['elementWidth'])}")
                out.append(f"{ind}elementheight {_num(d['elementHeight'])}")
                out.append(
                    f"{ind}elementtype {'LISTBOX_IMAGE' if d['elementStyle'] == 1 else 'LISTBOX_TEXT'}"
                )
                if d["columns"]:
                    cols = "  ".join(" ".join(str(v) for v in c) for c in d["columns"])
                    out.append(f"{ind}columns {len(d['columns'])}  {cols}")
                if d["notselectable"]:
                    out.append(f"{ind}notselectable")
                if d["noScrollBars"]:
                    out.append(f"{ind}noscrollbars")
                script(ind, "doubleclick", d["doubleClick"], out)
            elif what == "multi":
                pairs = []
                for k in range(len(d["dvarList"])):
                    label = printable(zone.string(d["dvarList"][k]) or "")
                    value = (
                        f'"{printable(zone.string(d["dvarStr"][k]) or "")}"'
                        if d["strDef"]
                        else _num(d["dvarValue"][k])
                    )
                    pairs.append(f'"{label}" {value}')
                out.append(
                    f"{ind}{'dvarStrList' if d['strDef'] else 'dvarFloatList'} {{ {' '.join(pairs)} }}"
                )
            else:
                nz = {k: v for k, v in d.items() if v}
                if nz:
                    out.append(
                        f"{ind}// edit field "
                        + ", ".join(
                            f"{k} {_num(v) if isinstance(v, float) else v}" for k, v in nz.items()
                        )
                    )
        for kw in (
            "mouseEnterText",
            "mouseExitText",
            "mouseEnter",
            "mouseExit",
            "action",
            "accept",
            "onFocus",
            "leaveFocus",
        ):
            script(ind, kw, g[kw], out)
        for key, action in it.keys:
            script(ind, f"execKey {keyname(key)}", action, out)
        out.append("\t}")
    out.append("}")
    return "\n".join(out) + "\n"
