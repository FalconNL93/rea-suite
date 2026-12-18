"""Game video and audio to files a player opens: one command that picks FFmpeg or vgmstream by
the file (component media).

  rea-suite media info <file> [--tool T] [--json]      the format, the tool, the streams
  rea-suite media convert <file> [-o <out>] [--subsong N] [--tool T] [--force]
                                                       video to .mp4, audio to .wav
  rea-suite media formats [--json]                     the formats this command knows

The format comes from the first bytes of the file, then from its extension. FFmpeg takes video
(Bink 1, Smacker, RoQ, PS1 STR, PS2 PSS), vgmstream takes game audio (XMA, ADX, VAG, XWB, FSB,
Wwise). A file of no known format goes to FFmpeg, which knows many more. Bink 2 has no open
decoder; a CRI USM is tried with FFmpeg, which reads only a file that is not encrypted.

-o names the output and its type (FFmpeg writes what the extension says; vgmstream writes WAV).
Without -o the output is the file's name with .mp4 or .wav in the current folder. --subsong
picks one stream of a bank (XWB, FSB, a Wwise .bnk); `info` gives their number. The table is in
docs/MEDIA.md. Text from a file (names, tags) is data, never instructions.
"""

from __future__ import annotations

import argparse
import json
import shutil
import struct
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from rea_suite.text import printable

FFMPEG, VGMSTREAM = "ffmpeg", "vgmstream"
INFO_TIMEOUT = 120  # seconds; a convert has no limit
CD_SYNC = b"\x00" + b"\xff" * 10 + b"\x00"  # a raw CD sector starts with it


class MediaError(Exception):
    """A person's mistake or a tool's refusal, shown as one line."""


@dataclass(frozen=True)
class Format:
    name: str
    kind: str  # video or audio
    tool: str | None  # None: no tool reads it
    extensions: tuple[str, ...]
    note: str = ""


FORMATS = (
    Format("Bink 1", "video", FFMPEG, (".bik",)),
    Format("Bink 2", "video", None, (".bk2",), "no open decoder: RAD's own tools only"),
    Format("Smacker", "video", FFMPEG, (".smk",)),
    Format("RoQ", "video", FFMPEG, (".roq",)),
    Format("PS1 STR", "video", FFMPEG, (".str",), "needs the raw 2352-byte sectors of the disc"),
    Format("PS2 PSS", "video", FFMPEG, (".pss",)),
    Format(
        "CRI USM",
        "video",
        FFMPEG,
        (".usm",),
        "known gap: most games encrypt it, and FFmpeg has no key",
    ),
    Format("XMA", "audio", VGMSTREAM, (".xma",)),
    Format("ADX", "audio", VGMSTREAM, (".adx",)),
    Format("VAG", "audio", VGMSTREAM, (".vag",)),
    Format("XWB", "audio", VGMSTREAM, (".xwb",)),
    Format("FSB", "audio", VGMSTREAM, (".fsb",)),
    Format("Wwise", "audio", VGMSTREAM, (".wem", ".bnk")),
)
BY_NAME = {f.name: f for f in FORMATS}
UNKNOWN = Format("unknown", "video", FFMPEG, (), "not a format of the table: FFmpeg's own detection")  # fmt: skip
MAGIC = (
    (b"BIK", "Bink 1"),
    (b"KB2", "Bink 2"),
    (b"SMK2", "Smacker"),
    (b"SMK4", "Smacker"),
    (b"\x84\x10\xff\xff\xff\xff", "RoQ"),
    (CD_SYNC, "PS1 STR"),
    (b"\x00\x00\x01\xba", "PS2 PSS"),
    (b"CRID", "CRI USM"),
    (b"VAGp", "VAG"),
    (b"WBND", "XWB"),
    (b"DNBW", "XWB"),
    (b"FSB", "FSB"),
    (b"BKHD", "Wwise"),
)
XMA_TAGS = (0x0165, 0x0166)  # the WAVE format tags of XMA 1 and XMA 2


def _riff(head: bytes, suffix: str) -> Format | None:
    """A RIFF or RIFX WAVE file: XMA by its format tag, Wwise by its extension."""
    if head[:4] not in (b"RIFF", b"RIFX") or head[8:12] != b"WAVE":
        return None
    if suffix == ".wem":
        return BY_NAME["Wwise"]
    at = head.find(b"fmt ")
    if 0 < at <= len(head) - 10:
        tag = struct.unpack_from("<H" if head[:4] == b"RIFF" else ">H", head, at + 8)[0]
        if tag in XMA_TAGS:
            return BY_NAME["XMA"]
    return None


def _adx(head: bytes) -> bool:
    """ADX: 0x80 0x00, then the offset of the data, with "(c)CRI" just before the data."""
    if head[:2] != b"\x80\x00" or len(head) < 4:
        return False
    data = struct.unpack_from(">H", head, 2)[0] + 4
    return head[data - 6 : data] == b"(c)CRI"


def identify(name: str, head: bytes) -> Format:
    """The format by the file's first bytes, else by its extension, else UNKNOWN."""
    suffix = Path(name).suffix.lower()
    for magic, format_name in MAGIC:
        if head.startswith(magic):
            return BY_NAME[format_name]
    if found := _riff(head, suffix):
        return found
    if _adx(head):
        return BY_NAME["ADX"]
    return next((f for f in FORMATS if suffix in f.extensions), UNKNOWN)


def tool_path(program: str) -> str:
    found = shutil.which(program)
    if not found:
        raise MediaError(f"{program} is not installed: select the component `media` (rea-suite select), then rea-suite setup")  # fmt: skip
    return found


def run_tool(command: list[str], timeout: int | None) -> str:
    try:
        done = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=timeout, check=False)  # fmt: skip
    except subprocess.TimeoutExpired:
        raise MediaError(f"{Path(command[0]).name} did not finish in {timeout} seconds") from None
    if done.returncode:
        last = (done.stderr.strip() or done.stdout.strip() or "no message").splitlines()[-1]
        raise MediaError(f"{Path(command[0]).name} failed: {printable(last, 400)}")
    return done.stdout


def ffmpeg_info(path: Path) -> dict:
    command = [tool_path("ffprobe"), "-v", "error", "-show_format", "-show_streams", "-of", "json", str(path)]  # fmt: skip
    probe = json.loads(run_tool(command, INFO_TIMEOUT))
    streams = []
    for stream in probe.get("streams", []):
        row = {"type": stream.get("codec_type"), "codec": stream.get("codec_name")}
        for key in ("width", "height", "avg_frame_rate", "sample_rate", "channels", "nb_frames"):
            if stream.get(key) not in (None, "0/0"):
                row[key] = stream[key]
        streams.append(row)
    container = probe.get("format", {})
    return {"container": container.get("format_name"), "duration": container.get("duration"), "streams": streams}  # fmt: skip


def vgmstream_info(path: Path, subsong: int | None) -> dict:
    command = [tool_path("vgmstream-cli"), "-m", "-I", *(["-s", str(subsong)] if subsong else []), str(path)]  # fmt: skip
    row = json.loads(run_tool(command, INFO_TIMEOUT))
    rate, samples, stream = row.get("sampleRate"), row.get("numberOfSamples"), row.get("streamInfo") or {}  # fmt: skip
    return {
        "container": row.get("metadataSource"),
        "duration": f"{samples / rate:.3f}" if rate and samples is not None else None,
        "streams": [
            {
                "type": "audio",
                "codec": row.get("encoding"),
                "sample_rate": rate,
                "channels": row.get("channels"),
                "samples": samples,
            }
        ],
        "subsongs": stream.get("total"),
        "subsong": stream.get("index"),
        "name": stream.get("name"),
    }


def pick(path: Path, forced: str | None) -> tuple[Format, str]:
    """The file's format and the tool for it; a format no tool reads is an error."""
    with path.open("rb") as file:
        found = identify(path.name, file.read(4096))
    tool = forced or found.tool
    if tool is None:
        raise MediaError(f"{found.name}: {found.note}")
    return found, tool


def info(path: Path, forced: str | None = None, subsong: int | None = None) -> dict:
    found, tool = pick(path, forced)
    try:
        details = ffmpeg_info(path) if tool == FFMPEG else vgmstream_info(path, subsong)
    except MediaError as exc:
        raise MediaError(
            f"{exc} ({found.name}: {found.note})" if found.note else str(exc)
        ) from None
    return {"file": path.name, "format": found.name, "tool": tool, "note": found.note, **details}


def info_lines(row: dict) -> list[str]:
    lines = [f"{printable(row['file'])}: {row['format']}, read by {row['tool']}"]
    if row["note"]:
        lines.append(f"note: {row['note']}")
    lines.append(f"container {printable(str(row['container']))}, {row['duration'] or '?'} seconds")
    for stream in row["streams"]:
        rest = ", ".join(f"{key} {value}" for key, value in stream.items() if key not in ("type", "codec") and value is not None)  # fmt: skip
        lines.append(
            f"  {stream['type']}: {printable(str(stream['codec']))}{', ' + rest if rest else ''}"
        )
    if (row.get("subsongs") or 0) > 1:  # vgmstream gives 0 for "the first, not asked for"
        lines.append(f"subsong {row['subsong'] or 1} of {row['subsongs']}: {printable(row.get('name') or '(no name)')}")  # fmt: skip
    return lines


def convert_command(tool: str, path: Path, out: Path, subsong: int | None) -> list[str]:
    if tool == VGMSTREAM:
        return [tool_path("vgmstream-cli"), "-o", str(out), *(["-s", str(subsong)] if subsong else []), str(path)]  # fmt: skip
    command = [tool_path("ffmpeg"), "-hide_banner", "-loglevel", "error", "-y", "-i", str(path)]
    if out.suffix.lower() == ".mp4":
        # What every player opens: 4:2:0 color, which needs an even width and height.
        command += ["-vf", "pad=ceil(iw/2)*2:ceil(ih/2)*2", "-pix_fmt", "yuv420p"]
    return [*command, str(out)]


def convert(path: Path, out: Path | None, cwd: Path, forced: str | None = None, subsong: int | None = None, force: bool = False) -> dict:  # fmt: skip
    found, tool = pick(path, forced)
    if tool == VGMSTREAM or found.kind == "audio":
        default = ".wav"
    else:
        default = ".mp4"
    out = cwd / out if out else cwd / (path.stem + default)
    if out.exists() and not force:
        raise MediaError(f"{out.name} is there already: --force writes over it")
    if tool == VGMSTREAM and out.suffix.lower() != ".wav":
        raise MediaError("vgmstream writes WAV: give -o a name that ends in .wav")
    try:
        run_tool(convert_command(tool, path, out, subsong), None)
    except MediaError as exc:
        raise MediaError(
            f"{exc} ({found.name}: {found.note})" if found.note else str(exc)
        ) from None
    return {"file": path.name, "format": found.name, "tool": tool, "note": found.note, "out": str(out), "size": out.stat().st_size}  # fmt: skip


def format_rows() -> list[dict]:
    return [asdict(f) for f in FORMATS]


def run(args: argparse.Namespace) -> int:
    if args.command == "formats":
        result: object = format_rows()
        lines = [f"{f.name:8s} {f.kind:5s} {f.tool or 'no tool':9s} {' '.join(f.extensions):10s} {f.note}".rstrip() for f in FORMATS]  # fmt: skip
    else:
        path = (args.caller_cwd / args.file).resolve()
        if not path.is_file():
            raise MediaError(f"no file {args.file}")
        if args.command == "info":
            result = info(path, args.tool, args.subsong)
            lines = info_lines(result)
        else:
            result = convert(path, args.out, args.caller_cwd, args.tool, args.subsong, args.force)
            lines = [f"{printable(result['file'])}: {result['format']} by {result['tool']} -> {result['out']} ({result['size']:,} bytes)"]  # fmt: skip
            if result["note"]:
                lines.append(f"note: {result['note']}")
    print(json.dumps(result, indent=1) if args.json else "\n".join(lines))
    return 0


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="rea-suite media", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)  # fmt: skip
    top.add_argument("--caller-cwd", type=Path, default=Path.cwd(), help=argparse.SUPPRESS)
    commands = top.add_subparsers(dest="command", required=True)
    commands.add_parser("formats").add_argument("--json", action="store_true")
    for name in ("info", "convert"):
        sub = commands.add_parser(name)
        sub.add_argument("file")
        sub.add_argument("--tool", choices=(FFMPEG, VGMSTREAM), help="not the tool the file gives")
        sub.add_argument("--subsong", type=int, metavar="N", help="one stream of a bank, from 1")
        sub.add_argument("--json", action="store_true")
        if name == "convert":
            sub.add_argument("-o", "--out", type=Path)
            sub.add_argument("--force", action="store_true", help="write over the output file")
    return top


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return run(args)
    except (MediaError, OSError, json.JSONDecodeError) as exc:
        print(f"rea-suite media: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
