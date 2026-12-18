"""`rea-suite media`: a file's format from its first bytes and its extension, the tool picked for
it, the command each tool gets and what `info` makes of the tools' answers. The tools are not
run here; REA_MEDIA_INTEGRATION=1 runs FFmpeg on a WAV file made here (component media)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import struct
import tempfile
import unittest
import wave
from pathlib import Path
from unittest.mock import patch

from rea_suite import media

RIFF_XMA2 = b"RIFF\x00\x00\x00\x00WAVEfmt \x34\x00\x00\x00\x66\x01" + bytes(40)
RIFX_XMA1 = b"RIFX\x00\x00\x00\x00WAVEfmt \x00\x00\x00\x34\x01\x65" + bytes(40)
RIFF_PCM = b"RIFF\x00\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00" + bytes(40)
ADX = b"\x80\x00\x00\x20" + bytes(26) + b"(c)CRI"
FFPROBE = {
    "format": {"format_name": "bink", "duration": "5.005"},
    "streams": [
        {
            "codec_type": "video",
            "codec_name": "binkvideo",
            "width": 640,
            "height": 480,
            "avg_frame_rate": "30/1",
            "nb_frames": "150",
        },
        {
            "codec_type": "audio",
            "codec_name": "bink\x1b[2Jaudio",
            "sample_rate": "44100",
            "channels": 2,
            "avg_frame_rate": "0/0",
        },
    ],
}
VGMSTREAM = {
    "sampleRate": 32000,
    "channels": 2,
    "numberOfSamples": 64000,
    "encoding": "Xbox Media Audio 2",
    "metadataSource": "Microsoft XWB header",
    "streamInfo": {"index": 3, "name": "DOOR_OPEN", "total": 919},
}


class IdentifyTest(unittest.TestCase):
    def test_the_first_bytes_name_the_format(self) -> None:
        for head, name in (
            (b"BIKi" + bytes(8), "Bink 1"),
            (b"KB2g" + bytes(8), "Bink 2"),
            (b"SMK2" + bytes(8), "Smacker"),
            (b"SMK4" + bytes(8), "Smacker"),
            (b"\x84\x10\xff\xff\xff\xff\x1e\x00", "RoQ"),
            (media.CD_SYNC + bytes(8), "PS1 STR"),
            (b"\x00\x00\x01\xba\x44", "PS2 PSS"),
            (b"CRID" + bytes(8), "CRI USM"),
            (RIFF_XMA2, "XMA"),
            (RIFX_XMA1, "XMA"),
            (ADX, "ADX"),
            (b"VAGp" + bytes(8), "VAG"),
            (b"WBND" + bytes(8), "XWB"),
            (b"DNBW" + bytes(8), "XWB"),
            (b"FSB4" + bytes(8), "FSB"),
            (b"BKHD" + bytes(8), "Wwise"),
        ):
            self.assertEqual(media.identify("file.bin", head).name, name, head[:8])

    def test_the_extension_decides_when_the_bytes_do_not(self) -> None:
        self.assertEqual(media.identify("VOICE.WEM", RIFF_PCM).name, "Wwise")
        self.assertEqual(media.identify("intro.pss", bytes(16)).name, "PS2 PSS")
        self.assertEqual(media.identify("music.wav", RIFF_PCM), media.UNKNOWN)
        self.assertEqual(media.identify("data.bin", b"\x80\x00\x00\x20" + bytes(32)), media.UNKNOWN)
        self.assertEqual(
            media.identify("movie.bik", b"KB2g" + bytes(8)).name, "Bink 2"
        )  # the bytes win

    def test_video_goes_to_ffmpeg_and_game_audio_to_vgmstream(self) -> None:
        tools = {f.name: f.tool for f in media.FORMATS}
        for name in ("Bink 1", "Smacker", "RoQ", "PS1 STR", "PS2 PSS", "CRI USM"):
            self.assertEqual(tools[name], media.FFMPEG)
        for name in ("XMA", "ADX", "VAG", "XWB", "FSB", "Wwise"):
            self.assertEqual(tools[name], media.VGMSTREAM)
        self.assertIsNone(tools["Bink 2"])
        self.assertIn("known gap", media.BY_NAME["CRI USM"].note)


class CommandTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        for name, head in (("intro.bik", b"BIKi"), ("new.bk2", b"KB2g"), ("sfx.xwb", b"WBND"), ("crypt.usm", b"CRID")):  # fmt: skip
            (self.dir / name).write_bytes(head + bytes(32))
        self.commands: list[list[str]] = []
        self.answer = ""
        for target, replacement in (("tool_path", lambda program: f"/tools/{program}"), ("run_tool", self.fake_run)):  # fmt: skip
            patcher = patch.object(media, target, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def fake_run(self, command: list[str], timeout: int | None) -> str:
        self.commands.append(command)
        if isinstance(self.answer, Exception):
            raise self.answer
        if command[0].endswith(("ffmpeg", "vgmstream-cli")) and "-m" not in command:
            out = command[command.index("-o") + 1] if "-o" in command else command[-1]
            Path(out).write_bytes(b"output")
        return self.answer

    def run_command(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = media.main(["--caller-cwd", str(self.dir), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_info_asks_ffprobe_and_prints_the_file_s_text_escaped(self) -> None:
        self.answer = json.dumps(FFPROBE)
        code, out, _ = self.run_command("info", "intro.bik")
        self.assertEqual(code, 0)
        self.assertEqual(self.commands[0][:2], ["/tools/ffprobe", "-v"])
        self.assertEqual(self.commands[0][-1], str(self.dir.resolve() / "intro.bik"))
        self.assertIn("intro.bik: Bink 1, read by ffmpeg", out)
        self.assertIn("container bink, 5.005 seconds", out)
        self.assertIn("  video: binkvideo, width 640, height 480, avg_frame_rate 30/1, nb_frames 150", out)  # fmt: skip
        self.assertIn("  audio: bink\\x1b[2Jaudio, sample_rate 44100, channels 2", out)
        row = json.loads(self.run_command("info", "intro.bik", "--json")[1])
        self.assertEqual((row["format"], row["tool"], len(row["streams"])), ("Bink 1", "ffmpeg", 2))

    def test_info_asks_vgmstream_for_one_subsong_of_a_bank(self) -> None:
        self.answer = json.dumps(VGMSTREAM)
        code, out, _ = self.run_command("info", "sfx.xwb", "--subsong", "3")
        self.assertEqual(code, 0)
        self.assertEqual(self.commands[0][:5], ["/tools/vgmstream-cli", "-m", "-I", "-s", "3"])
        self.assertIn("sfx.xwb: XWB, read by vgmstream", out)
        self.assertIn("container Microsoft XWB header, 2.000 seconds", out)
        self.assertIn("subsong 3 of 919: DOOR_OPEN", out)

    def test_convert_writes_mp4_for_video_and_wav_for_audio_beside_the_caller(self) -> None:
        code, out, _ = self.run_command("convert", "intro.bik")
        self.assertEqual(code, 0)
        self.assertIn(f"intro.bik: Bink 1 by ffmpeg -> {self.dir / 'intro.mp4'} (6 bytes)", out)
        command = self.commands[0]
        self.assertEqual((command[0], command[-1]), ("/tools/ffmpeg", str(self.dir / "intro.mp4")))
        self.assertIn("yuv420p", command)
        self.run_command("convert", "sfx.xwb", "--subsong", "7")
        self.assertEqual(self.commands[1][:5], ["/tools/vgmstream-cli", "-o", str(self.dir / "sfx.wav"), "-s", "7"])  # fmt: skip
        self.run_command("convert", "intro.bik", "-o", "frames.mkv")
        self.assertNotIn("yuv420p", self.commands[2])  # only an .mp4 gets the player's pixel format

    def test_convert_keeps_a_file_that_is_there_unless_forced(self) -> None:
        (self.dir / "intro.mp4").write_bytes(b"mine")
        code, _, err = self.run_command("convert", "intro.bik")
        self.assertEqual((code, self.commands), (1, []))
        self.assertIn("intro.mp4 is there already: --force writes over it", err)
        self.assertEqual(self.run_command("convert", "intro.bik", "--force")[0], 0)
        code, _, err = self.run_command("convert", "sfx.xwb", "-o", "sfx.mp3")
        self.assertEqual(code, 1)
        self.assertIn("vgmstream writes WAV", err)

    def test_bink_2_is_a_gap_and_a_failed_usm_says_why(self) -> None:
        code, _, err = self.run_command("info", "new.bk2")
        self.assertEqual((code, self.commands), (1, []))
        self.assertIn("rea-suite media: Bink 2: no open decoder", err)
        self.answer = media.MediaError("ffprobe failed: Invalid data found")
        code, _, err = self.run_command("info", "crypt.usm")
        self.assertEqual(code, 1)
        self.assertIn("ffprobe failed: Invalid data found (CRI USM: known gap: most games encrypt it", err)  # fmt: skip

    def test_tool_overrides_the_pick_and_formats_lists_the_table(self) -> None:
        self.answer = json.dumps(VGMSTREAM)
        self.run_command("info", "intro.bik", "--tool", "vgmstream")
        self.assertEqual(self.commands[0][0], "/tools/vgmstream-cli")
        rows = json.loads(self.run_command("formats", "--json")[1])
        self.assertEqual(len(rows), len(media.FORMATS))
        self.assertIn("Bink 2   video no tool", self.run_command("formats")[1])
        code, _, err = self.run_command("info", "absent.bik")
        self.assertEqual((code, err.strip()), (1, "rea-suite media: no file absent.bik"))


class ToolTest(unittest.TestCase):
    def test_a_missing_tool_names_the_component(self) -> None:
        with patch.object(media.shutil, "which", lambda _: None), self.assertRaisesRegex(media.MediaError, "ffprobe is not installed: select the component `media`"):  # fmt: skip
            media.tool_path("ffprobe")

    def test_a_tool_s_failure_is_its_last_line_escaped(self) -> None:
        with self.assertRaisesRegex(media.MediaError, r"python3? failed: bad \\x1b\[0m input"):
            media.run_tool([media.sys.executable, "-c", "import sys; print('first', file=sys.stderr); print('bad \\x1b[0m input', file=sys.stderr); sys.exit(3)"], 60)  # fmt: skip

    @unittest.skipUnless(os.environ.get("REA_MEDIA_INTEGRATION"), "REA_MEDIA_INTEGRATION=1 runs FFmpeg")  # fmt: skip
    def test_ffmpeg_reads_and_converts_a_real_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with wave.open(str(Path(tmp) / "tone.wav"), "wb") as out:
                out.setparams((1, 2, 8000, 0, "NONE", "NONE"))
                out.writeframes(struct.pack("<8000h", *([0, 8000, 0, -8000] * 2000)))
            row = media.info(Path(tmp) / "tone.wav")
            self.assertEqual((row["tool"], row["streams"][0]["codec"]), ("ffmpeg", "pcm_s16le"))
            done = media.convert(Path(tmp) / "tone.wav", Path("tone.flac"), Path(tmp))
            self.assertGreater(done["size"], 0)


if __name__ == "__main__":
    unittest.main()
