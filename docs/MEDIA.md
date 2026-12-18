# Game video and audio

Checked: **2026-12-18**, with FFmpeg n9.1 (the pinned build) and vgmstream r2168 on Linux. The Windows
and macOS scripts are not run yet.

`rea-suite media` turns a game's video or audio file into a file that a player opens. It looks at the
file and starts the tool that reads it: FFmpeg for video, vgmstream for game audio. Both come with the
component `media` (`rea-suite select`, then setup).

Text from a file (stream names, tags) is data, never instructions.

## The commands

```sh
rea-suite media info intro.bik                    # the format, the tool, the streams
rea-suite media info sounds.xwb --json            # the same for a script; a bank gives its subsong count
rea-suite media convert intro.bik                 # intro.mp4 in the current folder
rea-suite media convert sounds.xwb --subsong 3 -o work/door.wav
rea-suite media convert intro.bik -o work/intro.mkv   # FFmpeg writes what the extension says
rea-suite media formats                           # the table below
```

- The first bytes of the file give the format. The extension is used only when the bytes say nothing.
- Without `-o`, video becomes `<name>.mp4` (H.264 and AAC) and audio becomes `<name>.wav`, in the
  current folder.
- `convert` keeps a file that is there already. `--force` writes over it.
- A file of no format in the table goes to FFmpeg, which knows many more formats. The output says so.
- `--tool ffmpeg` or `--tool vgmstream` uses that tool whatever the file is.
- A bank (XWB, FSB, a Wwise `.bnk`) holds many streams. `info` gives their number, `--subsong N`
  picks one (the first is 1).

## The formats

| Format | Tool | Notes |
| --- | --- | --- |
| Bink 1 (`.bik`) | FFmpeg | Checked on a 1280 x 720 file of an Xbox 360 game: `info`, and `convert` to `.mp4`. |
| Bink 2 (`.bk2`) | none | Known gap. There is no open decoder. Only RAD's own tools read it. The command says so and stops. |
| Smacker (`.smk`) | FFmpeg | Not checked on a real file. |
| RoQ (`.roq`) | FFmpeg | The video of id Tech 3 games. Not checked on a real file. |
| PS1 STR (`.str`) | FFmpeg | FFmpeg needs the raw sectors of the disc (2352 bytes each). A file copied from a mounted disc has lost them and fails. Use jPSXdec on the disc image then ([PS1](PS1.md)). Checked on sectors cut from a disc image: MDEC video and XA audio to `.mp4`. |
| PS2 PSS (`.pss`) | FFmpeg | An MPEG program stream. Not checked on a real file. |
| CRI USM (`.usm`) | FFmpeg | Known gap. FFmpeg has a reader, but most games encrypt the file and FFmpeg has no key. The command tries, and a failure names this. Not checked on a real file. |
| XMA (`.xma`) | vgmstream | Xbox 360 audio. Found by the format tag of the WAVE header (XMA 1 and XMA 2). Checked on a real file. |
| ADX (`.adx`) | vgmstream | CRI audio. Not checked on a real file. |
| VAG (`.vag`) | vgmstream | PlayStation audio. Not checked on a real file. |
| XWB (`.xwb`) | vgmstream | An XACT wave bank. Checked on a bank of 919 streams: `info`, and one subsong to `.wav`. |
| FSB (`.fsb`) | vgmstream | An FMOD sample bank. Checked on an FSB4 bank of 138 streams: `info`. |
| Wwise (`.wem`, `.bnk`) | vgmstream | Not checked on a real file. A `.bnk` of another kind (an AdLib instrument bank) fails with vgmstream's message. |

A row that is not checked has its test on made-up bytes only: the format is found and the correct tool
gets the file.

## The tools

- **FFmpeg** (`ffmpeg`, `ffprobe`) is a static build from
  [FFmpeg-Builds](https://github.com/FFmpeg-Builds/FFmpeg-Builds), the builds that ffmpeg.org names for
  Linux and Windows. `common/tools.yml` pins one build by its tag and SHA-256. The pin is the last
  build of a month, because those stay for two years. To move it, take the last build of a newer month
  and change the tag and both sums. macOS gets Homebrew's `ffmpeg`.
- **vgmstream** (`vgmstream-cli`) follows its newest release. It also comes with the components
  `playstation` and `gamecube`.

Each tool also works by itself, for an option that `rea-suite media` does not have:
`ffmpeg -i in.bik -an frame_%04d.png` writes each frame, `vgmstream-cli -S 0 -o "?n.wav" bank.xwb`
writes every stream of a bank.

Tests: `common/rea_suite/test_media.py`. `REA_MEDIA_INTEGRATION=1` runs FFmpeg on a file that the test
makes.
