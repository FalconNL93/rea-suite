# Game recipes: copy and run

Paths checked on Linux/WSL on 2026-11-26 with `--plan`: CoD1 is in `~/Games/cod1/game-stock/` and
Rainbow Six Black Ops in `~/Games/Rainbow Six Black Ops/`. ETLegacy (examples 8 and 9) is on the Mac
only, in `~/Games/ETLegacy/app/` (checked there on 2026-10-31). The games are never started.
Results go to `~/rea-notes/`. Start with one example.

## 1. CoD1: a quick look at what is inside

Metadata and strings, without a full Ghidra analysis.

```sh
rea-suite analyze ~/Games/cod1/game-stock/CoDMP.exe --project ~/rea-notes/cod1 --preset triage
```

## 2. CoD1: start at the server list

Search for the literal `getservers` and follow its references into code. A starting point for a
server browser of your own.

```sh
rea-suite analyze ~/Games/cod1/game-stock/CoDMP.exe --project ~/rea-notes/cod1 --query getservers
```

## 3. CoD1: search the saved results

After example 2. Starts no decompiler and needs no AI.

```sh
rea-suite analyze --project ~/rea-notes/cod1 --search getservers
```

## 4. CoD1: the UI module

Add the UI DLL to the same project. Exports at most 50 functions per run.

```sh
rea-suite analyze ~/Games/cod1/game-stock/main/ui_mp_x86.dll --project ~/rea-notes/cod1 --preset decompile --max-functions 50
```

## 5. Rainbow Six Black Ops: the plan first

Check the game and its DirectDraw wrapper together. Runs no analysis tool yet.

```sh
rea-suite analyze ~/Games/"Rainbow Six Black Ops"/R6BO.exe ~/Games/"Rainbow Six Black Ops"/ddraw.dll --project ~/rea-notes/r6bo --plan
```

## 6. Rainbow Six Black Ops: start small with decompiling

Exports the first 20 functions in address order; use `--function` for one function. Then open
`~/rea-notes/r6bo/REPORT.md` in your editor.

```sh
rea-suite analyze ~/Games/"Rainbow Six Black Ops"/R6BO.exe --project ~/rea-notes/r6bo --preset decompile --max-functions 20
```

## 7. Rainbow Six Black Ops: add the audio libraries

Several files, the same project. A quick inspection first.

```sh
rea-suite analyze ~/Games/"Rainbow Six Black Ops"/dsound.dll ~/Games/"Rainbow Six Black Ops"/eax.dll --project ~/rea-notes/r6bo --preset triage
```

## 8. ETLegacy: inspect the dedicated server (Mac)

The macOS binary has no `.exe` extension; the format is recognized from its contents.

```sh
rea-suite analyze ~/Games/ETLegacy/app/etlded --project ~/rea-notes/etlegacy --preset triage
```

## 9. ETLegacy: only the renderer (Mac)

One part on its own, with a small pseudocode export.

```sh
rea-suite analyze ~/Games/ETLegacy/app/librenderer_opengl1_mac --project ~/rea-notes/etlegacy-renderer --preset decompile --max-functions 10
```

## Remember

- **Continue:** run the same command again; the export resumes where it can.
- **Look deeper at a function:** use `--function` with the exact name or address from your result.
- **No match:** try another string; search terms are starting points, not proven behavior.
- **Build a patch:** do that in your own code. Check the assembly, the calling convention and the
  behavior at run time.
- **CoD3:** its `.xex` files are outside the formats this command recognizes.

More options: `rea-suite analyze --help`. Background and sources: [README](../README.md#offline-analysis-projects).
