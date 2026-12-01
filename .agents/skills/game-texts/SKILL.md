---
name: game-texts
description: Use when writing or reviewing any text a player reads in a game or its launcher, above all a setting's name, description and values, and also a dialog, a toast, a prompt or an error. The house rules, the checks a text must pass, and a glossary of the names established games use.
---

# Game texts

A player reads a text in a second language, mid-game, at a glance. Name each thing the way established games
and platforms name it, so the word is already familiar.

The owner's rules are master-server's, and they win over this skill:

- [docs/WRITING.md](https://git.falcon-net.nl/games/master-server/src/branch/master/docs/WRITING.md): sentence
  case, short, buttons that start with a verb, no negative contractions, confirmations, errors, the word list.
- [docs/SETTINGS-MENU.md](https://git.falcon-net.nl/games/master-server/src/branch/master/docs/SETTINGS-MENU.md):
  which rows a port's menu has, their defaults, and which improvements are not rows at all.

Read both before writing; this skill adds the glossary and the checks.

## Writing a setting

1. **Decide it is a row.** A row is for a real preference, something some players want one way and some the
   other. A fix or an assist nobody would turn off is no row: the Modern preset carries it, Original leaves it
   off where it changes the feel, and a developer cvar keeps it for comparing. A setting with one value, or one
   that cannot apply, is hidden.
2. **Name it** from [glossary.md](glossary.md). Take the name its row gives; when the concept is missing, use
   what two or three of the games named there call it, and add the row with its source.
   - The name is the thing or the action the player knows: "Shoot while jumping", "Camera shake".
   - It is a noun phrase or a verb phrase in the player's words, never the engine's mechanism or the cvar.
   - The name holds no "Enable", "Use" or "Toggle": "Motion blur", not "Enable motion blur".
3. **Give it values the player can read.**
   - A switch is On and Off. Several choices are named steps: Off, Low, Medium, High; Original, Modern.
   - A number carries its unit or its meaning: "50%", "90°", "2.0x", never a bare "50".
   - A value is one or two words. Detail about a value goes in the description, not in brackets after it.
4. **Describe it in one line**, when the name is not enough: what the player sees or feels when it is on, in the
   present tense ("The camera stops shaking when you fire"). No period on one sentence.
   - Leave out how it works inside, who decided it, which build added it, and anything already true of every row
     ("Takes effect now", "Saved"). A restart that is truly needed is said, once: "Applies after a restart".
5. **Check it** against the list below.

## Dialogs, prompts and toasts

- A confirmation's title asks with the verb ("Quit to the main menu?"); its buttons are that verb and Cancel
  ("Quit", "Cancel"). Unsaved progress is the body: "Progress since the last checkpoint is lost".
- A button or prompt names the action and uses the device's glyph ("[A] Join"), not "Press A to join".
- A feature in the build but off right now is shown dimmed with one short reason, as master-server's
  [docs/GAME-UI.md](https://git.falcon-net.nl/games/master-server/src/branch/master/docs/GAME-UI.md) words it:
  "Co-op is currently unavailable", "Sign-in required". Never the platform's internals.
- A toast states the fact: "Game saved", "Controller disconnected".

## Checks

Read each text once more for these, the misses seen in ports so far:

- **Names the mechanism, not the action**: "Shoot in the air" for shooting while jumping.
- **A row for an assist nobody turns off**: "Quick landing", "Keep running on landing", "Use assist".
- **Notes in a value**: "Always (with the game's auto aim)". The value is "Always"; the rest is the description.
- **A bare number**: "Game speed 50". Write "50%".
- **A cringe or salesy line**: "Sign in to play together". Say the fact: "Sign-in required".
- **Platform talk**: "Co-op is off for this game". Write "Co-op is currently unavailable".
- **Yes and No** on a dialog. Use the verb and Cancel.
- **A tail**: "Takes effect now", "(recommended)", "Note: ...", a developer's reason.
- **A negative contraction**: "can't", "don't", "isn't". Write "cannot", "do not", "is not".
- **Title Case, "please", an exclamation mark**, or British spelling.

When a text fails a check and the glossary has no row for it, add one with its source in the same change.
