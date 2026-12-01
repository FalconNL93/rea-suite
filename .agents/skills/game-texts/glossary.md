# Glossary: names for game settings and states

The name to use for a common setting, its values, the one-line description's style, the names to avoid, and where
the choice comes from (the keys under the table). Names are in sentence case, as master-server's docs/WRITING.md
asks, even where the source writes Title Case. Checked 2026-11-20.

"No row" means the improvement is no setting: the Modern preset carries it and a developer cvar keeps it
(master-server docs/SETTINGS-MENU.md).

| Concept | Use | Values | Description (when the name is not enough) | Avoid | Source |
|---|---|---|---|---|---|
| **Display** | | | | | |
| Window mode | Window mode | Windowed, Borderless, Full screen | | Fullscreen windowed, Display mode | PCGW-V, SM |
| Vertical sync | Vsync | Off, On, Adaptive | Stops screen tearing | V-sync, VSync, V-Sync, Vertical sync (in a menu) | PCGW-V |
| Frame rate cap | Frame rate limit | Off, a number with "FPS" (60 FPS) | | Max FPS, FPS cap, Framerate | PCGW-V, SM |
| Frame rate counter | FPS counter | Off, On | | Show FPS, Framerate display, Performance overlay | SM |
| Field of view | Field of view | degrees: "90°" | A wider view shows more. A narrower one can ease motion sickness. | FOV alone, a bare number, -5 to +5 | PCGW-V, HALO, XAG117 |
| Upscaling | Upscaling | Off, the method's own name (FSR 1, DLSS) | | Super resolution, AI scaling | PCGW-V, SM |
| Render scale | Render scale | percent: "75%" | | Resolution scale 0.75 | SM |
| Anti-aliasing | Anti-aliasing | Off, the method (FXAA, MSAA 4x) | | AA alone | PCGW-V |
| Anisotropic filtering | Anisotropic filtering | Off, 2x, 4x, 8x, 16x | | AF alone, Texture filtering quality 3 | PCGW-V |
| HDR | HDR | Off, On | | High dynamic range rendering (that is a different thing) | PCGW-V |
| Brightness | Brightness | a slider with a reference image | | Gamma (unless it is gamma) | SM |
| Motion blur | Motion blur | Off, On, or Off, Low, High | | Blur effect, Camera blur | PCGW-V, XAG117, TLOU2, DOOM |
| Camera shake | Camera shake | Off, Low, Full, or a percent | | Screen shake and Camera shake for one thing, Shake FX | TLOU2, GEARS, XAG117 |
| Head bob | Head bob | Off, On | | View bob, Weapon bob (unless only the weapon moves) | XAG117, DOOM |
| Color blind mode | Color blind mode | Off, Protanopia, Deuteranopia, Tritanopia | | Colorblind filter, Daltonization | PCGW-V |
| UI size | UI size | percent: "100%" | | UI scale 1.0, a bare number | SM |
| HUD | HUD, or one row per element | Off, On | | Interface, Overlay (the platform's overlay is another thing) | TLOU2, ER |
| Crosshair | Crosshair | Off, On, or its styles by name | | Reticle and Crosshair in one game, Aim indicator | HALO, DOOM |
| **Audio and text** | | | | | |
| Volume | Master volume, Music volume, Effects volume, Voice volume | percent | | Sound FX level, SFX, a 0 to 10 scale beside a percent | PCGW-A, SM |
| Mute when unfocused | Mute in background | Off, On | | Mute on focus lost (PCGW's term, not a player's) | PCGW-A, SM |
| Subtitles | Subtitles | Off, On; or Off, Dialogue, All | | Closed captions for speech only, CC | PCGW-A, XAG104, TLOU2 |
| Subtitle size | Subtitle size | Small, Medium, Large, Extra large | | Font scale 1.5 | TLOU2, XAG104 |
| Subtitle background | Subtitle background | Off, or a percent of opacity | | Backplate, Backdrop, Letterbox | TLOU2, XAG104 |
| Speaker names | Speaker names | Off, On | | Names alone, Show speaker label | TLOU2, XAG104 |
| **Controls** | | | | | |
| Key bindings | Controls, one row per action | the key or the glyph | | Remapping, Keymap, Binds | PCGW-I, SM |
| Mouse sensitivity | Mouse sensitivity | a multiplier: "1.0x" | | Mouse speed, a bare number | PCGW-I, SM |
| Look sensitivity (pad) | Look sensitivity, Aim sensitivity; Horizontal and Vertical where split | a multiplier or 1 to 10 | | Camera speed and Look sensitivity in one game | HALO, DOOM, XAG117 |
| Invert look | Invert look; Invert vertical look and Invert horizontal look where split | Off, On | | Invert Y-axis (fine for a mouse row), Y-flip | PCGW-I, DOOM, GEARS |
| Mouse acceleration | Mouse acceleration | Off, On | | Mouse smoothing for acceleration (another thing) | PCGW-I |
| Raw input | Raw input | Off, On | Reads the mouse directly, without the system's speed | Direct input, High precision mouse | SM |
| Vibration | Vibration | Off, or a percent | | Rumble, Force feedback, Haptics (unless it is the DualSense's) | XR022, GEARS, DOOM |
| Dead zone | Move dead zone, Look dead zone | percent | | Inner threshold | SM |
| Hold or toggle | the action's name, one row each (Aim, Crouch, Sprint) | Hold, Toggle | | Aim toggle On/Off, Toggle aim mode | TLOU2, RC, XAG107 |
| Always run | Always run | Off, On | | Auto run, Run lock | SM |
| Auto sprint | Auto sprint | Off, On | | Sprint assist | HFW, DOOM |
| Button glyphs | Button prompts | Automatic, Xbox, PlayStation, Nintendo, Steam Deck | | Glyph set, Icons | PCGW-I, STEAM, SM |
| **Play and assists** | | | | | |
| Difficulty | Difficulty, with its levels named and one line each | the game's own level names | What changes for the player at this level | names that mock the player ("Wimp mode") | XAG108, GAG |
| Aim assist | Aim assist | Off, Controller only, Always | Slows and nudges your aim toward targets | Use assist, "Always (with the game's auto aim)", Auto aim and Aim assist for one thing | SM, CP, RC, DOOM |
| Lock-on | Lock-on | Off, On | | Target lock and Lock-on in one game | TLOU2, ER |
| Game speed | Game speed | percent: 100%, 70%, 50%, 30% | | a bare "50", Slow-mo, Time scale | RC, DOOM, GAG |
| An action allowed in a new situation | the action, as the player says it: "Shoot while jumping" | Off, On | | the mechanism: "Shoot in the air", "Air firing" | owner 2026-11-20 |
| Hit forgiveness | Hit forgiveness | Off, On | | Bullet magnetism, Hitbox scale | SM |
| Skip a puzzle | Skip puzzles | Off, On | | Puzzle bypass | TLOU2 |
| Auto pick-up | Auto pick-up | Off, On | | Auto loot, Auto collect | TLOU2 |
| Pause when unfocused | Pause in background | Off, On | Pauses the game while its window is in the background | Pause on focus lost, Pause when inactive | SM |
| A fix or an assist nobody turns off | no row | | | "Quick landing", "Keep running on landing", "Use assist", a slowdowns fix | SM |
| A row with one value, or one that cannot apply | no row (hidden) | | | a grayed row, "Coming soon" | SM |
| Preset | Original, Modern, Custom | | Original plays as the game shipped. Modern adds today's comforts. | Classic, Vanilla, Legacy, Enhanced | SM |
| **States and dialogs** | | | | | |
| Feature off right now | dimmed entry, one reason | | "Co-op is currently unavailable", "Sign-in required" | "Co-op is off for this game", "Sign in to play together" | GAME-UI |
| Confirmation | title "Quit to the main menu?", buttons "Quit" and "Cancel" | | the loss, if any: "Progress since the last checkpoint is lost" | Yes and No, OK, "Are you sure?" | WRITING, APPLE, M1 |
| Restart needed | the row says it once | | "Applies after a restart" | "Takes effect now" (true of every row), "Requires restart!" | SM, WRITING |
| Unapplied changes | Apply, Revert | | | Discard changes? Yes/No | XAG115, SM |
| Xbox controls | A button, left stick, right trigger, left bumper, Menu button, View button | | | joystick, rumble, "L and R" for triggers, Press Start | XR022, XTERMS |
| PlayStation controls | Cross button, Circle button, Options button, touch pad, L1, R2 | | | X button (for Cross), Start | SONY |
| Nintendo controls | A Button, + Button, HOME Button, ZL Button | | | Start | NINTENDO |
| Steam Deck | the active device's glyphs only | | | keyboard glyphs while a pad is in use | STEAM |

## Sources

- **SM**: master-server [docs/SETTINGS-MENU.md](https://git.falcon-net.nl/games/master-server/src/branch/master/docs/SETTINGS-MENU.md) (the owner's rows and defaults)
- **WRITING**: master-server [docs/WRITING.md](https://git.falcon-net.nl/games/master-server/src/branch/master/docs/WRITING.md)
- **GAME-UI**: master-server [docs/GAME-UI.md](https://git.falcon-net.nl/games/master-server/src/branch/master/docs/GAME-UI.md)
- **PCGW-V**, **PCGW-I**, **PCGW-A**: PCGamingWiki's editing guides for
  [Video](https://web.archive.org/web/20251023004312/https://www.pcgamingwiki.com/wiki/PCGamingWiki:Editing_guide/Video),
  [Input](https://web.archive.org/web/20251023145924/https://www.pcgamingwiki.com/wiki/PCGamingWiki:Editing_guide/Input) and
  [Audio](https://web.archive.org/web/20251023082441/https://www.pcgamingwiki.com/wiki/PCGamingWiki:Editing_guide/Audio)
  (archived copies; the site refuses automated reads)
- **XAG104**, **XAG107**, **XAG108**, **XAG115**, **XAG117**: [Xbox Accessibility Guidelines](https://learn.microsoft.com/en-us/gaming/accessibility/guidelines)
  (subtitles, input, difficulty, errors and warnings, visual distractions and motion)
- **XR022**: [Xbox XR-022, official naming standards](https://learn.microsoft.com/en-us/gaming/gdk/docs/store/policies/fma/xr022-official-naming-standards)
- **XTERMS**: [Xbox console certification terminology](https://learn.microsoft.com/en-us/gaming/gdk/docs/store/policies/console/console-certification-terminology)
- **SONY**: [PS5 controller button functions](https://www.playstation.com/en-us/support/hardware/ps5-button-functions/)
- **NINTENDO**: [Switch Pro Controller diagram](https://en-americas-support.nintendo.com/app/answers/detail/a_id/27538/~/nintendo-switch-pro-controller-diagram)
- **STEAM**: [Steam Deck compatibility review](https://partner.steamgames.com/doc/steamdeck/compat)
- **APPLE**: [Apple HIG, Alerts](https://developer.apple.com/design/human-interface-guidelines/alerts)
- **M1**: [Material Design, Dialogs](https://m1.material.io/components/dialogs.html)
- **GAG**: [Game Accessibility Guidelines](https://gameaccessibilityguidelines.com/full-list/)
- **TLOU2**: [The Last of Us Part II accessibility options](https://www.naughtydog.com/blog/THE_LAST_OF_US_PART_II_ACCESSIBILITY_FEATURES_DETAILED)
- **RC**: [Ratchet & Clank: Rift Apart accessibility](https://sonyinteractive.com/en/news/blog/inside-the-accessibility-features-of-ratchet-clank-rift-apart/)
- **DOOM**: [DOOM: The Dark Ages accessibility guide](https://slayersclub.bethesda.net/en-EU/article/doom-the-dark-ages-accessibility-guide)
- **GEARS**: [Gears 5 accessibility](https://www.gearsofwar.com/en-gb/games/gears-5/accessibility/)
- **CP**: [Cyberpunk 2077 update 2.1 accessibility](https://www.cyberpunk.net/en/news/49591/update-2-1-accessibility-features)
- **HALO**: [Halo: The Master Chief Collection accessibility](https://www.halowaypoint.com/news/accessibility-in-halo-the-master-chief-collection)
- **HFW**: [Horizon Forbidden West accessibility](https://blog.playstation.com/2022/02/10/accessibility-features-in-horizon-forbidden-west/)
- **ER**: [Elden Ring's accessibility menu](https://caniplaythat.com/2022/02/28/elden-ring-accessibility-menu-deep-dive/) (a review, not the publisher)
