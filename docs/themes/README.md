# Themes

Hedge ships two looks. A theme changes how things are presented – colors,
typography, branding, layout – and nothing else: no proxy behaviour, no
policy decision, no approval, no witness record, no exit code, no JSON.

| Theme | Identifier | Character |
|---|---|---|
| **Doering Night** (default) | `doering-night` | Dark stage, violet voice, gradient wordmark, framed panels |
| **Signature** | `signature` | Midnight blue and cream, pink diagonal headings, block wordmark, metric cards, amber approval card |

Every picture on this page is produced by `docs/themes/generate.sh` from the
real renderer, with invented fixture data (no real sessions, keys or
customers). Nothing is drawn by hand.

## Side by side

### `hedge watch` – Overview
![Overview in both themes](compare-overview.svg)

### `hedge watch` – Live
![Live in both themes](compare-live.svg)

### `hedge watch` – Approvals
![Approvals in both themes](compare-approvals.svg)

### `hedge watch` – Permissions
![Permissions in both themes](compare-permissions.svg)

### `hedge status`
![hedge status in both themes](compare-status.svg)

### `hedge doctor`
![hedge doctor in both themes](compare-doctor.svg)

### Signature at other sizes

170×48, nothing waiting – the full wordmark, gradient rule and large digits:

![Signature, 170×48](signature/overview-170x48.svg)

80×24, an approval waiting – decoration gives way, the command and the keys stay:

![Signature, 80×24](signature/overview-80x24.svg)

Single files: [`doering-night/`](doering-night/) and [`signature/`](signature/)
each hold `overview.svg`, `live.svg`, `approvals.svg`, `permissions.svg`,
`status.svg`, `doctor.svg` and `overview-80x24.svg`.

## Selecting a theme

```toml
# ~/.hedge/hedge.toml
[ui]
theme = "signature"       # or "doering-night" (default)
color = "auto"            # auto | truecolor | ansi256 | ansi16 | never
branding = true           # false: no wordmark, no taglines
density = "comfortable"   # or "compact"
```

```sh
hedge --theme signature watch       # for one call
hedge --color never status
export HEDGE_THEME=signature        # for a shell
export HEDGE_COLOR=auto
```

Precedence, highest first:

1. `--theme`, `--color`
2. `HEDGE_THEME`, `HEDGE_COLOR`
3. `[ui]` in `hedge.toml`
4. built-in defaults (`doering-night`, `auto`, `branding = true`, `comfortable`)

`NO_COLOR` (any non-empty value) switches colors off whatever else is set.
`branding` and `density` are config-only.

An unknown value is an error that names the valid ones:

```
$ hedge --theme neon status
error: invalid value 'neon' for '--theme <THEME>': unknown theme "neon" – use one of: doering-night, signature
$ HEDGE_COLOR=yes hedge status
hedge: HEDGE_COLOR=yes: unknown color mode "yes" – use one of: auto, truecolor, ansi256, ansi16, never
```

A wrong value or a misspelled key under `[ui]` fails config validation like
any other section (`hedge check` shows file and line). Hedge never rewrites
your config to fix it.

**When does a change take effect?** CLI commands read `[ui]` on every call.
`hedge watch` reads it when it starts – quit (`q`) and start it again. The
proxy itself does not use `[ui]`; it needs no restart for a theme change. (An
invalid `[ui]` is still an invalid config: a running proxy keeps its previous
config on reload and says so, a fresh start refuses.)

## Signature design tokens

The values are authoritative; in 24-bit mode they are used exactly.

| Token | HEX | RGB | Used for |
|---|---|---|---|
| `BACKGROUND` | `#141426` | 20, 20, 38 | The stage of the TUI |
| `SURFACE` | `#23233B` | 35, 35, 59 | Standard panels, metric cards, inactive tabs |
| `RAISED` | `#302740` | 48, 39, 64 | Approval card, help, alternating rows |
| `SELECTION` | `#3C3050` | 60, 48, 80 | Selected row |
| `BORDER` | `#493A59` | 73, 58, 89 | Rules and borders |
| `INK` | `#FFF0D8` | 255, 240, 216 | Primary text, wordmark, active tab (as background) |
| `MUTED` | `#C9BDD0` | 201, 189, 208 | Secondary text, labels, footer |
| `DIM` | `#91849F` | 145, 132, 159 | Timestamps, zeros |
| `BRAND_PINK` | `#FF4FA3` | 255, 79, 163 | Section headings, taglines, selection mark |
| `BRAND_VIOLET` | `#A78BFA` | 167, 139, 250 | Commands you can type |
| `BRAND_INDIGO` | `#7072F5` | 112, 114, 245 | Gradient start, neutral notes in the CLI |
| `BRAND_PURPLE` | `#A66CF7` | 166, 108, 247 | Gradient |
| `SUCCESS` | `#6EE7A0` | 110, 231, 160 | Allowed, approved, verified, live |
| `WARNING` | `#FFBF69` | 255, 191, 105 | Waiting, held, flagged, masked |
| `DANGER` | `#F87171` | 248, 113, 113 | Denied, rejected, blocked, expired, broken |

Brand gradient: `#7072F5` (0 %) → `#A66CF7` (33.33 %) → `#FF4FA3` (66.66 %) →
`#FFBF69` (100 %). It appears in exactly one place, the rule under the large
wordmark. It never carries a status, a decision or text.

| Component | Foreground | Background |
|---|---|---|
| Main TUI | `#FFF0D8` | `#141426` |
| Standard panel | `#FFF0D8` | `#23233B` |
| Elevated panel / approval panel | `#FFF0D8` | `#302740` |
| Selected row | `#FFF0D8` | `#3C3050` |
| Panel border | `#493A59` | inherited |
| HEDGE wordmark | `#FFF0D8` | inherited |
| Taglines, section headings, selection mark | `#FF4FA3` | inherited |
| Active navigation tab | `#141426` | `#FFF0D8` |
| Inactive navigation tab | `#C9BDD0` | `#23233B` |
| Primary metric / metric label | `#FFF0D8` / `#C9BDD0` | `#23233B` |
| Timestamp | `#91849F` | inherited |
| Command suggestion | `#A78BFA` | inherited |
| Approval border | `#FFBF69` | inherited |
| Success / warning / error | `#6EE7A0` / `#FFBF69` / `#F87171` | inherited |
| Footer | `#C9BDD0` | `#141426` |

### Doering Night tokens

| Token | HEX | | Token | HEX |
|---|---|---|---|---|
| `BG` | `#08070D` | | `ACCENT` | `#A78BFA` |
| `RAISED` | `#0E0C16` | | `OK` | `#6EE7A0` |
| `SEL` | `#1A1726` | | `WARN` | `#FBBF24` |
| `LINE` | `#2C2842` | | `BAD` | `#F87171` |
| `INK` | `#F4F3F8` | | `MARK` | `#7072F5` `#8B6FF6` `#A66CF7` `#CA5DCA` `#EE4D9C` |
| `MUTED` | `#A6A3BA` | | `DIM` | `#6B6883` |

## Branding

Signature has three sizes of branding in `hedge watch`, picked from the
terminal size – never at the cost of operational information:

| Variant | Shows | When |
|---|---|---|
| Full | Block wordmark, `╱╱ YOUR AI. YOUR RULES.`, gradient rule | ≥ 120 columns, ≥ 40 rows (≥ 50 while an approval waits), comfortable density |
| Compact | `HEDGE` and the tagline, two lines | ≥ 90 columns, ≥ 24 rows |
| Minimal | `HEDGE` next to the tabs, if it fits | anything smaller |

`STAY IN CONTROL.` signs off in the footer when the key hints leave room.
With `branding = false` the wordmark and both taglines disappear; headings
such as `╱╱ ACTIVE SESSIONS` stay, because they say what a section is.

In the CLI, the one-line `HEDGE` wordmark heads `status`, `doctor` and the
`hedge run` banner. Streaming output (`hedge tail`) never gets a banner.

## Responsive behaviour

| Width | Tier | What changes in Signature |
|---|---|---|
| 160+ | Full | Everything, all session columns |
| 120–159 | Standard | Large wordmark and digits if the height allows |
| 90–119 | Compact | Two-line header, numbered tabs, detail pane in Live from 100 |
| 72–89 | Minimal | Status moves next to the tabs (`● LIVE  ✓ CHAIN`), tab numbers go, card labels shorten |

Below 72×14 both themes say so instead of drawing something unreadable.

Order in which things give way: large wordmark → tagline → spacing →
explanatory text → optional columns (model, client, start, tokens).
Connection state, chain state, a Presidio outage, a waiting approval with its
command, and the approve/deny keys are never dropped. On the approval card,
the rows have ranks; command and keys are rank 0.

`density = "compact"` removes blank lines and the heading above the action
card in Signature, and the blank line under the header and above the counters
in Doering Night. `comfortable` is exactly the layout Hedge always had.

## Terminal capabilities

| `color` | What Hedge emits |
|---|---|
| `auto` | 24-bit if `COLORTERM` says `truecolor`/`24bit`; 256 colors if `TERM` contains `256color`; otherwise 16; none for `TERM=dumb` |
| `truecolor` | The exact palette |
| `ansi256` | The nearest xterm-256 color (cube or gray ramp, whichever is closer) |
| `ansi16` | The terminal theme's own colors; no background is painted |
| `never` | No colors: bold, dim and inverse only |

- **tmux / SSH** often announce only `screen-256color` – use `--color truecolor`
  (or `HEDGE_COLOR`) if your terminal supports it.
- **Pipes and files**: CLI lines carry no escape codes and no Signature
  decoration unless color is forced (`--color truecolor|ansi256|ansi16` or
  `CLICOLOR_FORCE=1`). `hedge tail -f | grep BLOCK` and
  `hedge status > status.txt` behave as before.
- **JSON** (`--json`) never passes through the theme: no branding, no
  decoration, no escape codes, under any setting.
- **No UTF-8** (locale not UTF-8, or `TERM=linux`): Signature draws `//`
  instead of `╱╱`, `-` instead of `─`, `#` instead of block characters.
- **Light terminals**: the TUI paints its own background, so it reads the
  same everywhere. CLI lines never paint a background; if `COLORFGBG`
  reports a light one, Signature uses the terminal's 16 colors there instead
  of cream and amber. Force with `--color ansi16` if your terminal does not
  set `COLORFGBG`.

No fonts, images or network requests are involved; everything is characters.

## Accessibility

- A security state never depends on color alone. Every state is also a word
  or a symbol: `HOLD`, `STOP`, `DENY`, `REDACT`, `BLOCKED`, `WAITING`,
  `✓ CHAIN VERIFIED`, `✗ CHAIN BROKEN`, `● PROXY LIVE`, `○ PROXY OFFLINE`.
- `[a] APPROVE` and `[d] DENY` have the same weight, size and row; only the
  semantic color differs. Approving still asks `y` first.
- "Verified", "approved" and "ran" are shown only when the witness says so.
  Without a public key the header reads `? CHAIN UNVERIFIED`.
- `NO_COLOR` and `--color never` keep the full layout using bold and inverse.
- Contrast on `#141426`: ink 16.2:1, muted 10.1:1, dim 5.2:1, pink 6.0:1,
  success 11.7:1, warning 11.1:1, danger 6.6:1 (WCAG relative luminance).

## For contributors

```
src/ui/
├── config.rs      [ui] section, names of themes / color modes / densities
├── terminal.rs    color depth, NO_COLOR, pipes, Unicode, light background
├── themes/        design tokens – one file per theme
├── theme.rs       TUI styles per component, built from the tokens
├── semantic.rs    meanings (ok, warn, bad, command …) → look, for CLI lines
├── paint.rs       "text".good() / .warn() / .bad() / .command() / .quiet()
└── branding.rs    wordmark, taglines, diagonal, width tiers, variants
```

A third theme is a new file in `themes/`, a variant in `ThemeId` and one line
each in `themes::tokens` / `themes::ansi16` (plus a branch in
`semantic::cli_look` if its CLI colors differ). The security model, the TUI
model and the commands do not change.

Regenerate the pictures with `docs/themes/generate.sh`. The TUI is guarded by
cell-level snapshots in `src/tui/snapshots/`; after an intended visual change
run `HEDGE_UPDATE_SNAPSHOTS=1 cargo test --lib looks_exactly` and review the
diff.
