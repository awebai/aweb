# Components, row shapes and tokens

The aweb app is a clone of bb's UI. Build each piece from bb's own component and tokens
where bb has one. Read from bb's source, github.com/get-bb/bb (MIT), at commit
**`2f766f523f448b2e2167a5cf8370448e1ab93406`** (2 Dec 2026). Nothing was run. Paths below are
at that commit: `SUI` = `packages/shared-ui/src/components/ui`, `APP` =
`apps/app/src/components`, `TL` = `plugins/thread-list/app`, `T` =
`apps/app/src/components/ui/theme.css`.

**Which value wins.** (1) A decision of the person who decides the design, where there is one (marked **P**). (2) Otherwise
bb's value, where bb has one. (3) Otherwise the reference screens' value (version 67).
When the app's clone moves to a newer bb commit, the build lead says so and this page is
read again.

Check: **[lint]** no literal value outside the theme file; **[shot]** each component in each
page pattern; **[QA]** the shapes below.

## Where bb's UI lives

- `packages/shared-ui` (components) and `apps/app` (pages). `packages/core-ui` has no
  components. The sidebar tree is the bundled plugin `plugins/thread-list`.
- **The desktop app is the main interface.** The web app is the same app in a browser. bb's
  mobile app is a native shell around the web app, a WebView (`apps/mobile/README.md:6-11`),
  so the mobile app's screens are the compact and touch forms below. Every design has its
  wide, compact and touch forms.

## Widths

| Name | Width | What changes (bb's own) |
|---|---|---|
| Wide | ≥ 768 px | Sidebar, page, and the side panel beside the page when there is room; when there isn't, bb's secondary panel goes over the page. |
| Compact | ≤ 767 px (`SUI/hooks/use-compact-viewport.tsx:10`) | The sidebar is a drawer (`APP/ui/sidebar.tsx:928`, width `min(86vw, 360px)`). Dialogs, popovers and menus are bottom drawers (`SUI/responsive-overlay.tsx:116-126`). Hover acts are a long press (`SUI/compact-long-press-menu.tsx:73`). The side panel is a shelf (`APP/secondary-panel/CompactSecondaryPanelShelf.tsx:36`). |
| Coarse pointer | ≤ 767 px and touch | Rows 40 px, controls 36 px, icons 20 px, text one step up (`T:137-149`, `SUI/coarse-pointer-sizing.ts`). |

No other breakpoint. The design QA checks 1440, 767 and 390 px.

## Tokens (the aweb default theme)

A theme is one CSS file of `--token: value;` lines: light in `:root, .light`, dark in
`.dark`. Every neutral is mixed from two anchors, `--canvas` and `--ink`
(`color-mix(in oklch, var(--ink) N%, var(--canvas))`, `T:500-501`). Use the token; never a
value.

| Token | Light | Dark | From |
|---|---|---|---|
| `--canvas`, `--ink` | oklch(1 0 0), oklch(0.3211 0 0) | oklch(0.195 0 0), oklch(0.81 0 0) | bb `T:502-503`, `T:743-747` |
| Text tiers: `--foreground` > `--muted-foreground` > `--readback-foreground` > `--subtle-foreground` | 0.3211 / 0.44 / 0.47 / 0.5 | 0.81 / 0.78 / 0.715 / 0.68 | bb `T:503,527-530` |
| `--primary` (the filled button: ink, not a colour) | oklch(0.27 0 0) | oklch(0.82 0 0) | bb `T:515` |
| `--state-hover`, `--state-active` | ink 5.9%, 11.8% | 13.8%, 22.5% | bb `T:544-545` |
| `--border` | ink **12%** | ink **15%** | **P** (bb 14%, 19.4%): lines quieter than bb's |
| `--border-hairline` | ink **8.5%** | ink **11%** | **P** (bb 14.7%, 21%) |
| `--border-seam` | ink 9.5% | ink 11% | bb `T:566` |
| `--input` | ink 29.5% | ink 32.6% | bb `T:569` |
| `--ring` | = `--primary` | = `--primary` | bb `T:570-572` |
| `--destructive` (failure, and the destructive act) | oklch(0.45 0.19 25.8625) | oklch(0.56 0.19 22.1703) | bb `T:546`, `T:779` |
| `--attention` (needs you) | **= `--ink`** | **= `--ink`** | **P** (bb: amber). Needs you is ink. |
| `--success` (working) | **ink 42%** | **ink 48%** | **P** (bb: green). Black and white. |
| `--surface-recessed`, `--surface-selected` | ink 6%; primary 16% | ink 6%; primary 12% | bb `T:575,603` |
| `--sidebar` | ink 2.2% | ink 4.3% | bb `T:633` |
| `--radius` and the scale | 8 px; sm 4, md 6, lg 8, xl 12 | same | bb `T:93-96,658` |
| Shadows | bb's (`T:661-682`) | bb's (`T:878-897`) | bb |
| `--font-sans`, `--font-mono` | Inter Variable; ui-monospace | same | bb `T:649-653` |
| Text sizes | 2xs 10, xs 12, sm 13 (body), base 15 | same | bb `T:123-131` |
| `--text-title` (page title) | **18 px**, semibold | same | **P** (bb: 13 px) |
| Row height | 28 px (coarse 40) | same | bb `T:659-660` |
| Two-line row | min 46 px | same | reference screens (bb has none) |
| Icon stroke | 1.75 | same | bb `T:692` |
| Motion | hover in 0 ms, out 150 ms; lists none; dialogs 200 ms; nothing over 300 ms | same | bb `SUI/motion.ts:1-4`, `SUI/dialog.tsx:300` |

Colour means state, and only two things have a hue: a failure (`--destructive`) and what a
user's own theme sets. No brand colour. **P**

## The components

"bb" names the component to build from. "New" means bb has none: build it from bb's tokens
and the shape given.

| Component | bb | aweb's shape |
|---|---|---|
| **Sidebar** | `Sidebar`, `SidebarFooter` (`APP/ui/sidebar.tsx:722,1767`), `AppSidebar` (`APP/sidebar/AppSidebar.tsx:102`) | Head: the organization's name (opens the switcher). Pages: Home, Automations, Organization. "Agents" and "Pages" section titles close and open, and keep their state. Foot: "New agent" (full width) and a gear for Settings. |
| **Agent row** (tree) | `ThreadRow` (`TL/rows/ThreadRow.tsx:875`), row classes `SUI/sidebar-row-classes.ts:11-12,68,73` | A chevron column (always there, left of the dot; new), the state dot, then two lines: the name; the harness mark and the soul's label (`ThreadRow.tsx:592-617`, `679-687`). Indent **18 px a level** (**P**; bb 24 px). A collapsed parent shows how many agents are under it (new; `text-xs text-subtle-foreground tabular-nums`) and the group's state. |
| **Lines of related work** | `ThreadTreeGroupLine` (`TL/list/ProjectRow.tsx:485-504`) | A 1 px hairline joins only agents doing related work. Curves, not right angles. **P** |
| **State dot** | New (bb uses glyphs: `APP/thread/ThreadStatusGlyph.tsx:106`) | 8 px, in bb's 16 px glyph slot (`SUI/sidebar-row-classes.ts:19`). Needs you: solid ink. Working: solid `--success` grey. Idle and stopped: a ring. Failed: solid red. Lost: a red ring. Unknown: a dash. No state word beside it. |
| **Page top** | `ResourceDetailPage` (`SUI/resource/detail-sections.tsx:65`) | Kind line ("Soul · Platform"), title (18 px **P**), an (i) with a tooltip that says what the page is, a description of one line and a half at most. Then the request line, then tabs. |
| **Request line** | Compose from the composer shell (`APP/promptbox/ComposerBox.tsx:721`) and `Pill` (`SUI/pill.tsx:27`) | One raised bar: a scope chip (text, not a button), a one-line field with no border, not focused when the page opens, a round send button (disabled while empty). Under it, up to five pills (**P**): a short label that sends the whole sentence. 28 px from the pills to the first thing below; 20 px to a filter. |
| **Tabs** | `ResourceCollectionPage` modes (`SUI/resource/collection.tsx:10-35,79-99`) | Text tabs, 24 px. Active: `--secondary` fill. Alt Left and Alt Right move. |
| **View switch** | `ToggleGroup` (`SUI/toggle-group.tsx:59`) | Two segments: "Overview", "List". |
| **Section** | `ResourceSectionTitle` (`SUI/resource/detail-shell.tsx:144-151`) | Upper case, 12 px, semibold, `--foreground`, letter spacing 0.07em, the count after it, a hairline under it (**P**). |
| **Row, one line** | `ResourceRow` (`SUI/resource/row.tsx:192`) | 28 px. Hairline between rows, none under the last. Facts in aligned columns. Row acts show on hover or keyboard focus, in a reserved place: hover moves nothing (**P**). |
| **Row, two lines** | `ResourceRow` with description (`row.tsx:233-241`) | Min 46 px. Title (medium); a `text-xs` muted line under it; one fact at the right. |
| **Column names** | New (bb's `TableHead` has no user) | Where a list has several columns: one line on top, 24 px, `text-xs`, subtle. Hidden in compact. **P** |
| **Line of facts** | New (bb's `DetailRow` puts the label beside: `APP/ui/detail-card.tsx:23-27`) | A small label over a value. Never a table of label and value. **P** |
| **Long text** | `MarkdownPreview` (`APP/ui/markdown-preview.tsx:2169`), `OverflowFade` (`SUI/overflow-fade.tsx:158`) | Drawn markdown with quiet titles. On a page: a preview with no box, a fade, "Show all", which opens the sheet. |
| **Sheet at the right** | bb's secondary panel (`APP/secondary-panel/ThreadSecondaryPanel.tsx:229`) | Long text, a fact, the aweb agent's conversation. Never a floating box. |
| **The aweb agent's conversation** | bb's side chat (`plugins/side-chat/app.tsx:240`) | In the sheet. Its own list of threads (new). Every change it proposes ends with a summary and a yes. |
| **Dock** | New (nearest `SplitButton`, `APP/ui/split-button.tsx:170`) | A small raised bar, bottom right, 20 px from both edges, under sheets and dialogs. Buttons in one row, a hairline between them: "Needs you" (with its count, only above 0) and "Talk to aweb agent", each with its key as a grey hint. Hidden while the thing it opens covers its corner. A toolbar for assistive technology. |
| **Question** | `QuestionForm` (`SUI/question-form.tsx:442`) | The question in one line; numbered choices with a key each (`:140-146`); "Something else" (bb's "Other…", `:42`); "Ask for more context" (new). What led to it is right above. Nothing is selected in a way that sends. |
| **Thread and composer** | `ThreadDetailView` (`apps/app/src/views/thread-detail/ThreadDetailView.tsx:244`), `FollowUpPromptBox` (`APP/promptbox/FollowUpPromptBox.tsx:904`) | bb's as they are. |
| **Terminal view** | `ThreadTerminalView` (`APP/thread/terminal/ThreadTerminalView.tsx:1078`) | bb's as it is. A hosted agent has none. |
| **List of everything** (Ctrl K) | `CommandPalette` (`APP/commands/CommandPalette.tsx:65`) | bb's palette, on Ctrl K (see Commands below). A row: the title, its group, the key at the right. |
| **All keys** (?) | New (bb's list is Settings > Keyboard, `APP/settings/KeyboardSettingsSection.tsx:478`) | The palette's shape, listing keys from the registry; choosing a row runs it. |
| **Picker** | `BranchPickerSearch` and rows (`SUI/branch-picker-primitives.tsx:256,201`), `@bb/fuzzy-match` | Filters as you type; first row selected. |
| **Organization switcher** | New (nearest the server switcher plugin) | A picker from the sidebar head. |
| **Row menu** | `DropdownMenu` (`SUI/dropdown-menu.tsx:676`), `ResourceOverflowMenu` (`row.tsx:46`) | Each item is a command, with its key. |
| **Confirm in place** | New (bb confirms in a dialog: `SUI/confirm-delete-dialog.tsx:73`) | On the row: one line naming what happens, Enter confirms, Esc cancels, red only there. Many items or no way back: bb's `ConfirmDeleteDialog`. |
| **Feedback** | `appToast` (`APP/ui/app-toast.tsx:348`) | Two to four words. Shorter than bb's default 4 s: 1.8 s. A repeat replaces the last. |
| **Tooltip** | `Tooltip` (`SUI/tooltip.tsx:63`) | Light: `--background`, a border, 13 px, up to 420 px wide (**P**). Never a native `title`. |
| **States** | `ResourceListState` (`SUI/resource/row.tsx:357-420`), `Skeleton`, `DelayedLoading` (200 ms) | Loading: a skeleton in the final shape, after 200 ms. Empty: one line of muted text. Error: one line and an outline "Retry". Unknown: a dash. Each piece fails alone. |
| **Badge** | `SettingsBadge` (`SUI/settings-section.tsx:129-131`) | "Validated" beside a person's name; "Hosted" where a machine would show. Quiet outline. |
| **Icons** | bb's set | Lucide's only. A machine's name has the machine icon before it. No invented icon. **P** |

## Commands and keys in bb

- Command ids are a closed list (`packages/domain/src/app-keybindings.ts:52-112`); defaults
  are served by the server (`apps/server/src/services/system/app-keybindings.ts:179-488`);
  the user changes them in Settings > Keyboard. A plugin command declares its key with
  `defaultShortcut` (`packages/plugin-sdk/src/app-contract.ts:4406-4411`).
- Holding Ctrl or Cmd for 700 ms shows key hints (`APP/commands/AppCommandProvider.tsx:82`).
- **Ctrl K clashes.** bb binds Mod K to thread search and opens its palette with Mod Shift P
  (`app-keybindings.ts:182,193`). aweb binds Ctrl K (Mod K) to the list of everything; thread
  search is a mode inside it. Mod Shift P stays as a second key, for bb's habit.
- None of aweb's Alt keys is taken by bb. bb has no `?` key. bb's `/` works only on its
  settings page. bb's model pickers use Alt M, Alt P and Alt T inside the composer: keep
  those letters for them.
- bb's question keys match aweb's: bare digits pick a choice (`:443-452`).

## bb's lint and QA

- Keep: `bb/no-native-title-on-button`, `bb/no-native-title-with-aria-label`,
  `bb/ime-safe-key-handlers` (`scripts/oxlint-plugin.mjs:140-174,583-626`); the theme test
  that derives every token from the anchors (`apps/app/src/components/ui/theme.test.ts`).
- Widen to all of aweb's UI: the literal-value test that today covers only onboarding
  (`apps/app/src/components/onboarding/onboarding-tokens.test.ts:21-27`). Add radius and
  font family to it.
- bb has none of these; aweb adds them: a rule that every act is a registered command; a
  screenshot test; an accessibility test.
- Run the app on mock data: `apps/demo-server` serves the built web app on fixed fixtures,
  with no daemon or credentials. `tests/render-invariants` runs headless Chromium on a
  scripted provider, in CI. The mobile shell has Maestro flows (`apps/mobile/e2e/flows`)
  and runs on a simulator against a fixture server (`apps/mobile/README.md:274-296`).
- bb's `qa/` and `tests/qa` cover the server and the command line only, not the UI.

## What of bb calls home

For the clone's security review (`aweb-ui-threat-model`, threat 1):

- Telemetry, on by default, through bb's server to bb's domain
  (`packages/config/src/env-vars.ts:424-426`, `apps/server/src/start-server.ts:254-262`;
  web callers in `APP/onboarding/onboarding-telemetry.ts:7-13` and others).
- Release notes fetched from GitHub (`APP/settings/changelog-preview.ts:16-18`); update
  checks through the server (`APP/settings/UpdatesSettingsSection.tsx`).
- The plugin marketplace on bb's domain (`packages/config/src/env-vars.ts:428-429`).
- Mobile: pairing through bb connect (`apps/mobile/src/data/connect/connect-payload.ts:7`),
  push through Expo's service under bb's account (`apps/mobile/app.json:5,116`), app id,
  links and scheme on bb's domain (`app.json:7,12,29-60`).
- Links only: community, TestFlight, skills site, a search fallback
  (`apps/app/src/lib/browser-url.ts:3`).
- Not in either app: tunnels, the AI gateway.
