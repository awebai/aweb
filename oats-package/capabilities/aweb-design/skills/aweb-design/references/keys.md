# Keys

The keys of the aweb app, as the reference screens (`reference-screens.md`) have them. The
same keys work in the app on the web, on the desktop and in the bb extension. In the bb
extension the user can change every key in bb's own Settings > Keyboard.

Check: **[test]** a keyboard test walks each page pattern on the worst-case data with these
keys only and reaches every act. **[lint]** a key is declared on a registered command, never
in a local key handler the user can't see or change (see `components.md`, "Commands").
**[QA]** walks every page with the keyboard only, then with the pointer only.

Write a key as the reference screens do: words, a space between keys, no "+", no symbols:
"Ctrl K", "Alt Shift Down". On a Mac the app shows the platform's own names (bb does this).
Never hardcode a key label: read it from the command.

## Global keys (they work on every page)

| Key | Command | Note |
|---|---|---|
| Ctrl K | Go to or run… | The list of everything: commands, agents, pages, teams, souls. Opens at once, with no animation. Ctrl K again closes it. |
| ? | Show all keys | A list that filters as you type. Choosing a row runs it. Not while typing in a field. |
| Alt J | Talk to aweb agent | Opens the aweb agent's sheet at the right. |
| Alt Down / Alt Up | Go to the next / previous agent | In the order the sidebar draws them. |
| Alt Shift Down / Alt Shift Up | Go to the next / previous organization | Wraps. With one organization nothing moves, and the feedback says so. |
| Alt Right / Alt Left | Go to the next / previous tab | Only where the page has tabs. Not while a filter has text. |
| Alt Enter | Open in the terminal view | On a selected agent. A hosted agent has none. |
| Alt 1 … Alt 9 | The nth page of the user | Pages the user added, in the sidebar's order. |
| / | Go to the filter of the page | |

## Keys in every list

| Key | Does |
|---|---|
| Down / Up | Move down / up. The cursor wraps. Dim rows are skipped. |
| Enter | Open or act. The one primary act of the row. |
| Right | Go in: open a collapsed parent, or open the row. |
| Left | Go out: close the parent, or go to the parent row. Backspace on an empty filter does the same. |
| Esc | Clear the filter, then go back or close. On a permission's choices: say no. |
| Tab / Shift Tab | Go to the next / previous section. |
| Space | Stop or start an agent; turn an automation on or off. |
| Delete | Retire an agent or remove a row. Then Enter confirms, Esc cancels, in place. |
| Home / End | Go to the first / last row. |
| Page Down / Page Up | Move 10 rows, or scroll. |
| Letters | Filter the list. No step to focus a search field. |
| 1 … 9 | Pick the nth choice of a question. |

## Rules for new keys

1. Each modifier means one thing. Plain: go or act. Shift: the reverse, or one level up
   (Alt Shift Down moves between organizations, one level above agents). Alt: the
   app-wide layer.
2. Letters are mnemonics. Digits are places. Arrows are directions.
3. A key never fires while the person types in a field, except Esc, Enter in a composer,
   and Ctrl K.
   The pointer never takes the focus out of a field: a hover moves no focus.
4. One key, one meaning, on every page. A page-scoped key may reuse a letter only if no
   global key has it.
5. A new key does not take a key bb gives by default unless the table above already
   does. bb's own defaults are in `components.md`, "Commands".

## Open

Most commands have no key yet (`commands.md` marks them). The spec and the rules want one
for each. Propose keys in a batch to your person; don't add them one by one.
