# Shelfmark

Your own shelf, added by hand — a private, offline-first personal library
for PDFs, notes (Markdown), pictures, and audio recordings. Fully
client-side: no backend, no account, no analytics. Everything is encrypted
and stored only in your browser's IndexedDB, on your own device.

## Features in this build

- **Bookshelf view (v1.79.0).** New **Bookshelf** button in the bar above the shelf (also Ctrl+K → *Shelf view: Bookshelf*): each category becomes a wooden shelf and each item a book standing on it, in a mix of colours (10 spine colours, picked from the item, so a book keeps its colour), with the title running down the spine. Tap a book to open it (a recording opens its player); press and hold it (phone) or right-click it (PC) to rename or move it; use *Select* to delete. Display only; the choice is remembered. The bar now also shows on small shelves.

- **Coloured dividers (v1.69.0).** `---{red}` or `---{d6453d}` draws the divider line in a colour; the **A / a** menu has a **Line** row to pick it.
- **Big shelf (v1.68.0).** From 15 items a row above the shelf offers **Compact view** (one slim line per item), **Collapse all / Expand all**, and a **Recent** strip with the last items you opened. At 40 items the categories fold once by themselves. Search always shows its matches open.
- **Captions in a `lines` block (v1.64.0).** Inside a ```` ```lines ```` block, start a line with `# ` (hash + space) and it becomes a small caption for the line right below it. The two share ONE row (caption in small text above, the line and its Copy button as before), and the caption is left out of both that row's Copy and *Copy all*. A caption with nothing below it shows as a small text-only row. `#word` (no space) and `## word` stay ordinary lines.
- **Tab colours + drag to reorder (v1.63.0).** The active tab has a **⋯** button with: Rename, Move left / Move right, a colour row (9 colours or none) and Delete. **Hold and drag** any tab to reorder it (mouse: just drag; touch: press and hold ~0.35 s, then drag; a quick swipe still scrolls the strip). A coloured tab gets a coloured top edge, and fills with its colour when active. Colour is stored in the marker as a suffix: `<!-- shelfmark-tab: Ideas ~c:blue -->` (still invisible in other Markdown apps). Reordering is refused while editing or with an unsaved draft, same as adding/deleting; rename and colour are allowed any time. The old ✕ is now "Delete tab…" inside the ⋯ menu.
- **Sub-tabs inside one note (v1.62.0).** A tab strip sits above every note, like Notepad: tap **+** to add a tab (it asks for a name and opens straight in the editor), tap a tab to switch, tap the active tab again to rename it, use its **⋯** menu to delete it. Each tab is its own page of text, so reading, editing, find, the ☰ outline, checklists and table editing only touch the tab you are on. The note stays ONE item with ONE title: tabs are stored in the same text, each after the first behind a hidden marker line `<!-- shelfmark-tab: Name -->` (invisible in Obsidian and other Markdown apps; linked notes keep working). A note with a single unnamed tab is still plain text with no marker. Search, #tags and links look through all tabs. You can't switch/add/delete tabs while editing or while an unsaved draft exists; save or discard first. The last tab you used is remembered, and a draft reopens on its own tab.

- **Section cards (v1.61.0).** ⚙ panel → **Sections: Plain / Cards**, and **Card starts at: Auto / H1 / H2 / H3**. With Cards, each section (a heading plus everything under it up to the next heading of the same or higher rank) is drawn as its own card with a tinted heading bar; folding a heading collapses the card to just that bar. Works app-wide or "This page only". Auto picks the highest heading level that appears at least twice, so a single note title stays plain above the cards. Display only: the note text is never changed.
- **Copy line by line (v1.60.0).** Write ```` ```lines ```` as the opening fence of a code block and every non-empty line becomes its own row with its own Copy button, all inside the same card. The top button (*Copy all*) copies every line. Ordinary code blocks are unchanged.
- **Back button, Esc key, ↑ to top (v1.59.0 – v1.59.2).** The phone Back button and the Esc key go back one step (editor → note → Shelf; also popups and panels) instead of closing the app / doing nothing; a round ↑ button appears when you scroll a long page.
- **Start page (v1.59.1).** Ctrl+K → "Start page…" picks what opens after unlocking: the Shelf (default), the last page you opened, one page you choose, or the Tags page.
- **Table of contents beside the note on wide screens (v1.57.0).** On a PC or a tablet held sideways
  (window at least 800px wide) the ☰ outline is no longer a dropdown: it sits as a column on the left of the
  note, open by default, and stays there while you read. Tap a row to jump; Collapse all / Expand all stay at
  the top of the column. The ☰ button now shows or hides the column, and Shelfmark remembers your choice. On a
  phone or a narrow window nothing changes: ☰ still opens the dropdown. Nothing is stored except that one
  show/hide setting.

- **Callouts in the outline (v1.56.2).** A callout card (`> [!note] Title`, any type word) appears in the ☰
  outline as a small italic row with a green bar, showing the card's title, listed under the heading above it.
  Tap it to jump there. Plain quotes (`> text`) are not listed (v1.56.0 listed them; v1.56.2 removed that).

- **Tap outside to close panels (v1.55.0).** The ⚙ / ☰ / 🔖 panels and the Index ▾ dropdown in the reader top
  bar now close when you tap anywhere outside them, or press Escape — not only by tapping the same button
  again. Tapping inside a panel keeps it open; tapping its own button still toggles it. Only one is open at a
  time, as before.

- **Index dropdown on every page (v1.54.0).** If your shelf has a note titled **Index**, every other
  item's top bar gets an **Index ▾** button. Tap it and the Index note's content drops down (the live
  ```` ```index ```` table or any links you wrote by hand); tap an item to jump straight to it, no trip back
  to the shelf. Works on notes, PDFs, pictures and recordings, and is hidden on the Index note itself and
  when no note is titled Index. Nothing is stored; it is rebuilt each time.

- **Reading look per page (v1.53.0).** In a note's ⚙ panel, *Apply to* chooses **All pages**
  (the old app-wide setting) or **This page only**. A page's own page color / font / text size is
  saved with that note and wins over the app-wide one while the note is open; only the options you
  set for the page are stored, the rest still follow the app. The ⚙ button is highlighted on a note
  that has its own look, and *Reset this page to the app-wide look* removes it. Notes only (PDFs,
  pictures and audio have no reading panel). The Ctrl+K Theme commands stay app-wide.

- **Auto-lock and Lock now (passcode mode).** The shelf locks itself after 10
  minutes without a tap/key/scroll, or after 5 minutes in the background
  (both adjustable, or Never, under Ctrl+K → *Passcode & lock*). Ctrl+K →
  *Lock now* locks at once. An unsaved note edit is kept as a draft. It waits
  while sound is playing or an export/import is running. Not used in
  no-passcode mode.
- **Edit tables in reading view.** Tap a cell, type, Enter to save; Tab moves
  on; a bar adds/deletes rows and columns. No need to open the source editor.
- **Foldable headings (H1–H6).** Tap the arrow at the right of any heading in
  reading view to fold the section under it; the outline has Collapse all /
  Expand all. Folds are remembered per note.
- **Draft autosave.** While you edit a note, the text is saved as a
  separate draft every 3 seconds (and instantly when you leave). Back out,
  switch away or lose the page by accident and the note opens with an
  "Unsaved draft" banner: Continue editing / Discard. Save and Cancel keep
  their meaning — only Save changes the note; Cancel asks before throwing
  changes away.
- **Find & replace in a note.** A 🔍 button in the note page's top bar
  (or Ctrl/Cmd+F) opens a find bar: matches are highlighted in reading
  view with a prev/next stepper and a `3/12` counter; a match-case toggle
  (Aa) is included. In the editor the same bar gains Replace and All —
  Replace All is one Undo step.
- **Deep search (note text).** A toggle button beside the search box
  (off by default, resets to off on every reopen) makes search also match
  inside markdown notes' own text, not just title/category. Debounced
  (300 ms) so typing doesn't decrypt the whole shelf once per letter.
- **Markdown formatting help.** A new **?** button in the note editor
  toolbar (and a "Markdown formatting help" entry in the command palette,
  reachable from anywhere) opens a guide covering every syntax the
  editor supports (docked beside/above the text while editing, so it stays
  visible as you type; a modal overlay elsewhere) — bold/italic/~~strikethrough~~/==highlight== (with the S / A toolbar buttons)/headings, lists and `- [ ]` checklists,
  `> [!note]`-style callouts (including foldable `[!note]-` / `[!note]+`), fenced code blocks, tables, images/dividers,
  external links, the three shelf-link pickers (🎵/🔗/📄), `[[Wiki links]]`,
  and `#tags` — each shown as the literal syntax next to its already-
  rendered result. Fully static and offline: no network fetch, and it
  doesn't reuse the note renderer itself (see the Changelog's v1.27.0 entry
  for why).
- **Note → PDF links.** The 📄 button in the note editor toolbar (next to
  🎵 Audio and 🔗 Note) links to a PDF already on your shelf the same way —
  inserts `[Title](shelf://<id>)`, and the note reader shows it as a small
  tappable jump widget (PDF-red accent, matching the app's type colors)
  instead of a plain link. This is the last of the three `shelf://` target
  types (audio, note, now PDF); see the Changelog's v1.26.0 entry.
- **Full-screen lock screen (optional).** On first run you set a passcode (no
  recovery — there's nothing to reset server-side, so write it down). On
  every later visit you must enter it before the shelf is shown. Or tap
  "Continue without a passcode" to skip the lock screen entirely (see
  "No-passcode mode" below).
- **No-passcode mode.** Shelfmark generates a random, non-extractable
  AES-256 key and keeps it in IndexedDB beside the data, so the app opens
  straight to the shelf. Data is still encrypted at rest, but anyone who can
  open this browser profile can read it — pick this only on a device you
  trust. Switch either way later from the command palette (Ctrl+K → "Set a
  passcode…" / "Remove passcode…"); every item is re-encrypted in one
  all-or-nothing write, so a failure leaves your current setup untouched.
- **IndexedDB encryption.** AES-256-GCM, with a key derived from your
  passcode via PBKDF2 (600,000 iterations for passcodes set from v1.51.8; earlier
  shelves keep the 250,000 they were made with; random per-device salt). The key
  lives only in memory for the current session — it's never written to
  disk. Item metadata (titles, categories, bookmarks, reading progress) and
  file content (PDFs/images/audio bytes, note text) are encrypted
  separately, so opening the shelf list doesn't require decrypting every
  file, only the small metadata blobs.
- **PWA / offline support.** Installable (Add to Home Screen / desktop
  install prompt), with a service worker that caches the app shell so it
  keeps working with no network connection after the first load.
- **App icon.** A dedicated icon set (192/512/maskable/apple-touch), built
  from the same PDF/Markdown/Image/Audio colors used inside the app — this
  is separate from (and replaces) the small browser-tab favicon used
  before.
- **Version badge.** Bottom-right corner, visible even on the lock screen
  before you type a passcode. See "Versioning" below.
- **#Tags, alongside categories.** Type `#word` anywhere in a note's text to
  tag it — a note can carry any number of tags, on top of its one category.
  The header's `#` button opens a Tags page: a cloud of every tag in use,
  tap one to see the notes that carry it.
- **Auto table of contents.** A note's `#`/`##`/`###` headings are picked up
  automatically — no separate step to build it — and shown as a jump-to
  outline (the &#9776; button next to the reader's bookmark button), same
  panel style as bookmarks, just generated instead of hand-picked.
- **Export a single item.** The &#8679; button in the reader (any item type)
  saves just that note/PDF/picture/recording as its own plain file — a
  `.md` for a note, the original bytes for everything else — no encryption,
  no wrapper JSON, so it opens straight up in any other app. Separate from
  the header's whole-shelf backup export below.
- **Tap a paragraph to edit it.** Reading a note and tapping (mouse click,
  or touch long-press for a "Edit this paragraph" menu) a paragraph jumps
  straight into the source editor with the caret already there, instead of
  only landing at the top via the pencil button.
- **Callouts.** A blockquote starting with `[!note]`, `[!warning]`, or
  `[!idea]` renders as a colored card (any other `[!type]` still gets a
  generic-accented card) instead of a plain quote — same palette as the
  PDF/Markdown/Image/Audio type colors used everywhere else.
- **Undo/Redo in the note editor.** Toolbar buttons (Bold, Heading, image
  insert, etc.) all bypass the browser's native undo history by setting the
  textarea's value directly, so this is a small undo/redo stack of the
  app's own — Ctrl+Z/Ctrl+Shift+Z or the ↩/↪ toolbar buttons, one step per
  toolbar action, typing grouped into one step per pause.
- **Command palette.** 🔍 in the header, or Ctrl+K/⌘K from anywhere, opens a
  fuzzy-searchable list of app-wide actions (new note, import/export,
  themes, sort/loop toggles, storage) plus a "jump to #tag" entry per tag —
  see the Changelog's v1.25.0 entry for the full list and why it replaced
  the old header icon strip.

## Files

```
index.html          — shell, lock screen markup, CSS
app.js               — all app logic, crypto, and the version badge label
service-worker.js    — offline cache (has its own version constant)
manifest.json        — Web App Manifest
icons/               — favicon.svg, icon-192.png, icon-512.png,
                        icon-maskable-512.png, apple-touch-icon.png
lib/                  — vendored pdf.js 6.4.299 (pdf.min.mjs, pdf.worker.min.mjs)
                        and lib/wasm/ (jbig2, openjpeg, qcms decoders as .wasm, plus
                        the plain-JavaScript *_nowasm_fallback.js versions), used by
                        the PDF reader; no CDN dependency
```

## Deploying (GitHub Pages)

1. Push this whole folder's contents to your repo (root, or a `/docs`
   folder — either works, just set GitHub Pages to serve that location).
2. Settings → Pages → deploy from the branch/folder you pushed to.
3. Open the published URL once online so the service worker installs and
   precaches the app shell — after that it works offline.

### Deploy checklist — **do this on every change, not just feature ones**

- [ ] Bump `APP_VERSION` **and** `APP_VERSION_DATE` at the top of `app.js`.
- [ ] Bump `CACHE_VERSION` at the top of `service-worker.js` to match.
      (These two are independent constants in independent files — nothing
      keeps them in sync automatically. Each file has a comment pointing at
      the other as a reminder.)
- [ ] If you added/renamed/removed any static file, update `PRECACHE_URLS`
      in `service-worker.js` to match.
- [ ] Updating pdf.js: replace `lib/pdf.min.mjs`, `lib/pdf.worker.min.mjs` **and** the whole
      `lib/wasm/` folder (all files, including the `*_nowasm_fallback.js` ones) from the same
      `pdfjs-dist` release (`build/` + `wasm/`). A mismatched or missing `wasm/` makes scanner
      PDFs open as blank pages. Deploy the whole `lib/` folder.
- [ ] Cloudflare: deploy `_headers` with the rest, in the ROOT next to `index.html` (it is in this zip again since v1.78.0). If the CSP in `index.html` changes, change it in `_headers` too.
      After deploying, check DevTools → Network → first request → response headers (CSP, X-Frame-Options, Referrer-Policy, nosniff, COOP/CORP, Permissions-Policy).
- [ ] Commit and push both files together, never just one.

**Why this matters:** the version badge only tells you what code shipped in
*this build* — not what the browser is actually running right now. If you
ever see a version number after deploying that doesn't match what you
expect, that's the signal to hard-refresh (Ctrl/Cmd+Shift+R) or clear the
site's Service Worker + Cache Storage in DevTools — not a sign the deploy
itself failed. A stale service worker serving an old cached shell is the
most common reason the two look out of sync.

## Security notes

- Nothing in a note can make the app contact a server. The app itself makes no external
  requests, and the page's Content-Security-Policy only allows images and audio from the
  app itself, `data:` and `blob:`. A remote `http(s)` image or audio link inside a note (one
  you wrote, or one from an imported backup or a synced notes folder) is shown as a plain link
  and is never loaded; tapping it opens the address in a new tab, which is then an ordinary
  visit to that site. Pictures pasted into a note (`data:`) still display.
- Treat an imported backup, and any folder you link for notes sync, as
  untrusted input, not just your own data — they're read from disk/file and
  parsed, so a corrupted or tampered file is handled defensively (bad items
  are skipped, not blindly trusted) rather than assumed safe.
- Auto-lock (v1.51.11) closes the gap of leaving an unlocked shelf open on a
  phone or shared computer: the key lives only in memory, and locking drops it
  and reloads the page, which also discards every decrypted thing held in
  memory (open note, PDF pages, audio, search results). It is a convenience
  guard, not a defence against someone already using the unlocked app, and it
  does not apply in no-passcode mode (the key is stored in the browser there).
- Linked notes folders (v1.78.0): the shelf copy of a note or PDF is encrypted, but the file in the folder is ordinary
  plain text/PDF on your disk and is read by any sync client that covers that folder. "Remove from the shelf" leaves the
  file there (it is put on an ignore list so it is not imported again); the prompt can delete the file too. Deleting a
  file in the folder keeps the item as an ordinary item unless the optional setting is on.
- Copy buttons leave text on the system clipboard; it is cleared ~30 s later when it is unchanged and the app is in the
  foreground (v1.78.0). Clipboard history tools can still hold a copy.
- Forgetting your passcode has no recovery path by design (there's no
  server holding a spare key). The lock screen's "Forgot passcode" option
  wipes the local IndexedDB database entirely so you can start over —
  it does not recover old data.
- Use Export (⇡ in the header) periodically if you want a backup outside
  the browser. Choose "Encrypted" (the default) and it's protected with its
  own passphrase, separate from your app-lock passcode — pick something you
  can remember independently, since it's the only way back into that file.
  "Plain JSON" is available but fully readable by anyone who opens it; only
  use it somewhere you already trust.

## Changelog

- **v1.56.0** (2026-09-30) — Plain quote blocks are listed in the ☰ outline next to the headings.
- **v1.56.1** (2026-09-30) — Callout type can now be any word, including Chinese (`> [!重装流程]`); before, only letters/digits/underscore worked and anything else showed as a plain italic quote with the `!`.
- **v1.56.2** (2026-09-30) — The ☰ outline now lists callout cards (by title) instead of plain quotes.
  - Each quote shows as an italic row with a green bar, under the heading it sits below; tap to jump. Only
    the first line is shown (80 characters at most). Callouts are not listed. Nothing is stored.
- **v1.57.0** (2026-09-30) — On wide screens the ☰ outline docks as a left column beside the note (open by default; ☰ shows/hides it, remembered). Phones keep the dropdown.
  - New pref `tocSideHidden` (default false). The dropdown's outside-click / Escape closing is unchanged and does not touch the docked column.
- **v1.57.1** (2026-09-30) — Outline callout rows are always flush-left (no longer nested under the heading above). A callout with no title now shows its type exactly as typed (`[!CosyVoice-300M-Instruct]` was shown as `Cosyvoice-300m-instruct`).
- **v1.58.0** (2026-09-30) — Wider reading column. The note page was fixed at 640px, leaving big empty margins on a PC. It now defaults to Wide (960px), and the ⚙ panel has a new **Page width** row: Narrow (640px, the old look) / Wide / Full. Works with "All pages / This page only" like the other options. Phones are unchanged (the screen is already narrower than the column).
  - New pref `width` (default `wide`); per-note `readerPrefs.width`. `--read-width` CSS variable drives `.mdbody`.
- **v1.58.1** (2026-09-30) — New command **Import from JSON — only new items** (Ctrl+K). It adds what is not on the shelf yet and leaves everything already there untouched, even when the backup's copy is newer. The ordinary **Import from JSON** still updates existing items as before.
  - "Already on the shelf" = same id, or same title + type + added date (the existing match rule). The summary says `skipped N items already on your shelf`. Works for plain JSON, encrypted JSON and the chunked `.shelfmark` file. No data-format change.
- **v1.58.2** (2026-09-30) — Fix: restoring a JSON backup on a phone skipped some audio files ("couldn't be read") even though the backup was fine and the same file restored on a PC. Large items (a lossless .flac is tens of MB) were turned back into files with `fetch(dataUri)`, which phones refuse for very big data URIs. The import now decodes the data URI itself, in slices. Also: the "skipped N items" message now names up to 3 of them.
  - `tests/test_import_big_audio.js` (a 3 MB item imports with `fetch` blocked; a damaged item is named in the summary). No data-format change.
- **v1.59.0** (2026-10-01) — Phone **Back** button now goes back one step instead of closing the app, and a floating **↑** button jumps to the top of a long page.
  - Back closes the top-most open layer: zoomed picture, command palette, popup/sheet, top-bar panel, find bar, note editor, the open note, tags page, select mode. With nothing open, Back from the Shelf leaves the app as usual. Closing a screen with its own button still works as before. Back never cancels a running export / import.
  - How: while anything is open there is exactly one extra history entry (`NAV` in `app.js`, a MutationObserver on the elements that show/hide those layers); it is added only after the first touch because Chrome skips history entries added before any interaction. After a reload (e.g. auto-lock) with a note open, one stale entry is stepped off at start.
  - The ↑ button (`#toTopBtn`) shows after scrolling ~400px, on the Shelf, in a note / PDF, and on the Tags page, and rides above the mini-player and the select bar.
  - `tests/test_back_button.js` (17 checks, plain node). No data-format change.
- **v1.59.1** (2026-10-01) — New **Start page** setting (Ctrl+K → "Start page…"): what opens after unlocking. Shelf (default, unchanged if never picked), Last page I opened, A page I choose (any note/file; picked from a list), or the Tags page.
  - New pref `startPage` (`{mode, id}`; removed again when Shelf is picked) and `lastOpenId` (only written while "Last page" is chosen). A page that was deleted falls back to the Shelf. Applied once per app start, after unlock.
- **v1.90.1** (2026-12-02) — **Save no longer jumps to the bottom when the caret is inside a code block.** Blank lines inside a ``` code block count as separate paragraphs in the editor, but the reading view draws the whole fence as one block, so a caret there had no matching block and Save fell back to the *last* block of the note (found from the owner's two screenshots: caret at the end of `▶ 出 25:1-9` inside a fence, Save, reading view at the bottom). `restoreReadingSpot` now lands on the nearest block at or before that paragraph (the code block itself), else the first one after it; the last block only when the note really got shorter. No data change. Test: `tests/test_save_spot_in_code.js`.
- **v1.90.0** (2026-12-01) — **Park a table anywhere in a note; Cut / Copy / Paste for handwriting text with the mouse.** (1) *Move handle*: in reading view each table has a small **⠴ Move** tab on its top edge (shows on hover; faintly always on touch screens). Drag it and the table can be parked anywhere in the reading column, for example next to another table. It snaps to the edges of other tables (side by side with a 14 px gap, top / left / right aligned); hold **Alt** to switch snapping off. By default the text below moves up to fill the space the table left; **Keep gap** / **Fill gap** switches that, and **Reset** puts the table back where it was. The place is kept in the note text as a tag in the table's first header cell, like the column tags: `Name {pos:320,-140}` = 320 px right and 140 px up from its normal place; `{pos:320,-140,k}` keeps the gap. The tag is hidden in reading view (other Markdown apps show it as text) and removed when you Reset or drop the table back home. Positions are pulled back into the reading column, so a layout parked on a wide screen cannot push a table off a phone; on a phone the Move tab also works by touch. Only tables that are blocks of their own are movable (a table written directly under a heading line without a blank line is not). (2) *Handwriting, Text tool, mouse*: a right-click used to erase ink whatever the tool; with the Text tool it now opens a small menu: on a text **Edit text / Copy / Cut / Delete**, anywhere **Paste here** (puts the copied text on the page at that spot, so text can be carried between pages). Inside an open text box the browser's own right-click menu (Cut / Copy / Paste / Select all) now works too, which the page used to block. The pen's side button and the Eraser tool still erase, and right-click still erases with the pen, marker, highlighter and eraser tools. No data-format change beyond the optional header tag. Test: `tests/test_table_move.js`.
- **v1.89.2** (2026-11-30) — **Superscript / subscript in notes and table cells.** The *x²* / *x₂* / *x* (Raise / Lower / Normal) buttons that v1.89.1 added for handwriting text now also sit in the note editor's tool row and in the table bar. Select characters, or leave the cursor right after a number, and tap: `32` → ³², `H2O` → H₂O, back with *x*. They are ordinary Unicode characters, so they copy, search and export like any text. No data-format change.
- **v1.89.1** (2026-11-29) — **Superscript / subscript for typed text.** With the Text tool, three buttons *Raise* (x²), *Lower* (x₂) and *Normal* turn the selected characters into real Unicode super- / subscripts (³², H₂O, ⁿ) and back; with nothing selected, the number (and its sign) just before the cursor is converted, so typing `98` then Raise gives ⁹⁸. Digits, + - = ( ) and the letters Unicode has raised / lowered forms for are covered. Because they are ordinary characters they copy, export and search like any other text. No data-format change.
- **v1.89.0** (2026-11-29) — **Place cards take a Google Maps link; photo stamps follow the photo.** (1) A place card now has a *Google Maps link* box: paste a share link (e.g. `https://maps.app.goo.gl/…`) and the card's button opens exactly that link (the Maps app or site, on that very place). A link pasted into any other box, or after the name, is lifted out automatically, so the name can stay clean; a card may be just a link. Only `https://` links are accepted; the button reads "Open in Google Maps" for Google links and "Open link" for others; Copy copies the address, or the link if there is no address. (2) The date / GPS **stamp is now the photo's caption** instead of a separate text, so it moves, resizes and rotates with the photo and is included in exports; at the page bottom it sits on a band inside the photo. The Image tool has a *Caption* button to edit or remove it (add your own caption to any photo). Notebooks: cards gain `u`, pictures gain `cap`; older stamps stay as the ordinary texts they were.
- **v1.88.5** (2026-11-29) — **A dead folder link is recognised at once and can be re-picked in one tap.** When the browser gives no answer at all about the main notes folder's access (a stale saved link: a drive that was unplugged or asleep, or a revoked permission), the sync no longer waits another 25 s for a permission prompt that can never appear: after 8 s it says the link has probably gone stale and asks "Pick the notes folder again now?"; OK opens the folder picker (items already on the shelf stay linked, they are matched by path). No data-format change.
- **v1.88.4** (2026-11-29) — **A stuck folder sync says where it is stuck, and can always be stopped.** After 5 s without progress the banner now names the step ("Still on: listing Ai APP/", "asking for access to …", "Reading notes/x.md") with the seconds elapsed, asking the browser for the folder's current access state gives up after 8 s, and tapping the banner stops the sync at any step, including inside a browser / disk call that never returns (before, only the file-reading part could be stopped). No data-format change.
- **v1.88.3** (2026-11-29) — **Folder sync on a very large notes folder.** A manual sync could look stuck for minutes on a notes folder with thousands of files or deep project folders. It now shows its progress in the banner ("Scanning … 120 folders, 842 notes / PDFs found", then "Reading 300/842", "Adding …") and **tapping the banner stops it** (what was already read is kept). The scan no longer goes into `node_modules`, `__pycache__`, `site-packages`, `venv`, `$RECYCLE.BIN` or `System Volume Information`, stops at 12 folder levels, and a new command **Folders to skip when syncing…** lets you list more folder names to leave out. No data-format change.
- **v1.88.2** (2026-11-29) — **Sync progress you can see.** A manual "Sync notes folder now" now shows a banner at the bottom ("Syncing notes folder…", then the folder's access state, "Reading …", and finally the result) and the result is shown there too whenever the browser swallows the dialog (Chrome can suppress repeated alert boxes, which made the sync look like it did nothing). A permission request nobody answers is given up after 25 s with a clear message instead of waiting for ever, a locked shelf says so, and an error thrown by the sync is reported. No data-format change.
- **v1.88.1** (2026-11-29) — **"Sync notes folder now" always answers.** Clicking it while a background sync was still running (or one that never came back) did nothing and showed nothing; a sync stuck for good also blocked every later one until the app was reloaded. Now a manual sync says "already running" (and a sync stuck for more than 90 s no longer blocks the next one), says so when no notes folder is linked, and the result box also lists the first files it added ("Added: folder/name.md, …"). No data-format change.
- **v1.88.0** (2026-11-28) — **Holiday-journal tools for handwriting pages.** (1) *Place* tool (pin): tap the page, type a name / address / note and a type (sight, food, stay, transport, other) to get a card with an **Open in Google Maps** button (builds a maps search link from the text, opens the Maps app or site) and a **Copy** address button; tap a card to edit, drag to move, and a finger tap on its buttons works with any tool. Only text is stored; nothing is loaded from the network, so the app's no-network rule is unchanged. (2) *Day* button: a label such as "Day 3 · 11/30" at the top of the current page. (3) *Template page* menu: Daily plan, Budget, Packing list, Trip overview (bilingual labels), added after the current page. (4) *Sticker* panel: 48 emoji (transport, food, hotel, weather, signs); stickers move like text and a tap does not open the keyboard. (5) *Stamp* (off by default; Off / Date / Date+GPS): a new photo gets a small text under it with the date and, if chosen, the coordinates read from the photo's own EXIF data before it is shrunk. GPS in a photo is private information, so it is off until you switch it on, and the stamp is an ordinary text you can edit or erase. Also: with the Text, Place or selected-Image tool a finger can now drag that object directly. Notebook JSON gains `c` (cards), `d` (label), `p` (template) per page and `e` on sticker texts; older notebooks open unchanged and older app versions ignore the new parts.
- **v1.87.0** (2026-11-28) — **Photos on a handwriting page.** Two new buttons: *Camera* (opens the camera and puts the shot on the page) and *Photo* (pick one or several from the gallery). Pictures sit under the ink, so you can write and draw straight on them, which suits a holiday journal. The *Image* tool (✥) selects a picture: drag to move, drag the blue corner dot to resize, *Turn* rotates 90°, *Fit* fills the page width, *Delete* (or the Delete key) removes it; all undoable. Photos are shrunk to 1800 px on the long side and stored as JPEG inside the notebook JSON (`imgs`, listed per page in `i`), so backups, export and encryption work as before; only pictures still on a page are written. They are included in PNG / PDF export and the shelf thumbnail. Imports accept only JPEG / PNG / WebP data. Older notebooks open unchanged; older app versions ignore the pictures.
- **v1.86.0** (2026-11-28) — **Type on a handwriting page.** New *Text* tool (the "T" button): tap the page (pen, mouse or a finger) and type with the on-screen or a real keyboard (Chinese and other IME input work); colour and size come from the same palette and slider as the pens. Tap a text again to edit it, drag it to move it, empty it to delete it; Escape or Ctrl+Enter (or a tap elsewhere) finishes. The eraser removes texts too, undo / redo, PNG / PDF export and the shelf thumbnail include them. Stored as a `t` list on each page of the notebook JSON; older notebooks open unchanged, and older app versions ignore the texts.
- **v1.85.1** (2026-11-28) — **No more dead scroll bar behind an open book.** With a note, PDF or handwriting notebook open, the shelf underneath still showed its own scroll bar at the window edge, and dragging it did nothing to the book. It is now hidden while a book (or the tags page) is open; the shelf keeps its scroll position for when you come back. No data-format change.
- **v1.85.0** (2026-11-28) — **Handwriting notebooks for the S Pen.** New item type *Handwriting* (Add sheet → "Handwriting (S Pen)" / "wide page", or the command palette). Pen, marker and highlighter with pressure-sensitive pen width, 9 ink colours plus any custom colour (with recent colours), a size slider per tool, stroke eraser, undo / redo, several pages with plain / grid / lined / dot paper, zoom, and export of a page as PNG or the whole notebook as PDF. The S Pen writes; a finger only scrolls (one finger) or pans and pinch-zooms (two), and touches are ignored while the pen is near the screen, so a resting palm leaves no marks. The pen's side button (or its eraser end) erases while held. "Finger writes" turns finger drawing on for devices without a pen. Ink is stored as vector strokes in the normal encrypted content blob (type `sketch`, JSON), so backups, import, export and the shelf thumbnail all work as for other items; it autosaves 1.5 s after the last stroke and whenever you leave or lock. The app may now rotate to landscape (`manifest.json` orientation `any`). Older versions cannot open handwriting items from a backup made by this one: they skip them as unreadable.
- **v1.84.4** (2026-11-20) — **Checklist: box lines up with the text, and un-ticking asks first.** The tick box sat higher than its text because a checkbox has its own 13 px font size, which the spacing was measured from; it now follows the text size and is centred on the first line. Tapping a ticked box now shows "Untick this item?" with the item's text (OK / Cancel), so an accidental tap can't silently undo a done item and leave you unsure which one it was. Ticking is still one tap. No data-format change.
- **v1.84.3** (2026-11-20) — **Checklist rows: normal spacing, and text size now works.** A checklist (`- [ ]`, the To-do template) was far too airy on a phone and ignored the text size setting. Cause: the app-wide form-label style (12 px, grey, 14 px margin above / 6 px below) also applied to each checklist row. Rows now use the page's own text size and colour with no extra margin, and the tick box scales with the text. CSS only, no data-format change. (Page width Narrow = 640 px only changes screens wider than that, so a phone looks the same by design.)
- **v1.84.2** (2026-11-20) — **Tighter bullets and numbering in reading view.** A bullet or numbered list had the browser's default 40 px left indent and a full blank line above and below it, so it looked far from the text around it. The indent is now about 1.35 em and the gaps are small; normal paragraphs, checklists and the Tab-indent of nested items are unchanged. CSS only, no data-format change.
- **v1.84.1** (2026-11-16) — **Slimmer editor toolbar on phones.** The note editor's 18 tool buttons used to wrap into four rows above Cancel / Save and took about a third of the screen while typing. On narrow screens (under 700 px) they now sit in ONE row you swipe sideways (a fade at the right edge shows there is more), the buttons are a little smaller, and the padding is tighter. Computers and wide tablets keep the wrapped grid. CSS only, no data-format change.

- **v1.84.0** (2026-11-13) — **Open a tab (or note) in a second window.** Tab menu (⋯) → *Open in new window*, the ⧉ button in the reader bar (computers only, ≥900 px wide), or Ctrl+K → *Open this in a new window*. It opens a popup on the right half of the screen with the same shelf on that note and tab (`#w=<id>.<tab>`, stripped from the address at once); each window asks for the passcode itself. Safe with two windows: every database read-modify-write now takes a Web Lock (`shelfmark-db`) so it is atomic across windows; Save merges tab by tab with what the other window saved meanwhile (`mergeThreeWay`: asks only if both windows changed the same tab or the tabs themselves; Cancel keeps your text open); a window that is only reading follows the other's saves at once, an editing window is told and merges at Save; a draft that another open window is still editing is not offered here and not cleared here (`draft.win` + presence pings over a `BroadcastChannel`); Copy / Cut tab works between windows (the copied tab travels over the channel, nothing stored); locking one window locks all. No data-format change (drafts gain a `win` field, ignored by older versions). New `tests/test_multi_window.js`.
- **v1.83.1** (2026-11-13) — **🔒 Lock now button everywhere.** A lock button sits in the shelf header (beside 💾 and 🔍) and in the reader's top bar, so it is one tap from any screen. It runs the same Lock now as before (asks Save all / Don't save / Cancel when notes have unsaved edits). Shown only when a passcode is set. New `refreshLockButtons()`; no data-format change.
- **v1.83.0** (2026-11-13) — **Edit anywhere, no “save first”.** (1) Tab changes — add, move/drag, delete, cut, paste — no longer need Save / Cancel: `withEditsKept()` parks every tab's unsaved text, lets the operation run, then puts each text back on its tab by identity (a moved or renumbered tab keeps its edits; a deleted or cut tab takes its edits with it; Cut puts the unsaved text on the clipboard). (2) Tapping text in another tab's reading view while editing moves the editor there (before, only the pencil did). (3) Leaving a note mid-edit for another note keeps the edit as an encrypted draft as before, and now the note reopens **straight in the editor** with that text while the app is still open (drafts from an earlier session still show the Continue / Discard banner). (4) The only questions are at leaving: **Lock now** (⌘K or the passcode panel) lists every note with unsaved edits and offers *Save all and lock* / *Don't save (discard) and lock* / *Cancel*; closing the tab or window raises the browser's own “leave?” question while any edit is unsaved. Auto-lock and a swiped-away phone app cannot ask: the drafts stay encrypted on the device and come back as the banner next time. No data-format change. New `tests/test_edit_everywhere.js`; four tab tests updated (adding / moving / pasting while editing used to be refused).
- **v1.82.1** (2026-11-13) — **White page color.** New *White* choice in ⚙ → Page color (and in the Ctrl+K Theme commands): pure white page, near-black text (about 18:1), neutral grey cards and hairlines. Between Light and Dark in the list; stored as `theme:'white'` (app-wide or per page). No data-format change.
- **v1.82.0** (2026-11-13) — **Easier to read + A− / A+ text size.** (1) The default light page color is lighter and the text darker (text/background contrast 11:1 → 15:1; secondary text 5.5:1 → 8.4:1); Sepia's secondary text was only 3.8:1 and is now 6.2:1; hairlines (table borders, dividers) are stronger in all three looks; table text is 0.96em (was 0.92em) and inline `code` badges get a thin border. Only CSS variables changed, so every theme/section still follows them. (2) The ⚙ reading panel has **A−** / **A+** buttons above S/M/L/XL: one pixel per tap (12–34 px), a live “17 px” readout, the panel stays open so you can tap repeatedly. New pref `px` (0 = use the S/M/L/XL preset); picking S/M/L/XL clears it. Works for “All pages” and “This page only” (`readerPrefs.px`, validated as an integer 12–34 or 0 on load/import). New action `stepReadSize` in `UI_ACTIONS`. No data-format change. New `tests/test_text_size_step.js`.
- **v1.81.0** (2026-11-04) — **Export one tab.** On a note with 2+ tabs the ⇧ button in the top bar now opens a small menu: *This tab only “name”* (saves just the open tab as `Title - Tab name date.md`, plain markdown with no tab marker, unsaved edits included) or *Whole note (N tabs)* (as before). A note with one tab exports straight away, unchanged. Also fixed: *Whole note* used mid-edit exported only the tab in the editor; it now rebuilds every tab from what is on screen. No data-format change. New `tests/test_export_tab.js`.
- **v1.80.0** (2026-11-02) — **Copy / cut / paste a tab between notes.** The ⋯ tab menu has three new items: *Copy tab*, *Cut tab…* (copy, then remove it from this note; only offered when the note has 2+ tabs; asks first) and *Paste tab “name”* (greyed out until something is copied). A paste puts a copy right after the open tab, keeps its name (made unique with “2”, “3”… if the note already has one), its colour and everything in it, including pictures and recordings, and opens it. One copy can be pasted into several notes. The clipboard is **in memory only**: not saved in the shelf, not put on the system clipboard, so a tab from a private note can't leak; it is gone when the shelf locks or the app is closed. Cut and Paste are refused while the editor is open or a draft is waiting (same rule as add / move / delete tab); Copy always works and takes the text on screen, unsaved edits included. Bookmarks and fold state stay with the source tab. No data-format change. `removeCurrentNoteTab()` is the old Delete-tab body, now shared with Cut. New `tests/test_note_tabs_clipboard.js` (21 checks).
- **v1.79.2** (2026-10-26) — **Bookshelf: Chinese titles easier to read.** A book whose title has Chinese / Japanese / Korean characters gets class `cjk`: a clean sans-serif CJK font (Microsoft YaHei / PingFang / Noto Sans), 15px instead of 12.5px, letter-spacing and a stronger shadow; English-only books unchanged. Display only. `tests/test_books_view.js` +1 check.
- **v1.79.1** (2026-10-26) — **Bookshelf: books in different colours.** v1.79.0 coloured each book by its type, so a shelf of notes was all green. Each book now gets one of 10 spine colours (`BOOK_COLORS`) chosen from a hash of its id (`bookLook`), stable between renders; the type is still shown in the book's tooltip. Display only; `--bc` in the Bookshelf CSS. `tests/test_books_view.js` now 21 checks. No data-format change.
- **v1.79.0** (2026-10-26) — **Bookshelf view.** New shelf view `prefs.shelfView = 'books'` (button *Bookshelf* in the shelf bar, Ctrl+K command `shelf-books`): categories drawn as wooden shelves, items as books standing on them. Book colour = type colour (`--t`, darkened by a per-item amount); height, width and shade come from `bookLook(id)` (a hash of the item id, so a book looks the same every render). CSS only apart from that: `.shelf[data-view="books"]` rules in `index.html`; Cards / Compact / Thumbnails untouched. Tap opens the item (a recording opens the full player, no inline play in this view); long-press 0.5 s (`bookGestures`) or right-click opens the rename / recategorize sheet; the ✎ / × buttons show on hover on a PC; delete otherwise via Select. Select mode works (tick drawn on the book). The shelf bar now shows on every non-empty shelf (before: only from 15 items, or with PDFs / pictures), with Collapse all / Recent still hidden on small shelves. New `tests/test_books_view.js` (19 checks); `tests/test_big_shelf.js` small-shelf check updated for the visible bar. No data-format change; one new allowed value for an existing pref, ignored (falls back to Cards) by older builds.
- **v1.78.1** (2026-10-20) — **Locking also clears the clipboard.** "Lock now" and the auto-lock now clear what the app's Copy button put on the clipboard, if it is still there (same rule as the 30 s clear: only when unchanged; if the browser will not let the page read the clipboard, for example when the app is in the background during an auto-lock, nothing is cleared). It runs beside the queued writes and is cut off after 1.5 s, so it never delays the lock. Off with the same Ctrl+K switch (**Clipboard: auto-clear after Copy**). `clipClearForLock` in `app.js`; 5 new checks in `tests/test_clipboard_clear.js`. No data-format change.
- **v1.78.0** (2026-10-20) — **Safer removal of linked items, clipboard auto-clear, hosting hardening.** (1) Removing an item that is linked to a notes-folder file now asks once: **Remove from the shelf only** / **Also delete the file from the folder** / Cancel (a bulk remove asks once for all linked items). The file is deleted first, then the shelf copy. A file that stays in the folder goes on a small **ignore list** (`prefs.extIgnored`, in the encrypted settings) so the next sync does not import it again; it is imported again only when the file is edited, or from Ctrl+K → **Bring back files I removed from the shelf**. Undo (6 s) restores the shelf copy; if the file was deleted too, the restored item is an ordinary, unlinked item. (2) New optional setting, Ctrl+K → **Folder sync: also remove items whose file I delete** (`prefs.extRemoveOnDelete`, **off by default**; turning it on asks once). Safeguards: nothing is removed when the folder listing is empty; the item that is open is only unlinked; a batch of more than 3 files and over half of that folder's linked items is removed only after you confirm in a manual sync (a background sync never removes such a batch); removal shows the usual Undo. (3) **Clipboard auto-clear:** about 30 s after a Copy button (code blocks, table cells), the clipboard is cleared, but only if it still holds that same text and the app is in the foreground; if the browser will not let the app read the clipboard, nothing is cleared. Ctrl+K → **Clipboard: auto-clear after Copy** turns it off (`prefs.clipClear`, default on). Clipboard-history tools (Windows Win+V, phone keyboards) are outside the page's reach. (4) `<meta name="referrer" content="no-referrer">` in `index.html`, so a clicked link in a note no longer tells the destination which site you came from. (5) **`_headers` is back in the package.** It was in the v1.64.2 zip (made when hosting moved to Cloudflare Pages) but was missing from every later zip. It is the same file, unchanged: CSP with `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, nosniff, COOP/CORP `same-origin`, `Permissions-Policy` (camera, microphone, geolocation… off), `X-Robots-Tag`, and `Cache-Control: no-cache` for `service-worker.js` and `manifest.json`. Deploy it in the ROOT of the Cloudflare folder, next to `index.html` (GitHub Pages ignores it, so `frame-ancestors` protects the Cloudflare address only). Its CSP must stay equal to the CSP in `index.html`; `tests/test_headers_meta.js` now checks that. (6) `tests/test_autolock.js` fixed (it predated note tabs: the fake edit now sets `editSession`). New tests: `test_ext_remove.js` (40), `test_clipboard_clear.js` (12; 17 with v1.78.1), `test_headers_meta.js` (14). No data-format change; two new optional pref keys, ignored by older builds.
- **v1.77.0** (2026-10-17) — **Thumbnail view and more than one linked folder.** (1) New **Thumbnails** button (shelf bar, also in the command palette): a grid of tiles; each shows the item's own cover, else a PDF's first page (or a shrunk picture). The small JPEG is made once, only for tiles that scroll into view, and kept in the item's encrypted metadata (`thumb`, `thumbAt`, `thumbFail`; never exported or imported; rebuilt when the file changes). A small shelf that holds PDFs or pictures now also shows the bar (view buttons only). (2) **Add another notes folder…** in the command palette links a further folder (the first stays the main one, as before); *Sync* syncs all of them, *Unlink* is offered per folder. Items of a further folder carry `extRoot` and are filed under "<folder name> / <subfolder>"; the same file name in two folders stays two items; a folder that is already linked, or inside / around a linked one, is refused. Saving a linked note or PDF writes into its own folder. No data-format change (new optional meta keys `extRoot`, `thumb*`; IndexedDB `shelfmark-ext` gains a `more` key).
- **v1.76.4** (2026-10-17) — **Signature: remember it on this device.** New tick-box "Remember this signature on this device" in the signature pad stores the PNG (base64) as `savedSig` in the encrypted prefs record (same shelf key as everything else); "Use the last one" becomes "Use my saved signature" and works after a restart; "Delete saved signature" removes it. Not part of exports / backups. Without the tick nothing is stored, as before. No data-format change (one new optional pref key).
- **v1.76.3** (2026-10-17) — **Protected copy: "Flatten pages" option.** Turns every page of the *copy* into one sharp picture (~250 dpi, JPEG 92%, page size kept) so a signature / stamp / highlight cannot be selected, lifted or moved. Text is no longer selectable and the file is bigger. Works with or without passwords; the shelf PDF is untouched. No data-format change.
- **v1.76.2** (2026-10-17) — **Protected copy: changing a password or tick-box after "Ready" now discards the old copy** and shows "Create protected copy" again (before, Save / share kept re-using the first copy, so new settings were ignored until the dialog was closed and reopened). No data-format change.
- **v1.76.1** (2026-10-17) — **Desktop save fix.** `downloadBlob` now skips the Web Share sheet on desktop PCs/Macs (Windows' share sheet has no "save to Downloads") and does a normal download; phones/tablets still get the share sheet. No data-format change.
- **v1.76.0** (2026-10-17) — **PDF: password-protected copy.** New 🔒 button in the PDF toolbar makes a *separate* protected file to send to someone; the PDF on the shelf is never changed, so it stays editable in Shelfmark. Everything is optional: an **open password** (the file will not open without it), and tick-boxes for what other people may do — **print**, **edit pages and content**, **copy text and images**, **add comments / fill forms** — plus an optional **owner password** (only needed to lift the limits later in Acrobat; if left empty a random one is made and thrown away). Includes any highlights, text, pictures and signatures not yet saved. The finished file is saved / shared with a second tap (so a phone's share sheet is allowed).
  - Standard PDF 2.0 security handler, **AES-256 (V5 / R6)**, written in plain JavaScript with WebCrypto (`pdfEncryptBytes` in `app.js`), so the strict CSP (no WebAssembly) is unchanged and no new library is needed. **Honest limits:** only the open password really locks the content; print / edit / copy limits are flags that Acrobat, Preview and browsers obey, but tools that ignore them can remove. It is not a digital signature (it does not prove who made the file or detect later changes). Text extraction for screen readers is always left allowed. Passwords cannot be recovered. Shelfmark itself cannot open a PDF that has an open password (it has no password prompt yet), so keep the original on the shelf.
  - `tests/e2e/test_pdf_protect.js` checks the result with three independent readers: **qpdf** (`--check`, `--show-encryption`), **poppler** (`pdftoppm -upw`) and **pdf.js** (same version as `lib/`, run in Node by `check_pdfjs_encrypted.mjs`; install `pdfjs-dist@6.4.299` to enable), including a file with object streams whose pages must render pixel-for-pixel the same after protecting. Also: a text box that is open while the page re-renders is now kept instead of lost, and a new text box is focused inside the tap itself (so a phone raises its keyboard).
- **v1.75.0** (2026-10-17) — **PDF: add text, insert image, signature.** Three new tools in the PDF toolbar. **Text**: tap the page and type (Enter = new line, Ctrl+Enter or tap elsewhere = done); tap text again to edit it, drag to move, drag the blue corner to resize, red × or Delete removes it; colour and size buttons change the selected text; *Quick* buttons place a date, ✓ or ✗ with one tap (for ticking forms). **Image**: pick a picture (PNG / JPEG, other formats are converted, very large ones are shrunk to 2400 px) and drag / resize it. **Sign**: draw a signature on a pad, place it, resize it; "Use the last one" re-uses it for the rest of the session. All of it is undoable and is only written on Save.
  - Written as real PDF annotations, so Acrobat and other readers can still open, move and delete them: Latin text → `FreeText` (Helvetica); text the standard font cannot draw (Chinese, ✓ …) → a `Stamp` holding a picture of the text, with the text kept in `/Contents`; pictures and signatures → `Stamp`. Works on rotated pages (kept upright). The Erase tool also removes saved text / pictures (never a page-sized stamp).
  - **This adds text on top of the page; it does not edit the page's original text** (use Acrobat for that). The signature is never stored anywhere — it lives in memory until the app is closed. No data-format change.
  - `tests/e2e/test_pdf_text_image.js` (real browser; also checks the saved file with `qpdf` and `pdftoppm` when installed). Also: the *Pages to use* box in the PDF source dialog now has `spellcheck="false"` (a test in `test_import_errors_spellcheck.js` was failing on it).
- **v1.74.0** (2026-10-17) — **PDFs in the linked notes folder.** The folder you link with *Change notes folder…* now brings in its `.pdf` files as well as `.md` notes: each PDF appears on the shelf (category = its subfolder), is refreshed from the file when you open it or when you come back to the app, and a renamed / moved file keeps its shelf item (matched by size + name or modified time; never by content). A file deleted on disk is unlinked and the item kept, like notes. **Save** on such a PDF asks every time: **Overwrite the original file**, **Save as a new file** (`name (edited).pdf`, then `(edited 2)`… next to it, original untouched; the new file is a linked shelf item and opens in the reader), or **Cancel**. **Undo save** puts the previous content back on the shelf *and* on disk; Undo after *Save as* deletes the new file and item and returns to the original with your unsaved edits restored. Overwrite checks first whether the file changed outside Shelfmark since you opened it. PDFs not from the folder behave as in 1.73.0.
  - New item fields `extSize` (PDF size, for rename matching). Chromium browsers only, as for notes. First sync reads every PDF in the folder once, so a large folder takes a moment; a PDF you had already added by hand is not matched to the file, so it appears twice until you delete one. Tests: `tests/e2e/` (OPFS stands in for the folder).
- **v1.73.0** (2026-10-17) — **Edit PDFs in place.** The PDF reader gets an Acrobat-style toolbar and a page editor. (1) **View**: page-number box (type a page + Enter), **Find** in the PDF (Ctrl+F, next/previous, match case; text PDFs only), **one page / two pages** side by side, zoom **%** dropdown (50-400%, Fit width, Fit page) with − / +. (2) **Highlight / Draw / Erase**: select text to highlight it (on scanned pages drag a box), draw freehand with finger / pen / mouse, colours and pen widths; Erase removes a highlight or drawing by tapping it. They are saved as real PDF annotations (Acrobat and others show them). (3) **Pages panel** (▦): thumbnails, select with click / Ctrl / Shift (or the *Select* button on touch), **Delete, Extract** (to a new PDF on the shelf)**, Replace, Insert** (from another PDF on the shelf or from the device, with a page range), **Insert blank page, Rotate left / right, Move earlier / later**, drag to **reorder** (touch: press and hold), and a right-click menu like Acrobat's. (4) **Undo / Redo** for everything (Ctrl+Z / Ctrl+Y), **Save** (Ctrl+S) overwrites this item's PDF, and the toast after saving has **Undo save** which puts the previous file back. Leaving with unsaved changes asks first.
  - New `lib/pdf-lib.min.js` (pdf-lib 1.17.1, MIT), loaded only when something is edited, precached by the service worker. Editing happens on a copy in memory; the stored copy is replaced (encrypted as always) only on Save. Page edits rebuild the file from the pages that remain, so a deleted page's content really is gone from the file; the cost is that bookmarks / outline and form fields are not carried over by such a rebuild. Password-protected PDFs can be read as before but not edited.
  - Undo history is in memory (up to 20 steps / ~300 MB) and ends when the PDF is closed. The auto-lock waits while a Save is running; unsaved edits do not survive an auto-lock.
  - Tests: `tests/e2e/` (real Chromium via Playwright; the jsdom suite can't render PDFs). No data-format change.
- **v1.72.0** (2026-10-15) — **Table tools on top of formulas.** (1) **Sort**: bar buttons *Sort ↑ / Sort ↓* sort the body rows by the open cell's column (numbers before text, blanks last, stable); rows containing a range formula (a total such as `=SUM(B2:B5)`) stay where they are; formulas move with their row (references to other rows shift like a copy-paste); refused with a message when the table has merged cells; Undo toast. (2) **Whole-column ranges** `B:B` (`=SUM(B:B)`): every row of the table; the formula's own cell (a total at the bottom) is left out instead of `#CIRC!`; ƒx menu has *SUM / AVERAGE / COUNT of this column*. (3) **Format** menu in the table bar, per column: number format (`0`, `0.00`, `#,##0.00`, `RM#,##0.00`, `S$…`, `$…`, `0%`, `0.0%`, `yyyy-mm-dd`, `dd mmm yyyy`, or custom), alignment (left / centre / right = the standard `:---` `:---:` `---:` separator row, so other Markdown apps honour it) and width. Number format and width are kept as small tags in the header cell, e.g. `Price {fmt:RM#,##0.00} {w:fit}` (tags are hidden in reading view; other apps show them as text); a format changes only how numbers look, the cell text stays as typed. (4) **Auto-fit**: width *Fit* (column shrinks to its longest text, no wrapping), fixed 80 / 120 / 160 / 240 px, *Auto*, plus *Fit all columns* / *Reset widths*. (5) **Select / copy / cut / paste / fill / clear inside a table**: *Select* in the bar (or Shift+click on a computer) starts a selection, tap or Shift+click another cell to stretch it; *Copy / Cut / Paste* (also Ctrl/⌘+C, X, V; Delete clears), *Fill ↓ / Fill →*, *Clear*. Copy keeps the real text (formulas too) and puts the values on the system clipboard as tab-separated text for Excel; Paste moves formula references like Excel (copy of `=B2*C2` one row down is `=B3*C3`, `$B$2` stays); Cut + Paste moves cells unchanged; one cell pasted onto a bigger selection fills it; text copied from Excel pastes at the selection too. Cut from one table and pasted into another acts as a copy. The old *Copy* button is now *Copy table*. No data-format change beyond the optional header tags. Test: `tests/test_table_tools.js`.
- **v1.71.0** (2026-10-15) — **Excel-style formulas in tables.** A table cell that starts with `=` is a formula (`=B2*C2`, `=SUM(B2:B5)`, `=IF(D2>100,"high","ok")`, `=VLOOKUP("pen",A2:C9,3,FALSE)`...). Reading view shows the result (numbers right-aligned, hover/long-press shows the formula, errors show Excel codes: `#DIV/0!` `#VALUE!` `#NAME?` `#REF!` `#N/A` `#NUM!` `#CIRC!` `#ERR!`); tapping the cell shows the formula again for editing. The note text keeps the formula as typed, so it is still plain Markdown. Addresses: letters = columns, numbers = rows, **header row = row 1** (first data cell of column A is `A2`). Operators `+ - * / ^ & = <> < > <= >= %`, ranges `A1:B5`, `$A$1`, `;` or `,` as separator, a missing final `)` is forgiven. About 90 functions: SUM AVERAGE MIN MAX COUNT COUNTA COUNTBLANK PRODUCT MEDIAN STDEV LARGE SMALL ROUND ROUNDUP ROUNDDOWN TRUNC INT ABS SIGN SQRT POWER MOD EXP LN LOG PI CEILING FLOOR SUMPRODUCT SUMIF COUNTIF AVERAGEIF SUMIFS COUNTIFS AVERAGEIFS IF IFS IFERROR AND OR NOT ISNUMBER ISTEXT ISBLANK ISERROR CONCAT CONCATENATE TEXTJOIN LEN UPPER LOWER PROPER TRIM LEFT RIGHT MID FIND SEARCH SUBSTITUTE REPT TEXT VALUE FIXED VLOOKUP XLOOKUP INDEX MATCH TODAY NOW DATE YEAR MONTH DAY DAYS. Numbers in cells may be written `1,200` / `RM 12.50` / `S$3` / `(45)` / `15%`; a date written `2026-10-15` can be subtracted from another to count days. **Table bar** gets: the open cell's address, **ƒx** (quick SUM/AVERAGE/MIN/MAX/COUNT of the cells above, SUM/AVERAGE of the cells to the left, and every function as a button), **A1** (labels every cell with its address; also switches on by itself while a formula is being typed) and **Copy** (the whole table, formulas as results, as tab-separated text for Excel / Sheets). **Paste from Excel / Sheets:** tab-separated text pasted into a cell fills the table from that cell on (adds rows / columns as needed; Undo toast). Nothing is ever run as code (own parser, no `eval`); circular references show `#CIRC!`. A cell like `=> next` or `== x` stays plain text (a formula must start with `=` followed by a letter, digit, quote, `(`, `+`, `-`, `$` or `.`). Not included: other-sheet references. No data-format change. Test: `tests/test_table_formula.js`. Code: `@@TABLE-FORMULA-START` … `-END` in app.js; `tfShieldTables` (set formula cells aside before the bold/italic pass) + `tableToHtml` (results).
- **v1.70.2** (2026-10-13) — **Edit several tabs at the same time.** Until now only one tab could be in edit mode: the pencil on another tab moved the editor there and the first tab went back to reading. Now every tab you put into edit mode (pencil, or tapping its text) stays in edit mode: clicking such a tab shows its editor with its text, clicking a tab that is not being edited shows it in reading view. A ✎ before a tab's name marks tabs in edit mode, the dot still marks unsaved changes. **Save** writes every changed tab and ends edit mode for all; **Cancel** drops everything (asks once if anything changed). A tab in edit mode with no changes is not kept in the draft, so after closing and reopening only changed tabs come back. No data-format change. Test: `tests/test_note_tabs_edit_switch.js`.
- **v1.70.1** (2026-10-13) — **Other tabs open in reading view while you edit.** v1.70.0 showed the *editor* for whichever tab you clicked. Now the editor belongs to the one tab you are editing; clicking any other tab shows it in reading view (so you can read and copy from it), and clicking the editing tab brings the editor back with your text and undo history untouched. The pencil on a tab you are reading moves the editor there (the other tab keeps its unsaved text and its dot); a tap on text in a tab you are only reading no longer starts an edit. Save / Cancel / draft behaviour as in v1.70.0. No data-format change. Test: `tests/test_note_tabs_edit_switch.js` rewritten for this.
- **v1.70.0** (2026-10-13) — **Switch tabs while editing, no "save first" prompt.** In a note with several tabs, tapping another tab while the editor is open used to be refused ("Save or cancel your edit first"). Now it just switches: the tab you leave keeps its unsaved text, the tab you open shows its own unsaved text if it has any (else its saved text), and you stay in the editor. A small dot on a tab's name marks unsaved changes (also shown in reading view for the tabs a waiting draft covers). **Save** writes every changed tab in one write (all or nothing); **Cancel** asks once (naming the number of tabs) and drops all of them. The automatic draft now covers every changed tab, so closing the note mid-edit still keeps everything; the banner on reopening names the tabs, and **Continue editing** opens the tab the draft was made in. In reading view, tabs can be browsed while a draft is waiting (it used to be refused). Adding, moving, renaming, recolouring and deleting tabs are still refused while there are unsaved edits (they would shift tab positions the drafts rely on). Per-tab Undo history starts fresh each time you switch. Draft format: one optional field `edits` added inside the encrypted draft blob (older drafts load as before); nothing else in the data format changes. Test: `tests/test_note_tabs_edit_switch.js`; `tests/test_note_tabs.js` updated (switching while editing is now allowed).
- **v1.69.0** (2026-10-09) — **Divider lines can have a colour.** A divider is still `---` on its own line; now `---{red}` (red, orange, green, blue, purple, pink, gray — the same names as `{red:text}`) or `---{d6453d}` (any colour, six hex digits, no `#`) draws it 2 px thick in that colour. The editor's **A / a** style menu has a new **Line** row: colour swatches, a colour wheel and **Plain**. With the cursor on a `---` (or `___`) line it recolours that line; anywhere else it inserts a new coloured divider after the cursor (selected text is kept). A name that is not a colour (`---{oops}`) is not treated as a divider, so the line stays visible instead of vanishing. Plain `---` and the toolbar ― button are unchanged. Note: `***` has always been drawn as emphasis, not as a line (unchanged). App guide updated. Test: `tests/test_line_color.js`.
- **v1.68.1** (2026-10-09) — Fixes from the full review of v1.68.0 (no feature change, no data-format change). (1) **Import errors name their real cause.** Any internal error while importing (storage or database error) used to be shown as "Couldn't read that file — make sure it's a Shelfmark export", even for a good file, and said nothing about the items already imported. Now it says "Stopped partway through because of an error (…). So far: added N …", and the console has the details. A file that really can't be parsed still gets the old message. (2) **`spellcheck="false"` on every text and search input** (title, category, search, find / replace, shelf name, help search, Move to category), so a browser's cloud spellcheck is not sent what is typed here (review item S6; the note editor already had it). (3) **Tests:** `test_import_big_audio.js` (jsdom's Blob has no `arrayBuffer()`; the test now uses Node's) and `test_panel_outside_click.js` (expected the old inline-handler behaviour) were fixed, so **`npm test` now runs the whole list and exits 0** (before, it stopped at the first failing file and never reached the later tests). New test: `tests/test_import_errors_spellcheck.js`.
- **v1.68.0** (2026-10-09) — **A shelf with 100+ items is easier to browse** (all display-only; no data-format change). (1) **Compact view:** a **Compact view / Cards view** button above the shelf (also *Shelf view* in Ctrl+K) switches between the usual cards and one slim line per item (title and type on one row, smaller buttons, audio progress bar only while playing). (2) **Folded start:** the first time the shelf reaches 40 items and nothing has been folded yet, every category is folded once (each header already shows its item count); after that the person's own folds rule, and it never repeats. Someone who had already folded some categories keeps them; a shelf with one category is never folded. **Collapse all / Expand all** button (also in Ctrl+K). (3) **Recent strip:** the last items opened (up to 8) as tappable chips above the shelf. (4) **Search now always shows its matches open** — before, a match inside a folded category was hidden; the saved folds come back when the search is cleared. The row of buttons appears from 15 items. New prefs (encrypted, with the other settings): `shelfView`, `recentIds`, `bigShelfFolded`. Test: `tests/test_big_shelf.js`.
- **v1.67.0** (2026-10-05) — (1) **Saving a note edit no longer jumps to the top.** The reading view is hidden while the editor is open, which used to throw its scroll position away. Now **Save** returns to the paragraph you were working on (the caret if it is on screen in the editor, otherwise the middle of the text the editor was showing); **Save with no change** and **Cancel** return to exactly where the reading view was. (2) **💾 Save backup button in the top bar** (also "Save backup now" in the command palette). On a shelf **with a passcode** it is one tap: the file picker / share sheet opens at once and the backup is sealed with the shelf passcode — no passphrase to type or confirm. It is a normal `.shelfmark` v2 file whose key settings are the shelf's own (same salt and iteration count in the header), so Import opens it unchanged by asking for the shelf passcode. If the passcode is changed later, older backups still need the passcode that was current when they were made. On a shelf **without a passcode** there is nothing to encrypt with, so the Export dialog opens on Plain JSON with a red warning (switch to Encrypted for a passphrase). The normal Export dialog is unchanged. Test: `tests/test_quick_backup.js`.
- **v1.66.0** (2026-10-05) — Tables in reading view: (1) **frozen header row** — the top row of a table stays visible while you scroll a long table (the table scrolls inside its own box, capped at about 72% of the screen height; short tables look exactly as before, wide ones still scroll sideways). (2) **Undo for Delete row / Delete col / Merge / Unmerge** — a toast with an Undo button shows for 10 seconds after the change. Undo restores the table exactly as it was, but only if the table has not been edited since (otherwise it refuses and says so); the slot is dropped when the note is closed or another tab is opened. `+ Row` / `+ Col` are not covered (just delete the new row/column). Test: `tests/test_table_undo.js`.
- **v1.65.3** (2026-10-05) — Fix: scanner PDFs were **still blank** after v1.65.2 on the live site (an ordinary PDF was fine). Cause: the host sends the CSP as a real HTTP header (`_headers`, `script-src 'self'`), and that header also applies to pdf.js's worker, so the worker was not allowed to compile the `.wasm` decoder (`'wasm-unsafe-eval'` was only added to the page's `<meta>` CSP in v1.65.2, which does not reach the worker). pdf.js then tries a plain-JavaScript copy of the decoder next to the `.wasm`; that file was not shipped. Now `lib/wasm/jbig2_nowasm_fallback.js` and `openjpeg_nowasm_fallback.js` are included and precached, so decoding works under the strict CSP **without changing `_headers`**.
  - The v1.65.2 CSP change is **reverted**: `script-src` is `'self'` only again (no `wasm-unsafe-eval`), matching `_headers`. Optional: adding `'wasm-unsafe-eval'` to `script-src` in BOTH `index.html` and `_headers` lets pdf.js use the faster `.wasm` decoders instead of the JavaScript ones; scanner PDFs work either way.
  - Reproduced and checked in headless Chromium 153 with the CSP sent as an HTTP header: strict CSP + `.wasm` only → 5 blank pages (`JBig2 failed to initialize`); strict CSP + the fallback files → all 5 pages show their text.
  - Tests: `tests/test_pdf_wasm.js` (now 18 checks) also requires the fallback files and their precache; `tests/test_dispatcher.js` CSP check is back to `'self'` only. No data-format change.
- **v1.65.2** (2026-10-04) — Vendored pdf.js updated **6.2.108 → 6.4.299** (latest `pdfjs-dist`), and PDFs saved by a flat-bed scanner no longer open as blank pages.
  - Update: `lib/pdf.min.mjs` + `lib/pdf.worker.min.mjs` replaced with the official 6.4.299 `build/` files (same names, same API; the reader's `getPage` / `getViewport` / `render` calls did not change).
  - Blank scans: since pdf.js 5 the decoders for 1-bit scanner pages (CCITT / JBIG2), JPEG2000 and ICC colour are WebAssembly files that must be given to `getDocument()` as `wasmUrl`; the app never did, so such a page drew nothing. New folder `lib/wasm/` (`jbig2.wasm`, `openjpeg.wasm`, `qcms_bg.wasm` + licence files, from the same 6.4.299 package); `app.js` passes `wasmUrl`; the three `.wasm` files are in the service worker's `PRECACHE_URLS` so they work offline.
  - CSP `script-src` was changed to `'self' 'wasm-unsafe-eval'` in the page's `<meta>` tag — **reverted in v1.65.3** (it never reached the worker, so it did not fix the blank scans).
  - Tests: new `tests/test_pdf_wasm.js` (12 checks); the CSP check in `tests/test_dispatcher.js` now allows exactly that one extra keyword. No data-format change.
- **v1.65.1** (2026-10-03) — Fix: tapping a toolbar button in the note editor (Bold, Strike, Highlight, the new Aa menu, Heading, divider, date, links, table, Undo / Redo) threw the editor to the **bottom** of the note, so you had to scroll back up to find the change. Cause: each of them sets the text again (the caret goes to the end) and then focuses the box, and the browser scrolls the caret into view on focus. Now the editor box keeps its scroll position when its text is set and its `focus()` never scrolls (`guardEditorScroll`, once for every button). Typing, Enter and arrow keys are unchanged. Reproduced and checked in Chromium (before: scroll 2412 → 4137; after: stays 2412). Test: tests/test_editor_scroll_guard.js (7 checks).
- **v1.65.0** (2026-10-03) — (1) A **second row under a bullet with no dot**: put a line indented by two spaces under a `- ` item (or press **Shift+Enter** at the end of the item in the editor) and reading view shows it under that item, same item, no dot or number. Before, every such line got a dot of its own. Works for checklist items and numbered items too. (2) A new **Aa** toolbar button (next to the highlight **A**) opens a small menu for the selected text: text colour, highlight colour, **small text**, and *Remove style*; the round colour wheels pick any colour. The note stores plain text: `{small:text}`, `{red:text}`, `{bg-yellow:text}`, `{ff8800:text}` (six hex digits, no `#`). They nest (`{red:{small:text}}`), stay on one line, are ignored inside code, and tapping the same style again removes it. The Markdown help has a new card. Test: tests/test_text_style.js (31 checks). Note: tests/test_panel_outside_click.js already failed 6 checks in v1.64.4 (not caused by this change).
- **v1.64.4** (2026-10-02) — Fix for hosting on Cloudflare Pages: it redirects `/index.html` to `/`, and a redirected response stored by the service worker makes Chrome fail the page load (`net::ERR_FAILED`), so the installed app would not reopen. The manifest already starts at `./` and `index.html` is not precached on its own (v1.64.3); now the service worker also rebuilds any redirected response as a plain one before storing it (`plainResponse` in service-worker.js). The icon set is included in the pack again: `icons/icon-192.png`, `icon-512.png`, `icon-maskable-512.png`, `apple-touch-icon.png` (drawn from `favicon.svg`; the service worker precaches them and one missing file fails the install). After deploying, close and reopen the installed app once. Test: tests/test_service_worker.js (7 checks).
- **v1.64.3** (2026-10-02) — Security hardening for imports (found in a security review of v1.64.2). A backup whose item has a title or category that is not text (a number, an object, empty) used to be stored as it was, and then stopped the whole shelf from drawing (`escapeHtml` threw). Now: on import, a title that is not text becomes `Untitled` and a category `Uncategorized`; titles are cut at 500 characters and categories at 200 (never in the middle of an emoji); bookmarks must be a list and unusable entries are dropped (note bookmarks `{idx, snippet, createdAt, tab?}` and the older PDF form `{page}` are kept); progress keeps only keys holding real numbers (`{time}`, `{page}`, `{scroll}`), else none; non-number dates and a non-text mime are replaced or dropped. `escapeHtml` no longer throws on non-text, and an item already stored with a non-text title or category (from an older version) is shown with the same defaults. Ordinary items (notes, PDF, pictures, recordings) are not changed: the file data is not touched. Test: tests/test_import_hostile_fields.js.
- **v1.64.2** (2026-10-02) — Fix: in the live category index (the Index note and the "Index ▾" dropdown) one long category name used to widen the first column until the Items column was pushed out of sight, leaving only the category names. Category names now wrap (column at least 12em), long item titles can break too. This was an old CSS weakness (`white-space:nowrap` on the category cell), not caused by the tabs. Test: tests/test_index_layout.js.
- **v1.64.1** (2026-10-02) — Fix for the note sub-tabs: bookmarks and heading-fold state are now kept per tab (before, a bookmark made on one tab was also drawn on the same paragraph number of another tab, and visiting a tab forgot the folds of the others). Bookmarks remember their tab by name, the 🔖 list shows the tab name for bookmarks on other tabs, and tapping one switches to that tab. Renaming a tab moves its bookmarks and folds with it, deleting a tab removes them, tab names are unique inside a note, and the Index dropdown no longer shows the hidden tab marker lines of an index note that has tabs. Test: tests/test_note_tabs_state.js.
- **v1.64.0** (2026-10-01) — A line starting with `# ` inside a ```` ```lines ```` block is a small caption for the line below it: one row, caption above in small text, not copied by the row's Copy or by Copy all. Test: tests/test_code_lines_labels.js.
- **v1.63.0** (2026-10-01) — Note tabs: hold-and-drag to reorder (mouse and touch), a ⋯ menu on the active tab (rename, move left/right, colour, delete) and 9 tab colours stored in the marker as `~c:name`. Test: tests/test_note_tabs_color_drag.js.
- **v1.62.0** (2026-10-01) — Sub-tabs inside one note, like Notepad: + to add, tap to switch, tap the active tab to rename, delete with confirmation. Tabs live in the same note text behind hidden marker lines `<!-- shelfmark-tab: Name -->`; a note with one tab is still plain text. Test: tests/test_note_tabs.js.
- **v1.61.2** (2026-10-01) — Fix: a line that looks empty but holds a space, tab, full-width or non-breaking space (typical of text pasted from a web chat) no longer glues the paragraph above to the steps below it. Each side is drawn on its own inside the same block, so paragraph numbers, bookmarks and tap-to-edit are unchanged. Tests added to tests/test_numbered_blocks.js.
- **v1.61.1** (2026-10-01) — Fix: numbered steps pasted from a chat read wrongly in reading view (every line became its own numbered item, `- ` sub-lines showed a dash inside a number, and "3." restarted at 1). Now the typed number is kept, `- ` lines are bullets, and other lines wrap into the item above. Test: tests/test_numbered_blocks.js.
- **v1.61.0** (2026-10-01) — Section cards: new Sections (Plain / Cards) and Card starts at (Auto / H1 / H2 / H3) rows in the ⚙ panel. `npm test` now also runs test_code_lines.js and test_section_cards.js.
- **v1.60.0** (2026-10-01) — New ```` ```lines ```` code block: one card, one Copy button per line, plus Copy all. Other code blocks unchanged. Test: tests/test_code_lines.js.
- **v1.59.2** (2026-10-01) — The **Esc** key goes back one step, same ladder as the phone Back button: leaves the note editor, then closes the open note, a popup, a panel, the find bar, and so on. One Esc, one layer; nothing open = nothing happens.
  - Leaving the editor with Esc asks "Discard your unsaved changes?" only when there are some (same as the Cancel button). Esc is left alone inside a table cell being edited, while the `[[` note suggestions are open, on an open drop-down, and during IME input.
  - Changes the old "Esc, then Tab moves focus to the toolbar" habit: with unsaved changes, answer No to the question and Tab is still free. Help text updated.
  - `tests/test_esc_key.js` (13 checks, plain node).

- **v1.55.2** (2026-09-30) — A code block with blank lines inside it is now one block, with one Copy button for all of it.
  - Before: the reader split the note at every blank line after the code was already turned into HTML, so a
    block with a blank line in it was cut in two. Copy only covered the part above the first blank line, and
    the rest showed as loose paragraphs. Now blank lines inside a block are protected while the note is split,
    and block numbers still match the raw text, so bookmarks, paragraph edit and task checkboxes stay aligned.
  - Also (v1.55.1): a fence can be 4+ backticks and closes on its own line, so code that itself contains three
    backticks can be wrapped in four.
  - No data-format change. Tests: `tests/test_fences.js` (35 checks).
- **v1.55.0** (2026-09-30) — Top-bar panels close on an outside tap or Escape.
  - Before: ⚙ settings, ☰ outline, 🔖 bookmarks and the Index ▾ dropdown closed only by tapping their own
    button again. Now one capture-phase `click` listener closes whichever is open when the tap lands outside
    every panel and every panel button (`closeTopBarPanels`), and Escape does the same unless the Ctrl+K palette
    is open. It never calls `preventDefault`, so the tapped control still works (the tap both closes the panel
    and does its normal job).
  - No data-format change; nothing stored. Tests: `tests/test_panel_outside_click.js`.

- **v1.54.0** (2026-09-29) — "Index ▾" button in the reader top bar.
  - Looks for a markdown note titled `Index` (case-insensitive, first match). If found, and you are not
    already on it, the button shows on every item type; tapping it renders that note in a dropdown and
    tapping a link opens the item (which closes the dropdown). Opens/closes with the other top-bar panels
    (⚙, ☰, 🔖): only one is open at a time.
  - The dropdown copy has its bookmark/outline hooks (`.mdblock`, `data-idx`) removed so the reader's
    own bookmark, outline and find code can never match it.
  - No data-format change; nothing stored. Tests: `tests/test_index_dropdown.js`.

- **v1.53.0** (2026-09-29) — Page color, font and text size can be set for one note.
  - The ⚙ panel gained an *Apply to* switch: **All pages** (unchanged behaviour) or **This page only**.
    A page's setting is stored in that note's metadata (`readerPrefs`, only the keys you changed) and is
    applied on top of the app-wide setting when the note opens; closing the note puts the app-wide look
    back. Opening a note that has its own look starts the panel on *This page only*.
  - Kept with the note through rename, move, edit, and export / import (plain and encrypted backups);
    values are checked on read (`readPrefsClean`), so a hand-edited or old backup can only ever set a known
    theme, font or size. Backups without the field import as before.
  - Not changed: the Ctrl+K *Theme:* commands and the app-wide values themselves. **One-way, mildly:** an
    older build ignores `readerPrefs` (harmless) and drops it the next time it re-saves that note's metadata
    from an import.
  - Tests: `tests/test_page_reading_prefs.js` (30 checks; fails on v1.52.5). `tests/test_dispatcher.js` now
    clicks the panel's `setReadPref` buttons instead of `setPref`.
  - **By hand:** open a note, ⚙ → *This page only* → pick Sepia + XL, close and reopen it (still Sepia + XL),
    open another note (unchanged), then *Reset this page…*; try it on a phone in the installed PWA.

- **v1.52.5** (2026-09-29) — Smaller fixes from the v1.52.1 review.
  - **Service worker: no stale precache.** The offline cache was filled with `cache.addAll()`, which goes
    through the browser's HTTP cache. On a host that caches files for a few minutes (GitHub Pages sends about
    10), a deploy soon after a previous visit could store the *old* `app.js` under the *new* cache name.
    Each file is now fetched with `cache: 'reload'`. Still all-or-nothing (any failed file fails the
    install). A dead `.catch(()=>cached)` in the fetch handler was removed.
  - **Passcode change:** holds off auto-lock while it runs, and reads the old records one at a time instead of
    loading the whole shelf first. Measured in Node with fake-indexeddb on a 200 MB shelf (directional
    only): the read phase peaked at about 2.1x the shelf before and about 1.3x now. The overall peak did
    not change in that test, because the single all-or-nothing write at the end sets it there. Not measured
    in a real browser. A big shelf may still run out of memory on a phone when changing the passcode; the
    failure is safe (nothing is written, the old passcode keeps working). Making the write lighter would need
    a staged rewrite and is not done.
  - **Auto-lock and audio:** documented, not changed. While sound is playing the shelf stays open, so a
    recording set to repeat keeps it open until you stop it (the panel text now says so). If a lock was due
    but held back and you come back to the app, the timers restart; only the timer retries a held-back lock.
  - Tests: `tests/test_service_worker.js` (5 checks), `tests/test_rekey_hold.js` (6 checks; 4 fail on v1.52.3).
  - **Still worth doing by hand:** deploy twice within ten minutes and check the installed app picks up the new
    build; change the passcode on a shelf with a few hundred MB on a phone.
- **v1.52.4** (2026-09-29) — Remote images / audio in notes: removed the "load" switch.
  - **Why.** The switch could never work: the Content-Security-Policy (`img-src` / `media-src` allow only
    the app itself, `data:` and `blob:`) blocks a remote image or audio file no matter what the app asks
    for, so "tap to load" produced a broken picture, and the README said otherwise. The tap handler also
    rebuilt an `<audio>` element from the link with `innerHTML`; a crafted link could add extra attributes
    to it (an `onplay=` was added in a test). The policy stopped it from running, but it was the same kind
    of gap steps 1 and 2 closed.
  - **What changed.** A remote `![](https://...)` or https audio link is now shown as a plain link (opens in
    a new tab when tapped, `noopener`); nothing is ever loaded from a note. The command-palette entry,
    the setting and the tap handler are gone. Old saved settings that still contain the key are harmless.
  - **Behaviour change to know about:** remote images can no longer be shown inside a note. If you want one,
    save the picture and paste it in (it is then a `data:` image on your shelf).
  - Tests: `tests/test_remote_media.js` (16 checks; 10 fail on v1.52.3), `tests/test_links.js` updated.
- **v1.52.3** (2026-09-29) — Fix: the shelf listing no longer loads every file's content into memory.
  - **The problem.** Listing items (home screen, palette, search, `[[links]]`, tags, and about 15 more
    places) went through `store.getAll()`, which returns whole records, PDF / recording / picture
    ciphertext included, only for the app to decrypt the small metadata part. Opening the edit
    dialog for one item did the same for the whole shelf. In a Node + fake-indexeddb measurement with
    a 200 MB shelf, that added about 160 MB of memory per listing versus about 40 MB for the fix
    (directional only; not measured in a browser).
  - **The fix.** `getAll()` now walks a cursor and keeps only the four fields it decrypts (`getAllMetaRaw`),
    and the edit dialog reads one record (`getMeta`). Results are identical to before, including for
    old-format records. No data or format change; nothing to migrate and no rollback issue.
  - Tests: `tests/test_list_meta.js` (8 checks).
  - **Still worth doing by hand:** a shelf with a few hundred MB of PDFs on a phone: open the app,
    change category, open the palette, edit an item, and check that nothing stalls.
- **v1.52.2** (2026-09-29) — Fix: erasing (or upgrading) with two Shelfmark windows open.
  - **The problem.** The main database never reacted to `versionchange`, unlike the folder-link one. With
    the app open in a browser tab and as an installed app, "erase shelf" in one window was blocked by the
    other, yet was treated as finished: the page reloaded with the data still there and then waited on the
    pending delete. A future schema upgrade would have been blocked the same way.
  - **The fix.** Every window now closes its connection when another one erases or upgrades and shows a
    banner asking to reload. Erase waits up to 5 seconds for the delete; if another window still blocks
    it, it says so and does not reload (the delete finishes on its own once that window closes).
  - Tests: `tests/test_db_versionchange.js` (10 checks; on v1.52.1 it does not finish, and the new
    watchdog ends the run).
  - **Still worth doing by hand:** installed app plus a browser tab on the same shelf: erase in one and
    check the other shows the banner and the shelf is empty after reload.
- **v1.52.1** (2026-09-29) — Fix: a save that failed at the very end (typically "storage
  full") could be reported as saved and then quietly dropped.
  - **The bug (since the first version, found while testing v1.52.0).** IndexedDB reports a
    `put()` as successful first and commits it afterwards; a quota failure only shows up at the
    commit. The save helpers resolved on the first signal, so the app believed the write had
    happened. Measured in real Chromium with a capped quota, on v1.51.14: 15 PDFs of 20 MB were
    added, every add said OK, and only 10 were on the shelf. An import said "added 15 new items"
    for a shelf that held 10 of them. The "storage is full" messages that already exist in about
    eight places (add, edit, bookmark, table edit, import) could never appear for this case.
  - **The fix.** The four write helpers (items, delete, passcode record, preferences) now finish
    only when the transaction commits, and fail with the browser's own error otherwise, so every
    existing "storage is full" message now works and an import stops at the first item that does
    not fit and counts only what was really stored. Same fix as the passcode change and folder
    link writes already had. Same real-Chromium repro on v1.52.1: the items that do not fit fail
    with `QuotaExceededError`, and stored count equals the count that said OK (12 and 12).
  - **Cost.** Each write waits for its commit; a 300 MB import went from about 10 s to about 12.5 s.
  - **Known, left alone.** (1) Items already lost to this bug in the past are not recoverable
    from here. If a shelf ever filled up, compare it with your latest backup. (2) After a "storage
    is full" stop, a v2 import still reads the rest of the file (nothing more is stored), so it
    can take a moment before it reports. (3) `test_autolock.js` still hangs in jsdom.
  - Tests: `tests/test_commit_failure.js` (12 checks; 7 fail on v1.52.0, including the import
    claiming 5 items when 2 were stored). A test probe `__getDb` / `__setDb` was added to `load.js`.
- **v1.52.0** (2026-09-29) — Whole-shelf backups no longer hold the shelf in memory:
  a new streamed, chunked encrypted format, and one-item-at-a-time import.
  - **Why.** The old encrypted export built the shelf as several giant strings at once
    (data: URLs, one JSON string, its bytes, the ciphertext, that ciphertext as base64,
    the wrapper JSON), 1.33x to 1.78x the shelf each. Chromium's single-string limit
    (about 512 MiB) puts the ceiling near a 290 MB shelf, and memory ran out well before.
  - **Measured** (real Chromium, 4 GB / 1 CPU test machine, 20 MB PDFs): v1.51.14 exported
    a 100 MB shelf as a 178 MB file (1.78x) using about +1.5 GB of memory, and the tab
    then crashed importing that same file; a 200 MB shelf crashed the tab during export.
    v1.52.0 exported and re-imported 100, 200, 300 and 400 MB shelves; the file is the same
    size as the shelf (1.00x) and every item came back byte-identical (SHA-256). Peak memory
    was about 1.1 to 1.3 GB during export and 1.3 to 1.8 GB during import (baseline about
    0.6 to 0.7 GB): far lower than before, but it still grows somewhat with shelf size,
    so it is "much flatter", not flat.
  - **Encrypted backups are now `.shelfmark` files** (binary, not JSON). Each item's bytes
    are sealed in 8 MB segments with their own IVs. Every segment is bound (AES-GCM
    additional data) to the file header, its item number, its segment number and a
    last-segment flag, and the file ends with an authenticated item-count trailer, so a
    dropped, reordered, duplicated, truncated or spliced-in piece fails, not just a
    flipped byte.
  - **Import** reads the file in slices, never as one string. It first checks the whole
    file (nothing is retained), and only then imports item by item, so a damaged or
    altered file imports **nothing** and says so. A wrong passphrase still reads
    "Incorrect passphrase."; a damaged file reads as damaged. Same newer-wins rule,
    counts, storage-full stop and shelf-identity adoption as before. Cancel is honoured.
  - **Saving.** Where the browser has the save dialog (desktop Chromium) the file streams
    straight to disk; elsewhere it is built from small parts and downloaded as before.
    The dialog is opened first thing on the click (it is refused after any wait).
    Export shows "item n of N", and Cancel discards the half-written file.
  - **Plain JSON export** keeps exactly the old format (older versions can read it) but is
    assembled item by item.
  - **Behaviour change (one-way):** a `.shelfmark` file **cannot be opened by v1.51.14 or
    earlier**. Every older backup (encrypted or plain, with or without `iterations`,
    `shelfId` or `updatedAt`) still imports in v1.52.0.
  - **Known, left alone.** (1) Each item is still handled whole in memory while it is
    read, sealed or stored, so one very large single file costs a few times its own size.
    (2) An old-format (single JSON string) backup over 256 MB is refused with a message
    instead of freezing the tab; open it in the version that made it and re-export.
    (3) A plain JSON backup is still one JSON file, so importing a very large one is
    limited by the same 256 MB guard; use an encrypted backup for big shelves.
    (4) The import picker no longer filters by file type (a `.shelfmark` file is not JSON).
    (5) Test suites: `test_autolock.js` still hangs in the jsdom run (as on v1.51.12).
  - Tests: `tests/test_export_stream.js` (89 checks: round trip at chunk sizes 1, 7, 14, 100,
    101 and 1000; zero-byte and exact-multiple items; truncation, flipped bytes, dropped,
    swapped, duplicated and grafted frames, edited header, hostile header fields, a 4 GB
    frame length; wrong passphrase; the save-dialog path; cancel; plain round trip; and
    the v1.51.14 fixtures in `tests/fixtures/`, made by `tests/make_legacy_fixtures.js`).
    Against v1.51.14 the new-format checks fail. `test_item_binding.js` now reads its
    export through a plain `doExport`, since `buildExportItems` is gone.
- **v1.51.14** (2026-09-29) — Fixes: code fences must start a line; Undo no longer
  survives a passcode change.
  - **Code fences.** An opening fence (three backticks) now has to be at the start of a
    line; leading spaces or a tab are fine, so a fence indented inside a list still works.
    Before, three backticks anywhere opened a block, so a line that merely mentioned them
    inside an inline code span swallowed everything up to the next fence and showed it as
    code (this is what garbled the older entries in this changelog). An opener with no
    closing fence stays plain text. The closing fence is unchanged (the next three
    backticks after the opener). The reading view, the Tags page and the editor's
    "am I inside a code block" check share one rule.
  - **Behaviour change:** a block written after other text on the same line, such as
    `see: ` followed by three backticks and code, is no longer a block. Put the fence on its own line.
  - **Undo vs passcode change.** Undo restores a record exactly as it was encrypted at
    delete time. If a passcode was set or removed inside the 6-second Undo window, that
    record would have come back under the old key and could never be opened, and one such
    record stops the whole shelf from listing. A passcode change now empties the Undo slot
    and hides the toast. A delete that was already in progress when the key changed is
    also final (no Undo is offered).
  - Tests: `tests/test_fences.js` (26 checks; 5 fail on v1.51.12) and
    `tests/test_undo_rekey.js` (17 checks; fails on v1.51.12). Also run in real Chromium.

- **v1.51.13** (2026-09-29) — Hardening: each encrypted record is now tied to its own id.
  - Every encrypted blob of an item (details, content, unsaved draft) is sealed with
    AES-GCM additional data naming the item's id and which blob it is. A record copied
    onto a different id, or a blob swapped into another slot, no longer decrypts. This
    guards against someone with write access to this browser's storage (not your
    passcode) rearranging records; it hides nothing new and changes no key.
  - **Old data keeps working.** Items saved before this version have no such tie and open
    as before. Each blob picks it up the next time it is written: details on a rename,
    move, progress or bookmark change; content on a note save; a draft on its next
    autosave; everything on setting or removing the passcode. A large PDF or recording is
    not rewritten by normal use, so it stays in the old form until the passcode is changed.
    Nothing is migrated in the background and no prompt appears.
  - Backups (encrypted and plain) are unchanged: they carry decrypted content and are
    re-encrypted under each item's id on import, so old backups import as before.
  - **One-way:** once an item has been saved by this version, an older version (v1.51.12
    or earlier) cannot open it. Take a backup before updating if you might roll back.
  - Tests: `tests/test_item_binding.js` (42 checks; 17 fail on v1.51.12). Also run in
    real Chromium: copy-to-another-id refused, an old record and a 40 MB old PDF open
    (one decrypt each), passcode change binds everything, reload + unlock.

- **v1.51.12** (2026-09-29) — Fix: inline code holding a literal backtick turned
  the rest of the note into code.
  - A double-backtick span such as ``a ` b`` left an unclosed
    `<code>`, and the browser applied code styling to everything below it. Inline
    code now follows CommonMark: N backticks close at the next run of exactly N.
  - A span must close on the same line; a backtick with no partner is plain text.
    (Before, a single-backtick span could continue onto the next line of a
    paragraph; now both backticks show as text.)
  - The Tags page reads code spans the same way as reading view.
  - Tests: `tests/test_inline_code.js`.

- **v1.51.11** (2026-09-29) — Auto-lock, plus a "Lock now" command (the app
  had no manual lock before).
  - **Idle lock and background lock** (passcode mode only). Defaults: 10 minutes
    idle, 5 minutes in the background; each can be set to Never (idle: 2 / 5 /
    10 / 30; background: 1 / 5 / 15) in the *Passcode & lock* panel. Settings are
    kept in the encrypted prefs. Both rules are checked every 15 s and again when
    the tab comes back to the foreground (timers are throttled in the background,
    so the elapsed time is compared against the clock, not counted).
  - **What locking does.** Cover the screen, save a mid-edit note as a draft, wait
    (up to 4 s) for queued writes, drop `cryptoKey`, reload. The reload is on
    purpose: it clears everything decrypted in memory without tracking each
    piece. After unlocking, the draft is offered back as usual.
  - **What it waits for.** It does not lock while sound is playing (a reload
    would cut it off) or while an export/import runs (`holdAutoLock`); it locks at
    the next check once that ends.
  - **Lock now** in the command palette and in the *Passcode & lock* panel.
  - **Known limits.** An unsaved table-cell edit (not a note edit) is not kept. Undo
    for a delete made just before locking is gone after the reload. Idle is
    measured by input events, so reading a long note without touching anything
    counts as idle: raise the idle time, or set it to Never, if that annoys you.
  - Tests: `tests/test_autolock.js`. Also checked by hand-scripted run in real
    Chromium with a virtual clock (idle, background, palette, draft, settings,
    audio hold, no-passcode mode).

- **v1.51.10** (2026-09-29) — Two hardening fixes from the remaining-fixes list,
  plus a rendering bug found while testing the second one.
  - **Writes are queued.** `put()`, `del()` and the Undo restore now go through
    the same write queue as every other writer (`putMetaOnly`,
    `putContentOnly`, drafts). Before, a delete could land while another writer
    was between reading a record and writing it back, and that writer then
    put its stale copy back: a deleted item came back, or an import/add was
    overwritten by an old copy. Encryption in `put()` now happens inside the
    queue, so an item added during a passcode change is stored under the new
    key instead of the old one. A failed put still rejects for its caller and
    does not block later writes.
  - **Placeholder forgery.** `renderMarkdown` marks fenced code blocks with a
    NUL-delimited token. A literal NUL in a note (crafted backup, synced `.md`)
    is now stripped first, so it can't splice another block's HTML into the
    page or print "undefined". The token swap is one pass, so text inside a
    block can never pose as a token either. Same guard for the inline-mark
    placeholders in `applyInlineMarks`.
  - **Bug found on the way:** code samples containing `$&`, `` $` `` or `$'`
    (a regex, a shell line; `$'` is stored as `$&#39;`) came out garbled, e.g.
    `s.replace(/x/, '$&')` showed `CODEBLOCK0amp;`. The old splice passed the
    HTML as a plain replacement string, where JS treats those as commands; it
    now uses a replacer function.
  - Tests: `tests/test_write_queue.js` (10 checks; forces the interleavings, and
    fails on v1.51.9), and 26 new cases in `tests/test_links.js` (forged
    tokens, `$`-patterns).

- **v1.51.9** (2026-09-29) — Clearer import summary. The message used to say
  "skipped N items that looked corrupted or outdated", which lumped two very
  different things together and alarmed people whose shelf was simply newer
  than the backup. Now it says:
  - "left N items unchanged because your shelf already has a newer copy" — the
    normal, harmless case (the v1.51.3 newer-wins rule; a linked notes-folder
    note counts as newer every time its file changes), and
  - "skipped N items that couldn't be read (unknown type or damaged data)" —
    the backup item itself was unusable.
  - Nothing about what is imported changed, only the wording and the split of
    the counts. Tests: new `tests/test_import_merge.js` (10 checks).

- **v1.51.8** (2026-09-29) — Stronger key derivation for new passcodes and
  backups, and a guard against crafted backup files. The 4-character minimum
  passcode is unchanged.
  - **600,000 PBKDF2 iterations** (was 250,000) for every *new* passcode and
    every *new* encrypted export. Each stored record already carries its own
    count, so an existing shelf keeps opening with the count it was made with
    and old backups still import; nothing is migrated. An existing shelf only
    moves to 600,000 when you set a new passcode (Ctrl+K → remove passcode,
    then set one again), because that re-encrypts everything with a new key.
    Unlocking is a little slower (about 0.1–0.3 s on a desktop, possibly around
    a second on an old phone).
  - **Backup iteration count is validated** (`safeIterations`): it must be a
    whole number from 1 to 1,000,000. A crafted backup asking for a billion
    rounds is refused with a clear message when the file is chosen, before any
    passphrase prompt, and again in `doImportDecrypt`. A tampered stored
    passcode record is refused the same way.
  - **Legacy fix built in:** a backup with *no* `iterations` field at all is
    read with the old default of 250,000, not the new 600,000. Without this,
    such an old backup would have been reported as "Incorrect passphrase".
  - **Passcode strength hint** (advisory, blocks nothing): under the passcode
    fields (set-passcode lock screen and dialog) and the backup passphrase, a
    short (< 8) or all-digit (< 10) entry shows a note that it can be guessed
    quickly if someone copies your data. 4 characters still works.
  - Honest limit: more iterations slow down each guess but cannot save a very
    short passcode. A 4-digit PIN has only 10,000 possibilities, so anyone who
    gets a copy of your data or backup file can still try them all. A longer
    passphrase is the real protection, especially for exported backups, which
    leave your device.
  - Tests: new `tests/test_kdf.js` (54 checks): iteration validation, 600k for
    new passcodes, existing 250k records and backups (with and without the
    field) still open, crafted counts refused instantly, minimum still 4, hint
    rules. `tests/load.js` gained a `__setPendingImport` probe.

- **v1.51.7** (2026-09-29) — Notes-folder sync now handles renamed, moved and
  deleted files, and no longer duplicates notes that are already on the shelf.
  Before, sync knew files only by path: renaming or moving one in Obsidian
  created a second note, a deleted file left its note linked to nothing, and
  linking a folder whose files were already on the shelf duplicated them.
  - **Renamed / moved:** a new file with *identical text* as a linked note whose
    file disappeared is treated as the same note. The note keeps its id,
    reading position and bookmarks, and follows the file (`extPath`). Its title
    and category follow too, but only if they were still the auto-derived ones;
    a title or category you changed yourself is left alone.
  - **Deleted:** if the file is confirmed gone, the note stays on the shelf as
    an ordinary note (link cleared), nothing is deleted. "Confirmed" means the
    browser says *not found*; a permission error or an unreadable folder (e.g.
    a drive that is unplugged) never unlinks anything. A file moved to
    `.trash` counts as deleted, since dot-folders are skipped.
  - **Already on the shelf:** a new file that matches an ordinary note (same
    title and text, or identical non-empty text that is unique on both sides)
    is adopted instead of duplicated. This also makes Unlink → relink of the
    same folder safe. Two look-alike notes or files are never guessed.
  - **Known limit:** a file that is renamed/moved *and edited* before the next
    sync looks like "old deleted, new added": the old note is kept unlinked and
    the new file becomes a new note. This is deliberate; guessing could
    overwrite the only shelf copy of a deleted note. Empty files never pair.
  - The Sync-now summary lists renamed/moved, matched and unlinked counts.
  - Logic is in `extSync`, plus two pure helpers (`extPairMoves`,
    `extPairAdopt`) and `extIsGone`.
  - Tests: new `tests/test_ext_sync.js` (41 checks) runs the real `extSync`
    against an in-memory fake folder, plus the matchers on their own.

- **v1.51.6** (2026-09-29) — "Erase and start over" now also forgets the
  linked notes folder.
  - `wipeAllData` deleted the `shelfmark` IndexedDB database but not
    `shelfmark-ext` (where the folder handle is kept), so after an erase the
    old folder could come back and re-sync on the next window focus. It now
    calls the new `extForget()`, which clears the in-memory `extRoot` /
    `extRootName` and deletes `shelfmark-ext` too. A failure there never
    blocks the erase itself.
  - Root cause was slightly bigger: `extIdb()` opened a new connection on every
    call and never closed it, so deleting the database would have been
    "blocked" by the app's own connections. `extIdb()` now closes its
    connection when the transaction ends (and on `versionchange`).
  - "Unlink notes folder" is unchanged (it only removes the `root` key, on
    purpose, since it is reversible).
  - Tests: new `tests/test_ext_wipe.js` (fails on v1.51.5, passes now).
    `tests/load.js` gained two small probes (`__ext`, `__setExt`) so tests can
    read the folder state.

- **v1.51.5** (2026-09-29) — Link/image URLs with parentheses, plus one
  older bug found while testing it.
  - `[a](https://en.wikipedia.org/wiki/Foo_(bar))` now links to the full URL.
    Before, the URL was cut at the first `)` and a stray `)` was left as
    visible text. The old `\((.+?)\)` regex is replaced by a small scanner
    (`parseMdLinkTail` / `replaceMdLinks` in `app.js`) that counts nested
    parentheses and stops at the first unmatched `)`. Same for `![alt](url)`.
  - Anything that linked before still links: if the URL can't be parsed
    cleanly (an unbalanced `(`, or a raw space inside it) the scanner falls
    back to the old "up to the first `)`" behavior.
  - New: `[a](<https://example.com/my file (v2).pdf>)` — angle brackets let a
    URL contain spaces and unbalanced parentheses. An optional
    `"title"` after the URL is accepted and ignored instead of ending up in
    the `href`.
  - **Bug fix (was in v1.51.3/v1.51.4):** every apostrophe in a note was
    rendered as `it&` + a `#39` tag pill + `;s`. `escapeHtml` turns `'` into
    `&#39;`, and the hashtag pass then read `#39` as a tag. The hashtag
    pattern now ignores a `#` that directly follows `&`. Apostrophes inside
    link URLs and image alt text were affected too (the pill's HTML was
    spliced into the attribute).
  - Added `tests/` (dev only, not deployed): the dispatcher tests from
    v1.51.4 plus `test_links.js`, which covers the cases above and the
    hostile-input checks (unsafe schemes, attribute breakout, a 6 MB
    data-URI image). See `tests/README.md`.
- **v1.51.4** (2026-09-29) — Removed every inline event handler, so the
  Content-Security-Policy is now `script-src 'self'` (no `'unsafe-inline'`).
  Even if markup containing a `<script>` tag or an `onclick=` attribute got
  into the page, the browser would refuse to run it. No visible change.
  - All ~120 `onclick`/`onchange`/`oninput`/`onkeydown` attributes (static
    ones in `index.html`, plus the ones built in template strings in
    `app.js`: PDF and audio controls, the note editor toolbar, bookmarks,
    outline, code-block Copy) became `data-on-click` / `data-on-change` /
    `data-on-input` / `data-on-keydown` attributes. One delegated listener
    at the bottom of `app.js` ("Event dispatcher") handles them.
  - The dispatcher only calls functions listed in `UI_ACTIONS` (an explicit
    allow-list; it never uses `eval` or looks names up on `window`).
    **When you add a button, give it `data-on-click="yourFunction"` and add
    `yourFunction` to `UI_ACTIONS`.** A plain `onclick="..."` will silently
    do nothing under this CSP. Arguments: `data-arg-click="text"` (one string,
    use for ids), `data-args-click='[1,"x"]'` (JSON; `"$ev"` = the event,
    `"$el"` = the element), `data-stop-click`, `data-self-click`,
    `data-click-target="elementId"`. Full contract is in the comment above
    `UI_ACTIONS`.
  - Handlers that were already assigned in code (`row.onclick = ...`) are
    unchanged; those are fine under the CSP.
- **v1.51.3** (2026-09-29) — Security/robustness pass, prompted by treating
  a note's content as untrusted (it can arrive via an imported backup or a
  synced notes folder, not just your own typing), plus one privacy default:
  - Only `http(s)`/`mailto`/`tel` are accepted as link targets and only
    `http(s)`/`data`/`blob` as image/audio sources; anything else (notably
    `javascript:`) now renders as plain text instead of a live, clickable
    element. Added a Content-Security-Policy meta tag as defense-in-depth
    (blocks cross-origin requests, plugins, and off-site form submission).
  - Import (JSON restore) now validates each item before trusting it: an
    item id is checked against a safe pattern instead of being written
    verbatim into the reader's inline handler; `type` is checked against
    the four known kinds; non-markdown `content` must be a `data:` URI
    before it's fetched. A bad item is skipped, not treated as reason to
    abort the whole import.
  - Items now carry an `updatedAt`. Restoring an older backup no longer
    silently overwrites a newer local edit to the same item — the newer
    copy wins and the older one is skipped, reported as such in the import
    summary.
  - Saving a linked note (one synced from your notes folder) now checks
    the file's current modified time against what Shelfmark last saw
    before writing. If the file changed outside Shelfmark (e.g. edited in
    Obsidian) since you opened the note, you're asked before your save
    overwrites that outside change, instead of it happening silently.
  - New "Remote images/audio in notes" setting (command palette), off by
    default: a remote `http(s)` image or audio link in a note now shows as
    a tap-to-load placeholder instead of loading automatically, so opening
    an imported or synced note can't silently phone home. `data:`/`blob:`
    media (pasted-in pictures, on-shelf audio links) are unaffected.

- **v1.51.2** (2026-09-28) — App guide: the Category index card now explains
  each optional line (`types`, `exclude`, `columns`) on its own, says that
  all of them are optional and what the default headers are, and adds tips
  (shelf order, A–Z links, text around the block, several index blocks in one
  note). The Markdown help card points to it. Text only, no logic change.

- **v1.51.1** (2026-09-28) — Removed the grey background that appeared under
  the mouse when hovering a paragraph in reading view (it dimmed the text and
  emoji). Tap/click-to-edit still works; desktop just shows the pointer
  cursor as the hint instead.

- **v1.51.0** (2026-09-28) — The shelf now remembers your view. The sort
  choice (Newest / A–Z) and which category headers are collapsed are saved
  (encrypted, in the same prefs record as theme/font) and restored each
  time you unlock, instead of resetting on every reopen. Per device, not
  part of backups. Deep search still resets to off on purpose.

- **v1.50.0** (2026-09-28) — Notes folder (Obsidian-style). Ctrl+K → "Open a
  notes folder…" and pick a folder/vault: every `.md` inside (subfolders
  become categories; dot-folders are skipped) appears as a linked note.
  Opening a note re-reads the file, Save writes it back, and the app
  re-syncs when you switch back to it. Chromium browsers only. Files on disk
  are plain text; the app keeps an encrypted copy for search/tags/links.
  Not yet: renaming/deleting/creating files from the app, images/PDFs in
  the folder, files deleted outside.

- **v1.49.1** (2026-09-28) — Passphrase/passcode fields in dialogs (export,
  import, set/remove passcode) now use the same rounded style as the lock screen.

- **v1.49.0** (2026-09-28) — Backups now say whose shelf they came from.
  Each shelf gets a random `shelfId` (made once, kept in the encrypted
  prefs) and an optional name (Export dialog, or Ctrl+K → "Shelf name…").
  Backup files carry `shelfId`, `itemCount`, `appVersion` and `exportedAt` in
  the plain header, plus `shelfName` and a name in the file name
  (`Ah-Meng-shelfmark-2026-09-28.enc.json`) unless you untick "Show the name
  in the file name and in the file's header" in the Export dialog (encrypted
  exports only; the random ID is always there). Import compares the file's
  `shelfId` with this shelf: a different shelf asks before merging, and
  encrypted files show their origin before the passphrase prompt. Files from
  older versions still import, with a note that they have no owner
  information. Restoring onto an empty shelf skips the warning and adopts the
  backup's shelf ID and name. Old app versions ignore the new header fields.
  Bump `CACHE_VERSION` in `service-worker.js` to match on deploy.

- **v1.48.2** (2026-09-28) — Reset without a lock screen. New Ctrl+K command
  "Erase this shelf and start over…" (also a button in the Passcode & lock
  panel), for no-passcode mode where the lock screen's "Forgot passcode?
  Erase" link never appears. Works in either mode; asks for a confirmation
  and then for the word ERASE to be typed, then deletes the local database and
  returns to first-run setup. Bump `CACHE_VERSION` in `service-worker.js` to
  match on deploy.

- **v1.48.1** (2026-09-28) — New in-app "App guide" panel (Ctrl+K → "App
  guide: index, passcode & tips") covering the command palette, the category
  index (what it is, how to make one, the optional `types:` / `exclude:` /
  `columns:` lines, plus a "Create an index note" button), the optional
  passcode (with a shortcut to its settings) and note writing. The index card
  in the Markdown help now opens expanded. Bump `CACHE_VERSION` in
  `service-worker.js` to match on deploy.

- **v1.48.0** (2026-09-28) — Live category index, like an Obsidian index note.
  Put a ```` ```index ```` block in a note and reading view shows a table: one
  row per category (shelf order, Uncategorized last), the category count in
  the header, an item count beside each name, and a tappable link to every
  item in it (PDFs/pictures/recordings get a small icon). Rebuilt each time
  the note opens, so nothing is stored and it can't go stale. Optional lines
  inside the block: `types: notes, pdf, pictures, recordings`,
  `exclude: Cat A, Cat B`, `columns: 分类 | 笔记` (rename the headers). Quick
  ways to make one: Add → "Index of categories" template, or Ctrl+K → "New
  index note". Also in the Markdown help. Bump `CACHE_VERSION` in
  `service-worker.js` to match on deploy.

- **v1.47.1** (2026-09-28) — In-app explanation of the passcode options.
  New command-palette entry "Passcode & lock: info and settings" opens a
  panel showing the current mode, what each mode means (including the
  tradeoffs and the browser-loses-its-key caveat), and a button to switch.
  The first-run screen now mentions the skip option and where to change it
  later, and the empty-shelf message points to Ctrl+K. Bump `CACHE_VERSION`
  in `service-worker.js` to match on deploy.

- **v1.47.0** (2026-09-28) — Passcode is now optional. First-run lock screen
  gets a "Continue without a passcode" link (device-key mode: random
  non-extractable AES-GCM key stored in IndexedDB, app opens straight to the
  shelf). Command palette gains "Set a passcode…" / "Remove passcode…" to
  switch modes later: removal asks for the current passcode; both re-encrypt
  every item, draft and the prefs record with a progress overlay, committing
  everything plus the new auth record in a single IndexedDB transaction.
  Existing passcode shelves are unchanged (old auth records have no `mode`
  field and are treated as passcode mode). Remember to bump `CACHE_VERSION` in
  `service-worker.js` to match on deploy.

- **v1.46.2** (2026-09-28) — The 🔗 / 🎵 / 📄 link buttons no longer swallow
  selected text. Select "meeting notes", tap a button, pick a target → you get
  `[meeting notes](shelf://id)`; before, the selection was replaced by the
  target's title. A multi-line selection can't be a link label, so it still
  falls back to the target's title. Nothing selected: unchanged.
- **v1.46.1** (2026-09-28) — Dropped audio is now embedded in the note itself,
  like a dropped picture, instead of becoming a separate shelf item (that was
  v1.46.0). The file is read as a `data:audio/...` URI and stored inline in the
  note as `[name](data:audio/...;base64,...)`; the editor only shows a short
  `[name](aud:N)` placeholder (`curNoteAudioRefs`, collapsed / expanded by
  `collapseImagesForEdit` / `expandImagesForSave` next to the `img:N` ones;
  find ignores `(aud:N)`). Reading view renders a `data:audio/` link as the
  native `<audio>` player (`md-audio`). Cap: 15 MB per file (`NOTE_AUDIO_MAX`),
  since audio can't be resized like pictures and base64 adds a third; bigger
  files go on the shelf with + Add and are linked with the 🎵 button.
- **v1.46.0** (2026-09-28) — Drag-and-drop audio into the note editor (first
  version: saved each file to the shelf as a new audio item and inserted a
  `shelf://` link — replaced by the in-note version in v1.46.1). Accepts
  `audio/*` or .mp3/.m4a/.wav/.ogg/.oga/.opus/.aac/.flac/.weba/.webm; pictures
  and audio can be mixed in one drop, other files are skipped with a message.
- **v1.45.2** (2026-09-28) — Quote (`> `) lines are easier to see in reading
  view: the left bar is now 4px in the note-green accent (`--md`, was a faint
  3px `--line`) on a light green tint with rounded right corners, matching the
  callout cards. CSS only.
- **v1.45.1** (2026-09-28) — Indentation now shows in reading view. Leading
  spaces / tabs were being collapsed by HTML, so Tab indent (v1.45.0) only
  showed in the editor. `mdIndentEm` counts 0.75em per leading space (tab = 4
  spaces): paragraph and heading-body lines get an inline `.md-ind` spacer
  span, list / ordered / task items get `margin-left`. Lists remain flat
  `<ul>`/`<ol>` (no real nesting), so block and line indices used by task
  checkboxes and tap-to-edit are untouched.
- **v1.45.0** (2026-09-28) — Tab / Shift+Tab now indent on **every** line in
  the note editor, not only list lines. Before, Tab on a plain line (or a
  marker-less `*asdf`) still moved focus out of the textarea. Now: multi-line
  selection → all selected lines indent / outdent two spaces; list line or
  single-line selection → that line; plain line → two spaces at the caret;
  Shift+Tab outdents the line. Esc then Tab still moves focus (no keyboard
  trap; since v1.59.2 Esc also leaves the editor, see that entry). Help text updated.
- **v1.44.0** (2026-09-28) — Drag-and-drop pictures into the note editor.
  Dropping image files on the textarea calls `insertNoteImageFile` (same path
  as paste and the 📷 button; several files go in one after another, each its
  own undo step). The picture lands at the caret's last position — a textarea
  can't map a drop point to a text offset. Any *file* drag is claimed
  (`preventDefault`), because the browser default for a dropped file is to
  navigate to it and lose the open editor; non-pictures get a message
  instead. A dashed outline shows while dragging over the editor.
- **v1.43.0** (2026-09-28) — Merged table cells (Excel-style). While a cell is
  open, the table bar has **Merge →**, **Merge ↓** and **Unmerge**. Pipe
  tables have no spans, so the text uses two marker cells: `<<` = merged into
  the cell on its left, `^^` = merged into the cell above (`^^` is
  MultiMarkdown's rowspan marker). `tableSpans` follows the markers to each
  cell's root and derives colspan/rowspan from the extent, so any rectangular
  block works; `^^` in the header or first body row and `<<` in the first
  column are kept as plain text. A merge only proceeds when the neighbour
  lines up exactly (same rows / columns) and asks before discarding its text;
  the header row merges sideways only. Because merges break the
  DOM-index = logical-index assumption, table cells now carry `data-r` /
  `data-c`, and Tab follows reading order. Insert/delete row/column are merge-
  aware (markers are copied into an inserted row/column that lies inside a
  merged block; deleting a block's root row/column hands its text to the next
  one). Help updated (Tables card + Quick reference).
- **v1.42.0** (2026-09-28) — Multi-line table cells. In reading-view cell
  editing, **Enter** now inserts a line break in the cell (it used to save);
  save with Ctrl/Cmd+Enter, the new **✓ Done** button in the table bar, or by
  tapping elsewhere. Pipe tables can't hold a real newline, so a multi-line
  cell is stored as `one<br>two`; `tableToHtml` turns an escaped `&lt;br&gt;`
  (only that tag) back into a real break, so the same text also works when
  typed in the note editor. The cell is read back by walking its nodes
  (`tableCellText`), an end-of-cell break gets a zero-width space so the new
  line is visible (stripped on save), and an untouched cell keeps its stored
  text byte-for-byte. Multi-line paste keeps its lines. Help text updated.
- **v1.41.0** (2026-09-28) — Markdown help redesigned to be scannable: a sticky
  search box (all words must match; matching cards open their folded text),
  a *Quick reference* grid of the most-used syntax, and one colour-edged card
  per topic in the same style as callout cards (green = writing, blue =
  inserts, gold = links, red = shortcuts). Secondary paragraphs are folded
  into *More details*. Still one copy of the content: the docked help clones
  the overlay, so the search box uses an inline `oninput` + `closest()`
  (`filterHelp`) instead of ids.
- **v1.40.0** (2026-09-28) — Editor keyboard aids. **Enter** at the end of a
  list / task / numbered / quote line continues it (`- `, `* `, next number,
  fresh `- [ ] `, `> `); Enter on the empty item ends the list. Not applied
  inside fenced code blocks or with a text selection. Implemented on
  `beforeinput` (`insertLineBreak`/`insertParagraph`) rather than `keydown`,
  because soft keyboards report unreliable `keydown` keys and IMEs mid-
  composition must not be touched. **Tab / Shift+Tab** on a list line
  indent / outdent two spaces instead of moving focus (list lines only; Esc
  then Tab always moves focus, so it is never a keyboard trap; the reader
  still renders lists flat). **Ctrl/⌘+B**, **Ctrl/⌘+I**, **Ctrl+Alt+H**
  (bold, italic, heading — Ctrl/Cmd+H is a browser shortcut). The B button
  is now a true on/off toggle (`toggleWrapAtSelection('**')`) and italic
  uses `'*'`; because `*` and `**` share a character, detection compares
  runs of stars (`starRun` / `starDelimPresent`) so `**x**` is never read as
  italic. All edits go through `noteReplaceRange` (one undo step each, real
  `input` event so drafts/autocomplete keep working). Markdown help updated:
  Lists, Quotes, Text and a new *Typing shortcuts* section (the docked help
  clones the overlay, so there is still one copy to maintain).
- **v1.39.0** (2026-09-28) — Pictures in notes are thumbnails in reading view
  (max 280 × 200 px, aspect ratio kept); tap one to open it full-screen. In
  the viewer, tap the picture again to toggle fit-to-screen / actual size
  (scrolls), tap the backdrop, the x or press Esc to close. Display only: the
  note text and the stored / exported picture data are unchanged (pictures are
  still resized to 900 px on insert, as before). Implemented as one delegated
  click listener on `#mdView img.md-img` (between the `@@IMGZOOM-START/END`
  markers in `app.js`) rather than per-render wiring; `img.md-img` was added
  to `PARAGRAPH_TAP_EXCLUDE` and the table-cell click guard so tapping a
  picture no longer opens the paragraph editor. To edit a picture's line, use
  the pencil button. Tested in Chromium at 420 px.
- **v1.38.0** (2026-09-28) — Edit tables in reading view, no source mode.
  Tap a table cell to edit it in place; it shows its raw markdown while open
  (`**bold**` stays editable). **Enter** saves, **Esc** cancels, **Tab** /
  **Shift+Tab** move between cells (Tab in the last cell adds a row), and
  tapping another cell saves the open one and moves on. While a cell is open
  a bar under the table gives **+ Row below / + Col right / Delete row /
  Delete col** (delete asks first if the row/column has content; the header
  row can't be deleted). Saving rewrites only the table rows whose cells
  changed — untouched rows, the rest of the note and the blank lines between
  blocks are left byte-for-byte as they were. The table is located by the
  same blank-line block split as `toggleTaskCheckbox`; if the raw text no
  longer lines up, or a cell holds a picture, the app says so and leaves the
  text alone (use the pencil editor). A literal pipe in a cell is written
  `\|` (`splitTableRow` now honours it). Code lives between the
  `@@TABLE-EDIT-START/END` markers in `app.js`. Tested in Chromium.
- **v1.37.1** (2026-09-28) — Fix: heading fold now works when the text sits
  on the lines directly under a heading with no blank line (`# Trip` then
  `daf` on the next line). That is one block in the renderer, so v1.37.0 gave
  it no arrow (or left the text visible when folded). `renderMarkdown()` now
  wraps such text in a `.heading-rest` div inside the same block (line breaks
  are kept as `<br>`, like paragraphs), and folding hides it. Blocks are not
  split or renumbered, so paragraph edit, bookmarks and checkboxes are
  unaffected. A heading whose only content is that text is foldable even as
  the last block of a note.
- **v1.37.0** (2026-09-28) — Heading fold, Obsidian-style, for **H1–H6**. In
  reading view every heading that has something under it gets an arrow at the
  right of its row; tapping it hides everything up to the next heading of the
  same or higher level (an H2 folds its H3s; the next H2 or an H1 ends the
  section). A collapsed heading shows `…` after its text and a highlighted
  arrow. The outline (☰) gains **Collapse all / Expand all**. Fold state is
  remembered per note (`folds` in the item's encrypted metadata, keyed by
  heading level + text + n-th occurrence; not included in exports) and is
  pure view state — the note text is never changed. A heading with nothing
  under it gets no arrow. Outline jumps, bookmark jumps and find hits
  auto-expand whatever is hiding their target. A nested heading keeps its own
  fold state when the outer one is reopened. Also: `####`–`######` now
  actually render as headings (the renderer only knew H1–H3, so they used to
  show as literal text), and the outline lists all six levels. The arrow is a
  text-less CSS-drawn button, so bookmark snippets, find and the outline
  (which all read `textContent`) are unaffected. Retitling a heading drops its
  saved fold (pruned on the next render). Tested in Chromium at 420 px.
- **v1.36.0** (2026-09-28) — Markdown help stays on screen while you edit.
  Before, the editor's **?** opened a modal overlay that covered the very text
  you were trying to format. Now, while editing, **?** toggles a *docked*
  panel: a capped strip (30 % of the height, max 240 px) between the text and
  the toolbar on narrow screens, and a column beside the text at 700 px and
  wider (so landscape phones get it too). It scrolls on its own, the **?**
  button shows a pressed state, and the text area stays fully usable. There
  is still exactly one copy of the help content: the dock is a clone of the
  overlay's `.help-body` (`ensureHelpDock()`), so `index.html` remains the
  only place to edit it. Outside the editor (command palette → *Markdown
  formatting help*) the modal overlay is used as before; from inside the
  editor the palette entry opens the dock (never closes it). Once you open
  the dock it reopens in later edit sessions until you close it (kept in
  memory only, not saved). Implementation note: on wide screens
  `#mdEditWrap.help-open` switches to a grid with `display:grid !important`
  scoped by `:not([style*="none"])` — `startEditNote()` / `leaveEditMode()`
  set `display` inline, so without that guard the editor would reappear
  after saving. Tested in Chromium at 390×780, 844×390 and 1280×800.
- **v1.35.0** (2026-09-28) — Foldable callouts, Obsidian syntax: `> [!note]-
  Title` starts collapsed, `> [!note]+ Title` is foldable but starts open;
  no `-`/`+` is the old static card, unchanged. Rendered as a native
  `<details class="callout … callout-fold">` with the title row as
  `<summary>` — no JS state, and keyboard / screen-reader folding comes free.
  A callout with a fold marker but no body lines stays a plain card (nothing
  to fold). Three integration points worth knowing about: (1) `summary` was
  added to `PARAGRAPH_TAP_EXCLUDE`, otherwise tapping a title to unfold would
  also jump into edit mode (tap-to-edit and the long-press menu share that
  selector); tapping the callout *body* still edits that paragraph, same as
  any other block. (2) Find-in-note counts hits inside folded callouts, and
  `revealFindHit()` opens every enclosing `<details>` before stepping to one
  — `scrollIntoView` on a hidden element silently does nothing. It only ever
  opens; it never re-closes. (3) Fold state is not persisted: reopening or
  re-rendering a note returns each callout to its `-`/`+` starting state.
  The `[!type]±` character must come directly after the `]` — `[!note] - x`
  is still a static card titled "- x". The Markdown formatting help has an
  example of each.
- **v1.34.0** (2026-09-28) — Markdown formatting help (the **?** button /
  command palette entry) now has its own "Strikethrough & highlight" section
  instead of a one-line mention: the two syntaxes rendered, the **S** / **A**
  toolbar buttons and their tap-again-to-remove behavior, the multi-line /
  checklist case, and the two gotchas (no spaces just inside the marks;
  nothing is marked inside code). The Text section also mentions the **B**
  and **H** buttons. Still fully static HTML in `index.html`, not run
  through `renderMarkdown()`.
- **v1.33.0** (2026-09-28) — Editor toolbar buttons for `~~strikethrough~~`
  (**S**) and `==highlight==` (highlighted **A**), next to Bold. Unlike Bold
  (which only ever wraps) these are real toggles: tap again on wrapped text
  and the delimiters come off, whether the selection is the inside or
  includes them. Whitespace in the selection stays outside the delimiters
  (the renderer refuses `== word ==`, and a double-tap often grabs a
  trailing space). A multi-line selection is wrapped line by line — marks
  never span a line break — and keeps each line's list / `- [ ]` checkbox /
  `>` quote / heading prefix in front, so `- [ ] buy milk` becomes
  `- [ ] ~~buy milk~~` and is still a checklist item. With nothing selected
  it inserts a placeholder with the word pre-selected, like Bold. Logic is
  `toggleWrapAtSelection()` in `app.js`; Bold itself is unchanged.
- **v1.32.0** (2026-09-28) — `~~strikethrough~~` and `==highlight==` in
  notes. Rendered as `<del>` and `<mark class="md-mark">` by a new
  `applyInlineMarks()` that runs as the *last* inline pass in
  `renderMarkdown` (after inline code, images, links and the shelf widgets
  are already HTML): every `<code>…</code>` span and every HTML tag is held
  behind a placeholder while the two regexes run. That is deliberate — `==`
  turns up in base64 padding (`data:` image URIs) and link query strings, and
  in code like `a == b`, none of which may be turned into a mark. The text
  between the delimiters must not start or end with a space (or the
  delimiter itself), so `a == b == c` and a bare `======` line stay literal;
  marks can wrap other formatting (`==**bold**==`, `~~==both==~~`) and work
  inside table cells, headings and callout titles. The highlight color is a
  soft yellow, deliberately different from the gold find-hit, and a find
  hit inside a highlight gets a stronger tone so it stays visible. The
  Markdown formatting help gained a row for both. No editor toolbar buttons
  for them yet (added in v1.33.0).
- **v1.31.0** (2026-09-28) — Draft autosave. Before: an edit lived only in the
  textarea until Save, so leaving mid-edit (back button, opening another
  note, the tab being killed) lost it. Now the editor writes a draft every 3 s
  when the text has changed (`draftTick`), and immediately on leaving
  (`closeReader`, `openReader` of another item, `visibilitychange`,
  `pagehide`). The draft is NOT written over the note: it is a third
  encrypted blob (`draftIv`/`draftCipher`) on the same record — not in the
  content blob (so Save/Cancel still mean what they say) and not in the
  metadata blob (decrypted for every item on every shelf listing; a draft
  with pictures can be megabytes). It is never exported, goes with the note
  if it's deleted, and is dropped if identical to the saved text. Reopening
  a note with a draft shows a banner (Continue editing / Discard); any way
  of entering the editor (✎, tapping a paragraph) resumes the draft, with a
  notice + "Revert to saved" (confirmed and not undoable, because Undo would
  cross a re-numbering of the `img:N` picture placeholders). Cancel now asks
  first if it would discard changes, then clears the draft.
  **Also fixed a latent race:** `putMetaOnly`/`putContentOnly` (and the new
  draft writers) are read-modify-write on the whole record with awaits in
  the middle, so two overlapping (say a draft landing during Save) could put
  back a stale record and undo the other's change. They now run through one
  queue (`serialized`). Limits: a draft is device-local and not backed up; it
  temporarily adds roughly the note's size to storage; a checkbox ticked in
  reading view while a draft exists changes the saved text, not the draft;
  resuming a draft skips paragraph-tap caret placement (paragraph numbers
  refer to the saved text).

- **v1.30.2** (2026-09-28) — Find highlight made much easier to spot. Every
  hit gets a gold wash; the current hit is solid gold (#d4af37, dark text so
  it reads on every theme) with a ring, and pulses once each time you jump to
  it. CSS + a two-line change in `goToFindMatch`; no behavior change.

- **v1.30.1** (2026-09-28) — Fix: v1.30.0's tag jump highlighted nothing on a
  real note (0 hits, ↑/↓ dead). The Tags page listed `#lockOverlay`, but in
  the rendered note every occurrence sat inside an inline-code span, and the
  whole-tag mode skipped code — so it found nothing. The tag index
  (`stripCodeForTags`, run on raw text) and the renderer can disagree about
  what is code, so the mode no longer skips code. It also falls back to a
  plain substring search if the whole-tag search finds nothing. Root cause of
  the index/renderer disagreement on that note is not yet identified (needs
  the raw text).

- **v1.30.0** (2026-09-28) — Jump straight to a tag's position. Palette
  "Jump to #tag" used to always open the Tags page; if only one note has the
  tag it now opens that note scrolled to the tag with every occurrence
  highlighted (find bar's ↑/↓ step between them). With several notes it still
  shows the Tags page to pick one, and tapping a note there now also lands
  on the tag inside it. Built on the find bar (`openNoteAtTag`), with a
  whole-tag mode (`findTagExact`: '#idea' doesn't match '#ideas', code is
  skipped, tag pills — which are buttons — are searchable) that switches off
  as soon as the user types their own query. Tapping a tag pill inside a
  note is unchanged (opens the Tags page — you're already at that spot; the
  useful thing is the other notes). Side effect: jumping scrolls the note,
  which overwrites its saved reading position.

- **v1.29.3** (2026-09-28) — Command palette no longer lists every tag as a
  "Jump to #tag" row when opened; with many tags they pushed the real
  commands off-screen, and "Browse tags" already covers browsing. Tag rows
  now appear only on request: a query starting with `#` shows just tags,
  fuzzy-matched on the tag name (a bare `#` lists them all); any other query
  still mixes tags in with the commands as before.

- **v1.29.2** (2026-09-28) — Two fixes to v1.29.0's find bar, from a
  screenshot. (1) The bar was `position:fixed`, floating over the note and
  hiding its first lines (and any match scrolled beneath it); it's now an
  ordinary flex child between the top bar and `#rcontent`, so opening it
  shrinks the reading area instead. (2) The Undo button stayed disabled
  after a first Replace All: `updateUndoRedoButtons` only looked at
  `undoStack.length`, but a programmatic edit is snapshotted lazily by
  `undoEdit()`, so with no prior typing the stack still had one entry. It
  now also enables Undo when the text differs from the newest snapshot, and
  `pushUndoBeforeEdit` refreshes the buttons again after the edit lands.
  This was a latent bug for every toolbar action (Bold, Divider, …) used as
  the first edit, not just Replace. Note Undo only exists while the editor
  is open — after Save, a replace is committed.

- **v1.29.1** (2026-09-28) — Help-only patch: the ? formatting-help overlay
  gained a "Tips: finding things" section covering find & replace in a note
  (v1.29.0) and the shelf's deep-search toggle (v1.28.0), which had shipped
  without being mentioned there. Static HTML in index.html only; no logic
  changes.

- **v1.29.0** (2026-09-28) — Find & replace inside a note. Two modes on one
  bar, because "what you read" and "what you edit" are different strings in
  markdown. Reading view searches the RENDERED text (a hit never lands on
  hidden syntax like `**` or a URL) and wraps hits in `<mark>`; it's
  read-only, so the bar shows a "Replace…" button that opens the editor
  with the query carried over. Editing view searches the textarea itself,
  selects each match, and Replace/All rewrite it through
  `pushUndoBeforeEdit`, so Replace All is a single Undo step. Replace is
  two-step like most editors (first press selects, second replaces and
  hops on). Matches inside an image's `(img:N)` placeholder are skipped so
  a replace can never break an embedded picture. Ctrl/Cmd+F is intercepted
  only while a note is open. Limits: reading-view hits can't span two
  rendered elements (e.g. across a bold boundary — edit-mode search has no
  such gap); highlights are capped at 2000; on mobile, stepping through
  edit-mode matches focuses the textarea (so the selection scrolls into
  view), which raises the keyboard.

- **v1.28.0** (2026-09-28) — Opt-in deep search. Default search still only
  compares title/category (already decrypted for the shelf listing, so it's
  free per keystroke). The new toggle next to the search box additionally
  decrypts each markdown note via `getOne()` and substring-matches its text
  — same cost class as `buildTagIndex`/`renderBacklinks`, hence opt-in.
  Session-only on purpose (not in prefs): it resets to off on reopen so
  paying the decrypt cost stays a conscious choice. The scan is debounced
  (300 ms) and guarded by a token (`deepSearchToken`, same idea as
  `wikiACToken`) so a stale in-flight scan discards itself when the query
  changes. Title/category hits show instantly; text-only hits join when the
  scan lands, and "No matches" is suppressed while a scan is pending.
  Limits: no match snippets/highlighting; results are cached per query, so
  editing a note mid-search isn't reflected until the next keystroke or
  toggle.

- **v1.27.0** (2026-09-28) — Markdown formatting help: a **?** toolbar
  button in the note editor (plus a command-palette entry, so it's reachable
  even when nothing is being edited) opens an overlay documenting every
  syntax construct the editor renders. Deliberately **not** built by piping
  a stored markdown string through `renderMarkdown()` — a real syntax guide
  needs to show the raw syntax (e.g. the literal text `**bold**`) right next
  to its rendered result, which a renderer that only ever produces the
  rendered side can't do; also, the guide's own code-block example would
  need a fenced block *about* fenced blocks, and the fenced-code regex
  (`` /```(\w*)\n?([\s\S]*?)```/g `` — non-recursive, first-match-wins) has
  no way to nest one inside another. So the overlay's content is hand-
  written static HTML reusing the exact same CSS classes `renderMarkdown`
  itself outputs (`.callout`, `.code-block`, `.md-note-link`, `.task-list`,
  `.md-table-wrap`, etc.), with interactive-looking elements (checkboxes,
  play buttons) left inert (`disabled`) since they're illustrations, not
  real content bound to a real item id. No new static files, no network
  request — consistent with the rest of the app.
- **v1.26.0** (2026-09-28) — Note → PDF links, the last of the three
  `shelf://` target types (v1.5.6 added note→audio, v1.16.0 added
  note→note). A new 📄 toolbar button in the note editor opens the same
  picker/overlay as 🎵 Audio and 🔗 Note, filtered to PDFs, and inserts
  `[Title](shelf://<id>)` exactly the same way. Rendering and click-through
  needed no new plumbing — `openNoteLink()`/`wireNoteLinks()` were already
  type-agnostic (added generically back in v1.16.0), so they open a linked
  PDF via `openReader()` just like a linked note. What did need fixing:
  `renderMarkdown`'s `[label](shelf://id)` branch only special-cased
  `linkTypes[id] === 'markdown'`, so a link to a PDF (or an image) fell
  through to the audio-inline branch and rendered a play button that could
  never play anything — a latent bug since note-to-note linking shipped,
  just never hit because nothing could create a PDF/image shelf-link
  before now. Fixed by branching on `!== 'audio'` instead, so every
  non-audio target gets the generic jump widget. That widget is now colored
  by the target's own type accent (`--md` for a note, `--pdf` for a PDF)
  instead of always the note-green, so a glance at the link tells you which
  kind of item it opens. No page-jump — linking to a PDF opens it at
  wherever its own saved reading-progress last left off (same as opening it
  from the shelf), same as a note-to-note link opens at the top of the note
  rather than a specific paragraph. Backlinks ("Linked from…") are
  unchanged and still note-only in both directions: `renderBacklinks` would
  happily find a note that links to a PDF (it matches `shelf://<id>` in raw
  note text regardless of what the id points at), but it's only ever
  called when opening/saving a *note*, never from the PDF reader — so a
  PDF's own "who links here" list still doesn't exist. Same gap the audio
  reader already has today; out of scope for this change.
- **v1.25.0** (2026-09-28) — Command palette: a 🔍 button in the header, or
  **Ctrl+K**/**⌘K** from anywhere in the app, opens a fuzzy-searchable list
  of app-wide actions — New note, Add item, Import/Export, Browse tags,
  Select mode, Sort toggle, Audio loop toggle, Storage used, and all four
  themes (Auto/Light/Dark/Sepia — previously only reachable from inside a
  note's ⚙ panel). It also lists a "Jump to #tag" entry per tag on the
  shelf, built the same way the Tags page builds its index. This replaces
  the old header icon strip: storage/sort/loop/tags/select/import/export/
  new-note used to be eight separate buttons that wrapped to two rows on a
  narrow phone; they're now reachable only through the palette (the header
  is down to 🔍 and **+ Add**). The old buttons are still in the DOM,
  just hidden with `display:none` on `#legacyHeaderIcons` — several of
  their click handlers touch that specific element directly without a
  null-check, so hiding was safer than deleting them outright. Worth
  revisiting at some point: either null-guard those handlers and remove the
  dead markup, or leave it as-is since it costs nothing at runtime.
- **v1.24.0** (2026-09-28) — Two additions: (1) **Callouts** — a blockquote
  whose first line is `[!note]`, `[!warning]`, or `[!idea]` (optionally
  followed by a title) now renders as a colored card instead of a plain
  quote, reusing the existing --md/--pdf/--audio accent colors; any other
  `[!type]` still gets a card (generic icon, --img accent) rather than
  breaking. (2) **Undo/Redo in the note editor** — every toolbar button
  (Bold, Heading, image insert, etc.) sets the textarea's `.value` directly,
  which silently wipes the browser's native undo history, so Ctrl+Z had
  likely been doing nothing useful for a while. Added a real undo/redo
  stack instead (typing groups into one step per pause, each toolbar action
  is its own step) wired to two new toolbar buttons plus Ctrl+Z/Ctrl+Shift+Z.
- **v1.23.2** (2026-09-28) — The long-press "Edit this paragraph" menu
  (touch tap-to-edit discoverability, added in v1.23.0) now backs off if a
  native text selection is already active when its timer fires, instead of
  popping the menu over top of it.
- **v1.23.1** (2026-09-27) — Fixed a regression from the v1.23.0 tap-to-edit
  feature: a mouse drag that selects text still fires a plain `click` on
  mouseup (since it starts/ends on the same paragraph), so selecting text in
  reading view to copy it was jumping straight into edit mode instead. The
  paragraph click handler now checks `window.getSelection()` and backs off
  when there's an active selection.
- **v1.17.0 – v1.23.0** — not written up here; this changelog sat unmaintained
  through this whole range even though the Features section above was kept
  current for tags, outline, and single-item export. What's known: v1.23.0
  added the tap-a-paragraph-to-edit / long-press "Edit this paragraph" menu
  that v1.23.1/v1.23.2 above fix regressions in. The rest of this range
  (v1.17–v1.22) isn't reconstructable from the code alone with any
  confidence — there's no git history in this project to diff against.
- **v1.16.0** (2026-09-27) — Notes can now link to other notes, not just
  audio, with backlinks shown automatically. A new 🔗 button next to the
  existing 🎵 Audio button in the note editor toolbar opens the same picker
  filtered to your other notes; picking one inserts `[Title](shelf://<id>)`
  exactly as the audio link does, but the note reader renders it as a small
  tappable "jump to note" widget instead of an inline player. Opening any
  note now also shows a "Linked from" list at the bottom whenever one or
  more other notes link to it — tapping an entry jumps straight there.
  Finding backlinks means decrypting every other note's content to search
  it (there's no separate link index), so it only happens once when a note
  is opened or saved, not continuously. As before, if a linked note has
  since been deleted, tapping the widget says so rather than doing nothing.
- **v1.15.0** (2026-09-27) — Two new ways to start a note. (1) The Add sheet's
  "Start a blank note" button is now a 2×2 grid of starting templates —
  **Blank**, **Diary** (auto-titled with today's date, a `##` date heading
  already in place), **Meeting notes** (Attendees / Agenda / Notes / Action
  items skeleton), and **To-do list** (three empty checklist lines) — picking
  one pre-fills the title and drops the matching Markdown skeleton into the
  new note; everything stays freely editable afterwards, so this is just a
  head start, not a locked structure. (2) A new 📝 button next to "+ Add" in
  the header creates a blank untitled note in one tap and jumps straight into
  its editor, skipping the Add sheet entirely (no title/category/template
  step) for the common case of just wanting to jot something down right now.
- **v1.14.0** (2026-09-27) — Three note-editor conveniences: (1) pasting an
  image straight from the clipboard (Ctrl+V on desktop, or the long-press
  "Paste" menu on mobile — e.g. a screenshot that was never saved to a file)
  now inserts it the same way the 📷 button does, instead of doing nothing;
  (2) two new toolbar buttons, **B** (bold) and **H** (heading), wrap the
  current selection in `**...**` or toggle a leading `## ` on the current
  line, so formatting no longer requires typing the Markdown symbols by
  hand; (3) two more toolbar buttons insert a `---` divider or the current
  date/time as plain text at the cursor — handy for splitting up a diary
  entry or timestamping a running meeting log. The divider now also renders
  as an actual horizontal rule in the note reader (previously `---` had no
  special rendering at all).
- **v1.13.0** (2026-09-27) — The note editor no longer shows a giant wall of
  base64 text for an inserted picture. Opening a note for editing now
  collapses every `![alt](data:image/...;base64,...)` down to a short
  `![alt](img:1)` placeholder in the textarea; Save silently expands each
  placeholder back to its real image data before the note is stored — the
  saved content is byte-for-byte the same full markdown as before (still one
  plain string, still exports/imports the same way), only what you actually
  *see and edit* changed. New images inserted via the 📷 button during that
  same edit session get a placeholder too, instead of dumping their data URI
  straight into the textarea. Deleting a placeholder line and saving removes
  that image from the note, same as deleting any other line would.
- **v1.12.0** (2026-09-27) — Fenced code blocks are now a proper Obsidian-
  style widget instead of a plain `<pre>`: write ```` ```js ```` (any language
  tag, or none) and the note reader shows a small bar above the code with
  the language name and a **Copy** button that copies the exact code text to
  the clipboard (falls back to the older `execCommand` copy trick if the
  Clipboard API isn't available). Under the hood, fenced blocks are now
  pulled out into placeholders before the bold/italic/inline-code/link
  passes run and spliced back in afterwards — previously a code sample
  containing `**` or a stray backtick (completely normal in real code)
  could get corrupted by those passes; now it's rendered byte-for-byte.
- **v1.11.0** (2026-09-27) — Notes are now a real notepad, not just an
  import target:
  - **Start a blank note.** The Add sheet now offers "📝 Start a blank
    note" alongside "Choose a file…" — creates an empty note item and
    drops you straight into its editor, no longer requiring an existing
    `.md`/`.txt` file to import first.
  - **Insert a picture.** A new 📷 button in the note editor's toolbar
    picks an image from your device, resizes/compresses it (max 900px,
    same JPEG approach as item cover images), and inserts it as
    `![](data:image/...)` right at the cursor — embedded directly in the
    note's own encrypted text, so it travels with export/import and never
    breaks even if some other shelf item is later deleted. Renders inline
    wherever it appears.
  - **Insert a table.** A new ▦ button drops a ready-to-fill pipe-table
    template (`| Column 1 | ... |` / `| --- | ... |` / rows) at the
    cursor; `renderMarkdown()` now recognizes that syntax and renders a
    real `<table>` (horizontally scrollable on narrow screens) instead of
    falling through to a plain paragraph.
  - The editor toolbar is now two rows (🎵/📷/▦ tools, then Cancel/Save)
    instead of one, since a fourth button in a single row would have been
    too tight on narrow phones (the same issue v1.6.1 fixed for the old
    3-button bar).
- **v1.10.0** (2026-09-27) — PDFs now open in a page-by-page reader
  rendered onto `<canvas>` via a locally-vendored pdf.js, replacing the
  old native `<iframe>` viewer (which offered no reading progress and, on
  some mobile browsers with no built-in PDF viewer, just offered the file
  as a download instead of showing it). Adds Prev/Next controls and a
  "page X / Y" indicator; the current page is saved as reading progress
  (same `progress` field the markdown and audio readers already use) and
  restored the next time you open that item. `lib/pdf.min.mjs` and
  `lib/pdf.worker.min.mjs` are new static files — add them to
  `PRECACHE_URLS` if you're diffing a previous deploy by hand (already done
  in this build's `service-worker.js`).
- **v1.9.0** (2026-09-26) — Multi-select. Tap the ☑ button in the header
  to enter selection mode: rows show a plain checkmark indicator instead of
  their usual play/edit/delete controls, and a bar at the bottom shows how
  many are selected with **Select all**, **Move** (bulk re-category, with
  the usual category autocomplete), **Delete**, and **Done**. Bulk delete
  reuses the same undo-toast as a single delete — "Removed N items —
  Undo" restores all of them. "Select all" only selects what's currently
  visible, so it respects an active search filter. The mini-player is
  hidden while selecting (it'd otherwise compete for the same space at the
  bottom of the screen) and reappears once you tap Done.
- **v1.8.0** (2026-09-26) — Persistent mini-player, plus a real bug this
  surfaced along the way:
  - **Found while building this**: the full-page audio player (disc/cover
    art, ±10s skip, scrub bar, the speed control from v1.7.0) was
    unreachable dead code — audio items only ever opened through the
    compact shelf-row/note-widget player (`toggleShelfPlay`), never through
    `openReader()`, so that whole branch never ran, and it built its own
    *separate* `<audio>` element that would have played independently
    alongside the shared one had anything ever reached it.
  - **Fixed by unifying the two into one.** The full player now reuses the
    exact same shared audio element as the shelf list and note links —
    there is only ever one "now playing" state — and is reachable via a new
    ↗ button on audio shelf rows and on the note-embedded player widget.
  - **New: a persistent mini-player**, a fixed bar at the bottom of the
    screen showing title, progress, and play/pause, visible from the shelf
    list AND from inside the reader (a PDF, a note, an image) — so
    starting a recording, then opening something else to read, doesn't
    stop it or lose your controls. Tap the bar to jump to the full player;
    the × stops playback outright. Hidden specifically when the full
    player is already open for that exact track, since its controls are
    right there.
  - Closing the reader no longer stops playback — previously it force-
    paused the (separate, actually-unreachable) `<audio>` element; now
    closing out of the full player leaves the shared track exactly as it
    was, which is the point of having a mini-player at all.
- **v1.7.0** (2026-09-26) — Four of the suggestions from the last review,
  the more contained ones:
  - **Search.** A search box under the header filters the shelf by title
    and category as you type. Deliberately doesn't search inside note
    content — that would mean decrypting every note on every keystroke,
    which isn't worth the cost for what's meant to be a fast filter.
  - **Undo on delete.** Removing an item no longer asks for confirmation —
    it's deleted immediately, but a toast with an Undo button stays up for
    6 seconds and can bring it back exactly as it was. Only one undo slot:
    deleting something new while a previous delete is still undoable lets
    that earlier one's grace period lapse right away (it's already
    permanently gone either way). Closing the tab during the window means
    the delete stands — undo only works within the same session.
  - **Markdown: task checklists, blockquotes, ordered lists.**
    `- [ ] text` / `- [x] text` renders as a real, tappable checkbox that
    flips the source text and saves immediately — no need to open the
    editor just to check something off. `> quoted text` and `1. item`
    numbered lists now render properly too (previously fell through to
    plain paragraphs).
  - **Playback speed** on the recording player (0.5x–2x, cycled by a
    button next to the scrub bar). Sticks for the rest of the session —
    not saved across app restarts — so it carries over between recordings
    the way a podcast app's speed setting would.

  Left for later, since they're bigger jobs: a persistent mini-player,
  multi-select, PDF reading progress (needs swapping the native iframe
  viewer for a vendored pdf.js renderer), and extending shelf:// links
  (with backlinks) to note-to-note and note-to-PDF, not just note-to-audio.
- **v1.6.1** (2026-09-26) — Review/hardening pass over the last few
  releases, no new features:
  - **Security fix**: an item's `cover` field was inserted into `<img
    src="...">` markup unescaped in four places (shelf rows, PDF reader,
    audio reader). Covers the app generates itself are always safe, but an
    imported backup file could put arbitrary text there — this was a real
    HTML-attribute-injection opening via a crafted import. Fixed two ways:
    imported covers are now validated as an actual `data:image/...;base64,`
    string (anything else is dropped), and every render site now escapes
    the value regardless, matching how title/category are already handled.
  - Fixed transparent PNG covers rendering with a solid black background
    (JPEG has no alpha channel; the canvas used to resize covers now fills
    white first before flattening).
  - Added `min-height:0` to the PDF-with-cover flex layout, defensive
    against the iframe overflowing its column in some browsers.
  - Shortened the note editor's "🎵 Link audio" toolbar button to "🎵 Audio"
    — the 3-button toolbar (Cancel / Audio / Save) was tight on narrow
    phones and could wrap.
- **v1.6.0** (2026-09-26) — Optional cover image for notes, PDFs, and
  recordings (not pictures — those already are the cover). Pick one when
  adding an item, or add/change/remove it later from the item's Edit
  (pencil) button. Shows as a small square thumbnail on the shelf list and
  as a full banner image when you open the item (replaces the plain music
  note icon on the audio player screen). Stored as a resized, compressed
  JPEG (max 640px) right in the item's existing encrypted metadata rather
  than as a separate encrypted field — keeps it simple and still fully
  offline, but means every item's metadata (cover included) gets decrypted
  each time the shelf list renders, so covers are deliberately kept small.
  Included in both encrypted and plain-JSON export/import.
- **v1.5.6** (2026-09-26) — Markdown notes can now link to an audio item
  already on your shelf (like an Obsidian-style internal link), not just
  external URLs. In a note, tap **🎵 Audio** in the edit toolbar, pick
  a recording, and it inserts `[Title](shelf://<id>)` at your cursor —
  rendered as an inline play button/progress bar right in the note, using
  the same on-shelf player and on-demand decrypt as the shelf list itself
  (fully offline, no network request, unlike the external-audio-URL case
  below). If the linked recording is later deleted, tapping it shows a
  plain alert rather than doing nothing silently. Renaming the recording
  doesn't break the link (it's tied to the item's id, not its title) — but
  the label typed into the note itself won't auto-update to match.
- **v1.5.5** (2026-09-25) — Markdown note links to an audio file (URL ending
  in `.mp3`/`.m4a`/`.wav`/`.ogg`/`.oga`/`.opus`/`.aac`/`.flac`/`.weba`, with
  optional query string) now render as an inline player (`<audio
  controls>`) instead of a plain clickable link — no new syntax, still
  plain `[label](url)`. Note this is the one place in the app that can make
  a real network request: playing the track fetches it live from that URL,
  unlike every other feature, which stays fully offline (see Security notes
  above). A link to anything else still renders as a normal link.
- **v1.5.4** (2026-09-25) — Added a sort toggle for items within each
  category: "Newest" (added-date descending, the original behavior) or
  "A–Z" (title, using a numeric-aware compare so "2" sorts before "10"
  rather than after). In-memory only, resets to "Newest" on reopen, same
  as the category-collapse state below.
- **v1.5.3** (2026-09-25) — Category headers on the shelf are now
  collapsible: click a category name to hide/show its items (a chevron
  shows the state). Collapsed/expanded state is kept in memory and
  survives adding, editing or removing items, but resets to all-expanded
  each time the app is reopened.
- **v1.5.2** (2026-09-25) — Fixed export throwing "Maximum call stack
  size exceeded" on any shelf with meaningful content in it: `buf2b64`
  (used to encode the encrypted export blob) was spreading the whole
  buffer into `String.fromCharCode(...bytes)`, one function argument per
  byte, which blows the JS engine's argument-count limit well before a
  shelf with a few PDFs/images/audio files in it reaches typical export
  size. Now encodes in fixed-size chunks instead, so it works at any size.
- **v1.5.1** (2026-09-25) — Export now routes through the Web Share API
  (native share sheet) when available, falling back to the old
  anchor-download otherwise. Fixes export silently doing nothing when the
  app is installed to the iOS home screen: a standalone PWA has no browser
  chrome to catch a synthetic `<a download>` click, and the `await`s
  before the click (IndexedDB reads, PBKDF2 + AES-GCM for encrypted
  exports) also broke the direct-user-gesture requirement that trick
  depends on.
- **v1.5.0** (2026-09-25) — Storage-full handling: writes to IndexedDB
  (`putRaw`/`putAuth`/`putPrefs`/`del`) now properly reject on error instead
  of silently hanging forever if the browser refuses a write (most commonly
  a `QuotaExceededError`). Adding, editing, importing, and bookmarking all
  now show a clear message when storage is full instead of hanging with no
  feedback; auto-saved playback/reading progress fails silently instead
  (it fires too often to interrupt with alerts). Import stops cleanly and
  reports how far it got if it runs out of room partway through — you can
  free up space and re-import the same file to pick up where it left off
  (already-imported items are skipped). Added a storage-usage badge in the
  header (percentage used; tap for a detail breakdown including whether
  this origin is protected from automatic browser cleanup) — only shown
  when the browser supports `navigator.storage.estimate()`. Also now
  requests persistent storage (`navigator.storage.persist()`) once per
  unlock, best-effort, to reduce the chance of the browser evicting your
  data under disk pressure.
- **v1.4.0** (2026-09-25) — Looping is now optional: a 🔁 button in the
  header toggles it on/off (persisted, encrypted, in your settings — same
  as theme/font/size). Off by default. When on, reaching the last audio
  item in a category loops back to the first one in that category instead
  of stopping; still scoped per category, same as auto-advance.
- **v1.3.0** (2026-09-25) — Auto-advance for audio: when a track finishes,
  if there's another audio item in the same category (following shelf
  order), it starts automatically — a lightweight playlist scoped to each
  category. Playing across category boundaries still requires manually
  tapping the next one; it won't jump into a different category or loop
  back to the start.
- **v1.2.0** (2026-09-25) — Audio items now play directly from the shelf
  row: a play/pause button, inline progress bar, and elapsed/total time,
  no more jumping into the full-page reader first. A single shared audio
  element is reused across tracks and the file is only decrypted at the
  moment you press play, not for every audio row up front. Playback
  position still saves automatically (same as before).
- **v1.1.0** (2026-09-25) — Export is no longer plain JSON by default. The
  export button now opens a modal offering "Encrypted" (default) or "Plain
  JSON" (opt-in, with an inline warning). Encrypted backups use their own
  passphrase — independent of your app-lock passcode, chosen at export time
  — via AES-256-GCM with a PBKDF2-derived key (600,000 iterations from v1.51.8, 250,000
  before; the count is stored in the file, random
  salt, stored alongside the ciphertext in the file). Import auto-detects
  an encrypted backup (`encrypted:true` in the file) and prompts for its
  passphrase before merging; plain/legacy export files import unchanged.
- **v1.0.0** (2026-09-25) — Packaged from the single-file prototype into a
  multi-file PWA: added the full-screen passcode lock screen, AES-256-GCM +
  PBKDF2 IndexedDB encryption (metadata and file content encrypted
  separately), offline service worker with app-shell caching, Web App
  Manifest, a dedicated icon set replacing the old favicon, and the
  bottom-right version badge visible pre-unlock. Removed the Google Fonts
  dependency so the app has no external network dependency at all.
