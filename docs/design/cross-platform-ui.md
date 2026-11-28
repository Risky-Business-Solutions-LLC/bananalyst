# Cross-platform UI refresh (Approach B)

Status: **approved** 2026-11-23; **implemented** 2026-11-24 on branch `ui-refresh` (phases 1–6, see BUILD_LOG.md).

Bananalyst is an open-source workbench for OSINT investigators on macOS, Windows and Linux.
This refresh uses Apple's Human Interface Guidelines as the main reference for structure,
hierarchy and visual discipline. Where Windows or Linux conventions differ (for example dialog
button order), each platform follows its own. The audit behind this spec looked at layout,
visual craft, interaction conventions and egui feasibility, plus a comparison with
Maltego Graph 4.14 (`inspiration/`).

## Invariants (must not break)

- Colours mean one thing each: crimson = risk or watch-list, teal dashed = unreviewed,
  blue "AI:" = AI-generated, plain = confirmed, banana yellow = selected or active control only.
- WCAG 2.1 AA contrast in both themes, checked by tests (`crates/core/src/theme.rs`).
- Atkinson Hyperlegible family (legibility of hashes, addresses and look-alike characters).
- Full undo and autosave instead of confirmations. A text label or tooltip on every icon button.
- Dense layout, quiet but visible provenance and Quiet mode, local-first.
- Identical behaviour and clean builds on macOS, Windows and Linux.

## Goals

1. Give the canvas more room: less window chrome, panels that can be hidden.
2. Behave as people expect on each platform: dialogs, shortcuts, menus.
3. One visual system: a closed set of text sizes, spacing, radii, strokes and shadows.
4. Make the colour rules really hold: selection is visibly banana yellow in both themes, proven by tests.
5. Make large graphs easier to navigate and hierarchies easier to read: a minimap, fuller
   selection tools, routed links in hierarchical layouts.
6. Accessibility: accessible names on every control, system appearance, reduced motion.

## Non-goals

- No code for one operating system only: no native menu bar, no title bar merged with the
  toolbar, no vibrancy or translucent materials, no native alerts, no app bundle or code signing.
- No system accent colour, SF Pro, SF Symbols or hand-drawn window buttons.
- No airier spacing. No "Are you sure?" on actions that can be undone.
- No ribbon, no icon rail along the canvas edge, no panels that stay open while empty, no canvas scrollbars.
- No changes to the data model, lookups, case file format or audit log. No tabs for several graphs in one window.
- Screen-reader access to individual canvas items is deferred to its own spec.

## Decisions

| Topic | Decision |
|---|---|
| Panels | Flat regions separated by hairlines. The bordered cards with gaps around them go. |
| Yellow | Selection, the primary button and Quiet ON only. Spotlight and other active toggles become neutral. |
| Font | Atkinson Hyperlegible Next (Regular, Medium, SemiBold, Bold, Italic) + Atkinson Hyperlegible Mono, SIL OFL. |
| Unreviewed | Teal dashed outline on the canvas, matching the README. |
| Links option | *Auto / Straight / Curved*. Auto = routed curves and trunks in hierarchical layouts, straight lines elsewhere. |
| Trunks | On by default when a parent has 4 or more children in one sub-row. |
| Shortcut display | ⇧⌘Z style on macOS, Ctrl+Shift+Z style elsewhere. |

## Changes, in build order

### Phase 1: fixes
- Move Quiet mode from ⇧⌘Q (macOS Log Out) to ⌥⌘Q / Ctrl+Alt+Q.
- Two-tone selection ring (yellow outer, thin text-colour inner) for items and links in both themes.
- Selected table row visibly different from striped rows. Hover gets its own faint tint, separate from selection.
- Spotlight never fades risk markers, and faded content stays at 3:1 contrast or better.
- Unreviewed items on the canvas get a teal dashed outline.
- New contrast tests: selection vs link colour, selection vs striped row, hover vs selection.

### Phase 2: tokens and fonts
- Text styles: Title 20 · Headline 17 · Body 14 · Control 13 · Label 13 · Footnote 12 · Caption 11
  (node badges 10 Bold) · Section 11.5 SemiBold (sentence case) · Mono 13.
- Spacing on a 4-point grid (4 / 8 / 12 / 16 / 24). Controls 28 tall. A 12-point gutter everywhere.
- Radii: badge 4 · control 6 · card, menu and popover 10 · dialog 12 · pill = height / 2.
  A nested element's radius = the outer radius − the inset.
- Strokes: 1 hairline and control · 1.5 unreviewed dash · 2 risk · 2 + 1 selection.
- Shadows only on floating surfaces (popover, menu, palette, dialog). Content regions are flat, with hairlines.
- No literal sizes left in the UI code.

### Phase 3: graph navigation and link paths
- **Minimap**: overlay in the bottom-right corner, merged with the zoom controls.
  - Appears when the graph is bigger than the view. Toggle with ⇧⌘M / Ctrl+Shift+M.
  - The viewport rectangle can be dragged, and clicking jumps there.
  - Draws dots in type colours, risk in crimson and selection in yellow, with no labels.
  - The item and link counts move here, plus a selection count ("2 of 86 selected").
- **Link paths in hierarchical layouts**:
  1. Links attach to the top and bottom edges of items (left and right edges in the left-to-right
     layout), with ports spread across the edge so arrowheads don't stack.
  2. Each link is an S-curve that leaves and arrives vertically.
  3. A parent with 4 or more children in one sub-row gets a shared trunk. The trunk drops from
     the parent, runs along a horizontal bus in the gap between sub-rows, and short drops reach
     each child. Fan-in to a hub mirrors this. A link's label sits on its child's drop.
  4. A link that skips rows passes through a gap in each row it crosses (a reserved slot in the
     layout), never through items. This part comes last.
  - If an item is dragged out of its row, its links fall back to plain S-curves.
- **Links option** *Auto / Straight / Curved* in the *Layout ▾* menu.
- **Select ▾ menu** in the canvas tool row, the right-click menu and the command palette:
  - All, None and Invert.
  - Neighbours (repeat to grow by one hop), Parents and Children.
  - Leaves, Same type and Similar siblings (same type, same parent).
  - Path between selected items.
  - Bookmarked, Watch-list hits and Unreviewed.
- **Size by**: None / Links / Incoming / Outgoing. Size only, never colour, capped at 2.5×.
- **Pause layout** toggle in *Layout ▾*.
- **Inspector links**: collapsible *Incoming (N)* and *Outgoing (N)* sections, grouped by link type.
  "Show all in Table" replaces the cap of 60.
- **Types list**: a one-line description in each type's tooltip, the per-case count, and subgroups that collapse.
- The canvas tool row becomes `Layout▾ Select▾ Find Filter Size by▾ … Spotlight`.

### Phase 4: platform conventions
- **Dialog buttons**:
  - Cancel, then the primary button, on macOS and Linux. The primary button, then Cancel, on Windows. Right-aligned on all three.
  - Return presses the primary button and Esc cancels.
  - Clicking the backdrop closes a dialog only when nothing has been typed.
- **Window title**: "<case> — Bananalyst", with "• Edited" while a save is pending.
- **Menus**:
  - Shortcuts in a right-aligned column, written the platform's way.
  - "…" on items that ask for more input.
  - Settings and About where each platform expects them.
- **New shortcuts**:
  - ⌘/Ctrl+W closes the case.
  - ⌘/Ctrl+G and ⇧⌘G / Ctrl+Shift+G find next and previous.
  - ⌘/Ctrl +, − and 0 zoom (bare + and − stay).
- **Open Recent** comes from cases actually opened, and a `.bcase` file dropped on the window opens it.
- **Settings**: Esc no longer silently discards edits.
- **Confirmations** only for actions that can't be undone: removing a stored API key, forgetting a keyring entry.

### Phase 5: window layout
- **Toolbar**: a segmented control for the five views (⌘/Ctrl+1–5 unchanged). The repeated view title goes.
- **Hideable side panels**:
  - Sidebar: ⌃⌘S / Ctrl+Shift+S. Inspector: ⌥⌘I / Ctrl+Alt+I.
  - Their state is remembered.
  - The inspector collapses to a thin strip when nothing is selected.
- **Bottom panel** with Review Queue and Run log tabs. It never blocks the canvas and is always reachable.
- **Shorter status bar**: ` · ` separators, details in tooltips, Quiet mode always visible.
- **Theme toggle** moves to View and Settings. **Plugins** moves to the Tools menu.
- **Welcome screen** lists recent cases and hides actions that can't be used yet.

### Phase 6: appearance and accessibility
- Appearance: Match system / Light / Dark, with Match system as the default.
- A Reduce motion setting turns off layout animation and the fade-in of new items.
- Accessible names on every icon-only button, from the existing tooltip text.
- Esc or Ctrl+Tab moves keyboard focus out of the canvas.

## Verification (every phase)

- `cargo test` passes, including the new contrast tests and the core routing tests (no routed
  link path crosses an item's box).
- Screenshots regenerated (`cargo test -p bananalyst screenshots -- --ignored`) and compared before
  and after. A new hierarchical-layout screenshot is added.
- README, BUILD_LOG.md and the `docs/site` screenshots updated.
- The code compiles for Windows and Linux where those toolchains are available; if they aren't, the build log says so.

## Rough effort

About 3 weeks in total. Phase 3 is about 6–9 days of it.
