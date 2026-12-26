# Bananalyst: hand-off notes

Updated 2026-11-26 for whoever continues development. It covers everything on `master` through
commit `6198d88`: the cross-platform UI refresh, 50 entity types, card masking, and Milestones
**3A** (Starling Integrity Pack), **3B** (Local-First AI Assistant), **3C** (Modern Web
Preservation — WACZ, screenshots & outbound C2PA), and **4** (SIFT claim stress-testing, analyst
workflows, Claim canvas cards, Obsidian Vault & SVG exports). Read this first, then
`docs/design/cross-platform-ui.md` (the approved UI spec) and `BUILD_LOG.md` (per-milestone detail
and verification records).

---

## 1. The product and the person you are working with

Bananalyst is an **open-source, local-first OSINT investigation workbench** written in Rust
(eframe/egui). It runs on **macOS, Windows and Linux**. Investigators build a case as a graph of
entities (people, domains, wallets, accounts, …), run lookups and external tools against them,
attach evidence, and export reports that cite their sources. It is built by an OSINT investigator
for OSINT investigators.

How the project owner likes to work (keep doing this):

- **They are not a software engineer.** Explain outcomes in plain language; keep jargon out of
  summaries. They delegated git practice to the agent.
- **Approval gates.** For design changes: audit and options → written spec → explicit approval →
  code. Don't start a large change without a go-ahead. Small fixes and requested features can go
  straight ahead.
- **Verify, don't assume.** Every change so far came with tests, a clean build and regenerated
  screenshots that were actually looked at. The screenshot check has caught real bugs (see §8).
- **Never merge to `master` or push without asking.** Commit on a feature branch.
- **Privacy.** Never send the owner's personal details to an external service. Never commit the
  private files listed in §9.

---

## 2. Repository state

| Item | State |
|---|---|
| `master` | Updated with Milestones 3A–4, Waves 1–3 OSINT Expansion (`9c48a1c`), and **v1.0.0 Public Open-Source Release Prep** (`milestone-5-release-prep`). Clean zero-private-history branch `public-main` ready for public GitHub push. |
| Merged branches | `ui-refresh`, `milestone-3a-integrity`, `milestone-3b-assistant`, `milestone-4-workflows`, `milestone-3c-web-preservation`, `milestone-5-free-osint`, `milestone-5-wave2-osint`, `milestone-5-wave3-osint` — all merged into `master`. |
| Remote | Nothing has been pushed during this work (push **`public-main`** when publishing to a public remote so old local session files never enter public history). |
| Tests | **301 pass**, 0 fail, 13 opt-in ignored (live lookups incl. Waves 1–3, live headless browser capture, live tool installs, screenshots). `cargo clippy --workspace --all-targets -- -D warnings` has 0 warnings. |
| Toolchain | Rust 1.99 (Homebrew), egui/eframe 0.36, egui_kittest 0.36, egui-phosphor 0.14. |

### Recent milestones merged into `master` (since Nov 24)

- **Milestone 3A — Starling Integrity Pack (`5a96483`..`72bd141`):** Pure-Rust Ed25519 bundle &
  audit-log signing (private seed in OS Keychain), RFC 3161 timestamping for local files, individual
  evidence items, and bundle manifests (`sha256sums.tsr`), IPFS CIDv1 (`bafkrei…`) identifiers,
  inbound C2PA Content Credentials verification (`c2pa 0.72`, `rust_native_crypto`), hardened
  `bundle::verify_folder` / `verify.py` checks (symlinks, traversal, stripped signatures, duplicate
  keys), and Table yellow selection polish.
- **Milestone 3B — Local-First Citation-Locked AI Assistant (`68af6bf`..`b7ade75`):** Off and
  local-only by default; native Ollama NDJSON + OpenAI/Anthropic SSE streaming with cancellation;
  open-ended **Chat & Search** with concurrent passive multi-engine search (Google/Bing/Yahoo News
  RSS, Bing Web RSS, DuckDuckGo, GDELT 2.0, Wikipedia over per-case Tor/SOCKS5h proxy) and
  deterministic case-entity cross-matching; four **Evidence Tools** (extract entities/links, draft
  cited claims, propose lookup plan, translate evidence) with dynamic entity scoping; CSPRNG nonce
  prompt boundaries, verbatim + Trojan-quote verification, and indirect search-exfiltration gating.
- **Milestone 4 — SIFT Stress-Testing, Analyst Workflows & Exports (`27ce142`..`4bee9b1`):**
  Fresh-context **SIFT claim stress-tester** with clickable `E1`/`E2` source legends, prompt
  transparency, and hard Admiralty provenance ceilings; **Obsidian Vault** (YAML provenance +
  escaped `[[wiki-links]]`) and **Vector Canvas SVG** exports; **Money Flow** pan/zoom/curved
  parallel arcs and **Timeline** date/keyword filters; **Analyst Attestations**, configurable 50 MB
  file-capture cap, automatic OSINT lookup evidence linking, draggable/connectable **Claim cards**
  on the Canvas (with right-click SIFT menu), authority-seeded directed hierarchical layout with
  live Spacing re-layout and active layout label, and wrappable shrinking `Findings` panel.
- **Milestone 3C — Modern Web Preservation & Outbound C2PA (`67aec07`..`6198d88`):** Pure-Rust
  **WACZ 1.1.1** writer (ReplayWeb.page-compatible multi-member `WARC/1.1` + SURT CDXJ index +
  `pages.jsonl` + digests); zero-dependency headless Chrome/Brave/Chromium/Edge/Vivaldi CDP capture
  saving linked `.wacz`, full-page PNG screenshot, and searchable DOM text (zero-script raw HTTP
  remains the default); strictly offline pure-Rust **outbound C2PA** signing (`Save C2PA copy…` +
  auto-signed screenshots, preserving parent/AI ingredients); inline GPU-cached PNG/JPEG preview in
  the Evidence Inspector; and adversarial hardening against SSRF, WebRTC leaks, proxy failover,
  cookie leaks, and decompression bombs.

Earlier UI-refresh baseline commits (through Nov 24): `f758aef`..`208ff64` (UI refresh phases 1–6,
25 new entity types, card masking, TronScan/Solscan lookups, and canvas anchoring fix `740adf6`).

---

## 3. Build, run, test

```sh
cargo run -p bananalyst --release                                # the app
cargo clippy --workspace --all-targets -- -D warnings            # must stay 0 warnings
cargo test --workspace                                           # 300 tests; must all pass

# Screenshots (off-screen wgpu render to target/shots/*.png). The full set is slow
# (over an hour on this Mac); render only what you need:
SHOTS=finance,report-masked cargo test -p bananalyst screenshots -- --ignored
cargo test -p bananalyst screenshots -- --ignored                # all of them

# Live network & browser tests (opt-in, hit real services / local browser):
cargo test -p bananalyst-core --test live_lookups -- --ignored --nocapture
SOLSCAN_KEY=... cargo test -p bananalyst-core --test live_lookups live_tron_and_solana -- --ignored --nocapture
cargo test -p bananalyst-core --lib live_headless_browser_captures_js_dom_wacz_and_c2pa_screenshot -- --ignored --nocapture
```

- Demo cases for screenshots and manual checks come from `DemoOpts` (`crates/app/src/app.rs`,
  `DemoOpts::from_args`): demos `sample`, `large`, `infra`, `finance`, with options for the
  selected item, view, layout, theme, minimap, settings dialog and Review Queue.
- `BANANALYST_HOME` points the app's settings and data folder elsewhere (tests use
  `target/demo-home`, so tests never touch the real one).
- After any visible change, **render the relevant screenshot and look at it**. Copies for the
  website live in `docs/site/screenshots/`.

---

## 4. Code map

```
crates/core   (bananalyst-core: no UI; everything here is unit-testable)
  model.rs        EntityKind (50 kinds), labels/codes/groups/descriptions, refined(),
                  equivalents(), crypto_chain(), platform_account(), payment_service(),
                  accepts_item()/accepts_kind(), EvidenceKind::Attestation, CaseSettings
  extract.rs      Value detection in pasted text: checksums (Luhn, LEI, ISIN, IMO, ABA,
                  Base58Check, Monero), card brand + masking (mask_card, mask_cards_in)
  detect.rs       Paste detection: ranks candidates, marks guesses with sure=false
  case.rs         Case: entities, links, claims, attestations, related_evidence_for(),
                  citable_evidence(), audit log hooks, find_entity, watch_index, begin_run
  canvas.rs       Graph-level operations incl. selection tools (leaves, similar siblings,
                  grow, path between, bookmarked, watch hits, unreviewed)
  graph.rs        Force-directed layout, authority-seeded Sugiyama directed hierarchical
                  layout, circular/grid layouts, label placement, spacing presets
  route.rs        Routed links for hierarchical layouts (rows, ports, S-curves, trunks,
                  row-skipping gaps, looks_layered)
  theme.rs        Colour palettes + WCAG contrast tests (the colour rules are enforced here)
  net.rs          Shared HTTP client + per-case Tor/SOCKS5h proxy routing
  signing.rs      Ed25519 signing/verification (ed25519-dalek strict), Keychain seed,
                  pure-Rust RFC 8410 PKCS#8 + 2-cert X.509 v3 Ed25519 chain for C2PA
  cid.rs          Pure-Rust IPFS CIDv1 (raw codec + sha2-256 multihash -> bafkrei...)
  c2pa_check.rs   Inbound C2PA Content Credentials verification + offline outbound C2PA
                  signing (FirstHandBrowserScreenshot vs ExportedEvidenceCopy)
  tsp.rs          Hardened RFC 3161 DER TimeStampReq/response parser (files, evidence, bundles)
  bundle.rs       Evidence Bundle folder/zip export + verify_folder_with_key; verify_bundle.py
  capture.rs      Raw HTTP capture (default), local file capture (configurable 50 MB cap),
                  Analyst Attestations, rendered WACZ/screenshot/DOM-text capture storage
  wacz.rs         Pure-Rust WACZ 1.1.1 writer (multi-member WARC/1.1, SURT CDXJ, pages.jsonl)
  web_capture.rs  Isolated headless Chrome/Brave/Chromium/Edge/Vivaldi CDP engine over
                  loopback WebSocket (ephemeral profile, 3-layer SSRF & WebRTC/proxy guards)
  ai.rs           Local-first citation-locked AI assistant, Ollama/OpenAI/Anthropic streaming,
                  CSPRNG nonce boundaries, verbatim/Trojan-quote verifier, dynamic entity
                  scoping, and fresh-context SIFT claim stress-tester
  websearch.rs    Concurrent passive multi-engine search (News/Web RSS, DDG, GDELT, Wikipedia)
  lookup/         Built-in lookups: Lookup trait, LookupSpec, Draft, RawEvidence
    offline.rs      Tier A offline standards decoder (VIN, IMO/MMSI, IBAN, BIC, bank code, card, phone, ISIN, Monero)
    assets_geo.rs   NHTSA vPIC (VIN), ADSBdb (aircraft), OpenStreetMap Nominatim (geocoding)
    corporate.rs    US SEC EDGAR, EU VIES (VAT), OpenFIGI v3 (ISIN)
    cyber.rs        CVE intelligence (NVD + EPSS + CISA KEV), CIRCL Hashlookup, RIPEstat (ASN/BGP/abuse)
    chain.rs        Bitcoin (mempool.space) + Ethereum (Blockscout); flow(), with_props()
    chain_ext.rs    Smart contract (Blockscout + Sourcify) + zero-key Solana Public RPC
    tron_sol.rs     TronScan (Tron + Tether) and Solscan (Solana + Tether)
    transfers.rs    What one transaction moved: totals per address and asset (Ethereum, Tron, Solana)
    identity.rs     Public profiles (GitHub + Bluesky) and Email profiles (Gravatar SHA-256 + Ubuntu HKP PGP)
    sources.rs      GLEIF (org/LEI/company_number), OpenSanctions, ThreatFox, Shodan InternetDB; dns/doh/rdap/crtsh/wayback
    mod.rs          Registers every built-in lookup (33 total; 32 passive, 1 active DNS)
  export.rs       STIX 2.1, GraphML, CSV, Obsidian Vault export, Vector Canvas SVG export
  report.rs       Markdown report + asset MIME/extension mapping; pdf.rs text-only PDF writer
  sample.rs       Fictional demo cases: sample, large, infrastructure(), finance()
crates/core/tests   one file per area (entity_types, routing, selection, lookups_tron_sol,
                    bundle_export, c2pa, ai_assistant, quiet_mode, tools, …)

crates/app    (bananalyst: the egui front end)
  main.rs         entry point; screenshot list; accessibility + canvas-anchor tests
  app.rs          App state, Action enum, DemoOpts, export paths, card-masking, image_preview cache
  layout.rs       menu bar, toolbar, sidebar (Types list), status bar, bottom panel
  canvas.rs       graph drawing, draggable/connectable Claim cards, active layout label,
                  live spacing re-layout, minimap, Size by, link routing hookup
  inspector.rs    Evidence/Entity/Claim Inspector (inline GPU-cached PNG/JPEG preview,
                  WACZ hint, Save C2PA copy, RFC 3161 request, CIDv1, SIFT trigger)
  findings.rs     Findings tab (Questions, Hypotheses, Claims, inline 3-way source adder;
                  wraps cleanly down to 260 px width)
  assistant.rs    AI Assistant tab (Chat & Search, Evidence Tools, SIFT cards with E1/E2 legends)
  views.rs        Table, Timeline (date/keyword filters), Money Flow (pan/zoom/curved arcs), Report
  dialogs.rs      every dialog; Capture (RawHttp default vs RenderedWacz), New claim, Settings
                  (AI, Tor/SOCKS5h proxy, capture browser override, file cap), Export, About
  style.rs        design tokens (style::text, style::tokens), icons (kind_icon),
                  platform shortcut text (keys(), CMD/SHIFT_CMD/OPT_CMD), button helpers
  prefs.rs        app settings (appearance, reduce motion, recent cases, panel visibility,
                  text size, capture_browser_path, AI settings, KNOWN_KEYS)
```

---

## 5. Rules that must not break

From the approved spec and adversarial security reviews; several are enforced by tests.

1. **Colours mean one thing each.** Crimson = risk / watch-list. Teal dashed outline =
   unreviewed. Blue "AI:" = AI-generated. Plain = confirmed. **Banana yellow = selection, the
   primary button, and Quiet mode ON only.** Other "on" states use the neutral `control_on`.
2. **WCAG 2.1 AA contrast** in light and dark (`crates/core/src/theme.rs` tests).
3. **Atkinson Hyperlegible Next + Mono** fonts (legibility of hashes and look-alike characters).
   Every character drawn must exist in the bundled fonts; the test
   `every_character_in_the_interface_has_a_glyph` checks it. Use Phosphor glyphs for ⇧ ⌥ ⌫ →.
4. **Undo and autosave, not "Are you sure?"** Confirm only things that can't be undone
   (removing a stored API key, forgetting a keyring entry).
5. **Every icon-only button has an accessible name** (`style::icon_button` / `style::name`;
   test `every_button_has_a_readable_name`).
6. **No literal sizes in UI code.** Use `style::text::*` and `style::tokens::*`.
7. **Cross-platform only.** No macOS-only code paths (no native menu bar, vibrancy, SF Symbols,
   etc.). Dialog button order and shortcut text follow each platform.
8. **Data compatibility.** Old cases must load unchanged. New entity types are additive; unknown
   types load as "Other" (`#[serde(other)]`). Existing items are never silently re-typed.
9. **Provenance.** Everything an item came from is recorded; the audit log records the type that
   is actually stored (refine before logging).
10. **Quiet mode, fail-closed proxy & SSRF defense.** Every lookup, tool, web search, and capture
    must obey `Quiet mode` (`Case::check_quiet` / `CaptureTicket`). Zero-script raw HTTP stays the
    default capture mode; rendered headless browser capture is explicit opt-in. Proxy settings parse
    fail-closed (rejecting `,direct://` failover lists and argv credentials); Tor `socks5h://`
    enforces remote DNS (`MAP * ~NOTFOUND`) and disables non-proxied WebRTC UDP. Headless CDP
    capture blocks loopback, RFC 1918 LAN, link-local (`169.254.169.254`), CGNAT (`100.64/10`), and
    octal/hex/dword/shorthand IPv4 SSRF tricks across URL validation, CDP `Fetch.requestPaused`,
    and post-DNS `remoteIPAddress`, and strips `Authorization`, `Cookie`, and `Set-Cookie` from
    archived WARCs and headers.
11. **Cryptographic & C2PA provenance honesty.** Outbound C2PA signing is strictly offline in-memory
    (`tsa_url = None`, never bypassing Tor or Quiet mode). First-hand browser screenshots sign as
    `c2pa.created` (`screenCapture`), while exported copies of existing evidence sign as
    `c2pa.published` with the original embedded as a parent ingredient so `trainedAlgorithmicMedia`
    AI flags can never be laundered into `digitalCapture` (and `mask_cards` is respected). Inbound
    C2PA strictly distinguishes `"trusted"` from `"untrusted_signer"` and `"invalid"`. Bundle
    verification (`bundle.rs` and `verify.py`) fails closed on missing/stripped signatures,
    symlinks, path traversal, unknown fields, and duplicate JSON keys.
12. **Citation-locked AI provenance & anti-exfiltration.** AI is off by default and
    `local_models_only = true` by default (plaintext `http://` only on strict loopback
    `127.0.0.1`/`localhost`/`[::1]`; `https://` with zero redirects for remote endpoints).
    Untrusted evidence, search snippets, metadata, and prior turns are wrapped in per-request
    CSPRNG nonce boundaries; AI proposals must pass verbatim quote and Trojan-quote checks against
    `case.blobs`; model-initiated web searches on non-search prompts pause for human approval; SIFT
    claim stress-tests run in an isolated fresh context with a hard Admiralty provenance ceiling
    and remain strictly advisory; AI-generated items keep permanent `AI` badges and report
    disclosures even after human confirmation.
13. **Decompression & file-size bounds.** Inline image previews verify pixel count (≤ 16 MP) and
    decoded buffer size (≤ 64 MB) *before* allocating; single CDP subresources cap at 10 MB; local
    file captures default to 50 MB (configurable per case with a warning when extended).

---

## 6. What changed: the UI refresh (spec phases 1–6)

Spec: `docs/design/cross-platform-ui.md`. It uses Apple's Human Interface Guidelines for
structure and visual discipline, with Windows/Linux conventions where they differ.

### Phase 1: fixes
- Two-tone selection ring (yellow outer, thin dark inner) so selection is visibly yellow in both
  themes; selected links get a yellow casing.
- Selected table rows, striped rows and hover are now three distinguishable colours.
- Spotlight never fades risk markers; faded items stay at 3:1 contrast or better.
- Unreviewed items get a teal dashed outline (matches the README).
- Quiet mode shortcut moved off ⇧⌘Q (macOS Log Out) to **⌥⌘Q / Ctrl+Alt+Q**.

### Phase 2: tokens and fonts
- Fonts: Atkinson Hyperlegible Next (5 faces) + Mono, SIL OFL.
- Closed type scale (`style::text`), 4-point spacing grid, radii, strokes and elevations
  (`style::tokens`). No literal sizes remain.
- Flat regions separated by hairlines; shadows only on floating surfaces.
- Yellow restricted to selection / primary button / Quiet ON.

### Phase 3: graph navigation and routed links
- **Select ▾** menu (canvas tool row, right-click, command palette): All/None/Invert,
  Neighbours/grow, Parents/Children, Leaves, Same type, Similar siblings, Path between,
  Bookmarked, Watch-list hits, Unreviewed.
- **Minimap** bottom-right with zoom controls and counts; ⇧⌘M / Ctrl+Shift+M.
- **Routed links** in hierarchical layouts (`core::route`): edge ports, S-curves, shared
  trunks when a parent has 4+ children in one row (and mirrored fan-in), row-skipping links pass
  through gaps. *Links: Auto / Straight / Curved* in Layout ▾. Auto uses routing only when items
  really sit in rows (`looks_layered`).
- **Size by** (links / in / out, log scale, ≤2.5×), **Pause layout**, inspector links grouped
  by type with "Show all in Table", Types list with descriptions, counts and collapsible groups.

### Phase 4: platform conventions
- One dialog button row: Cancel → primary on macOS/Linux, primary → Cancel on Windows;
  Return = primary, Esc = cancel; clicking outside closes only if nothing was typed.
- Window title "<case> — Bananalyst" with "• Edited".
- Menus with a right-aligned shortcut column, "…" on items that ask for input, Open Recent,
  Find next/previous (⌘G/⇧⌘G), canvas zoom (⌘+ ⌘− ⌘0), interface text size (⌥⌘+ etc.),
  close case (⌘W), About.
- Dropping a `.bcase` file on the window opens it.

### Phase 5: window layout
- Toolbar segmented control for the five views (Canvas, Table, Timeline, Money Flow, Report).
- Sidebar (⌃⌘S / Ctrl+Shift+S) and inspector (⌥⌘I / Ctrl+Alt+I) can be hidden, and the choice
  is remembered; the inspector folds to a thin strip when nothing is selected.
- Bottom panel with **Review Queue** and **Run log** tabs (⇧⌘R), never blocking the canvas.
- Shorter status bar ("Saved · Quiet off · Audit ✓ 39 · Results → canvas (50)").

### Phase 6: appearance and accessibility
- **Match system / Light / Dark** (default Match system), plus a toolbar button that cycles
  them (monitor / sun / moon icons; restored at the owner's request).
- **Reduce motion** setting.
- Accessible names on all icon buttons; keyboard focus can leave the canvas (Ctrl+Tab, or Esc
  with nothing selected).

### After the spec: canvas anchoring fix (`740adf6`, on `ui-refresh` only)
- Problem: selecting an item opened the inspector, the canvas narrowed, and every item slid
  left by half the inspector width (the view is centred on the canvas).
- Fix: `CanvasState::last_center`; when the canvas centre moves, the pan is adjusted so items
  keep their screen position. Applies to sidebar/inspector toggles and window resizes.
- Test `opening_a_side_panel_does_not_move_items_on_the_canvas` (fails without the fix: 185 px
  jump).

---

## 7. What changed: entity types, lookups and card masking

There are now **50 entity types**. The authoritative list of codes is in `PLUGIN_PROTOCOL.md`
(verified complete against `EntityKind::ALL`).

### 7.1 New types (25)

| Group | New types (code) |
|---|---|
| Identity and contact | `facebook_account`, `instagram_account`, `tiktok_account`, `youtube_account`, `google_account`, `x_account`, `wechat_account` |
| Money: crypto | `bitcoin_address`, `ethereum_address`, `tether_address`, `solana_address`, `tron_address`, `monero_address`; `crypto_address` kept and relabelled **Other crypto address** |
| Money: finance | `swift_bic`, `bank_code` (ABA, sort code, BSB, IFSC), `payment_card`, `payment_account` (PayPal.me, Venmo, Cash App, Wise, Revolut), `exchange_account`, `smart_contract`, `security` (ISIN) |
| Organisations | `company_number`, `lei`, `tax_id` (VAT/EIN/TIN) |
| Assets | `real_estate` (Property), `vessel` (IMO/MMSI), `aircraft`, `vehicle` (VIN), `reference_number` |

Each has a label, plural, group, one-line description and a Phosphor icon (`style::kind_icon`).
Phosphor has no Tether/Solana/Tron/Monero logos, so those use generic icons and the label always
names the chain.

### 7.2 How typing works (important for anyone adding types)

- **`EntityKind::refined(value)`** returns the most specific type for a value: e.g. a crypto
  address that is `0x`+40 hex → Ethereum; a Facebook/Instagram/X/TikTok/YouTube profile URL →
  that platform's account (posts, reels, searches stay URLs). It is applied **where items are
  created** (typing, paste, import, lookup and tool results) and **before** the audit entry.
- **`EntityKind::equivalents(value)`** lists the types treated as the same item. `find_entity`
  and `watch_index` use it, so an address stored in an old case as "crypto address" is found
  when added as "Bitcoin address" (no duplicate), and old watch-lists still match.
- **`model::accepts_item` / `accepts_kind`** decide which lookups apply to an item: the lookup
  accepts the item's type or an equivalent, and a tool that accepts `crypto_address` takes every
  chain.
- **Detection** (`extract.rs`, `detect.rs`): checksum-validated values are sure; format-only
  matches (Solana, VIN, $cashtag) are offered as guesses (`sure=false`) and the type chip
  corrects them in one click. **Tether is never inferred** (USDT lives on many chains; the
  analyst chooses). Card numbers are detected before phone numbers. `extra_props` adds the
  chain, bank-code scheme, card brand or payment service as properties.

### 7.3 Card masking for reports

- The case always keeps the **full** card number (investigators need it).
- "**Mask card numbers**" (on by default; Report view and Export dialog) shows cards as
  **`411111XXXXXX1111`** (first 6, last 4) in the report, PDF, STIX, GraphML and CSV. The audit
  log records `cards_masked`. The Evidence Bundle keeps full numbers (it is the verifiable copy).
- Only numbers passing a card network's prefix, length and Luhn check are masked, so IBANs,
  IMEIs, phone numbers and order numbers are left alone (tested).
- The mask character is `X` by the owner's choice. It must never be a Markdown character: `*`
  was swallowed by the report renderer and showed "4111111111". A test guards this.
- Code: `extract::mask_card`, `mask_cards_in`, `card_brand`; `App::mask_cards`,
  `App::for_report()`. The inspector shows "Visa · in reports: 411111XXXXXX1111".

### 7.4 New lookups

| Lookup id | Accepts | Key | Returns | Status |
|---|---|---|---|---|
| `tron-address` (TronScan) | Tron, Tether | none needed (optional `TRON-PRO-API-KEY`) | TRX balance, public address tags (e.g. exchange wallets), TRC-20 balances, USDT/TRC-20 and TRX transfers with both sides, into Money Flow | **Verified live** |
| `solana-address` (Solscan Pro v2) | Solana, Tether | **required** (`token` header) | SOL balance and transfers | Parser tested on the documented format; **not verified live** (no key available) |

Settings → API keys lists `tronscan` and `solscan`, each with a "Test connection" button.
The Bitcoin and Ethereum lookups now accept only their own chain and check the address really is
that chain. GLEIF accepts LEI items.

### 7.5 Exports

- STIX 2.1: platform accounts are `user-account` with `account_type`; the new financial/asset
  types export as `x-bananalyst-entity`.
- GraphML and CSV carry the new codes.

### 7.6 Demo data

All fictional (`sample::*`), using reserved example domains, documentation IP ranges and standard test
numbers: `sample` (any unrecognised name; Harbor Lane), `large` (600 items), `infra` ("Northwind Relay"), `finance` ("Meridian Freight
Ltd": company number, VAT, the textbook UK IBAN, SWIFT, the Visa test card 4111…, a PayPal.me
link, USDT's Tron contract, an IMO example).

---

## 8. Lessons the tests taught (keep these habits)

- **Prove a test can fail.** Several tests passed vacuously at first: routing tests only
  sampled segment ends; the accessibility test could pass by finding no buttons; a "skips a row"
  fixture never skipped one. Each now has a control (a deliberately bad input that must fail) or
  a minimum count. The canvas-anchor test was checked by disabling the fix.
- **Look at the screenshots.** They caught: a hierarchical setting leaking into the force-layout
  demo; empty-box glyphs for ⇧ ⌥ ⌫; the card mask vanishing in the Markdown report.
- **Refine before logging**, or the audit log disagrees with the stored type.
- egui details: Shift variants of shortcuts must be checked before plain ones (egui ignores extra
  Shift); with ⌥ held, read the physical key (⌥= types ≠). The kittest harness needs the fonts
  installed on the first frame.

---

## 9. Files that must never be committed

`.gitignore` only covers `/target`, `/.cargo-home` and `*.bcase`, so stage files **by name**,
never `git add -A`. Do not commit:

- `.DS_Store` (anywhere), `.gemini/`
- `*.mtgl` (the owner's Maltego graphs) and `inspiration/` (Maltego screenshots, reference only)
- Logs and agent/session files: `agent-session.jsonl`, `build-activity.log`,
  `bananalyst-run-log-*.log`, `craft.json`, `feed.json`, `usage.json`, `questions.json`,
  `inbox/`, `checks/`, `pinned/`, `attachments/`
- `investigation.cany/` (a separate investigation workspace)

Some of these are already tracked from before and show as modified; leave them out of commits.
Adding a proper `.gitignore` is a reasonable small task, but ask first.

---

## 10. Open items and suggested next steps

Not blocking; roughly in priority order.

1. ~~Merge `ui-refresh`, `milestone-3a-integrity`, `milestone-3b-assistant`, `milestone-4-workflows`, and `milestone-3c-web-preservation` → `master`~~ Done.
2. ~~Wave 1 Free OSINT Lookup Expansion (`milestone-5-free-osint` → `master` at `8aa4606`)~~ Done.
3. ~~Wave 2 OSINT Expansion (`milestone-5-wave2-osint` → `master` at `a335d0a`)~~ Done.
4. ~~Wave 3 Free OSINT Sweep (`milestone-5-wave3-osint` → `master` at `9c48a1c`)~~ Done.
5. ~~Public Open-Source Release Prep — `v1.0.0` (`milestone-5-release-prep` + clean `public-main`)~~ Done:
   - Risky Business Solutions attribution & `v1.0.0` licensing clarity (`README.md`, `Cargo.toml`,
     Welcome screen footer, `Help > About`).
   - Refreshed `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/site/OVERVIEW.md`, and updated
     `1.0.0` screenshots in `docs/site/screenshots/`.
   - Cross-platform **GitHub Actions CI & release workflows** (`.github/workflows/ci.yml` and
     `.github/workflows/release.yml` producing macOS `.dmg`, Linux `.deb`/`.AppImage`, Windows
     `.msi`/`.zip`, and `SHA256SUMS.txt`).
   - Non-destructive repository hygiene: expanded `.gitignore`, untracked private/session files via
     `git rm --cached` without deleting local files, and created clean `public-main` branch with zero
     private files in commit history.
4. **Verify Solscan live** once a key is available (`SOLSCAN_KEY=… live_tron_and_solana`).
5. **Dense rows at low zoom** can still overlap pills (pre-existing; label placement turns some
   labels into dots).
6. **Settings in the macOS application menu** would need a native menu bar, out of scope by
   design (cross-platform). Settings stays in Tools.
7. **Screen-reader access to individual canvas items** was deferred to its own spec.
8. The full screenshot run is very slow (over an hour). Use `SHOTS=`; profiling the
   large-board shots would help.

---

## 11. Where to read more

| Document | What it holds |
|---|---|
| `docs/design/cross-platform-ui.md` | The approved UI spec, invariants, non-goals |
| `BUILD_LOG.md` | Per-phase tables (problem → cause → change) and verification records |
| `README.md` | User-facing features, types list, lookups, card masking |
| `PLUGIN_PROTOCOL.md` | Plugin/tool protocol and the full list of 50 type codes, refinement rule |
| `EVIDENCE_BUNDLE.md` | Evidence bundle format |
| `docs/site/OVERVIEW.md` | Website overview and screenshots |
