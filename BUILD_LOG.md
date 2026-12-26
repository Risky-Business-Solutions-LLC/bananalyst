# Build log

Every design decision for Bananalyst, with the public source it relied on. This is an original
design. No commercial investigation or link-analysis product was studied, inspected or imitated,
and all feature, panel and file names come from the project brief.

Sources consulted: the project brief and the person's wireframe (`reference/picture-1.png`), the
public standards and specifications named below (each listed with its link in `REFERENCES.md`, and
cited here by its key in square brackets), and the public documentation of the libraries
used. Library documentation was read from the crates' own source and doc comments, downloaded into
the project folder (`app/.cargo-home`, not committed).

## Phase 1 — 2026-11-06

### Stack and structure
| Decision | Why / source |
| --- | --- |
| Rust workspace: `crates/core` (no UI: model, crypto, lookups, export) and `crates/app` (desktop UI). | Brief: one native Rust app, arm64 first, Linux/Windows kept possible. Keeping all logic in a UI-free crate makes it testable and portable. |
| UI with `egui`/`eframe` 0.36 (MIT/Apache-2.0). | Pure Rust, immediate mode, runs on macOS/Linux/Windows, AccessKit screen-reader support built in. Pinned to 0.36 because the icon crate `egui-phosphor` 0.14 targets it. Docs: crate docs. |
| `ureq` 3 HTTP client with rustls, **gzip disabled**. | Blocking and simple for worker threads; with no `Accept-Encoding` the server sends bytes that are hashed exactly as received. Docs: crate docs. |
| `hickory-resolver` 0.26 for DNS, using the system resolver configuration. | RFC 1034/1035 record types A, AAAA, CNAME, MX, NS, TXT, PTR. |
| `rayon` thread pool sized to the CPU count for lookups. | Brief: lookups run in the background on all cores. |
| Fonts: Atkinson Hyperlegible (SIL Open Font License 1.1, Braille Institute), bundled in `crates/app/assets/fonts` with `OFL.txt`. Icons: Phosphor Icons (MIT) via `egui-phosphor` (MIT/Apache-2.0). | Brief: open-licensed icon set, licence recorded. The font was chosen for legibility (WCAG). Downloaded from the Google Fonts repository (`ofl/atkinsonhyperlegible`). |
| Licence AGPL-3.0-or-later; text from [AGPL-3.0]. | Brief. |

### Data model (`crates/core/src/model.rs`, `case.rs`)
| Decision | Why / source |
| --- | --- |
| Case → Questions → Hypotheses ← Claims (supports/weakens) → Evidence → Sources; Entities and Relationships underneath. | Brief: "the unit of work is the finding". |
| Every entity and relationship keeps a **list** of provenance records (first = origin). Each records method (lookup id and version, run id, inputs, contacted target or not; or human; extraction with evidence id, byte span and quote; AI with provider, model, prompt hash and citations; plugin with manifest hash; import), time, analyst, SHA-256 of the raw data and evidence ids. | Brief: provenance on every item; [Berkeley Protocol], chapters on preservation and verification: record how, when and by whom each item was collected. |
| Each property value points at the provenance record that set it. | Traceability down to individual values, not just items. |
| Review status unreviewed / confirmed / rejected, with who and when. | Brief. |
| Grading: source reliability A–F and information credibility 1–6, default F6 ("cannot be judged"). | [Admiralty code]. F6 means "not graded yet", the honest default. |
| Claims use the seven estimative terms with numeric ranges: almost no chance 1–5 %, very unlikely 5–20 %, unlikely 20–45 %, roughly even chance 45–55 %, likely 55–80 %, very likely 80–95 %, almost certainly 95–99 %. | [ICD 203] (Analytic Standards), public, which the brief's "standard estimative language" refers to. |
| A claim must cite at least one piece of evidence. | Brief: every finding traceable to its source. |
| AI-generated = first provenance record is `Ai`, which requires citations. Permanent marker, independent of review status. | Brief. AI functions themselves are a later phase; the model is in place. |
| Relationships carry optional `occurred_at`, `valid_from/until` and `amount {value as decimal string, asset}`. Watch-lists are in the model and highlighted everywhere. | Later Timeline / Money Flow / blockchain phases need these without a format change. Decimal strings avoid floating-point loss. |
| Every struct uses serde defaults; unknown entity, evidence and source kinds read as `Other`; an `extensions` map is reserved. | Forward and backward compatible files, so later phases need no rework. |
| Entities are de-duplicated by kind + normalised value; a second sighting adds provenance. | Avoids duplicate nodes; keeps every source. |

### Review Queue
| Decision | Why / source |
| --- | --- |
| Lookups return *proposed* items. They land in the Review Queue grouped by run; accept, reject, accept/reject a group, or all. Accepted items join the case as **unreviewed**. | Brief. Accepting into the case and confirming the facts are kept separate. |
| The raw responses of a run are kept as evidence even if every result is rejected. | A record that the lookup ran and what it returned is part of a defensible trail (Berkeley Protocol: preserve what was collected). Listed as an open question. |
| Results are applied in the lookup's order, so an entity exists before results that link to it. | Simple and predictable. |

### Encrypted case file (`casefile.rs`)
| Decision | Why / source |
| --- | --- |
| One file per case. XChaCha20-Poly1305 AEAD with a 24-byte random nonce on every save; the 71-byte header is the associated data. | RFC 8439 (ChaCha20-Poly1305) and the XChaCha20 construction (draft-irtf-cfrg-xchacha); random nonces are safe at 192 bits. Crate `chacha20poly1305` (RustCrypto). |
| Key from the passphrase with Argon2id, 64 MiB, 3 passes, 4 lanes, 16-byte salt. | RFC 9106 §4, second recommended option. Crate `argon2`. Bounds on header parameters stop a hostile file from demanding unbounded memory. |
| Raw bytes (responses, captures, tokens) stored inside the encrypted file, content-addressed by SHA-256; every hash is recomputed on open. | Brief: one encrypted file; validate every file on import. |
| On open: magic, version, lengths, blob hashes, audit chain, unique ids and every reference are checked before the case is shown. | Brief: validate every file on import. |
| Atomic save (write a temporary file next to it, then rename). Autosave every 20 s while there are changes. | No half-written cases after a crash. |
| The derived key stays in memory (wiped on drop) while a case is open. | Saving does not repeat the slow key derivation. |
| The lookup cache is held inside the case (request → evidence), not on disk in the clear. | Brief: local cache, while keeping case data encrypted at rest. |

### Audit log (`audit.rs`)
| Decision | Why / source |
| --- | --- |
| Append-only list, entries only added through `append`; SHA-256 chain with a domain-separation prefix `bananalyst-audit-v1\n` over canonical JSON (sorted keys). Times stored as RFC 3339 text so they hash the same everywhere. | Brief. Canonical form matches RFC 8785 for the value types used. |
| Note edits log a hash and length, not the text. | Keeps the log small and shareable without copying analyst notes into it. |
| Blocked attempts (Quiet mode) are logged. | An auditor can see what was *not* done and why. |

### Extractors (`extract.rs`)
| Decision | Why / source |
| --- | --- |
| Emails, URLs, domains, IPv4, IPv6 (validated by the standard library parser), international phone numbers (`+` and 8–15 digits), IBANs, Bitcoin, Ethereum, MD5/SHA-1/SHA-256/SHA-512, CVE IDs. | Brief. E.164 (ITU-T) for the phone length limit; CVE ID syntax from cve.org. |
| IBAN: ISO 13616 mod-97 check and country lengths for common countries. | ISO 13616 / ECBS IBAN registry (public length table). |
| Bitcoin: Base58Check (versions 0x00 and 0x05), Bech32 for v0 and Bech32m for v1+ with checksum. | BIP 173, BIP 350. |
| Ethereum: mixed-case addresses must pass the EIP-55 checksum (Keccak-256). | EIP-55. |
| Defanged input is read (`hxxp`, `[.]`, `(.)`, `[@]`, `[dot]`, `[at]`). | Common practice in threat-intelligence reports. |
| File names (`invoice.pdf`, `payload.exe`) are not proposed as domains; digit-only hex runs are not hashes; a 40-hex string after `0x` is an address, not a SHA-1. | Fewer false positives in the Review Queue. |
| Each result keeps its byte span and a quote around it; extraction provenance points at the pasted-text evidence. | Traceability. |

### Lookups (`lookup/`)
| Decision | Why / source |
| --- | --- |
| Each lookup declares `contacts_target` and a plain-language contact note. The single gate `Case::check_quiet` is used by lookups, plugins and capture, and the engine only starts work with a ticket that gate issued. | Brief: Quiet mode. |
| **DNS: contacts target = yes.** | The recursive resolver forwards queries to the domain's authoritative name servers, which a target may run and log. Conservative choice; open question. |
| RDAP: server found through the IANA bootstrap files `dns.json`, `ipv4.json`, `ipv6.json`; queries `domain/<name>` and `ip/<address>`; reads handle, status, events, nameservers, secureDNS, entities with roles, jCard `fn`/`org`/`kind`/`email`/`tel`/`adr`, `publicIds` (IANA Registrar ID), and `cidr0_cidrs` when present. Redacted values are skipped. | [RFC 9224] (bootstrap), [RFC 9082] (query format), [RFC 9083] (response format), [RFC 7095] (jCard). Contacts registries, not the target. |
| crt.sh: `?q=%.<domain>&output=json`; uses `id`, `issuer_name`, `common_name`, `name_value`, `not_before`, `not_after`. Names grouped with first/last dates, certificate counts and issuers; at most 1 500 proposed (full list stays in the evidence); one request per 5 s. | crt.sh's JSON output (public, informal); RFC 6962 for certificate transparency. The interval is politeness to a shared free service. |
| Wayback: the availability API twice, closest to now and with `timestamp=19960101` for the earliest copy. | [Wayback API]. |
| Per-source rate limits shared across threads; health per source shown in the sidebar (ok / rate-limited / error / blocked by Quiet mode). HTTP 429 is reported as rate-limited. | Brief. |
| Response size limit 32 MiB for lookups, 100 MiB for captures; 60 s timeout; at most 5 redirects; only `http`/`https`. | Untrusted input; brief: treat collected content as untrusted. |

### Capture and integrity (`capture.rs`, `tsp.rs`)
| Decision | Why / source |
| --- | --- |
| Capture fetches the page itself (no scripts, no rendering) and stores URL, final URL, status, all headers, retrieval time, SHA-256, size and media type. A web capture contacts the target, so Quiet mode blocks it; file capture is local. | Brief; Berkeley Protocol (capture with metadata and hash at collection time). |
| RFC 3161: DER `TimeStampReq` (v1, SHA-256 imprint, 64-bit nonce, certReq) built by hand; response status, imprint, nonce, serial and genTime are read; the full token is stored. Signature-chain verification is left to `openssl ts -verify` (documented). | [RFC 3161] §2.4. Avoids a large ASN.1/CMS dependency in Phase 1. |
| **C2PA not in Phase 1.** `Evidence.c2pa` is reserved. | [c2pa-rs] needs a signing identity and trust decisions that are open questions; the field means no rework later. |
| Content is only ever shown as plain text with control and bidirectional-override characters removed; binary content isn't shown at all; addresses can be copied, not opened. | Brief: never render remote HTML; treat collected content as untrusted. |

### Evidence Bundle (`bundle.rs`, `report.rs`)
| Decision | Why / source |
| --- | --- |
| Layout in EVIDENCE_BUNDLE.md: report, assets named by SHA-256, per-asset metadata, time-stamp tokens, case JSON, audit log, `sha256sums.txt` (works with `shasum -c`/`sha256sum -c`), `manifest.json`, README and a stdlib-only `verify.py`. Folder or zip. | Brief. |
| Per-asset metadata keys follow integrity-v2's attribute names (`sha256`, `md5`, `blake3`, `file_name`, `file_size`, `time_created`, `name`, `description`, `asset_origin_id`, `asset_origin_type`, `author` as schema.org, `project_id`), with metadata kept outside `assets/` so a folder sync of `assets/` sees only real files. | [integrity-v2] public docs `docs/attributes.md` and `docs/folder-preprocessor.md` (read for layout only; no code read, no integration). |
| The report lists only confirmed claims (under their question and hypothesis, with confidence) and confirmed entities, each footnoted to its evidence (title, kind, retrieval time, SHA-256, asset path, URL, time-stamp). Counts of what was left out are stated. | Brief: report from confirmed claims with footnotes to evidence. |
| Export writes `bundle_export_started` before building (so the bundled log records it) and `bundle_exported` with the manifest hash after writing. | Traceable exports. |

### Plugins (`plugin.rs`, PLUGIN_PROTOCOL.md)
| Decision | Why / source |
| --- | --- |
| JSON manifest + JSON Lines over stdin/stdout; program and args as an array; cleared environment; timeout and output limits; secrets passed in the request from the Keychain; results go to the Review Queue. | Brief. [JSON Lines]. |
| `run.command` is either a `PATH` program name or `./path` that must resolve inside the plugin folder. | No path tricks; no shell. |

### Board (`crates/core/src/graph.rs`, `crates/app/src/board.rs`)
| Decision | Why / source |
| --- | --- |
| Force-directed layout (after Fruchterman and Reingold, 1991) with grid-bucketed repulsion and an explicit box-separation pass; incremental, a few steps per frame; dragged nodes stay pinned; "Layout" unpins and re-runs. | Readable at 500+ nodes; a test lays out 600 nodes with zero overlapping boxes. |
| Labels are placed greedily by priority (selection, watch-list hits, groups, link count) and **never overlap**; a node whose label does not fit is drawn as a marker. | Brief. A test checks 400 dense candidates produce no overlaps. |
| Semantic zoom: full labels; compact labels below 70 %; markers only below 22 %, with labels only for important nodes. Relationship names appear on the selected item's links. | Brief. |
| "Group similar": five or more same-type leaf items hanging off one item fold into a group; click selects all, double-click opens it. | Brief: clustering of same-type groups. |

### Visual design, colour and accessibility (`theme.rs`, `style.rs`)
| Decision | Why / source |
| --- | --- |
| Layout from the person's wireframe: one labelled toolbar row, a left case sidebar (Questions, Views, Sources), the centre view with the Review Queue below it, a right Inspector with an Assistant tab, and a status bar. | Brief and wireframe. |
| Warm neutral greys; banana yellow (#F2C230) only for the app's own chrome (active toggles, primary buttons, selection). | Brief: original identity. |
| One colour per meaning: risk/watch-list = crimson (#B3203A light / #FF8A9A dark); unreviewed = teal (#00695F / #4FD2C2); AI-generated = blue (#2350C4 / #93B2FF). Accept/Reject buttons stay neutral, so red and green never get a second meaning. A test requires at least 40° of hue between any two meaning colours and the accent. | Brief: never the same colour for two meanings. |
| Each meaning also has a non-colour cue: dashed outline = unreviewed, "AI:" prefix, warning icon for watch-list hits, a stacked look for groups. | [WCAG 2.1 AA] SC 1.4.1 (Use of Color). |
| Automated contrast tests for both themes: text pairs ≥ 4.5:1, outlines and meaning colours against backgrounds ≥ 3:1. | [WCAG 2.1 AA] SC 1.4.3 and 1.4.11, relative-luminance formula from WCAG 2.1. |
| Every toolbar and icon button has a text label and a tooltip with its shortcut. | Brief. |
| Keyboard: ⌘K palette (commands, items, lookups on the selection, add a typed indicator), ⌘N/O/S, Shift-⌘V paste, Shift-⌘C capture, ⌘L run a lookup, ⌘E export, Shift-⌘Q Quiet mode, Shift-⌘L theme, ⌘1/⌘2 views, Shift-⌘A add item, ⌘, settings; on the Board F fits, +/− zoom, Tab/Shift-Tab move through items, Esc clears the selection. | Brief: keyboard-first. |

### Secrets and privacy
| Decision | Why / source |
| --- | --- |
| API keys in the macOS Keychain (Windows Credential Manager / Secret Service elsewhere) via `keyring` 4 (`v1` feature), service `org.bananalyst.api-keys`. Values are never shown or logged. | Brief. |
| Preferences file holds only theme, analyst name and panel visibility: no case names or paths. | Local-first; avoid leaking case details outside the encrypted file. |
| No telemetry; the only network traffic is the lookups, captures and time-stamp requests the analyst starts. | Brief. |

### Verification done in this round
* 82 automated tests pass (`cargo test`): data model, Review Queue, encrypted file, tamper detection, audit chain, extractors, Quiet mode, bundle export (folder and zip, including the independent Python checker), plugins (manifest validation, timeout, output limit, clean environment, no command injection, the example plugin), theme contrast, Board layout and label placement.
* Live run against the real services (`cargo test -p bananalyst-core --test live_lookups -- --ignored`) on `example.com` and a documentation-range IP address: DNS, RDAP (Verisign and RIPE through the IANA bootstrap), crt.sh and Wayback all returned results. This showed that a "null MX" record (RFC 7505) produced an empty name; that is now filtered out.
* Screens rendered off-screen (`cargo test -p bananalyst screenshots -- --ignored`) and compared with the wireframe.

## Phase 1, revision 2 — 2026-11-07: answers to the open design questions

The analyst answered the nine open questions. Each answer and how it was applied:

| # | Decision | How it was applied / source |
| --- | --- | --- |
| 1 | DNS stays blocked in Quiet mode; add a per-case opt-in "DNS via DNS-over-HTTPS resolver", labelled "Your IP is hidden, but the target's name servers may still see the query." | New lookup `dns-doh` (`lookup/doh.rs`): DNS wire-format queries (id 0, RD set) sent with HTTP GET `?dns=<base64url>` and `Accept: application/dns-message`, answers parsed as DNS messages; the raw response bytes are the evidence. It does not contact the target, so Quiet mode allows it, but `Case::begin_run` refuses it unless `settings.dns_over_https` is on. Resolver per case, [Quad9] by default, must be `https://`. Hidden from menus, the Inspector, the palette and the sidebar until the case opts in. RFC 8484; hickory-proto message encoding. |
| 2 | Keep raw responses of rejected runs; put them in a separate `rejected/` folder in bundles; per-case size cap. | `Case::rejected_only_evidence()` = lookup/plugin responses cited only by rejected results (no accepted item, claim or pending result cites them). Bundles write them to `rejected/assets/` and `rejected/metadata/` up to `settings.rejected_bundle_cap_mb` (default 100 MB, set in Settings, change logged); anything over is listed in `rejected/omitted.json` and stays in the case. `verify.py` and `verify_folder` check both metadata folders. |
| 3 | Stored grade stays F6; sources may suggest a grade (RDAP/registries B2), shown as unconfirmed until the analyst sets it; record who set each grade in the audit log. | `LookupSpec.suggested_grade` (RDAP: B2; plugin manifests: `suggested_grade`), copied to the run and source and onto accepted entities and relationships as `suggested_grading`, never into `grading`. Entities, relationships and evidence now record `graded_by`/`graded_at`. `grading_changed` audit entries carry `set_by`, `previous`, `suggested` and `from_suggestion`. Inspector: "Suggested by the source: B2 (unconfirmed)" with a "Use suggested grade" button, or "Set by … on …". |
| 4 | Optional Keychain storage of the case passphrase, off by default; generate a recovery key once at case creation and tell the user to store it. | **Case file container version 2**: a random 256-bit data key encrypts the payload; key slots hold it wrapped (XChaCha20-Poly1305) by Argon2id keys from the passphrase and from the recovery key; slots are bound to their kind and the KDF parameters, and the whole header is the payload's associated data. Recovery key = 160 random bits in Crockford base32 (`BNNL-XXXX-…`, typos O/0 and I/L/1 tolerated), shown once in a dialog that needs "I have stored it" before closing; audit entries `recovery_key_created` and `recovery_key_acknowledged` (never the key). Version 1 was never released, so it is not read. Passphrase in the Keychain: service `org.bananalyst.case-passphrases`, account = the case file's path; checkboxes in New case and Open (off by default), "Forget it" in Settings. [Crockford base32]. |
| 5 | No change now; chunked streaming encryption is required before any large-evidence or web-capture phase. | Recorded as a prerequisite. The whole-file AEAD stays for Phase 1. |
| 6 | C2PA (later phase): per-analyst signing key in the Keychain by default, optional organisation certificate, RFC 3161 time-stamp on every capture regardless. | Recorded for the C2PA phase; `Evidence.c2pa` stays reserved. |
| 7 | WACZ capture is a later phase: sandboxed headless browser, obeys Quiet mode, raw HTML kept as a fallback. | Recorded for the capture phase. |
| 8 | Add a "second reviewer confirmed" status to the data model and audit log now (no UI yet). | `ReviewStatus::SecondReviewConfirmed`, with `Review.first_by`/`first_at` keeping the first confirmation. `Case::set_second_review(item, reviewer)` requires a confirmed item and a different person, and writes `second_review_confirmed` under the second reviewer's name. `is_confirmed()` treats it as confirmed everywhere (report, Board, sidebar). No UI to set it yet; the Inspector and Table display it. |
| 9 | Per-case default country for phone extraction; national-format numbers come in as unconfirmed. | `settings.default_country` (ISO 3166 alpha-2, validated, change logged). `extract_with` reads national numbers for 33 countries: trunk-prefix "0" countries drop the 0, the North American plan needs 10 digits with separators, and countries without a trunk prefix need their exact length and a separator. Dates are excluded. Results carry `phone.format = national`, `phone.country_assumed = "<CC> (unconfirmed: check the country)"` and a marked quote. Calling codes from ITU-T E.164 assignments. |

The website likeness check run by the build tool is ignored by agreement with the analyst: there is no website target.

### Verification
* 97 automated tests pass (`cargo test`), including new tests for each decision (`crates/core/tests/decisions.rs`), recovery-key and changed-passphrase opening (`casefile.rs`), national phone numbers and DNS-over-HTTPS query encoding.
* Screens re-rendered and compared with the wireframe.

## Phase 1, revision 3 — 2026-11-06: cleanup and verification

No new features. Sources are now listed once, with links, in `REFERENCES.md`; this log cites them
by key (for example [RFC 9083]) and new entries do not paste links.

### Housekeeping
| Change | Why |
| --- | --- |
| Added `REFERENCES.md`: RDAP ([RFC 9082], [RFC 9083], [RFC 9224], [RFC 7095]), [Wayback API], [RFC 3161], [c2pa-rs] (repository and docs.rs), [integrity-v2] (bundle layout only), [WCAG 2.1 AA], [Berkeley Protocol], [Admiralty code], and every other standard cited above. Links already in this log were replaced by keys. | One place for sources; the analyst's request. |
| Moved the static project page and its screenshots from the project root to `docs/site/` (`docs/site/index.html`, `docs/site/screenshots/`); its links to the Markdown files now point two folders up. | Bananalyst is a desktop app; nothing should treat the project folder as a website. The app does not read either path. |

### Check of the nine answers from revision 2
Each answer was traced through the core model, the app and the tests.

| # | Answer | Status before this round | Action |
| --- | --- | --- | --- |
| 1 | DNS blocked in Quiet mode; labelled DoH opt-in | Complete: `dns` contacts the target and is blocked; `dns-doh` is refused until the case opts in, is hidden until then, and the Settings checkbox and every tooltip show the agreed label. | None. |
| 2 | Rejected runs kept, `rejected/` bundle folder, size cap | Complete: kept in the case, written under `rejected/` up to the cap, overflow in `rejected/omitted.json`, checked by `verify.py` and `verify_folder`, documented in `EVIDENCE_BUNDLE.md`. | None. |
| 3 | F6 default; suggested grades shown as unconfirmed; who set a grade logged | Complete: RDAP and plugin `suggested_grade` stored as `suggested_grading` only; Inspector shows "(unconfirmed)" and "Use suggested grade"; audit `grading_changed` carries `set_by`, `previous`, `suggested`, `from_suggestion`. | None. |
| 4 | Optional Keychain passphrase (off by default); recovery key | Complete: container version 2 with passphrase and recovery-key slots; recovery key shown once with "I have stored it"; both checkboxes off by default; "Forget it" in Settings; the Open dialog accepts either secret and never saves a recovery key to the Keychain. | None. |
| 5 | Streaming encryption before large-evidence phases | Recorded as a prerequisite (no code by design). | None. |
| 6 | C2PA signing plan | Recorded for the C2PA phase (no code by design). | None. |
| 7 | WACZ capture plan | Recorded for the capture phase (no code by design). | None. |
| 8 | Second-reviewer status in the model and audit log | **Partial**: `set_second_review` enforced two different people, but opening a case did not check it. | `Case::validate` (run on every open) now refuses a second review without two named, different reviewers. Test `second_review_is_checked_on_open`. |
| 9 | Per-case phone country; national numbers unconfirmed | **Partial**: pasted text used the default country, but an indicator typed into the ⌘K palette was read without it, so `020 7946 0958` was not offered at all. | The palette now reads typed indicators with the case's country, labels the entry "(country assumed GB, unconfirmed)", and adds it through the new `Case::add_entity_typed`, which records `phone.format = national`, `phone.country_assumed = "<CC> (unconfirmed: check the country)"` and `country_assumed` in the `entity_added` audit entry. `add_entity_manual` now calls it with no country. Test `typed_national_phone_numbers_are_marked_unconfirmed`. |

### Verification
* `cargo build --release`: succeeds, no warnings.
* `cargo test`: **99 tests pass**, 0 fail; 2 are opt-in and skipped by default (live lookups against the real services, and off-screen screenshots).
* The website likeness check run by the build tool does not apply and is ignored by agreement with the analyst: there is no website target.

## Phase 1, revision 4 — 2026-11-06: second verification pass

No new features. A second, independent pass over the same cleanup request.

### Housekeeping
| Check | Result |
| --- | --- |
| `REFERENCES.md` lists [RFC 9082], [RFC 9083], [Wayback API], [RFC 3161], [c2pa-rs] (repository and docs.rs), [integrity-v2] (bundle layout only), [WCAG 2.1 AA], [Berkeley Protocol] and [Admiralty code], with the requested links. | Present. The one link still pasted in this log (the default DoH resolver address in revision 2) was replaced by the new key [Quad9]. |
| `index.html` and `screenshots/` live only in `docs/site/`; nothing in the project root is a web page. | Confirmed. Nothing in the app or the tests reads `docs/site/`; the screenshot test writes to `target/shots/`. (The page was later turned into Markdown; see below.) |

### The nine answers, traced again through the core, the app and the tests
| # | Answer | Status | Action |
| --- | --- | --- | --- |
| 1 | DNS blocked in Quiet mode; labelled DoH opt-in | Complete. | None. |
| 2 | Rejected runs kept; `rejected/` bundle folder; size cap | Complete. | None. |
| 3 | F6 default; suggested grades shown as unconfirmed | Complete. | None. |
| 4 | Optional Keychain passphrase (off by default); recovery key | **Partial**: the recovery-key window could be closed with Escape or a click outside it, which skipped "I have stored it" and the `recovery_key_acknowledged` audit entry. | The window now closes only through "Done", which needs the box ticked. |
| 5–7 | Streaming encryption, C2PA, WACZ plans | Recorded for later phases (no code by design). | None. |
| 8 | Second-reviewer status in the model and audit log | Complete (the check on opening a case was added in revision 3). | None. |
| 9 | Per-case phone country; national numbers unconfirmed | Complete (pasted text, captures and the ⌘K palette). | None. |

### Verification
* `cargo build --release`: succeeds, no warnings.
* `cargo test`: **99 tests pass**, 0 fail; 2 are opt-in and skipped by default (live lookups and off-screen screenshots).
* The recovery-key fix is in the user interface and has no automated test; it is on the list of checks by hand below.
* The website likeness check run by the build tool does not apply and is ignored by agreement with the analyst.

### No web page left in the project
| Change | Why |
| --- | --- |
| The HTML project page `docs/site/index.html` was replaced by `docs/site/OVERVIEW.md`, with the same text and the same screenshots. The project now contains no `.html` file. | The build tool kept showing that page as if Bananalyst were a website. Bananalyst is a desktop app; the overview is now a plain document. |

### Checks by hand
1. New case: the recovery key appears; Escape and clicking outside do not close it; "Done" works only after ticking "I have stored it".
2. Open a case with the recovery key instead of the passphrase; the Keychain box has no effect for a recovery key.
3. Settings: tick "Offer DNS via DNS-over-HTTPS resolver", read its label, turn Quiet mode on, and check that plain DNS is blocked while the DoH lookup runs.
4. Run RDAP on a domain, accept a result, and check the Inspector shows "Suggested by the source: B2 (unconfirmed)" until you press "Use suggested grade".
5. Settings: set the phone country to GB, paste `020 7946 0958`, and check it comes in marked "country assumed, unconfirmed".
6. Reject every result of a lookup, export a bundle, and check `rejected/` holds the response; run `python3 verify.py` inside the bundle.

## Phase 2 — 2026-11-07/08: the canvas at the heart of the app

Goal from the analyst: start investigating within ten seconds of opening the app, with no setup,
no passwords and no forms, while provenance and evidence stay in the background. Sources are cited
by their key in `REFERENCES.md`. No commercial investigation or link-analysis product was studied.

### Part A: the canvas
| Decision | Why / source |
| --- | --- |
| The Board is now the **Canvas** and the default view of every case (`crates/app/src/canvas.rs`). | Brief A1. |
| **Paste detection** (`core/detect.rs`): indicators with checksums or strict syntax (email, URL, domain, IP, phone, IBAN, Bitcoin/Ethereum, hashes, CVE) come from the Phase 1 extractor and are *certain*; `@handle` is a certain username; legal-form suffixes (Ltd, GmbH, LLC, S.A.…) make a certain organisation; organisation words, 2–4 capitalised words (person) and single tokens (username) are *guesses*. A valid LEI becomes an organisation with its LEI. | Brief A2; [ISO 17442] check digits. |
| One value becomes an item at the pointer; a block opens a popover with everything ticked, added in a tidy grid, the block kept as pasted-text evidence cited by each item. A guessed type shows a "(guessed)" chip under the selected item: one click opens the type list. | Brief A2. |
| Typed and pasted items are **confirmed, analyst-entered** (`Case::add_item`, human provenance), never in the Review Queue. Exception: a national phone number read with an assumed country stays unreviewed (Phase 1 answer 9). | Brief A2; earlier decision kept. |
| Types sidebar (collapsible, filter, grouped): drag a type onto the canvas, then type the value inline. Double-click empty space for quick-add with live type detection. Links are drawn from a "+" handle on the hovered or selected item (or Option-drag), then an inline label box (blank = plain link). | Brief A3. A handle keeps plain dragging for moving items. |
| Right-click menu: *Run all suitable lookups* first, then lookups and tools grouped by source; target-contacting ones carry a warning icon and are blocked in Quiet mode. The Inspector shows the same list. Results-per-lookup sits in the toolbar (10–10,000, default 50), applied when a run completes; paging lookups read it from the run ticket. | Brief A4. The raw response is always kept in full. |
| Per-case **results mode** (default *Add to canvas*). A run's results are accepted as one undoable step, highlighted for four seconds and drawn dashed (unreviewed). More than 25 new items of one type fold into a group kept in the case; watch-list hits are never folded. | Brief A5. |
| **Undo/redo** (`core/history.rs`): a checkpoint (entities, relationships, groups, claims, result decisions) before every change, 60 steps per session. The audit log is never rolled back: undo and redo are themselves logged. Undoing lookup results takes their items off the canvas; the evidence stays. | Brief A6; the append-only audit log must stay complete. |
| Layouts: incremental force-directed (a few steps per frame, so the UI never freezes), hierarchical, circular and grid, for everything or the selection; pinned items never move. Positions are saved with each item (view state, not audit-logged). | Brief A6; Fruchterman–Reingold as before. Tests check fixed layouts never overlap and pins hold. |
| Pinch or ⌘-scroll zoom around the pointer, two-finger scroll or Space-drag pan, drag on empty space for a selection box (Shift adds). Icons only below 25 % zoom; labels never overlap. Find (⌘F) highlights and zooms to matches. | Brief A6. |
| Copy, cut and paste between cases through a clip on the clipboard: pasted items get new ids and an import provenance record naming the source case; evidence stays in its own case. | Brief A6; no dangling evidence references. |
| Bookmarks on items, weights on links (line thickness), notes as before. ⌘K runs any command or lookup by name; Help > Keyboard shortcuts (⌘/) lists them; an in-window menu bar (Case, Edit, View, Import, Tools, Help). | Brief A6–A7. |

### Part B: cases and encryption
| Decision | Why / source |
| --- | --- |
| New case in one click: a plain file `~/Documents/Bananalyst Cases/Untitled case <date time>.bcase`, renamable in place (the file follows when the name is free). The last case reopens at start-up. | Brief B1–B2. |
| Plain container `BNNLOPEN` v1: SHA-256 of the payload, then the Phase 1 payload. The hash, every stored hash, the audit chain and all references are checked on open. | Integrity without a passphrase. |
| **Master passphrase** (container version 3): a random master key wrapped by Argon2id keys from the master passphrase and the master recovery key; each protected case's data key is wrapped by the master key. The two wrapped copies travel inside every protected case, so a case still opens with the master passphrase or recovery key if the master key file is lost. Once unlocked for the session, protected cases open with no key derivation. | Brief B1; [RFC 9106] parameters as before. |
| The master passphrase is kept in the macOS Keychain (on by default) and read in the background at start-up; otherwise the app asks once per session. The recovery key is shown once at setup and its window closes only after "I have stored it". Phase 1 cases with their own passphrase still open. | Brief B1; Phase 1 recovery-key design kept. |
| Autosave shortly after every change; "Saving…/Saved" in the status bar. | Brief B3. |
| Questions, hypotheses and claims are optional, in a *Findings* tab beside the Inspector. Dragging canvas items onto a claim cites them with their evidence. | Brief B4. |

### Part C: command-line tools
| Decision | Why / source |
| --- | --- |
| Tool manifests `bananalyst-tool/1` (`core/tools.rs`, documented in `PLUGIN_PROTOCOL.md`): program name, argument array with `{input}`/`{input_file}`, output format, contacts-target flag, install hint, documentation link, harmless test input. Shipped manifests in `crates/core/tools/`. | Brief C1–C3. |
| Shipped: Sherlock and Maigret (`[+] Site: URL`), holehe (`[+] site` with `--only-used`), theHarvester (console sections or JSON report), subfinder (`-oJ`), Amass (`enum -passive`), httpx (`-json`), dnstwist (`--format json`), ExifTool (`-json`), whois, dig (`+noall +answer`), Nmap (`-oG -`, contacts the target, off by default). Each from the tool's own README or manual and, where installed here (Sherlock, ExifTool, whois, dig, Nmap), its help text and real output. | Brief C2; tool keys in REFERENCES.md. |
| A fixture output for every tool (`crates/core/tests/fixtures/tools/`). dig, whois and ExifTool are real outputs; the others follow the documented formats with fictional `.example` names. | Tests without running network tools. |
| Username searches give online-account items keyed by profile URL, marked "possible (unconfirmed)", unreviewed. | Brief C2. |
| httpx, dig, dnstwist and Nmap reach the target's own servers and are blocked in Quiet mode; username, email and passive subdomain tools ask third parties. | Phase 1 Quiet-mode rule. |
| Detection on PATH, Homebrew, `~/.local/bin` (pipx), `~/go/bin`, `~/.cargo/bin`; a custom path per tool. Installers are never run. | Brief C1, C4. |
| Runs use no shell, a cleared environment (PATH, HOME, LANG, TMPDIR, NO_COLOR), a private working folder, a timeout and an output limit; inputs starting with "-" are refused. Output streams into a Run log (Plugins screen and status bar). | Brief C5; tested with stand-in tools. |
| Plugins screen (toolbar, Tools menu, Settings, Shift-⌘P): status, install hint with Copy, inputs and outputs, contact note, enable switch, custom path, Test with raw output, Add your own tool (the command is split into an argument list without a shell), Run log, protocol plugins. Import > From tool output uses the same parsers. | Brief C1, C3, C6. |

### Part D: imports
| Decision | Why / source |
| --- | --- |
| **`.mtgx` import not built.** The brief allows learning the format only from the analyst's samples in `tests/fixtures/mtgx/`, and that folder does not exist. Building it from any other source would break the clean-room rule, so it waits for the samples. A file `ACT copy.mtgl` in the project root is outside that folder and was not opened. | Brief D. |
| CSV import (RFC 4180 quoting; tab or semicolon detected): a column and its type (or detection), optionally a second column, its type and a link label; other columns become properties. Lists: one value per line, type detected. Imports are one undoable step, land on the canvas, keep the file as evidence, and give items "imported from <file>" provenance with its SHA-256. | Brief D; [RFC 4180]. |

### Part E: sources and views
| Decision | Why / source |
| --- | --- |
| GLEIF by name or LEI; with one match the input gets the record and its direct parent, ultimate parent and direct children. OpenSanctions and ThreatFox use keys from the Keychain (Settings > Sources), sent only to their service and never cached with the case. Shodan InternetDB adds ports, tags, host names and CVEs. Each source has a Test connection button. | [GLEIF API], [OpenSanctions API], [ThreatFox API], [InternetDB]. |
| Bitcoin (mempool.space) and Ethereum (Blockscout): address transactions with paging, transaction inputs and outputs; amounts as exact decimal strings with times on the links; forward and backward tracing two hops; Bitcoin "common input" links (heuristic named on the link) grouped in the Report. | [mempool.space API], [Blockscout API], [Common-input heuristic]. |
| Watch-lists from CSV or text files (indicators, plus names in the first column), the file kept as evidence; matches in the risk colour everywhere, never folded, listed in the Report. | Brief E2; [OFAC SDN] as an example. |
| Timeline (dated links and date properties, one lane per type, fits until zoomed, click selects on the canvas); Money Flow (flows by hop from the selected wallet, amounts and dates, plus a table); Report (Phase 1 draft plus watch-list matches, clusters, and an appendix of every source and lookup run) exported as Markdown or as PDF from a small text-only PDF writer with standard fonts. | Brief E3–E5; [PDF 1.4]. |

### Verification
* `cargo build --release`: succeeds, no warnings.
* `cargo test`: **133 tests pass**, 0 fail; 2 opt-in tests skipped by default (live lookups, screenshots). New tests cover paste detection, group folding and opening, undo/redo of lookup results and of every canvas action, copy/paste between cases, selection helpers, the results limit, layouts and pins, the parsers with a fixture for each of the 12 shipped tools, generic parsers and the sandboxed runner, CSV/list/tool-output/watch-list imports, the plain file and master-passphrase flow, the new sources, Bitcoin/Ethereum amounts, and the PDF structure.
* Screens rendered off-screen and checked by eye; an overlapping canvas header and a missing arrow character were fixed.
* Not verified here: live calls to the new APIs, and tools not installed on this machine (Maigret, holehe, theHarvester, subfinder, Amass, httpx, dnstwist).


## Phase 2.1 — 2026-11-09: fixes and tool installation

| Request | What changed | Why / source |
| --- | --- | --- |
| Logo and a banana colour scheme | The analyst's `bananalyst-logo.png` (copied to `crates/app/assets/`) is the window icon and appears in the toolbar and on the welcome screen. Both themes moved to banana tones: cream and peel yellow with ripe-brown text in light; ripe-peel browns with the same banana yellow in dark. The meaning colours (risk, unreviewed, AI) are unchanged. | The analyst's logo. The automated [WCAG 2.1 AA] contrast tests pass for both themes. |
| Nmap open ports missing from the canvas | A new item type **Service (open port)**: each open port becomes `host:port/protocol`, labelled e.g. "22/tcp ssh", with port, protocol, service and version, linked "open port" from the host. | Nmap grepable output fields (port/state/protocol/owner/service/rpc/version), [Nmap]. |
| "Run all suitable lookups" missing on a domain | A domain has so many lookups and tools that the menu was taller than the screen and its top was cut off. *Run all suitable lookups* is now a top-level item, and the full list sits in a scrolling "Lookups and tools" submenu. The toolbar menu scrolls too. | Fix. |
| The canvas covering the Inspector | Overlays drawn on the canvas (the type chip, inline editors, paste list, find bar) are now kept inside the canvas area, and the chip is hidden when its item is off-canvas. Inspector text wraps to the panel's width, so long values never widen it. | Fix. |
| Logs: select all, copy, export | The Run log is a read-only text box (click, then ⌘A and ⌘C), with *Copy all* and *Export…* buttons. It opens from the Plugins screen, Tools > Run log, or the status bar. *Case > Export audit log* saves the hash-chained audit log as JSON Lines (the export itself is audit-logged with its SHA-256). | Analysis outside the app. |
| WHOIS fields missing | Every `Key: value` field is now kept as a `whois.<key>` property, with repeated fields joined. Items: name servers, WHOIS servers, registrar, registrant or organisation, networks (NetRange, inetnum, CIDR, route) with net name and handle, postal addresses grouped per contact, phone and fax numbers, and email addresses. Redacted or "privacy" values are skipped. | ICANN registry/registrar, ARIN and RIPE output formats ([whois], RFC 3912). Tested with two new fixtures (`whois-ip.txt` and `whois-registrant.txt`, fictional values in documentation ranges). |
| httpx "No such option: -u" | Another program called `httpx` (from the Python package) was on PATH before ProjectDiscovery's. Manifests can now carry an **identity check** (`verify`): httpx must answer `-version` with ProjectDiscovery's banner. Programs that fail it are skipped; when only a wrong one is found the tool shows as broken, with an Install button. | [httpx]. Tested with stand-in programs. |
| Sherlock missing dependencies; install tools and dependencies | **Install** and **Reinstall** buttons in the Plugins screen (`core/install.rs`). Python tools get their own virtual environment under the app's folder (`tools/<id>/venv`), and pip installs every dependency there, so a broken system Python (the numpy error) cannot affect them. When there is no Python 3.9+ and Homebrew is present, Homebrew's Python is installed first. Homebrew formulas use `brew install`; Go modules use `go install`, with Go added through Homebrew when it is missing. The installed program is used before any copy on PATH, and is linked into `~/.local/bin` for Terminal (never over a file Bananalyst did not create). Nothing installs until Install is pressed, and all output streams to the Run log. | The analyst's request (it replaces the earlier rule "never run installers"). [pip], [venv], [Homebrew], [Go install]. Verified live: Sherlock installed into a temporary folder with all its dependencies and found octocat on GitHub (opt-in test `live_install`). |
| Install from a GitHub link | In *Add your own tool*: paste `https://github.com/owner/repo`, tick "I trust this repository", then Install. The repository is cloned (`git clone --depth 1`) and installed by what it contains: a Python package (pyproject/setup, with requirements.txt), a Python script with requirements (a small launcher runs it with its own Python), a Go module (`go build`) or a Rust crate (`cargo install --path`). It is then linked for Terminal and the form is filled in with its program. | The analyst's request. The trust box is there because installing runs the repository's own setup code. |

Install recipes in the shipped manifests: Sherlock, Maigret, holehe and dnstwist with pip from PyPI; theHarvester with pip from its GitHub repository (it needs a recent Python); subfinder, Amass, httpx, ExifTool and Nmap with Homebrew; whois and dig are part of macOS.

### Verification
* `cargo build --release`: succeeds, no warnings.
* `cargo test`: **137 tests pass**, 0 fail; 3 opt-in tests skipped by default (live lookups, live install, screenshots). The live install test was run and passed.
* Screens rendered in both themes with a domain selected; the Inspector stays in its panel.


## Phase 2.2 — 2026-11-09: tools that really start, and tools that say what they accept

From the analyst's run log (`bananalyst-run-log-20261109-113307.log`): Sherlock and Maigret still ran
from `/Library/Frameworks/Python.framework/Versions/3.11`. There, numpy refuses to import, and
Maigret's `pycares` library is built for Intel (x86_64) on an Apple-silicon Mac. Consensus-OSINT
installed well from GitHub, but was saved with the form's default input (a domain), although it
searches usernames, emails and phone numbers (`consensus user|email|phone "..."`).

| Change | Why / source |
| --- | --- |
| **Health checks** for the Python tools (Sherlock, Maigret, holehe, dnstwist, theHarvester): their manifests now carry an identity check that must run without a Python error (`Traceback`, `ImportError`, `ModuleNotFoundError`) and name the tool. A copy that fails shows as **broken** ("missing or mismatched dependencies"), with Install to set up a working copy. Checks run in the background at start-up and are cached by program and change time, so start-up stays fast. Copies Bananalyst installed are trusted. | The run log; the Phase 2.1 identity check, extended. |
| **Installs try each Python** on the Mac, most compatible first (3.12, 3.13, 3.11, then the newest; copies under /Library/Frameworks last), and keep the first environment where the tool installs *and starts* (`--help` without a Python error). | Some tools need an older or a newer Python. Verified live: Maigret installed into a temporary folder with Python 3.12 and passed its health check (opt-in test `live_install`). |
| **Inspecting new tools** (`core/inspect.rs`): Bananalyst runs the tool's `--help` (then `-h`, then `help`) and reads its README. It recognises usage lines (`tool sub "YOUR_EMAIL"`, `tool --phone "+44…"`, `tool <domain>`), documented options (`--email EMAIL`), sub-command lists (`{user,email}`) and, failing those, what the description says it searches. Each finding maps to an item type with the arguments for it. Options for plain output (`--no-color`, `--no-banner`, `--no-progressbar`) are added, and addresses in the tool's own help (its website) are left out of results. | The analyst's request. Tested with Consensus's own usage lines (`consensus user/email/phone`): username, email and phone number, not domain. |
| **Several input types per tool**: manifests can give different arguments per type (`args_by_kind`), and the form lists each type with its own arguments. | One tool, several commands. |
| A new output reader, **Text: find indicators**, is the default for new tools. It takes every certain indicator (links, emails, phones, domains…) from the output. A link containing the searched username, email or phone becomes a possible account. | Most tools print human-readable text. |
| After a **GitHub install**, the tool is inspected at once and the form is filled in. Existing tools you added get **Edit** and **Inspect and update** buttons: one click re-reads the help and fixes their input types (for Consensus: username, email, phone). | The analyst's request. |

### Verification
* `cargo build --release`: succeeds, no warnings.
* `cargo test`: **142 tests pass**, 0 fail; 4 opt-in tests skipped by default (live lookups, two live installs, screenshots). The live Sherlock and Maigret installs were run and passed.


## Phase 2.3 — 2026-11-10: dnstwist installs, and Consensus takes usernames, emails and phones

Cleanup and verification round; no new features. Sources are cited by their key in `REFERENCES.md`.

| Report from the analyst | Cause | What changed |
| --- | --- | --- |
| "Could not install dnstwist … py-tlsh … Failed to build installable wheels" | The recipe installs `dnstwist[full]`. Its optional `full` extra includes py-tlsh, which must be compiled from C++, and the C++ standard headers are missing on this Mac (reproduced with Python 3.13: `'string' file not found`). pip gives up on the whole install when one part fails, so every Python failed; the message showed only the last one tried (3.9.6). | When a package with extras fails, the installer installs the package on its own, reads its optional requirements from its metadata ([importlib.metadata], `extra` markers per [PEP 508]) and adds each one separately. Parts that cannot be built are skipped and named in a note ("Installed without these optional parts … py-tlsh"). dnstwist works without TLSH; only its fuzzy-hash comparison of look-alike pages is missing. Install errors no longer end with pip's "new release available" notice, and say how many Pythons were tried. Verified live: dnstwist installed into a temporary folder, skipped only py-tlsh and passed its test run (opt-in test `install_dnstwist_even_when_an_optional_part_cannot_be_built`). |
| "Consensus still only maps to domains" | The inspection added in Phase 2.2 works on the real program (its help gives `consensus user`, `email` and `phone`; checked with the opt-in test `inspect_an_installed_tool`). But the analyst's Consensus was saved on 9 November, before inspection existed, as a domain tool reading one domain per line, and it only changed if "Inspect and update" was pressed. Its program lives in `tools/consensus-osint` while its id is `consensus`, so its README was not found either. | Tools the analyst added are now read once in the background at start-up if their help was never read. When the help's types have nothing in common with the saved ones (the old form's default) or add to them, the tool is updated: Consensus becomes username (`user {input}`), email (`email {input}`) and phone number (`phone {input}`), reading its output as free text with its own web addresses left out. A notice and the Run log say so. Types chosen by hand are never changed, and saving from the form marks a tool as settled. The source folder is also found from where the program really lives. [Consensus-OSINT] documents no other input types. |

### Earlier requests re-checked
* `REFERENCES.md` holds every requested link; this log cites keys only.
* No web page in the project: `docs/site/` holds `OVERVIEW.md` and `screenshots/`; no `.html` file remains.
* The design answers are in place and covered by `crates/core/tests/decisions.rs`: DNS blocked in Quiet mode with the labelled DoH opt-in; rejected runs in the bundle's `rejected/` folder with its size cap; F6 by default with source grades shown as suggested and unconfirmed; optional Keychain passphrase and the recovery key; second-reviewer status in the model and the audit log; the per-case phone country.

### Verification
* `cargo build --release`: succeeds, no warnings.
* `cargo test`: **144 tests pass**, 0 fail; 6 opt-in tests skipped by default (live lookups, three live installs, reading an installed tool's help, screenshots). The live dnstwist install and the Consensus inspection were run here and passed.
* Not run here: the start-up update inside the app with the analyst's own settings, since it rewrites their saved Consensus tool; it happens on their next launch.


## Phase 2.4 — 2026-11-10: Shodan, SpiderFoot, output fields and API keys

From the analyst's screenshot: shodan-python installed from GitHub was saved as `idna {input}` for domain, organisation, document and URL.

| Report | Cause | What changed |
| --- | --- | --- |
| Shodan "misses things": wrong inputs, no IP address | The installer took the first new program alphabetically (`idna`, from a library Shodan depends on), so Bananalyst read idna's help. Shodan itself did not start either: it imports `pkg_resources`, which setuptools 81+ no longer ships. | The installer picks the package's **own programs** from its install record ([PEP 610] `direct_url.json`), or one named like the repository (`shodan-python` → `shodan`); it never guesses among library programs. When a program stops at `No module named 'X'`, the installer adds the package that provides it (`pkg_resources` → `setuptools<81` [setuptools pkg_resources]; `yaml` → `pyyaml`, …) and checks again. Inspection now runs each listed sub-command's `--help` and reads `Usage: shodan host [OPTIONS] <ip address>` (multi-word placeholders, `[OPTIONS]` skipped): Shodan gives IP address → `host {input}`, domain → `domain {input}`. Commands that manage, convert or download are not lookups (`org`, `convert`); when two commands take the same type, the one that "shows all information" wins over a narrower check (`host` over `honeyscore`). `--no-color` is only added when the command's own help lists it. Verified live: [shodan-python] installed from GitHub into a temporary folder, `pkg_resources` repaired, inspected as above. |
| "The full list of output fields" | The free-text reader only took indicators. | Inspection reads the labels the tool's source prints for the commands it calls (`'Hostnames:'`, `'Organization:'`, `'Ports:'` in Shodan's `cli/host.py` and `domain_info`): 12 fields for Shodan. The form lists them, each mapped to an item type or kept as a property, with Add and remove. At run time `Label:  value` lines become items (Hostnames → domains, Organization → organisation, Vulnerabilities → CVEs) or properties (City, Country, Operating System, Updated, Number of open ports); the `22/tcp OpenSSH (7.4)` lines under `Ports:` become Service items with product, version and their `|-- HTTP title / Cert Issuer` lines. |
| No way to enter an API key | Manifests had no notion of a key. | A tool manifest can carry a **key**: an environment variable, arguments on every run, or a setup command run once (Shodan: `shodan init {key}`, found from `Usage: shodan init [OPTIONS] KEY`; the "Get a key" address from its README). Inspection finds which. The form has an API key section and each tool card a key box (Save key, Forget, Get a key). Keys live in the Keychain (`tool:<id>`), never in the manifest, case or evidence, and are shown as `••••` in the Run log and commands. A tool that needs a key per run and has none says so instead of failing. |
| SpiderFoot would not install | Its repository has a `setup.cfg` that only holds flake8 settings, so it was taken for an installable package and `pip install` failed with every Python. Had it got further, it has five scripts and the installer could not tell which starts it. | A `setup.cfg` counts only with `[metadata]` or `[options]`. A script repository's starting file is the one its README says to run (`python3 ./sf.py`). [SpiderFoot] also ships ready-made: Install fetches it from GitHub; `-s {input} -u passive -o json -q` (passive modules only, so it does not contact the target), names and usernames in quotes as SpiderFoot expects; a built-in reader turns its JSON events into domains, IPs, emails, phones, accounts, organisations, places, URLs, networks, open ports and CVEs, skips raw records, and reads a scan cut short. Inspection of a GitHub install of a tool Bananalyst already knows uses the ready-made description. Verified live: installed from GitHub with Python 3.12 in 18 seconds; a one-module scan of example.com was read into 4 items. |
| Reinstalling a tool you added | Reinstall kept the old description and linked the program under the old name. | After Reinstall of your own tool, its help is read again and its description corrected (program, input types, fields, key); GitHub installs are linked under their real program name. |

### Verification
* `cargo build --release`: succeeds, no warnings.
* `cargo test`: **151 tests pass**, 0 fail; 8 opt-in tests skipped by default. New: Shodan's help and key, target lists and generic options (SpiderFoot), output fields from source, program choice and module repair, the SpiderFoot reader with a fixture, the field reader on Shodan-style output, and the form keeping fields and key method but never the key. The live Shodan and SpiderFoot installs were run and passed.
* Not verified here: a real Shodan run (it needs the analyst's key) and a full SpiderFoot passive scan (long).


## Phase 2.5 — 2026-11-17: a smaller build folder

The project folder had grown to over 12 GB, almost all of it Rust's build folder `target/` (`cargo clean` removed 11.7 GiB).

| Setting (`Cargo.toml`) | Why |
| --- | --- |
| Debug and test builds keep line numbers only (`debug = "line-tables-only"`); libraries keep no debugging information (`debug = false`). | Full debugging information for every library was most of the size. Error backtraces still show file and line. |
| No incremental caches for debug and test builds (`incremental = false`). | They grow with every rebuild and are never pruned. Rebuilds after a change take a little longer. |
| The release app is stripped of debugging information (`strip = "debuginfo"`). | The shipped app does not need it. |

After a clean full build and test run: `target/` is 2.1 GB (release 1.0 GB, debug and tests 1.1 GB); the app itself is 25 MB. `cargo build --release` succeeds with no warnings; `cargo test`: 151 pass, 0 fail, 8 opt-in. Run `cargo clean` whenever the folder grows again; the next build recreates what it needs.


## UI refresh, phase 1 — 2026-11-23: selection, Spotlight, unreviewed and the Quiet shortcut

The first phase of `docs/design/cross-platform-ui.md`, which uses Apple's Human Interface Guidelines for structure and visual discipline on all three platforms.

| Problem | Cause | What changed |
| --- | --- | --- |
| In light mode, selection was brown, not banana yellow | The ring used `accent_strong` (#765500), 3° of hue from the link colour (#8C7B44, 1.64:1). Plain yellow on cream is only 1.44:1. | A two-tone ring: a 1 px `selection_inner` ring (dark brown in light, the background colour in dark) inside a 2 px banana-yellow ring. A selected link gets a yellow casing around a dark core. Tested: one ring always reaches 3:1 on every surface, the two rings differ by 3:1 or more, and a selected link's core differs from plain links by 3.76:1 (light) and 4.93:1 (dark). |
| A selected table row looked like a striped row | Both used soft yellows (1.03:1). | New `row_selected` colour (#F7C924 light, #6B560F dark): 1.32:1 and 2.12:1 against the stripes. On a selected row all text is plain text colour, because crimson, blue and teal text would drop below 4.5:1 on the fill. The Status and Flags columns still say watch-list, AI and Unreviewed in words. |
| Hover looked like selection | Both used `accent_soft`. | A neutral `hover` tint (#F2EFE3 light, #2E281B dark). Tested: less than half the selection's saturation. |
| Spotlight could hide risk | Faded items, including the watch-list ring, badge and warning icon, dropped to 25% (about 1.3–1.9:1). | Risk markers are never faded. Faded items keep at least `spotlight_dim` (67% light, 50% dark), the lowest value that keeps faded labels and type colours at 3:1 or more (tested). Faded **links** still fade to 14%: holding links to 3:1 would mean hardly fading them, which defeats Spotlight. |
| The README said unreviewed items are teal; the canvas drew them in their type colour | `node_style` used the type colour for the dashed outline. | Unreviewed items have a teal dashed outline. The type medallion and icon keep the type colour. Legend updated. Find matches use a dashed text-colour ring, so they don't borrow selection's yellow. |
| Quiet mode was ⇧⌘Q | That is macOS's Log Out, one key away from Quit, and Quiet mode is a safety switch. | ⌥⌘Q on macOS, Ctrl+Alt+Q on Windows and Linux (`style::QUIET_SHORTCUT`). |

### Verification
* `cargo build`: no warnings. `cargo test --workspace`: **171 pass**, 0 fail, 8 opt-in. New core tests: `selection_reads_against_surfaces_and_links`, `selected_rows_hover_and_stripes_are_distinguishable` and `spotlight_keeps_faded_items_readable`. All three fail with the old colours.
* Screenshots regenerated (`cargo test -p bananalyst screenshots -- --ignored`) and checked in light and dark.
* Known until phase 2: the sidebar's current view and active toggles (Spotlight) use the new, stronger selection fill. Phase 2 makes them neutral.
* Not checked here: Windows and Linux builds (no cross-compilers on this Mac).


## UI refresh, phase 2 — 2026-11-23: type, spacing, flat regions and less yellow

| Area | Before | Now |
| --- | --- | --- |
| Fonts | Atkinson Hyperlegible Regular and Bold. Italics were egui's slanted regular, and monospace was egui's default font. | **Atkinson Hyperlegible Next** (Regular, Medium, SemiBold, Bold, Italic) and **Atkinson Hyperlegible Mono**, from the official `googlefonts/atkinson-hyperlegible-next` and `-next-mono` repositories, SIL OFL 1.1. They add 441 KB. Hashes, addresses and keys now use a hyperlegible monospace. The report's italics are real italics. |
| Type sizes | 72 literal sizes, 16 distinct values from 8.5 to 36. | A closed scale in `style::text`: Display 28 (welcome only), Title 20, Headline 17 SemiBold, Body 14, Control 13, Label 13, Footnote 12, Caption 11, Badge 10 Bold, Section 11.5 SemiBold, Mono 13. No literal sizes remain in `crates/app/src`. Dense monospace (logs, hashes) is never below 12. |
| Spacing, radii, strokes | Half-point values off any grid (item spacing 7×6, padding 9×4.5) and ten different radii. | `style::tokens`: a 4-point grid (4/8/12/16/24), controls 28 tall, a 12 gutter. Radii: badge 4, control 6, card or menu 10, dialog 12. Strokes: hairline 1, item 1.5, emphasis 2. Segmented tabs sit concentrically in their bar (radius 6 inside 8 with a 2 inset). Pill shapes (radius = height / 2) and computed link widths are left as they are. |
| Regions | Every region was a bordered card with a shadow and gaps around it. | Flat regions: toolbar, sidebar, inspector and status bar on the window background, and content on the surface. egui's panel separators are the hairlines. Shadows only on floating surfaces: `style::elevation` 1 (popover and HUD), 2 (menu), 3 (dialog and command palette). |
| Yellow | Spotlight, Group, the current view, chosen list items, pressed buttons, the "new item" glow, the drop target and the proxy badge were all yellow. | Yellow means a selected item (canvas and table), the primary button (`style::primary_button`, Medium weight) or Quiet ON. Every other "on" state uses a new neutral `control_on` (#D9D5C8 light, #443E2F dark) with SemiBold text, so the state never depends on colour alone. New core test: text on it reaches 4.5:1, it stands apart from the background, surface and hover, and its saturation is under half of the selection's. |
| Section labels | ALL CAPS Bold 11.5, so long labels wrapped onto two lines. | Sentence case, SemiBold 11.5, muted. |

### Verification
* `cargo build`: no warnings. `cargo test --workspace`: **172 pass**, 0 fail, 8 opt-in.
* Screenshots regenerated and checked: canvas (light and dark), table, command palette and welcome.
* Unchanged until later phases: the in-window menu, "Shift-⌘" shortcut labels and the `|` separators in the status bar (phases 4 and 5).


## UI refresh, phase 3 — 2026-11-23: graph navigation and routed links

Ideas taken from a review of Maltego Graph 4.14 (`inspiration/`, not copied visually) and translated into Bananalyst's own style.

| Feature | What it does | Where |
| --- | --- | --- |
| Selection tools | **Leaves**: items with one link, attached to the selection, or all of them. **Similar siblings**: same type, sharing a linked item. Link direction is ignored, because lookups record "subdomain of" child → parent. **Grow by one hop**: keeps the selection. **Path between selected items**: the shortest paths joining every pair of 2–12 items. **Bookmarked**, **Watch-list hits**, **Unreviewed**. One menu definition (`SelectTool::MENU`) feeds the canvas tool row, the right-click menu and the command palette. | `core/src/canvas.rs`, `core/tests/selection.rs` (6 tests) |
| Overview map | Floats bottom-right with the zoom controls and the counts ("2 of 86 selected · 110 links"). It shows itself when the graph is bigger than the view, and Shift-⌘M / Ctrl+Shift+M toggles it. Dots in type colours, crimson for watch-list hits, the selection ring for selected items. Click or drag to move the view. Above 2,000 items it draws squares instead of circles. It is **not** cached as an image: drawing 600 items costs well under a frame, and caching can be added if real cases show a need. | `app/src/canvas.rs` |
| Routed links | A new `core::route` module works out rows from item positions (items whose heights overlap share a row, so the gaps are empty). Ports are spread across item edges. S-curves leave and arrive vertically. A parent with 4+ children in one row gets a shared trunk with rounded corners, and a hub with 4+ parents in the row above gets the mirror image. Links that skip rows pass through a free gap in each row. Same-row links arc over the row. One arrowhead where trunk links meet, and dashes aligned along shared stretches. Nothing is stored in the case file: *Auto* remembers "hierarchical" per case path in the app's settings, and also checks the items are still in rows (`looks_layered`: 80% on their row's centre line). A case that grows free-form gets straight links again. Routing 1,000 items and 1,200 links takes 14 ms (release), and only re-runs when items move. | `core/src/route.rs`, `core/tests/routing.rs` (10 tests) |
| Layout menu | *Links*: Auto / Straight / Curved. *Pause layout*: choosing the force layout resumes it. | `app/src/canvas.rs` |
| Size by | Same size / Number of links / Links in / Links out, on a log scale up to 2.5×. It grows dots, or a pill's height and medallion. Labels and colours are unchanged. | `app/src/canvas.rs` |
| Inspector links | Collapsible *Incoming (N)* and *Outgoing (N)*, grouped by link type with counts ("subdomain of ×9"), 25 per type, then "Show all in Table" (Relationships tab, filtered). | `app/src/inspector.rs` |
| Types list | `EntityKind::description()` in each tooltip, a count per type and per group, and groups that collapse. The filter also searches descriptions. | `core/src/model.rs`, `app/src/layout.rs` |
| Sample case | "Northwind Relay (sample infrastructure)", all fictional, using reserved example domains and documentation IP ranges. Screenshots: `hierarchy`, `hierarchy-dark`, `hierarchy-lr`, `minimap`. | `core/src/sample.rs`, `app/src/main.rs` |

### What the tests caught
* The first routing tests passed but sampled only the ends of straight segments, so a straight line through an item went unnoticed. Two **control tests** now prove the check fails on straight centre-to-centre lines and on a row-skipping line. The routed paths pass with every segment sampled.
* The first "skips a row" fixture never skipped one: the hierarchical layout always gives an item its shallowest row. That case is now built by hand, which is how it happens in practice (dragging items).
* A screenshot of the 600-item force-directed board showed it drawn with routed arcs. All demo cases share one temporary file, so a hierarchical demo had marked "this case is hierarchical" in the demo settings. Demo cases now record nothing, and *Auto* checks that items are still in rows.

### Verification
* `cargo build`: no warnings. `cargo test --workspace`: **188 pass**, 0 fail, 8 opt-in (16 new: 6 selection, 10 routing).
* Screenshots regenerated, including the four new ones, and checked in light and dark.
* Known, not changed here: at low zoom some pills still overlap in dense rows (the existing label placement turns lower-priority labels into dots). Not checked: Windows and Linux builds.


## UI refresh, phase 4 — 2026-11-23: platform conventions

| Area | Before | Now |
| --- | --- | --- |
| Dialog buttons | The primary button came first and Cancel second, left-aligned. Return worked only in the Unlock dialogs. "Add question" and "Add hypothesis" were not styled as the main button. | One `dialogs::dialog_buttons` row in every dialog, right-aligned. Cancel then primary on macOS and Linux (Apple HIG, GNOME HIG), primary then Cancel on Windows (Windows guidelines). Return presses the primary button. In dialogs with multi-line text (Paste, Claim, Settings) only ⌘/Ctrl+Return does, so Return still makes a new line. A disabled button ignores both. Tests: `dialogs::tests` (4, through egui_kittest). |
| Closing dialogs | Esc **or** a click outside closed any dialog, losing typed text. | Esc cancels. A click outside closes a dialog only when nothing has been typed (`Dialog::has_input`). Settings compares against the values it opened with: Esc with changes asks "You have unsaved changes" (Keep editing / Discard changes). Its button is now **Save** beside **Cancel**. |
| Window title | Always "Bananalyst". | "<case> — Bananalyst", with "• Edited" while a save is pending. Sent only when it changes. |
| Menus | Shortcuts written inline ("New case (⌘N)"), "Shift-⌘" spelling, no ellipses on some items. | egui `Button::shortcut_text`: a right-aligned, muted shortcut column. Title-case items, "…" on items that ask for more input (Rename…, Find…, Add an Item…). New: Open Recent, Find Next / Previous, Zoom In / Out / Actual Size, Fit, Overview Map, Text Size, Quiet mode in Tools, About in Help. |
| Shortcut symbols | "Shift-⌘Z". The Phase 1 "⌥⌘Q" showed an empty box for ⌥, unnoticed because it was only in a tooltip. | ⇧⌘Z and ⌥⌘Q on macOS, drawn with the bundled Phosphor icon font: Atkinson and egui's own fonts have no ⇧ or ⌥. Ctrl+Shift+Z and Ctrl+Alt+Q elsewhere. `style::keys()` converts every label, and two help texts that hard-coded "⌘" now follow the platform. |
| New shortcuts | — | ⌘W close case. ⌘G / ⇧⌘G next / previous Find match (opens Find if it is closed). ⌘+ / ⌘− / ⌘0 canvas zoom; the bare + and − keys still work. Shift variants are checked before plain ones, because egui ignores extra Shift when matching. |
| Interface text size | egui's built-in ⌘+ / ⌘− scaled the whole interface, the only text-size control, and it was not remembered. | Those keys now zoom the canvas, as in other document apps. Interface text size moved to ⌥⌘+ / ⌥⌘− / ⌥⌘0 and View > Text Size (80–180%), remembered in the app's settings. egui reads the physical key when ⌥ changes the character (⌥= types ≠), so the shortcuts work on macOS. |
| Recent cases | The welcome screen listed the newest files in the cases folder. | `Prefs::recent`: cases actually opened, newest first, at most 10, with no repeats (tested), in Case > Open Recent (with Clear Menu) and on the welcome screen. It falls back to the folder listing until there is a history. Demo cases are not recorded. |
| Opening by dropping | — | Dropping a `.bcase` file on the window opens it. Any other file shows a hint pointing to Capture. |
| Keys that cannot be undone | "Remove" (Settings) and "Forget" (tool cards) deleted the stored API key at once. | `style::confirm_button`: the first click asks inline "Remove the key from the macOS Keychain? This can't be undone." and only **Remove Key** does it. Undoable actions still have no confirmation. |
| About | — | Help > About Bananalyst: version, licence, font and icon credits. |

Not done, by design: Settings stays in Tools. On macOS it belongs in the application menu, which needs a native menu bar (out of scope for this cross-platform refresh). On Windows and Linux, Tools and Help are conventional places.

### Verification
* `cargo build`: no warnings. `cargo test --workspace`: **194 pass**, 0 fail, 8 opt-in (6 new: 4 dialog-button tests, 2 settings tests).
* Screenshots regenerated. The new `settings.png` shows Cancel then Save, right-aligned. `palette.png` shows ⇧⌘ glyphs (they were empty boxes before this fix).
* Not checked here: the window title and file dropping (they need a real window; the off-screen screenshots have no title bar), opening menus in screenshots, and Windows/Linux builds.


## UI refresh, phase 5 — 2026-11-24: window layout

| Area | Before | Now |
| --- | --- | --- |
| Views | A "Views" list in the sidebar, and each view repeated its own title ("Canvas", "Table" and so on) above its tools. | A segmented control in the toolbar (icons only when the window is narrow), with ⌘1–⌘5 unchanged. The repeated titles are gone, so each view starts with its own tool row. |
| Sidebar and inspector | Always shown, 490–1040 px together. | Each can be hidden from a toolbar button at its edge, the View menu, ⌃⌘S / Ctrl+Shift+S (sidebar) and ⌥⌘I / Ctrl+Alt+I (inspector), and the choice is remembered. With nothing selected and the Inspector tab showing, the inspector folds to a 44 px strip with Inspector, Findings and Assistant buttons. It uses its own panel id, so the full width is kept for when something is selected. |
| Review Queue and Run log | The Queue was a bottom split reachable only when results were waiting (or from a View checkbox). The Run log was a modal dialog that blocked the canvas. | One bottom panel with **Review Queue · N** and **Run log** tabs (Copy all, Export…, Clear). Both are always reachable from the status bar, the View and Tools menus, and ⇧⌘R. It never blocks the canvas, so tool output can be watched while working. |
| Status bar | "Saved \| Quiet mode off \| Audit log: 39 entries, chain verified \| Results: canvas (50/run) …". | "Saved · Quiet off · Audit ✓ 39 · Results → canvas (50)", with the details in tooltips and the two panel buttons on the right. Quiet mode is always visible, and in bold with its blocked count when on. An audit chain problem shows in the risk colour. |
| Toolbar | New, Open, undo/redo, Add, Run lookup, Capture, Plugins, Export, search, Quiet, theme, Settings. | Sidebar toggle, the views, undo/redo, Add, Run lookup, Capture, Export, search (takes the space left), Quiet, Settings, inspector toggle. New and Open live in the Case menu and the welcome screen. Plugins is in Tools. Light/dark is in View (and in Settings with Phase 6). With no case open, only search and Settings show. |
| Missing glyphs | — | A new test, `every_character_in_the_interface_has_a_glyph`, collects every non-ASCII character in `crates/app/src` (outside comments and the icon range) and asks egui whether the installed fonts can draw it. It found ⌫, which had been an empty box in the right-click menu and the shortcuts sheet: now Phosphor's backspace glyph on macOS and "Delete" elsewhere (`style::DELETE_KEY`). "→" in the status bar and on tool cards now uses the Phosphor arrow. |

### Verification
* `cargo build`: no warnings. `cargo test --workspace`: **195 pass**, 0 fail, 8 opt-in.
* Screenshots regenerated and checked: canvas (inspector shown), large canvas (inspector folded to its strip), the new `review-queue.png` (bottom panel) and the welcome screen (toolbar trimmed).
* Not checked here: resizing and hiding panels by hand, and Windows/Linux builds.


## 2026-11-24: Ethereum address and platform account types

Requested by the analyst: Ethereum address, and Facebook, Instagram, TikTok, YouTube, Google, X and WeChat accounts.

| Area | What changed |
| --- | --- |
| Types | Eight new `EntityKind`s, saved as `ethereum_address`, `facebook_account`, `instagram_account`, `tiktok_account`, `youtube_account`, `google_account`, `x_account` and `wechat_account`. Ethereum is listed under Money, the accounts under Identity and contact. Each has a label, plural, description and a Phosphor icon (`CURRENCY_ETH` and the platform logos, MIT; the logos only identify the platform an account is on). The addition is backward compatible: old cases load unchanged. An older version of Bananalyst opening a newer case reads the new types as "Other" (`#[serde(other)]`), and that is one-way. |
| Most specific type | `EntityKind::refined()`: a crypto address that is `0x` and 40 hex digits becomes an Ethereum address. A URL or online account that is a profile page (`platform_account()`) becomes that platform's account: one path segment on Facebook (and `profile.php?id=`), Instagram and X/Twitter, `/@handle` on TikTok, `/@handle`, `/channel/…`, `/c/…`, `/user/…` on YouTube. Posts, statuses, searches, groups, reels and videos stay URLs. Google and WeChat accounts have no profile URL and are typed by hand. It is applied where items are created (typed, pasted, imported, lookup and tool results), **before** the audit log entry is written, so the log records the type that is stored. Paste detection shows the specific type. |
| Earlier cases and watch-lists | `EntityKind::equivalents()`: an Ethereum address also matches a crypto address with that value, and a platform account also matches an online account or URL with that value. `Case::find_entity` and `Case::watch_index` use it, so adding a value that a case already holds under the older type returns the existing item (no duplicate), and watch-lists made before these types still flag the new ones. Existing items are **not** rewritten: their type changes only if the analyst changes it. |
| Lookups and tools | The three Ethereum lookups (Blockscout) accept both types and produce Ethereum addresses; the Bitcoin lookups no longer offer themselves for Ethereum addresses. SpiderFoot's "Ethereum address" events and tool help that mentions "eth"/"ethereum"/"evm" map to the new type. Sherlock, Maigret and SpiderFoot accounts on those platforms become platform accounts. |
| Exports | STIX 2.1: platform accounts are `user-account` objects with `account_type` (`facebook` and `twitter` from STIX's account-type-ov; `instagram`, `tiktok`, `youtube`, `google` and `wechat`, which the open vocabulary allows). GraphML and CSV carry the new codes. `PLUGIN_PROTOCOL.md` lists all 30 types (it was also missing `service`, `username` and `transaction`) and the refinement rule. |

### Verification
* `cargo build`: no warnings. `cargo test --workspace`: **203 pass**, 0 fail, 8 opt-in. The new `core/tests/entity_types.rs` (8 tests) covers: codes round-trip and old/unknown types load; profile URLs and posts on each platform; paste detection; no duplicates for items stored under the older types; old watch-lists matching; the audit log's type; the lookups' accepted types; STIX account types.
* Screenshot checked: the Types list shows the new types with their icons.


## UI refresh, phase 6 — 2026-11-24: appearance and accessibility

| Area | Before | Now |
| --- | --- | --- |
| Appearance | A light/dark switch (`prefs.dark`), light by default, ignoring the system. | **Match system / Light / Dark**, defaulting to Match system. egui reports the system theme on macOS, Windows and Linux (where the desktop portal says), and the app reads it every frame, so it follows the system at once. Older settings migrate: a saved `dark: true` stays Dark; anything else becomes Match system, because an old "not dark" may just be the default (tested). ⇧⌘L still switches, as an explicit Light or Dark choice. Settings has an Appearance section and View has an Appearance submenu; both apply at once. |
| Reduce motion | — | A setting (Settings, View menu) that turns off egui's animations (menus, collapsing sections), runs the force layout to rest at once instead of animating (bounded work for big boards), and keeps the "new item" highlight steady for 4 s instead of fading. egui does not expose the operating system's reduce-motion setting, so this is in-app. |
| Screen-reader names | Icon-only buttons (Undo, Redo, panel toggles, Settings, zoom controls, the minimap toggle, the inspector strip, Find next/close, Copy value, the × buttons on tool forms, the Group options menu, and the view switcher in narrow windows) were announced as an icon font's private-use character. | `style::icon_button` and `style::name` give each one its tooltip text as its accessible name. New test `accessibility::every_button_has_a_readable_name` opens the app on the sample case (with an item selected, and with the Review Queue open), walks the AccessKit tree, and checks that every button, check box, tab and menu item has a readable name. It also checks that it saw at least 20 buttons and the icon-only Undo button by name, so it cannot pass by finding nothing. |
| Keyboard | The canvas took Tab (to step through items), so keyboard users could not reach the toolbar or panels. | Ctrl+Tab, or Esc when nothing is selected, moves keyboard focus out of the canvas to the next control. Tab and Shift-Tab then work through the toolbar and panels as usual. Esc with a selection still clears it first. |

### Verification
* `cargo build`: no warnings. `cargo test --workspace`: **205 pass**, 0 fail, 8 opt-in.
* Screenshots regenerated. `settings.png` shows the Appearance section.
* Not checked here: VoiceOver itself (the test reads the same AccessKit tree VoiceOver gets), following a live system theme change, and Windows/Linux builds.

## UI refresh: summary

All six phases of `docs/design/cross-platform-ui.md` are on branch `ui-refresh`, together with the new Ethereum and platform-account types: 205 tests (37 more than at the start), no warnings. Open items, none blocking:
* A CI build on Windows and Linux. This Mac has no cross-compilers, and nothing here is platform-specific, but it is unverified.
* At low zoom, dense rows of pills can still overlap (this predates the refresh; label placement turns some into dots).
* Settings is in the Tools menu; on macOS it belongs in the application menu, which needs a native menu bar (out of scope by design).


## 2026-11-24: crypto addresses per chain; appearance button back in the toolbar

The analyst expected "Crypto address" to mean Bitcoin and asked for one type per chain: Bitcoin, Ethereum, Tether, Solana, Tron, Monero and "Other crypto address".

| Area | What changed |
| --- | --- |
| Types | New `bitcoin_address`, `tether_address`, `solana_address`, `tron_address` and `monero_address`. `crypto_address` keeps its code and is now labelled **Other crypto address** (Litecoin, Dogecoin, …), so old cases load unchanged. Icons: Bitcoin ₿ and Ethereum Ξ (Phosphor); Phosphor has no Tether, Solana, Tron or Monero logos, so they get a dollar sign, slanted bars, a triangle and a shield, and the label always names the chain. "Other" uses a stack of coins. |
| Recognising the chain (`model::crypto_chain`) | Bitcoin: Base58Check / Bech32(m), as before. Ethereum: `0x` + 40 hex. **Tron**: Base58Check, 34 characters, version byte 0x41. **Monero**: Monero's block Base58, 95 or 106 characters, network byte 18/19/42, Keccak-256 checksum. **Solana**: Base58 that decodes to exactly 32 bytes. There is no checksum, so it is checked last, only where nothing else matched, and a pasted Solana address is offered as a guess (the type chip corrects it in one click). **Tether** is never inferred: USDT is a token on Ethereum, Tron, Solana and others, so a USDT address is literally an address on one of those chains, and the analyst chooses the type. A Tether address is a separate item from the same address typed as Ethereum or Tron. |
| Lookups (`model::accepts_item`) | One rule replaces eight `accepts.contains(kind)` checks. A lookup takes an item if it accepts the item's type or an equivalent one (an old "crypto address" holding a Bitcoin address counts as Bitcoin), and a tool that accepts "crypto address" takes every chain, as tool descriptions always meant. The Bitcoin and Ethereum lookups now name only their own chain, so a Tron address is never offered a Bitcoin lookup, and the Bitcoin lookups now check the address really is Bitcoin. No Tether, Solana, Tron or Monero lookups yet. |
| Earlier cases and watch-lists | As with Ethereum: per-chain types match "crypto address" items and watch-list entries holding the same address, so there are no duplicates and old lists still flag. Nothing is rewritten. |
| Toolbar | The appearance button is back beside Settings: it shows the current choice (monitor = Match system, sun = Light, moon = Dark) and cycles through them, with its name for screen readers. |

### Verification
* `cargo build`: no warnings. `cargo test --workspace`: **208 pass**, 0 fail, 8 opt-in. New and updated tests in `entity_types.rs`: chain recognition with real published addresses (USDT's Tron contract, the Monero project's donation address), where one changed character breaks the checksum; Solana offered as a guess; Tether never inferred; lookups taking their own chain and old crypto items but not other chains; old Bitcoin items and watch-lists matching. Updated tests that expected Bitcoin to come out as "crypto address".


## 2026-11-24: financial and asset types, card masking, TronScan and Solscan

* **15 new types**: SWIFT/BIC, bank routing code (ABA, sort code, BSB, IFSC), payment card, payment app account, exchange account, smart contract/token, security (ISIN), company registration number, LEI, tax ID/VAT, property, vessel (IMO/MMSI), aircraft, vehicle (VIN), reference number. Detection by check digit (card brand+Luhn, LEI, ISIN, IMO, ABA), format (IFSC), labels next to the value (SWIFT/BIC, sort code, BSB, company no., VAT/EIN/TIN, MMSI, tail number) or as guesses (VIN, $cashtag). Payment links (paypal.me, venmo, cash.app, wise, revolut.me) become payment accounts with their service. A pasted LEI is now an LEI item; GLEIF accepts it.
* **Card masking**: the case keeps full card numbers; "Mask card numbers" (on by default, Report view and Export dialog) shows 411111XXXXXX1111 in the report, PDF, STIX, GraphML and CSV, and the audit log records `cards_masked`. Only numbers matching a card network's prefix, length and Luhn check are masked. The Evidence Bundle keeps full numbers (the verifiable copy). The inspector shows a card's network and masked form.
* **TronScan** (`tron-address`, no key needed; optional key): TRX balance, public address tag (e.g. exchange hot wallets), TRC-20 balances, USDT/TRC-20 and TRX transfers with both sides, into Money Flow. Verified live. **Solscan** (`solana-address`, key required): SOL balance and transfers; parser built on Solscan's documented format, **not verified live** (no key here). Both accept Tether addresses.
* Tests: **218 pass**, 0 fail. New `tests/lookups_tron_sol.rs` (real TronScan fixtures) and detection/masking tests in `entity_types.rs`; opt-in live test `live_tron_and_solana`.
* Follow-up: README and PLUGIN_PROTOCOL list all 50 type codes (checked by script); Settings has "Test connection" for TronScan and Solscan; a fictional `finance` demo case with `finance` and `report-masked` screenshots (`SHOTS=name,name` renders only those).
* Fix found by the screenshot: the mask used `*`, which the report's Markdown swallowed ("4111111111"). The mask is now `X` (411111XXXXXX1111), and a test checks it contains no Markdown characters.
* Solscan is not verified live (needs a paid key); its parser is tested on the documented response shape. TronScan is verified live.


## Milestone 3A — 2026-11-24: Starling Integrity Pack & quick polish

Implemented on branch `milestone-3a-integrity` (pure-Rust crypto stack, zero OpenSSL / C-library build dependencies across macOS, Windows and Linux).

| Area | What changed |
| --- | --- |
| Ed25519 bundle & audit signing | New `core::signing` (`ed25519-dalek` v2 `verify_strict`, zeroizing seeds, `#[serde(deny_unknown_fields)]`). Private seed lives exclusively in the OS Keychain / Credential Manager (`org.bananalyst.signing-key`); public identity (`signing-key.json`) holds hex, RFC 8410 SPKI PEM, and a 128-bit (32-hex) SHA-256 fingerprint. Exported bundles optionally include `manifest/bundle-signature.json` binding `manifest/sha256sums.txt`, optional `manifest/sha256sums.tsr` (`manifest_tsr_sha256`), and `audit/audit-log.jsonl`'s head hash; `bundle::verify_folder_with_key` and `verify.py` (with `--expect-key`, PEM-to-hex cross-check, duplicate-key rejection, stripped-signature detection against `bundle_export_started`, and fail-closed missing-`openssl` handling) verify signatures and reject tampering. Export fails closed with an error toast if Keychain access fails when signing is checked. |
| RFC 3161 for files, evidence & bundles | Extended RFC 3161 timestamping beyond web captures: local file captures auto-timestamp asynchronously when a TSA is configured, the Evidence Inspector offers **Request time-stamp** for any existing evidence item, and the Export dialog can attach `manifest/sha256sums.tsr` + `manifest/bundle-timestamp.json` over `manifest/sha256sums.txt` (requested before Ed25519 signing so the signature pins the `.tsr` bytes). Hardened `tsp.rs` and `verify.py` canonical DER `TSTInfo` parsing (SHA-256 OID, required nonce match, non-negative `PKIStatus`, no trailing bytes, per-asset `.tsr` + metadata cross-checks) and made UI/report copy clear that TSA CMS cert verification uses `openssl ts -verify`. |
| Bug caught by RFC 3161 test (`tsp.rs`) | `tsp::parse_response` sliced `&OID_TSTINFO[2..]` even though `OID_TSTINFO` already stored raw OID bytes without a DER tag/length prefix, which would have rejected valid RFC 3161 responses with `"token does not contain TSTInfo"`. Fixed to compare `*oid != OID_TSTINFO`. |
| IPFS CIDv1 content identifiers | New pure-Rust `core::cid` (`raw` codec `0x55`, `sha2-256` multihash, lowercase base32 `bafkrei…`, verified against official IPFS vectors). Exported as `cid_v1` in every Evidence Bundle asset metadata JSON, byte-verified in `verify_folder` and `verify.py`, and shown with a Copy button in the Evidence Inspector. |
| Inbound C2PA Content Credentials | Added `c2pa` v0.72 with `default-features = false, features = ["rust_native_crypto"]` (100% pure Rust, zero HTTP crates, in-memory `Cursor` inspection, zero temp files, 100 MB synchronous auto-check cap). Strictly separates `"trusted"` (verified C2PA trust anchor) from `"untrusted_signer"` (`C2PA intact (signer unverified)` + `Self-declared signer`), prioritizes magic bytes over HTTP `Content-Type` headers, scans embedded ingredient manifests for IPTC AI `digitalSourceType` assertions (`ai_generated`), and flags tampered manifests (`invalid`). |
| Bundle & filesystem hardening | Both `bundle::verify_folder` and `verify.py` reject symlinks anywhere in a bundle, Windows backslash/drive traversal, duplicate manifest entries, missing core files, empty audit logs, unknown struct fields, and duplicate JSON keys. |
| Quick polish | Cleared the 4 Clippy lints in `extract.rs` and `route.rs`; scoped `selection.bg_fill = c(p.row_selected)` inside `table.rs`'s `TableBuilder` (with plain text colour on selected Type cells) so selected Table rows match the spec's banana yellow. |

### Verification
* `cargo clippy --workspace --all-targets -- -D warnings`: 0 warnings.
* `cargo test --workspace`: **227 pass**, 0 fail, 9 opt-in ignored (including adversarial negative tests for PEM/hex split-brain, signature stripping, `--expect-key`, missing `openssl`, `manifest_tsr_sha256` pinning, non-SHA-256 / negative-status / trailing-byte DER `.tsr` spoofs, C2PA untrusted CA vs tampered vs MIME-spoofed vs AI-ingredient laundering, symlinks, backslash traversal, duplicate JSON keys, and empty audit logs).
* `SHOTS=table-light,settings,inspect-domain cargo test -p bananalyst screenshots -- --ignored`: regenerated and visually verified.
* `cargo build --release`: succeeds with 0 warnings.


## Milestone 3B — 2026-11-25: Local-first, citation-locked AI assistant

Implemented on branch `milestone-3b-assistant` with **zero new crate dependencies** (reuses `ureq` + `serde_json` and existing `CaseSettings`, `Method::Ai`, `Citation`, `EvidenceKind::AiOutput`, and `ActorKind::Ai` schema; 100% backward-compatible with existing `.bcase` files).

| Area | What changed |
| --- | --- |
| Local-first OPSEC, streaming & policy gate (`core::ai`, `core::net`) | Off by default (`ai_enabled = false`) and local-only by default (`local_models_only = true`, enforced on both runs and `Test & detect models`). Strict `is_loopback_url` parser permits `http://` only on `127.0.0.1` / `localhost` / `[::1]` and requires `https://` (`max_redirects(0)`, `https_only(true)`) on all non-loopback endpoints (rejecting lookalikes like `127.0.0.1.evil.com` and userinfo `@` tricks). Native Ollama `/api/chat` NDJSON streaming (`think: false` + `format: "json"` with automatic fallback) and OpenAI/Anthropic SSE streaming support atomic socket cancellation (`Cancel`) and generous per-read timeouts. |
| Open-ended chat & live multi-engine search (`core::websearch`, `core::ai`) | Added a truly open-ended **Chat & Search** mode alongside **Evidence Tools** in the Assistant tab. Chat prompts are free of unrelated case-context bloat; users choose **Web search: Auto / Always / Off** (default `Auto`), Bananalyst deterministically detects user search intent with fallback query extraction, and model-initiated searches on non-search prompts always pause in `SearchProposed` for human approval (preventing indirect prompt-injection search exfiltration). Live concurrent search queries **Google News RSS, Bing News RSS, Yahoo News RSS, Bing Web RSS, DuckDuckGo HTML/Lite, GDELT 2.0, and Wikipedia** over `Net` (`http(s)://`-validated URLs, honoring per-case Tor/SOCKS5h proxy), records honest `Method::Lookup` (`websearch.passive`, `http_status: None`) provenance on non-empty captures, and deterministically cross-matches results against existing case entities. |
| Anti-hallucination & prompt-injection defense | Wraps untrusted evidence, search results, case metadata, and prior chat turns in per-request random CSPRNG nonce boundaries (`<UNTRUSTED_*_nonce>`), collapses metadata/language newlines, applies payment-card masking across chat and tool prompts, verifies every quote verbatim against `case.blobs` **and** checks that proposed entity/relationship values actually appear inside their cited quote (defeating Trojan-quote prompt injection), records explicit `prompt_truncated` / `response_truncated` flags in `AiOutput`, and discloses `(AI-generated, confirmed by a person)` on both hypothesis-linked and loose claims in `report.md`. |
| Four Evidence Tools & UI polish (`assistant.rs`, `style.rs`, `dialogs.rs`, `inspector.rs`) | Dedicated **Extract entities & links**, **Draft cited claims**, **Propose lookup plan**, and **Translate evidence** workflows with dynamic entity scoping (`resolve_scope_entities`: canvas selection + 1-hop neighbors -> entities linked to or mentioned in the selected evidence + 1-hop neighbors -> newest-first case entities up to 30, with a live `Entities in scope` preview and auto-selection of newly captured search evidence); fixed `style::tag` globally (`TextWrapMode::Extend`) and moved `Passive` / `Contacts target` pills onto the action row of lookup plan cards so badges never stretch vertically. |

### Verification
* `cargo clippy --workspace --all-targets -- -D warnings`: 0 warnings.
* `cargo test --workspace`: **241 pass**, 0 fail, 9 opt-in ignored (+14 new tests across `ai.rs`, `websearch.rs`, and `tests/ai_assistant.rs` covering Trojan-quote rejection, indirect search-exfiltration blocking, cleartext non-loopback rejection, `Local models only` enforcement on model probing, loose AI claim report disclosure, search provenance, metadata/card sanitization, truncation flags, GDELT URL scheme checks, dynamic entity scoping, and Assistant accessibility).
* `SHOTS=settings,assistant cargo test -p bananalyst screenshots -- --ignored`: rendered and visually inspected.
* `cargo build --release`: succeeds with 0 warnings.


## Milestone 4 — 2026-11-25: Analyst power-workflows, SIFT claim stress-testing & knowledge exports

Implemented on branch `milestone-4-workflows` with **zero new crate dependencies** (100% pure Rust, backward-compatible `.bcase`).

| Area | What changed |
| --- | --- |
| Fresh-context SIFT claim stress-tester (`core::ai`, `inspector.rs`, `assistant.rs`) | Inspired by Buried Signals Spotlight: added one-click **Stress-test claim (SIFT)** in the Claim Inspector (`AiTaskSnapshot::StressTestClaim`). Runs an isolated fresh-context verification pass seeing only the claim, its supporting quotes, and cited evidence + Admiralty source grades / `AiOutput` / C2PA synthetic flags (zero chat history or drafting reasoning), backed by deterministic Rust post-checks (verbatim quote verification, strict ICD 203 confidence parsing, and a hard Admiralty provenance ceiling forbidding `Well-supported` or upward confidence boosts without readable `A–C / 1–3` primary sources). Strictly advisory, logged as `ActorKind::Ai`, with undoable **Append check to claim notes** (including stale-edit detection). |
| Obsidian Vault export (`core::export`, `dialogs.rs`, `palette.rs`) | Added `export::build_obsidian_vault` / `write_obsidian_vault` writing a fresh timestamped `<case>-obsidian-vault-<UTC>/` (`README.md`, `Entities/`, `Claims/`, `Evidence/`) with YAML provenance frontmatter (`sha256`, `cid_v1`, `c2pa_status`, `grade`, `review_status`, `ai_generated`) and escaped `[[wiki-links]]`. Enforces path-safe / Windows-safe collision-free filenames, refuses symlinked output roots, traps raw evidence inside dynamic-length backtick fences (blocking Markdown/HTML beacon & plugin breakouts), excludes rejected items and `rejected_only_evidence()`, and honors `mask_cards` across all metadata and URLs. |
| Vector Canvas SVG export (`core::export`, `dialogs.rs`, `palette.rs`) | Added pure-Rust `export::export_canvas_svg` rendering the analyst's arranged canvas with semantic category palette colors, solid/dashed review outlines, watch-list rings, `AI` badges, curved parallel quadratic Bézier edges, arrowheads, XML 1.0 escaping, `NaN`/`Inf` coordinate recovery + 16K viewport bounding, `mask_cards` (including `<title>`), and a bottom legend. |
| Money Flow & Timeline polish (`views.rs`) | Upgraded **Money Flow** with drag-to-pan, pinch/⌘-scroll zoom, `Fit` button, curved parallel arcs for repeated transfers between the same wallets, finite-amount guards, bidi-sanitized labels, and `place_labels` non-overlapping amount labels. Added `From` (`YYYY-MM-DD`), `To` (`YYYY-MM-DD`), keyword filter, and `Clear` controls to **Timeline**. |
| Streamlined Claim & OSINT Lookup Evidence workflow (`core::case`, `core::capture`, `dialogs.rs`, `findings.rs`, `inspector.rs`, `assistant.rs`, `canvas.rs`) | Added `Case::related_evidence_for` & `citable_evidence` so manually entered seed entities automatically surface OSINT lookup / CLI tool runs executed on them in the Entity Inspector, `New claim`, AI `Draft cited claims`, and Obsidian exports. Added first-class `EvidenceKind::Attestation` (`Case::add_attestation`), configurable per-case file attachment size limit (`CaseSettings::max_file_capture_mb`, default 50 MB with a Settings warning when extended), and a 3-way inline source adder (**Analyst attestation**, **Attach file / screenshot**, **Paste text** with inline Admiralty grading) inside `New claim` and existing claims. Added clickable `E1`/`E2` source legends + collapsible prompt transparency to SIFT cards (recognizing graded attestations and binary screenshots). Added draggable, connectable **Claim cards** directly on the Canvas (default shown, toggleable in toolbar, with a right-click menu including **Stress-test claim (SIFT)**, confidence, review, and entity linking) and fixed narrow-toolbar wrapping. |
| Directed Hierarchical Layout & Live Spacing Fixes (`core::graph`, `app.rs`, `canvas.rs`) | Fixed three layout bugs: (1) normal canvas dragging now locks nodes against force drift without silently setting `pinned = true` forever (and explicit Layouts clear stale pins unless **Keep pinned items fixed** is toggled on); (2) clicking a **Spacing** preset (`Compact`/`Normal`/`Spacious`/`Wide`) now immediately re-applies the active layout; (3) upgraded `hierarchical_component` to authority-seeded Sugiyama longest-path DAG layering (highest out/total-degree hubs anchor cycles & center Level 0, every directed edge flows strictly top-down or left-right, and 1-link source leaves tighten right above their target). Displayed the active layout name directly on the toolbar button (`Layout: Hierarchical (top-down)`). |

### Verification
* `cargo clippy --workspace --all-targets -- -D warnings`: 0 warnings.
* `cargo test --workspace`: **249 pass**, 0 fail, 9 opt-in ignored (+8 new tests covering fresh-context SIFT stress-testing, adversarial prompt-injection Admiralty ceilings & quote checks, manual seed entity -> OSINT lookup evidence resolution, Analyst Attestations, 50 MB configurable file attachment caps, SIFT source legends, Claim canvas cards, directed hierarchical layout & spacing, Obsidian vault hardening, and SVG export).
* `cargo build --release`: succeeds with 0 warnings.


## Milestone 3C — 2026-11-26: Modern Web Preservation (WACZ + Screenshots + Outbound C2PA)

Implemented on branch `milestone-3c-web-preservation` with zero external Python/Node/Docker dependencies (reusing already-resolved workspace crates `sha1`, `zune-jpeg`, `png`, `zip`, `flate2`, `c2pa`, and `ed25519-dalek`; 100% backward-compatible `.bcase`).

| Area | What changed |
| --- | --- |
| Pure-Rust WACZ 1.1.1 writer (`core::wacz`, `core::report`, `core::bundle`) | Generates standards-compliant ReplayWeb.page `.wacz` archives containing multi-member gzipped ISO 28500 WARC/1.1 records (`archive/data.warc.gz`), SURT-sorted CDXJ byte-offset indexes (`indexes/index.cdx.gz`), `pages/pages.jsonl` (`json-pages-1.0`), `datapackage.json`, and `datapackage-digest.json`. Strips `Authorization`, `Proxy-Authorization`, and `Cookie`/`Cookie2` from archived requests plus `Set-Cookie`/`Set-Cookie2` and `Content-Encoding`/`Transfer-Encoding` from CDP-decoded responses, and sanitizes Unicode bidi/control characters. Registered `application/wacz` -> `.wacz` in Evidence Bundles. |
| Isolated headless CDP capture & SSRF/OPSEC hardening (`core::web_capture`, `core::capture`) | Auto-detects executable Chrome, Brave Browser, Chromium, Edge, or Vivaldi binaries (with Settings override) and drives `--headless=new` over a loopback-only RFC 6455 WebSocket (`127.0.0.1`). Uses an ephemeral `0700` `--user-data-dir` wiped on exit, enforces Quiet Mode (`CaptureTicket`), blocks non-proxied WebRTC UDP STUN leaks (`--force-webrtc-ip-handling-policy=disable_non_proxied_udp`), enforces strict fail-closed proxy parsing (rejecting `,direct://` failover lists and argv credentials) + `--host-resolver-rules="MAP * ~NOTFOUND"` on Tor `socks5h://`, blocks localhost/LAN/CGNAT/link-local/IP-encoding SSRF pivots at three layers (`validate_capture_url`, CDP `Fetch.requestPaused`, and post-DNS `remoteIPAddress`), caps single subresources at 10 MB, and saves three linked, independently hashed & optional RFC 3161-timestamped evidence items: `.wacz` archive, full-page PNG screenshot, and searchable extracted DOM text. |
| Outbound C2PA Content Credentials (`core::signing`, `core::c2pa_check`) | Added pure-Rust RFC 8410 PKCS#8 + 2-certificate X.509 v3 Ed25519 chain generation (`CA:TRUE` local root -> `CA:FALSE` leaf bound to the analyst's Keychain Ed25519 key with `digitalSignature` + `id-kp-emailProtection`) and strictly offline `c2pa_check::sign_asset_bytes` using `c2pa 0.72` (`rust_native_crypto`, never bypassing Tor/Quiet Mode). Distinguishes first-hand browser screenshots (`c2pa.created` + `screenCapture`) from exported copies of existing evidence (`c2pa.published` + parent ingredient preservation so AI-generated `trainedAlgorithmicMedia` provenance can never be laundered away, honoring `mask_cards`). |
| Capture UX & Inline Image Preview (`dialogs.rs`, `inspector.rs`, `prefs.rs`) | Kept **Zero-script raw HTTP** as the default capture mode for maximum OPSEC, with **Rendered web archive (WACZ + screenshot + text)** as a one-click option. Added an in-memory, GPU-cached **inline PNG/JPEG image preview** in the Evidence Inspector (16 MP / 64 MB decompression bomb caps + scrollable tall-screenshot viewport) plus a ReplayWeb.page helper banner for `.wacz` archives. |

### Verification
* `cargo clippy --workspace --all-targets -- -D warnings`: 0 warnings.
* `cargo test --workspace`: **257 pass**, 0 fail, 10 opt-in ignored (+8 new unit & adversarial tests across `wacz.rs`, `web_capture.rs`, and `c2pa_check.rs` covering SURT canonicalization, WACZ 1.1.1 digest/CDXJ self-verification + cookie/bidi stripping, SSRF/loopback/LAN/octal-hex-dword IP blocking, WebRTC & Tor `socks5h://` remote DNS + `,direct://` failover rejection, non-executable browser rejection, outbound C2PA round-trip + 1-byte tamper detection, and AI-ingredient preservation on exported C2PA copies).
* Live headless browser integration test (`live_headless_browser_captures_js_dom_wacz_and_c2pa_screenshot`): passed end-to-end against real Brave Browser in 4.00s (JS DOM rendering -> `.wacz` archive -> full-page PNG screenshot -> outbound C2PA Content Credentials verification).
* `cargo build --release`: succeeds with 0 warnings.


## Milestone 5 (Wave 1) — 2026-11-26: Free OSINT Integration Expansion

Implemented on branch `milestone-5-free-osint` with **zero new crate dependencies**, strictly passive (`contacts_target: false`, Quiet-mode safe, routing through `Net` proxy/Tor/cache/rate-limits), full `RawEvidence` provenance and suggested Admiralty grades, lifting free built-in entity coverage from 10 to **33 of 50 entity types**.

| Area | What changed |
| --- | --- |
| Tier A Offline Identifier Decoder (`core::lookup::offline`) | Added unified `offline-decode` lookup (zero network, instant, Admiralty A1) decoding 9 entity types: `Vehicle` (ISO 3779 VIN check digit, WMI country/manufacturer, model year, plant/serial), `Vessel` (IMO mod-10 checksum & MMSI ITU-R M.585 station class + 200+ MID maritime flag states), `Iban` (ISO 13616 mod-97, country, BBAN & bank/sort-code split), `SwiftBic` (ISO 9362 bank/country/branch & passive/test flags), `BankCode` (US ABA Fed district + checksum, Indian IFSC, 6-digit UK sort/AU BSB), `PaymentCard` (ISO/IEC 7812 brand/Luhn/BIN/MII; stores only masked PAN in `RawEvidence`), `PhoneNumber` (ITU-T E.164 calling code to country/region), `Security` (ISO 6166 ISIN country & NSIN), and `MoneroAddress` (mainnet standard/subaddress/integrated + 64-bit payment ID). |
| Tier B Assets & Geolocation (`core::lookup::assets_geo`) | Added `nhtsa-vin` (**NHTSA vPIC**, US DOT vehicle VIN decoder linking manufacturer `Organisation` and assembly plant `Location`), `adsbdb` (**ADSBdb**, aircraft tail/Mode-S hex linking owner, manufacturer and country), and `nominatim` (**OpenStreetMap Nominatim**, forward address and reverse `lat, lon` geocoding at ≤1 req/s). |
| Tier B Corporate & Financial (`core::lookup::corporate`, `sources::Gleif`) | Extended **GLEIF** (`gleif`) to accept `CompanyNumber` via `filter[entity.registeredAs]` and link `Organisation` + `Lei`. Added `sec-edgar` (**US SEC EDGAR** submissions & EFTS search using SEC-compliant project User-Agent; links CIK, EIN `TaxId`, addresses `Location` and recent filings `Document` with Timeline dates), `eu-vies` (**EU VIES** VAT validation linking disclosed `Organisation` & `Location` while ignoring `"---"` redacted placeholders), and `openfigi` (**OpenFIGI v3** ISIN mapping to ticker, FIGI, exchanges and issuer `Organisation`). |
| Tier B Cyber & Network (`core::lookup::cyber`) | Added unified `cve-intel` (**NIST NVD v2 + FIRST EPSS + CISA KEV** cached catalog) for `Cve`, `circl-hashlookup` (**CIRCL Hashlookup** 6.6B+ NSRL known-good file corpus linking equivalent hashes & filename) for `Hash`, and `ripestat` (**RIPEstat** `network-info`, `as-overview`, `announced-prefixes`, `abuse-contact-finder`) for `Network` (ASN/CIDR) and `IpAddress`. |
| Tier B Crypto & Identity (`core::lookup::chain_ext`, `identity`, `dialogs.rs`) | Added `smart-contract` (**Blockscout v2 + Sourcify v2**, linking deployer `EthereumAddress`, creation `Transaction`, proxy implementations and ERC-20 token stats with per-endpoint evidence attribution), `solana-rpc` (**Solana Public JSON-RPC**, zero-key SOL balance, SPL token holdings and recent `Transaction` signatures/timestamps), `public-profiles` (**GitHub + Bluesky** public profile JSON APIs for `Username`/`OnlineAccount`), and `email-profiles` (**Gravatar v3** local SHA-256 hash only + **Ubuntu HKP** PGP keyserver fingerprints & co-listed alias UIDs). Added optional per-case `CaseSettings::split_email_lookups` (off/combined by default; when enabled in Settings, exposes standalone `gravatar` and `pgp-keyserver` lookups and skips `pgp-keyserver` in batch *Run all suitable lookups*). Hardened `Draft` builders against Unicode bidi/control injection, enforced strict `http(s)://` URL & SEC filing path validation, char-safe UTF-8 slicing, source health badge prefixes, and chain-specific `TetherAddress` matching. |

### Verification
* `cargo clippy --workspace --all-targets -- -D warnings`: 0 warnings.
* `cargo test --workspace`: **281 pass**, 0 fail, 11 opt-in ignored (+24 unit, adversarial and real-fixture tests across `lookup::offline`, `tests/lookups_wave1.rs`, and `crates/app` using 28 captured JSON/text fixtures, UTF-8/bidi/URL-scheme/traversal negative controls, `TetherAddress` chain matching, and `split_email_lookups` UI/audit checks; updated `tests/quiet_mode.rs` verifying all 16 new lookup entries declare `contacts_target: false`).
* Live integration verification (`cargo test -p bananalyst-core --test live_lookups live_wave1_free_osint -- --ignored --nocapture`): **16/16 live cases passed** end-to-end in 27.59s.
* `cargo build --release`: succeeds with 0 warnings.


## Milestone 5 (Wave 2) — 2026-11-27: European Corporate Registries, Malware/Maritime & Curated CLI Tools

Implemented on branch `milestone-5-wave2-osint` with **zero new crate dependencies**, strictly passive (`contacts_target: false`, Quiet-mode safe, routing through `Net` proxy/Tor/cache/rate-limits), and full `RawEvidence` provenance.

| Area | What changed |
| --- | --- |
| Zero-key European corporate registries (`core::lookup::corporate_eu`) | Added `fr-annuaire` (**France Annuaire des Entreprises**, `recherche-entreprises.api.gouv.fr` — searches by company name, SIREN/SIRET or director name; links HQ, VAT numbers, revenue and named `dirigeants` people & corporate officers) and `no-brreg` (**Norway Brønnøysundregistrene**, `data.brreg.no` — searches by company name or 9-digit org number; links HQ, historical names, website domain and `/roller` managing directors, board members and auditors). |
| Free-key UK corporate & maritime registries (`core::lookup::corporate_eu`) | Added `uk-companies-house` (**UK Companies House**, free Basic Auth key — company profile, registered office, `/officers` directors/corporate secretaries with appointment dates, and `/persons-with-significant-control` beneficial owners) and `gfw-vessels` (**Global Fishing Watch v3**, free Bearer token — vessel identity search by IMO, MMSI, callsign or ship name linking cross-IDs, flag state, vessel type/gear, registered owners and AIS transmission dates). |
| Free-key malware & threat intelligence (`core::lookup::threat_intel`, `core::net`) | Added `malwarebazaar` (**abuse.ch MalwareBazaar**) and `urlhaus` (**abuse.ch URLhaus**) sharing the existing single `threatfox` abuse.ch `Auth-Key` in Keychain (1 key unlocks all 3 abuse.ch feeds), plus `virustotal` (**VirusTotal v3**, free `x-apikey`, 15 s rate limit for 4 req/min free tier — strictly passive `GET` report lookups only, never uploading files or submitting URLs). Hardened `Net::get_with` / `Net::post_with` so secret-bearing headers (`Authorization`, `Auth-Key`, `x-apikey`, `token`) enforce `https://` and `max_redirects(0)`. |
| Curated CLI tool manifests (`core::tools`, `tools/{yt-dlp,ghunt,phoneinfoga}.json`) | Added 3 shipped CLI manifests with dedicated built-in parsers: **`yt-dlp`** (`youtube_account`, `tiktok_account`, `instagram_account`, `x_account` — passive `--dump-single-json --skip-download --no-playlist --ies default,-generic` metadata & bio link extraction with generic arbitrary-website scraping disabled), **`ghunt`** (`email`, `google_account` — off by default until `ghunt login`), and **`phoneinfoga`** (`phone_number` — country, carrier, line type and E.164 formatting, with explicit search-dork OPSEC note). |
| Skip-unkeyed *Run all* polish (`core::lookup`, `app.rs`, `canvas.rs`, `palette.rs`, `prefs.rs`, `dialogs.rs`) | Added `Lookup::needs_api_key()` across all key-gated built-in lookups and CLI tools (`OpenSanctions`, `ThreatFox`, `Solscan`, `UkCompaniesHouse`, `GlobalFishingWatch`, `MalwareBazaar`, `Urlhaus`, `VirusTotal`, `ToolLookup`). *Run all suitable lookups* now automatically skips services whose API key is not saved yet, while individual lookup menus and the Command Palette display them with a key icon and `(needs key)` hint. |

### Verification
* `cargo clippy --workspace --all-targets -- -D warnings`: 0 warnings.
* `cargo test --workspace`: **292 pass**, 0 fail, 12 opt-in ignored (+11 new tests in `tests/lookups_wave2.rs`, `core::net`, and `crates/app` covering real captured France/Norway JSON fixtures, UK Companies House / GFW / MalwareBazaar / URLhaus / VirusTotal parsers & key guards, HTTPS/zero-redirect credential protection, UTF-8 date-slicing safety, `yt-dlp`/`ghunt`/`phoneinfoga` parsers & OPSEC scoping, and skip-unkeyed *Run all* UI logic; updated `tests/quiet_mode.rs` and `tests/tools.rs`).
* Live integration verification (`cargo test -p bananalyst-core --test live_lookups live_wave2_osint -- --ignored --nocapture`): zero-key France & Norway registries verified end-to-end live.
* `cargo build --release`: succeeds with 0 warnings.


## Milestone 5 (Wave 3) — 2026-11-27: Complete the Free OSINT Sweep

Implemented on branch `milestone-5-wave3-osint` with **zero new crate dependencies**, strictly passive (`contacts_target: false`, Quiet-mode safe, HTTPS-only + zero-redirect on keyed requests), and full `RawEvidence` provenance.

| Area | What changed |
| --- | --- |
| Zero-key open OSINT lookups (`core::lookup::open_intel`) | Added `littlesis` (**LittleSis** power-mapping entities + `/relationships` boards, political donations with Money Flow amounts, lobbying & SEC CIKs), `peeringdb` (**PeeringDB** ASN & operator interconnection metadata), `urlscan` (**urlscan.io** strictly passive `/api/v1/search/` historical scan archive with optional `API-Key`), and `xposedornot` (**XposedOrNot** zero-key public email breach lookup; honors `split_email_lookups` in batch *Run all*). |
| Free community-key OSINT lookups (`core::lookup::community_intel`) | Added `occrp-aleph` (**OCCRP Aleph** FollowTheMoney search across leaks, court filings & corporate registries), `abuseipdb` (**AbuseIPDB v2** IP abuse confidence score, ISP, Tor flag & hostnames), `greynoise` (**GreyNoise Community v3** RIOT benign-service vs. internet scanner classification), and `alienvault-otx` (**AlienVault OTX** community threat Pulses, adversaries & malware families). All 4 report `needs_api_key()` so *Run all suitable lookups* skips unconfigured services cleanly. |

### Verification
* `cargo clippy --workspace --all-targets -- -D warnings`: 0 warnings.
* `cargo test --workspace`: **301 pass**, 0 fail, 13 opt-in ignored (+9 new tests in `tests/lookups_wave3.rs` using 5 real captured JSON fixtures plus negative/hostile controls; hardened `urlscan` exact-URL Lucene queries + IPv6 URL parsing, `split_email_lookups` skipping on `occrp-aleph` email items, UTF-8 percent-decoding & host validation on `littlesis` relationship slugs, `clean_http_url` validation on `peeringdb` / `greynoise` links, whitespace key normalisation, and strict local `Domain`/`Email` input checks; updated `tests/quiet_mode.rs`).
* Live integration verification (`cargo test -p bananalyst-core --test live_lookups live_wave3_free_osint -- --ignored --nocapture`): all 4 zero-key Wave 3 endpoints verified live end-to-end.
* `cargo build --release`: succeeds with 0 warnings.


## Milestone 5 (Option A) — 2026-11-27: Public Open-Source Release Prep (`v1.0.0`)

Prepared Bananalyst **1.0.0** on `milestone-5-release-prep` (and clean zero-private-history branch `public-main`) for public open-source release under **GNU AGPL-3.0-or-later**.

| Area | What changed |
| --- | --- |
| Version `1.0.0` & attribution (`Cargo.toml`, `layout.rs`, `dialogs.rs`) | Bumped workspace version to `1.0.0` and attributed authorship to **Risky Business Solutions** across workspace manifests, the Welcome screen footer, `Help > About`, and documentation, preserving `AGPL-3.0-or-later` and all bundled-font glyph & accessibility invariants. |
| Repository hygiene (`.gitignore`, git index & `public-main`) | Expanded `.gitignore` to block case/graph files (`*.bcase`, `*.mtgl`, `investigation.cany/`, `inspiration/`), OS/editor metadata, and local run/session logs (`agent-session.jsonl`, `build-activity.log`, `craft.json`, `feed.json`, `usage.json`, `questions.json`, `inbox/`, `checks/`, `pinned/`, `attachments/`). Untracked previously committed local/session files via `git rm --cached` without touching local files on disk, and generated a clean `public-main` branch with zero private files in commit history. |
| Public documentation & screenshots (`README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/site/`) | Rewrote `README.md` and `docs/site/OVERVIEW.md` for `1.0.0` covering all 50 entity types, 49 built-in lookups, 17 CLI tool manifests, Starling cryptographic integrity (Ed25519, RFC 3161, CIDv1, C2PA), WACZ 1.1.1 web preservation, Local-First AI + SIFT stress-testing, and Obsidian/SVG/STIX/Bundle exports; added `SECURITY.md` and `CONTRIBUTING.md`; regenerated fresh `1.0.0` screenshots in `docs/site/screenshots/`. |
| Cross-platform CI & release packaging (`.github/workflows/{ci,release}.yml`) | Added `ci.yml` (`cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `verify_bundle.py` syntax/functional verification on macOS, Ubuntu, and Windows) and `release.yml` (automated `v*` tag builds packaging macOS Universal/Apple Silicon `.dmg`, Linux `.deb` + `.AppImage`, Windows `.msi` + `.zip`, and `SHA256SUMS.txt`). |


## v1.0.1 — 2026-11-29: Matte-Black App Icon & Zero-Prompt Lazy Keychain Loading

| Area | What changed |
| --- | --- |
| Matte-black desktop app icon (`crates/app/assets/bananalyst-app-icon.png`, `style.rs`, `main.rs`, `release.yml`) | Added a dedicated `1024×1024` matte-black background yellow-banana app icon (replacing the transparent PNG that macOS wrapped in a default white squircle) for macOS `.icns`, Linux `.deb`/`.AppImage`, and the runtime window icon, while preserving the transparent banana logo for the Welcome screen, `Help > About`, and `README.md`. |
| Strictly lazy OS Keychain loading (`prefs.rs`, `app.rs`, `dialogs.rs`, `plugins.rs`) | Eliminated all OS Keychain reads from app startup (`App::new`, `reload_tools`), opening Settings, and opening Plugins so users never see an unexpected Keychain access popup before the window opens. Non-secret saved key names are cached in `prefs.saved_keys` (never secret values); secrets and master passphrases are fetched lazily only at the moment a keyed lookup/tool runs, an encrypted `.bcase` is opened, or the user clicks *Check saved keys* in Settings. |


## v1.2.1 — 2026-12-26: fixes from a code review of v1.2.0

A review of the code found 16 problems by running it and five more by reading. This section covers all of them, and the ones that came up on the way.

| Problem | Cause | What changed |
| --- | --- | --- |
| Details of another company or person of a similar name on an item, up to a sanctions flag | Registers answer a name search with whatever comes close, and thirteen lookups took the first answer. | `lookup/names.rs`: a record belongs to the searched item only when it has the same name and no other record in the answer does. Everything else is a possible match, an item of its own. |
| In a case with Tor or a proxy, DNS, tools and plugins went out directly | Only requests through `net.rs` followed the setting. | What makes its own connections is refused unless it is known to follow the proxy. Manifests say so (`proxy`, `offline`; plugins `"proxy": true` or `"network": false`). A proxy that cannot be used stops every request. |
| A readable backup next to a protected case | Protecting encrypted the case file only. | Its backups are encrypted with the same key. "Protected" is said only after the file has been written. |
| The chat of one case went along to the next | The assistant was cleared on closing, not on opening over an open case. | One place clears it for opening, creating and closing. |
| Captures, time-stamps and lookups landed in the wrong case, or used its network settings | A finished job was added to whichever case was open. | Jobs belong to the case they were started for. Its results wait in memory until it is opened again. Each opened case has a network client of its own. |
| Text in some scripts ended the app | Text was cut at byte positions, which can fall inside a character. | Cuts at character boundaries. A fault in a lookup or in any other background work is reported as an error (`util::guarded`). |
| Notes and unsaved changes lost on closing | A note was stored only when its box lost the focus, and the window closed whether or not the save had worked. | What is being typed is stored first. When a save fails, the case stays open and the analyst chooses. Cmd+Q saves too, and what cannot be saved is offered at the next start. |
| Wrong amounts of payments | A second payment replaced the first, only the last transfer of a transaction counted, failed payments counted, and ERC-20 transfers were never read. | One link per payment, exact sums per transaction (`lookup/transfers.rs`), failed payments without an amount, token transfers read, unknown tokens shown with their contract. |
| Merging two items dropped payments | One link of each kind was kept. | Links become one only when they state the same fact (`Relationship::same_fact`). |
| LittleSis linked a company to itself and lost donations | The second party was always taken for the other side. | The other side is the party that was not searched, and every donation is kept with its period. |
| One ship with the names and numbers of five | The details of all results went to the searched ship. | Only a single ship with that name or number gives its details; owners are now asked for. |
| The assistant read only the first 24 KB of a text without saying so | A fixed cut, and no context size for Ollama. | Texts are read in parts that are named, with a button to read on. Quotes are checked against the whole text. Broken-off answers are errors. |
| A slow local model was cut off after five minutes | One limit for the whole answer. | The limit is on silence: ten minutes for this computer, five for a service. |
| The preset cloud models no longer existed | Retired by their providers. | Current models; the temperature is left out for models that refuse it. |
| The case search crashed or missed text | It searched a lower-case copy and used its positions in the text, and cut at 256 KB. | Positions are counted in the text itself, up to 8 MB. |
| Merging a case swapped the names and references of its sources | Two arguments in the wrong order. | Fixed; a source that both cases have stays one. |
| Phone numbers shown as payment cards | One in ten German mobile numbers passes the card check. | A number with "+" and at most 15 digits is a phone number. |
| Text of an export calculated as a formula in a spreadsheet | Cells starting with `=`, `+`, `-` or `@`. | An apostrophe in front, taken off again on import. |
| Backslashes and lost underscores in names in the report | The PDF undid only two of the escapes, the screen none. | `report::plain_text` undoes exactly what the report escapes, for both. |
| Nothing was saved after a case was renamed during a save | The save was matched by path. | Renaming waits for the save. |
| Windows: a crash while saving could leave no case file | The old file was deleted first. | The new file replaces the old one in one step, tried again while another program has it open. |
| Windows: new cases in a hidden folder | There is no `HOME`. | Windows is asked for the Documents folder. |
| Windows: no command-line tool was ever found, and none could be installed | Names without `.exe`, a Mac's folders, a cleared environment without `SystemRoot`. | Endings, Python's own folders, the variables that programs need, no console windows, environments with `Scripts`. What comes from Homebrew has to be installed from its website. |
| Empty boxes in place of arrows, as in the links of the case search | The fonts of the app have no arrows. | A font that comes with egui is the last resort for proportional text too. |
| The tools window was wider than its content, showed one tool at a time, and its form was longer than a small screen | Lines that did not wrap, and a list that never got more room than a new window has. | Lines wrap, the list is up to 520 high, the form scrolls. |

Old cases load unchanged, and what they already hold stays as it is. Running a lookup again corrects the amounts of payments and adds missing ones. It does not take the details of another company, person or ship off an item: the item and what the lookup added with it have to be deleted before the item is added and looked up again. A `sent_funds` link that an earlier version made for a failed payment has to be deleted by hand, and a readable `.bcase.bak` next to a case that was protected earlier stays until somebody removes it.

### Verification
* `cargo clippy --workspace --all-targets -- -D warnings`: 0 warnings, for Linux and for Windows (`x86_64-pc-windows-gnu`).
* `cargo test --workspace` on Linux: **415 pass**, 0 fail, 13 opt-in ignored (316 before).
* The same tests as a Windows program under Wine: **406 pass**, 0 fail. Some tests are for one system only.
* Every fix was taken out again to see its test fail. No test covers that Windows opens no console windows for tools, nor the variables `SystemRoot` (Wine sets it anyway), `PATHEXT` and `PROCESSOR_ARCHITECTURE`.
* With the Windows program under Wine, the app's installer installed yt-dlp from the internet, found it and ran it.
* Changed lookups tried against the real services: SEC EDGAR, GLEIF, the French and Norwegian registers, LittleSis, ProPublica, Solana and Tron.
* Not tried there: the Ethereum lookups, the US lobbying and campaign finance registers, the lookups that need a key (OpenSanctions, OCCRP Aleph, UK Companies House, Global Fishing Watch, Solscan) and the cloud models. Their tests use a stand-in server or saved answers.
* `cargo build --release`: 0 warnings.

### Release build
* The Release workflow is now started by hand and builds the Linux and Windows files into a draft release. The Mac app is made with `scripts/sign-macos.sh` on a maintainer's Mac and added before the draft is published, which sets the version's tag. The steps are in `docs/RELEASING.md`. GitHub's Mac job was cancelled in the queue for 1.1.0 and at first for 1.2.0, and without the Apple certificate it can only make an unsigned app.
* A trial run of `release.yml` made the Linux and Windows files. The `.deb`, `.AppImage` and `.tar.gz` start. Under Wine the `.msi` replaces an installed 1.2.0, and the app starts from it and from the `.zip`.
* `cargo test --workspace` with the new version number: 415 pass. The code also compiles for Intel Macs (`x86_64-apple-darwin`, 0 warnings).
