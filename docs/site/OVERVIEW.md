# Bananalyst 1.0: every finding, traceable to its source

Bananalyst is a local-first, open-source desktop workbench built by **Risky Business Solutions** for
investigations of fraud, financial crime, corporate due diligence, cyber threat intelligence,
maritime/aviation tracking and blockchain tracing — designed for work that must hold up in court,
regulatory filings or published journalism. See the [README](../../README.md).

![Welcome screen of Bananalyst 1.0 showing quick case creation, local-first storage notes, and Risky Business Solutions attribution.](screenshots/welcome.png)

*Start in one click: local `.bcase` files, zero accounts, zero telemetry.*

![The Bananalyst Canvas showing entities, unreviewed lookup results, watch-list hits, and the Inspector with properties, Admiralty grading and provenance.](screenshots/board-light.png)

*The Canvas and Inspector on the fictional Harbor Lane sample case (light theme).*

---

## Core Capabilities in 1.0

* **Open Canvas + Claim Cards**: paste raw text or indicators (`⌘V` / `Ctrl+V`) with checksum
  validation across **50 entity types**; arrange graphs with incremental force, **Sugiyama directed
  hierarchical** (with routed S-curves and shared trunks), radial, block, circular or grid layouts;
  and place cited **Claim cards** directly alongside the entities they evaluate.
* **54 Built-in Lookups & 16 CLI Tools**: instant offline standards decoding (VIN, IMO/MMSI, IBAN,
  BIC, routing codes, card BIN/Luhn, E.164 phone, ISIN, Monero) plus 48 passive lookups across DNS/
  RDAP/CT/urlscan.io/RIPEstat/PeeringDB, Shodan/AbuseIPDB/GreyNoise/OTX/NVD+EPSS+KEV/abuse.ch/
  VirusTotal, GLEIF/SEC EDGAR/UK Companies House/France Annuaire/Norway Brønnøysund/EU VIES/
  OpenFIGI/LittleSis/OCCRP Aleph/OpenSanctions, GitHub/Bluesky/Gravatar/PGP/XposedOrNot, NHTSA/
  ADSBdb/Global Fishing Watch/Nominatim, and Bitcoin/Ethereum/Sourcify/Tron/Solana — plus one-click
  curated CLI tools (`Sherlock`, `Maigret`, `holehe`, `yt-dlp`, `GHunt`, `PhoneInfoga`,
  `SpiderFoot`, `subfinder`, `dnstwist`, `ExifTool`, …).
* **Quiet Mode & Tor/SOCKS5h OPSEC**: one switch (`⌥⌘Q` / `Ctrl+Alt+Q`) blocks every lookup, tool
  and capture that would contact target infrastructure directly, and per-case fail-closed proxy
  settings route traffic over Tor with remote DNS resolution.
* **Cryptographic Provenance & Web Preservation** *(inspired by [Starling Lab for Data Integrity (Stanford/USC)](https://github.com/starlinglab/integrity-v2))*: Ed25519 bundle/audit signing, RFC 3161
  trusted timestamps, IPFS CIDv1 (`bafkrei…`), inbound & offline outbound **C2PA Content
  Credentials**, zero-script raw HTTP capture (default) plus isolated headless browser **WACZ 1.1.1**
  archives and full-page screenshots.
* **Local-First AI Assistant & SIFT Stress-Testing**: off by default per case (with an optional
  **Local models only** lock for sensitive cases), supporting local **Ollama** and HTTPS-only cloud endpoints, with
  verbatim quote verification against stored evidence blobs and isolated **SIFT** claim checks bound
  by Admiralty provenance ceilings.
* **Court-Ready & Analyst Exports**: verifiable **Evidence Bundles** (`python3 verify.py`),
  payment-card-masked Markdown & PDF reports, **Obsidian Vaults**, **Vector Canvas SVGs**, **STIX
  2.1**, **GraphML** and **CSV**.

---

## One Colour, One Meaning

Confirmed (plain outline) · Unreviewed (teal, dashed) · AI-generated (blue, `AI:`) · Watch-list hit
(crimson, warning icon) · Selected / Primary / Quiet ON (banana yellow). Every state pairs colour
with a non-colour cue, and both themes pass automated WCAG 2.1 AA contrast tests.

## Screens

![Dark theme with Quiet mode ON blocking active lookups.](screenshots/board-dark.png)

*Dark theme with Quiet mode ON.*

![Directed hierarchical infrastructure graph with routed S-curve and shared-trunk links.](screenshots/hierarchy.png)

*Directed hierarchical layout with routed links and live spacing presets.*

![Local-first AI Assistant panel showing citation-locked tools and SIFT claim stress-testing.](screenshots/assistant.png)

*Local-first AI Assistant & SIFT claim stress-tester (off by default; optional local-only lock per case).*

![Sortable and filterable Table view showing entities, types, review status, Admiralty grades and provenance.](screenshots/table-light.png)

*Table view: sortable and filterable across entities and relationships.*

![A 600-item canvas where same-type items fold into groups and labels never overlap.](screenshots/large-board.png)

*600-item board with automatic grouping and collision-free labels.*

![The Command Palette opened with Command-K listing commands, shortcuts and lookups.](screenshots/palette.png)

*Command palette (`⌘K` / `Ctrl+K`).*

---

## Integrity You Can Independently Verify

| Layer | Mechanism |
| --- | --- |
| Protected `.bcase` files | Argon2id (RFC 9106) + XChaCha20-Poly1305; every stored hash and reference re-verified on open. |
| Audit log | Append-only canonical JSON hash-chained with SHA-256 and optionally signed with Ed25519. |
| Captured evidence | Exact server/file bytes + SHA-256 + IPFS CIDv1 + optional RFC 3161 `.tsr` timestamp + C2PA verification/signing; rendered web captures stored as standard WACZ 1.1.1 archives. |
| Evidence Bundle | Independently checkable via `python3 verify.py` or `shasum -a 256 -c manifest/sha256sums.txt` (see [EVIDENCE_BUNDLE.md](../../EVIDENCE_BUNDLE.md)). |
| External tools & plugins | Executed without a shell in a cleared environment with timeouts, byte caps and key redaction (see [PLUGIN_PROTOCOL.md](../../PLUGIN_PROTOCOL.md)). |

---

Built by **Risky Business Solutions** · Version **1.0.0** · Licence: [AGPL-3.0-or-later](../../LICENSE).
All names and indicators in the demo cases are fictional. Fonts: Atkinson Hyperlegible Next & Mono
(SIL OFL 1.1); icons: Phosphor Icons (MIT).
