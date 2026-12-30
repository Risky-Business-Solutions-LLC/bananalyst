<div align="center">

<img src="crates/app/assets/bananalyst-logo.png" alt="Bananalyst logo" width="112" />

# Bananalyst

**Open-canvas OSINT link-analysis workbench with cryptographic provenance.**

Local-first desktop app for macOS, Windows & Linux · Zero accounts · Zero telemetry

Built by **Risky Business Solutions** · Version **1.2.2** · Licence: [**GNU AGPL-3.0-or-later**](LICENSE)

<br />

<img src="docs/site/screenshots/board-light.png" alt="Bananalyst 1.0 open canvas in Light mode showing entities, Claim cards, watch-list hits, and the Inspector with Admiralty grading and provenance" width="100%" />

<sub><em>Light mode — open canvas with Claim cards, watch-list hits, and full provenance in the Inspector.</em></sub>

<br /><br />

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/site/screenshots/board-dark.png" alt="Bananalyst 1.0 in Dark mode with Quiet mode enabled" width="100%" /><br />
      <sub><em>Dark mode · Quiet mode ON</em></sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/site/screenshots/hierarchy.png" alt="Bananalyst 1.0 directed hierarchical layout with routed S-curve and shared-trunk links" width="100%" /><br />
      <sub><em>Directed hierarchical layout · Routed links</em></sub>
    </td>
  </tr>
</table>

<sub>Includes Light, Dark, and Match System themes · <a href="docs/site/OVERVIEW.md">See all screens</a></sub>

</div>

---

An open-canvas link-analysis workbench for open-source investigations of fraud, financial crime,
corporate due diligence, cyber threat intelligence, maritime/aviation tracking and blockchain
tracing. You paste, draw and look things up on a canvas; cryptographic provenance, evidence hashes
and an append-only audit log stay quietly in the background so every finding remains traceable to
its source.

Local-first: each case is a single `.bcase` file on your computer. No account, no cloud backend, no
telemetry, and no network traffic except the lookups, tools and captures you explicitly run.

---

## First five minutes

1. **Open the app and click New case.** No sign-up, no password, no setup wizard. Your case is saved
   in the folder `Bananalyst Cases` in your Documents and autosaves as you work (`Saved` in the
   status bar).
2. **Paste anything onto the canvas (`⌘V` / `Ctrl+V`).** An email, domain, wallet, IBAN, VIN, IMO
   vessel number, company number, `@handle` or an entire paragraph: indicators are extracted with
   checksum validation where standards define one, and added in a tidy grid.
3. **Right-click an item.** Choose *Run all suitable lookups* at the top (which automatically skips
   unconfigured API-key services and anything blocked by Quiet mode), or run a single lookup or
   command-line tool. New results arrive with a teal dashed outline (*unreviewed*), and `⌘Z` /
   `Ctrl+Z` undoes an entire lookup in one step.
4. **Build and test your findings.** Select any item to inspect its raw evidence, inline image
   preview, Admiralty grade (`A–F` / `1–6`) and notes. Open *Findings* to write hypotheses and
   claims, place **Claim cards** directly on the canvas, and run an isolated **SIFT** stress-test to
   check whether cited evidence genuinely supports a claim's confidence level.
5. **Preserve and export.** Capture web pages (zero-script raw HTTP by default, or opt-in rendered
   **WACZ 1.1.1** web archives + C2PA-signed screenshots), sign and timestamp your **Evidence
   Bundle** (`verify.py`), or export Markdown/PDF reports, **Obsidian Vaults**, **Vector Canvas
   SVGs**, **STIX 2.1**, **GraphML** and **CSV**.

Want full-disk case encryption? *Case > Protect* encrypts `.bcase` files with **XChaCha20-Poly1305**
using an **Argon2id**-wrapped master passphrase and a one-time recovery key.

---

## What Bananalyst 1.0 includes

### Canvas, Views & Structured Analysis
* **Open canvas**: incremental force-directed, authority-seeded **Sugiyama directed hierarchical**
  (top-down & left-to-right with routed S-curves and shared trunks), block, radial, circular and
  grid layouts with live spacing presets (*Compact / Normal / Spacious / Wide*); **Claim cards**
  alongside entity pills; non-overlapping label placement; *Size by* connectivity; overview minimap
  (`Shift+⌘M`); rich *Select* menu (neighbours, N-hop grow, parents, children, leaves, similar
  similar siblings, shortest paths between 2–12 items, directed cycles & closed circular loops, bookmarked,
  watch-list hits, unreviewed); copy/paste of subgraphs across cases; and full **Case Merge** (`.bcase` →
  master `.bcase` with canonical entity deduplication, blob preservation, and archived source audit log).
* **Five synchronized views**: **Canvas**, **Table** (sortable/filterable entities & links),
  **Timeline** (zoomable axis with date-range and keyword filters), **Money Flow** (multi-hop value
  flows with curved parallel arcs, pan and zoom), and **Report** (footnoted Markdown & PDF with
  automatic payment-card masking `411111XXXXXX1111`).
* **50 entity types** across people, organisations, corporate identifiers (`company_number`, `lei`,
  `tax_id`), social/platform accounts (Facebook, Instagram, TikTok, YouTube, Google, X, WeChat),
  domains/IPs/ASNs/URLs/certificates/CVEs/hashes, traditional finance (IBAN, SWIFT/BIC, ABA/BSB/
  IFSC/sort codes, payment cards, payment apps), cryptocurrencies (Bitcoin, Ethereum, Tether,
  Solana, Tron, Monero, smart contracts, securities/ISIN), and physical assets (vessels, aircraft,
  vehicles/VIN, real estate). Full code table in [PLUGIN_PROTOCOL.md](PLUGIN_PROTOCOL.md).

### 54 Built-in OSINT Lookups (53 Passive + 1 Active DNS)
* **Offline standards decoder (zero network, Admiralty A1)**: decodes ISO 3779 vehicle VINs, ITU-R
  M.585 maritime MMSI/IMO flag states, ISO 13616 IBANs, ISO 9362 SWIFT/BICs, US ABA / IN IFSC / UK
  sort / AU BSB routing codes, ISO/IEC 7812 card BIN/Luhn (masked PAN only in evidence), E.164 phone
  countries, ISO 6166 ISINs, and Monero mainnet/subaddress/integrated addresses.
* **Domain, IP, BGP & Threat Intelligence**: DNS (plus opt-in DNS-over-HTTPS), RDAP, `crt.sh`
  certificate transparency, Wayback Machine, **urlscan.io** (strictly passive historical archive),
  **RIPEstat** (ASN/BGP prefixes & abuse contacts), **PeeringDB**, **Shodan InternetDB**,
  **AbuseIPDB**, **GreyNoise Community**, **AlienVault OTX**, **CVE Intelligence** (NIST NVD v2 +
  FIRST EPSS + CISA KEV), **CIRCL Hashlookup**, **abuse.ch** (ThreatFox, MalwareBazaar & URLhaus via
  one shared free key), and **VirusTotal v3** (strictly passive `GET` reports — never uploads files
  or submits URLs).
* **Corporate, Sanctions & Power Mapping**: **GLEIF** (name, registration number or LEI to legal
  entity & parent/child hierarchy), **France Annuaire des Entreprises** & **Norway Brønnøysund**
  (zero-key companies, HQ & named directors), **UK Companies House** (free key: officers & PSC
  beneficial owners), **US SEC EDGAR** (CIK, EIN, filings + deep **Form D**, **13F-HR**, **DEF 14A** &
  **Form N-PX** XML parsing), **ProPublica IRS Form 990** (zero-key US 501(c) nonprofits & foundations),
  **US OpenFEC** (PACs & Schedule A campaign contributions), **US Senate LDA** (federal lobbying filings &
  revolving-door covered positions), **EU VIES** VAT check, **OpenFIGI** (ISIN to ticker/FIGI),
  **LittleSis** (zero-key boards, lobbying & political donations), **OCCRP Aleph** (free key: leaks, court
  filings & registries), and **OpenSanctions**.
* **Identity, Breach, Maritime, Aviation & Geolocation**: **GitHub & Bluesky** public profiles,
  **Gravatar v3** (SHA-256 hash only) & **Ubuntu HKP PGP** (with an optional per-case *Split email
  lookups* OPSEC toggle), **XposedOrNot** data breaches, **NHTSA vPIC** (VINs), **ADSBdb**
  (aircraft), **Global Fishing Watch** (maritime vessels, flags & owners), and **OpenStreetMap
  Nominatim** geocoding.
* **Blockchain**: **Bitcoin** (`mempool.space`), **Ethereum** (Blockscout ETH & ERC-20/USDT/USDC
  flows), **Smart contracts** (Blockscout + Sourcify verified ABI/source & proxy targets), **Tron**
  (TronScan TRX & TRC-20/USDT flows), **Solana** (zero-key Public JSON-RPC + optional Solscan Pro).

### 16 Command-Line Tool Manifests & Custom Plugins
* Ready-made manifests and parsers in *Tools > Plugins* (`Shift+⌘P` / `Ctrl+Shift+P`) for
  **Sherlock**, **Maigret**, **holehe**, **yt-dlp** (passive metadata only), **GHunt**,
  **PhoneInfoga**, **SpiderFoot**, **theHarvester**, **subfinder**, **Amass** (passive), **httpx**,
  **dnstwist**, **ExifTool**, **whois**, **dig** and **Nmap** (marked as contacting the target, off
  by default).
* One-click isolated Python/Go/Homebrew installer, or paste any **GitHub URL** / local command in
  *Add your own tool* — Bananalyst inspects `--help` and `README` to map input types, output fields
  and Keychain-backed API keys automatically. Tools execute without a shell in a cleared environment
  with strict timeouts and output caps.

### Cryptographic Provenance & Modern Web Preservation
Inspired by the open data-integrity architecture of [**Starling Lab for Data Integrity (Stanford/USC)**](https://github.com/starlinglab/integrity-v2) (`integrity-v2` asset attribute & verification layout):
* **Ed25519 signing & hash-chained audit logs**: canonical JSON audit chain verified on every open
  and save; optional Ed25519 bundle & audit signing backed by your OS credential store.
* **RFC 3161 trusted timestamps & IPFS CIDv1**: cryptographic TSA timestamps (`sha256sums.tsr` and
  per-item `.tsr` tokens) and content-addressed CIDv1 (`bafkrei…`) identifiers for every captured
  evidence blob.
* **Inbound & offline outbound C2PA Content Credentials**: verifies C2PA manifests on imported
  media (strictly separating trusted roots from untrusted self-signed certs) and signs exported
  copies or first-hand browser screenshots **100% offline** while preserving parent/AI ingredients.
* **Two-tier Web Capture**: **Zero-script raw HTTP** by default (safest OPSEC), plus opt-in isolated
  headless Chrome/Brave/Chromium/Edge/Vivaldi capture producing **WACZ 1.1.1** archives (compatible
  with ReplayWeb.page), full-page PNG screenshots, and searchable DOM text — guarded by 3-layer SSRF
  blocking, WebRTC leak prevention, and cookie/auth stripping.
* **Analyst Attestations**: structured first-hand observation records hashed and chained alongside
  captured files.

### Local-First Citation-Locked AI Assistant & SIFT Stress-Tester
* **Off by default, with an optional local-only lock**: disabled until turned on per case. Works with local
  **Ollama** models (`127.0.0.1`) or HTTPS-only OpenAI, Anthropic, Google Gemini or custom endpoints;
  **Local models only** (per case, in Settings) blocks every non-loopback endpoint for sensitive cases.
* **Citation-locked provenance**: untrusted evidence and search snippets are isolated inside
  per-request CSPRNG nonce boundaries; proposed extractions and claims must pass verbatim quote
  verification against stored evidence blobs, and AI-assisted items carry permanent `AI` disclosures.
* **SIFT claim stress-testing**: audits any claim in an isolated fresh context against its cited
  evidence, enforcing hard Admiralty provenance ceilings without mutating case data unless you
  choose to append the advisory note.

---

## Install, build and run

Pre-built binaries and installers for **macOS** (`.dmg`), **Linux** (`.deb` and `.AppImage`) and
**Windows** (`.msi` and `.zip`) are on the
[releases page](https://github.com/Risky-Business-Solutions-LLC/bananalyst/releases). GitHub Actions
builds the Linux and Windows files; the Mac app is built, signed and notarized on a maintainer's Mac.
See [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) for signing, verification, and privacy details.

To build from source, install **Rust 1.95+** from <https://rustup.rs> (on Linux, install standard
desktop headers: `libgtk-3-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev
libxkbcommon-dev libssl-dev libdbus-1-dev`):

```sh
cargo build --release                        # binary at target/release/bananalyst
cargo test --workspace                       # automated unit, integration & UI tests
./target/release/bananalyst                  # launch Bananalyst
./target/release/bananalyst --demo sample    # explore the fictional Harbor Lane demo case
```

Opt-in live integration and visual snapshot suites:

```sh
cargo test -p bananalyst-core --test live_lookups -- --ignored --nocapture
SHOTS=welcome,canvas-light cargo test -p bananalyst screenshots -- --ignored
```

---

## One colour, one meaning

| Visual cue | Meaning |
| --- | --- |
| Crimson + warning icon | Watch-list or risk hit |
| Teal + dashed outline | Unreviewed (newly returned lookup/tool result) |
| Blue + `AI:` badge | AI-generated (retained permanently in UI and reports) |
| Plain outline | Confirmed (analyst-entered or reviewed) |
| Banana-yellow ring / fill | Selected item, primary action button, or **Quiet mode ON** |

Both the light (banana cream) and dark (ripe-peel brown) themes use **Atkinson Hyperlegible Next &
Mono** fonts and pass automated **WCAG 2.1 AA** contrast and screen-reader button-label checks.

---

## Security & OPSEC highlights

* **Quiet mode (`⌥⌘Q` / `Ctrl+Alt+Q`)**: enforced in `bananalyst-core` via unforgeable capability
  tickets — blocks every active lookup, CLI tool and web capture that would contact target
  infrastructure directly.
* **Fail-closed Tor / SOCKS5h proxy**: per-case proxy configuration routes lookups, captures and
  passive searches through Tor (`socks5h://127.0.0.1:9050`) with remote DNS resolution and zero
  silent direct-connection fallback. What cannot use the proxy is blocked in that case: the DNS
  lookup (use DNS-over-HTTPS instead) and every tool or plugin that does not say it follows it.
* **Credential isolation**: API keys, Ed25519 signing seeds and cached master passphrases live in
  the OS credential store (macOS Keychain, Windows Credential Manager, Linux Secret Service) — never
  in `.bcase` files or `prefs.json`. Authenticated API headers enforce `https://` and zero HTTP
  redirects.
* See [SECURITY.md](SECURITY.md) for the full threat model and vulnerability reporting policy.

---

## Documentation

* [SECURITY.md](SECURITY.md) — Threat model, OPSEC guarantees and vulnerability disclosure policy
* [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) — Code signing policy, team roles and privacy declaration
* [docs/RELEASING.md](docs/RELEASING.md) — How to build, sign and publish a version
* [CONTRIBUTING.md](CONTRIBUTING.md) — How to add lookups, CLI tools, plugins and pull requests
* [EVIDENCE_BUNDLE.md](EVIDENCE_BUNDLE.md) — Evidence Bundle layout, signatures and `verify.py`
* [PLUGIN_PROTOCOL.md](PLUGIN_PROTOCOL.md) — External plugin JSON protocol and all 50 entity codes
* [REFERENCES.md](REFERENCES.md) — Standards, RFCs and public API specifications used
* [BUILD_LOG.md](BUILD_LOG.md) — Architectural and security log across every milestone
* [docs/site/OVERVIEW.md](docs/site/OVERVIEW.md) — Illustrated visual tour with screenshots

---

## Third-party material & licence

* **Bananalyst**: Copyright © Risky Business Solutions. Free and open-source software under the
  **GNU Affero General Public License v3.0 or later** (`AGPL-3.0-or-later`; see [LICENSE](LICENSE)).
* **Provenance architecture credit**: Evidence Bundle attribute naming and integrity concepts draw
  from the public specifications of [**Starling Lab for Data Integrity (Stanford/USC)**](https://github.com/starlinglab/integrity-v2)
  (`integrity-v2`) and the OHCHR / UC Berkeley **Berkeley Protocol on Digital Open Source Investigations**.
* **Atkinson Hyperlegible Next & Mono**: © Braille Institute of America, SIL Open Font License 1.1
  (`crates/app/assets/fonts/OFL.txt`).
* **Phosphor Icons**: MIT licence via `egui-phosphor`.
* **Rust crates**: listed in `Cargo.lock` under their respective open-source licences (MIT,
  Apache-2.0, BSD, ISC, MPL-2.0, Zlib). External CLI OSINT tools are optional separate programs
  installed only at the user's request.
