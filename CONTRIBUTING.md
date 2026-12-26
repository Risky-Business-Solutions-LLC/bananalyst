# Contributing to Bananalyst

Thank you for helping improve Bananalyst! Bananalyst is built for OSINT investigators first —
clarity, operational security (OPSEC), honest provenance and accessibility matter more than clever
abstractions.

By contributing to Bananalyst, you agree that your contributions will be licensed under the project's
**GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** (see [LICENSE](LICENSE)).

---

## Ways to Contribute

### 1. Add or Improve External OSINT Tool Manifests (No Rust Required)
Shipped command-line tool manifests live in [`crates/core/tools/`](crates/core/tools/) as small JSON
files, and standalone protocol plugins follow [`PLUGIN_PROTOCOL.md`](PLUGIN_PROTOCOL.md).
* Declare `contacts_target: true` whenever a tool sends packets directly to a target domain, IP, or
  mail server (so **Quiet mode** blocks it automatically).
* Keep active/intrusive tools disabled by default (`enabled_by_default: false`).
* Add `proxy` (or `offline`) only after watching the tool's connections and seeing that none goes
  around the proxy. Without it the tool is blocked in cases that use Tor or a proxy.
* Add a sanitised, fictional sample output fixture in `crates/core/tests/fixtures/tools/` and a
  parser test in `crates/core/tests/tools.rs`.

### 2. Add a Built-in Passive OSINT Lookup
Built-in lookups live in [`crates/core/src/lookup/`](crates/core/src/lookup/):
* **Free or open community access:** Built-in lookups should work either with zero API key or with a
   genuinely free self-serve community API key (paid/enterprise vendor integrations belong in user
  plugins via `PLUGIN_PROTOCOL.md`).
* **Route all network I/O through `Net`** (`crates/core/src/net.rs`) so per-case Tor/SOCKS5h
  proxies, rate limits, source health badges, response size caps and HTTPS/zero-redirect secret
  guards apply automatically.
* **Implement `needs_api_key(&self) -> bool`** for any lookup that requires a key so *Run all
  suitable lookups* skips unconfigured services cleanly.
* **Record raw evidence (`RawEvidence::from_http`)** and an appropriate suggested Admiralty grade
  (`Grading`), never silently marking unverified external data as confirmed.
* **Prove tests can fail:** Include a real (sanitised) API fixture in
  `crates/core/tests/fixtures/lookups/` plus negative controls (malformed JSON, hostile URL schemes
  like `javascript:`, Unicode bidi/multibyte strings, and missing/whitespace API keys).

### 3. UI, Accessibility & Workflow Improvements
Before changing visual layout or colours, read [`docs/design/cross-platform-ui.md`](docs/design/cross-platform-ui.md):
* **One colour, one meaning:** Crimson = risk/watch-list, Teal dashed = unreviewed, Blue `AI:` =
  AI-generated, Plain = confirmed, **Banana yellow = selection, primary button, and Quiet mode ON
  only**.
* **WCAG 2.1 AA contrast** in both light and dark themes (enforced by `crates/core/src/theme.rs`
  tests).
* **No literal pixel/font sizes in UI code:** Use `style::text::*` and `style::tokens::*`.
* **Every character drawn must exist in the bundled Atkinson Hyperlegible fonts** (checked by
  `every_character_in_the_interface_has_a_glyph`), and **every icon button must have a screen-reader
  label** (checked by `every_button_has_a_readable_name`).
* **Cross-platform parity:** Keep macOS, Windows and Linux behaviour native to each platform's
  shortcuts and dialog button order — no single-OS lock-in.

---

## Pre-PR Verification Checklist

Every pull request must pass all three commands cleanly with **zero warnings**:

```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release
python3 -m py_compile crates/core/src/verify_bundle.py
```

If your change alters the UI, render the affected off-screen snapshots and visually inspect the PNGs
in `target/shots/`:

```sh
SHOTS=welcome,canvas-light,canvas-dark cargo test -p bananalyst screenshots -- --ignored
```

**Privacy reminder:** Never commit `.bcase` case files, `.mtgl` graphs, real investigation data, or
real API keys.
