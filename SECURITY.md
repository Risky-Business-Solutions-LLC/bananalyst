# Security Policy & OPSEC Model

Bananalyst is built by **Risky Business Solutions** for OSINT investigators, journalists, fraud
analysts, researchers and defenders whose work may face adversarial scrutiny, legal discovery or
courtroom review. Security and operational security (OPSEC) bugs are treated as top-priority defects.

---

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.2.2` and later (`main` / latest release) | Yes |
| `< 1.2.2` | No — please upgrade to `1.2.2` or newer |

---

## Reporting a Vulnerability

**Please do not open a public GitHub issue for suspected security or OPSEC vulnerabilities** (such
as Quiet-mode bypasses, proxy/DNS leaks, SSRF, credential exposure, signature/audit-chain bypasses,
or malicious API/evidence parsing flaws).

1. **Preferred:** Use **GitHub Private Vulnerability Reporting**
   (<https://github.com/Risky-Business-Solutions-LLC/bananalyst/security/advisories/new>) so we can
   triage, reproduce and ship a verified fix before public disclosure.
2. **Never attach real investigation data** (`.bcase` files, private watch-lists, API keys or target
   PII) to bug reports or security advisories. Use the built-in fictional demo cases (`--demo
   sample`, `--demo finance`, `--demo infra`) or synthetic example indicators (`example.com`,
   `192.0.2.0/24`, `2001:db8::/32`).

We aim to acknowledge reports within **5 business days** and coordinate public credit once a fix and
regression test are released.

---

## Security & OPSEC Architecture

### 1. Local-First, Zero Telemetry
* Bananalyst makes **zero background network connections** on launch, idle, case open or save by default.
* Network traffic occurs **only** when the analyst explicitly runs a lookup, invokes a tool,
  captures a URL, requests an RFC 3161 timestamp, triggers an AI query, or checks for updates
  (*Help → Check for Updates…*, or the optional startup check which is off by default and always
  skipped when Quiet mode is active).

### 2. Quiet Mode (`contacts_target` Enforcement)
* Every built-in lookup (`LookupSpec::contacts_target`) and external plugin/CLI manifest declares
  whether it sends packets to infrastructure controlled or observable by the target.
* When **Quiet mode** is enabled on a case (`⌥⌘Q` / `Ctrl+Alt+Q`), `Case::begin_run` and
  `capture::begin_web_capture` refuse to mint execution tickets (`RunTicket` / `CaptureTicket`) for
  any target-contacting operation, and `Engine` cannot execute without a ticket.
* Built-in lookups such as `urlscan.io` and `VirusTotal v3` are strictly passive (`GET` archive/
  report queries only — never submitting URLs for live scanning or uploading files).

### 3. Fail-Closed Tor / SOCKS5h Proxy & SSRF Guards
* Per-case proxy settings (`socks5h://`, `socks5://`, `http://`, `https://`) parse **fail-closed**,
  rejecting multi-proxy failover lists (e.g. `,direct://`) and command-line credential injection.
* `socks5h://` (such as Tor at `socks5h://127.0.0.1:9050`) resolves hostnames **remotely through the
  proxy** (`RemoteDnsResolver` in Rust and `MAP * ~NOTFOUND` in Chromium) so local DNS never leaks.
* Lookups that make their own connections cannot be forced through the proxy, so a case that has one
  **refuses to run them** unless they are known to follow it: the DNS lookup (DNS-over-HTTPS goes
  through the proxy), command-line tools whose manifest has neither `proxy` nor `offline`, and
  plugins that declare neither `"proxy": true` nor `"network": false`. Of the shipped tools only
  Sherlock, Maigret and yt-dlp (through the proxy) and ExifTool (no network) run in such a case.
  Installing a tool is not part of a case: its download does not go through the proxy.
* Opt-in headless browser **WACZ** capture runs in an ephemeral profile with WebRTC non-proxied UDP
  disabled and enforces **3-layer SSRF blocking** (initial URL check, pre-flight CDP
  `Fetch.requestPaused`, and post-DNS `Network.responseReceived` `remoteIPAddress`) against
  loopback, RFC 1918 LAN, link-local (`169.254.169.254`), CGNAT (`100.64.0.0/10`), IPv6 ULA and
  octal/hex/dword IPv4 encodings. `Authorization`, `Cookie` and `Set-Cookie` headers are stripped
  before archiving.

### 4. Credential Protection & Encrypted Cases
* API keys, Ed25519 signing seeds and cached master passphrases are stored **only** in the OS
  credential store (macOS Keychain, Windows Credential Manager, Linux Secret Service) — never in
  `.bcase` files, `prefs.json`, or evidence cache keys.
* Any HTTP request carrying secret headers (`Authorization`, `Auth-Key`, `x-apikey`, `API-Key`,
  `X-OTX-API-KEY`, `Key`, `token`) uses a dedicated HTTPS-only client with **`max_redirects(0)`** so
  credentials can never be downgraded to plaintext or forwarded across redirects.
* Protected `.bcase` files use **XChaCha20-Poly1305** authenticated encryption with random per-case
  keys wrapped by **Argon2id** (RFC 9106) from your master passphrase and a one-time recovery key.

### 5. Untrusted Input Handling & Cryptographic Provenance
* External HTTP bodies, JSON fields, filenames and pasted text are treated as **hostile**: never
  rendered as HTML, stripped of terminal/control and Unicode bidirectional-override characters
  (`U+202A..U+202E`, `U+2066..U+2069`), and bounded in size before allocation (including ≤16 MP /
  64 MB pre-allocation checks on image previews).
* External CLI tools execute **without a shell** (`Command::new` argv array), in a cleared
  environment, with hard wall-clock timeouts and output byte caps, and redact echoed API keys from
  captured output.
* Evidence Bundles (`bundle.rs` and standalone `verify.py`) verify SHA-256 digests, canonical
  hash-chained audit logs, Ed25519 signatures and RFC 3161 timestamps, failing closed on stripped
  signatures, symlinks, path traversal and duplicate JSON keys.
* Outbound C2PA signing runs **100% offline in memory** (`tsa_url = None`) and embeds parent
  ingredients on re-exported media so `trainedAlgorithmicMedia` AI provenance is never laundered.
* The optional AI Assistant defaults to **off** per case, with an opt-in **Local models only**
  lock (`127.0.0.1` / `localhost` / `[::1]`, also blocking Ollama cloud-proxied models), wraps
  untrusted text in per-request CSPRNG nonce boundaries, verifies verbatim quotes against stored
  evidence blobs, pauses model-initiated web searches for human confirmation, and enforces hard
  Admiralty provenance ceilings in isolated SIFT claim checks.
