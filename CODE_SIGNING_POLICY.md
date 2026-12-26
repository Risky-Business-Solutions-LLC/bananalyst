# Code Signing & Release Integrity Policy

## Current Signing Status

* **macOS (`.dmg`, Apple Silicon and Intel):** Built on a maintainer's Mac with [scripts/sign-macos.sh](scripts/sign-macos.sh). Signed with a Developer ID Application certificate issued to **Risky Business Solutions LLC** (`LKJ9C4SY7P`), hardened runtime enabled, notarized by Apple Notary Service, and stapled for offline Gatekeeper verification.
* **Windows (`.msi`, `.zip`):** Currently **unsigned** (built directly on GitHub-hosted `windows-latest` runners from public tagged commits). Windows Defender SmartScreen may display an *"Unknown publisher"* warning until Authenticode signing is enabled; click **More info → Run anyway** after verifying the file's SHA-256 digest against `SHA256SUMS.txt`.
* **Linux (`.deb`, `.AppImage`, `.tar.gz`):** Built directly on GitHub-hosted `ubuntu-24.04` runners and verified via `SHA256SUMS.txt`.

---

## Scope & Build Provenance

Bananalyst is a free and open-source desktop link-analysis, corporate due-diligence, and cryptographic evidence-preservation workbench released under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**.

* All source code is publicly maintained under an OSI-approved licence with **no proprietary or closed-source components**.
* Release binaries are built from the commit that carries the version's tag (`v*.*.*`): the Linux and Windows files via [.github/workflows/release.yml](.github/workflows/release.yml), the Mac app on a maintainer's Mac.
* The files are collected in a draft release. A release approver publishes it, which sets the tag, once the files of all three systems and their checksums are in it. The steps are in [docs/RELEASING.md](docs/RELEASING.md).
* Every release publishes `SHA256SUMS.txt` alongside downloadable artifacts so users can verify binary integrity independently.

---

## Maintainers & Access Controls

All repository administrators and release maintainers enforce **Multi-Factor Authentication (MFA / 2FA)** on GitHub.

| Role | Responsibility | Members |
| :--- | :--- | :--- |
| **Committers & Reviewers** | Author, review, and merge source changes; verify CI checks (Clippy, unit/integration tests, bundle verifier) pass before release tags are created. | `@risky-business-solutions` |
| **Release Approvers** | Verify release commit provenance, CI build logs, and checksums before publishing release artifacts. | `@risky-business-solutions`, `@frenchie04` |

---

## Privacy Policy & Data Transfer Declaration

Bananalyst is strictly **local-first**:

* **Zero accounts and zero telemetry:** Bananalyst collects no analytics, crash reports, usage metrics, or personal information, and runs no cloud backend.
* **No background or unsolicited network traffic:** This program will **not** transfer any data to other networked systems unless specifically requested by the user (for example, when the analyst explicitly runs an OSINT lookup, captures a web page, requests an RFC 3161 timestamp, or enables an opt-in AI provider).
* **Credential isolation:** Optional user-supplied API keys and signing keys are stored locally in the operating system's native credential store (macOS Keychain, Windows Credential Manager, Linux Secret Service) and are never written to case files, logs, or external services other than the API the user invokes.
* For full operational security guarantees and vulnerability reporting instructions, see [SECURITY.md](SECURITY.md).
