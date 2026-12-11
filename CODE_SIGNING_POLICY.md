# Code Signing Policy

## Attribution

* **Windows:** Free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).
* **macOS:** Signed with a Developer ID Application certificate issued to **Risky Business Solutions LLC** (`LKJ9C4SY7P`), notarized by Apple Notary Service, and stapled for offline Gatekeeper verification.

---

## Scope & Purpose

Bananalyst is a free and open-source desktop link-analysis, corporate due-diligence, and cryptographic evidence-preservation workbench released under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**.

* All source code is publicly maintained under an OSI-approved licence with **no proprietary or closed-source components** and **no dual-licensing**.
* Only official release artifacts built from tagged commits on the public repository by GitHub-hosted CI runners (or verified maintainer builds for macOS notarization) are eligible for signing.

---

## Team Roles & Access Controls

All repository administrators, committers, reviewers, and signing approvers enforce **Multi-Factor Authentication (MFA / 2FA)** on both GitHub and SignPath.

| Role | Responsibility | Members |
| :--- | :--- | :--- |
| **Committers & Reviewers** | Author, review, and merge source changes; verify CI checks (Clippy, unit/integration tests, bundle verifier) pass before release tags are created. | `@risky-business-solutions` |
| **Approvers** | Independently verify release commit provenance, CI build logs, and checksums, and explicitly authorize production Windows release signing requests in SignPath. | `@risky-business-solutions`, `@frenchie04` |

*(Additional team members or approvers are documented here before being granted repository write or SignPath approval permissions.)*

---

## Build & Signing Provenance

* **Trusted CI:** Windows release builds (`.exe`, `.zip`, `.msi`) are compiled exclusively on **GitHub-hosted runners** (`windows-latest`) directly from public tagged commits (`v*.*.*`) via [.github/workflows/release.yml](.github/workflows/release.yml).
* **Approval Gate:** Production Windows signing requests require explicit manual approval by an authorized **Approver** before the SignPath Foundation certificate is applied.
* **Checksums:** Every release publishes `SHA256SUMS.txt` alongside downloadable artifacts so users can verify binary integrity independently.

---

## Privacy Policy & Data Transfer Declaration

Bananalyst is strictly **local-first**:

* **Zero accounts and zero telemetry:** Bananalyst collects no analytics, crash reports, usage metrics, or personal information, and runs no cloud backend.
* **No background or unsolicited network traffic:** This program will **not** transfer any data to other networked systems unless specifically requested by the user (for example, when the analyst explicitly runs an OSINT lookup, captures a web page, requests an RFC 3161 timestamp, or enables an opt-in AI provider).
* **Credential isolation:** Optional user-supplied API keys and signing keys are stored locally in the operating system's native credential store (macOS Keychain, Windows Credential Manager, Linux Secret Service) and are never written to case files, logs, or external services other than the API the user invokes.
* For full operational security guarantees and vulnerability reporting instructions, see [SECURITY.md](SECURITY.md).
