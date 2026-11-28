# Evidence Bundle — `bananalyst-evidence-bundle/1`

**Export bundle** writes a self-describing folder (or a zip holding that folder) that a court,
regulator, editor or second analyst can check without Bananalyst. This document is the layout
specification. A README with the same verification steps goes inside every bundle.

## Layout

```
<case-name>-evidence-bundle-<YYYYMMDDThhmmssZ>/
├── README.md                          what is here and how to verify it
├── verify.py                          checker, Python 3 standard library only
├── report/
│   └── report.md                      draft report: confirmed claims and entities, footnoted to evidence
├── assets/
│   └── <sha256>.<ext>                 every piece of evidence, byte for byte as collected
├── metadata/
│   ├── assets/<sha256>.json           one metadata file per asset
│   └── timestamps/<sha256>.tsr        RFC 3161 TimeStampResp (DER) over the asset's SHA-256
├── rejected/                          raw responses behind results the analyst rejected
│   ├── assets/<sha256>.<ext>          (kept for the record, up to the case's size cap)
│   ├── metadata/<sha256>.json
│   └── omitted.json                   only if some were left out by the cap
├── case/
│   └── case.json                      entities, relationships, sources, questions, hypotheses,
│                                      claims, Review Queue decisions, settings (no raw bytes)
├── audit/
│   ├── audit-log.jsonl                the hash-chained audit log, one entry per line
│   └── audit-head.txt                 entry count, last hash, algorithm
└── manifest/
    ├── manifest.json                  every file: path, SHA-256, size, role; bundle metadata
    ├── sha256sums.txt                 `sha256sum -c` / `shasum -a 256 -c` format, every other file
    ├── bundle-signature.json          (optional) Ed25519 signature over `sha256sums.txt` and audit head
    ├── sha256sums.tsr                 (optional) RFC 3161 TimeStampResp over `sha256sums.txt`
    └── bundle-timestamp.json          (optional) summary metadata for `sha256sums.tsr`
```

* Asset names are the lowercase hex SHA-256 of their bytes plus an extension guessed from the media type (`html`, `json`, `txt`, `pdf`, `png`, `bin`…). The same bytes collected twice appear once.
* `sha256sums.txt` lists every file except itself and the optional post-manifest integrity proofs (`bundle-signature.json`, `sha256sums.tsr`, `bundle-timestamp.json`), including `manifest.json`. **The SHA-256 of `sha256sums.txt` pins the whole bundle**; Bananalyst shows it after export and writes it to the case's audit log (`bundle_exported`).
* Paths use `/`, never contain `..`, and never begin with `/`.

## Rejected results

Raw lookup or plugin responses that back **only** rejected results (no accepted item, claim or
pending result cites them) are kept in the case and bundled under `rejected/`, with metadata in the
same format and `"rejected_only": true`. They are capped per case (Settings → "Rejected responses in
Evidence Bundles, at most … MB", default 100 MB). Responses over the cap are listed in
`rejected/omitted.json` (evidence id, SHA-256, size, title) and remain in the case file. Everything
under `rejected/` is in the hash manifest and checked by `verify.py`.

## Per-asset metadata (`metadata/assets/<sha256>.json`)

The top-level keys follow the asset attributes in **Starling Lab for Data Integrity (Stanford/USC)**'s
`integrity-v2` pipeline (`docs/attributes.md` in <https://github.com/starlinglab/integrity-v2>), so the
files can later be mapped onto that pipeline without conversion. Bananalyst's own record sits under `bananalyst`.

```json
{
  "sha256": "…", "md5": "…", "blake3": "…", "cid_v1": "bafkrei…",
  "file_name": "<sha256>.html", "file_size": 18234,
  "time_created": "2026-11-06T22:02:11.123456Z",
  "name": "Capture of https://harborlane.example/about",
  "description": "Web capture collected with Bananalyst",
  "asset_origin_id": "assets/<sha256>.html",
  "asset_origin_type": ["bananalyst"],
  "author": {"@type": "Person", "name": "S.A."},
  "project_id": "Harbor-Lane-Holdings",
  "bananalyst": {
    "evidence_id": "…", "kind": "web_capture", "media_type": "text/html; charset=utf-8",
    "url": "https://harborlane.example/about", "final_url": "…", "request": "GET …",
    "retrieved_at": "…", "http_status": 200, "http_headers": [["content-type", "…"]],
    "from_cache": false, "source": {"name": "…", "kind": "website", "reference": "…"},
    "provenance": { "…": "how, when, by whom, with which inputs, raw SHA-256" },
    "grading": "B2", "grading_set_by": "S.A.", "suggested_grading": "B2", "rejected_only": false, "notes": "…",
    "timestamp": {"tsa_url": "…", "response_sha256": "…", "hashed_sha256": "…", "gen_time": "…", "serial_hex": "…"},
    "timestamp_file": "metadata/timestamps/<sha256>.tsr",
    "c2pa": {
      "manifest_sha256": "…", "claim_generator": "…", "signer": "…", "signed_at": "…",
      "validation_status": "trusted|untrusted_signer|invalid", "actions": ["c2pa.created"],
      "ai_generated": false, "digital_source_type": "…", "ingredients_count": 0
    }
  }
}
```

Times are RFC 3339 in UTC. `time_created` is the retrieval time (for a web page Bananalyst cannot
know when the content itself was created).

## The audit log

Each line of `audit/audit-log.jsonl` is one entry:

```json
{"seq":0,"at":"2026-11-06T22:00:00.000000Z","actor":"S.A.","actor_kind":"human",
 "action":"case_created","details":{…},"prev_hash":"000…000","hash":"…"}
```

`actor_kind` is `human`, `ai`, `system` or `plugin`. Every lookup run, Review Queue decision,
edit, capture, setting change, AI action (later phase) and export writes an entry.

**Hash algorithm.** `hash = SHA-256("bananalyst-audit-v1\n" || canonical_json(entry without "hash"))`,
lowercase hex. Canonical JSON: object keys sorted by code point at every level, no whitespace,
strings escaped as in RFC 8259 with non-ASCII characters written literally. Only strings,
integers, booleans, null, arrays and objects are ever hashed, so this coincides with RFC 8785
(JCS) and with Python's `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.

**Chain.** Entry 0 has `prev_hash` = 64 zeros; every later entry's `prev_hash` equals the previous
entry's `hash`; `seq` counts up from 0 without gaps. Altering, removing, inserting or reordering
an entry breaks verification from that point on. Bananalyst checks the whole chain each time a
case is opened and refuses a case whose chain is broken.

The last entry of an exported log is `bundle_export_started`, written just before the bundle was built.

## Trusted time-stamps & Ed25519 signing

When a time-stamp authority is set (Settings → RFC 3161 time-stamp server), web captures, local file
captures, any existing evidence item (via the Inspector's **Request time-stamp** button), and the
exported bundle's `manifest/sha256sums.txt` can be time-stamped. Only the 32-byte SHA-256 digest is
sent in a `TimeStampReq` (RFC 3161 §2.4.1: version 1, SHA-256 MessageImprint, random 64-bit nonce,
`certReq` TRUE) over HTTP with `Content-Type: application/timestamp-query`. Bananalyst and
`verify.py` check the canonical DER `TSTInfo` structure, `PKIStatus`, SHA-256 `messageImprint`,
nonce, and metadata consistency (`response_sha256`, `gen_time`, `serial_hex`). Cryptographic
verification of the time-stamp authority's CMS signature and X.509 certificate chain is performed
with OpenSSL against the TSA's root certificate:

```
openssl ts -reply -in metadata/timestamps/<sha256>.tsr -text
openssl ts -verify -digest <sha256> -in metadata/timestamps/<sha256>.tsr -CAfile <tsa-ca.pem>
```

When an analyst signing key is configured (Settings → Signing key), Bananalyst signs
`manifest/sha256sums.txt`, the optional `manifest/sha256sums.tsr` hash (`manifest_tsr_sha256`), and
the audit log head with Ed25519 (seed stored in the OS Keychain / Credential Manager, never on disk)
and writes `manifest/bundle-signature.json` with a 128-bit (32-hex) key fingerprint and the public
key in both raw hex and standard RFC 8410 SPKI PEM.

## Verifying a bundle

> **Adversarial / courtroom review:** Because `verify.py` sits inside the bundle folder, an attacker
> who alters files in an untrusted bundle could also edit its bundled `verify.py`. Either check
> `shasum -a 256 -c manifest/sha256sums.txt` first, inspect `verify.py`, or run a known-good copy of
> `verify.py` (or Bananalyst's `bundle::verify_folder_with_key`) obtained independently from the
> Bananalyst repository, passing `--expect-key <analyst-fingerprint-or-pubkey>` to pin the signer's
> identity.

1. `python3 verify.py --expect-key <fingerprint> <folder>` (or `python3 verify.py <folder>`). It
   rejects symlinks and path traversal, checks every hash in the manifest, confirms no file was added
   or removed, checks every asset against its metadata (SHA-256, IPFS CIDv1, and per-asset `.tsr`
   DER structure), verifies the hash-chained audit log (including detecting stripped signatures), and
   verifies `manifest/bundle-signature.json` via `openssl pkeyutl -verify` (failing closed if
   `openssl` is missing unless `--skip-signature` is explicitly passed).
2. Or by hand: `shasum -a 256 -c manifest/sha256sums.txt` (macOS) / `sha256sum -c manifest/sha256sums.txt` (Linux),
   then recompute the audit chain and verify `manifest/bundle-signature.json` / `.tsr` tokens with `openssl`.

## Path to Starling Lab for Data Integrity (`integrity-v2`)

Intended mapping for interoperability with **Starling Lab for Data Integrity (Stanford/USC)** (<https://github.com/starlinglab/integrity-v2>):

* Sync the bundle's `assets/` folder as an integrity-v2 folder-preprocessor project path; asset
  files are plain, non-hidden and never end in `.partial`, as that preprocessor requires.
* Load each `metadata/assets/<sha256>.json` as the asset's attributes, matched by `sha256`.
  Top-level keys already use integrity-v2 attribute names; `bananalyst` would be stored as one
  custom attribute.
* The audit log, manifest and report are assets too and can be ingested the same way.
* RFC 3161 tokens in `metadata/timestamps/` can be attached as attestations once a schema for them
  is agreed.

## Versioning

The format string is in `manifest/manifest.json` (`format`). Additions keep `/1`; a change that
breaks readers gets `/2`.
