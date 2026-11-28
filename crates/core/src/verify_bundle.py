#!/usr/bin/env python3
"""Check a Bananalyst Evidence Bundle. Needs only the Python 3 standard library
(plus 'openssl' on PATH when verifying Ed25519 bundle signatures).

Run from a trusted copy of verify.py:
  python3 verify.py path/to/bundle
  python3 verify.py --expect-key <32-or-64-hex-fingerprint-or-pubkey> path/to/bundle
"""
import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

GENESIS = "0" * 64
TAG = "bananalyst-audit-v1\n"
SIG_DOMAIN = "bananalyst-bundle-sig-v1\n"
ED25519_SPKI_PREFIX = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00"
OID_SIGNED_DATA = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"
OID_TSTINFO = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04"
OID_SHA256 = b"\x60\x86\x48\x01\x65\x03\x04\x02\x01"

POST_MANIFEST = {
    "manifest/sha256sums.txt",
    "manifest/bundle-signature.json",
    "manifest/sha256sums.tsr",
    "manifest/bundle-timestamp.json",
}
REQUIRED_FILES = {
    "README.md",
    "verify.py",
    "report/report.md",
    "case/case.json",
    "audit/audit-log.jsonl",
    "audit/audit-head.txt",
    "manifest/manifest.json",
}
AUDIT_KEYS = {"seq", "at", "actor", "actor_kind", "action", "details", "prev_hash", "hash"}
SIG_KEYS = {
    "algorithm",
    "domain",
    "public_key_hex",
    "public_key_pem",
    "key_fingerprint",
    "signed_by",
    "signed_at",
    "case_id",
    "sha256sums_sha256",
    "manifest_tsr_sha256",
    "audit_head",
    "audit_entries",
    "signature_hex",
}


def _no_dup_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate JSON key: " + k)
        out[k] = v
    return out


def loads_strict(text):
    return json.loads(text, object_pairs_hook=_no_dup_pairs)


def load_strict(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f, object_pairs_hook=_no_dup_pairs)


def is_lower_hex(s, length):
    return isinstance(s, str) and len(s) == length and all(c in "0123456789abcdef" for c in s)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def cid_v1_from_sha256_hex(hex_digest):
    raw = b"\x01\x55\x12\x20" + bytes.fromhex(hex_digest)
    return "b" + base64.b32encode(raw).decode("ascii").rstrip("=").lower()


def encode_ed25519_spki_pem(pub_bytes):
    b64 = base64.b64encode(ED25519_SPKI_PREFIX + pub_bytes).decode("ascii")
    return "-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n" % b64


def safe(root, rel):
    if (
        not isinstance(rel, str)
        or not rel
        or os.path.isabs(rel)
        or "\\" in rel
        or ":" in rel
        or any(ord(c) < 32 for c in rel)
        or any(part in ("", ".", "..") for part in rel.split("/"))
    ):
        raise ValueError("unsafe path in manifest: " + str(rel))
    return os.path.join(root, *rel.split("/"))


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _der_next(buf):
    if len(buf) < 2:
        raise ValueError("truncated DER TLV")
    tag = buf[0]
    first = buf[1]
    if first < 0x80:
        length, hdr = first, 2
    else:
        n = first & 0x7F
        if n == 0 or n > 4 or len(buf) < 2 + n or buf[2] == 0:
            raise ValueError("non-canonical DER length")
        length = 0
        for b in buf[2 : 2 + n]:
            length = (length << 8) | b
        if length < 0x80:
            raise ValueError("non-minimal DER length")
        hdr = 2 + n
    end = hdr + length
    if end > len(buf):
        raise ValueError("DER length exceeds buffer")
    return tag, buf[hdr:end], buf[end:]


def _der_items(buf):
    out = []
    rest = buf
    while rest:
        t, c, rest = _der_next(rest)
        out.append((t, c))
    return out


def _der_nonneg_int(c):
    if not c or len(c) > 8 or (c[0] & 0x80):
        raise ValueError("invalid or negative DER INTEGER")
    if len(c) > 1 and c[0] == 0 and not (c[1] & 0x80):
        raise ValueError("non-minimal DER INTEGER")
    val = 0
    for b in c:
        val = (val << 8) | b
    return val


def parse_tsr(der):
    tag, resp, trailing = _der_next(der)
    if tag != 0x30 or trailing:
        raise ValueError("TimeStampResp is not a canonical DER SEQUENCE")
    parts = _der_items(resp)
    if len(parts) != 2 or parts[0][0] != 0x30 or parts[1][0] != 0x30:
        raise ValueError("TimeStampResp missing status or timeStampToken")
    st_items = _der_items(parts[0][1])
    if not st_items or st_items[0][0] != 0x02:
        raise ValueError("missing PKIStatus")
    status = _der_nonneg_int(st_items[0][1])
    if status not in (0, 1):
        raise ValueError("TimeStampResp status %d is not granted" % status)
    ci = _der_items(parts[1][1])
    if len(ci) < 2 or ci[0] != (0x06, OID_SIGNED_DATA) or ci[1][0] != 0xA0:
        raise ValueError("timeStampToken is not CMS SignedData")
    sd_tag, sd_body, sd_rest = _der_next(ci[1][1])
    if sd_tag != 0x30 or sd_rest:
        raise ValueError("bad SignedData SEQUENCE")
    sd = _der_items(sd_body)
    if len(sd) < 3 or sd[2][0] != 0x30:
        raise ValueError("missing encapContentInfo")
    ec = _der_items(sd[2][1])
    if len(ec) < 2 or ec[0] != (0x06, OID_TSTINFO) or ec[1][0] != 0xA0:
        raise ValueError("token does not contain TSTInfo")
    oct_tag, octets, oct_rest = _der_next(ec[1][1])
    if oct_tag != 0x04 or oct_rest:
        raise ValueError("eContent is not an OCTET STRING")
    tst_tag, tst_body, tst_rest = _der_next(octets)
    if tst_tag != 0x30 or tst_rest:
        raise ValueError("TSTInfo is not a canonical SEQUENCE")
    t = _der_items(tst_body)
    if len(t) < 5 or t[0][0] != 0x02 or _der_nonneg_int(t[0][1]) != 1:
        raise ValueError("unsupported TSTInfo structure or version")
    if t[2][0] != 0x30:
        raise ValueError("messageImprint is not a SEQUENCE")
    mi = _der_items(t[2][1])
    if len(mi) < 2 or mi[0][0] != 0x30 or mi[1][0] != 0x04 or len(mi[1][1]) != 32:
        raise ValueError("invalid TSTInfo SHA-256 messageImprint")
    alg = _der_items(mi[0][1])
    if not alg or alg[0] != (0x06, OID_SHA256):
        raise ValueError("TSTInfo hashAlgorithm is not SHA-256")
    if t[3][0] != 0x02 or not t[3][1] or (t[3][1][0] & 0x80):
        raise ValueError("invalid TSTInfo serialNumber")
    if t[4][0] != 0x18 or not t[4][1]:
        raise ValueError("invalid TSTInfo genTime")
    return {
        "status": status,
        "hashed_hex": mi[1][1].hex(),
        "serial_hex": t[3][1].hex(),
        "gen_time": t[4][1].decode("ascii"),
    }


def verify_tsr_and_meta(tsr_bytes, expected_hex, ts_meta, label):
    info = parse_tsr(tsr_bytes)
    if info["hashed_hex"] != expected_hex:
        return "%s token digest does not match expected SHA-256" % label
    if ts_meta.get("hashed_sha256") != expected_hex:
        return "%s metadata hashed_sha256 mismatch" % label
    if ts_meta.get("response_sha256") != hashlib.sha256(tsr_bytes).hexdigest():
        return "%s metadata response_sha256 does not match .tsr bytes" % label
    if ts_meta.get("gen_time") != info["gen_time"]:
        return "%s metadata gen_time does not match .tsr TSTInfo" % label
    if ts_meta.get("serial_hex") != info["serial_hex"]:
        return "%s metadata serial_hex does not match .tsr TSTInfo" % label
    if not isinstance(ts_meta.get("tsa_url"), str) or not ts_meta["tsa_url"].strip():
        return "%s metadata missing tsa_url" % label
    return None


def verify_ed25519_openssl(pub_pem, message_bytes, sig_bytes):
    openssl = shutil.which("openssl")
    if not openssl:
        return None
    with tempfile.TemporaryDirectory() as tmp:
        pub_p = os.path.join(tmp, "pub.pem")
        msg_p = os.path.join(tmp, "msg.bin")
        sig_p = os.path.join(tmp, "sig.bin")
        with open(pub_p, "w", encoding="utf-8") as f:
            f.write(pub_pem)
        with open(msg_p, "wb") as f:
            f.write(message_bytes)
        with open(sig_p, "wb") as f:
            f.write(sig_bytes)
        proc = subprocess.run(
            [openssl, "pkeyutl", "-verify", "-pubin", "-inkey", pub_p, "-rawin", "-in", msg_p, "-sigfile", sig_p],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        return proc.returncode == 0


def matches_expected_key(sig, pub_bytes, expected):
    trimmed = expected.strip()
    if os.path.isfile(trimmed):
        with open(trimmed, encoding="utf-8") as f:
            trimmed = f.read().strip()
    if trimmed.startswith("-----BEGIN PUBLIC KEY-----"):
        return sig["public_key_pem"].strip() == trimmed
    norm = trimmed.lower()
    if not all(c in "0123456789abcdef" for c in norm):
        raise ValueError("--expect-key must be 32/64 hex chars, SPKI PEM, or path to PEM")
    full_fp = hashlib.sha256(pub_bytes).hexdigest()
    if len(norm) == 32:
        return sig["key_fingerprint"] == norm
    if len(norm) == 64:
        return sig["public_key_hex"] == norm or full_fp == norm
    raise ValueError("--expect-key hex value must be 32 or 64 hex characters")


def check(root, expect_key=None, skip_signature=False):
    if os.path.islink(root):
        return "bundle root may not be a symlink"
    present = set()
    for dirpath, dirnames, names in os.walk(root, followlinks=False):
        for d in dirnames:
            p = os.path.join(dirpath, d)
            if os.path.islink(p):
                return "symlink not allowed in bundle: " + os.path.relpath(p, root)
        for n in names:
            p = os.path.join(dirpath, n)
            if os.path.islink(p):
                return "symlink not allowed in bundle: " + os.path.relpath(p, root)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            present.add(rel)

    sums_path = os.path.join(root, "manifest", "sha256sums.txt")
    if not os.path.isfile(sums_path):
        return "manifest missing: manifest/sha256sums.txt"
    listed = set()
    with open(sums_path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            if "  " not in line:
                return "bad manifest line: " + line
            digest, rel = line.split("  ", 1)
            if not is_lower_hex(digest, 64):
                return "invalid SHA-256 digest in manifest for: " + rel
            if rel in listed:
                return "duplicate path in manifest: " + rel
            path = safe(root, rel)
            if not os.path.isfile(path):
                return "missing file: " + rel
            if sha256_file(path) != digest:
                return "hash mismatch: " + rel
            listed.add(rel)

    missing_core = sorted(REQUIRED_FILES - listed)
    if missing_core:
        return "required bundle file missing from manifest: " + missing_core[0]

    extra = sorted((present - POST_MANIFEST) - listed)
    if extra:
        return "file not in manifest: " + extra[0]

    prev = GENESIS
    count = 0
    last_entry = None
    with open(os.path.join(root, "audit", "audit-log.jsonl"), encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            entry = loads_strict(line)
            if not isinstance(entry, dict) or set(entry.keys()) != AUDIT_KEYS:
                return "audit entry %d has unexpected or missing fields" % count
            if entry.get("seq") != count:
                return "audit entry %d has the wrong sequence number" % count
            if entry.get("prev_hash") != prev:
                return "audit entry %d does not link to the entry before it" % count
            body = {k: v for k, v in entry.items() if k != "hash"}
            digest = hashlib.sha256((TAG + canonical(body)).encode("utf-8")).hexdigest()
            if digest != entry.get("hash"):
                return "audit entry %d has been altered" % count
            prev = entry["hash"]
            last_entry = entry
            count += 1
    if count == 0:
        return "audit log is empty"

    manifest_doc = load_strict(os.path.join(root, "manifest", "manifest.json"))
    if manifest_doc.get("audit_head") != prev or manifest_doc.get("audit_entries") != count:
        return "manifest/manifest.json audit_head does not match audit-log.jsonl"
    manifest_paths = {item.get("path") for item in manifest_doc.get("files", []) if isinstance(item, dict)}
    if manifest_paths | {"manifest/manifest.json"} != listed:
        return "manifest/manifest.json file list does not match manifest/sha256sums.txt"

    assets = 0
    for rel in sorted(listed):
        if (rel.startswith("metadata/assets/") or rel.startswith("rejected/metadata/")) and rel.endswith(".json"):
            meta = load_strict(safe(root, rel))
            asset = meta["asset_origin_id"]
            if asset not in listed:
                return "asset %s not listed in manifest" % asset
            actual_sha = sha256_file(safe(root, asset))
            if actual_sha != meta.get("sha256"):
                return "asset %s does not match its metadata" % asset
            expected_cid = cid_v1_from_sha256_hex(actual_sha)
            if meta.get("cid_v1") != expected_cid:
                return "asset %s CIDv1 does not match its bytes" % asset
            ban = meta.get("bananalyst") or {}
            ts_meta = ban.get("timestamp")
            ts_file = ban.get("timestamp_file")
            if ts_meta is not None or ts_file is not None:
                if not ts_meta or not ts_file or ts_file not in listed:
                    return "asset %s has incomplete time-stamp metadata" % asset
                with open(safe(root, ts_file), "rb") as tf:
                    asset_tsr = tf.read()
                err = verify_tsr_and_meta(asset_tsr, actual_sha, ts_meta, ts_file)
                if err:
                    return err
            assets += 1

    sums_sha = sha256_file(sums_path)
    extras_note = []

    tsr_path = os.path.join(root, "manifest", "sha256sums.tsr")
    ts_meta_path = os.path.join(root, "manifest", "bundle-timestamp.json")
    actual_tsr_sha = None
    if os.path.isfile(tsr_path) or os.path.isfile(ts_meta_path):
        if not (os.path.isfile(tsr_path) and os.path.isfile(ts_meta_path)):
            return "incomplete bundle time-stamp files"
        ts_meta = load_strict(ts_meta_path)
        with open(tsr_path, "rb") as f:
            tsr_bytes = f.read()
        err = verify_tsr_and_meta(tsr_bytes, sums_sha, ts_meta, "manifest/sha256sums.tsr")
        if err:
            return err
        actual_tsr_sha = hashlib.sha256(tsr_bytes).hexdigest()
        extras_note.append("manifest time-stamp imprint matched (verify TSA cert with openssl ts -verify)")

    expected_signed = bool(
        last_entry
        and last_entry.get("action") == "bundle_export_started"
        and isinstance(last_entry.get("details"), dict)
        and last_entry["details"].get("signed") is True
    )

    sig_path = os.path.join(root, "manifest", "bundle-signature.json")
    if os.path.isfile(sig_path):
        sig = load_strict(sig_path)
        if not isinstance(sig, dict) or set(sig.keys()) != SIG_KEYS:
            return "bundle signature has unexpected or missing fields"
        if sig.get("algorithm") != "ed25519":
            return "unsupported signature algorithm"
        if sig.get("domain") != SIG_DOMAIN:
            return "unexpected signature domain"
        if sig.get("sha256sums_sha256") != sums_sha:
            return "bundle signature does not match manifest/sha256sums.txt"
        if sig.get("manifest_tsr_sha256") != actual_tsr_sha:
            return "bundle signature does not match manifest/sha256sums.tsr"
        if sig.get("audit_head") != prev or sig.get("audit_entries") != count:
            return "bundle signature does not match audit log head"
        if not is_lower_hex(sig.get("public_key_hex"), 64) or not is_lower_hex(sig.get("signature_hex"), 128):
            return "bundle signature hex fields are malformed or non-canonical"
        pub_bytes = bytes.fromhex(sig["public_key_hex"])
        fp = hashlib.sha256(pub_bytes).hexdigest()[:32]
        if sig.get("key_fingerprint") != fp:
            return "bundle signature key_fingerprint mismatch"
        expected_pem = encode_ed25519_spki_pem(pub_bytes)
        if not isinstance(sig.get("public_key_pem"), str) or sig["public_key_pem"].strip() != expected_pem.strip():
            return "bundle signature public_key_pem does not match public_key_hex"
        if expect_key and not matches_expected_key(sig, pub_bytes, expect_key):
            return "bundle was signed by key %s, which does not match --expect-key" % fp
        body = {k: v for k, v in sig.items() if k != "signature_hex"}
        msg = (SIG_DOMAIN + canonical(body)).encode("utf-8")
        sig_bytes = bytes.fromhex(sig["signature_hex"])
        if skip_signature:
            extras_note.append("signature bindings checked (--skip-signature; key %s)" % fp)
        else:
            ok = verify_ed25519_openssl(expected_pem, msg, sig_bytes)
            if ok is None:
                return "bundle is signed, but 'openssl' is not installed to verify it (pass --skip-signature to check hashes only)"
            if ok is False:
                return "Ed25519 bundle signature verification failed"
            if expect_key:
                extras_note.append("signature verified (pinned key %s)" % fp)
            else:
                extras_note.append("signature verified (unpinned key %s; confirm out-of-band)" % fp)
    else:
        if expected_signed:
            return "bundle signature missing (audit log records a signed export)"
        if expect_key:
            return "bundle is unsigned, but --expect-key was required"

    suffix = (" | " + ", ".join(extras_note)) if extras_note else ""
    print("%d files, %d assets, %d audit entries (head %s)%s" % (len(listed), assets, count, prev, suffix))
    return None


def main():
    parser = argparse.ArgumentParser(description="Verify a Bananalyst Evidence Bundle.")
    parser.add_argument("folder", nargs="?", default=os.path.dirname(os.path.abspath(__file__)), help="Bundle folder path")
    parser.add_argument("--expect-key", dest="expect_key", help="Expected 32/64-hex key fingerprint, raw public key hex, or SPKI PEM")
    parser.add_argument("--skip-signature", action="store_true", help="Skip OpenSSL Ed25519 cryptographic check when openssl is unavailable")
    args = parser.parse_args()
    try:
        problem = check(args.folder, expect_key=args.expect_key, skip_signature=args.skip_signature)
    except (OSError, ValueError, KeyError, UnicodeDecodeError, json.JSONDecodeError) as e:
        problem = str(e)
    if problem:
        print("BUNDLE FAILED: " + problem)
        sys.exit(1)
    print("BUNDLE OK")


if __name__ == "__main__":
    main()
