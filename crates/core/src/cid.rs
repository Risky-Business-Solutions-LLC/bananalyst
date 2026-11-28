//! IPFS CIDv1 content identifiers (raw codec, sha2-256 multihash, lowercase
//! base32 multibase `b`).
//!
//! Pure-Rust, zero external dependencies, deterministic and offline — matches
//! the Starling Lab `integrity-v2` / IPFS `cid` specification (`bafkrei...`).

use crate::util::sha256_raw;

const BASE32_LOWER: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Encode raw bytes as RFC 4648 lowercase base32 without padding.
fn base32_lower_nopad(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buf >> bits) & 0x1f) as usize;
            out.push(BASE32_LOWER[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buf << (5 - bits)) & 0x1f) as usize;
        out.push(BASE32_LOWER[idx] as char);
    }
    out
}

/// Compute an IPFS CIDv1 (`raw` codec `0x55`, `sha2-256` multihash `0x12 0x20`)
/// directly from a 32-byte SHA-256 digest.
pub fn cid_v1_from_sha256_bytes(digest: &[u8; 32]) -> String {
    let mut raw = [0u8; 36];
    raw[0] = 0x01; // CIDv1
    raw[1] = 0x55; // raw binary multicodec
    raw[2] = 0x12; // sha2-256 multihash code
    raw[3] = 0x20; // 32-byte digest length
    raw[4..36].copy_from_slice(digest);
    let mut s = String::with_capacity(59);
    s.push('b'); // multibase lowercase base32
    s.push_str(&base32_lower_nopad(&raw));
    s
}

/// Compute an IPFS CIDv1 (`raw`, `sha2-256`) from raw asset bytes.
pub fn cid_v1_raw_sha256(bytes: &[u8]) -> String {
    cid_v1_from_sha256_bytes(&sha256_raw(bytes))
}

/// Compute an IPFS CIDv1 (`raw`, `sha2-256`) from a 64-char hex SHA-256 string.
pub fn cid_v1_from_sha256_hex(sha256_hex: &str) -> Option<String> {
    let bytes = hex::decode(sha256_hex.trim()).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(cid_v1_from_sha256_bytes(&arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_official_ipfs_cidv1_vectors() {
        // Official multiformats / Kubo `ipfs add --cid-version=1 --raw-leaves --only-hash` vectors:
        assert_eq!(cid_v1_raw_sha256(b""), "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku");
        assert_eq!(cid_v1_raw_sha256(b"hello world"), "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e");
    }

    #[test]
    fn from_hex_round_trips_and_rejects_invalid_hex() {
        let h = crate::util::sha256_hex(b"hello world");
        assert_eq!(cid_v1_from_sha256_hex(&h).as_deref(), Some("bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e"));
        assert_eq!(cid_v1_from_sha256_hex("not-hex"), None);
        assert_eq!(cid_v1_from_sha256_hex("deadbeef"), None);
    }
}
