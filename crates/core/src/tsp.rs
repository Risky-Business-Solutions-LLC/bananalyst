//! RFC 3161 time-stamp protocol: build a `TimeStampReq` for a SHA-256 hash
//! and read back the parts of the `TimeStampResp` needed to show and check
//! it (status, hashed message, serial number, generation time).
//!
//! Full verification of the time-stamp authority's signature and certificate
//! chain is left to standard tools (`openssl ts -verify`, see
//! EVIDENCE_BUNDLE.md); the response is stored byte for byte.

use rand::RngCore;

/// OID 2.16.840.1.101.3.4.2.1 (id-sha256) TLV and raw OID bytes.
const OID_SHA256: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA256_VALUE: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
/// OID 1.2.840.113549.1.7.2 (id-signedData).
const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
/// OID 1.2.840.113549.1.9.16.1.4 (id-ct-TSTInfo).
const OID_TSTINFO: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04];

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

fn der_uint(bytes: &[u8]) -> Vec<u8> {
    let trimmed: Vec<u8> = bytes.iter().copied().skip_while(|b| *b == 0).collect();
    let mut c = if trimmed.is_empty() { vec![0] } else { trimmed };
    if c[0] & 0x80 != 0 {
        c.insert(0, 0);
    }
    tlv(0x02, &c)
}

/// DER `TimeStampReq` (RFC 3161 §2.4.1) with version 1, a SHA-256
/// MessageImprint, a random 64-bit nonce and certReq = TRUE.
pub fn build_request(sha256: &[u8; 32], nonce: &[u8; 8]) -> Vec<u8> {
    let mut alg = OID_SHA256.to_vec();
    alg.extend_from_slice(&[0x05, 0x00]);
    let mut imprint = tlv(0x30, &alg);
    imprint.extend(tlv(0x04, sha256));
    let mut body = der_uint(&[1]);
    body.extend(tlv(0x30, &imprint));
    body.extend(der_uint(nonce));
    body.extend(tlv(0x01, &[0xff]));
    tlv(0x30, &body)
}

pub fn random_nonce() -> [u8; 8] {
    let mut n = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut n);
    n
}

#[derive(Debug, Clone, PartialEq)]
pub struct TokenInfo {
    pub status: i64,
    pub hashed: Option<Vec<u8>>,
    pub serial_hex: Option<String>,
    pub gen_time: Option<String>,
    pub nonce_matches: Option<bool>,
}

struct Der<'a> {
    buf: &'a [u8],
}

impl<'a> Der<'a> {
    /// Read one canonical DER TLV: `(tag, content, rest)`.
    fn next(buf: &'a [u8]) -> Option<(u8, &'a [u8], &'a [u8])> {
        let tag = *buf.first()?;
        let first = *buf.get(1)?;
        let (len, hdr) = if first < 0x80 {
            (first as usize, 2)
        } else {
            let n = (first & 0x7f) as usize;
            if n == 0 || n > 4 || *buf.get(2)? == 0 {
                return None;
            }
            let mut l = 0usize;
            for i in 0..n {
                l = (l << 8) | *buf.get(2 + i)? as usize;
            }
            if l < 0x80 {
                return None;
            }
            (l, 2 + n)
        };
        let end = hdr.checked_add(len)?;
        if end > buf.len() {
            return None;
        }
        Some((tag, &buf[hdr..end], &buf[end..]))
    }
    fn items(&self) -> Result<Vec<(u8, &'a [u8])>, &'static str> {
        let mut out = Vec::new();
        let mut rest = self.buf;
        while !rest.is_empty() {
            let (t, c, r) = Der::next(rest).ok_or("malformed DER element")?;
            out.push((t, c));
            rest = r;
        }
        Ok(out)
    }
}

fn nonneg_int(c: &[u8]) -> Result<i64, &'static str> {
    if c.is_empty() || c.len() > 8 {
        return Err("invalid DER INTEGER length");
    }
    if c[0] & 0x80 != 0 {
        return Err("negative DER INTEGER");
    }
    if c.len() > 1 && c[0] == 0x00 && (c[1] & 0x80 == 0) {
        return Err("non-minimal DER INTEGER");
    }
    Ok(c.iter().fold(0i64, |acc, b| (acc << 8) | *b as i64))
}

/// Read and strictly validate the DER structure of a `TimeStampResp` (RFC 3161 §2.4.2).
pub fn parse_response(der: &[u8], expected_nonce: Option<&[u8; 8]>) -> Result<TokenInfo, String> {
    let (tag, resp, trailing) = Der::next(der).ok_or("not canonical DER")?;
    if tag != 0x30 {
        return Err("TimeStampResp is not a SEQUENCE".into());
    }
    if !trailing.is_empty() {
        return Err("trailing bytes after TimeStampResp".into());
    }
    let parts = Der { buf: resp }.items()?;
    let (si_tag, status_info) = parts.first().ok_or("missing PKIStatusInfo")?;
    if *si_tag != 0x30 {
        return Err("PKIStatusInfo is not a SEQUENCE".into());
    }
    let status_items = Der { buf: status_info }.items()?;
    let (st_tag, st_bytes) = status_items.first().ok_or("missing status")?;
    if *st_tag != 0x02 {
        return Err("PKIStatus is not an INTEGER".into());
    }
    let status = nonneg_int(st_bytes)?;
    let mut info = TokenInfo { status, hashed: None, serial_hex: None, gen_time: None, nonce_matches: None };
    let Some((tok_tag, token)) = parts.get(1) else {
        if status <= 1 {
            return Err("granted TimeStampResp is missing timeStampToken".into());
        }
        return Ok(info);
    };
    if parts.len() > 2 {
        return Err("unexpected extra elements in TimeStampResp".into());
    }
    if *tok_tag != 0x30 {
        return Err("timeStampToken is not a SEQUENCE".into());
    }
    // ContentInfo { contentType, [0] EXPLICIT SignedData }
    let ci = Der { buf: token }.items()?;
    let (ct_tag, ct_oid) = ci.first().ok_or("missing ContentInfo contentType")?;
    if *ct_tag != 0x06 || *ct_oid != OID_SIGNED_DATA {
        return Err("timeStampToken is not CMS SignedData".into());
    }
    let (exp_tag, explicit) = ci.get(1).ok_or("missing SignedData")?;
    if *exp_tag != 0xa0 {
        return Err("SignedData wrapper is not [0] EXPLICIT".into());
    }
    let (sd_tag, signed_data, sd_rest) = Der::next(explicit).ok_or("bad SignedData")?;
    if sd_tag != 0x30 || !sd_rest.is_empty() {
        return Err("bad SignedData SEQUENCE".into());
    }
    let sd = Der { buf: signed_data }.items()?;
    // SignedData { version, digestAlgorithms, encapContentInfo, ... }
    let (enc_tag, encap) = sd.get(2).ok_or("missing encapContentInfo")?;
    if *enc_tag != 0x30 {
        return Err("encapContentInfo is not a SEQUENCE".into());
    }
    let ec = Der { buf: encap }.items()?;
    let (oid_tag, oid) = ec.first().ok_or("missing eContentType")?;
    if *oid_tag != 0x06 || *oid != OID_TSTINFO {
        return Err("token does not contain TSTInfo".into());
    }
    let (ec_exp_tag, econtent_explicit) = ec.get(1).ok_or("missing eContent")?;
    if *ec_exp_tag != 0xa0 {
        return Err("eContent wrapper is not [0] EXPLICIT".into());
    }
    let (oct_tag, octets, oct_rest) = Der::next(econtent_explicit).ok_or("bad eContent")?;
    if oct_tag != 0x04 || !oct_rest.is_empty() {
        return Err("eContent is not an OCTET STRING".into());
    }
    let (tst_tag, tst, tst_rest) = Der::next(octets).ok_or("bad TSTInfo")?;
    if tst_tag != 0x30 || !tst_rest.is_empty() {
        return Err("TSTInfo is not a canonical SEQUENCE".into());
    }
    let t = Der { buf: tst }.items()?;
    // TSTInfo { version, policy, messageImprint, serialNumber, genTime, [accuracy], [ordering], [nonce], ... }
    let (ver_tag, ver_bytes) = t.first().ok_or("missing TSTInfo version")?;
    if *ver_tag != 0x02 || nonneg_int(ver_bytes)? != 1 {
        return Err("unsupported TSTInfo version".into());
    }
    let (mi_tag, mi) = t.get(2).ok_or("missing TSTInfo messageImprint")?;
    if *mi_tag != 0x30 {
        return Err("messageImprint is not a SEQUENCE".into());
    }
    let mi_items = Der { buf: mi }.items()?;
    let (alg_tag, alg_seq) = mi_items.first().ok_or("missing messageImprint hashAlgorithm")?;
    if *alg_tag != 0x30 {
        return Err("hashAlgorithm is not a SEQUENCE".into());
    }
    let alg_items = Der { buf: alg_seq }.items()?;
    let (h_oid_tag, h_oid) = alg_items.first().ok_or("missing hashAlgorithm OID")?;
    if *h_oid_tag != 0x06 || *h_oid != OID_SHA256_VALUE {
        return Err("TSTInfo messageImprint hashAlgorithm is not SHA-256".into());
    }
    let (hm_tag, hashed) = mi_items.get(1).ok_or("missing hashedMessage")?;
    if *hm_tag != 0x04 || hashed.len() != 32 {
        return Err("TSTInfo SHA-256 hashedMessage must be a 32-byte OCTET STRING".into());
    }
    info.hashed = Some(hashed.to_vec());

    let (ser_tag, serial) = t.get(3).ok_or("missing TSTInfo serialNumber")?;
    if *ser_tag != 0x02 || serial.is_empty() || (serial[0] & 0x80 != 0) {
        return Err("invalid TSTInfo serialNumber".into());
    }
    info.serial_hex = Some(hex::encode(serial));

    let (gt_tag, gt) = t.get(4).ok_or("missing TSTInfo genTime")?;
    if *gt_tag != 0x18 || gt.is_empty() || !gt.is_ascii() {
        return Err("invalid TSTInfo genTime".into());
    }
    info.gen_time = Some(String::from_utf8_lossy(gt).into_owned());

    if let Some(expected) = expected_nonce {
        let found = t.iter().skip(5).find(|(tag, _)| *tag == 0x02).map(|(_, c)| {
            let c: Vec<u8> = c.iter().copied().skip_while(|b| *b == 0).collect();
            let e: Vec<u8> = expected.iter().copied().skip_while(|b| *b == 0).collect();
            c == e
        });
        info.nonce_matches = found;
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_is_well_formed_der() {
        let hash = [0xabu8; 32];
        let nonce = [0x80, 0, 0, 0, 0, 0, 0, 1];
        let req = build_request(&hash, &nonce);
        assert_eq!(req[0], 0x30);
        assert_eq!(req[1] as usize, req.len() - 2);
        // version 1
        assert_eq!(&req[2..5], &[0x02, 0x01, 0x01]);
        // the hash appears verbatim inside an OCTET STRING of length 32
        let pos = req.windows(2).position(|w| w == [0x04, 0x20]).unwrap();
        assert_eq!(&req[pos + 2..pos + 34], &hash);
        // nonce with leading 0x00 because its top bit is set
        assert!(req.windows(11).any(|w| w == [0x02, 0x09, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 1]));
        // certReq TRUE at the end
        assert_eq!(&req[req.len() - 3..], &[0x01, 0x01, 0xff]);
    }

    #[test]
    fn reads_a_rejection_status() {
        // TimeStampResp { status { status 2 (rejection) } }
        let der = [0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02];
        let info = parse_response(&der, None).unwrap();
        assert_eq!(info.status, 2);
        assert!(info.gen_time.is_none());
    }

    #[test]
    fn rejects_malformed_and_adversarial_der_responses() {
        // 1. Granted status (0) without timeStampToken must be rejected.
        let bare_granted = [0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00];
        assert!(parse_response(&bare_granted, None).is_err());

        // 2. Negative 8-byte PKIStatus (0xff..ff = -1) must not sneak past status <= 1.
        let neg_status = [0x30, 0x0c, 0x30, 0x0a, 0x02, 0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert!(parse_response(&neg_status, None).is_err());

        // 3. Trailing garbage after TimeStampResp must be rejected.
        let trailing = [0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02, 0x00];
        assert!(parse_response(&trailing, None).is_err());

        // 4. Non-SHA-256 hashAlgorithm OID in TSTInfo (e.g. SHA-1) must be rejected.
        let sha1_oid = [0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00];
        let mut mi = tlv(0x30, &sha1_oid);
        mi.extend(tlv(0x04, &[0x11u8; 32]));
        let mut tst = der_uint(&[1]);
        tst.extend(tlv(0x06, &[0x2a, 0x03, 0x04]));
        tst.extend(tlv(0x30, &mi));
        tst.extend(tlv(0x02, &[0x01]));
        tst.extend(tlv(0x18, b"20261124000000Z"));
        let tst_der = tlv(0x30, &tst);
        let mut encap = tlv(0x06, OID_TSTINFO);
        encap.extend(tlv(0xa0, &tlv(0x04, &tst_der)));
        let mut sd = der_uint(&[3]);
        sd.extend(tlv(0x31, &[]));
        sd.extend(tlv(0x30, &encap));
        let mut ci = tlv(0x06, OID_SIGNED_DATA);
        ci.extend(tlv(0xa0, &tlv(0x30, &sd)));
        let mut resp = tlv(0x30, &der_uint(&[0]));
        resp.extend(tlv(0x30, &ci));
        let bad_alg_der = tlv(0x30, &resp);
        assert!(parse_response(&bad_alg_der, None).unwrap_err().contains("not SHA-256"));
    }
}
