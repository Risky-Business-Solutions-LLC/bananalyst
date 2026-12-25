//! Case files (`.bcase`).
//!
//! Since Phase 2 a case is stored **plain** by default (no passphrase, so the
//! analyst can start at once) and can be **protected** later. Three layouts:
//!
//! * plain: `"BNNLOPEN" | u16 version 1 | SHA-256 of the payload (32) |
//!   u64 payload length | payload`. The hash is checked on open.
//! * encrypted, container version 2 (Phase 1): a per-case passphrase and a
//!   recovery key, described below.
//! * encrypted, container version 3: protected with the analyst's **master
//!   passphrase**. A random master key (MK) is wrapped once by an Argon2id
//!   key from the master passphrase (slot kind 4) and once by one from the
//!   master recovery key (kind 5); each protected case's data key is
//!   wrapped by MK (kind 3, whose salt field holds the master key's id). The
//!   kind 4 and 5 slots are copied into every protected case, so any one
//!   case opens with the master passphrase or recovery key even if the
//!   master key file is lost, and once MK is unlocked for the session every
//!   protected case opens without another key derivation.
//!
//! Version 2 in detail:
//!
//! A random 256-bit data key encrypts the case. It is stored twice, each
//! copy wrapped by a key derived with Argon2id: once from the passphrase and
//! once from the recovery key generated when the case is created. Either
//! one opens the case.
//!
//! Layout (all integers little-endian):
//!
//! ```text
//! offset  size  field
//! 0       8     magic "BNNLCASE"
//! 8       2     container version (2)
//! 10      1     KDF id (1 = Argon2id v1.3)
//! 11      4     Argon2 memory cost, KiB
//! 15      4     Argon2 time cost (passes)
//! 19      4     Argon2 parallelism
//! 23      1     number of key slots n (1-4)
//! 24      89*n  key slots: kind (1 passphrase, 2 recovery key) | salt 16 |
//!               XChaCha20-Poly1305 nonce 24 | wrapped data key 48
//! ..      24    payload nonce
//! ..      8     ciphertext length
//! ..      n     ciphertext (payload + 16-byte tag)
//! ```
//!
//! Every byte before the ciphertext is the payload's associated data, and
//! each slot is bound to its kind and the KDF parameters, so any change to
//! the header is detected. Version 1 (one passphrase-derived key, no
//! recovery key) was never released and is not read. The decrypted payload is:
//!
//! ```text
//! "BNNLPLD1" | u64 json length | case JSON | u32 blob count |
//! { 32-byte SHA-256 | u64 length | bytes } * count
//! ```
//!
//! Every blob's hash is recomputed on open and the case is validated
//! ([`Case::validate`]) before it is handed to the app.

use std::io::Write;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use zeroize::Zeroizing;

use crate::case::Case;
use crate::model::Id;
use crate::util::sha256_raw;

const MAGIC: &[u8; 8] = b"BNNLCASE";
const PAYLOAD_MAGIC: &[u8; 8] = b"BNNLPLD1";
const CONTAINER_VERSION: u16 = 2;
const KDF_ARGON2ID: u8 = 1;
const SLOT_LEN: usize = 1 + 16 + 24 + 48;
const MAX_SLOTS: usize = 4;
pub const SLOT_PASSPHRASE: u8 = 1;
pub const SLOT_RECOVERY: u8 = 2;
/// The case's data key wrapped by the master key.
pub const SLOT_MASTER: u8 = 3;
/// The master key wrapped by the master passphrase.
pub const SLOT_MASTER_PASSPHRASE: u8 = 4;
/// The master key wrapped by the master recovery key.
pub const SLOT_MASTER_RECOVERY: u8 = 5;
const MASTER_CONTAINER_VERSION: u16 = 3;
const PLAIN_MAGIC: &[u8; 8] = b"BNNLOPEN";
const PLAIN_VERSION: u16 = 1;
const CROCKFORD: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Refuse files larger than this (a guard against hostile input).
pub const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_JSON_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_BLOBS: u32 = 5_000_000;

#[derive(Debug, thiserror::Error)]
pub enum CaseFileError {
    #[error("this is not a Bananalyst case file")]
    NotACaseFile,
    #[error("this case file was made by a newer version of Bananalyst (container version {0})")]
    UnsupportedVersion(u16),
    #[error("the passphrase is wrong, or the file has been changed or damaged")]
    DecryptFailed,
    #[error("the case file is damaged: {0}")]
    Corrupt(String),
    #[error("the case file failed validation: {0}")]
    Invalid(String),
    #[error("could not read or write the file: {0}")]
    Io(#[from] std::io::Error),
    #[error("key derivation failed: {0}")]
    Kdf(String),
}

/// Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// RFC 9106 §4, second recommended option: 64 MiB, 3 passes, 4 lanes.
    pub const RECOMMENDED: KdfParams = KdfParams { m_cost_kib: 64 * 1024, t_cost: 3, p_cost: 4 };
    /// Cheap parameters for tests only.
    pub const TESTING: KdfParams = KdfParams { m_cost_kib: 256, t_cost: 1, p_cost: 1 };

    fn check(&self) -> Result<(), CaseFileError> {
        // Bounds stop a hostile header from demanding absurd memory or time.
        if self.m_cost_kib < 8 || self.m_cost_kib > 4 * 1024 * 1024 || self.t_cost == 0 || self.t_cost > 64 || self.p_cost == 0 || self.p_cost > 64 {
            return Err(CaseFileError::Corrupt("key derivation parameters are out of range".into()));
        }
        Ok(())
    }
}

fn derive_kek(secret: &str, salt: &[u8; 16], params: KdfParams) -> Result<Zeroizing<[u8; 32]>, CaseFileError> {
    params.check()?;
    let p = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32)).map_err(|e| CaseFileError::Kdf(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut key = Zeroizing::new([0u8; 32]);
    argon.hash_password_into(secret.as_bytes(), salt, key.as_mut()).map_err(|e| CaseFileError::Kdf(e.to_string()))?;
    Ok(key)
}

/// Binds a wrapped key to its slot kind and the KDF parameters.
fn slot_aad(kind: u8, params: KdfParams) -> Vec<u8> {
    let mut a = b"bananalyst-key-slot-v2".to_vec();
    a.push(kind);
    a.extend_from_slice(&params.m_cost_kib.to_le_bytes());
    a.extend_from_slice(&params.t_cost.to_le_bytes());
    a.extend_from_slice(&params.p_cost.to_le_bytes());
    a
}

fn wrap_slot(kind: u8, kek: &[u8; 32], salt: [u8; 16], payload: &[u8; 32], params: KdfParams) -> Result<[u8; SLOT_LEN], CaseFileError> {
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let mut aad = slot_aad(kind, params);
    aad.extend_from_slice(&salt);
    let wrapped = XChaCha20Poly1305::new(kek.into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: payload, aad: &aad })
        .map_err(|_| CaseFileError::Corrupt("could not wrap the key".into()))?;
    let mut slot = [0u8; SLOT_LEN];
    slot[0] = kind;
    slot[1..17].copy_from_slice(&salt);
    slot[17..41].copy_from_slice(&nonce);
    slot[41..].copy_from_slice(&wrapped);
    Ok(slot)
}

fn unwrap_slot(slot: &[u8; SLOT_LEN], kek: &[u8; 32], params: KdfParams) -> Option<Zeroizing<[u8; 32]>> {
    let mut aad = slot_aad(slot[0], params);
    aad.extend_from_slice(&slot[1..17]);
    let k = XChaCha20Poly1305::new(kek.into()).decrypt(XNonce::from_slice(&slot[17..41]), Payload { msg: &slot[41..], aad: &aad }).ok()?;
    if k.len() != 32 {
        return None;
    }
    let mut d = Zeroizing::new([0u8; 32]);
    d.copy_from_slice(&k);
    Some(d)
}

/// The master key: one random key that protects every protected case.
#[derive(Clone)]
pub struct MasterKey {
    id: [u8; 16],
    key: Zeroizing<[u8; 32]>,
    params: KdfParams,
    pass_slot: [u8; SLOT_LEN],
    recovery_slot: [u8; SLOT_LEN],
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterKey").field("id", &hex::encode(self.id)).finish_non_exhaustive()
    }
}

/// What is kept on disk (in the app's folder) to unlock the master key: its
/// id, the key-derivation parameters and the two wrapped copies. Nothing in
/// it is secret.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
pub struct MasterBlock {
    pub format: String,
    pub id: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub passphrase_slot: String,
    pub recovery_slot: String,
}

impl MasterKey {
    /// Make a master key protected by `passphrase`. Returns it with the
    /// master recovery key, shown once to the analyst.
    pub fn create(passphrase: &str, params: KdfParams) -> Result<(MasterKey, String), CaseFileError> {
        if passphrase.chars().count() < 10 {
            return Err(CaseFileError::Kdf("use at least 10 characters for the master passphrase".into()));
        }
        let mut id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let mut key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(key.as_mut());
        let recovery = new_recovery_key();
        let normalised = normalise_recovery_key(&recovery).expect("own format");
        let slot = |kind: u8, secret: &str| -> Result<[u8; SLOT_LEN], CaseFileError> {
            let mut salt = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut salt);
            let kek = derive_kek(secret, &salt, params)?;
            wrap_slot(kind, &kek, salt, &key, params)
        };
        let pass_slot = slot(SLOT_MASTER_PASSPHRASE, passphrase)?;
        let recovery_slot = slot(SLOT_MASTER_RECOVERY, &normalised)?;
        Ok((MasterKey { id, key: key.clone(), params, pass_slot, recovery_slot }, recovery))
    }

    fn from_slots(id: [u8; 16], params: KdfParams, pass_slot: [u8; SLOT_LEN], recovery_slot: [u8; SLOT_LEN], secret: &str) -> Result<MasterKey, CaseFileError> {
        let (slot, secret) = match normalise_recovery_key(secret) {
            Some(rk) => (&recovery_slot, Zeroizing::new(rk)),
            None => (&pass_slot, Zeroizing::new(secret.to_string())),
        };
        let salt: [u8; 16] = slot[1..17].try_into().expect("16 bytes");
        let kek = derive_kek(&secret, &salt, params)?;
        let key = unwrap_slot(slot, &kek, params).ok_or(CaseFileError::DecryptFailed)?;
        Ok(MasterKey { id, key, params, pass_slot, recovery_slot })
    }

    /// Unlock with the master passphrase or the master recovery key.
    pub fn unlock(block: &MasterBlock, secret: &str) -> Result<MasterKey, CaseFileError> {
        let bad = || CaseFileError::Corrupt("the master key file is damaged".into());
        let id: [u8; 16] = hex::decode(&block.id).ok().and_then(|v| v.try_into().ok()).ok_or_else(bad)?;
        let params = KdfParams { m_cost_kib: block.m_cost_kib, t_cost: block.t_cost, p_cost: block.p_cost };
        params.check()?;
        let b64 = |s: &str| -> Option<[u8; SLOT_LEN]> { base64::Engine::decode(&base64::engine::general_purpose::STANDARD, s).ok()?.try_into().ok() };
        let pass_slot = b64(&block.passphrase_slot).ok_or_else(bad)?;
        let recovery_slot = b64(&block.recovery_slot).ok_or_else(bad)?;
        MasterKey::from_slots(id, params, pass_slot, recovery_slot, secret)
    }

    pub fn block(&self) -> MasterBlock {
        let b64 = |s: &[u8]| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, s);
        MasterBlock {
            format: "bananalyst-master-key/1".into(),
            id: hex::encode(self.id),
            m_cost_kib: self.params.m_cost_kib,
            t_cost: self.params.t_cost,
            p_cost: self.params.p_cost,
            passphrase_slot: b64(&self.pass_slot),
            recovery_slot: b64(&self.recovery_slot),
        }
    }

    pub fn id_hex(&self) -> String {
        hex::encode(self.id)
    }

    /// Re-wrap the existing 256-bit master key under a new passphrase (keeping
    /// the same key ID and recovery key so existing protected cases keep opening).
    pub fn change_passphrase(&self, new_passphrase: &str) -> Result<MasterKey, CaseFileError> {
        if new_passphrase.chars().count() < 10 {
            return Err(CaseFileError::Kdf("use at least 10 characters for the master passphrase".into()));
        }
        let mut salt = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let kek = derive_kek(new_passphrase, &salt, self.params)?;
        let pass_slot = wrap_slot(SLOT_MASTER_PASSPHRASE, &kek, salt, &self.key, self.params)?;
        Ok(MasterKey {
            id: self.id,
            key: self.key.clone(),
            params: self.params,
            pass_slot,
            recovery_slot: self.recovery_slot,
        })
    }
}

/// Make a new recovery key: 160 random bits in Crockford base32, grouped
/// as `BNNL-XXXX-…`. It is shown once and never stored by Bananalyst.
pub fn new_recovery_key() -> String {
    let mut raw = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let mut bits: u64 = 0;
    let mut n = 0;
    let mut chars = String::new();
    for b in raw {
        bits = (bits << 8) | b as u64;
        n += 8;
        while n >= 5 {
            n -= 5;
            chars.push(CROCKFORD[((bits >> n) & 31) as usize] as char);
        }
    }
    let groups: Vec<String> = chars.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
    format!("BNNL-{}", groups.join("-"))
}

/// Normalise a typed recovery key (case, dashes, spaces, O/0 and I/L/1
/// mix-ups); None if it is not one.
pub fn normalise_recovery_key(s: &str) -> Option<String> {
    let mut t: String = s.chars().filter(|c| !c.is_whitespace() && *c != '-').collect::<String>().to_ascii_uppercase();
    if let Some(rest) = t.strip_prefix("BNNL") {
        t = rest.to_string();
    }
    let t: String = t
        .chars()
        .map(|c| match c {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        })
        .collect();
    (t.len() == 32 && t.bytes().all(|b| CROCKFORD.contains(&b))).then_some(t)
}

/// The open case's data key and its wrapped copies, kept in memory while
/// the case is open so saving needs neither the passphrase nor the slow key
/// derivation. Wiped on drop.
#[derive(Clone)]
pub struct CaseKey {
    dek: Zeroizing<[u8; 32]>,
    params: KdfParams,
    slots: Vec<[u8; SLOT_LEN]>,
}

impl std::fmt::Debug for CaseKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaseKey").field("params", &self.params).field("slots", &self.slots.len()).finish_non_exhaustive()
    }
}

impl CaseKey {
    /// A key for a new case. Returns it with the recovery key, which opens
    /// the case as well as the passphrase does.
    pub fn create(passphrase: &str, params: KdfParams) -> Result<(CaseKey, String), CaseFileError> {
        let mut dek = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(dek.as_mut());
        let recovery = new_recovery_key();
        let normalised = normalise_recovery_key(&recovery).expect("own format");
        let mut key = CaseKey { dek, params, slots: Vec::new() };
        key.add_slot(SLOT_PASSPHRASE, passphrase)?;
        key.add_slot(SLOT_RECOVERY, &normalised)?;
        Ok((key, recovery))
    }

    fn add_slot(&mut self, kind: u8, secret: &str) -> Result<(), CaseFileError> {
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let kek = derive_kek(secret, &salt, self.params)?;
        let wrapped = XChaCha20Poly1305::new(kek.as_ref().into())
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: self.dek.as_ref(), aad: &slot_aad(kind, self.params) })
            .map_err(|_| CaseFileError::Corrupt("could not wrap the key".into()))?;
        let mut slot = [0u8; SLOT_LEN];
        slot[0] = kind;
        slot[1..17].copy_from_slice(&salt);
        slot[17..41].copy_from_slice(&nonce);
        slot[41..].copy_from_slice(&wrapped);
        self.slots.push(slot);
        Ok(())
    }

    /// A key for a case protected by the master passphrase.
    pub fn for_master(mk: &MasterKey) -> CaseKey {
        let mut dek = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(dek.as_mut());
        let slot = wrap_slot(SLOT_MASTER, &mk.key, mk.id, &dek, mk.params).expect("wrapping with a fresh key");
        CaseKey { dek, params: mk.params, slots: vec![slot, mk.pass_slot, mk.recovery_slot] }
    }

    fn version(&self) -> u16 {
        if self.slots.iter().any(|s| s[0] == SLOT_MASTER) {
            MASTER_CONTAINER_VERSION
        } else {
            CONTAINER_VERSION
        }
    }

    /// Replace the passphrase (the recovery key keeps working).
    pub fn change_passphrase(&mut self, new_passphrase: &str) -> Result<(), CaseFileError> {
        self.slots.retain(|s| s[0] != SLOT_PASSPHRASE);
        self.add_slot(SLOT_PASSPHRASE, new_passphrase)
    }

    /// Update the embedded master passphrase and recovery slots when this case
    /// is protected by `mk`, so standalone opening uses the new passphrase too.
    pub fn refresh_master_slots(&mut self, mk: &MasterKey) -> bool {
        let Some(master_slot) = self.slots.iter().find(|s| s[0] == SLOT_MASTER && s[1..17] == mk.id).copied() else {
            return false;
        };
        self.slots = vec![master_slot, mk.pass_slot, mk.recovery_slot];
        self.params = mk.params;
        true
    }

    pub fn has_recovery_slot(&self) -> bool {
        self.slots.iter().any(|s| s[0] == SLOT_RECOVERY)
    }
}

fn header(key: &CaseKey, nonce: &[u8; 24], ct_len: u64) -> Vec<u8> {
    let mut h = Vec::with_capacity(24 + SLOT_LEN * key.slots.len() + 32);
    h.extend_from_slice(MAGIC);
    h.extend_from_slice(&key.version().to_le_bytes());
    h.push(KDF_ARGON2ID);
    h.extend_from_slice(&key.params.m_cost_kib.to_le_bytes());
    h.extend_from_slice(&key.params.t_cost.to_le_bytes());
    h.extend_from_slice(&key.params.p_cost.to_le_bytes());
    h.push(key.slots.len() as u8);
    for s in &key.slots {
        h.extend_from_slice(s);
    }
    h.extend_from_slice(nonce);
    h.extend_from_slice(&ct_len.to_le_bytes());
    h
}

fn payload(case: &Case) -> Result<Zeroizing<Vec<u8>>, CaseFileError> {
    let json = serde_json::to_vec(case).map_err(|e| CaseFileError::Corrupt(e.to_string()))?;
    let mut out = Zeroizing::new(Vec::with_capacity(json.len() + case.blobs.total_bytes() as usize + 64));
    out.extend_from_slice(PAYLOAD_MAGIC);
    out.extend_from_slice(&(json.len() as u64).to_le_bytes());
    out.extend_from_slice(&json);
    out.extend_from_slice(&(case.blobs.len() as u32).to_le_bytes());
    for (hash, bytes) in case.blobs.iter() {
        let raw = hex::decode(hash).map_err(|e| CaseFileError::Corrupt(e.to_string()))?;
        out.extend_from_slice(&raw);
        out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

/// Encrypt a case into file bytes.
pub fn seal(case: &Case, key: &CaseKey) -> Result<Vec<u8>, CaseFileError> {
    let plain = payload(case)?;
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ct_len = (plain.len() + 16) as u64;
    let aad = header(key, &nonce, ct_len);
    let cipher = XChaCha20Poly1305::new(key.dek.as_ref().into());
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: &plain, aad: &aad })
        .map_err(|_| CaseFileError::Corrupt("encryption failed".into()))?;
    let mut out = aad;
    out.extend_from_slice(&ct);
    Ok(out)
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CaseFileError> {
        if self.buf.len() - self.pos < n {
            return Err(CaseFileError::Corrupt("unexpected end of data".into()));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u16(&mut self) -> Result<u16, CaseFileError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().expect("2 bytes")))
    }
    fn u32(&mut self) -> Result<u32, CaseFileError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4 bytes")))
    }
    fn u64(&mut self) -> Result<u64, CaseFileError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
}

struct Header {
    version: u16,
    params: KdfParams,
    slots: Vec<[u8; SLOT_LEN]>,
    nonce: [u8; 24],
    len: usize,
}

fn parse_header(bytes: &[u8]) -> Result<Header, CaseFileError> {
    if bytes.len() < 24 || &bytes[..8] != MAGIC {
        return Err(CaseFileError::NotACaseFile);
    }
    let mut r = Reader { buf: bytes, pos: 8 };
    let version = r.u16()?;
    if version != CONTAINER_VERSION && version != MASTER_CONTAINER_VERSION {
        return Err(CaseFileError::UnsupportedVersion(version));
    }
    let kdf = r.take(1)?[0];
    if kdf != KDF_ARGON2ID {
        return Err(CaseFileError::Corrupt(format!("unknown key derivation id {kdf}")));
    }
    let params = KdfParams { m_cost_kib: r.u32()?, t_cost: r.u32()?, p_cost: r.u32()? };
    params.check()?;
    let n = r.take(1)?[0] as usize;
    if n == 0 || n > MAX_SLOTS {
        return Err(CaseFileError::Corrupt("the number of key slots is out of range".into()));
    }
    let allowed: &[u8] = if version == CONTAINER_VERSION { &[SLOT_PASSPHRASE, SLOT_RECOVERY] } else { &[SLOT_MASTER, SLOT_MASTER_PASSPHRASE, SLOT_MASTER_RECOVERY] };
    let mut slots = Vec::new();
    for _ in 0..n {
        let s: [u8; SLOT_LEN] = r.take(SLOT_LEN)?.try_into().expect("slot length");
        if !allowed.contains(&s[0]) {
            return Err(CaseFileError::Corrupt("unknown key slot kind".into()));
        }
        slots.push(s);
    }
    let nonce: [u8; 24] = r.take(24)?.try_into().expect("24 bytes");
    let ct_len = r.u64()?;
    let len = r.pos;
    if ct_len != r.remaining() as u64 {
        return Err(CaseFileError::Corrupt("ciphertext length does not match the file size".into()));
    }
    Ok(Header { version, params, slots, nonce, len })
}

fn decrypt(bytes: &[u8], h: Header, dek: Zeroizing<[u8; 32]>) -> Result<(Case, CaseKey), CaseFileError> {
    let cipher = XChaCha20Poly1305::new(dek.as_ref().into());
    let plain = Zeroizing::new(
        cipher
            .decrypt(XNonce::from_slice(&h.nonce), Payload { msg: &bytes[h.len..], aad: &bytes[..h.len] })
            .map_err(|_| CaseFileError::DecryptFailed)?,
    );
    let case = parse_payload(&plain)?;
    Ok((case, CaseKey { dek, params: h.params, slots: h.slots }))
}

/// Decrypt and validate file bytes with the passphrase or the recovery key
/// (for a master-protected case: the master passphrase or master recovery key).
pub fn open(bytes: &[u8], secret: &str) -> Result<(Case, CaseKey), CaseFileError> {
    let h = parse_header(bytes)?;
    if h.version == MASTER_CONTAINER_VERSION {
        let find = |k: u8| h.slots.iter().find(|s| s[0] == k).copied();
        let (Some(m), Some(p), Some(rk)) = (find(SLOT_MASTER), find(SLOT_MASTER_PASSPHRASE), find(SLOT_MASTER_RECOVERY)) else {
            return Err(CaseFileError::Corrupt("key slots are missing".into()));
        };
        let id: [u8; 16] = m[1..17].try_into().expect("16 bytes");
        let mk = MasterKey::from_slots(id, h.params, p, rk, secret)?;
        let dek = unwrap_slot(&m, &mk.key, h.params).ok_or(CaseFileError::DecryptFailed)?;
        return decrypt(bytes, h, dek);
    }
    // A recovery key is tried on recovery slots; anything else on passphrase slots.
    let (kind, secret) = match normalise_recovery_key(secret) {
        Some(rk) => (SLOT_RECOVERY, Zeroizing::new(rk)),
        None => (SLOT_PASSPHRASE, Zeroizing::new(secret.to_string())),
    };
    let mut dek: Option<Zeroizing<[u8; 32]>> = None;
    for s in h.slots.iter().filter(|s| s[0] == kind) {
        let salt: [u8; 16] = s[1..17].try_into().expect("16 bytes");
        let kek = derive_kek(&secret, &salt, h.params)?;
        let unwrapped = XChaCha20Poly1305::new(kek.as_ref().into())
            .decrypt(XNonce::from_slice(&s[17..41]), Payload { msg: &s[41..], aad: &slot_aad(kind, h.params) });
        if let Ok(k) = unwrapped {
            if k.len() == 32 {
                let mut d = Zeroizing::new([0u8; 32]);
                d.copy_from_slice(&k);
                dek = Some(d);
                break;
            }
        }
    }
    let dek = dek.ok_or(CaseFileError::DecryptFailed)?;
    decrypt(bytes, h, dek)
}

/// Open a master-protected case with the unlocked master key (no key
/// derivation needed).
pub fn open_with_master(bytes: &[u8], mk: &MasterKey) -> Result<(Case, CaseKey), CaseFileError> {
    let h = parse_header(bytes)?;
    let slot = h.slots.iter().find(|s| s[0] == SLOT_MASTER).copied().ok_or(CaseFileError::Corrupt("this case is not protected by a master passphrase".into()))?;
    if slot[1..17] != mk.id {
        return Err(CaseFileError::Kdf("this case was protected with a different master passphrase; open it with that passphrase or its recovery key".into()));
    }
    let dek = unwrap_slot(&slot, &mk.key, h.params).ok_or(CaseFileError::DecryptFailed)?;
    decrypt(bytes, h, dek)
}

/// True for an encrypted case file, false for a plain one.
pub fn is_encrypted(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && &bytes[..8] == MAGIC
}

/// True for a case protected by a master passphrase.
pub fn uses_master_key(bytes: &[u8]) -> bool {
    is_encrypted(bytes) && bytes.len() >= 10 && u16::from_le_bytes([bytes[8], bytes[9]]) == MASTER_CONTAINER_VERSION
}

/// A plain (unencrypted) case file.
pub fn seal_plain(case: &Case) -> Result<Vec<u8>, CaseFileError> {
    let plain = payload(case)?;
    let mut out = Vec::with_capacity(plain.len() + 50);
    out.extend_from_slice(PLAIN_MAGIC);
    out.extend_from_slice(&PLAIN_VERSION.to_le_bytes());
    out.extend_from_slice(&sha256_raw(&plain));
    out.extend_from_slice(&(plain.len() as u64).to_le_bytes());
    out.extend_from_slice(&plain);
    Ok(out)
}

/// Read and validate a plain case file.
pub fn open_plain(bytes: &[u8]) -> Result<Case, CaseFileError> {
    if bytes.len() < 50 || &bytes[..8] != PLAIN_MAGIC {
        return Err(CaseFileError::NotACaseFile);
    }
    let mut r = Reader { buf: bytes, pos: 8 };
    let version = r.u16()?;
    if version != PLAIN_VERSION {
        return Err(CaseFileError::UnsupportedVersion(version));
    }
    let hash: [u8; 32] = r.take(32)?.try_into().expect("32 bytes");
    let len = r.u64()?;
    if len != r.remaining() as u64 {
        return Err(CaseFileError::Corrupt("the stated length does not match the file size".into()));
    }
    let plain = r.take(len as usize)?;
    if sha256_raw(plain) != hash {
        return Err(CaseFileError::Corrupt("the case data does not match its SHA-256 hash".into()));
    }
    parse_payload(plain)
}

fn write_atomic(bytes: &[u8], path: &Path) -> Result<(), CaseFileError> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.tmp-{}-{seq}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("case"),
        std::process::id()
    ));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    if let Err(e) = put_in_place(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// Give a new file the place of an old one, in one step. Windows can refuse
/// this while another program has one of them open, such as a virus scanner or
/// a program that syncs the folder, so it gets a second to finish.
fn put_in_place(new: &Path, old: &Path) -> std::io::Result<()> {
    let mut tries = 20;
    loop {
        match std::fs::rename(new, old) {
            // Access denied, sharing violation, lock violation.
            Err(e) if cfg!(windows) && tries > 0 && matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
                tries -= 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            result => return result,
        }
    }
}

/// Write a plain case atomically.
pub fn save_plain(case: &Case, path: &Path) -> Result<(), CaseFileError> {
    write_atomic(&seal_plain(case)?, path)
}

fn parse_payload(plain: &[u8]) -> Result<Case, CaseFileError> {
    let mut r = Reader { buf: plain, pos: 0 };
    if r.take(8)? != PAYLOAD_MAGIC {
        return Err(CaseFileError::Corrupt("payload marker missing".into()));
    }
    let json_len = r.u64()?;
    if json_len > MAX_JSON_BYTES || json_len as usize > r.remaining() {
        return Err(CaseFileError::Corrupt("case data length is out of range".into()));
    }
    let json = r.take(json_len as usize)?;
    let mut case: Case = serde_json::from_slice(json).map_err(|e| CaseFileError::Corrupt(format!("case data: {e}")))?;
    let count = r.u32()?;
    if count > MAX_BLOBS {
        return Err(CaseFileError::Corrupt("too many stored items".into()));
    }
    for _ in 0..count {
        let hash: [u8; 32] = r.take(32)?.try_into().expect("32 bytes");
        let len = r.u64()?;
        if len as usize > r.remaining() {
            return Err(CaseFileError::Corrupt("stored item length is out of range".into()));
        }
        let data = r.take(len as usize)?;
        if sha256_raw(data) != hash {
            return Err(CaseFileError::Corrupt(format!("stored item {} does not match its hash", hex::encode(hash))));
        }
        case.blobs.insert_verified(hex::encode(hash), data.to_vec());
    }
    if r.remaining() != 0 {
        return Err(CaseFileError::Corrupt("unexpected data after the last stored item".into()));
    }
    case.rebuild_index();
    case.validate().map_err(|e| CaseFileError::Invalid(e.to_string()))?;
    Ok(case)
}

/// Write the case atomically: to a temporary file next to the target, then
/// rename over it, so a crash never leaves a half-written case.
pub fn save_to_path(case: &Case, key: &CaseKey, path: &Path) -> Result<(), CaseFileError> {
    write_atomic(&seal(case, key)?, path)
}

pub fn open_path(path: &Path, passphrase: &str) -> Result<(Case, CaseKey), CaseFileError> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_FILE_BYTES {
        return Err(CaseFileError::Corrupt("the file is too large to be a case".into()));
    }
    let bytes = std::fs::read(path)?;
    open(&bytes, passphrase)
}

// ----- backup, concurrent-open lock, and external change detection -----------

/// Backup path right alongside `path` (e.g. `case.bcase` -> `case.bcase.bak`).
pub fn backup_path(path: &Path) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".bak");
    std::path::PathBuf::from(name)
}

/// Write an atomic `.bak` copy of an existing `.bcase` file on disk before
/// major cross-session operations such as Case Merge. Preserves encryption
/// verbatim because it copies the raw container bytes.
pub fn create_backup(path: &Path) -> Result<std::path::PathBuf, CaseFileError> {
    let bytes = std::fs::read(path)?;
    let bak = backup_path(path);
    write_atomic(&bytes, &bak)?;
    Ok(bak)
}

/// Encrypt the readable backups of a case that has just been protected, with
/// the key of the case: the `.bak` next to it, and ones in the same folder
/// that still carry a name the case had before. Returns each backup that was
/// readable, with the reason when it still is.
pub fn protect_backups(path: &Path, case_id: Id, key: &CaseKey) -> Vec<(std::path::PathBuf, Result<(), CaseFileError>)> {
    let own = backup_path(path);
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut found = vec![own.clone()];
    if let Ok(files) = std::fs::read_dir(dir) {
        found.extend(files.flatten().map(|f| f.path()).filter(|p| *p != own && p.to_string_lossy().ends_with(".bcase.bak") && plain_case_id(p) == Some(case_id)));
    }
    let encrypt = |bak: &Path| -> Result<bool, CaseFileError> {
        let bytes = Zeroizing::new(std::fs::read(bak)?);
        if is_encrypted(&bytes) {
            return Ok(false);
        }
        save_to_path(&open_plain(&bytes)?, key, bak)?;
        Ok(true)
    };
    found
        .into_iter()
        .filter(|bak| bak.exists())
        .filter_map(|bak| match encrypt(&bak) {
            Ok(false) => None,
            Ok(true) => Some((bak, Ok(()))),
            Err(e) => Some((bak, Err(e))),
        })
        .collect()
}

/// The id of the case in a plain case file, read without its evidence.
fn plain_case_id(path: &Path) -> Option<Id> {
    use std::io::Read;
    #[derive(serde::Deserialize)]
    struct OnlyId {
        id: Id,
    }
    let mut file = std::fs::File::open(path).ok()?;
    // Container: marker, version, SHA-256, length. Then the payload: marker,
    // length of the case data, case data.
    let mut head = [0u8; 8 + 2 + 32 + 8 + 8 + 8];
    file.read_exact(&mut head).ok()?;
    if &head[..8] != PLAIN_MAGIC || &head[50..58] != PAYLOAD_MAGIC {
        return None;
    }
    let len = u64::from_le_bytes(head[58..].try_into().ok()?);
    let mut json = Zeroizing::new(Vec::new());
    file.take(len.min(MAX_JSON_BYTES)).read_to_end(&mut json).ok()?;
    serde_json::from_slice::<OnlyId>(&json).ok().map(|c| c.id)
}

/// Lock files older than this (in seconds) are treated as stale from a prior crash.
pub const LOCK_STALE_SECS: i64 = 45;

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CaseLockInfo {
    pub pid: u32,
    pub started_at: String,
    pub updated_at: i64,
}

/// Hidden sidecar lock path next to a `.bcase` file (e.g. `.case.bcase.lock`).
pub fn lock_path(path: &Path) -> std::path::PathBuf {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("case.bcase");
    dir.join(format!(".{fname}.lock"))
}

/// Check whether another Bananalyst process currently holds a non-stale lock
/// on `path`. Returns `Some(info)` if another process appears to have it open.
pub fn check_lock(path: &Path, my_pid: u32, stale_after_secs: i64) -> Option<CaseLockInfo> {
    let bytes = std::fs::read(lock_path(path)).ok()?;
    let info: CaseLockInfo = serde_json::from_slice(&bytes).ok()?;
    if info.pid == my_pid {
        return None;
    }
    let now = chrono::Utc::now().timestamp();
    if now.saturating_sub(info.updated_at) <= stale_after_secs {
        Some(info)
    } else {
        None
    }
}

/// Create or refresh the heartbeat lock file for `path` under `my_pid`.
pub fn acquire_lock(path: &Path, my_pid: u32) -> Result<(), CaseFileError> {
    let lp = lock_path(path);
    let now_dt = chrono::Utc::now();
    let started_at = std::fs::read(&lp)
        .ok()
        .and_then(|b| serde_json::from_slice::<CaseLockInfo>(&b).ok())
        .filter(|i| i.pid == my_pid)
        .map(|i| i.started_at)
        .unwrap_or_else(|| now_dt.to_rfc3339());
    let info = CaseLockInfo {
        pid: my_pid,
        started_at,
        updated_at: now_dt.timestamp(),
    };
    let bytes = serde_json::to_vec(&info).unwrap_or_default();
    write_atomic(&bytes, &lp)
}

/// Remove the lock file for `path` if it belongs to `my_pid`.
pub fn release_lock(path: &Path, my_pid: u32) {
    let lp = lock_path(path);
    if let Ok(bytes) = std::fs::read(&lp) {
        if let Ok(info) = serde_json::from_slice::<CaseLockInfo>(&bytes) {
            if info.pid == my_pid {
                let _ = std::fs::remove_file(&lp);
            }
        }
    }
}

/// Lightweight file metadata snapshot used to detect external modifications
/// while a case is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskStamp {
    pub modified: std::time::SystemTime,
    pub len: u64,
}

pub fn disk_stamp(path: &Path) -> Option<DiskStamp> {
    let meta = std::fs::metadata(path).ok()?;
    Some(DiskStamp {
        modified: meta.modified().ok()?,
        len: meta.len(),
    })
}

#[cfg(test)]
mod safeguard_tests {
    use super::*;

    #[test]
    fn master_key_change_passphrase_keeps_cases_and_recovery_working() {
        let (mk1, recovery) = MasterKey::create("first-secret-passphrase", KdfParams::TESTING).unwrap();
        let mut case_key = CaseKey::for_master(&mk1);
        let case = Case::new("Test", "Analyst");
        let sealed_before = seal(&case, &case_key).unwrap();

        let mk2 = mk1.change_passphrase("second-secret-passphrase").unwrap();
        let block2 = mk2.block();
        // Old passphrase no longer unlocks the updated master block; new passphrase and recovery key both do.
        assert!(MasterKey::unlock(&block2, "first-secret-passphrase").is_err());
        let unlocked = MasterKey::unlock(&block2, "second-secret-passphrase").unwrap();
        assert!(MasterKey::unlock(&block2, &recovery).is_ok());
        // Previously sealed case still opens with the unlocked rotated master key.
        assert!(open_with_master(&sealed_before, &unlocked).is_ok());

        // Refreshing slots on the case key updates standalone opening too.
        assert!(case_key.refresh_master_slots(&mk2));
        let sealed_after = seal(&case, &case_key).unwrap();
        assert!(open(&sealed_after, "second-secret-passphrase").is_ok());
        assert!(open(&sealed_after, "first-secret-passphrase").is_err());
        assert!(open(&sealed_after, &recovery).is_ok());
    }

    #[test]
    fn backup_lock_and_disk_stamp_work_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("demo.bcase");
        let case = Case::new("Demo", "Analyst");
        save_plain(&case, &p).unwrap();

        let stamp1 = disk_stamp(&p).unwrap();
        let bak = create_backup(&p).unwrap();
        assert!(bak.exists());
        assert_eq!(std::fs::read(&bak).unwrap(), std::fs::read(&p).unwrap());

        acquire_lock(&p, 1111).unwrap();
        assert!(check_lock(&p, 1111, LOCK_STALE_SECS).is_none());
        let other = check_lock(&p, 2222, LOCK_STALE_SECS).expect("lock visible to other pid");
        assert_eq!(other.pid, 1111);
        assert!(check_lock(&p, 2222, -1).is_none(), "stale lock expires");
        release_lock(&p, 2222);
        assert!(check_lock(&p, 2222, LOCK_STALE_SECS).is_some(), "wrong pid cannot release");
        release_lock(&p, 1111);
        assert!(check_lock(&p, 2222, LOCK_STALE_SECS).is_none());

        assert_eq!(disk_stamp(&p).unwrap(), stamp1);
    }
}
