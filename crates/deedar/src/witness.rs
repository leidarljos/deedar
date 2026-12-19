//! C2SP `tlog-checkpoint` + `tlog-cosignature@v1` witness cosigning and
//! split-view equivocation detection.
//!
//! Standards:
//! - C2SP Signed Note (<https://c2sp.org/signed-note>)
//! - C2SP Transparency Log Checkpoint (<https://c2sp.org/tlog-checkpoint>)
//! - C2SP Witness Cosignature v1 (<https://c2sp.org/tlog-cosignature>)
//! - RFC 9162 Merkle consistency proofs (doi:10.17487/RFC9162)
//!
//! A single signed tree head cannot stop a compromised log operator from
//! serving two different consistent trees to two readers (a split-view
//! attack). Witness cosignatures over C2SP checkpoints add independent
//! quorum attestation, and comparing any two checkpoints either produces a
//! valid RFC 9162 consistency proof or yields an unforgeable equivocation
//! finding.

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use deed::{Error, Result};

use crate::log::{self, Head};
use crate::receipt::Bridge;

/// C2SP signed-note signature line prefix (U+2014 EM DASH followed by space).
const NOTE_SIG_PREFIX: &str = "\u{2014} ";

/// Key-id type byte for standard C2SP Ed25519 note signatures.
const KEY_TYPE_ED25519: u8 = 0x01;

/// Key-id type byte for C2SP `cosignature/v1` witness signatures.
const KEY_TYPE_COSIG_V1: u8 = 0x04;

/// One signature line on a C2SP signed note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteSignature {
    /// Signer or witness name as written in the note (no whitespace).
    pub name: String,
    /// First 4 bytes of `SHA-256(name || "\n" || key_type || pubkey)`.
    pub key_id: [u8; 4],
    /// Raw signature payload (64 bytes for log Ed25519, 72 bytes `ts || sig` for cosignature/v1).
    pub payload: Vec<u8>,
}

impl NoteSignature {
    /// Whether this signature carries a C2SP `cosignature/v1` 8-byte timestamp prefix.
    #[must_use]
    pub fn is_cosignature_v1(&self) -> bool {
        self.payload.len() == 72
    }

    /// Timestamp in seconds since the Unix epoch when this is a `cosignature/v1` entry.
    #[must_use]
    pub fn cosign_timestamp(&self) -> Option<u64> {
        if self.payload.len() != 72 {
            return None;
        }
        let mut ts = [0u8; 8];
        ts.copy_from_slice(&self.payload[..8]);
        Some(u64::from_be_bytes(ts))
    }

    /// Raw 64-byte Ed25519 signature bytes.
    #[must_use]
    pub fn ed25519_bytes(&self) -> Option<[u8; 64]> {
        let slice = match self.payload.len() {
            64 => &self.payload[..],
            72 => &self.payload[8..72],
            _ => return None,
        };
        let mut out = [0u8; 64];
        out.copy_from_slice(slice);
        Some(out)
    }
}

/// A C2SP `tlog-checkpoint` signed note with optional witness cosignatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Log origin line (single non-empty line, e.g. `deedar.local/store`).
    pub origin: String,
    /// Number of entries in the transparency log.
    pub size: u64,
    /// 32-byte RFC 9162 Merkle tree root hash.
    pub root_hash: [u8; 32],
    /// Optional extension lines after the 3-line checkpoint core.
    pub other_lines: Vec<String>,
    /// Attached note signatures (log origin signature + witness cosignatures).
    pub signatures: Vec<NoteSignature>,
}

impl Checkpoint {
    /// Canonical C2SP checkpoint note body (always ends with `\n`).
    #[must_use]
    pub fn body(&self) -> String {
        let mut out = format!(
            "{}\n{}\n{}\n",
            self.origin,
            self.size,
            b64_encode(&self.root_hash)
        );
        for line in &self.other_lines {
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    /// Render as a C2SP `signed-note` text document.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = self.body();
        out.push('\n');
        for sig in &self.signatures {
            let mut raw = Vec::with_capacity(4 + sig.payload.len());
            raw.extend_from_slice(&sig.key_id);
            raw.extend_from_slice(&sig.payload);
            out.push_str(&format!(
                "{NOTE_SIG_PREFIX}{} {}\n",
                sig.name,
                b64_encode(&raw)
            ));
        }
        out
    }

    /// Parse a C2SP `signed-note` checkpoint document.
    ///
    /// # Errors
    ///
    /// Fails if the note separator, 3-line checkpoint header, base64 root
    /// hash, or any signature line is malformed.
    pub fn parse(text: &str) -> Result<Self> {
        let (body, sigs_part) = text
            .split_once("\n\n")
            .ok_or_else(|| Error::Evidence("checkpoint: missing blank line separator".into()))?;
        let mut lines = body.lines();
        let origin = lines
            .next()
            .filter(|l| !l.trim().is_empty())
            .ok_or_else(|| Error::Evidence("checkpoint: missing origin line".into()))?
            .to_string();
        let size_raw = lines
            .next()
            .ok_or_else(|| Error::Evidence("checkpoint: missing tree size line".into()))?;
        let size: u64 = size_raw
            .parse()
            .map_err(|_| Error::Evidence(format!("checkpoint: invalid tree size {size_raw:?}")))?;
        let hash_raw = lines
            .next()
            .ok_or_else(|| Error::Evidence("checkpoint: missing root hash line".into()))?;
        let hash_bytes = b64_decode(hash_raw)
            .ok_or_else(|| Error::Evidence("checkpoint: invalid base64 root hash".into()))?;
        if hash_bytes.len() != 32 {
            return Err(Error::Evidence(format!(
                "checkpoint: root hash must be 32 bytes, got {}",
                hash_bytes.len()
            )));
        }
        let mut root_hash = [0u8; 32];
        root_hash.copy_from_slice(&hash_bytes);
        let other_lines: Vec<String> = lines.map(str::to_string).collect();

        let mut signatures = Vec::new();
        for line in sigs_part.lines() {
            if line.is_empty() {
                continue;
            }
            let rest = line.strip_prefix(NOTE_SIG_PREFIX).ok_or_else(|| {
                Error::Evidence(format!("checkpoint: bad signature prefix: {line:?}"))
            })?;
            let (name, b64) = rest.split_once(' ').ok_or_else(|| {
                Error::Evidence(format!("checkpoint: malformed signature line: {line:?}"))
            })?;
            if name.is_empty() || name.chars().any(char::is_whitespace) {
                return Err(Error::Evidence(format!(
                    "checkpoint: invalid signer name {name:?}"
                )));
            }
            let decoded = b64_decode(b64).ok_or_else(|| {
                Error::Evidence(format!("checkpoint: invalid base64 signature for {name}"))
            })?;
            if decoded.len() != 68 && decoded.len() != 76 {
                return Err(Error::Evidence(format!(
                    "checkpoint: unexpected signature length {} for {name}",
                    decoded.len()
                )));
            }
            let mut key_id = [0u8; 4];
            key_id.copy_from_slice(&decoded[..4]);
            signatures.push(NoteSignature {
                name: name.to_string(),
                key_id,
                payload: decoded[4..].to_vec(),
            });
        }

        Ok(Self {
            origin,
            size,
            root_hash,
            other_lines,
            signatures,
        })
    }

    /// Convert into a `log::Head` for interoperability with RFC 9162 bridges.
    ///
    /// `None` when `size` does not fit `usize` on this host. Saturating to
    /// `usize::MAX` would make two different trees look like one size.
    #[must_use]
    pub fn as_head(&self) -> Option<Head> {
        Some(Head {
            size: usize::try_from(self.size).ok()?,
            root: log::hex(&self.root_hash),
        })
    }
}

/// Compute the 4-byte C2SP key hash `SHA-256(name || "\n" || key_type || pubkey)[..4]`.
#[must_use]
pub fn c2sp_key_id(name: &str, key_type: u8, pubkey: &[u8; 32]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update(b"\n");
    h.update([key_type]);
    h.update(pubkey);
    let digest = h.finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

/// The bytes signed by a C2SP `cosignature/v1` witness.
#[must_use]
pub fn cosignature_v1_message(unix_time: u64, checkpoint_body: &str) -> Vec<u8> {
    format!("cosignature/v1\ntime {unix_time}\n{checkpoint_body}").into_bytes()
}

/// Create a C2SP checkpoint signed by the log origin key.
///
/// # Errors
///
/// Fails if `origin` or `signer_name` is empty/multiline, or `head.root` is not 32-byte hex.
pub fn sign_checkpoint(
    origin: &str,
    head: &Head,
    signer_name: &str,
    key: &SigningKey,
) -> Result<Checkpoint> {
    if origin.trim().is_empty() || origin.contains('\n') {
        return Err(Error::Evidence(
            "checkpoint: origin must be a single non-empty line".into(),
        ));
    }
    if signer_name.is_empty() || signer_name.chars().any(char::is_whitespace) {
        return Err(Error::Evidence(
            "checkpoint: signer name must be non-empty without whitespace".into(),
        ));
    }
    let root_hash = log::from_hex(&head.root)
        .ok_or_else(|| Error::Evidence(format!("checkpoint: bad hex root {:?}", head.root)))?;
    let mut cp = Checkpoint {
        origin: origin.to_string(),
        size: head.size as u64,
        root_hash,
        other_lines: Vec::new(),
        signatures: Vec::new(),
    };
    let body = cp.body();
    let sig = key.sign(body.as_bytes());
    let pubkey = key.verifying_key().to_bytes();
    cp.signatures.push(NoteSignature {
        name: signer_name.to_string(),
        key_id: c2sp_key_id(signer_name, KEY_TYPE_ED25519, &pubkey),
        payload: sig.to_bytes().to_vec(),
    });
    Ok(cp)
}

/// Append a C2SP `tlog-cosignature@v1` witness signature to an existing checkpoint.
///
/// # Errors
///
/// Fails if `witness_name` is empty or contains whitespace.
pub fn cosign_checkpoint(
    checkpoint: &Checkpoint,
    witness_name: &str,
    witness_key: &SigningKey,
    unix_time: u64,
) -> Result<Checkpoint> {
    if witness_name.is_empty() || witness_name.chars().any(char::is_whitespace) {
        return Err(Error::Evidence(
            "checkpoint: witness name must be non-empty without whitespace".into(),
        ));
    }
    let body = checkpoint.body();
    let msg = cosignature_v1_message(unix_time, &body);
    let sig = witness_key.sign(&msg);
    let pubkey = witness_key.verifying_key().to_bytes();
    let mut payload = Vec::with_capacity(72);
    payload.extend_from_slice(&unix_time.to_be_bytes());
    payload.extend_from_slice(&sig.to_bytes());
    let mut out = checkpoint.clone();
    out.signatures.push(NoteSignature {
        name: witness_name.to_string(),
        key_id: c2sp_key_id(witness_name, KEY_TYPE_COSIG_V1, &pubkey),
        payload,
    });
    Ok(out)
}

/// Result of verifying a C2SP checkpoint against trusted log keys and witness quorum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedCheckpoint {
    pub origin: String,
    pub size: u64,
    pub root_hex: String,
    pub verified_log_signers: Vec<String>,
    pub verified_witnesses: Vec<(String, u64)>,
}

/// Verify a checkpoint against trusted log keys and a k-of-n witness quorum.
///
/// Distinct witness public keys are counted at most once so duplicate witness
/// signature lines cannot inflate the quorum.
///
/// # Errors
///
/// Fails if no trusted log signature verifies, or fewer than `witness_quorum`
/// distinct trusted witnesses cosigned the checkpoint.
pub fn verify_checkpoint(
    checkpoint: &Checkpoint,
    log_keys: &[(String, [u8; 32])],
    witness_keys: &[(String, [u8; 32])],
    witness_quorum: usize,
) -> Result<VerifiedCheckpoint> {
    let body = checkpoint.body();
    let mut verified_log_keys: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut verified_log_signers: Vec<String> = Vec::new();
    let mut verified_witness_keys: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut verified_witnesses: Vec<(String, u64)> = Vec::new();

    for sig in &checkpoint.signatures {
        if let Some(ts) = sig.cosign_timestamp() {
            let Some(raw_sig) = sig.ed25519_bytes() else {
                continue;
            };
            let msg = cosignature_v1_message(ts, &body);
            for (wname, wkey) in witness_keys {
                if *wname != sig.name {
                    continue;
                }
                if c2sp_key_id(wname, KEY_TYPE_COSIG_V1, wkey) != sig.key_id {
                    continue;
                }
                if let Ok(vk) = VerifyingKey::from_bytes(wkey) {
                    if vk
                        .verify_strict(&msg, &Signature::from_bytes(&raw_sig))
                        .is_ok()
                        && verified_witness_keys.insert(*wkey)
                    {
                        verified_witnesses.push((wname.clone(), ts));
                    }
                }
            }
        } else if let Some(raw_sig) = sig.ed25519_bytes() {
            for (lname, lkey) in log_keys {
                if *lname != sig.name {
                    continue;
                }
                if c2sp_key_id(lname, KEY_TYPE_ED25519, lkey) != sig.key_id {
                    continue;
                }
                if let Ok(vk) = VerifyingKey::from_bytes(lkey) {
                    if vk
                        .verify_strict(body.as_bytes(), &Signature::from_bytes(&raw_sig))
                        .is_ok()
                        && verified_log_keys.insert(*lkey)
                    {
                        verified_log_signers.push(lname.clone());
                    }
                }
            }
        }
    }

    if verified_log_signers.is_empty() {
        return Err(Error::Evidence(
            "checkpoint: no valid signature from a trusted log key".into(),
        ));
    }
    if verified_witnesses.len() < witness_quorum {
        return Err(Error::Evidence(format!(
            "checkpoint: witness quorum not met: verified {} of {} required",
            verified_witnesses.len(),
            witness_quorum
        )));
    }

    Ok(VerifiedCheckpoint {
        origin: checkpoint.origin.clone(),
        size: checkpoint.size,
        root_hex: log::hex(&checkpoint.root_hash),
        verified_log_signers,
        verified_witnesses,
    })
}

/// Verdict from comparing two transparency log checkpoints for equivocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum EquivocationVerdict {
    /// Checkpoints agree (identical, or strictly consistent via a verified RFC 9162 bridge).
    Consistent {
        origin: String,
        from_size: u64,
        to_size: u64,
    },
    /// Checkpoints come from different log origins and cannot be compared.
    DifferentOrigin { origin_a: String, origin_b: String },
    /// Sizes differ and no consistency proof was provided to verify append-only growth.
    NeedsConsistencyProof {
        origin: String,
        from_size: u64,
        to_size: u64,
    },
    /// Cryptographic split-view / log-rewrite equivocation detected.
    Equivocation {
        origin: String,
        reason: String,
        size_a: u64,
        root_a: String,
        size_b: u64,
        root_b: String,
    },
}

/// Compare two checkpoints (optionally with an RFC 9162 consistency [`Bridge`])
/// to detect split-view or rewrite equivocation.
#[must_use]
pub fn detect_equivocation(
    a: &Checkpoint,
    b: &Checkpoint,
    bridge: Option<&Bridge>,
) -> EquivocationVerdict {
    if a.origin != b.origin {
        return EquivocationVerdict::DifferentOrigin {
            origin_a: a.origin.clone(),
            origin_b: b.origin.clone(),
        };
    }

    let root_a = log::hex(&a.root_hash);
    let root_b = log::hex(&b.root_hash);

    if a.size == b.size {
        if a.root_hash == b.root_hash {
            return EquivocationVerdict::Consistent {
                origin: a.origin.clone(),
                from_size: a.size,
                to_size: b.size,
            };
        }
        return EquivocationVerdict::Equivocation {
            origin: a.origin.clone(),
            reason: "same tree size with conflicting Merkle roots (split-view)".into(),
            size_a: a.size,
            root_a,
            size_b: b.size,
            root_b,
        };
    }

    let (smaller, larger) = if a.size < b.size { (a, b) } else { (b, a) };
    let small_root = log::hex(&smaller.root_hash);
    let large_root = log::hex(&larger.root_hash);

    let Some(bridge) = bridge else {
        return EquivocationVerdict::NeedsConsistencyProof {
            origin: a.origin.clone(),
            from_size: smaller.size,
            to_size: larger.size,
        };
    };

    let (Ok(from_usize), Ok(to_usize)) =
        (usize::try_from(smaller.size), usize::try_from(larger.size))
    else {
        return EquivocationVerdict::Equivocation {
            origin: a.origin.clone(),
            reason: "tree size does not fit this host, so consistency cannot be checked".into(),
            size_a: a.size,
            root_a,
            size_b: b.size,
            root_b,
        };
    };
    if bridge.from.size != from_usize
        || bridge.to.size != to_usize
        || bridge.from.root != small_root
        || bridge.to.root != large_root
    {
        return EquivocationVerdict::Equivocation {
            origin: a.origin.clone(),
            reason: "consistency bridge endpoints do not match the two checkpoints".into(),
            size_a: a.size,
            root_a,
            size_b: b.size,
            root_b,
        };
    }

    if log::verify_consistency(
        bridge.from.size,
        &bridge.from.root,
        bridge.to.size,
        &bridge.to.root,
        &bridge.path,
    ) {
        EquivocationVerdict::Consistent {
            origin: a.origin.clone(),
            from_size: smaller.size,
            to_size: larger.size,
        }
    } else {
        EquivocationVerdict::Equivocation {
            origin: a.origin.clone(),
            reason: "RFC 9162 consistency proof failed (log history rewritten)".into(),
            size_a: a.size,
            root_a,
            size_b: b.size,
            root_b,
        }
    }
}

/// Standard RFC 4648 base64 encoder with `=` padding (zero external deps).
pub(crate) fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Standard RFC 4648 base64 decoder.
pub(crate) fn b64_decode(input: &str) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some(u32::from(b - b'A')),
            b'a'..=b'z' => Some(u32::from(b - b'a' + 26)),
            b'0'..=b'9' => Some(u32::from(b - b'0' + 52)),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' || (b & 0x0f) != 0 {
                return None;
            }
            let n = (a << 18) | (b << 12);
            out.push(((n >> 16) & 0xff) as u8);
        } else if chunk[3] == b'=' {
            if !is_last {
                return None;
            }
            let c = val(chunk[2])?;
            if c & 0x03 != 0 {
                return None;
            }
            let n = (a << 18) | (b << 12) | (c << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            let n = (a << 18) | (b << 12) | (c << 6) | d;
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
            out.push((n & 0xff) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_sign_cosign_parse_and_quorum_verify() {
        let log_key = SigningKey::from_bytes(&[1u8; 32]);
        let w1_key = SigningKey::from_bytes(&[2u8; 32]);
        let w2_key = SigningKey::from_bytes(&[3u8; 32]);

        let leaves = vec![log::leaf_hash(b"entry-1"), log::leaf_hash(b"entry-2")];
        let head = Head::over(&leaves);
        let cp = sign_checkpoint("deedar.test/log", &head, "deedar.test", &log_key).unwrap();
        let cp = cosign_checkpoint(&cp, "witness-a", &w1_key, 1_757_000_100).unwrap();
        let cp = cosign_checkpoint(&cp, "witness-b", &w2_key, 1_757_000_105).unwrap();

        let rendered = cp.render();
        let parsed = Checkpoint::parse(&rendered).unwrap();
        assert_eq!(parsed, cp);

        let log_keys = vec![(
            "deedar.test".to_string(),
            log_key.verifying_key().to_bytes(),
        )];
        let witness_keys = vec![
            ("witness-a".to_string(), w1_key.verifying_key().to_bytes()),
            ("witness-b".to_string(), w2_key.verifying_key().to_bytes()),
        ];

        let verified = verify_checkpoint(&parsed, &log_keys, &witness_keys, 2).unwrap();
        assert_eq!(verified.verified_log_signers, vec!["deedar.test"]);
        assert_eq!(verified.verified_witnesses.len(), 2);

        // Duplicate signature from w1 must not satisfy a quorum of 2 when w2 is absent.
        let dup = cosign_checkpoint(
            &cosign_checkpoint(
                &sign_checkpoint("deedar.test/log", &head, "deedar.test", &log_key).unwrap(),
                "witness-a",
                &w1_key,
                1_757_000_100,
            )
            .unwrap(),
            "witness-a",
            &w1_key,
            1_757_000_101,
        )
        .unwrap();
        assert!(verify_checkpoint(&dup, &log_keys, &witness_keys, 2).is_err());

        // No trusted log key is not a successful verification, even when the
        // witness quorum is zero and the note carries a signature.
        let err = verify_checkpoint(&parsed, &[], &witness_keys, 0).expect_err("empty log keys");
        assert!(format!("{err}").contains("no valid signature"), "{err}");
        // Quorum 0 still accepts a verified log signature. That is the
        // command-line default when the caller did not ask for witnesses.
        assert!(verify_checkpoint(&parsed, &log_keys, &[], 0).is_ok());
    }

    #[test]
    fn base64_rejects_nonzero_unused_padding_bits() {
        assert_eq!(b64_decode("AA==").as_deref(), Some(&[0u8][..]));
        assert!(b64_decode("AB==").is_none(), "unused bits in one-byte form");
        assert_eq!(b64_decode("AAA=").as_deref(), Some(&[0u8, 0u8][..]));
        assert!(b64_decode("AAB=").is_none(), "unused bits in two-byte form");
    }

    #[test]
    fn equivocation_detects_split_view_and_accepts_valid_bridge() {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let l1 = log::leaf_hash(b"a");
        let l2 = log::leaf_hash(b"b");
        let l2_evil = log::leaf_hash(b"evil");

        let h1 = Head::over(&[l1]);
        let h2 = Head::over(&[l1, l2]);
        let h2_evil = Head::over(&[l1, l2_evil]);

        let cp1 = sign_checkpoint("origin.example/v1", &h1, "log", &key).unwrap();
        let cp2 = sign_checkpoint("origin.example/v1", &h2, "log", &key).unwrap();
        let cp2_evil = sign_checkpoint("origin.example/v1", &h2_evil, "log", &key).unwrap();

        // Same size, different root -> immediate split-view equivocation.
        match detect_equivocation(&cp2, &cp2_evil, None) {
            EquivocationVerdict::Equivocation { .. } => {}
            other => panic!("expected split-view equivocation, got {other:?}"),
        }

        // Valid consistency proof from size 1 to size 2 -> consistent.
        let bridge = Bridge {
            from: h1.clone(),
            to: h2.clone(),
            path: log::consistency_proof(&[l1, l2], 1).unwrap(),
        };
        assert_eq!(
            detect_equivocation(&cp1, &cp2, Some(&bridge)),
            EquivocationVerdict::Consistent {
                origin: "origin.example/v1".into(),
                from_size: 1,
                to_size: 2,
            }
        );

        // Tampered consistency proof -> equivocation.
        let mut bad_bridge = bridge;
        bad_bridge.path[0][0] ^= 0xff;
        match detect_equivocation(&cp1, &cp2, Some(&bad_bridge)) {
            EquivocationVerdict::Equivocation { .. } => {}
            other => panic!("expected bad bridge equivocation, got {other:?}"),
        }
    }
}
