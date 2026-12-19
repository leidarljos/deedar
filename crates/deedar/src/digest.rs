use sha2::{Digest, Sha256};

use deed::{Deed, DeedId, Error, Result};

use crate::wire;
use crate::FsStore;

/// Content address of the canonical deed bytes.
pub fn deed_digest(deed: &Deed) -> String {
    let hash = Sha256::digest(wire::deed_bytes(deed));
    format!("sha256:{}", hex_encode(&hash))
}

/// Slug accession, or `sha256:` of deed bytes or a product path on a listed deed.
///
/// A deed digest is the line the log wrote at accession, so that lookup reads
/// the log instead of every frame. A product path is not a log digest, and
/// neither is a deed the log has not caught up to, so both still walk the
/// shelf. The log also names a tombstone, which `list` skips, and that is not
/// a hit.
pub fn resolve(store: &FsStore, raw: &str) -> Result<DeedId> {
    if let Ok(id) = DeedId::parse(raw) {
        return Ok(id);
    }
    if !is_sha256_addr(raw) {
        return Err(Error::InvalidId(raw.into()));
    }
    // A logged digest is one row in the cached tree. The shelf is for a
    // product path and for a deed the log has not caught up to.
    if let Some(id) = store.logged_id_for_digest(raw)? {
        return Ok(id);
    }
    let idx = store.cached_digest_index()?;
    if let Some(ids) = idx.by_digest.get(raw) {
        for id in ids.iter().rev() {
            if let Ok(deed) = store.get(id) {
                if deed_digest(&deed) == raw {
                    return Ok(id.clone());
                }
            }
        }
        // A cached deed changed in place without updating directory metadata;
        // drop the cache and fall back to a full shelf scan.
        store.invalidate_digest_cache();
        return listed(store, raw);
    }
    if let Some(ids) = idx.by_product.get(raw) {
        let mut verified = Vec::with_capacity(ids.len());
        let mut stale = false;
        for id in ids {
            match store.get(id) {
                Ok(deed) if deed.paths.iter().any(|p| p.to_str() == Some(raw)) => {
                    verified.push(id.clone());
                }
                _ => {
                    stale = true;
                    break;
                }
            }
        }
        if !stale {
            return match verified.as_slice() {
                [id] => Ok(id.clone()),
                [] => Err(Error::NotFound(raw.into())),
                _ => Err(Error::InvalidId(format!(
                    "{raw} names {} deeds",
                    verified.len()
                ))),
            };
        }
        store.invalidate_digest_cache();
        return listed(store, raw);
    }
    Err(Error::NotFound(raw.into()))
}

/// Every listed deed, which is the walk a `sha256:` used before the log.
fn listed(store: &FsStore, raw: &str) -> Result<DeedId> {
    let mut digest_hit = None;
    let mut path_hits = Vec::new();
    for deed in store.list()? {
        if deed_digest(&deed) == raw {
            digest_hit = Some(deed.id.clone());
        }
        if deed
            .paths
            .iter()
            .any(|p| p.to_str().is_some_and(|s| s == raw))
        {
            path_hits.push(deed.id);
        }
    }
    if let Some(id) = digest_hit {
        return Ok(id);
    }
    match path_hits.as_slice() {
        [id] => Ok(id.clone()),
        [] => Err(Error::NotFound(raw.into())),
        _ => Err(Error::InvalidId(format!(
            "{raw} names {} deeds",
            path_hits.len()
        ))),
    }
}

fn is_sha256_addr(raw: &str) -> bool {
    let Some(hex) = raw.strip_prefix("sha256:") else {
        return false;
    };
    // SHA-256 is 32 octets (FIPS 180-4); the text form is two hex characters each.
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}
