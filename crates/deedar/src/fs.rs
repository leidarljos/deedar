use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use deed::{walk_trail, Body, Deed, DeedId, Draft, Error, Evidence, ProducedBy, Result};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::timestamp::{imprint_hash, post_query, timestamp_req, QueryError};
use crate::wire::{self, Request, Response};
use crate::CreateRequest;

type HmacSha256 = Hmac<Sha256>;

/// One reading of the log, held for a handover of many deeds; see
/// [`FsStore::exporter`]. Every receipt is an O(log N) lookup in a cached
/// RFC 9162 Merkle tree built once.
pub struct Exporter<'a> {
    store: &'a FsStore,
    tree: std::sync::Arc<LogTree>,
    signing_key: Option<ed25519_dalek::SigningKey>,
}

/// The log as a tree: entries, precomputed complete-power-of-two Merkle tree
/// levels (RFC 9162, doi:10.17487/RFC9162), the head, and each accession's
/// index. Any aligned subtree hash is an O(1) array lookup, so inclusion and
/// consistency proofs take O(log N) work instead of O(N).
pub struct LogTree {
    entries: Vec<crate::log::Entry>,
    /// `levels[0]` are leaf hashes; `levels[h][i]` is the interior hash of
    /// leaves `[i * 2^h .. (i + 1) * 2^h)`.
    levels: Vec<Vec<[u8; 32]>>,
    head: crate::log::Head,
    position: std::collections::HashMap<String, usize>,
}

#[inline]
fn largest_pow2_lt(n: usize) -> usize {
    debug_assert!(n > 1);
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

impl LogTree {
    pub(crate) fn from_entries(entries: Vec<crate::log::Entry>) -> Self {
        let leaves: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| crate::log::leaf_hash(&e.material()))
            .collect();
        let mut levels: Vec<Vec<[u8; 32]>> = Vec::new();
        if !leaves.is_empty() {
            levels.push(leaves);
            loop {
                let prev = levels.last().expect("non-empty levels");
                if prev.len() < 2 {
                    break;
                }
                let pairs = prev.len() / 2;
                let mut next = Vec::with_capacity(pairs);
                for i in 0..pairs {
                    next.push(crate::log::node_hash(&prev[2 * i], &prev[2 * i + 1]));
                }
                levels.push(next);
            }
        }
        let size = entries.len();
        let mut position = std::collections::HashMap::with_capacity(size);
        for (at, e) in entries.iter().enumerate() {
            position.insert(e.id.clone(), at);
        }
        let mut tree = Self {
            entries,
            levels,
            head: crate::log::Head {
                size,
                root: String::new(),
            },
            position,
        };
        let root_hash = tree.subtree_hash(0, size);
        tree.head.root = crate::log::hex(&root_hash);
        tree
    }

    /// RFC 9162 MTH over `leaves[start..start + len]` where `start` is aligned
    /// to power-of-two subtree splits (always true for `root`, `inclusion_proof`,
    /// and `consistency_proof`).
    pub(crate) fn subtree_hash(&self, start: usize, len: usize) -> [u8; 32] {
        if len == 0 {
            return crate::log::root(&[]);
        }
        if len == 1 {
            return self.levels[0][start];
        }
        if len.is_power_of_two() && (start & (len - 1)) == 0 {
            let h = len.trailing_zeros() as usize;
            return self.levels[h][start >> h];
        }
        let k = largest_pow2_lt(len);
        let left = self.subtree_hash(start, k);
        let right = self.subtree_hash(start + k, len - k);
        crate::log::node_hash(&left, &right)
    }

    /// RFC 9162 Section 2.1.3 inclusion proof in O(log N) hashes.
    pub(crate) fn inclusion_proof(&self, index: usize) -> Option<Vec<[u8; 32]>> {
        let n = self.entries.len();
        if index >= n {
            return None;
        }
        let mut path = Vec::with_capacity(usize::BITS as usize);
        self.inclusion_rec(index, 0, n, &mut path);
        Some(path)
    }

    fn inclusion_rec(&self, index: usize, start: usize, len: usize, out: &mut Vec<[u8; 32]>) {
        if len <= 1 {
            return;
        }
        let k = largest_pow2_lt(len);
        if index < k {
            self.inclusion_rec(index, start, k, out);
            out.push(self.subtree_hash(start + k, len - k));
        } else {
            self.inclusion_rec(index - k, start + k, len - k, out);
            out.push(self.subtree_hash(start, k));
        }
    }

    /// RFC 9162 Section 2.1.4 consistency proof in O(log N) hashes.
    pub(crate) fn consistency_proof(&self, old: usize) -> Option<Vec<[u8; 32]>> {
        let n = self.entries.len();
        if old == 0 || old > n {
            return None;
        }
        let mut path = Vec::with_capacity(usize::BITS as usize);
        self.consistency_rec(old, 0, n, true, &mut path);
        Some(path)
    }

    fn consistency_rec(
        &self,
        m: usize,
        start: usize,
        n: usize,
        start_from_old: bool,
        out: &mut Vec<[u8; 32]>,
    ) {
        if m == n {
            if !start_from_old {
                out.push(self.subtree_hash(start, n));
            }
            return;
        }
        let k = largest_pow2_lt(n);
        if m <= k {
            self.consistency_rec(m, start, k, start_from_old, out);
            out.push(self.subtree_hash(start + k, n - k));
        } else {
            self.consistency_rec(m - k, start + k, n - k, false, out);
            out.push(self.subtree_hash(start, k));
        }
    }

    /// Prefix head over the first `size` leaves in O(popcount(size)) hashes.
    pub(crate) fn prefix_head(&self, size: usize) -> crate::log::Head {
        crate::log::Head {
            size,
            root: crate::log::hex(&self.subtree_hash(0, size)),
        }
    }
}

impl Exporter<'_> {
    /// The head every receipt from this exporter is against.
    #[must_use]
    pub fn head(&self) -> &crate::log::Head {
        &self.tree.head
    }

    /// The receipt for one deed, from the tree already built.
    ///
    /// # Errors
    ///
    /// Fails when the log holds no entry for `id`.
    pub fn receipt(&self, id: &DeedId) -> Result<crate::receipt::Receipt> {
        let tree = &self.tree;
        let index = *tree
            .position
            .get(id.as_str())
            .ok_or_else(|| Error::NotFound(id.to_string()))?;
        let path = tree
            .inclusion_proof(index)
            .ok_or_else(|| Error::Io("log: no path for an entry that is in it".into()))?;
        let entry = &tree.entries[index];
        Ok(crate::receipt::Receipt {
            id: entry.id.clone(),
            digest: entry.digest.clone(),
            unix_time: entry.unix_time,
            index,
            size: tree.head.size,
            root: tree.head.root.clone(),
            path,
        })
    }

    /// Write one deed into a satchel: its canonical bytes, evidence, sidecar,
    /// product bytes under `bytes/`, supersede links, the receipt, and the
    /// signed head when there is one.
    ///
    /// # Errors
    ///
    /// Fails when the deed is absent, the log has no entry for it, a product
    /// path has no bytes here, or `into` cannot be written.
    pub fn export(&self, id: &DeedId, into: &Path) -> Result<Vec<PathBuf>> {
        let deed = self.store.get(id)?;
        let (out, mut written) = self.store.export_files(id, into, &deed)?;

        let receipt = self.receipt(id)?;
        let path = out.join("proof.txt");
        atomic_write_bag(&path, receipt.render().as_bytes())?;
        written.push(path);

        // The signature covers this directory's link sidecars, so it is
        // rewritten after every deed: the set it names is the set on disk.
        if let Some(key) = &self.signing_key {
            let links = crate::receipt::link_commitment(into)?;
            let signed = crate::receipt::sign_head_with_key(key, &self.tree.head, Some(&links));
            let path = crate::receipt::head_beside(into);
            atomic_write_bag(&path, signed.render().as_bytes())?;
            written.push(path);
        }
        Ok(written)
    }
}

/// What an audit found in both directions: logged and gone is tampering;
/// served and never logged is a store that wants backfilling. A deed file
/// that does not read, and that the log does not name, is unreadable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audit {
    /// Entries the log holds.
    pub logged: usize,
    /// Logged and not served as logged.
    pub missing: Vec<Missing>,
    /// Served and never logged.
    pub unlogged: Vec<String>,
    /// On the shelf, never logged, and not readable. `list` skips these so
    /// one damaged file does not hide the others; the audit names them.
    pub unreadable: Vec<Missing>,
}

impl Audit {
    /// Whether the store answers for everything, in both directions, and
    /// every deed file on the shelf reads.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.missing.is_empty() && self.unlogged.is_empty() && self.unreadable.is_empty()
    }

    /// Nothing lost and something never logged: backfilling is the answer.
    #[must_use]
    pub fn backfill_settles_it(&self) -> bool {
        self.missing.is_empty() && !self.unlogged.is_empty()
    }

    /// Whether nothing here was ever logged, which is a store older than the
    /// log rather than one that fell behind it.
    #[must_use]
    pub fn predates_the_log(&self) -> bool {
        self.logged == 0 && self.backfill_settles_it()
    }
}

/// A deed the log names that the store no longer serves as logged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    /// The accession the log recorded.
    pub id: String,
    /// What the store said when asked for it, or how it differs.
    pub why: String,
}

/// File metadata stamp used to detect external changes without reading bytes.
#[cfg(unix)]
type FileStamp = (u64, u64, i64, i64, i64, i64);

#[cfg(not(unix))]
type FileStamp = (u64, Option<std::time::SystemTime>);

#[cfg(unix)]
fn empty_stamp() -> FileStamp {
    (0, 0, 0, 0, 0, 0)
}

#[cfg(not(unix))]
fn empty_stamp() -> FileStamp {
    (0, None)
}

#[cfg(unix)]
fn metadata_stamp(m: &fs::Metadata) -> FileStamp {
    use std::os::unix::fs::MetadataExt;
    (
        m.len(),
        m.ino(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}

#[cfg(not(unix))]
fn metadata_stamp(m: &fs::Metadata) -> FileStamp {
    (m.len(), m.modified().ok())
}

fn path_stamp(path: &Path) -> FileStamp {
    fs::metadata(path)
        .map(|m| metadata_stamp(&m))
        .unwrap_or_else(|_| empty_stamp())
}

fn entry_stamp(entry: &fs::DirEntry) -> FileStamp {
    match entry.metadata() {
        Ok(m) if !m.file_type().is_symlink() => metadata_stamp(&m),
        _ => path_stamp(&entry.path()),
    }
}

/// Decoded result for one `.cap` file on the shelf.
enum CachedCap {
    Ok { deed: Box<Deed>, digest: String },
    Err(String),
}

struct CachedCapEntry {
    stamp: FileStamp,
    outcome: CachedCap,
}

/// Sorted snapshot of all live deeds and unreadable `.cap` files on the shelf.
pub(crate) struct ShelfSnapshot {
    pub(crate) served: Vec<Deed>,
    pub(crate) digests: Vec<String>,
    pub(crate) unreadable: Vec<Missing>,
    pub(crate) by_id: std::collections::HashMap<String, usize>,
}

impl ShelfSnapshot {
    fn from_entries(entries: &std::collections::HashMap<String, CachedCapEntry>) -> Self {
        let mut pairs: Vec<(Deed, String)> = Vec::with_capacity(entries.len());
        let mut unreadable: Vec<Missing> = Vec::new();
        for (id, entry) in entries {
            match &entry.outcome {
                CachedCap::Ok { deed, digest } => {
                    pairs.push(((**deed).clone(), digest.clone()));
                }
                CachedCap::Err(why) => {
                    unreadable.push(Missing {
                        id: id.clone(),
                        why: why.clone(),
                    });
                }
            }
        }
        pairs.sort_by(|a, b| a.0.id.as_str().cmp(b.0.id.as_str()));
        unreadable.sort_by(|a, b| a.id.cmp(&b.id));
        let mut served = Vec::with_capacity(pairs.len());
        let mut digests = Vec::with_capacity(pairs.len());
        let mut by_id = std::collections::HashMap::with_capacity(pairs.len());
        for (idx, (deed, digest)) in pairs.into_iter().enumerate() {
            by_id.insert(deed.id.to_string(), idx);
            served.push(deed);
            digests.push(digest);
        }
        Self {
            served,
            digests,
            unreadable,
            by_id,
        }
    }
}

#[derive(Default)]
struct ShelfCache {
    entries: std::collections::HashMap<String, CachedCapEntry>,
    snapshot: Option<std::sync::Arc<ShelfSnapshot>>,
}

/// One reading of the log, and the stamp of the file it was read from.
type TreeCache = std::sync::Mutex<Option<(u64, FileStamp, std::sync::Arc<LogTree>)>>;

/// Cached reverse index from content digests and write-once product paths to
/// live deed accessions, built once per `(epoch, deeds_dir_stamp, log_stamp)`.
pub(crate) struct DigestIndex {
    pub(crate) by_digest: std::collections::HashMap<String, Vec<DeedId>>,
    pub(crate) by_product: std::collections::HashMap<String, Vec<DeedId>>,
}

type DigestCache =
    std::sync::Mutex<Option<(u64, FileStamp, FileStamp, std::sync::Arc<DigestIndex>)>>;

/// Directory of deeds, write-once bytes, and tombstones.
pub struct FsStore {
    dir: PathBuf,
    key: [u8; 32],
    /// The keyed-hash key, when the store has one beside it.
    host_key: Option<[u8; 32]>,
    /// The Ed25519 key this host signs with, when one is configured. The
    /// private half is deliberately not beside the store.
    signing_key: Option<ed25519_dalek::SigningKey>,
    /// What the layout says this store accepts.
    policy: crate::attest::Policy,
    /// Monotonic local write epoch so same-tick mutations immediately
    /// invalidate in-process caches.
    epoch: std::sync::atomic::AtomicU64,
    /// The log as a tree, kept between reads/exports while the log file stands
    /// still.
    tree: TreeCache,
    /// Reverse digest/product index kept between `resolve` lookups while the
    /// shelf and log stand still.
    digest_cache: DigestCache,
    /// Per-file decoded deed cache and sorted shelf snapshot, incrementally
    /// refreshed against each `.cap` file's metadata stamp.
    shelf_cache: std::sync::Mutex<ShelfCache>,
}

impl FsStore {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref();
        // A store this host creates accepts this host's key. Without it the
        // first deed a fresh seat signs fails `evidence` until the person
        // edits `layout` by hand. An existing store is never widened.
        let fresh = !dir.join("layout").exists() && dir_is_empty(&dir.join("deeds"));
        fs::create_dir_all(dir.join("bytes")).map_err(|e| Error::Io(e.to_string()))?;
        fs::create_dir_all(dir.join("deeds")).map_err(|e| Error::Io(e.to_string()))?;
        let signing_key = crate::host::load_signing_key()?;
        if fresh {
            if let Some(key) = &signing_key {
                crate::migrate::write_fresh_layout(dir, &key.verifying_key().to_bytes())?;
            }
        }
        crate::migrate::ensure_layout(dir)?;
        let key = load_writer_key(&dir.join("writer.key"))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            key,
            host_key: crate::host::load(dir)?,
            signing_key,
            policy: crate::attest::Policy::read(dir)?,
            epoch: std::sync::atomic::AtomicU64::new(0),
            tree: std::sync::Mutex::new(None),
            digest_cache: std::sync::Mutex::new(None),
            shelf_cache: std::sync::Mutex::new(ShelfCache::default()),
        })
    }

    pub(crate) fn bump_epoch(&self) {
        self.epoch.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    pub(crate) fn invalidate_digest_cache(&self) {
        *self.digest_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.invalidate_shelf_cache();
    }

    pub(crate) fn invalidate_shelf_snapshot(&self) {
        self.shelf_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot = None;
    }

    fn invalidate_shelf_cache(&self) {
        let mut cache = self.shelf_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.entries.clear();
        cache.snapshot = None;
    }

    fn note_deed_created(&self, deed: &Deed) {
        let stamp = path_stamp(&self.deed_path(&deed.id));
        let digest = crate::digest::deed_digest(deed);
        let mut cache = self.shelf_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.entries.insert(
            deed.id.to_string(),
            CachedCapEntry {
                stamp,
                outcome: CachedCap::Ok {
                    deed: Box::new(deed.clone()),
                    digest,
                },
            },
        );
        cache.snapshot = None;
    }

    fn note_deed_deleted(&self, id: &DeedId) {
        let mut cache = self.shelf_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.entries.remove(id.as_str());
        cache.snapshot = None;
    }

    pub(crate) fn cached_digest_index(&self) -> Result<std::sync::Arc<DigestIndex>> {
        let epoch = self.epoch.load(std::sync::atomic::Ordering::Acquire);
        let deeds_stamp = path_stamp(&self.dir.join("deeds"));
        let log_stamp = self.log_stamp();
        {
            let held = self.digest_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((e, ds, ls, idx)) = held.as_ref() {
                if *e == epoch && *ds == deeds_stamp && *ls == log_stamp {
                    return Ok(std::sync::Arc::clone(idx));
                }
            }
        }
        let snap = self.cached_shelf()?;
        let mut by_digest: std::collections::HashMap<String, Vec<DeedId>> =
            std::collections::HashMap::with_capacity(snap.served.len());
        let mut by_product: std::collections::HashMap<String, Vec<DeedId>> =
            std::collections::HashMap::new();
        for (deed, digest) in snap.served.iter().zip(&snap.digests) {
            by_digest
                .entry(digest.clone())
                .or_default()
                .push(deed.id.clone());
            for path in &deed.paths {
                if let Some(s) = path.to_str() {
                    if s.starts_with("sha256:") {
                        let list = by_product.entry(s.to_string()).or_default();
                        if list.last() != Some(&deed.id) {
                            list.push(deed.id.clone());
                        }
                    }
                }
            }
        }
        let idx = std::sync::Arc::new(DigestIndex {
            by_digest,
            by_product,
        });
        if self.epoch.load(std::sync::atomic::Ordering::Acquire) == epoch {
            let mut held = self.digest_cache.lock().unwrap_or_else(|e| e.into_inner());
            *held = Some((epoch, deeds_stamp, log_stamp, std::sync::Arc::clone(&idx)));
        }
        Ok(idx)
    }

    #[cfg(test)]
    fn writer_key_for_test(&self) -> [u8; 32] {
        self.key
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// What this store's layout accepts.
    pub(crate) fn policy(&self) -> &crate::attest::Policy {
        &self.policy
    }

    /// The public half of the host signing key, as `ed25519:<hex>`, when the
    /// host signs at all.
    #[must_use]
    pub fn signer_public(&self) -> Option<String> {
        let public = self.signing_key.as_ref()?.verifying_key().to_bytes();
        Some(format!(
            "{}:{}",
            crate::attest::ED25519,
            crate::attest::to_hex(&public)
        ))
    }

    /// List the host signing key as a signer in this store's layout, so
    /// `evidence` accepts the deeds this host signs. Returns the key as
    /// `ed25519:<hex>` and whether the layout changed; `None` when the host
    /// has no signing key.
    ///
    /// # Errors
    ///
    /// Fails when the layout cannot be read or written, or when it demands
    /// attestation and does not list the key yet.
    pub fn accept_host_signer(&mut self) -> Result<Option<(String, bool)>> {
        let Some(signing) = self.signing_key.as_ref() else {
            return Ok(None);
        };
        let public = signing.verifying_key().to_bytes();
        // A store that demands attestation is only worth the demand if the
        // signer list is somebody's decision. Whoever can run this as the
        // store's owner could otherwise list any key they hold and sign with
        // it, so a required store gains a signer by hand or not at all.
        if self.policy.demand == crate::attest::Demand::Required
            && !self.policy.signers.contains(&public)
        {
            return Err(Error::Io(format!(
                "{} says attestation = required, so a signer is added by hand: `signer = {}:{}` if this key should count",
                self.dir.join("layout").display(),
                crate::attest::ED25519,
                crate::attest::to_hex(&public)
            )));
        }
        let changed = crate::migrate::add_signer(&self.dir, &public)?;
        self.policy = crate::attest::Policy::read(&self.dir)?;
        Ok(Some((
            format!(
                "{}:{}",
                crate::attest::ED25519,
                crate::attest::to_hex(&public)
            ),
            changed,
        )))
    }

    /// The public half of the host signing key, as `ed25519:<hex>`, when the
    /// host signs and this store's layout does not list that key. Every deed
    /// created then carries a signature `evidence` refuses.
    #[must_use]
    pub fn unaccepted_signer(&self) -> Option<String> {
        let signing = self.signing_key.as_ref()?;
        let public = signing.verifying_key().to_bytes();
        (!self.policy.signers.contains(&public)).then(|| {
            format!(
                "{}:{}",
                crate::attest::ED25519,
                crate::attest::to_hex(&public)
            )
        })
    }

    pub fn handle(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        let req = wire::decode_request(bytes)?;
        let resp = match req {
            Request::Create(c) => match self.create(*c) {
                Ok((deed, evidence)) => Response::Created { deed, evidence },
                Err(e) => Response::Err(e.to_string()),
            },
            Request::Get(id) => match self.get(&id) {
                Ok(d) => Response::Deed(d),
                Err(e) => Response::Err(e.to_string()),
            },
            Request::List => match self.list() {
                Ok(ds) => Response::Deeds(ds),
                Err(e) => Response::Err(e.to_string()),
            },
            Request::Trail(id) => match self.trail(&id) {
                Ok(ds) => Response::Deeds(ds),
                Err(e) => Response::Err(e.to_string()),
            },
            Request::Delete(id) => match self.delete(&id) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Err(e.to_string()),
            },
            Request::Evidence(id) => match self.evidence(&id) {
                Ok(ev) => Response::Evidence(ev),
                Err(e) => Response::Err(e.to_string()),
            },
            Request::Leave { id, dest } => match self.leave(&id, &dest) {
                Ok(_) => Response::Ok,
                Err(e) => Response::Err(e.to_string()),
            },
            Request::Timestamp(id) => match self.timestamp(&id) {
                Ok(_) => Response::Ok,
                Err(e) => Response::Err(e.to_string()),
            },
            Request::Current(id) => match self.current(&id) {
                Ok(d) => Response::Deed(d),
                Err(e) => Response::Err(e.to_string()),
            },
        };
        wire::encode_response(&resp)
    }

    /// Freeze one deed. Asked again for a deed the store already serves,
    /// field for field, it answers with that deed and its evidence and
    /// writes nothing, so a rerun of the same command succeeds. A deed of
    /// the same id with any other field is refused as frozen.
    pub fn create(&mut self, req: CreateRequest) -> Result<(Deed, Evidence)> {
        if let Some(id) = &req.id {
            if self.tomb_path(id).exists() {
                return Err(Error::Frozen(id.to_string()));
            }
        }
        if let Some(prior) = &req.supersedes {
            if req.id.as_ref() == Some(prior) {
                return Err(Error::InvalidBody("supersedes self".into()));
            }
            if !self.deed_path(prior).exists() {
                return Err(Error::NotFound(prior.to_string()));
            }
            if self.successor_path(prior).exists() {
                return Err(Error::Frozen(prior.to_string()));
            }
        }
        let mut body = req.body;
        self.ingest_body(&mut body)?;
        let draft = Draft {
            id: req.id,
            name: req.name,
            sources: req.sources,
            produced_by: ProducedBy {
                agent_id: req.agent_id,
                activity_id: req.activity_id,
            },
            grants: req.grants,
            body,
        };
        let deed = Deed::from_draft(draft)?;
        if self.deed_path(&deed.id).exists() && req.supersedes.is_none() {
            if let Ok(prior) = self.get(&deed.id) {
                if prior == deed {
                    let evidence = self.load_evidence(&deed.id)?;
                    return Ok((prior, evidence));
                }
            }
        }
        if self.deed_path(&deed.id).exists() || self.tomb_path(&deed.id).exists() {
            return Err(Error::Frozen(deed.id.to_string()));
        }
        let evidence = self.issue_evidence(&deed)?;
        let frame = wire::encode_response(&Response::Deed(deed.clone()))?;
        atomic_write(&self.deed_path(&deed.id), &frame)?;
        self.note_deed_created(&deed);
        self.bump_epoch();
        let eframe = wire::encode_response(&Response::Created {
            deed: deed.clone(),
            evidence: evidence.clone(),
        })?;
        atomic_write(&self.evidence_path(&deed.id), &eframe)?;
        // A signature when the host has a signing key, and the keyed hash
        // otherwise, because a store that has always written one keeps working.
        // Both cover the same canonical bytes.
        if let Some(signing) = &self.signing_key {
            let signed =
                crate::host::sign_ed25519(signing, &wire::deed_bytes(&deed), evidence.unix_time);
            atomic_write(&crate::host::sidecar(&self.dir, &deed.id), &signed)?;
        } else if let Some(host_key) = &self.host_key {
            let mac = crate::host::sign(host_key, &wire::deed_bytes(&deed), evidence.unix_time)?;
            atomic_write(&crate::host::sidecar(&self.dir, &deed.id), &mac)?;
        }
        if let Some(prior) = req.supersedes {
            self.record_supersedes(&deed.id, &prior)?;
        }
        // The log goes last, so an entry never names a deed the store failed
        // to write. The other order would let a crash leave a head covering
        // something no reader can fetch.
        self.append_log(&deed, evidence.unix_time)?;
        Ok((deed, evidence))
    }

    /// Add one deed to the append-only log.
    pub(crate) fn append_log(&self, deed: &Deed, unix_time: u64) -> Result<()> {
        let entry = crate::log::Entry {
            id: deed.id.to_string(),
            digest: crate::digest::deed_digest(deed),
            unix_time,
        };
        let path = self.log_path();
        let created = !path.exists();
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| Error::Io(e.to_string()))?;
        // Two processes minting at once append whole lines, not interleaved
        // bytes: the log is held for the one write.
        lock_exclusive(&file)?;
        std::io::Write::write_all(&mut file, entry.line().as_bytes())
            .and_then(|()| file.sync_data())
            .map_err(|e| Error::Io(e.to_string()))?;
        if created {
            sync_parent_dir(&path);
        }
        self.bump_epoch();
        Ok(())
    }

    /// Log every deed the store serves that the log does not name, in
    /// accession order. The entry time is the evidence's when there is one,
    /// else now.
    ///
    /// # Errors
    ///
    /// Fails when the store or the log cannot be read, or the log cannot be
    /// appended to.
    pub fn log_backfill(&self) -> Result<Vec<String>> {
        let audit = self.log_audit()?;
        let mut added = Vec::new();
        for id in audit.unlogged {
            let Ok(parsed) = DeedId::parse(&id) else {
                continue;
            };
            let deed = self.get(&parsed)?;
            let when = self.evidence(&parsed).map(|e| e.unix_time).unwrap_or(0);
            let stamped = if when == 0 { Self::now_unix() } else { when };
            self.append_log(&deed, stamped)?;
            added.push(id);
        }
        Ok(added)
    }

    /// Seconds since the epoch, for a deed whose evidence carries no time.
    fn now_unix() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Every entry the log holds, in the order they were appended.
    ///
    /// # Errors
    ///
    /// Fails when a line is not an entry; nothing is skipped.
    pub fn log_entries(&self) -> Result<Vec<crate::log::Entry>> {
        let path = self.log_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let text = fs::read_to_string(&path).map_err(|e| Error::Io(e.to_string()))?;
        text.lines()
            .filter(|line| !line.trim().is_empty())
            .map(crate::log::Entry::parse)
            .collect()
    }

    /// The head over everything logged so far.
    ///
    /// # Errors
    ///
    /// Fails when the log cannot be read.
    pub fn log_head(&self) -> Result<crate::log::Head> {
        Ok(self.cached_tree()?.head.clone())
    }

    /// The proof that `id` is in the tree the current head names, and where.
    ///
    /// For a reader who holds the log; what travels is [`Self::receipt`].
    ///
    /// # Errors
    ///
    /// Fails when the log cannot be read or holds no entry for `id`.
    pub fn log_proof(&self, id: &DeedId) -> Result<(usize, Vec<[u8; 32]>)> {
        let receipt = self.receipt(id)?;
        Ok((receipt.index, receipt.path))
    }

    /// The record a receiver checks a handed-over deed against: the path plus
    /// everything the leaf hashes over.
    ///
    /// # Errors
    ///
    /// Fails when the deed is absent or the log holds no entry for it.
    pub fn receipt(&self, id: &DeedId) -> Result<crate::receipt::Receipt> {
        let tree = self.cached_tree()?;
        let index = *tree
            .position
            .get(id.as_str())
            .ok_or_else(|| Error::NotFound(id.to_string()))?;
        let path = tree
            .inclusion_proof(index)
            .ok_or_else(|| Error::Io("log: no path for an entry that is in it".into()))?;
        let entry = &tree.entries[index];
        Ok(crate::receipt::Receipt {
            id: entry.id.clone(),
            digest: entry.digest.clone(),
            unix_time: entry.unix_time,
            index,
            size: tree.head.size,
            root: tree.head.root.clone(),
            path,
        })
    }

    /// This log's head, signed when a key is configured; `Ok(None)` when not.
    ///
    /// # Errors
    ///
    /// Fails when the log cannot be read, or a configured key cannot be used.
    pub fn signed_head(&self) -> Result<Option<crate::receipt::SignedHead>> {
        let head = self.log_head()?;
        match crate::host::load_signing_key()? {
            Some(key) => Ok(Some(crate::receipt::sign_head_with_key(&key, &head, None))),
            None => Ok(None),
        }
    }

    /// The consistency proof from a head somebody holds to this log's own.
    ///
    /// # Errors
    ///
    /// Fails when the earlier size is zero, or larger than this log, or names
    /// a root this log never had at that size.
    pub fn bridge(&self, from: usize) -> Result<crate::receipt::Bridge> {
        let tree = self.cached_tree()?;
        let path = tree.consistency_proof(from).ok_or_else(|| {
            Error::Evidence(format!(
                "a log of {} entries cannot bridge from {from}",
                tree.entries.len()
            ))
        })?;
        Ok(crate::receipt::Bridge {
            from: tree.prefix_head(from),
            to: tree.head.clone(),
            path,
        })
    }

    /// The log against the shelves: deeds logged and gone or changed, deeds
    /// served and never logged, and deed files that do not read.
    ///
    /// # Errors
    ///
    /// Fails when the log or the deeds directory cannot be read. One deed
    /// file that does not decode is a finding, not an error from here.
    pub fn log_audit(&self) -> Result<Audit> {
        let entries = self.log_entries()?;
        let mut out = Vec::new();
        let mut logged: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for entry in &entries {
            logged.insert(entry.id.clone());
        }
        // The other direction; walking the log alone calls an empty log clean.
        // A file that does not read is not served, so it is not unlogged.
        // One the log names is missing, from `get` below. One it does not
        // name stays visible here: `list` skips it.
        let snap = self.cached_shelf()?;
        let mut unlogged: Vec<String> = Vec::new();
        for deed in &snap.served {
            let id = deed.id.to_string();
            if !logged.contains(&id) {
                unlogged.push(id);
            }
        }
        unlogged.sort();
        let mut unreadable = Vec::new();
        for row in &snap.unreadable {
            if !logged.contains(&row.id) {
                unreadable.push(row.clone());
            }
        }
        for entry in entries {
            let Ok(id) = DeedId::parse(&entry.id) else {
                out.push(Missing {
                    id: entry.id.clone(),
                    why: "the log holds an accession the store cannot parse".into(),
                });
                continue;
            };
            if let Some(&idx) = snap.by_id.get(id.as_str()) {
                let now = &snap.digests[idx];
                if *now != entry.digest {
                    out.push(Missing {
                        id: entry.id.clone(),
                        why: format!("logged as {}, serves as {now}", entry.digest),
                    });
                }
                continue;
            }
            match self.get(&id) {
                Err(e) => out.push(Missing {
                    id: entry.id.clone(),
                    why: e.to_string(),
                }),
                Ok(deed) => {
                    let now = crate::digest::deed_digest(&deed);
                    if now != entry.digest {
                        out.push(Missing {
                            id: entry.id.clone(),
                            why: format!("logged as {}, serves as {now}", entry.digest),
                        });
                    }
                }
            }
        }
        Ok(Audit {
            logged: logged.len(),
            missing: out,
            unlogged,
            unreadable,
        })
    }

    /// Write one deed into a satchel: canonical bytes, evidence, and the
    /// inclusion proof against a head the receiver can record.
    ///
    /// # Errors
    ///
    /// Fails when the deed is absent, the log has no entry for it, or `into`
    /// cannot be written.
    pub fn export_into(&self, id: &DeedId, into: &Path) -> Result<Vec<PathBuf>> {
        self.exporter()?.export(id, into)
    }

    /// Return the cached Merkle tree when the log file has not changed, else
    /// parse and build it once.
    fn cached_tree(&self) -> Result<std::sync::Arc<LogTree>> {
        let epoch = self.epoch.load(std::sync::atomic::Ordering::Acquire);
        let stamp = self.log_stamp();
        {
            let held = self.tree.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((e, seen, tree)) = held.as_ref() {
                if *e == epoch && *seen == stamp {
                    return Ok(std::sync::Arc::clone(tree));
                }
            }
        }
        let tree = std::sync::Arc::new(LogTree::from_entries(self.log_entries()?));
        if self.epoch.load(std::sync::atomic::Ordering::Acquire) == epoch {
            let mut held = self.tree.lock().unwrap_or_else(|e| e.into_inner());
            *held = Some((epoch, stamp, std::sync::Arc::clone(&tree)));
        }
        Ok(tree)
    }

    /// The log file's metadata stamp: what says whether a tree built over it
    /// is still current.
    fn log_stamp(&self) -> FileStamp {
        path_stamp(&self.log_path())
    }

    /// The log read and hashed once, for a handover of many deeds; every
    /// receipt is then an O(log N) lookup.
    ///
    /// # Errors
    ///
    /// Fails when the log cannot be read.
    pub fn exporter(&self) -> Result<Exporter<'_>> {
        let tree = self.cached_tree()?;
        let signing_key = crate::host::load_signing_key()?;
        Ok(Exporter {
            store: self,
            tree,
            signing_key,
        })
    }

    fn export_files(
        &self,
        id: &DeedId,
        into: &Path,
        deed: &Deed,
    ) -> Result<(PathBuf, Vec<PathBuf>)> {
        let out = into.join(id.as_str());
        fs::create_dir_all(&out).map_err(|e| Error::Io(e.to_string()))?;

        let mut written = Vec::new();
        let bytes = crate::wire::deed_bytes(deed);
        let path = out.join("deed.bin");
        atomic_write_bag(&path, &bytes)?;
        written.push(path);

        if let Ok(raw) = fs::read(self.evidence_path(id)) {
            let path = out.join("evidence.bin");
            atomic_write_bag(&path, &raw)?;
            written.push(path);
        }
        // The host sidecar travels when there is one: it is the signature a
        // receiver checks the bytes against.
        if let Ok(raw) = fs::read(crate::host::sidecar(&self.dir, id)) {
            let path = out.join("host");
            atomic_write_bag(&path, &raw)?;
            written.push(path);
        }
        for path in &deed.paths {
            let hex = write_once_hex(path).ok_or_else(|| {
                Error::Evidence(format!("{id}: path {} is not write-once", path.display()))
            })?;
            let dir = out.join("bytes");
            fs::create_dir_all(&dir).map_err(|e| Error::Io(e.to_string()))?;
            let path = dir.join(hex);
            let tmp = path.with_extension("tmp");
            let digest = copy_hashed(&self.dir.join("bytes").join(hex), &tmp, |_| {
                Error::Evidence(format!(
                    "{id}: path sha256:{hex} has no bytes in this store to hand over"
                ))
            })?;
            if digest != hex {
                let _ = fs::remove_file(&tmp);
                return Err(Error::Evidence(format!("path sha256:{hex} does not match")));
            }
            fs::rename(&tmp, &path).map_err(|e| Error::Io(e.to_string()))?;
            written.push(path);
        }
        if let Some(link) = read_supersedes(&self.supersedes_path(id))? {
            let digest = match &link.digest {
                Some(bound) => {
                    if self.deed_path(&link.id).exists() {
                        let held = self.deed_digest_in_store(&link.id)?;
                        if held != *bound {
                            return Err(Error::Evidence(format!(
                                "{id}: supersedes {} as {bound}, and this store holds it as {held}",
                                link.id
                            )));
                        }
                    }
                    bound.clone()
                }
                None => self.deed_digest_in_store(&link.id)?,
            };
            let path = out.join("supersedes");
            atomic_write_bag(&path, format!("{}\n{digest}\n", link.id).as_bytes())?;
            written.push(path);
        }
        // Only a successor `current` would step to: one tombstoned here
        // cannot be exported, and a receiver would refuse a bag that names it.
        if let Some(next) = self.next_tip(id)? {
            let digest = self.deed_digest_in_store(&next)?;
            let path = out.join("successor");
            atomic_write_bag(&path, format!("{next}\n{digest}\n").as_bytes())?;
            written.push(path);
        }
        if !deed.sources.is_empty() {
            let trail = walk_trail(deed, |next| self.get(next))?;
            let mut source_digests = BTreeMap::new();
            for source in trail.into_iter().skip(1) {
                source_digests.insert(source.id.to_string(), crate::digest::deed_digest(&source));
            }
            if !source_digests.is_empty() {
                let mut sidecar = String::new();
                for (source, digest) in source_digests {
                    sidecar.push_str(&source);
                    sidecar.push('\t');
                    sidecar.push_str(&digest);
                    sidecar.push('\n');
                }
                let path = out.join("sources");
                atomic_write_bag(&path, sidecar.as_bytes())?;
                written.push(path);
            }
        }
        Ok((out, written))
    }

    fn log_path(&self) -> PathBuf {
        self.dir.join("log")
    }

    pub fn get(&self, id: &DeedId) -> Result<Deed> {
        if self.tomb_path(id).exists() {
            return Err(Error::Tombstoned(id.to_string()));
        }
        let bytes = fs::read(self.deed_path(id)).map_err(|_| Error::NotFound(id.to_string()))?;
        match wire::decode_response(&bytes)? {
            Response::Deed(d) => {
                if d.id != *id {
                    return Err(Error::Decode(format!("accession {id} holds {}", d.id)));
                }
                Ok(d)
            }
            _ => Err(Error::Decode("expected deed frame".into())),
        }
    }

    pub fn list(&self) -> Result<Vec<Deed>> {
        let (served, _) = self.read_deeds()?;
        Ok(served)
    }

    /// Deeds [`Self::list`] would return that match `filter`, in accession order.
    ///
    /// # Errors
    ///
    /// Fails when the shelf cannot be read, as [`Self::list`] does.
    pub fn find(&self, filter: &crate::Filter) -> Result<Vec<Deed>> {
        let snap = self.cached_shelf()?;
        let needle = filter.needle_lower();
        let needle_ref = needle.as_deref();
        Ok(snap
            .served
            .iter()
            .filter(|deed| filter.matches_lower(deed, needle_ref))
            .cloned()
            .collect())
    }

    /// Deeds the shelf can read, and accessions whose `.cap` cannot.
    ///
    /// `list` returns only the deeds. One damaged file used to fail this
    /// walk, and every caller of `list` with it: `log audit`, a `sha256:`
    /// lookup, and the unknown-accession hint. The file is left as it is.
    /// A logged accession is `missing` on audit; one the log never named is
    /// `unreadable`. A name that is not an accession was never served, and
    /// this walk still skips it.
    fn read_deeds(&self) -> Result<(Vec<Deed>, Vec<Missing>)> {
        let snap = self.cached_shelf()?;
        Ok((snap.served.clone(), snap.unreadable.clone()))
    }

    pub(crate) fn cached_shelf(&self) -> Result<std::sync::Arc<ShelfSnapshot>> {
        for _ in 0..3 {
            if let Some(snap) = self.try_cached_shelf()? {
                return Ok(snap);
            }
        }
        self.read_shelf_uncached()
    }

    fn try_cached_shelf(&self) -> Result<Option<std::sync::Arc<ShelfSnapshot>>> {
        let epoch = self.epoch.load(std::sync::atomic::Ordering::Acquire);
        let caps = self.scan_deeds_dir()?;
        let misses = {
            let mut cache = self.shelf_cache.lock().unwrap_or_else(|e| e.into_inner());
            let misses = find_shelf_misses(&cache, &caps);
            if misses.is_empty() {
                let unchanged = caps.len() == cache.entries.len();
                if unchanged {
                    if let Some(snap) = &cache.snapshot {
                        return Ok(Some(std::sync::Arc::clone(snap)));
                    }
                }
                if self.epoch.load(std::sync::atomic::Ordering::Acquire) != epoch {
                    return Ok(None);
                }
                return Ok(Some(rebuild_shelf_snapshot(
                    &mut cache,
                    &caps,
                    Vec::new(),
                    !unchanged,
                )));
            }
            misses
        };

        let mut decoded = Vec::with_capacity(misses.len());
        for (id, stamp) in misses {
            let path = self.deed_path(&id);
            let outcome = decode_cap_file(&path, &id);
            decoded.push((id.to_string(), CachedCapEntry { stamp, outcome }));
        }

        let mut cache = self.shelf_cache.lock().unwrap_or_else(|e| e.into_inner());
        if self.epoch.load(std::sync::atomic::Ordering::Acquire) != epoch {
            return Ok(None);
        }
        Ok(Some(rebuild_shelf_snapshot(
            &mut cache, &caps, decoded, true,
        )))
    }

    fn read_shelf_uncached(&self) -> Result<std::sync::Arc<ShelfSnapshot>> {
        let caps = self.scan_deeds_dir()?;
        let mut entries = std::collections::HashMap::with_capacity(caps.len());
        for (id, stamp) in caps {
            let path = self.deed_path(&id);
            let outcome = decode_cap_file(&path, &id);
            entries.insert(id.to_string(), CachedCapEntry { stamp, outcome });
        }
        Ok(std::sync::Arc::new(ShelfSnapshot::from_entries(&entries)))
    }

    fn scan_deeds_dir(&self) -> Result<Vec<(DeedId, FileStamp)>> {
        let mut tombs = std::collections::HashSet::new();
        let mut caps: Vec<(DeedId, FileStamp)> = Vec::new();
        let entries = fs::read_dir(self.dir.join("deeds")).map_err(|e| Error::Io(e.to_string()))?;
        for entry in entries {
            let entry = entry.map_err(|e| Error::Io(e.to_string()))?;
            let fname = entry.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            if let Some(stem) = name.strip_suffix(".tomb") {
                if !stem.is_empty() {
                    tombs.insert(stem.to_string());
                }
            } else if let Some(stem) = name.strip_suffix(".cap") {
                if let Ok(id) = DeedId::parse(stem) {
                    let stamp = entry_stamp(&entry);
                    caps.push((id, stamp));
                }
            }
        }
        if !tombs.is_empty() {
            caps.retain(|(id, _)| !tombs.contains(id.as_str()));
        }
        Ok(caps)
    }

    pub fn delete(&mut self, id: &DeedId) -> Result<()> {
        if self.tomb_path(id).exists() {
            return Err(Error::Tombstoned(id.to_string()));
        }
        if !self.deed_path(id).exists() {
            return Err(Error::NotFound(id.to_string()));
        }
        atomic_write(&self.tomb_path(id), b"tomb")?;
        self.note_deed_deleted(id);
        self.bump_epoch();
        Ok(())
    }

    pub fn trail(&self, id: &DeedId) -> Result<Vec<Deed>> {
        let start = self.get(id)?;
        walk_trail(&start, |next| self.get(next))
    }

    pub fn timestamp(&mut self, id: &DeedId) -> Result<PathBuf> {
        self.get(id)?;
        let bytes =
            fs::read(self.evidence_path(id)).map_err(|_| Error::Evidence("missing".into()))?;
        let req = timestamp_req(&imprint_hash(&bytes));
        match std::env::var("DEEDAR_TSA") {
            Ok(url) if !url.is_empty() => match post_query(&url, &req) {
                Ok(body) => {
                    let dest = self.tsr_path(id);
                    atomic_write(&dest, &body)?;
                    Ok(dest)
                }
                // The handshake never finished, or the authority accepted and
                // then sent nothing. Keep the query the same way the no-TSA
                // path does, and leave the deed alone.
                Err(QueryError::TimedOut { timeout }) => {
                    let dest = self.tsq_path(id);
                    atomic_write(&dest, &req)?;
                    Err(Error::Io(format!(
                        "DEEDAR_TSA {url} timed out after {}s; query saved at {} to send later",
                        timeout.as_secs(),
                        dest.display()
                    )))
                }
                Err(QueryError::Other(msg)) => Err(Error::Io(msg)),
            },
            _ => {
                let dest = self.tsq_path(id);
                atomic_write(&dest, &req)?;
                Ok(dest)
            }
        }
    }

    pub fn evidence(&self, id: &DeedId) -> Result<Evidence> {
        let trail = self.trail(id)?;
        let mut tip = None;
        for deed in &trail {
            let ev = self.evidence_local(deed)?;
            if deed.id == *id {
                tip = Some(ev);
            }
        }
        tip.ok_or_else(|| Error::Evidence("trail missing tip".into()))
    }

    pub(crate) fn evidence_local(&self, deed: &Deed) -> Result<Evidence> {
        let empty = std::collections::HashMap::new();
        self.evidence_local_with_blobs(deed, &empty)
    }

    pub(crate) fn evidence_local_with_blobs(
        &self,
        deed: &Deed,
        blobs: &std::collections::HashMap<&str, Result<()>>,
    ) -> Result<Evidence> {
        let ev = self.load_evidence(&deed.id)?;
        self.check_paths_with_blobs(deed, blobs)?;
        let deed_bytes = wire::deed_bytes(deed);
        self.check_signature_bytes(&deed_bytes, &ev)?;
        self.check_host_bytes(&deed_bytes, &deed.id, &ev)?;
        if ev.deed_id != deed.id || ev.produced_by != deed.produced_by || ev.grants != deed.grants {
            return Err(Error::Evidence("record does not match deed".into()));
        }
        Ok(ev)
    }

    pub fn leave(&mut self, id: &DeedId, dest: &Path) -> Result<PathBuf> {
        crate::leave::leave(self, id, dest)
    }

    fn load_evidence(&self, id: &DeedId) -> Result<Evidence> {
        let bytes =
            fs::read(self.evidence_path(id)).map_err(|_| Error::Evidence("missing".into()))?;
        match wire::decode_response(&bytes)? {
            Response::Created { evidence, .. } => Ok(evidence),
            _ => Err(Error::Decode("expected evidence frame".into())),
        }
    }

    pub(crate) fn deed_digest_in_store(&self, id: &DeedId) -> Result<String> {
        let bytes = fs::read(self.deed_path(id)).map_err(|_| Error::NotFound(id.to_string()))?;
        match wire::decode_response(&bytes)? {
            Response::Deed(d) => {
                if d.id != *id {
                    return Err(Error::Decode(format!("accession {id} holds {}", d.id)));
                }
                Ok(crate::digest::deed_digest(&d))
            }
            _ => Err(Error::Decode("expected deed frame".into())),
        }
    }

    pub(crate) fn verify_blob(&self, hex: &str) -> Result<()> {
        let dest = self.dir.join("bytes").join(hex);
        let digest = sha256_file(&dest, |_| Error::Evidence(format!("path {hex} missing")))?;
        if digest != hex {
            return Err(Error::Evidence(format!("path sha256:{hex} does not match")));
        }
        Ok(())
    }

    fn check_paths_with_blobs(
        &self,
        deed: &Deed,
        blobs: &std::collections::HashMap<&str, Result<()>>,
    ) -> Result<()> {
        for path in &deed.paths {
            let Some(hex) = write_once_hex(path) else {
                return Err(Error::Evidence(format!(
                    "path {} is not write-once",
                    path.display()
                )));
            };
            match blobs.get(hex) {
                Some(Ok(())) => {}
                Some(Err(err)) => return Err(err.clone()),
                None => self.verify_blob(hex)?,
            }
        }
        Ok(())
    }

    fn check_signature_bytes(&self, deed_bytes: &[u8], ev: &Evidence) -> Result<()> {
        let mut mac =
            HmacSha256::new_from_slice(&self.key).map_err(|e| Error::Io(e.to_string()))?;
        mac.update(deed_bytes);
        mac.update(&ev.unix_time.to_le_bytes());
        mac.verify_slice(&ev.signature)
            .map_err(|_| Error::Evidence("keyed hash".into()))
    }

    /// Check the attestation the store demands. A keyed hash never satisfies
    /// it: a verifier that can mint cannot attest.
    fn check_host_bytes(&self, deed_bytes: &[u8], id: &DeedId, ev: &Evidence) -> Result<()> {
        let path = crate::host::sidecar(&self.dir, id);
        let sidecar = if path.exists() {
            Some(fs::read(&path).map_err(|e| Error::Io(e.to_string()))?)
        } else {
            None
        };
        self.check_host_sidecar_bytes(deed_bytes, ev, sidecar.as_deref())
    }

    /// Check host attestation over sidecar bytes in hand rather than on disk.
    pub(crate) fn check_host_sidecar(
        &self,
        deed: &Deed,
        ev: &Evidence,
        sidecar: Option<&[u8]>,
    ) -> Result<()> {
        self.check_host_sidecar_bytes(&wire::deed_bytes(deed), ev, sidecar)
    }

    fn check_host_sidecar_bytes(
        &self,
        deed_bytes: &[u8],
        ev: &Evidence,
        sidecar: Option<&[u8]>,
    ) -> Result<()> {
        let Some(bytes) = sidecar else {
            return if self.policy.permits_unattested() && self.host_key.is_none() {
                Ok(())
            } else {
                Err(Error::Evidence("host sidecar".into()))
            };
        };
        match crate::host::read_sidecar(bytes) {
            Some(crate::host::Sidecar::Signature(signature)) => crate::host::verify_ed25519(
                &self.policy.signers,
                deed_bytes,
                ev.unix_time,
                &signature,
            )
            .map_err(|e| match e {
                Error::Evidence(what) if what == "host signature" => Error::Evidence(format!(
                    "host signature: no signer {}/layout lists made it ({} listed)",
                    self.dir.display(),
                    self.policy.signers.len()
                )),
                other => other,
            }),
            Some(crate::host::Sidecar::KeyedHash(mac)) => {
                if !self.policy.permits_unattested() {
                    return Err(Error::Evidence("host attestation required".into()));
                }
                match &self.host_key {
                    Some(key) => crate::host::verify(key, deed_bytes, ev.unix_time, &mac),
                    None => Ok(()),
                }
            }
            None => Err(Error::Evidence("host sidecar unreadable".into())),
        }
    }

    fn ingest_body(&self, body: &mut Body) -> Result<()> {
        let originals = body.paths();
        for path in originals {
            if path.as_os_str().is_empty() {
                continue;
            }
            if path.to_str().is_some_and(|s| s.starts_with("sha256:")) {
                if write_once_hex(&path).is_none() {
                    return Err(Error::InvalidBody(format!(
                        "path {} is not write-once",
                        path.display()
                    )));
                }
                continue;
            }
            let addr = self.ingest_path(&path)?;
            body.rewrite_path(&path, addr);
        }
        Ok(())
    }

    fn ingest_path(&self, path: &Path) -> Result<PathBuf> {
        if !path.is_file() {
            return Err(Error::Io(format!("{} is not a file", path.display())));
        }
        // The name is not known until the last byte is hashed, so the copy
        // lands under one only this call uses: seats ingest into one store at
        // once, from separate processes and from one server's threads.
        static INGESTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = INGESTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let io = |e: std::io::Error| Error::Io(e.to_string());
        let shelf = self.dir.join("bytes");
        let tmp = shelf.join(format!("ingest.{}.{n}.tmp", std::process::id()));
        let hex = match copy_hashed(path, &tmp, io) {
            Ok(hex) => {
                let dest = shelf.join(&hex);
                if dest.exists() {
                    fs::remove_file(&tmp)
                } else {
                    fs::rename(&tmp, &dest)
                }
                .map_err(io)?;
                hex
            }
            // A shelf this process cannot write to still answers a rerun of
            // the same create from the bytes it already holds.
            Err(e) => match sha256_file(path, io) {
                Ok(hex) if shelf.join(&hex).exists() => hex,
                _ => return Err(e),
            },
        };
        Ok(PathBuf::from(format!("sha256:{hex}")))
    }

    fn issue_evidence(&self, deed: &Deed) -> Result<Evidence> {
        let unix_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| Error::Io(e.to_string()))?
            .as_secs();
        self.evidence_at(deed, unix_time)
    }

    /// Evidence for `deed` under this store's `writer.key`, at `unix_time`.
    pub(crate) fn evidence_at(&self, deed: &Deed, unix_time: u64) -> Result<Evidence> {
        let mut mac =
            HmacSha256::new_from_slice(&self.key).map_err(|e| Error::Io(e.to_string()))?;
        mac.update(&wire::deed_bytes(deed));
        mac.update(&unix_time.to_le_bytes());
        let signature = mac.finalize().into_bytes().to_vec();
        Ok(Evidence {
            deed_id: deed.id.clone(),
            produced_by: deed.produced_by.clone(),
            grants: deed.grants.clone(),
            unix_time,
            signature,
        })
    }

    pub(crate) fn deed_path(&self, id: &DeedId) -> PathBuf {
        self.dir.join("deeds").join(format!("{id}.cap"))
    }

    pub(crate) fn evidence_path(&self, id: &DeedId) -> PathBuf {
        self.dir.join("deeds").join(format!("{id}.evidence"))
    }

    fn tsq_path(&self, id: &DeedId) -> PathBuf {
        self.dir.join("deeds").join(format!("{id}.tsq"))
    }

    fn tsr_path(&self, id: &DeedId) -> PathBuf {
        self.dir.join("deeds").join(format!("{id}.tsr"))
    }

    pub(crate) fn tomb_path(&self, id: &DeedId) -> PathBuf {
        self.dir.join("deeds").join(format!("{id}.tomb"))
    }
}

pub(crate) fn atomic_write(dest: &Path, bytes: &[u8]) -> Result<()> {
    atomic_write_impl(dest, bytes, true)
}

/// Atomic write for replaceable handover bag files without per-file fsync
/// overhead, matching `copy_hashed` + `fs::rename` used for bag `bytes/`.
pub(crate) fn atomic_write_bag(dest: &Path, bytes: &[u8]) -> Result<()> {
    atomic_write_impl(dest, bytes, false)
}

fn atomic_write_impl(dest: &Path, bytes: &[u8], sync: bool) -> Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut name = dest
        .file_name()
        .map(|file| file.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("deedar"));
    name.push(format!(".{}.{n}.tmp", std::process::id()));
    let tmp = dest.with_file_name(name);
    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        if sync {
            f.sync_all()?;
        }
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(Error::Io(e.to_string()));
    }
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(Error::Io(e.to_string()));
    }
    if sync {
        sync_parent_dir(dest);
    }
    Ok(())
}

/// Best-effort fsync of `path`'s parent directory so a newly linked or renamed
/// directory entry survives a crash.
#[cfg(unix)]
fn sync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent() {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(handle) = fs::File::open(dir) {
            let _ = handle.sync_all();
        }
    }
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) {}

fn find_shelf_misses(cache: &ShelfCache, caps: &[(DeedId, FileStamp)]) -> Vec<(DeedId, FileStamp)> {
    let mut misses = Vec::new();
    for (id, stamp) in caps {
        match cache.entries.get(id.as_str()) {
            Some(entry) if entry.stamp == *stamp => {}
            _ => misses.push((id.clone(), *stamp)),
        }
    }
    misses
}

fn rebuild_shelf_snapshot(
    cache: &mut ShelfCache,
    caps: &[(DeedId, FileStamp)],
    decoded: Vec<(String, CachedCapEntry)>,
    prune: bool,
) -> std::sync::Arc<ShelfSnapshot> {
    if prune {
        let live: std::collections::HashSet<&str> =
            caps.iter().map(|(id, _)| id.as_str()).collect();
        cache.entries.retain(|k, _| live.contains(k.as_str()));
    }
    for (id, entry) in decoded {
        cache.entries.insert(id, entry);
    }
    let snap = std::sync::Arc::new(ShelfSnapshot::from_entries(&cache.entries));
    cache.snapshot = Some(std::sync::Arc::clone(&snap));
    snap
}

fn decode_cap_file(path: &Path, id: &DeedId) -> CachedCap {
    let decoded = fs::read(path)
        .map_err(|_| Error::NotFound(id.to_string()))
        .and_then(|bytes| match wire::decode_response(&bytes)? {
            Response::Deed(d) => {
                if d.id != *id {
                    Err(Error::Decode(format!("accession {id} holds {}", d.id)))
                } else {
                    Ok(d)
                }
            }
            _ => Err(Error::Decode("expected deed frame".into())),
        });
    match decoded {
        Ok(deed) => {
            let digest = crate::digest::deed_digest(&deed);
            CachedCap::Ok {
                deed: Box::new(deed),
                digest,
            }
        }
        Err(e) => CachedCap::Err(e.to_string()),
    }
}

/// The store's writer key. An existing 32-byte file is kept. A missing file
/// is published by linking a finished temporary file onto `writer.key`, so
/// the name never appears with fewer than 32 bytes. A second open that loses
/// that link reads the key the first open published. A file of any other
/// length is refused and left as it is.
fn load_writer_key(path: &Path) -> Result<[u8; 32]> {
    if let Some(key) = read_writer_key(path)? {
        return Ok(key);
    }
    let key = seed_key()?;
    if link_new_key(path, &key)? {
        return Ok(key);
    }
    match read_writer_key(path)? {
        Some(key) => Ok(key),
        None => Err(Error::Io("writer.key disappeared during open".into())),
    }
}

/// `Some` when `path` holds a 32-byte key, `None` when it is absent.
///
/// Any other length is the refusal a truncated or replaced key already gets.
fn read_writer_key(path: &Path) -> Result<Option<[u8; 32]>> {
    match fs::read(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::Io(e.to_string())),
        Ok(bytes) if bytes.len() == 32 => {
            // The key `seed_key` writes: 32 bytes, the HMAC-SHA256 tag width.
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            Ok(Some(key))
        }
        Ok(_) => Err(Error::Io("writer.key must be 32 bytes".into())),
    }
}

/// Link `bytes` onto `path` under a new inode.
///
/// `Ok(true)` means this call published the key. `Ok(false)` means `path`
/// already had a directory entry, so the caller reads that file instead of
/// keeping `bytes`. The temporary file is in the same directory, which keeps
/// the link on one filesystem.
fn link_new_key(path: &Path, bytes: &[u8]) -> Result<bool> {
    let tmp = writer_key_tmp(path);
    write_private(&tmp, bytes)?;
    match fs::hard_link(&tmp, path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp);
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp);
            Ok(false)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(Error::Io(format!("{}: {e}", path.display())))
        }
    }
}

fn writer_key_tmp(path: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut name = path
        .file_name()
        .map(|file| file.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("writer.key"));
    name.push(format!(".{}.{n}.tmp", std::process::id()));
    path.with_file_name(name)
}

/// Bytes read per call when product bytes are hashed or copied, and all of a
/// file this process holds at once. Every chunk costs a read and a write
/// syscall; GNU coreutils timed eleven machines and copies 256 KiB at a time
/// as the least syscall overhead on most of them (src/ioblksize.h). The bytes
/// come from the page cache, which Linux fills ahead of a sequential reader
/// in 128 KiB windows by default, so this is fewer calls than windows.
/// measurements/stream-bytes.md: wall time flat from 8 KiB to 1 MiB, and peak
/// RSS at the process baseline up to 256 KiB.
const CHUNK: usize = 256 * 1024;

/// The sha256 hex of everything `from` holds, read [`CHUNK`] bytes at a time,
/// with every chunk also written to `to`; [`std::io::sink`] hashes alone. A
/// failed read is `unreadable`'s to name, a failed write is I/O.
fn sha256_through(
    mut from: fs::File,
    to: &mut impl std::io::Write,
    unreadable: &impl Fn(std::io::Error) -> Error,
) -> Result<String> {
    use std::io::Read;
    let mut hash = Sha256::new();
    let mut chunk = vec![0u8; CHUNK];
    loop {
        let n = match from.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(unreadable(e)),
        };
        hash.update(&chunk[..n]);
        to.write_all(&chunk[..n])
            .map_err(|e| Error::Io(e.to_string()))?;
    }
    Ok(hex_encode(&hash.finalize()))
}

/// The sha256 hex of the file at `path`, without holding it.
fn sha256_file(path: &Path, unreadable: impl Fn(std::io::Error) -> Error) -> Result<String> {
    let from = fs::File::open(path).map_err(&unreadable)?;
    sha256_through(from, &mut std::io::sink(), &unreadable)
}

/// Copy the file at `from` to a new file at `tmp` and return the sha256 hex
/// of what was copied, for the caller to rename into place. `tmp` is opened
/// only once `from` is, and a copy that fails removes it again, so a missing
/// source leaves nothing behind.
fn copy_hashed(
    from: &Path,
    tmp: &Path,
    unreadable: impl Fn(std::io::Error) -> Error,
) -> Result<String> {
    let src = fs::File::open(from).map_err(&unreadable)?;
    let mut dst = fs::File::create(tmp).map_err(|e| Error::Io(e.to_string()))?;
    let hex = sha256_through(src, &mut dst, &unreadable);
    if hex.is_err() {
        let _ = fs::remove_file(tmp);
    }
    hex
}

/// A fresh writer key from the kernel's random source.
///
/// The key keys every evidence hash in the store, so it has to be one nobody
/// can guess. A hash of the clock is not: the file's own mtime puts the
/// nanosecond within a few million tries.
///
/// Thirty-two bytes is the HMAC-SHA256 tag width (FIPS 180-4). RFC 2104 hashes
/// a key down only when it is longer than the hash block, 64 bytes for
/// SHA-256, so a key of the tag width is used whole.
fn seed_key() -> Result<[u8; 32]> {
    use std::io::Read;
    let mut k = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut random| random.read_exact(&mut k))
        .map_err(|e| Error::Io(format!("writer.key: no random source: {e}")))?;
    Ok(k)
}

/// Write a new key file that only its owner can read, and never over one
/// that is already there.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        // POSIX owner read and write, and no other mode bits. This file is the key.
        .mode(0o600)
        .open(path)
        .map_err(|e| Error::Io(format!("{}: {e}", path.display())))?;
    // The name exists as soon as open returns. A test can pause here, before
    // any byte is stored, and open the same store from another thread.
    #[cfg(test)]
    tests::hold_key_write_for_test();
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(Error::Io(format!("{}: {e}", path.display())));
    }
    Ok(())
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

pub fn is_write_once_addr(path: impl AsRef<Path>) -> bool {
    write_once_hex(path.as_ref()).is_some()
}

const DEFAULT_LOG_LOCK_TIMEOUT_MS: u64 = 10_000;
const LOG_LOCK_INITIAL_BACKOFF_MS: u64 = 1;
const LOG_LOCK_MAX_BACKOFF_MS: u64 = 25;

fn log_lock_timeout() -> std::time::Duration {
    let ms = std::env::var("DEEDAR_LOG_LOCK_TIMEOUT_MS")
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_LOG_LOCK_TIMEOUT_MS);
    std::time::Duration::from_millis(ms)
}

fn log_lock_timeout_err(timeout: std::time::Duration) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!(
            "timed out waiting for exclusive log lock after {}ms",
            timeout.as_millis()
        ),
    )
}

/// An advisory exclusive lock on `file`, acquired via bounded `LOCK_NB`
/// retries with exponential backoff and released when the handle closes.
fn lock_exclusive(file: &fs::File) -> Result<()> {
    lock_exclusive_io(file, log_lock_timeout()).map_err(|e| Error::Io(e.to_string()))
}

fn lock_exclusive_io(file: &fs::File, timeout: std::time::Duration) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    use std::time::{Duration, Instant};

    let start = Instant::now();
    let max_backoff = Duration::from_millis(LOG_LOCK_MAX_BACKOFF_MS);
    let mut backoff = Duration::from_millis(LOG_LOCK_INITIAL_BACKOFF_MS);
    loop {
        // SAFETY: flock on a descriptor the caller owns for the write that follows.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        let elapsed = start.elapsed();
        if err.kind() == std::io::ErrorKind::Interrupted {
            if elapsed >= timeout {
                return Err(log_lock_timeout_err(timeout));
            }
            continue;
        }
        if err.kind() != std::io::ErrorKind::WouldBlock {
            return Err(err);
        }
        if elapsed >= timeout {
            return Err(log_lock_timeout_err(timeout));
        }
        let remaining = timeout.saturating_sub(elapsed);
        std::thread::sleep(backoff.min(remaining));
        backoff = backoff.saturating_mul(2).min(max_backoff);
    }
}

/// Whether `dir` is absent or holds no entries.
fn dir_is_empty(dir: &Path) -> bool {
    fs::read_dir(dir).map_or(true, |mut entries| entries.next().is_none())
}

pub(crate) fn is_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn write_once_hex(path: &Path) -> Option<&str> {
    path.to_str()?
        .strip_prefix("sha256:")
        .filter(|hex| is_sha256_hex(hex))
}

pub(crate) struct SupersedesLink {
    pub id: DeedId,
    /// Bound digest, when the sidecar carries one. A create writes the id
    /// alone; an import keeps the digest the bag named.
    pub digest: Option<String>,
}

/// Read `{id}.supersedes`. The first line is the accession. A second line, when
/// present, is the `sha256:` digest that accession was bound to.
pub(crate) fn read_supersedes(path: &Path) -> Result<Option<SupersedesLink>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path).map_err(|e| Error::Io(e.to_string()))?;
    let mut lines = raw.lines().map(str::trim).filter(|line| !line.is_empty());
    let Some(id) = lines.next() else {
        return Ok(None);
    };
    let digest = match lines.next() {
        Some(raw) => {
            let hex = raw.strip_prefix("sha256:").filter(|hex| is_sha256_hex(hex));
            let Some(hex) = hex else {
                return Err(Error::Evidence(format!(
                    "{}: digest is not sha256",
                    path.display()
                )));
            };
            Some(format!("sha256:{hex}"))
        }
        None => None,
    };
    if lines.next().is_some() {
        return Err(Error::Evidence(format!(
            "{}: expected an id and an optional digest",
            path.display()
        )));
    }
    Ok(Some(SupersedesLink {
        id: DeedId::parse(id)?,
        digest,
    }))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    /// Pause the first key write on this thread, between creating the file and
    /// storing its bytes.
    struct KeyWritePause {
        reached: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    }

    thread_local! {
        static KEY_WRITE_PAUSE: RefCell<Option<KeyWritePause>> = const { RefCell::new(None) };
    }

    pub(super) fn hold_key_write_for_test() {
        let Some(pause) = KEY_WRITE_PAUSE.with(|slot| slot.borrow_mut().take()) else {
            return;
        };
        let _ = pause.reached.send(());
        let _ = pause.release.recv();
    }

    /// Sends on drop so the paused writer cannot stay blocked if this test fails.
    struct Release(mpsc::Sender<()>);

    impl Drop for Release {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    /// A second open must not refuse the store because it observed `writer.key`
    /// before the first open had stored the key.
    #[test]
    fn a_second_open_does_not_see_a_half_written_writer_key() {
        // SAFETY: the opens below read this variable, and this test sets it
        // for the whole process before either open starts.
        unsafe {
            std::env::set_var("DEEDAR_HOST_SIGNING_KEY", "off");
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().to_path_buf();
        let (reached_tx, reached_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            KEY_WRITE_PAUSE.with(|slot| {
                *slot.borrow_mut() = Some(KeyWritePause {
                    reached: reached_tx,
                    release: release_rx,
                });
            });
            super::FsStore::open(&path).map(|store| store.writer_key_for_test())
        });
        let release = Release(release_tx);
        // The paused open stops inside its key write, before that write stores
        // any bytes. Five seconds is long enough for the thread to reach that
        // pause, and a miss fails the test instead of hanging it.
        reached_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("key write started");
        let second = super::FsStore::open(dir.path()).map(|store| store.writer_key_for_test());
        let second = second.expect("second open");
        let on_disk = std::fs::read(dir.path().join("writer.key")).expect("writer.key");
        assert_eq!(on_disk.len(), 32);
        assert_eq!(second.as_slice(), on_disk.as_slice());
        drop(release);
        let first = worker.join().expect("writer thread");
        let first = first.expect("first open");
        assert_eq!(first.as_slice(), on_disk.as_slice());
    }

    #[test]
    fn cached_merkle_tree_matches_reference_root_inclusion_and_consistency() {
        for n in 0usize..=33 {
            let entries: Vec<crate::log::Entry> = (0..n)
                .map(|i| crate::log::Entry {
                    id: format!("deed-quote-m{i:03}"),
                    digest: format!("sha256:{:064x}", i + 1),
                    unix_time: 1_700_000_000 + i as u64,
                })
                .collect();
            let leaves: Vec<[u8; 32]> = entries
                .iter()
                .map(|e| crate::log::leaf_hash(&e.material()))
                .collect();
            let tree = super::LogTree::from_entries(entries);
            assert_eq!(
                tree.head.root,
                crate::log::hex(&crate::log::root(&leaves)),
                "root mismatch at n={n}"
            );
            for index in 0..n {
                assert_eq!(
                    tree.inclusion_proof(index),
                    crate::log::inclusion_proof(&leaves, index),
                    "inclusion mismatch at n={n}, index={index}"
                );
            }
            assert_eq!(tree.inclusion_proof(n), None);
            for old in 1..=n {
                assert_eq!(
                    tree.consistency_proof(old),
                    crate::log::consistency_proof(&leaves, old),
                    "consistency mismatch at n={n}, old={old}"
                );
                assert_eq!(
                    tree.prefix_head(old).root,
                    crate::log::hex(&crate::log::root(&leaves[..old])),
                    "prefix_head mismatch at n={n}, old={old}"
                );
            }
            assert_eq!(tree.consistency_proof(0), None);
            assert_eq!(tree.consistency_proof(n + 1), None);
        }
    }

    #[test]
    fn shelf_cache_tracks_create_delete_and_external_overwrite() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = super::FsStore::open(dir.path()).expect("open");
        assert!(store.list().expect("empty list").is_empty());

        for id in ["deed-quote-a", "deed-quote-b"] {
            store
                .create(crate::CreateRequest {
                    id: Some(deed::DeedId::parse(id).expect("id")),
                    name: id.into(),
                    sources: Vec::new(),
                    agent_id: "cache-test".into(),
                    activity_id: None,
                    grants: Vec::new(),
                    body: deed::Body::Quote {
                        edition: "ed".into(),
                        start: 0,
                        end: 4,
                        excerpt: "word".into(),
                        urls: vec!["https://example.invalid/a".into()],
                    },
                    supersedes: None,
                })
                .expect("create");
        }

        let listed: Vec<String> = store
            .list()
            .expect("list")
            .into_iter()
            .map(|d| d.id.to_string())
            .collect();
        assert_eq!(listed, ["deed-quote-a", "deed-quote-b"]);

        let filtered = store
            .find(&crate::Filter {
                kind: Some(deed::Kind::Quote),
                agent: Some("cache-test".into()),
                text: Some("QUOTE-B".into()),
            })
            .expect("find");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id.as_str(), "deed-quote-b");

        // External in-place overwrite must invalidate that entry on next scan.
        std::fs::write(dir.path().join("deeds").join("deed-quote-a.cap"), b"junk")
            .expect("overwrite");
        let (served, unreadable) = store.read_deeds().expect("read_deeds");
        assert_eq!(
            served.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            ["deed-quote-b"]
        );
        assert_eq!(unreadable.len(), 1);
        assert_eq!(unreadable[0].id, "deed-quote-a");

        store
            .delete(&deed::DeedId::parse("deed-quote-b").expect("id"))
            .expect("delete");
        assert!(store.list().expect("list after delete").is_empty());
    }

    #[test]
    fn log_lock_times_out_when_already_held_exclusively() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("log");
        let holder = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .expect("open holder");
        let contender = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open contender");

        super::lock_exclusive_io(&holder, Duration::from_secs(1)).expect("holder acquires lock");
        let err = super::lock_exclusive_io(&contender, Duration::from_millis(20))
            .expect_err("contender must time out");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);

        drop(holder);
        super::lock_exclusive_io(&contender, Duration::from_millis(100))
            .expect("contender acquires lock after release");
    }
}
