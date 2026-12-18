//! One-writer deed store. Clients speak the Cap'n schema via [`Client`].
//!
//! ```text
//! just deedar / any client
//!           |
//!      Client::create|get|list|find|trail|evidence|delete|leave|timestamp|current|migrate
//!           |  Cap'n  (schema/deedar.capnp)
//!           v
//!        FsStore  -- write-once bytes + frozen deed + evidence
//! ```

use std::path::{Path, PathBuf};

mod attest;
mod current;
#[rustfmt::skip]
#[allow(clippy::all, dead_code, unused_parens, unused_imports)]
mod deedar_capnp;
mod digest;
mod fs;
mod host;
mod import;
mod leave;
pub mod lineage;
pub mod log;
mod lookup;
mod migrate;
pub mod receipt;
pub mod slsa;
mod timestamp;
mod url;
pub mod vouch;
mod wire;
pub mod witness;

pub use attest::{Demand, Policy};
pub use current::Walk;
pub use deed::{
    walk_trail, Body, Deed, DeedId, Draft, Error, Evidence, Face, FormField, Grant, Kind,
    MailMessageId, Measure, ProducedBy, Result, Source, Step,
};
pub use digest::{deed_digest, resolve};
pub use fs::{is_write_once_addr, FsStore};
pub use fs::{Audit, Exporter, Missing};
pub use import::{Imported, UnsignedHead};
pub use lineage::{LineageEdge, LineageGraph, LineageNode};
pub use log::{Entry as LogEntry, Head as LogHead};
pub use lookup::{
    explain_accession, explain_accession_in, prefix_matches, prefix_matches_in,
    PREFIX_CANDIDATES_SHOWN,
};
pub use receipt::{
    check_handover, check_since, kept_head, sign_head, Bridge, Handover, Receipt, SignedHead,
};
pub use slsa::{
    cosign_dsse, dsse_pae, sign_dsse, statement_for_deed, verify_dsse_threshold, DsseEnvelope,
    DsseSignature, DsseVerification, InTotoStatement, InTotoSubject, ResourceDescriptor,
    SlsaBuildDefinition, SlsaBuildMetadata, SlsaBuilder, SlsaProvenanceV1, SlsaRunDetails,
    DEEDAR_BUILD_TYPE_V1, IN_TOTO_PAYLOAD_TYPE, IN_TOTO_STATEMENT_V1, SLSA_PROVENANCE_V1,
};
pub use timestamp::{imprint_hash, timestamp_req};
pub use url::{default_store, open, StoreUrl};
pub use vouch::{Checked, Vouch};
pub use wire::{
    decode_request, decode_response, encode_request, encode_response, Request, Response,
};
pub use witness::{
    c2sp_key_id, cosign_checkpoint, cosignature_v1_message, detect_equivocation, sign_checkpoint,
    verify_checkpoint, Checkpoint, EquivocationVerdict, NoteSignature, VerifiedCheckpoint,
};

/// Status of `deedar check` and `deedar vouch check` when the check finished
/// and the signer was not one the reader accepts.
///
/// 1 means the check did not finish: the bag does not check out, or the
/// signature does not cover the bytes. This is the next status, so a script
/// can tell those apart. The report is still printed, and the warning is
/// still on stderr.
pub const EXIT_UNTRUSTED_SIGNER: u8 = 2;

/// Which rows of [`Client::list`] to keep.
///
/// An unset field does not constrain. Fields that are set all have to match.
/// `kind` is the deed's kind and `agent` is the agent id the writer stamped,
/// both compared exactly: an agent id is an identifier, not prose.
/// `text` is a case-insensitive substring of the name or of the body's
/// excerpt, title, subject, step text or url. An edition, a form value, a
/// table measure and an event's where are not those fields, so they do not
/// count. Nothing is ranked, indexed or capped. A count, and a start after
/// one accession, are not fields: [`Client::find_window`] applies those
/// after this match.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    pub kind: Option<Kind>,
    pub agent: Option<String>,
    pub text: Option<String>,
}

impl Filter {
    pub(crate) fn needle_lower(&self) -> Option<String> {
        self.text
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase)
    }

    pub(crate) fn matches_lower(&self, deed: &Deed, needle_lower: Option<&str>) -> bool {
        if self.kind.as_ref().is_some_and(|kind| deed.kind != *kind) {
            return false;
        }
        if self
            .agent
            .as_ref()
            .is_some_and(|agent| deed.produced_by.agent_id != *agent)
        {
            return false;
        }
        if let Some(needle) = needle_lower {
            if !text_matches_lower(deed, needle) {
                return false;
            }
        }
        true
    }
}

/// Drop deeds at or before `since`, then keep the first `limit`.
///
/// `rows` are already in accession order. Accession order is byte order
/// of the id, so "after" is a strict string compare. An unset bound
/// changes nothing.
fn window_deeds(rows: &mut Vec<Deed>, since: Option<&DeedId>, limit: Option<usize>) {
    if let Some(id) = since {
        let cursor = id.as_str();
        rows.retain(|deed| deed.id.as_str() > cursor);
    }
    if let Some(n) = limit {
        rows.truncate(n);
    }
}

/// The empty substring is contained in every string, so an empty `text`
/// keeps every deed. Any other needle matches when one searched field
/// contains it on its own: the name and a body's fields are not joined
/// into one string. Case follows [`str::to_lowercase`], the standard
/// library's Unicode case fold, so a title matches the way a seat typed it.
fn text_matches_lower(deed: &Deed, needle: &str) -> bool {
    let hit = |hay: &str| hay.to_lowercase().contains(needle);
    if hit(&deed.name) {
        return true;
    }
    match &deed.body {
        Body::Quote { excerpt, urls, .. } => hit(excerpt) || urls.iter().any(|url| hit(url)),
        Body::Set { title, .. } => hit(title),
        Body::MailDraft { subject, .. } => hit(subject),
        Body::Page { url, .. } => hit(url),
        Body::Procedure { steps } => steps.iter().any(|step| hit(&step.text)),
        Body::File { .. }
        | Body::Patch { .. }
        | Body::Clip { .. }
        | Body::Form { .. }
        | Body::Table { .. }
        | Body::Event { .. } => false,
    }
}

/// Agent and grants the writer stamps onto the deed.
pub struct CreateRequest {
    pub id: Option<DeedId>,
    pub name: String,
    pub sources: Vec<Source>,
    pub agent_id: String,
    pub activity_id: Option<String>,
    pub grants: Vec<Grant>,
    pub body: Body,
    /// Prior accession this take replaces. Sidecar only; not a Deed field.
    pub supersedes: Option<DeedId>,
}

/// Cap'n client. Same path the `deedar` command uses.
pub struct Client {
    store: FsStore,
}

impl Client {
    pub fn open(url: &str) -> Result<Self> {
        Ok(Self {
            store: crate::url::open(url)?,
        })
    }

    /// The store directory this client acts on.
    pub fn dir(&self) -> &std::path::Path {
        self.store.dir()
    }

    /// The underlying filesystem store for shared concurrent reads.
    #[must_use]
    pub fn store(&self) -> &FsStore {
        &self.store
    }

    /// See [`FsStore::signer_public`].
    #[must_use]
    pub fn signer_public(&self) -> Option<String> {
        self.store.signer_public()
    }

    /// See [`FsStore::unaccepted_signer`].
    #[must_use]
    pub fn unaccepted_signer(&self) -> Option<String> {
        self.store.unaccepted_signer()
    }

    pub fn create(&mut self, req: CreateRequest) -> Result<(Deed, deed::Evidence)> {
        let bytes = wire::encode_request(&Request::Create(Box::new(req)))?;
        match wire::decode_response(&self.store.handle(&bytes)?)? {
            Response::Created { deed, evidence } => Ok((deed, evidence)),
            Response::Err(e) => Err(map_err(&e)),
            _ => Err(deed::Error::Decode("create response".into())),
        }
    }

    pub fn resolve(&mut self, raw: &str) -> Result<DeedId> {
        crate::digest::resolve(&self.store, raw)
    }

    /// The head over everything the store has logged.
    ///
    /// Read straight off the store rather than through the wire, because the
    /// log is about what this store holds and a reader asking a store to
    /// summarise itself over a protocol has learned nothing it did not
    /// already have to trust.
    ///
    /// # Errors
    ///
    /// Fails when the log cannot be read.
    pub fn log_head(&self) -> Result<log::Head> {
        self.store.log_head()
    }

    /// Every entry in the log, oldest first.
    ///
    /// # Errors
    ///
    /// Fails when the log cannot be read.
    pub fn log_entries(&self) -> Result<Vec<log::Entry>> {
        self.store.log_entries()
    }

    /// Where a deed sits in the log, and the audit path to the root.
    ///
    /// # Errors
    ///
    /// Fails when the log cannot be read or holds no entry for `id`.
    pub fn log_proof(&self, id: &DeedId) -> Result<(usize, Vec<[u8; 32]>)> {
        self.store.log_proof(id)
    }

    /// The checkable record for one deed: its place in the log, the path to
    /// the head, and the rest of what the leaf hashes over.
    ///
    /// # Errors
    ///
    /// Fails when the deed is absent or the log holds no entry for it.
    pub fn receipt(&self, id: &DeedId) -> Result<Receipt> {
        self.store.receipt(id)
    }

    /// The record joining a head somebody already holds to this log's own.
    ///
    /// # Errors
    ///
    /// Fails when `from` is zero or larger than this log.
    pub fn bridge(&self, from: usize) -> Result<Bridge> {
        self.store.bridge(from)
    }

    /// This log's head, signed when the store holds a key.
    ///
    /// # Errors
    ///
    /// Fails when the log cannot be read or a configured key cannot be used.
    pub fn signed_head(&self) -> Result<Option<SignedHead>> {
        self.store.signed_head()
    }

    /// One reading of the log for a handover of many deeds; see
    /// [`FsStore::exporter`].
    ///
    /// # Errors
    ///
    /// Fails when the log cannot be read.
    pub fn exporter(&self) -> Result<Exporter<'_>> {
        self.store.exporter()
    }

    /// Write one deed into a satchel with the proof it was already logged.
    ///
    /// # Errors
    ///
    /// Fails when the deed is absent, unlogged, or `into` cannot be written.
    pub fn export_into(&self, id: &DeedId, into: &Path) -> Result<Vec<PathBuf>> {
        self.store.export_into(id, into)
    }

    /// Check a handover and add the deeds it carried to this store; see
    /// [`FsStore::import_handover`].
    ///
    /// # Errors
    ///
    /// Fails, having written nothing, when the bag does not check out, its
    /// head is not one `unsigned` lets through, or a deed in it cannot be held
    /// here as the sender held it.
    pub fn import_handover(&mut self, dir: &Path, unsigned: UnsignedHead) -> Result<Imported> {
        self.store.import_handover(dir, unsigned)
    }

    /// What the log says the store holds, against what it will hand over.
    ///
    /// # Errors
    ///
    /// Fails when the log cannot be read.
    pub fn log_audit(&self) -> Result<Audit> {
        self.store.log_audit()
    }

    /// Log every deed the store serves that the log does not name.
    ///
    /// # Errors
    ///
    /// Fails when the store or the log cannot be read or appended to.
    pub fn log_backfill(&self) -> Result<Vec<String>> {
        self.store.log_backfill()
    }

    pub fn get(&mut self, id: &DeedId) -> Result<Deed> {
        let bytes = wire::encode_request(&Request::Get(id.clone()))?;
        match wire::decode_response(&self.store.handle(&bytes)?)? {
            Response::Deed(d) => Ok(d),
            Response::Err(e) => Err(map_err(&e)),
            _ => Err(deed::Error::Decode("get response".into())),
        }
    }

    pub fn list(&mut self) -> Result<Vec<Deed>> {
        self.store.list()
    }

    /// The deeds [`Self::list`] would return that match `filter`, in that
    /// same accession order.
    ///
    /// # Errors
    ///
    /// Fails when the shelf cannot be read, as [`Self::list`] does.
    pub fn find(&mut self, filter: &Filter) -> Result<Vec<Deed>> {
        self.store.find(filter)
    }

    /// Deeds [`Self::find`] would return, past `since` and then at most `limit`.
    ///
    /// A deed stays when `since` is unset or its accession sorts after
    /// `since`. `limit` keeps the first of the deeds that remain. Unset,
    /// each bound leaves the rows [`Self::find`] returned, in that
    /// accession order. Callers that only have a [`Filter`] keep calling
    /// [`Self::find`]; this method is the extra cut.
    ///
    /// # Errors
    ///
    /// Fails when the shelf cannot be read, as [`Self::find`] does.
    pub fn find_window(
        &mut self,
        filter: &Filter,
        since: Option<&DeedId>,
        limit: Option<usize>,
    ) -> Result<Vec<Deed>> {
        let mut rows = self.find(filter)?;
        window_deeds(&mut rows, since, limit);
        Ok(rows)
    }

    pub fn trail(&mut self, id: &DeedId) -> Result<Vec<Deed>> {
        let bytes = wire::encode_request(&Request::Trail(id.clone()))?;
        match wire::decode_response(&self.store.handle(&bytes)?)? {
            Response::Deeds(ds) => Ok(ds),
            Response::Err(e) => Err(map_err(&e)),
            _ => Err(deed::Error::Decode("trail response".into())),
        }
    }

    pub fn delete(&mut self, id: &DeedId) -> Result<()> {
        let bytes = wire::encode_request(&Request::Delete(id.clone()))?;
        match wire::decode_response(&self.store.handle(&bytes)?)? {
            Response::Ok => Ok(()),
            Response::Err(e) => Err(map_err(&e)),
            _ => Err(deed::Error::Decode("delete response".into())),
        }
    }

    pub fn evidence(&mut self, id: &DeedId) -> Result<deed::Evidence> {
        let bytes = wire::encode_request(&Request::Evidence(id.clone()))?;
        match wire::decode_response(&self.store.handle(&bytes)?)? {
            Response::Evidence(ev) => Ok(ev),
            Response::Err(e) => Err(map_err(&e)),
            _ => Err(deed::Error::Decode("evidence response".into())),
        }
    }

    pub fn leave(&mut self, id: &DeedId, dest: &Path) -> Result<PathBuf> {
        let bytes = wire::encode_request(&Request::Leave {
            id: id.clone(),
            dest: dest.to_path_buf(),
        })?;
        match wire::decode_response(&self.store.handle(&bytes)?)? {
            Response::Ok => Ok(dest.join(id.as_str())),
            Response::Err(e) => Err(map_err(&e)),
            _ => Err(deed::Error::Decode("leave response".into())),
        }
    }

    pub fn timestamp(&mut self, id: &DeedId) -> Result<PathBuf> {
        let bytes = wire::encode_request(&Request::Timestamp(id.clone()))?;
        match wire::decode_response(&self.store.handle(&bytes)?)? {
            Response::Ok => {
                let deeds = self.store.dir().join("deeds");
                let tsr = deeds.join(format!("{id}.tsr"));
                if tsr.exists() {
                    Ok(tsr)
                } else {
                    Ok(deeds.join(format!("{id}.tsq")))
                }
            }
            Response::Err(e) => Err(map_err(&e)),
            _ => Err(deed::Error::Decode("timestamp response".into())),
        }
    }

    pub fn current(&mut self, id: &DeedId) -> Result<Deed> {
        let bytes = wire::encode_request(&Request::Current(id.clone()))?;
        match wire::decode_response(&self.store.handle(&bytes)?)? {
            Response::Deed(d) => Ok(d),
            Response::Err(e) => Err(map_err(&e)),
            _ => Err(deed::Error::Decode("current response".into())),
        }
    }

    /// Where the supersede walk from `id` ended.
    ///
    /// Read straight off the store rather than through the wire. The wire
    /// carries a fork or a cycle as `invalid body:` text, and
    /// [`Self::current`] returns that as `InvalidBody`. The command prints
    /// it and exits 0. This returns the accessions the walk found, in
    /// accession order.
    ///
    /// # Errors
    ///
    /// `NotFound` when the deed the walk ends on is missing, and
    /// `Tombstoned` when that deed is tombstoned. A sidecar that does not
    /// parse, or a deeds directory that cannot be read, returns that error.
    /// A fork or a cycle is [`Walk::Fork`] or [`Walk::Cycle`], not an error.
    pub fn current_walk(&self, id: &DeedId) -> Result<Walk> {
        self.store.current_walk(id)
    }

    pub fn migrate(&mut self) -> Result<()> {
        self.store.migrate()
    }

    /// See [`FsStore::accept_host_signer`].
    pub fn accept_host_signer(&mut self) -> Result<Option<(String, bool)>> {
        self.store.accept_host_signer()
    }

    /// Build the transitive provenance lineage DAG (`Source::Deed` and
    /// `.supersedes` sidecars) rooted at `id`, optionally verifying every
    /// ancestor's cryptographic evidence.
    ///
    /// # Errors
    ///
    /// Fails if `id` itself cannot be loaded from the store.
    pub fn build_lineage(&self, id: &DeedId, verify_evidence: bool) -> Result<LineageGraph> {
        self.store.build_lineage(id, verify_evidence)
    }

    /// Emit a C2SP `tlog-checkpoint` signed with the configured host Ed25519 key.
    ///
    /// # Errors
    ///
    /// Fails when the log cannot be read or no host signing key is configured.
    pub fn signed_checkpoint(&self, origin: &str, signer_name: &str) -> Result<Checkpoint> {
        let head = self.store.log_head()?;
        let key = crate::host::load_signing_key()?.ok_or_else(|| {
            deed::Error::Evidence(
                "no signing key: set DEEDAR_HOST_SIGNING_KEY to a 32 byte seed outside the store"
                    .into(),
            )
        })?;
        crate::witness::sign_checkpoint(origin, &head, signer_name, &key)
    }

    /// Emit an in-toto Statement v1 / SLSA Provenance v1 attestation wrapped
    /// in a DSSE v1 envelope signed with the configured host Ed25519 key.
    ///
    /// # Errors
    ///
    /// Fails when `id` cannot be read, evidence is unavailable, or no host
    /// signing key is configured.
    pub fn attest_slsa(&mut self, id: &DeedId, builder_id: &str) -> Result<DsseEnvelope> {
        let deed = self.get(id)?;
        let ev = self.evidence(id)?;
        let digest = crate::digest::deed_digest(&deed);
        let stmt = crate::slsa::statement_for_deed(&deed, &digest, builder_id, ev.unix_time);
        let payload =
            serde_json::to_vec(&stmt).map_err(|e| deed::Error::Io(format!("slsa json: {e}")))?;
        let key = crate::host::load_signing_key()?.ok_or_else(|| {
            deed::Error::Evidence(
                "no signing key: set DEEDAR_HOST_SIGNING_KEY to a 32 byte seed outside the store"
                    .into(),
            )
        })?;
        Ok(crate::slsa::sign_dsse(
            crate::slsa::IN_TOTO_PAYLOAD_TYPE,
            &payload,
            &key,
        ))
    }
}

/// Load a 32-byte Ed25519 seed file as a signing key for witness cosigning or DSSE cosigning.
///
/// # Errors
///
/// Fails when the file cannot be read or is not 32 bytes.
pub fn load_seed_file(path: &Path) -> Result<ed25519_dalek::SigningKey> {
    crate::host::read_seed_file(path)
}

/// Load the configured host Ed25519 signing key (`DEEDAR_HOST_SIGNING_KEY` or default path).
///
/// # Errors
///
/// Fails when the configured key is unreadable or malformed.
pub fn load_host_signing_key() -> Result<Option<ed25519_dalek::SigningKey>> {
    crate::host::load_signing_key()
}

/// Parse a 64-character lowercase/uppercase hex Ed25519 verifying key.
#[must_use]
pub fn parse_ed25519_pubkey_hex(raw: &str) -> Option<[u8; 32]> {
    let raw = raw.strip_prefix("ed25519:").unwrap_or(raw);
    crate::attest::from_hex(raw)
}

fn map_err(msg: &str) -> deed::Error {
    if let Some(s) = msg.strip_prefix("deed frozen: ") {
        deed::Error::Frozen(s.into())
    } else if let Some(s) = msg.strip_prefix("deed tombstoned: ") {
        deed::Error::Tombstoned(s.into())
    } else if let Some(s) = msg.strip_prefix("deed not found: ") {
        deed::Error::NotFound(s.into())
    } else if let Some(s) = msg.strip_prefix("evidence: ") {
        deed::Error::Evidence(s.into())
    } else if let Some(s) = msg.strip_prefix("invalid deed id: ") {
        deed::Error::InvalidId(s.into())
    } else if let Some(s) = msg.strip_prefix("invalid kind: ") {
        deed::Error::InvalidKind(s.into())
    } else if let Some(s) = msg.strip_prefix("invalid url: ") {
        deed::Error::InvalidUrl(s.into())
    } else if let Some(s) = msg.strip_prefix("invalid message-id: ") {
        deed::Error::InvalidMessageId(s.into())
    } else if let Some(s) = msg.strip_prefix("invalid body: ") {
        deed::Error::InvalidBody(s.into())
    } else if let Some(s) = msg.strip_prefix("store decode: ") {
        deed::Error::Decode(s.into())
    } else if let Some(s) = msg.strip_prefix("store io: ") {
        deed::Error::Io(s.into())
    } else {
        deed::Error::Io(msg.into())
    }
}

pub fn store_dir(url: &str) -> Result<PathBuf> {
    StoreUrl::parse(url).map(|u| u.dir().to_path_buf())
}

pub fn ensure_dir(dir: impl AsRef<Path>) -> Result<PathBuf> {
    let dir = dir.as_ref();
    std::fs::create_dir_all(dir).map_err(|e| deed::Error::Io(e.to_string()))?;
    Ok(dir.to_path_buf())
}
