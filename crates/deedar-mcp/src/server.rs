//! The deed store over MCP. Every tool reads; `delete` is not offered.
//! The `log` verbs answer whether the store still answers for what it published.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rmcp::{
    handler::server::wrapper::Json, handler::server::wrapper::Parameters,
    handler::server::ServerHandler, model::*, prompt_handler, tool, tool_handler, tool_router,
    ErrorData as McpError,
};
use serde::Serialize;

use deedar::{Client, Walk};

use crate::args::*;

/// The scheme a deed is addressable under.
const SCHEME: &str = "deed";

/// A deed's canonical rendering is text, and its bytes are Cap'n.
const TEXT: &str = "text/plain";

/// How long a resource result stays fresh. An accession may be given as a
/// prefix, which resolves against a store that grows, so nothing is cached;
/// MCP protocol 2026-07-28 requires the caching fields on every cacheable result.
const RESOURCE_TTL_MS: u64 = 0;

struct ServerInner {
    url: String,
    /// Set when `url` is the seat store, not a store `DEEDAR_URL` named.
    ///
    /// A named store is opened as given, including creating it. The seat
    /// store is one fixed path. A write creates it. A read that finds it
    /// missing returns the command line's hint and creates nothing.
    seat: Option<PathBuf>,
    /// Persistent store client shared across tool calls so `FsStore`'s
    /// internal caches survive across requests. Opened lazily on first access.
    client: Mutex<Option<Arc<Client>>>,
}

impl ServerInner {
    /// Open the store this server was pointed at, reusing the persistent
    /// client once opened.
    ///
    /// A write of a seat store that is not there yet creates it and returns
    /// the line the command line prints on stderr. A read of that missing
    /// store is the command line's error and creates nothing. A file already
    /// at the path is that same error: it is not a directory to create.
    fn open(&self, access: Access) -> Result<(Arc<Client>, Option<String>), McpError> {
        let mut held = self.client.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = held.as_ref() {
            if self.seat.as_deref().is_none_or(Path::is_dir) {
                return Ok((Arc::clone(existing), None));
            }
            *held = None;
        }
        let create = match &self.seat {
            Some(dir) if !dir.is_dir() => {
                if matches!(access, Access::Write) && !dir.exists() {
                    Some(dir.clone())
                } else {
                    return Err(missing_seat(dir));
                }
            }
            _ => None,
        };
        let client = Arc::new(Client::open(&self.url).map_err(bad)?);
        let created = create.map(|dir| {
            let line = format!("deedar: created the store at {}", dir.display());
            // The command line prints this on stderr, off the deed text.
            // A pipe does not flush on a newline, so a reader of that pipe
            // would otherwise see the line only after the process exits.
            eprintln!("{line}");
            let _ = std::io::stderr().flush();
            line
        });
        *held = Some(Arc::clone(&client));
        Ok((client, created))
    }
}

#[derive(Clone)]
pub struct DeedarServer {
    inner: Arc<ServerInner>,
}

/// Whether the tool writes the store.
///
/// Export is the write this server offers. Everything else reads, and a
/// read has nothing to create.
enum Access {
    Read,
    Write,
}

/// One deed, flattened: the fields every deed has, and the body rendered.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct DeedRow {
    /// The accession, which is what crosses the three stores.
    pub id: String,
    /// `file`, `patch`, `quote` and the rest.
    pub kind: String,
    /// What it was called when it was frozen.
    pub name: String,
    /// Content addresses of the products, when it has any.
    pub paths: Vec<String>,
    /// What this deed was made from: deeds, paths, or urls.
    pub sources: Vec<String>,
    /// The agent that produced it.
    pub agent: String,
    /// `sha256:` of the canonical bytes, which `get` also accepts.
    pub digest: String,
    /// The kind-specific product as the store holds it: a quote's excerpt
    /// and range, a set's members, a patch's tree, and so on. What
    /// `deedar get` prints under the envelope.
    pub body: serde_json::Value,
}

/// What the log says about itself.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct HeadRow {
    /// Entries the root covers.
    pub size: usize,
    /// Merkle root, hex.
    pub root: String,
}

/// What an audit found, in both directions.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct AuditRow {
    /// Whether the store answers for everything it logged and logged
    /// everything it serves.
    pub clean: bool,
    /// Entries the log holds.
    pub logged: usize,
    /// Logged and no longer served as logged, which is the tampering the log
    /// exists to catch.
    pub missing: Vec<String>,
    /// Served and never logged, which is a store behind the log rather than
    /// one that lost something.
    pub unlogged: Vec<String>,
    /// Whether backfilling would settle it.
    pub backfill_settles_it: bool,
}

/// What checking a handover established.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct HandoverRow {
    /// The accessions whose bytes match their digest and whose path reaches
    /// the head, both, since neither implies the other.
    pub proven: Vec<String>,
    /// The one head every deed in the bag was against. Record it: the next
    /// handover from the same sender is checked against this.
    pub head: Option<HeadRow>,
    /// Who signed that head, when the bag carried a signature over it. An
    /// unsigned head means every proof above is against a head the bag
    /// asserted about itself.
    pub head_signer: Option<String>,
    /// Whether that signer was on this reader's list, as opposed to merely
    /// being the one the file named.
    pub head_accepted: bool,
    /// Whether a bridge was checked, so the head above is the head this reader
    /// already held, grown rather than replaced.
    pub bridged_from: Option<usize>,
}

/// What `deedar_list` and `deedar_trail` return.
///
/// Before MCP 2026-07-28, structured content and an output schema are
/// JSON objects, and rmcp drops any other value for a peer on such a
/// version ([SEP-2106]). The rows sit under `deeds` so every peer gets them.
///
/// [SEP-2106]: https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2106
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct DeedList {
    /// For `deedar_list`, accession order. For `deedar_trail`, the deed
    /// first, then the inputs it was made from.
    pub deeds: Vec<DeedRow>,
}

/// What `deedar_current` returns.
///
/// One tip is the deed, the same object a seat already reads. A fork or
/// a cycle is every current deed and a `note`, and that call still
/// succeeds. The two shapes are untagged so the one-tip object does not
/// grow a field. Both are objects, and the schema says so at its root, so
/// a peer before MCP 2026-07-28 keeps it, as with [`DeedList`].
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
#[serde(untagged)]
#[schemars(extend("type" = "object"))]
pub enum CurrentResult {
    /// The one deed with no live edge out.
    One(DeedRow),
    /// Every deed the walk ended on.
    Many(CurrentTips),
}

/// Every deed a fork or a cycle ended on.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct CurrentTips {
    /// Accession order, the order `deedar current` prints.
    pub deeds: Vec<DeedRow>,
    /// Which ending this is.
    pub note: CurrentNote,
}

/// Why more than one deed is current.
#[derive(Debug, Clone, Copy, Serialize, schemars::JsonSchema)]
pub enum CurrentNote {
    /// More than one deed has no live edge out.
    #[serde(rename = "fork")]
    Fork,
    /// The walk stepped back onto a deed already on its path.
    #[serde(rename = "cycle")]
    Cycle,
}

fn row(deed: &deed::Deed) -> DeedRow {
    DeedRow {
        id: deed.id.to_string(),
        kind: deed.kind.token().to_string(),
        name: deed.name.clone(),
        paths: deed.paths.iter().map(|p| p.display().to_string()).collect(),
        sources: deed.sources.iter().map(source_text).collect(),
        agent: deed.produced_by.agent_id.clone(),
        digest: deedar::deed_digest(deed),
        body: serde_json::to_value(&deed.body).unwrap_or(serde_json::Value::Null),
    }
}

fn rows_for(store: &deedar::FsStore, ids: &[deed::DeedId]) -> Result<Vec<DeedRow>, McpError> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        out.push(row(&store.get(id).map_err(bad)?));
    }
    Ok(out)
}

fn source_text(source: &deed::Source) -> String {
    match source {
        deed::Source::Deed(id) => format!("deed:{id}"),
        deed::Source::Path(path) => format!("path:{}", path.display()),
        deed::Source::Url(url) => format!("url:{url}"),
    }
}

/// The command line's error when the seat store is not a directory.
fn missing_seat(dir: &Path) -> McpError {
    let path = dir.display();
    McpError::internal_error(
        format!(
            "DEEDAR_URL is unset and there is no store at {path}; \
             `export DEEDAR_URL=file://{path}` or `deedar --url file://{path}`"
        ),
        None,
    )
}

fn bad(e: impl std::fmt::Display) -> McpError {
    McpError::internal_error(format!("{e}"), None)
}

/// `NotFound` and `InvalidId` for the accession the seat typed are
/// `invalid_params`, and the line names the tool to call next. A `NotFound`
/// for some other accession, such as a source the trail could not read, is
/// still that caller's miss, with the store's own line. Every other error
/// is the store's fault.
/// Upper bound on caller-supplied bridge files read by `read_bridge_file`.
const MAX_BRIDGE_BYTES: u64 = 16 * 1024 * 1024;

/// A bridge file is caller input. A symlink, fifo, or other non-regular file
/// is refused without following it: on Unix the open uses `O_NOFOLLOW` and
/// `O_NONBLOCK`, then checks `file.metadata()` and a size bound on the open
/// descriptor.
fn read_bridge_file(path: &str) -> Result<String, McpError> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| McpError::invalid_params(format!("no bridge at {path}"), None))?;
    if !meta.file_type().is_file() {
        return Err(McpError::invalid_params(
            format!("bridge at {path} is not a regular file"),
            None,
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match opts.open(path) {
        Ok(file) => file,
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(McpError::invalid_params(
                format!("bridge at {path} is not a regular file"),
                None,
            ));
        }
        Err(_) => {
            return Err(McpError::invalid_params(
                format!("no bridge at {path}"),
                None,
            ));
        }
    };
    let open_meta = file
        .metadata()
        .map_err(|_| McpError::invalid_params(format!("no bridge at {path}"), None))?;
    if !open_meta.file_type().is_file() {
        return Err(McpError::invalid_params(
            format!("bridge at {path} is not a regular file"),
            None,
        ));
    }
    if open_meta.len() > MAX_BRIDGE_BYTES {
        return Err(McpError::invalid_params(
            format!("bridge at {path} exceeds {MAX_BRIDGE_BYTES} bytes"),
            None,
        ));
    }
    let mut bytes = Vec::with_capacity(open_meta.len().min(MAX_BRIDGE_BYTES) as usize);
    let mut limited = std::io::Read::take(file, MAX_BRIDGE_BYTES + 1);
    std::io::Read::read_to_end(&mut limited, &mut bytes)
        .map_err(|_| McpError::invalid_params(format!("no bridge at {path}"), None))?;
    if bytes.len() as u64 > MAX_BRIDGE_BYTES {
        return Err(McpError::invalid_params(
            format!("bridge at {path} exceeds {MAX_BRIDGE_BYTES} bytes"),
            None,
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| McpError::invalid_params(format!("no bridge at {path}"), None))
}

fn tool_failure(
    store: &deedar::FsStore,
    raw: &str,
    asked: Option<&deed::DeedId>,
    err: deed::Error,
) -> McpError {
    let about_argument = match &err {
        deed::Error::InvalidId(_) => true,
        deed::Error::NotFound(missing) => {
            missing == raw || asked.is_some_and(|id| id.as_str() == missing)
        }
        _ => false,
    };
    if about_argument {
        return match deedar::explain_accession_in(store, raw, "deedar_list", "deedar_get") {
            Ok(text) => McpError::invalid_params(text, None),
            Err(failed) => bad(failed),
        };
    }
    if matches!(err, deed::Error::NotFound(_)) {
        McpError::invalid_params(err.to_string(), None)
    } else {
        bad(err)
    }
}

fn resolve_arg(store: &deedar::FsStore, raw: &str) -> Result<deed::DeedId, McpError> {
    match deedar::resolve(store, raw) {
        Ok(id) => Ok(id),
        Err(e) => Err(tool_failure(store, raw, None, e)),
    }
}

impl DeedarServer {
    /// Open on the store `DEEDAR_URL` names, else the seat's own store, as
    /// the command line does. An empty `DEEDAR_URL` is unset.
    ///
    /// The seat directory is not created here. A later read that finds it
    /// missing returns the command line's hint, and a write creates it.
    ///
    /// # Errors
    ///
    /// Fails when no store is configured and none can be guessed.
    pub fn from_env() -> anyhow::Result<Self> {
        if let Some(url) = std::env::var("DEEDAR_URL").ok().filter(|u| !u.is_empty()) {
            return Ok(Self {
                inner: Arc::new(ServerInner {
                    url,
                    seat: None,
                    client: Mutex::new(None),
                }),
            });
        }
        let dir = deedar::default_store().ok_or_else(|| {
            anyhow::anyhow!("DEEDAR_URL is unset and so are XDG_DATA_HOME and HOME")
        })?;
        Ok(Self {
            inner: Arc::new(ServerInner {
                url: format!("file://{}", dir.display()),
                seat: Some(dir),
                client: Mutex::new(None),
            }),
        })
    }

    /// Open on a named store, for a test.
    #[cfg(test)]
    #[must_use]
    pub fn at(url: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(ServerInner {
                url: url.into(),
                seat: None,
                client: Mutex::new(None),
            }),
        }
    }

    /// Run blocking filesystem and cryptographic work off Tokio's async workers.
    async fn run_blocking<T, F>(&self, f: F) -> Result<T, McpError>
    where
        T: Send + 'static,
        F: FnOnce(Arc<ServerInner>) -> Result<T, McpError> + Send + 'static,
    {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || f(inner))
            .await
            .map_err(|e| McpError::internal_error(format!("blocking task failed: {e}"), None))?
    }
}

#[tool_router]
impl DeedarServer {
    #[tool(
        description = "One deed by accession, or by a `sha256:` of the deed or of one of its product paths. A deed is frozen: what this returns for an accession does not change.",
        annotations(title = "Read a deed", read_only_hint = true, open_world_hint = false)
    )]
    async fn deedar_get(
        &self,
        Parameters(args): Parameters<IdArgs>,
    ) -> Result<Json<DeedRow>, McpError> {
        let out = self
            .run_blocking(move |inner| {
                let (client, _) = inner.open(Access::Read)?;
                let store = client.store();
                let id = resolve_arg(store, &args.id)?;
                let deed = match store.get(&id) {
                    Ok(deed) => deed,
                    Err(e) => return Err(tool_failure(store, &args.id, Some(&id), e)),
                };
                Ok(row(&deed))
            })
            .await?;
        Ok(Json(out))
    }

    #[tool(
        description = "Deeds the store serves, in accession order. kind and agent match exactly; text is a case-insensitive substring of the name or of a body's excerpt, title, subject, step text or url. Omit every argument for the whole shelf.",
        annotations(title = "List deeds", read_only_hint = true, open_world_hint = false)
    )]
    async fn deedar_list(
        &self,
        Parameters(args): Parameters<ListArgs>,
    ) -> Result<Json<DeedList>, McpError> {
        let rows = self
            .run_blocking(move |inner| {
                let (client, _) = inner.open(Access::Read)?;
                let kind = match args.kind.as_deref() {
                    Some(raw) => Some(deed::Kind::parse(raw).map_err(bad)?),
                    None => None,
                };
                let rows = client
                    .store()
                    .find(&deedar::Filter {
                        kind,
                        agent: args.agent,
                        text: args.text,
                    })
                    .map_err(bad)?;
                Ok(rows.iter().map(row).collect())
            })
            .await?;
        Ok(Json(DeedList { deeds: rows }))
    }

    #[tool(
        description = "The deed and every input it was made from: its sources that are deeds, and theirs, walked back to the leaves. Use this to see what a product stands on. Whether a citation is still the tip is deedar_current's question, not this one's.",
        annotations(
            title = "Follow the sources",
            read_only_hint = true,
            open_world_hint = false
        )
    )]
    async fn deedar_trail(
        &self,
        Parameters(args): Parameters<IdArgs>,
    ) -> Result<Json<DeedList>, McpError> {
        let rows = self
            .run_blocking(move |inner| {
                let (client, _) = inner.open(Access::Read)?;
                let store = client.store();
                let id = resolve_arg(store, &args.id)?;
                let rows = match store.trail(&id) {
                    Ok(rows) => rows,
                    Err(e) => return Err(tool_failure(store, &args.id, Some(&id), e)),
                };
                Ok(rows.iter().map(row).collect())
            })
            .await?;
        Ok(Json(DeedList { deeds: rows }))
    }

    #[tool(
        description = "The deed that supersedes this one, or this one when nothing does. A fork or a cycle is every current deed in accession order, with a note of which, and the call succeeds. A citation that is not the tip is stale, and this is how a caller finds out without reading the chain.",
        annotations(
            title = "The current deed",
            read_only_hint = true,
            open_world_hint = false
        )
    )]
    async fn deedar_current(
        &self,
        Parameters(args): Parameters<IdArgs>,
    ) -> Result<Json<CurrentResult>, McpError> {
        let answer = self
            .run_blocking(move |inner| {
                let (client, _) = inner.open(Access::Read)?;
                let store = client.store();
                let id = resolve_arg(store, &args.id)?;
                let answer = match client.current_walk(&id).map_err(bad)? {
                    Walk::Tip(tip) => {
                        let deed = match store.get(&tip) {
                            Ok(deed) => deed,
                            Err(e) => return Err(tool_failure(store, &args.id, Some(&id), e)),
                        };
                        CurrentResult::One(row(&deed))
                    }
                    Walk::Fork(ids) => CurrentResult::Many(CurrentTips {
                        deeds: rows_for(store, &ids)?,
                        note: CurrentNote::Fork,
                    }),
                    Walk::Cycle(ids) => CurrentResult::Many(CurrentTips {
                        deeds: rows_for(store, &ids)?,
                        note: CurrentNote::Cycle,
                    }),
                };
                Ok(answer)
            })
            .await?;
        Ok(Json(answer))
    }

    #[tool(
        description = "Whether the store still holds evidence for a deed, and what it says: who produced it and when.",
        annotations(
            title = "Evidence for a deed",
            read_only_hint = true,
            open_world_hint = false
        )
    )]
    async fn deedar_evidence(
        &self,
        Parameters(args): Parameters<IdArgs>,
    ) -> Result<CallToolResult, McpError> {
        let text = self
            .run_blocking(move |inner| {
                let (client, _) = inner.open(Access::Read)?;
                let store = client.store();
                let id = resolve_arg(store, &args.id)?;
                let ev = match store.evidence(&id) {
                    Ok(ev) => ev,
                    Err(e) => return Err(tool_failure(store, &args.id, Some(&id), e)),
                };
                Ok(format!(
                    "id={} producedBy={} {} time={}\n",
                    ev.deed_id,
                    ev.produced_by.agent_id,
                    ev.produced_by.activity_id.as_deref().unwrap_or("-"),
                    ev.unix_time
                ))
            })
            .await?;
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    #[tool(
        description = "The append-only log's head: how many deeds it covers and the Merkle root over them. Keep this between visits; a later head that does not extend it means the store rewrote what it already published.",
        annotations(title = "The log head", read_only_hint = true, open_world_hint = false)
    )]
    async fn deedar_log_head(&self) -> Result<Json<HeadRow>, McpError> {
        let head = self
            .run_blocking(move |inner| {
                let (client, _) = inner.open(Access::Read)?;
                let head = client.log_head().map_err(bad)?;
                Ok(HeadRow {
                    size: head.size,
                    root: head.root,
                })
            })
            .await?;
        Ok(Json(head))
    }

    #[tool(
        description = "Whether the store answers for what it logged, and logged what it serves. A deed that is logged and no longer served is the tampering the log exists to catch; a deed served and never logged is a store behind its log, which backfilling settles.",
        annotations(
            title = "Audit the log",
            read_only_hint = true,
            open_world_hint = false
        )
    )]
    async fn deedar_log_audit(&self) -> Result<Json<AuditRow>, McpError> {
        let row = self
            .run_blocking(move |inner| {
                let (client, _) = inner.open(Access::Read)?;
                let audit = client.log_audit().map_err(bad)?;
                Ok(AuditRow {
                    clean: audit.is_clean(),
                    logged: audit.logged,
                    missing: audit
                        .missing
                        .iter()
                        .map(|m| format!("{}: {}", m.id, m.why))
                        .collect(),
                    unlogged: audit.unlogged.clone(),
                    backfill_settles_it: audit.backfill_settles_it(),
                })
            })
            .await?;
        Ok(Json(row))
    }

    #[tool(
        description = "Write deeds into a directory with the proof they were logged here first, which is what a handover carries. Takes the accessions a satchel names.",
        annotations(
            title = "Export deeds",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn deedar_export(
        &self,
        Parameters(args): Parameters<ExportArgs>,
    ) -> Result<CallToolResult, McpError> {
        let text = self
            .run_blocking(move |inner| {
                let (client, created) = inner.open(Access::Write)?;
                let store = client.store();
                let into = PathBuf::from(&args.into);
                // Resolve first, then read the log once for the whole handover; see
                // the command line's export for why the order is the order.
                let resolved: Vec<(String, deed::Result<deed::DeedId>)> = args
                    .accessions
                    .iter()
                    .map(|raw| (raw.clone(), deedar::resolve(store, raw)))
                    .collect();
                let exporter = client
                    .exporter()
                    .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                let mut wrote = 0usize;
                let mut refused = Vec::new();
                for (raw, id) in resolved {
                    match id.and_then(|id| exporter.export(&id, &into)) {
                        Ok(files) => wrote += files.len(),
                        Err(e) => refused.push(format!("{raw}: {e}")),
                    }
                }
                if refused.is_empty() {
                    let mut text = String::new();
                    if let Some(line) = created {
                        // The same line is on stderr. The tool result is what a seat
                        // reads back, so the line is here too.
                        text.push_str(&line);
                        text.push('\n');
                    }
                    text.push_str(&format!(
                        "exported {} deeds, {wrote} files\n",
                        args.accessions.len()
                    ));
                    return Ok(text);
                }
                // Asked for and not supplied is the caller's problem to know about.
                Err(McpError::internal_error(refused.join("\n"), None))
            })
            .await?;
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    #[tool(
        description = "Check deeds somebody else handed over: that each one's bytes match the digest its log entry recorded, and that its path reaches the head the bag names. Needs no store, because a receiver holds a bag and no log. Answers with the head to record for next time; pass that back as a bridge file in `since` to also check the sender's log only grew.",
        annotations(
            title = "Check a handover",
            read_only_hint = true,
            open_world_hint = false
        )
    )]
    async fn deedar_check(
        &self,
        Parameters(args): Parameters<CheckArgs>,
    ) -> Result<Json<HandoverRow>, McpError> {
        let row = self
            .run_blocking(move |inner| {
                let mut bridge_opt = None;
                if let Some(path) = &args.since {
                    let text = read_bridge_file(path)?;
                    let bridge = deedar::Bridge::parse(&text)
                        .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                    bridge_opt = Some(bridge);
                }
                // The reader's signer list, from their own store's layout. A surface
                // that checked against no list would report the weaker of the two
                // answers as though it were the stronger.
                let accept = deedar::store_dir(&inner.url)
                    .ok()
                    .and_then(|dir| deedar::Policy::read(&dir).ok())
                    .map(|policy| policy.signers)
                    .unwrap_or_default();
                let done = deedar::check_handover(&PathBuf::from(&args.dir), &accept)
                    .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                let mut bridged_from = None;
                if let Some(bridge) = &bridge_opt {
                    // A bag whose deeds check out against a head different from the
                    // bridge's target (or carrying no head at all) is a refusal, not
                    // an accepted handover.
                    let now = done.head.as_ref().ok_or_else(|| {
                        McpError::internal_error(
                            "no deeds travelled with this satchel, so there is no head to compare",
                            None,
                        )
                    })?;
                    deedar::check_since(&bridge.from, Some(bridge), now)
                        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                    bridged_from = Some(bridge.from.size);
                }
                Ok(HandoverRow {
                    proven: done.proven,
                    head: done.head.map(|head| HeadRow {
                        size: head.size,
                        root: head.root,
                    }),
                    head_signer: done.head_signer.map(|signer| deedar::log::hex(&signer)),
                    head_accepted: done.head_accepted,
                    bridged_from,
                })
            })
            .await?;
        Ok(Json(row))
    }

    #[tool(
        description = "The record joining a head a reader already holds to this log's own, so they can tell a log that grew from one that was rewritten. Give it the size the reader recorded from an earlier handover.",
        annotations(
            title = "Bridge to an earlier head",
            read_only_hint = true,
            open_world_hint = false
        )
    )]
    async fn deedar_log_bridge(
        &self,
        Parameters(args): Parameters<BridgeArgs>,
    ) -> Result<CallToolResult, McpError> {
        let text = self
            .run_blocking(move |inner| {
                let (client, _) = inner.open(Access::Read)?;
                let bridge = client
                    .bridge(args.from)
                    .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                Ok(bridge.render())
            })
            .await?;
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }
}

#[tool_handler]
#[prompt_handler(router = Self::prompt_router())]
impl ServerHandler for DeedarServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .enable_prompts()
                .build(),
        )
        .with_server_info(Implementation::new("deedar", env!("CARGO_PKG_VERSION")))
        .with_instructions(
            "A deed is what a unit of work produced, frozen, and its accession is the \
             identifier that crosses the tracker, the pack and this store. Read one at \
             deed://<accession>. Ask whether a citation is still the tip with the current \
             verb rather than assuming. Ask whether the store still answers for what it \
             published with the audit, which is a different question from whether a deed \
             reads.",
        )
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        let mut template =
            ResourceTemplate::new(format!("{SCHEME}://{{accession}}"), "deed".to_string());
        template.title = Some("One deed".to_string());
        template.description =
            Some("A deed by accession, rendered as the store prints it.".to_string());
        template.mime_type = Some(TEXT.to_string());
        Ok(ListResourceTemplatesResult::with_all_items(vec![template])
            .with_ttl_ms(RESOURCE_TTL_MS)
            .with_cache_scope(CacheScope::Private))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let uri = request.uri.clone();
        let accession = uri
            .strip_prefix(&format!("{SCHEME}://"))
            .filter(|rest| !rest.is_empty())
            .ok_or_else(|| {
                McpError::resource_not_found(format!("not a {SCHEME} uri: {uri}"), None)
            })?
            .to_string();
        let text = self
            .run_blocking(move |inner| {
                let (client, _) = inner.open(Access::Read)?;
                let store = client.store();
                let id = deedar::resolve(store, &accession)
                    .map_err(|e| McpError::resource_not_found(format!("{e}"), None))?;
                let deed = store
                    .get(&id)
                    .map_err(|e| McpError::resource_not_found(format!("{e}"), None))?;
                serde_json::to_string_pretty(&row(&deed)).map_err(bad)
            })
            .await?;
        Ok(
            ReadResourceResult::new(vec![ResourceContents::TextResourceContents {
                uri,
                mime_type: Some(TEXT.to_string()),
                text,
                meta: None,
            }])
            .with_ttl_ms(RESOURCE_TTL_MS)
            .with_cache_scope(CacheScope::Private)
            .into(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deed::{Body, DeedId};
    use deedar::CreateRequest;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// A store of this test's own, named by pid and a counter: the clock alone
    /// collides across tests in one process.
    fn store() -> String {
        static NTH: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let nth = NTH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("deedar-mcp-{}-{n}-{nth}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        format!("file://{}", dir.display())
    }

    fn quote(url: &str, id: &str, excerpt: &str) {
        let mut client = Client::open(url).expect("open");
        client
            .create(CreateRequest {
                id: Some(DeedId::parse(id).expect("id")),
                name: id.into(),
                sources: Vec::new(),
                agent_id: "reader".into(),
                activity_id: None,
                grants: Vec::new(),
                body: Body::Quote {
                    edition: "https://example.invalid/a".into(),
                    start: 0,
                    end: excerpt.len() as u64,
                    excerpt: excerpt.into(),
                    urls: vec!["https://example.invalid/a".into()],
                },
                supersedes: None,
            })
            .expect("create");
    }

    /// Every tool says whether it reads, and all but one of them do, because a
    /// deed is frozen and the surface offers no way to unfreeze it.
    #[test]
    fn the_surface_is_reads_and_one_export() {
        let tools = DeedarServer::tool_router().list_all();
        assert!(tools.len() >= 7, "{} tools", tools.len());
        let mut writers = Vec::new();
        for tool in &tools {
            let hints = tool
                .annotations
                .as_ref()
                .unwrap_or_else(|| panic!("{} carries no annotations", tool.name));
            assert_eq!(
                hints.open_world_hint,
                Some(false),
                "{} claims an open world",
                tool.name
            );
            match hints.read_only_hint {
                Some(true) => {}
                Some(false) => {
                    writers.push(tool.name.to_string());
                    assert!(hints.destructive_hint.is_some(), "{}", tool.name);
                    assert!(hints.idempotent_hint.is_some(), "{}", tool.name);
                }
                None => panic!("{} does not say whether it writes", tool.name),
            }
        }
        // Export writes somewhere else. Nothing here writes the store, which
        // is the property a caller wants to be able to see.
        assert_eq!(writers, vec!["deedar_export".to_string()], "{writers:?}");
    }

    /// A deed reads back as the fields a caller wants rather than as a union.
    #[tokio::test]
    async fn a_deed_reads_back_flattened() {
        let url = store();
        quote(&url, "deed-quote-one", "what was said");
        let server = DeedarServer::at(&url);

        let got = server
            .deedar_get(Parameters(IdArgs {
                id: "deed-quote-one".into(),
            }))
            .await
            .expect("reads");
        assert_eq!(got.0.id, "deed-quote-one");
        assert_eq!(got.0.kind, "quote");
        assert!(got.0.digest.starts_with("sha256:"), "{}", got.0.digest);

        // The digest is an accession too, which is what makes a citation by
        // content work the same as one by name.
        let by_digest = server
            .deedar_get(Parameters(IdArgs {
                id: got.0.digest.clone(),
            }))
            .await
            .expect("reads by digest");
        assert_eq!(by_digest.0.id, got.0.id);
    }

    /// The audit answers the other question, and says which of the two states
    /// it found rather than a count.
    #[tokio::test]
    async fn the_audit_tells_a_clean_store_from_one_behind_its_log() {
        let url = store();
        quote(&url, "deed-quote-two", "logged as it was written");
        let server = DeedarServer::at(&url);

        let clean = server.deedar_log_audit().await.expect("audits");
        assert!(clean.0.clean, "{:?}", clean.0);
        assert_eq!(clean.0.logged, 1);

        // A store whose log was never written is behind, not tampered with.
        let dir = deedar::store_dir(&url).expect("dir");
        std::fs::remove_file(dir.join("log")).expect("remove");
        let behind = server.deedar_log_audit().await.expect("audits");
        assert!(!behind.0.clean, "{:?}", behind.0);
        assert!(behind.0.missing.is_empty(), "{:?}", behind.0);
        assert_eq!(behind.0.unlogged.len(), 1, "{:?}", behind.0);
        assert!(behind.0.backfill_settles_it, "{:?}", behind.0);
    }

    /// Passing a valid bridge that terminates at a different head than the
    /// handover bag must be refused.
    #[tokio::test]
    async fn deedar_check_refuses_bridge_to_different_head() {
        let url_a = store();
        quote(&url_a, "deed-quote-alpha", "alpha");
        quote(&url_a, "deed-quote-beta", "beta");

        let bag_dir = std::env::temp_dir().join(format!(
            "deedar-mcp-bag-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&bag_dir).unwrap();

        let client_a = Client::open(&url_a).unwrap();
        let id_alpha = DeedId::parse("deed-quote-alpha").unwrap();
        client_a.export_into(&id_alpha, &bag_dir).unwrap();

        // Build a valid bridge from an unrelated store whose head differs.
        let url_b = store();
        quote(&url_b, "deed-quote-other1", "other one");
        quote(&url_b, "deed-quote-other2", "other two");
        let client_b = Client::open(&url_b).unwrap();
        let unrelated_bridge = client_b.bridge(1).unwrap();
        let bridge_path = bag_dir.join("unrelated.bridge");
        std::fs::write(&bridge_path, unrelated_bridge.render()).unwrap();

        let server = DeedarServer::at(&url_a);
        let err = match server
            .deedar_check(Parameters(CheckArgs {
                dir: bag_dir.display().to_string(),
                since: Some(bridge_path.display().to_string()),
            }))
            .await
        {
            Ok(_) => panic!("unrelated bridge must fail deedar_check"),
            Err(err) => err,
        };
        assert!(
            err.message.contains("bridge ends at"),
            "unexpected error: {}",
            err.message
        );

        // A valid bridge to this store's actual head succeeds.
        let good_bridge = client_a.bridge(1).unwrap();
        let good_path = bag_dir.join("good.bridge");
        std::fs::write(&good_path, good_bridge.render()).unwrap();
        let ok = server
            .deedar_check(Parameters(CheckArgs {
                dir: bag_dir.display().to_string(),
                since: Some(good_path.display().to_string()),
            }))
            .await
            .expect("matching bridge should succeed");
        assert_eq!(ok.0.bridged_from, Some(1));

        let _ = std::fs::remove_dir_all(&bag_dir);
    }

    #[tokio::test]
    async fn persistent_client_is_reused_across_calls_and_clones() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Client>();
        assert_send_sync::<deedar::FsStore>();

        let url = store();
        quote(&url, "deed-quote-first", "first quote");
        let server = DeedarServer::at(&url);
        let clone = server.clone();

        let (first_client, _) = server.inner.open(Access::Read).expect("open first");
        let (second_client, _) = clone.inner.open(Access::Read).expect("open clone");
        assert!(Arc::ptr_eq(&first_client, &second_client));

        let (got, listed, head, audit) = tokio::join!(
            server.deedar_get(Parameters(IdArgs {
                id: "deed-quote-first".into(),
            })),
            clone.deedar_list(Parameters(ListArgs {
                kind: None,
                agent: None,
                text: None,
            })),
            server.deedar_log_head(),
            clone.deedar_log_audit(),
        );
        assert_eq!(got.expect("get").0.id, "deed-quote-first");
        assert_eq!(listed.expect("list").0.deeds.len(), 1);
        assert_eq!(head.expect("head").0.size, 1);
        assert!(audit.expect("audit").0.clean);

        // An external write after the client was cached is visible on the next read.
        quote(&url, "deed-quote-second", "second quote");
        let after = clone
            .deedar_list(Parameters(ListArgs {
                kind: None,
                agent: None,
                text: None,
            }))
            .await
            .expect("list after external create");
        let ids: Vec<&str> = after.0.deeds.iter().map(|row| row.id.as_str()).collect();
        assert_eq!(ids, ["deed-quote-first", "deed-quote-second"]);
    }
}
