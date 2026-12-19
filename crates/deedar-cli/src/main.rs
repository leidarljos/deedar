//! Operator path: create, get, list, trail, evidence, delete, leave, timestamp, current, import, migrate.

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use deed::{Body, Deed, DeedId, FormField, Grant, Kind, MailMessageId, Measure, Source, Step};
use deedar::{Client, CreateRequest, Filter, StoreUrl, UnsignedHead};

fn main() -> ExitCode {
    match dispatch(env::args().skip(1).collect()) {
        Ok(report) => {
            print!("{}", report.text);
            match report.code {
                None => ExitCode::SUCCESS,
                Some(code) => ExitCode::from(code),
            }
        }
        Err(e) => {
            eprintln!("deedar: {e}");
            ExitCode::from(EXIT_FAILED)
        }
    }
}

/// The command did not finish. Distinct from [`deedar::EXIT_UNTRUSTED_SIGNER`],
/// which is a check that did finish on a signer the reader does not accept.
const EXIT_FAILED: u8 = 1;

/// A command line that names a verb and leaves out what it has to be given,
/// where the answer is the verb's usage and no store was read. Also the code
/// of [`deedar::EXIT_UNTRUSTED_SIGNER`], which only `check` and `vouch check`
/// return.
const EXIT_USAGE: u8 = 2;

/// What `log` takes, in the words usage and every refusal use.
const LOG_TAKES: &str = "log takes head, list, audit, backfill, prove ID, or bridge SIZE";

/// What a verb produced: text to print, and the status when it is not success.
///
/// `code` is `None` for success. `Some(EXIT_FAILED)` is a command that did
/// not finish, including `evidence` and `current` over several accessions
/// when any line failed. `Some(EXIT_UNTRUSTED_SIGNER)` is `check` or
/// `vouch check` that finished and did not accept the signer.
struct Report {
    text: String,
    code: Option<u8>,
}

/// Route the verbs that report per-id, and hand the rest to [`finish`].
fn dispatch(args: Vec<String>) -> Result<Report, String> {
    // Version and help are answered before the store is resolved, so they
    // work on a machine that has no store yet. They count only in flag
    // position: `--excerpt --help` is an excerpt, not a request for help.
    let split = split_argv(&args);
    if split.version {
        return Ok(Report {
            text: format!(
                "deedar {}
",
                env!("CARGO_PKG_VERSION")
            ),
            code: None,
        });
    }
    if split.help {
        return Ok(Report {
            text: help_text(&split.rest),
            code: None,
        });
    }
    // No verb, `help`, and an unknown verb are pages. Resolving the store
    // first would refuse a machine that has no store yet, or make a
    // directory for a command that has nothing to do there.
    if split.url_error.is_none() {
        if !split.rest.iter().any(|arg| !arg.starts_with('-')) {
            return Err(usage().trim_end().to_string());
        }
        if let Some(verb) = split.rest.first().map(String::as_str) {
            if verb == "help" {
                let topic: Vec<String> = split.rest.iter().skip(1).cloned().collect();
                return Ok(Report {
                    text: help_text(&topic),
                    code: None,
                });
            }
            if !is_verb(verb) {
                return Err(format!("unknown command {verb}; `deedar --help`"));
            }
            if verb == "log" && split.rest.len() == 1 {
                eprintln!("deedar: {}", log_needs_a_command());
                return Ok(Report {
                    text: String::new(),
                    code: Some(EXIT_USAGE),
                });
            }
            // Store-free cryptographic verification / cosigning verbs work even
            // when no store exists yet.
            if matches!(
                verb,
                "cosign" | "verify-checkpoint" | "check-equivocation" | "verify-dsse"
            ) {
                let url = take_url(&args).ok().map(|(u, _)| u);
                let (text, code) = match verb {
                    "cosign" => succeeded(cmd_cosign(&split.rest[1..]))?,
                    "verify-checkpoint" => {
                        succeeded(cmd_verify_checkpoint(url.as_deref(), &split.rest[1..]))?
                    }
                    "check-equivocation" => cmd_check_equivocation(&split.rest[1..])?,
                    "verify-dsse" => succeeded(cmd_verify_dsse(url.as_deref(), &split.rest[1..]))?,
                    _ => unreachable!(),
                };
                return Ok(Report { text, code });
            }
        }
    }
    let (url, rest) = take_url(&args)?;
    if let Some(dir) = no_store_yet(&url, &rest) {
        let note = format!(
            "no store at {} yet; `deedar create --help` shows how to make the first deed, \
             and create makes the store",
            dir.display()
        );
        // An empty list is the answer for a store with no deeds; every other
        // read needs a deed that is not there. A bad flag is refused first,
        // in the same words as when the store is there. The accession named
        // by `--since` is not resolved here: there is no store to read.
        if rest.first().map(String::as_str) == Some("list") {
            parse_list_query(&rest[1..])?;
            eprintln!("deedar: {note}");
            return Ok(Report {
                text: String::new(),
                code: None,
            });
        }
        return Err(note);
    }
    if rest.first().map(String::as_str) == Some("evidence") && is_many(&rest[1..]) {
        return evidence_many(&url, &rest[1..]);
    }
    if rest.first().map(String::as_str) == Some("current") && is_many(&rest[1..]) {
        return current_many(&url, &rest[1..]);
    }
    finish(args).map(|(text, code)| Report { text, code })
}

/// The text of a finished command. Tests that only read the report use this.
/// [`dispatch`] keeps the status, including [`deedar::EXIT_UNTRUSTED_SIGNER`].
#[cfg(test)]
fn run(args: Vec<String>) -> Result<String, String> {
    finish(args).map(|(text, _code)| text)
}

/// A finished command whose status is success.
fn succeeded(result: Result<String, String>) -> Result<(String, Option<u8>), String> {
    result.map(|text| (text, None))
}

/// Whether an `evidence` call names more than one deed; `-` reads ids from
/// stdin, one per line. A bare call is an error, not a wait on a terminal.
fn is_many(args: &[String]) -> bool {
    args.len() > 1 || args.first().is_some_and(|a| a == "-")
}

/// Check every named deed, one line each; one failure fails the list.
fn ids_from(args: &[String], verb: &str) -> Result<Vec<String>, String> {
    let ids: Vec<String> = if args.first().is_some_and(|a| a == "-") {
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)
            .map_err(|e| format!("read ids from stdin: {e}"))?;
        buf.split_whitespace().map(str::to_string).collect()
    } else {
        args.to_vec()
    };
    if ids.is_empty() {
        return Err(format!("{verb} - read no ids"));
    }
    Ok(ids)
}

/// Follow every named deed to the tip of its supersede chain; non-zero when
/// any is stale or missing, so a hook can gate on it.
fn current_many(url: &str, args: &[String]) -> Result<Report, String> {
    let ids = ids_from(args, "current")?;
    let mut client = open_client(url)?;
    let mut text = String::new();
    let mut stale = 0usize;
    for raw in &ids {
        match resolve_id(&mut client, url, raw) {
            Ok(id) => match client.current(&id) {
                Ok(tip) => {
                    if tip.id.to_string() == id.to_string() {
                        text.push_str(&format!("{id} current\n"));
                    } else {
                        stale += 1;
                        text.push_str(&format!("{id} SUPERSEDED by {}\n", tip.id));
                    }
                }
                // The accession was there. A later miss is about the chain,
                // not about the name the seat typed. A fork or a cycle is
                // still an answer.
                Err(e) => {
                    let msg = e.to_string();
                    if let Some(lines) = current_note(&msg) {
                        text.push_str(&lines);
                    } else {
                        stale += 1;
                        text.push_str(&format!("{raw} FAILED: {msg}\n"));
                    }
                }
            },
            Err(e) => {
                stale += 1;
                text.push_str(&format!("{raw} FAILED: {e}\n"));
            }
        }
    }
    text.push_str(&format!("{} of {} current\n", ids.len() - stale, ids.len()));
    Ok(Report {
        code: (stale != 0).then_some(EXIT_FAILED),
        text,
    })
}

/// Stdout for a fork or a cycle, and one stderr line that names it.
///
/// `current` carries these as `invalid body: fork <ids>` or
/// `invalid body: cycle <ids>`, in accession order. The graph is odd
/// and the answer is still those ids, so the command exits 0. Any other
/// error is left to the caller.
fn current_note(err: &str) -> Option<String> {
    let rest = err.strip_prefix("invalid body: ")?;
    let (kind, names) = rest.split_once(' ')?;
    if (kind != "fork" && kind != "cycle") || names.is_empty() {
        return None;
    }
    eprintln!("deedar: warning: {kind} {names}");
    let mut out = String::new();
    for id in names.split_whitespace() {
        out.push_str("id=");
        out.push_str(id);
        out.push('\n');
    }
    Some(out)
}

fn evidence_many(url: &str, args: &[String]) -> Result<Report, String> {
    let ids = ids_from(args, "evidence")?;
    let mut client = open_client(url)?;
    let mut text = String::new();
    let mut verified = 0usize;
    for raw in &ids {
        match resolve_id(&mut client, url, raw) {
            Ok(id) => match client.evidence(&id) {
                Ok(ev) => {
                    verified += 1;
                    text.push_str(&format!("{} ok\n", ev.deed_id));
                }
                // The accession was there. A later miss is a source or a
                // byte check, and renaming it would hide which one.
                Err(e) => text.push_str(&format!("{raw} FAILED: {e}\n")),
            },
            // The id as the caller wrote it, not as the store would spell it:
            // an id that does not resolve has no other spelling, and the
            // caller has to find this one in whatever cited it.
            Err(e) => text.push_str(&format!("{raw} FAILED: {e}\n")),
        }
    }
    text.push_str(&format!("{verified} of {} verified\n", ids.len()));
    Ok(Report {
        code: (verified != ids.len()).then_some(EXIT_FAILED),
        text,
    })
}

/// Sign a satchel's manifest, or check the signature on one against the
/// store's signer list. Without a list, the weaker answer is reported as such.
fn cmd_vouch(url: &str, args: &[String]) -> Result<(String, Option<u8>), String> {
    let dir = deedar::store_dir(url).map_err(|e| e.to_string())?;
    match args.first().map(String::as_str) {
        Some("sign") => {
            let path = PathBuf::from(args.get(1).ok_or("vouch sign needs a file")?);
            let out = deedar::vouch::sign(&path).map_err(|e| show_store_err(&e))?;
            Ok((format!("{}\n", out.display()), None))
        }
        Some("check") => {
            let path = PathBuf::from(args.get(1).ok_or("vouch check needs a file")?);
            let policy = deedar::Policy::read(&dir).map_err(|e| e.to_string())?;
            let checked =
                deedar::vouch::check(&path, &policy.signers).map_err(|e| e.to_string())?;
            let code = checked.warning().map(|line| {
                eprintln!("{line}");
                deedar::EXIT_UNTRUSTED_SIGNER
            });
            Ok((checked.render(), code))
        }
        Some(other) => Err(format!(
            "unknown vouch command {other}; vouch takes sign FILE or check FILE"
        )),
        None => Err("vouch takes sign FILE or check FILE".into()),
    }
}

/// Emit a C2SP `tlog-checkpoint` signed note over the current Merkle log head.
fn cmd_checkpoint(client: &Client, args: &[String]) -> Result<String, String> {
    let mut origin = "deedar.local/log".to_string();
    let mut signer = "deedar.local".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--origin" => {
                i += 1;
                origin = args
                    .get(i)
                    .ok_or("checkpoint: --origin needs a value")?
                    .clone();
            }
            "--signer" => {
                i += 1;
                signer = args
                    .get(i)
                    .ok_or("checkpoint: --signer needs a value")?
                    .clone();
            }
            other => return Err(format!("checkpoint: unknown argument {other:?}")),
        }
        i += 1;
    }
    let cp = client
        .signed_checkpoint(&origin, &signer)
        .map_err(|e| show_store_err(&e))?;
    Ok(cp.render())
}

/// Append a C2SP `tlog-cosignature@v1` witness signature to a checkpoint file.
fn cmd_cosign(args: &[String]) -> Result<String, String> {
    let mut file: Option<PathBuf> = None;
    let mut name: Option<String> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut unix_time: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--name" => {
                i += 1;
                name = Some(args.get(i).ok_or("cosign: --name needs a value")?.clone());
            }
            "--key-file" => {
                i += 1;
                key_file = Some(PathBuf::from(
                    args.get(i).ok_or("cosign: --key-file needs a path")?,
                ));
            }
            "--time" => {
                i += 1;
                let raw = args.get(i).ok_or("cosign: --time needs a unix timestamp")?;
                unix_time = Some(
                    raw.parse()
                        .map_err(|_| format!("cosign: bad time {raw:?}"))?,
                );
            }
            flag if flag.starts_with("--") => return Err(format!("cosign: unknown flag {flag}")),
            path if file.is_none() => file = Some(PathBuf::from(path)),
            other => return Err(format!("cosign: unexpected argument {other:?}")),
        }
        i += 1;
    }
    let file = file.ok_or("cosign needs a checkpoint FILE")?;
    let name = name.ok_or("cosign needs --name WITNESS")?;
    let key = match key_file {
        Some(path) => deedar::load_seed_file(&path).map_err(|e| e.to_string())?,
        None => deedar::load_host_signing_key()
            .map_err(|e| show_store_err(&e))?
            .ok_or("cosign needs --key-file PATH or DEEDAR_HOST_SIGNING_KEY")?,
    };
    let ts = unix_time.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    });
    let text = std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    let cp = deedar::Checkpoint::parse(&text).map_err(|e| e.to_string())?;
    let cosigned = deedar::cosign_checkpoint(&cp, &name, &key, ts).map_err(|e| e.to_string())?;
    Ok(cosigned.render())
}

fn parse_named_key(raw: &str, flag: &str) -> Result<(String, [u8; 32]), String> {
    let (name, hex) = raw
        .split_once(':')
        .ok_or_else(|| format!("{flag} expects NAME:HEX"))?;
    let key = deedar::parse_ed25519_pubkey_hex(hex)
        .ok_or_else(|| format!("{flag}: invalid 64-hex Ed25519 key for {name}"))?;
    Ok((name.to_string(), key))
}

/// Verify a C2SP checkpoint against trusted log keys and k-of-n witnesses.
fn cmd_verify_checkpoint(url: Option<&str>, args: &[String]) -> Result<String, String> {
    let mut file: Option<PathBuf> = None;
    let mut log_keys: Vec<(String, [u8; 32])> = Vec::new();
    let mut witness_keys: Vec<(String, [u8; 32])> = Vec::new();
    let mut quorum: usize = 0;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("verify-checkpoint: --key needs NAME:HEX")?;
                log_keys.push(parse_named_key(raw, "--key")?);
            }
            "--witness" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("verify-checkpoint: --witness needs NAME:HEX")?;
                witness_keys.push(parse_named_key(raw, "--witness")?);
            }
            "--quorum" => {
                i += 1;
                let raw = args.get(i).ok_or("verify-checkpoint: --quorum needs N")?;
                quorum = raw
                    .parse()
                    .map_err(|_| format!("verify-checkpoint: bad quorum {raw:?}"))?;
            }
            "--json" => json = true,
            flag if flag.starts_with("--") => {
                return Err(format!("verify-checkpoint: unknown flag {flag}"))
            }
            path if file.is_none() => file = Some(PathBuf::from(path)),
            other => return Err(format!("verify-checkpoint: unexpected argument {other:?}")),
        }
        i += 1;
    }
    let file = file.ok_or("verify-checkpoint needs a checkpoint FILE")?;
    let text = std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    let cp = deedar::Checkpoint::parse(&text).map_err(|e| e.to_string())?;
    if log_keys.is_empty() {
        if let Some(u) = url {
            if let Ok(dir) = deedar::store_dir(u) {
                if let Ok(policy) = deedar::Policy::read(&dir) {
                    for k in policy.signers {
                        for sig in &cp.signatures {
                            if !sig.is_cosignature_v1() {
                                log_keys.push((sig.name.clone(), k));
                            }
                        }
                    }
                }
            }
        }
    }
    let verified = deedar::verify_checkpoint(&cp, &log_keys, &witness_keys, quorum)
        .map_err(|e| e.to_string())?;
    if json {
        return serde_json::to_string_pretty(&verified)
            .map(|s| format!("{s}\n"))
            .map_err(|e| e.to_string());
    }
    Ok(format!(
        "ok origin={} size={} root={} log_signers={} witnesses={}\n",
        verified.origin,
        verified.size,
        verified.root_hex,
        verified.verified_log_signers.len(),
        verified.verified_witnesses.len()
    ))
}

/// Compare two C2SP checkpoints for split-view or rewrite equivocation.
fn cmd_check_equivocation(args: &[String]) -> Result<(String, Option<u8>), String> {
    let mut files: Vec<PathBuf> = Vec::new();
    let mut bridge_path: Option<PathBuf> = None;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bridge" => {
                i += 1;
                bridge_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("check-equivocation: --bridge needs a file")?,
                ));
            }
            "--json" => json = true,
            flag if flag.starts_with("--") => {
                return Err(format!("check-equivocation: unknown flag {flag}"))
            }
            path => files.push(PathBuf::from(path)),
        }
        i += 1;
    }
    if files.len() != 2 {
        return Err("check-equivocation needs FILE_A FILE_B [--bridge FILE]".into());
    }
    let text_a =
        std::fs::read_to_string(&files[0]).map_err(|e| format!("{}: {e}", files[0].display()))?;
    let text_b =
        std::fs::read_to_string(&files[1]).map_err(|e| format!("{}: {e}", files[1].display()))?;
    let cp_a = deedar::Checkpoint::parse(&text_a).map_err(|e| e.to_string())?;
    let cp_b = deedar::Checkpoint::parse(&text_b).map_err(|e| e.to_string())?;
    let bridge = match bridge_path {
        Some(path) => {
            let text =
                std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            Some(deedar::Bridge::parse(&text).map_err(|e| e.to_string())?)
        }
        None => None,
    };
    let verdict = deedar::detect_equivocation(&cp_a, &cp_b, bridge.as_ref());
    let code = match &verdict {
        deedar::EquivocationVerdict::Consistent { .. } => None,
        _ => Some(EXIT_FAILED),
    };
    let out = if json {
        serde_json::to_string_pretty(&verdict)
            .map(|s| format!("{s}\n"))
            .map_err(|e| e.to_string())?
    } else {
        match &verdict {
            deedar::EquivocationVerdict::Consistent {
                origin,
                from_size,
                to_size,
            } => format!("consistent origin={origin} from={from_size} to={to_size}\n"),
            deedar::EquivocationVerdict::DifferentOrigin { origin_a, origin_b } => {
                format!("different-origin a={origin_a} b={origin_b}\n")
            }
            deedar::EquivocationVerdict::NeedsConsistencyProof {
                origin,
                from_size,
                to_size,
            } => format!(
                "needs-consistency-proof origin={origin} from={from_size} to={to_size}\n"
            ),
            deedar::EquivocationVerdict::Equivocation {
                origin,
                reason,
                size_a,
                root_a,
                size_b,
                root_b,
            } => format!(
                "EQUIVOCATION origin={origin} reason={reason} a={size_a}:{root_a} b={size_b}:{root_b}\n"
            ),
        }
    };
    Ok((out, code))
}

/// Emit or cosign a DSSE v1 envelope wrapping an in-toto Statement v1 / SLSA Provenance v1.
fn cmd_attest(client: &mut Client, url: &str, args: &[String]) -> Result<String, String> {
    let mut id_raw: Option<String> = None;
    let mut builder = "https://leidarljos.github.io/deedar/builder/v1".to_string();
    let mut out_path: Option<PathBuf> = None;
    let mut cosign_file: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--builder" => {
                i += 1;
                builder = args.get(i).ok_or("attest: --builder needs a URI")?.clone();
            }
            "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(
                    args.get(i).ok_or("attest: --out needs a path")?,
                ));
            }
            "--cosign" => {
                i += 1;
                cosign_file = Some(PathBuf::from(
                    args.get(i).ok_or("attest: --cosign needs a DSSE file")?,
                ));
            }
            "--key-file" => {
                i += 1;
                key_file = Some(PathBuf::from(
                    args.get(i).ok_or("attest: --key-file needs a path")?,
                ));
            }
            flag if flag.starts_with("--") => return Err(format!("attest: unknown flag {flag}")),
            raw if id_raw.is_none() => id_raw = Some(raw.to_string()),
            other => return Err(format!("attest: unexpected argument {other:?}")),
        }
        i += 1;
    }

    let env = if let Some(path) = cosign_file {
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut env: deedar::DsseEnvelope =
            serde_json::from_str(&text).map_err(|e| format!("attest: invalid DSSE JSON: {e}"))?;
        let key = match key_file {
            Some(kf) => deedar::load_seed_file(&kf).map_err(|e| e.to_string())?,
            None => deedar::load_host_signing_key()
                .map_err(|e| show_store_err(&e))?
                .ok_or("attest --cosign needs --key-file PATH or DEEDAR_HOST_SIGNING_KEY")?,
        };
        deedar::cosign_dsse(&mut env, &key).map_err(|e| e.to_string())?;
        env
    } else {
        let raw = id_raw.ok_or("attest needs a deed ID or --cosign FILE")?;
        let id = resolve_id(client, url, &raw)?;
        client
            .attest_slsa(&id, &builder)
            .map_err(|e| show_store_err(&e))?
    };

    let rendered = format!(
        "{}\n",
        serde_json::to_string_pretty(&env).map_err(|e| e.to_string())?
    );
    if let Some(dest) = out_path {
        std::fs::write(&dest, &rendered).map_err(|e| format!("{}: {e}", dest.display()))?;
        return Ok(format!("{}\n", dest.display()));
    }
    Ok(rendered)
}

/// Verify a DSSE v1 envelope against k-of-n distinct trusted Ed25519 keys.
fn cmd_verify_dsse(url: Option<&str>, args: &[String]) -> Result<String, String> {
    let mut file: Option<PathBuf> = None;
    let mut keys: std::collections::BTreeSet<[u8; 32]> = std::collections::BTreeSet::new();
    let mut threshold: usize = 1;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key" => {
                i += 1;
                let raw = args.get(i).ok_or("verify-dsse: --key needs HEX")?;
                let k = deedar::parse_ed25519_pubkey_hex(raw)
                    .ok_or_else(|| format!("verify-dsse: invalid Ed25519 key {raw:?}"))?;
                keys.insert(k);
            }
            "--threshold" => {
                i += 1;
                let raw = args.get(i).ok_or("verify-dsse: --threshold needs N")?;
                threshold = raw
                    .parse()
                    .map_err(|_| format!("verify-dsse: bad threshold {raw:?}"))?;
            }
            "--json" => json = true,
            flag if flag.starts_with("--") => {
                return Err(format!("verify-dsse: unknown flag {flag}"))
            }
            path if file.is_none() => file = Some(PathBuf::from(path)),
            other => return Err(format!("verify-dsse: unexpected argument {other:?}")),
        }
        i += 1;
    }
    let file = file.ok_or("verify-dsse needs a DSSE FILE")?;
    if keys.is_empty() {
        if let Some(u) = url {
            if let Ok(dir) = deedar::store_dir(u) {
                if let Ok(policy) = deedar::Policy::read(&dir) {
                    keys.extend(policy.signers);
                }
            }
        }
    }
    let text = std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    let env: deedar::DsseEnvelope =
        serde_json::from_str(&text).map_err(|e| format!("verify-dsse: invalid DSSE JSON: {e}"))?;
    let verified =
        deedar::verify_dsse_threshold(&env, &keys, threshold).map_err(|e| e.to_string())?;
    if json {
        let signers: Vec<String> = verified
            .verified_signers
            .iter()
            .map(|k| deedar::log::hex(k))
            .collect();
        let payload_json: serde_json::Value = serde_json::from_slice(&verified.payload)
            .unwrap_or_else(|_| {
                serde_json::Value::String(String::from_utf8_lossy(&verified.payload).into_owned())
            });
        let doc = serde_json::json!({
            "ok": true,
            "payloadType": verified.payload_type,
            "verifiedSigners": signers,
            "threshold": threshold,
            "totalSignatures": verified.total_signatures,
            "payload": payload_json,
        });
        return serde_json::to_string_pretty(&doc)
            .map(|s| format!("{s}\n"))
            .map_err(|e| e.to_string());
    }
    Ok(format!(
        "ok payloadType={} verified={}/{} threshold={}\n",
        verified.payload_type,
        verified.verified_signers.len(),
        verified.total_signatures,
        threshold
    ))
}

/// Walk transitive provenance (`sources` and `supersedes`) from a deed.
fn cmd_lineage(
    client: &mut Client,
    url: &str,
    args: &[String],
) -> Result<(String, Option<u8>), String> {
    let mut id_raw: Option<String> = None;
    let mut verify = false;
    let mut dot = false;
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--verify" => verify = true,
            "--dot" => dot = true,
            "--json" => json = true,
            flag if flag.starts_with("--") => return Err(format!("lineage: unknown flag {flag}")),
            raw if id_raw.is_none() => id_raw = Some(raw.to_string()),
            other => return Err(format!("lineage: unexpected argument {other:?}")),
        }
    }
    let raw = id_raw.ok_or("lineage needs a deed ID")?;
    let id = resolve_id(client, url, &raw)?;
    let graph = client
        .build_lineage(&id, verify)
        .map_err(|e| e.to_string())?;
    let code = (verify && !graph.all_verified).then_some(EXIT_FAILED);
    let out = if json {
        serde_json::to_string_pretty(&graph)
            .map(|s| format!("{s}\n"))
            .map_err(|e| e.to_string())?
    } else if dot {
        graph.render_dot()
    } else {
        graph.render_text()
    };
    Ok((out, code))
}

/// Check deeds somebody else handed over, with no store: every receipt against
/// the head in the bag. With `--since KEPT`, also that this log is the one
/// whose head the receiver kept last time, grown, by the bridge the bag
/// carries. With `--keep FILE`, record this bag's head for next time.
fn cmd_check(url: &str, args: &[String]) -> Result<(String, Option<u8>), String> {
    let mut dir: Option<PathBuf> = None;
    let mut since: Option<PathBuf> = None;
    let mut bridge_at: Option<PathBuf> = None;
    let mut keep: Option<PathBuf> = None;
    let mut at = 0;
    while at < args.len() {
        let flag = args[at].as_str();
        let slot = match flag {
            "--since" => Some(&mut since),
            "--bridge" => Some(&mut bridge_at),
            "--keep" => Some(&mut keep),
            _ => None,
        };
        if let Some(slot) = slot {
            at += 1;
            let value = args.get(at).ok_or_else(|| format!("{flag} needs a file"))?;
            *slot = Some(PathBuf::from(value));
        } else if dir.is_none() {
            dir = Some(PathBuf::from(flag));
        } else {
            return Err(format!("check takes one directory, and also got {flag:?}"));
        }
        at += 1;
    }
    let dir = dir.ok_or("check needs a satchel directory")?;

    // The reader's signer list, from their own store; none means the weaker answer.
    let accept = deedar::store_dir(url)
        .ok()
        .and_then(|dir| deedar::Policy::read(&dir).ok())
        .map(|policy| policy.signers)
        .unwrap_or_default();
    let done = deedar::check_handover(&dir, &accept).map_err(|e| e.to_string())?;
    let code = done.warning().map(|line| {
        eprintln!("{line}");
        deedar::EXIT_UNTRUSTED_SIGNER
    });

    let mut out = String::new();
    if let Some(path) = since {
        let text = std::fs::read_to_string(&path)
            .map_err(|_| format!("no kept head at {}", path.display()))?;
        let kept = deedar::kept_head(&text).map_err(|e| e.to_string())?;
        let now = done
            .head
            .clone()
            .ok_or("no deeds travelled with this satchel, so there is no head to compare")?;
        let bridge_at = bridge_at.or_else(|| bridge_in(&dir));
        let bridge = match &bridge_at {
            Some(path) => {
                let text = std::fs::read_to_string(path)
                    .map_err(|_| format!("no bridge at {}", path.display()))?;
                Some(deedar::Bridge::parse(&text).map_err(|e| e.to_string())?)
            }
            None => None,
        };
        deedar::check_since(&kept, bridge.as_ref(), &now).map_err(|e| e.to_string())?;
        if kept == now {
            out.push_str("the log is the one you kept, with nothing added\n");
        } else {
            out.push_str(&format!(
                "the log grew from the {} entries you kept to {} without dropping or rewriting one\n",
                kept.size, now.size
            ));
        }
    }
    out.push_str(&done.render());
    if let Some(path) = keep {
        if let Some(head) = &done.head {
            std::fs::write(&path, format!("size={} root={}\n", head.size, head.root))
                .map_err(|e| format!("{}: {e}", path.display()))?;
            out.push_str(&format!(
                "kept this head in {}; pass it to --since next time\n",
                path.display()
            ));
        }
    }
    Ok((out, code))
}

/// The bridge a sender put in the bag, beside the deeds or at the top.
fn bridge_in(dir: &Path) -> Option<PathBuf> {
    [
        dir.join("bridge.txt"),
        dir.join("data").join("deeds").join("bridge.txt"),
    ]
    .into_iter()
    .find(|path| path.is_file())
}

/// Write deeds into a satchel with the inclusion proof they were logged here
/// first. One accession, several, or `-` for stdin.
fn cmd_export(client: &mut Client, url: &str, args: &[String]) -> Result<String, String> {
    let mut into: Option<PathBuf> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut at = 0;
    while at < args.len() {
        match args[at].as_str() {
            "--into" => {
                at += 1;
                into = Some(PathBuf::from(
                    args.get(at).ok_or("--into needs a directory")?,
                ));
            }
            other => rest.push(other.to_string()),
        }
        at += 1;
    }
    let into = into.ok_or("export needs --into DIR")?;
    let ids = ids_from(&rest, "export")?;
    // Names resolve first; the exporter then borrows the store and reads the
    // log once for the whole list.
    let mut resolved = Vec::with_capacity(ids.len());
    for raw in &ids {
        resolved.push((raw.clone(), resolve_id(client, url, raw)));
    }
    let exporter = client.exporter().map_err(|e| e.to_string())?;
    let mut wrote = 0usize;
    let mut refused = Vec::new();
    for (raw, id) in resolved {
        match id.and_then(|id| exporter.export(&id, &into).map_err(|e| e.to_string())) {
            Ok(files) => wrote += files.len(),
            Err(e) => refused.push(format!("{raw}\t{e}")),
        }
    }
    if refused.is_empty() {
        return Ok(format!("exported {} deeds, {wrote} files\n", ids.len()));
    }
    // Asked for and not supplied is the receiver's problem to know about, so
    // it leaves on the error channel rather than in a line they have to spot.
    Err(format!(
        "{} of {} could not be exported:\n{}\n",
        refused.len(),
        ids.len(),
        refused.join("\n")
    ))
}

/// Check a satchel, then add its deeds to this store with the receipt fields
/// they travelled with. `--allow-unsigned-head` takes a head this store did
/// not accept, whether the signature is missing or by a key the layout does
/// not list. `attestation = required` still imports, and warns.
fn cmd_import(client: &mut Client, args: &[String]) -> Result<String, String> {
    let mut bag: Option<PathBuf> = None;
    let mut unsigned = UnsignedHead::Refuse;
    for arg in args {
        match arg.as_str() {
            "--allow-unsigned-head" => unsigned = UnsignedHead::Allow,
            flag if flag.starts_with("--") => return Err(format!("unknown import flag {flag}")),
            dir if bag.is_none() => bag = Some(PathBuf::from(dir)),
            other => {
                return Err(format!(
                    "import takes one directory, and also got {other:?}"
                ))
            }
        }
    }
    let bag = bag.ok_or("import needs a satchel directory")?;
    let done = client
        .import_handover(&bag, unsigned)
        .map_err(|e| e.to_string())?;
    Ok(done.render())
}

/// The append-only log: `head` to keep, `prove` for one deed, `bridge` from a
/// kept head to this one, `audit` of the log against the shelves.
fn cmd_log(client: &mut Client, url: &str, args: &[String]) -> Result<String, String> {
    match args.first().map(String::as_str) {
        None => Err(log_needs_a_command()),
        Some("head") => {
            // Signed when this store holds a key, because the head is the one
            // thing a reader keeps between visits and an unsigned one is two
            // numbers they were handed.
            if let Some(signed) = client.signed_head().map_err(|e| e.to_string())? {
                return Ok(signed.render());
            }
            let head = client.log_head().map_err(|e| e.to_string())?;
            Ok(format!("size={} root={}\n", head.size, head.root))
        }
        Some("list") => {
            let entries = client.log_entries().map_err(|e| e.to_string())?;
            let mut out = String::new();
            for (at, entry) in entries.iter().enumerate() {
                out.push_str(&format!(
                    "{at}\t{}\t{}\t{}\n",
                    entry.id, entry.digest, entry.unix_time
                ));
            }
            Ok(out)
        }
        Some("prove") => {
            let raw = args.get(1).ok_or("log prove needs an id")?;
            let id = resolve_id(client, url, raw)?;
            // The same record an export writes beside a deed, so what is shown
            // here and what travels are one format and one checker.
            Ok(client.receipt(&id).map_err(|e| e.to_string())?.render())
        }
        Some("bridge") => {
            let from: usize = args
                .get(1)
                .ok_or("log bridge needs the size of the head the reader already holds")?
                .parse()
                .map_err(|_| "log bridge takes a size".to_string())?;
            Ok(client.bridge(from).map_err(|e| e.to_string())?.render())
        }
        Some("audit") => {
            let audit = client.log_audit().map_err(|e| e.to_string())?;
            if audit.is_clean() {
                return Ok(format!("ok {} logged and served\n", audit.logged));
            }
            let mut out = String::new();
            for row in &audit.missing {
                out.push_str(&format!("missing {}\t{}\n", row.id, row.why));
            }
            for row in &audit.unreadable {
                out.push_str(&format!("unreadable {}\t{}\n", row.id, row.why));
            }
            for id in &audit.unlogged {
                out.push_str(&format!("unlogged {id}\n"));
            }
            // Behind the log, not tampered with: say so.
            if audit.backfill_settles_it() {
                let older = if audit.predates_the_log() {
                    "this store predates the log"
                } else {
                    "this store fell behind the log"
                };
                out.push_str(&format!(
                    "nothing is missing and {} deeds are unlogged: {older}. \
                     `deedar log backfill` writes what is on the shelves, dated from the \
                     evidence where there is one.\n",
                    audit.unlogged.len()
                ));
            }
            Err(out)
        }
        Some("backfill") => {
            let added = client.log_backfill().map_err(|e| e.to_string())?;
            Ok(format!(
                "logged {} deeds already on the shelves\n",
                added.len()
            ))
        }
        Some(other) => Err(format!("unknown log command {other}; {LOG_TAKES}")),
    }
}

/// `deedar log` alone. Which of its commands was meant is not a guess to make
/// for the seat: `head` is one of six, and `backfill` writes.
fn log_needs_a_command() -> String {
    format!("log needs a command; {LOG_TAKES}; `deedar log --help`")
}

fn finish(args: Vec<String>) -> Result<(String, Option<u8>), String> {
    let split = split_argv(&args);
    if let Some(err) = split.url_error {
        return Err(err.to_string());
    }
    // A missing verb is the usage page. Opening the store first would make
    // a directory for a command that has nothing to do there.
    if !split.rest.iter().any(|arg| !arg.starts_with('-')) {
        return Err(usage().trim_end().to_string());
    }
    let (url, rest) = take_url(&args)?;
    // `url` names the store this command resolved and has nothing to read in
    // it, so it does not open it: opening makes a store that is not there.
    if rest.first().map(String::as_str) == Some("url") {
        return succeeded(Ok(format!(
            "{}\n",
            StoreUrl::parse(&url).map_err(|e| e.to_string())?.as_url()
        )));
    }
    // Before open: open is what creates the directory.
    let created_seat = creating_the_seat_store(&args, &rest);
    let mut client = open_client(&url)?;
    match rest.first().map(String::as_str) {
        Some("host") if rest.get(1).map(String::as_str) == Some("accept") => {
            let layout = client.dir().join("layout");
            succeeded(match client.accept_host_signer().map_err(|e| e.to_string())? {
                None => Err(
                    "host key: none; set DEEDAR_HOST_SIGNING_KEY to a 32-byte seed, \
                     or to a file of those bytes (`head -c 32 /dev/urandom > host.key`)"
                        .into(),
                ),
                Some((public, true)) => Ok(format!(
                    "host key: {public}, added as a signer to {}\n",
                    layout.display()
                )),
                Some((public, false)) => Ok(format!(
                    "host key: {public}, already a signer {} lists\n",
                    layout.display()
                )),
            })
        }
        Some("host") if rest.len() > 1 => Err(format!(
            "host takes `accept` or nothing, not `{}`; `deedar host` says whether the layout lists the key",
            rest[1]
        )),
        Some("host") => {
            let layout = client.dir().join("layout");
            succeeded(match (client.signer_public(), client.unaccepted_signer()) {
                (None, _) => Ok("host key: none; deeds carry no host signature\n".into()),
                (Some(public), None) => Ok(format!(
                    "host key: {public}, a signer {} lists\n",
                    layout.display()
                )),
                (Some(_), Some(public)) => Err(format!(
                    "host key {public} is not a signer {} lists; deeds signed now fail \
                     evidence until it carries `signer = {public}`; `deedar host accept` adds it",
                    layout.display()
                )),
            })
        }
        Some("create") => {
            if created_seat {
                say_store_created(client.dir());
            }
            let made = cmd_create(&mut client, &rest[1..]);
            if made.is_ok() {
                if let Some(public) = client.unaccepted_signer() {
                    eprintln!("{}", unaccepted_signer_warning(&public, client.dir()));
                }
            }
            succeeded(made)
        }
        Some("get") => {
            let raw = rest.get(1).ok_or("get needs an id")?;
            let id = resolve_id(&mut client, &url, raw)?;
            let d = client.get(&id).map_err(|e| e.to_string())?;
            succeeded(Ok(format_one(&d)))
        }
        Some("list") => succeeded(cmd_list(&mut client, &url, &rest[1..])),
        Some("trail") => {
            let raw = rest.get(1).ok_or("trail needs an id")?;
            let id = resolve_id(&mut client, &url, raw)?;
            let rows = client.trail(&id).map_err(|e| e.to_string())?;
            succeeded(Ok(format_list(&rows)))
        }
        Some("evidence") => {
            let raw = rest.get(1).ok_or("evidence needs an id")?;
            let id = resolve_id(&mut client, &url, raw)?;
            let ev = client.evidence(&id).map_err(|e| e.to_string())?;
            succeeded(Ok(format!(
                "id={} ok\nproducedBy={} {}\ntime={}\n",
                ev.deed_id,
                ev.produced_by.agent_id,
                ev.produced_by.activity_id.as_deref().unwrap_or("-"),
                ev.unix_time,
            )))
        }
        Some("delete") => {
            let raw = rest.get(1).ok_or("delete needs an id")?;
            let id = resolve_id(&mut client, &url, raw)?;
            client.delete(&id).map_err(|e| e.to_string())?;
            succeeded(Ok(format!("deleted {id}\n")))
        }
        Some("leave") => {
            let raw = rest.get(1).ok_or("leave needs an id")?;
            let id = resolve_id(&mut client, &url, raw)?;
            let dest = PathBuf::from(rest.get(2).ok_or("leave needs a dest dir")?);
            let out = client.leave(&id, &dest).map_err(|e| e.to_string())?;
            succeeded(Ok(format!("{}\n", out.display())))
        }
        Some("timestamp") => {
            let raw = rest.get(1).ok_or("timestamp needs an id")?;
            let id = resolve_id(&mut client, &url, raw)?;
            let path = client.timestamp(&id).map_err(|e| e.to_string())?;
            // A `.tsq` on the success path is the query saved because no
            // authority was configured. A timeout is an error and already
            // names the file.
            let line = if path.extension().is_some_and(|ext| ext == "tsq") {
                format!(
                    "timestamp {}; DEEDAR_TSA is unset, so this file is the query. \
                     Set DEEDAR_TSA to an RFC 3161 URL to write a .tsr\n",
                    path.display()
                )
            } else {
                format!("timestamp {}\n", path.display())
            };
            succeeded(Ok(line))
        }
        Some("current") => {
            let raw = rest.get(1).ok_or("current needs an id")?;
            let id = resolve_id(&mut client, &url, raw)?;
            succeeded(match client.current(&id) {
                Ok(d) => Ok(format_one(&d)),
                Err(e) => {
                    let msg = e.to_string();
                    current_note(&msg).ok_or(msg)
                }
            })
        }
        Some("log") => succeeded(cmd_log(&mut client, &url, &rest[1..])),
        Some("export") => succeeded(cmd_export(&mut client, &url, &rest[1..])),
        Some("import") => {
            if created_seat {
                say_store_created(client.dir());
            }
            succeeded(cmd_import(&mut client, &rest[1..]))
        }
        Some("check") => cmd_check(&url, &rest[1..]),
        Some("vouch") => cmd_vouch(&url, &rest[1..]),
        Some("checkpoint") => succeeded(cmd_checkpoint(&client, &rest[1..])),
        Some("cosign") => succeeded(cmd_cosign(&rest[1..])),
        Some("verify-checkpoint") => succeeded(cmd_verify_checkpoint(Some(&url), &rest[1..])),
        Some("check-equivocation") => cmd_check_equivocation(&rest[1..]),
        Some("attest") => succeeded(cmd_attest(&mut client, &url, &rest[1..])),
        Some("verify-dsse") => succeeded(cmd_verify_dsse(Some(&url), &rest[1..])),
        Some("lineage") => cmd_lineage(&mut client, &url, &rest[1..]),
        Some("migrate") => {
            client.migrate().map_err(|e| e.to_string())?;
            succeeded(Ok("layout=1\n".into()))
        }
        Some("url") => succeeded(Ok(format!(
            "{}\n",
            StoreUrl::parse(&url).map_err(|e| e.to_string())?.as_url()
        ))),
        Some(other) => Err(format!("unknown command {other}; `deedar --help`")),
        None => Err(usage().trim_end().to_string()),
    }
}

fn usage() -> String {
    "usage: deedar [--url FILE] create|get|list|trail|evidence|delete|leave|timestamp|current|log|export|import|check|vouch|checkpoint|cosign|verify-checkpoint|check-equivocation|attest|verify-dsse|lineage|migrate|host|url\n\
     deedar --help            this page\n\
     deedar help              this page\n\
     deedar VERB --help       the page for one verb, with its flags\n\
     deedar help VERB         the same page\n\
     evidence, current and export take one id, several ids, or - to read them from stdin\n\
     list takes --kind KIND, --agent ID, --text WORDS, --since ID and --limit N\n\
     log takes head, list, audit, backfill, prove ID, or bridge SIZE\n\
     import takes a satchel directory, and --allow-unsigned-head for a missing or unlisted signature\n\
     check takes a satchel directory, --since KEPT_HEAD, --bridge FILE and --keep FILE; vouch takes sign FILE or check FILE\n\
     checkpoint emits a C2SP tlog-checkpoint signed note; cosign appends a C2SP witness cosignature@v1\n\
     verify-checkpoint checks log + k-of-n witness signatures; check-equivocation compares two checkpoints for split-view\n\
     attest emits a DSSE v1 / in-toto Statement v1 / SLSA Provenance v1 bundle; verify-dsse checks k-of-n signatures\n\
     lineage walks transitive sources and supersedes provenance (--verify, --dot, --json)\n\
     leave takes an id and a destination directory\n\
     timestamp writes a .tsr when DEEDAR_TSA answers, and names the .tsq when that variable is unset\n\
     host says whether the store's layout lists the host signing key, and exits 1 when it does not\n\
     host accept adds the host signing key to the layout as a signer, and leaves every other line\n\
     url prints the store this command resolved\n"
        .into()
}

/// A word the command line accepts as a verb. `help` is a page, handled
/// before the store is opened, so it is not in this list.
fn is_verb(name: &str) -> bool {
    matches!(
        name,
        "create"
            | "get"
            | "list"
            | "trail"
            | "evidence"
            | "delete"
            | "leave"
            | "timestamp"
            | "current"
            | "log"
            | "export"
            | "import"
            | "check"
            | "vouch"
            | "checkpoint"
            | "cosign"
            | "verify-checkpoint"
            | "check-equivocation"
            | "attest"
            | "verify-dsse"
            | "lineage"
            | "migrate"
            | "host"
            | "url"
    )
}

/// Help for the verb, the first word that is not a flag.
///
/// [`split_argv`] has already removed a global `--url` and its value, so
/// that value is not read as the verb: `deedar --url FILE create --help`
/// is create's page.
fn help_text(args: &[String]) -> String {
    let verb = args
        .iter()
        .map(String::as_str)
        .find(|a| !a.starts_with('-'));
    match verb {
        Some("create") => create_help(),
        Some(name) => verb_help(name).map_or_else(usage, str::to_string),
        None => usage(),
    }
}

/// The page for one verb other than `create`, which has the longer
/// [`create_help`]. Each names the arguments, what is printed, and the exit
/// status when it is not 0.
fn verb_help(verb: &str) -> Option<&'static str> {
    Some(match verb {
        "get" => {
            "deedar get ID\n\
             prints one deed, flattened, one field a line\n\
             ID is an accession; a prefix of one is refused, and the line names the match\n\
             an unknown ID or a prefix exits 1; an ambiguous prefix exits 1 and lists the matches\n"
        }
        "list" => {
            "deedar list [--kind KIND] [--agent ID] [--text WORDS] [--since ID] [--limit N]\n\
             prints every deed in accession order, one block each\n\
             --kind, --agent and --text narrow the list; those given all have to match\n\
             --since keeps the deeds after that accession; a unique prefix names it\n\
             --limit keeps the first N of the deeds that remain\n\
             an unknown or ambiguous id, or a limit that is not 1 or more, exits 1\n\
             a blank or repeated --since or --limit, or a limit that is too large, exits 1\n\
             every flag takes one value, and a repeated one exits 1\n\
             a tombstoned accession exits 1, as `get` does\n\
             a store with no deeds prints nothing\n"
        }
        "trail" => {
            "deedar trail ID\n\
             prints the deed and every input it was made from\n"
        }
        "evidence" => {
            "deedar evidence ID...\n\
             deedar evidence -\n\
             checks that the bytes of each deed are intact, and that a host sidecar, when\n\
             there is one, is signed by a key the layout lists\n\
             one ID prints id, producedBy and time\n\
             several IDs, or - to read them from stdin, print a line each and `N of M verified`\n\
             any line that failed exits 1\n"
        }
        "delete" => {
            "deedar delete ID\n\
             tombstones the deed\n"
        }
        "leave" => {
            "deedar leave ID DIR\n\
             writes a left-behind marker for a deed that moved store, under DIR\n\
             prints the path of the marker\n"
        }
        "timestamp" => {
            "deedar timestamp ID\n\
             writes a .tsr, a timestamp token over the deed, when DEEDAR_TSA is an\n\
             RFC 3161 URL that answers\n\
             with DEEDAR_TSA unset it writes the .tsq query and says so\n"
        }
        "current" => {
            "deedar current ID...\n\
             deedar current -\n\
             follows each deed to the tip of its supersede chain\n\
             one ID prints the tip deed\n\
             several IDs, or - to read them from stdin, print a line each, `SUPERSEDED by ID`\n\
             for a stale one, and `N of M current`; a stale or missing deed exits 1\n\
             a fork or a cycle in the chain prints the ids on stdout and warns on stderr\n"
        }
        "log" => {
            "deedar log head\n\
             deedar log list\n\
             deedar log audit\n\
             deedar log backfill\n\
             deedar log prove ID\n\
             deedar log bridge SIZE\n\
             head prints the size and root of the append-only log, signed when the host signs\n\
             list prints one entry a line: index, deed, digest, time\n\
             audit checks the log against the shelves, and exits 1 when they differ\n\
             backfill logs the deeds already on the shelves that the log lacks\n\
             prove ID prints the receipt that exports write beside a deed\n\
             bridge SIZE prints what joins a head of that size to this one\n\
             a bare `deedar log` is refused: it prints this list on stderr and exits 2\n"
        }
        "export" => {
            "deedar export --into DIR ID...\n\
             deedar export --into DIR -\n\
             writes each deed with its bytes, evidence and receipt into DIR, and the\n\
             signed head when the host signs\n\
             prints `exported N deeds, M files`; an ID that cannot be exported is\n\
             listed on stderr and the command exits 1\n"
        }
        "import" => {
            "deedar import DIR [--allow-unsigned-head]\n\
             checks the satchel in DIR, then adds its deeds to this store with the\n\
             receipt fields they travelled with\n\
             nothing is written unless every deed can be taken\n\
             a head that is unsigned, or signed by a key the layout does not list, is not\n\
             imported\n\
             --allow-unsigned-head takes it; when the layout says `attestation = required`\n\
             the deeds are still kept, and the command warns\n"
        }
        "check" => {
            "deedar check DIR [--since KEPT_HEAD] [--bridge FILE] [--keep FILE]\n\
             checks every receipt in the satchel in DIR against the head it carries\n\
             needs no store; the signer list is read from the store when there is one\n\
             --since FILE asks that the bag's log grew from the head kept in FILE, by\n\
             the bridge in the bag or the one --bridge names\n\
             --keep FILE records this bag's head for the next --since\n\
             a signature by a key the layout does not list warns and exits 2\n\
             a signature that does not cover the bytes exits 1\n"
        }
        "vouch" => {
            "deedar vouch sign FILE\n\
             deedar vouch check FILE\n\
             sign writes a detached Ed25519 signature beside FILE and prints its path\n\
             check verifies that signature against the signers the layout lists\n\
             a signer the layout does not list warns and exits 2\n"
        }
        "checkpoint" => {
            "deedar checkpoint [--origin NAME] [--signer NAME]\n\
             emits a C2SP tlog-checkpoint signed note over the current Merkle log head\n"
        }
        "cosign" => {
            "deedar cosign FILE --name WITNESS --key-file PATH [--time UNIX]\n\
             appends a C2SP tlog-cosignature@v1 witness signature to a checkpoint note\n"
        }
        "verify-checkpoint" => {
            "deedar verify-checkpoint FILE [--key NAME:HEX]... [--witness NAME:HEX]... [--quorum N]\n\
             verifies log and k-of-n distinct witness signatures on a C2SP checkpoint\n"
        }
        "check-equivocation" => {
            "deedar check-equivocation FILE_A FILE_B [--bridge FILE] [--json]\n\
             compares two C2SP checkpoints for split-view or rewrite equivocation\n\
             exits 1 when equivocation is detected\n"
        }
        "attest" => {
            "deedar attest ID [--builder URI] [--out FILE]\n\
             deedar attest --cosign FILE [--key-file PATH]\n\
             emits or cosigns a DSSE v1 envelope wrapping in-toto Statement v1 / SLSA Provenance v1\n"
        }
        "verify-dsse" => {
            "deedar verify-dsse FILE [--key HEX]... [--threshold N] [--json]\n\
             verifies a DSSE v1 envelope against k-of-n distinct trusted Ed25519 keys\n"
        }
        "lineage" => {
            "deedar lineage ID [--verify] [--dot] [--json]\n\
             walks transitive Source::Deed and supersedes provenance from ID\n\
             --verify cryptographically checks evidence on every reachable ancestor and exits 1 on failure\n"
        }
        "migrate" => {
            "deedar migrate\n\
             moves the store to the current layout and prints `layout=1`\n"
        }
        "host" => {
            "deedar host\n\
             deedar host accept\n\
             host says whether the layout lists the host signing key, and exits 1 when it does not\n\
             host accept adds the key to the layout as a signer and leaves every other line\n\
             accept refuses when the layout says `attestation = required`, and names the line to add\n"
        }
        "url" => {
            "deedar url\n\
             prints the store this command resolved: --url, else DEEDAR_URL, else the seat store\n"
        }
        _ => return None,
    })
}

fn create_help() -> String {
    "deedar create KIND --agent WHO [flags]\n\
     kinds: file set quote patch mailDraft clip page form table procedure event\n\
     create file wants --path FILE and --agent WHO\n\
     create set wants --member PATH (repeatable) and --agent WHO\n\
     create quote wants --excerpt TEXT and --src-url URL\n\
     create patch wants --tree TREE and --diff PATH\n\
     create mailDraft wants --message-id <local@domain>, --subject TEXT and --path FILE\n\
     create clip wants --clip-src PATH and --path FILE\n\
     create page wants --page-url URL and --snapshot FILE\n\
     create form wants --blank NAME, --field name=value and --path FILE\n\
     create table wants --measure name=value\n\
     create procedure wants --step TEXT\n\
     create event wants --title or --name, --when WHEN, --where WHERE and --who WHO\n\
     --name NAME     defaults to the kind, or to --title for an event\n\
     --path FILE     the bytes for kind file (not --field path=)\n\
     --supersedes ID the deed this one revises\n\
     the same create again prints the deed it froze and exits 0; other bytes\n\
     under the same name are refused: revise with --name NAME-v2 --supersedes ID\n\
     the last stdout line is accession=ID: cite that ID, not the file= line\n"
        .into()
}

/// An unknown kind token, the tokens that work, and the page that lists flags.
fn kind_error(raw: &str) -> String {
    let kinds = Kind::all()
        .iter()
        .map(Kind::token)
        .collect::<Vec<_>>()
        .join(" ");
    format!("invalid kind: {raw}; kinds: {kinds}; `deedar create --help`")
}

/// `--help`, `-h`, `--version`, `-V`, and boolean switches that take no value.
fn is_switch(arg: &str) -> bool {
    matches!(
        arg,
        "--help"
            | "-h"
            | "--version"
            | "-V"
            | "--allow-unsigned-head"
            | "--verify"
            | "--dot"
            | "--json"
    )
}

/// Global flags pulled off the words the verb reads.
struct SplitArgv {
    url: Option<String>,
    help: bool,
    version: bool,
    /// `--url` and its value removed. Every other word, in order.
    rest: Vec<String>,
    url_error: Option<&'static str>,
}

/// Split global flags from the words the verb itself reads.
///
/// `--url`, `--help`/`-h` and `--version`/`-V` count only in flag position:
/// before the verb, or among the verb's own flags. The word after an option
/// that takes a value stays with that option, so `--excerpt --help` is an
/// excerpt and `--name --url` is a name.
///
/// Before the verb the only option that takes a value is `--url`. An unknown
/// option there must not swallow the verb or a later `--url`. After the verb,
/// every option except [`is_switch`] takes one value: that is how create,
/// check and export are written.
fn split_argv(args: &[String]) -> SplitArgv {
    let mut url = None;
    let mut help = false;
    let mut version = false;
    let mut rest = Vec::with_capacity(args.len());
    let mut url_error = None;
    let mut verb_seen = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        // `-` is how evidence, current and export read ids from stdin.
        let flag = arg.starts_with('-') && arg != "-";
        if flag && arg == "--url" {
            match args.get(i + 1) {
                Some(value) => {
                    url = Some(value.clone());
                    i += 2;
                }
                None => {
                    url_error = Some("--url needs a value");
                    i += 1;
                }
            }
            continue;
        }
        if flag && is_switch(arg) {
            help |= arg == "--help" || arg == "-h";
            version |= arg == "--version" || arg == "-V";
            rest.push(args[i].clone());
            i += 1;
            continue;
        }
        if flag && verb_seen {
            rest.push(args[i].clone());
            i += 1;
            if i < args.len() {
                rest.push(args[i].clone());
                i += 1;
            }
            continue;
        }
        rest.push(args[i].clone());
        if !flag {
            verb_seen = true;
        }
        i += 1;
    }
    SplitArgv {
        url,
        help,
        version,
        rest,
        url_error,
    }
}

/// The store to act on: `--url` in flag position, then `DEEDAR_URL`, then the
/// seat's own. An `--url` that is the value of another flag is left for that
/// flag.
///
/// `create` and `import` use the seat path when that directory is not there
/// yet, and opening it makes the directory. Any other verb names the missing
/// path and stops, because there is nothing to read.
fn take_url(args: &[String]) -> Result<(String, Vec<String>), String> {
    let split = split_argv(args);
    if let Some(err) = split.url_error {
        return Err(err.to_string());
    }
    let mut url = split
        .url
        .unwrap_or_else(|| env::var("DEEDAR_URL").unwrap_or_default());
    if url.is_empty() {
        let seat = deedar::default_store();
        match seat {
            Some(dir) if dir.is_dir() || may_make_missing_seat(&dir, &split.rest) => {
                url = format!("file://{}", dir.display());
            }
            Some(dir) => {
                let path = dir.display();
                return Err(format!(
                    "DEEDAR_URL is unset and there is no store at {path}; \
                     `export DEEDAR_URL=file://{path}` or `deedar --url file://{path}`"
                ));
            }
            None => {
                return Err(
                    "DEEDAR_URL is unset; `export DEEDAR_URL=file://PATH` or `deedar --url file://PATH`"
                        .into(),
                )
            }
        }
    }
    Ok((url, split.rest))
}

/// `create` and `import` may make a seat directory that is not there yet.
///
/// A file already at that path is refused with the same line a read uses.
/// It is not a directory this write should try to create.
fn may_make_missing_seat(dir: &Path, rest: &[String]) -> bool {
    !dir.exists() && makes_the_seat_store(rest)
}

/// The directory a read named that is not there. `Client::open` makes a
/// missing store, so a read that opened it would leave one behind.
///
/// `create`, `import` and `host accept` write and make the store. `check`,
/// `vouch` and `url` do not open one. A path blocked by a file is left to
/// [`open_client`], which names it.
fn no_store_yet(url: &str, rest: &[String]) -> Option<PathBuf> {
    let verb = rest.first().map(String::as_str)?;
    let makes_it = matches!(verb, "create" | "import")
        || (verb == "host" && rest.get(1).map(String::as_str) == Some("accept"));
    if makes_it
        || matches!(
            verb,
            "check"
                | "vouch"
                | "url"
                | "cosign"
                | "verify-checkpoint"
                | "check-equivocation"
                | "verify-dsse"
        )
    {
        return None;
    }
    let dir = deedar::store_dir(url).ok()?;
    (!dir.exists() && !blocked_by_a_file(&dir)).then_some(dir)
}

/// The writes that open the seat store on first use.
///
/// The seat store is one fixed path, not the working directory, so making
/// it cannot split citations across two stores. A read has nothing to open.
fn makes_the_seat_store(rest: &[String]) -> bool {
    matches!(rest.first().map(String::as_str), Some("create" | "import"))
}

/// Whether this write will make the seat store, so the command can say so.
///
/// False when the seat named a store, or the directory is already there.
/// A later write finds the directory and stays quiet. Checked before open,
/// which is what creates the directory.
fn creating_the_seat_store(args: &[String], rest: &[String]) -> bool {
    if args.iter().any(|arg| arg == "--url") {
        return false;
    }
    if env::var("DEEDAR_URL")
        .ok()
        .is_some_and(|url| !url.is_empty())
    {
        return false;
    }
    deedar::default_store().is_some_and(|dir| may_make_missing_seat(&dir, rest))
}

/// One stderr line naming the seat store a first write just made.
fn say_store_created(path: &Path) {
    eprintln!("deedar: created the store at {}", path.display());
}

/// Open `url`, or say how to point at a store when this path is not one.
fn open_client(url: &str) -> Result<Client, String> {
    if let Ok(dir) = deedar::store_dir(url) {
        if blocked_by_a_file(&dir) {
            return Err(not_a_store(&dir));
        }
    }
    Client::open(url).map_err(|e| explain_open(url, &e))
}

/// `create_dir_all` fails when some existing component is a file, and the
/// error then only says "Not a directory". Walk up so the refusal can name
/// the store path the seat passed, including when that path is the file.
fn blocked_by_a_file(path: &Path) -> bool {
    let mut cur = path.to_path_buf();
    loop {
        if cur.exists() && !cur.is_dir() {
            return true;
        }
        if !cur.pop() {
            return false;
        }
    }
}

fn not_a_store(dir: &Path) -> String {
    format!(
        "{} is not a store; `export DEEDAR_URL=file://PATH` or `deedar --url file://PATH`",
        dir.display()
    )
}

/// A key problem is about the variable the seat set, not about the store.
fn show_store_err(err: &impl std::fmt::Display) -> String {
    let text = err.to_string();
    if let Some(rest) = text.strip_prefix("store io: ") {
        if rest.contains("DEEDAR_HOST_SIGNING_KEY") {
            return rest.to_string();
        }
    }
    text
}

fn explain_open(url: &str, err: &deed::Error) -> String {
    match err {
        deed::Error::InvalidUrl(raw) => format!(
            "{raw} is not a store path; `export DEEDAR_URL=file://PATH` or `deedar --url file://PATH`"
        ),
        deed::Error::Io(msg) if msg.contains("DEEDAR_HOST_SIGNING_KEY") => msg.clone(),
        deed::Error::Io(msg) if msg.contains("Not a directory") => deedar::store_dir(url)
            .map(|dir| not_a_store(&dir))
            .unwrap_or_else(|_| {
                format!(
                    "{url} is not a store; `export DEEDAR_URL=file://PATH` or `deedar --url file://PATH`"
                )
            }),
        other => other.to_string(),
    }
}

/// A parsed accession resolves before the store is consulted, so a missing
/// name and a prefix of a real one look the same until `get`. A prefix of
/// several is listed from the store, in the same byte order as `list`.
fn resolve_id(client: &mut Client, url: &str, raw: &str) -> Result<DeedId, String> {
    match client.resolve(raw) {
        Ok(id) => match client.get(&id) {
            Ok(_) | Err(deed::Error::Tombstoned(_)) => Ok(id),
            Err(e) => Err(id_error(client, url, raw, &e)),
        },
        Err(e) => Err(id_error(client, url, raw, &e)),
    }
}

fn id_error(client: &mut Client, url: &str, raw: &str, err: &deed::Error) -> String {
    match err {
        deed::Error::NotFound(_) | deed::Error::InvalidId(_) => deedar::explain_accession(
            client,
            raw,
            &format!("deedar --url {url} list"),
            &format!("deedar --url {url} get"),
        )
        .unwrap_or_else(|failed| failed.to_string()),
        other => other.to_string(),
    }
}

/// What to tell a seat whose host signs with a key its store does not accept.
fn unaccepted_signer_warning(public: &str, store: &std::path::Path) -> String {
    format!(
        "deedar: warning: this deed is signed by {public}, which {}/layout does not list; \
         evidence will refuse it until that file carries `signer = {public}`; `deedar host accept` adds it",
        store.display()
    )
}

fn cmd_create(client: &mut Client, args: &[String]) -> Result<String, String> {
    let kind = args
        .first()
        .ok_or("create needs a kind; `deedar create --help`")?;
    if kind.starts_with('-') {
        return Err("create needs a kind before the flags; `deedar create --help`".into());
    }
    let mut name = String::new();
    let mut id = None;
    let mut excerpt = String::new();
    let mut edition = String::new();
    let mut range_start = 0u64;
    let mut range_end = 0u64;
    let mut urls = Vec::new();
    let mut members = Vec::new();
    let mut tree = String::new();
    let mut diffs = Vec::new();
    let mut functionaries = Vec::new();
    let mut path = PathBuf::new();
    let mut message_id = String::new();
    let mut in_reply_to = None;
    let mut subject = String::new();
    let mut title = String::new();
    let mut agent = String::new();
    let mut activity = None;
    let mut grants = Vec::new();
    let mut sources = Vec::new();
    let mut media = None;
    let mut clip_sources = Vec::new();
    let mut in_point = 0.0f64;
    let mut out_point = 0.0f64;
    let mut duration = 0.0f64;
    let mut page_url = String::new();
    let mut snapshot = PathBuf::new();
    let mut blank = String::new();
    let mut fields = Vec::new();
    let mut measures = Vec::new();
    let mut steps = Vec::new();
    let mut when = String::new();
    let mut where_ = String::new();
    let mut who = String::new();
    let mut supersedes = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => return Ok(create_help()),
            "--name" => name = need(args, &mut i)?,
            "--id" => id = Some(DeedId::parse(&need(args, &mut i)?).map_err(|e| e.to_string())?),
            "--excerpt" => excerpt = need(args, &mut i)?,
            "--edition" => edition = need(args, &mut i)?,
            "--start" => range_start = need(args, &mut i)?.parse().map_err(|e| format!("{e}"))?,
            "--end" => range_end = need(args, &mut i)?.parse().map_err(|e| format!("{e}"))?,
            "--src-url" => urls.push(need(args, &mut i)?),
            "--member" => members.push(PathBuf::from(need(args, &mut i)?)),
            "--tree" => tree = need(args, &mut i)?,
            "--diff" => diffs.push(PathBuf::from(need(args, &mut i)?)),
            "--functionary" => functionaries.push(need(args, &mut i)?),
            "--path" => path = PathBuf::from(need(args, &mut i)?),
            "--media" => media = Some(need(args, &mut i)?),
            "--message-id" => message_id = need(args, &mut i)?,
            "--in-reply-to" => in_reply_to = Some(need(args, &mut i)?),
            "--subject" => subject = need(args, &mut i)?,
            "--title" => title = need(args, &mut i)?,
            "--agent" => agent = need(args, &mut i)?,
            "--activity" => activity = Some(need(args, &mut i)?),
            "--grant-host" => grants.push(Grant::Host(need(args, &mut i)?)),
            "--grant-path" => grants.push(Grant::Path(PathBuf::from(need(args, &mut i)?))),
            "--input" => {
                let mid = DeedId::parse(&need(args, &mut i)?).map_err(|e| e.to_string())?;
                sources.push(Source::deed(mid));
            }
            "--clip-src" => clip_sources.push(PathBuf::from(need(args, &mut i)?)),
            "--in" => in_point = need(args, &mut i)?.parse().map_err(|e| format!("{e}"))?,
            "--out" => out_point = need(args, &mut i)?.parse().map_err(|e| format!("{e}"))?,
            "--duration" => duration = need(args, &mut i)?.parse().map_err(|e| format!("{e}"))?,
            "--page-url" => page_url = need(args, &mut i)?,
            "--snapshot" => snapshot = PathBuf::from(need(args, &mut i)?),
            "--blank" => blank = need(args, &mut i)?,
            "--field" => {
                let raw = need(args, &mut i)?;
                let (n, v) = raw.split_once('=').ok_or("--field name=value")?;
                fields.push(FormField {
                    name: n.into(),
                    value: v.into(),
                });
            }
            "--measure" => {
                let raw = need(args, &mut i)?;
                let (n, v) = raw.split_once('=').ok_or("--measure name=value")?;
                measures.push(Measure {
                    name: n.into(),
                    value: v.into(),
                });
            }
            "--step" => steps.push(Step {
                text: need(args, &mut i)?,
                done: false,
            }),
            "--when" => when = need(args, &mut i)?,
            "--where" => where_ = need(args, &mut i)?,
            "--who" => who = need(args, &mut i)?,
            "--supersedes" => {
                supersedes = Some(DeedId::parse(&need(args, &mut i)?).map_err(|e| e.to_string())?)
            }
            other => {
                return Err(format!(
                    "unknown create flag {other}; `deedar create --help`"
                ))
            }
        }
        i += 1;
    }
    if agent.is_empty() {
        return Err("create wants --agent WHO; `deedar create --help`".into());
    }
    if kind == "file" && path.as_os_str().is_empty() {
        return Err("create file wants --path FILE; `deedar create --help`".into());
    }
    if let Some(hint) = missing_kind_flags(KindGaps {
        kind,
        path: &path,
        members: &members,
        excerpt: &excerpt,
        urls: &urls,
        tree: &tree,
        diffs: &diffs,
        message_id: &message_id,
        subject: &subject,
        clip_sources: &clip_sources,
        page_url: &page_url,
        snapshot: &snapshot,
        blank: &blank,
        fields: &fields,
        measures: &measures,
        steps: &steps,
        when: &when,
        where_: &where_,
        who: &who,
    }) {
        return Err(hint.into());
    }
    if name.is_empty() {
        name = if kind == "event" && !title.is_empty() {
            title.clone()
        } else {
            kind.clone()
        };
    }
    if edition.is_empty() && !urls.is_empty() {
        edition = urls[0].clone();
    }
    if range_end == 0 && !excerpt.is_empty() {
        range_end = excerpt.len() as u64;
    }
    let kind = Kind::parse(kind).map_err(|_| kind_error(kind))?;
    let body = match kind {
        Kind::File => Body::File {
            path,
            media_type: media,
        },
        Kind::Set => Body::Set {
            title: if title.is_empty() {
                name.clone()
            } else {
                title
            },
            members,
        },
        Kind::Quote => Body::Quote {
            edition,
            start: range_start,
            end: range_end,
            excerpt,
            urls,
        },
        Kind::Patch => Body::Patch {
            tree,
            diffs,
            functionaries: if functionaries.is_empty() {
                vec![agent.clone()]
            } else {
                functionaries
            },
        },
        Kind::MailDraft => Body::MailDraft {
            message_id: MailMessageId::parse(&message_id)
                .map_err(|e| format!("{e}; --message-id wants <local@domain>"))?,
            in_reply_to: in_reply_to
                .as_deref()
                .map(MailMessageId::parse)
                .transpose()
                .map_err(|e| e.to_string())?,
            subject,
            path,
        },
        Kind::Clip => Body::Clip {
            sources: clip_sources,
            in_point,
            out_point,
            duration,
            path,
        },
        Kind::Page => Body::Page {
            url: page_url,
            snapshot,
        },
        Kind::Form => Body::Form {
            blank,
            fields,
            path,
        },
        Kind::Table => Body::Table { measures },
        Kind::Procedure => Body::Procedure { steps },
        Kind::Event => Body::Event { when, where_, who },
    };
    let asked = name.clone();
    let prior = supersedes.clone();
    let created = client.create(CreateRequest {
        id,
        name,
        sources,
        agent_id: agent,
        activity_id: activity,
        grants,
        body,
        supersedes,
    });
    let (deed, _) = created.map_err(|e| explain_create(client, &e, &asked, prior.as_ref()))?;
    // The last line is always the accession to cite: the kind lines above
    // end in a path or a digest, which no citation accepts.
    Ok(format!("{}accession={}\n", format_one(&deed), deed.id))
}

/// The create error as it reads, and on a frozen id what to run instead.
/// The same deed again is no error: the store hands it back. A frozen id
/// here differs from what the store has, so the revision needs a name of
/// its own and a `--supersedes` link to the deed it revises.
/// When this create already passed `--supersedes P` and the freeze names
/// P, P has a successor. The hint names the tip `current` walks to.
/// A fork or a cycle has no single tip, so the line lists those accessions.
/// A create failure, with the flag to pass when the line would otherwise
/// name an internal check.
fn explain_create(
    client: &mut Client,
    e: &deed::Error,
    name: &str,
    supersedes: Option<&DeedId>,
) -> String {
    let text = e.to_string();
    if let Some(rest) = text.strip_prefix("store io: ") {
        if let Some(path) = rest.strip_suffix(" is not a file") {
            return format!("{path} is not a file; --path needs a regular file");
        }
    }
    if let Some(rest) = text.strip_prefix("invalid url: ") {
        return format!(
            "invalid url: {rest}; --page-url and --src-url want http://, https:// or file://"
        );
    }
    frozen_hint(client, e, name, supersedes)
}

/// Values `create` has parsed, so a missing one can be named before the body check.
struct KindGaps<'a> {
    kind: &'a str,
    path: &'a Path,
    members: &'a [PathBuf],
    excerpt: &'a str,
    urls: &'a [String],
    tree: &'a str,
    diffs: &'a [PathBuf],
    message_id: &'a str,
    subject: &'a str,
    clip_sources: &'a [PathBuf],
    page_url: &'a str,
    snapshot: &'a Path,
    blank: &'a str,
    fields: &'a [FormField],
    measures: &'a [Measure],
    steps: &'a [Step],
    when: &'a str,
    where_: &'a str,
    who: &'a str,
}

/// The flags a kind still needs, named the way `deedar create --help` names them.
fn missing_kind_flags(gaps: KindGaps<'_>) -> Option<&'static str> {
    let KindGaps {
        kind,
        path,
        members,
        excerpt,
        urls,
        tree,
        diffs,
        message_id,
        subject,
        clip_sources,
        page_url,
        snapshot,
        blank,
        fields,
        measures,
        steps,
        when,
        where_,
        who,
    } = gaps;
    match kind {
        "quote" if excerpt.trim().is_empty() || urls.is_empty() => {
            Some("create quote wants --excerpt TEXT and --src-url URL; `deedar create --help`")
        }
        "mailDraft"
            if message_id.is_empty() || subject.trim().is_empty() || path.as_os_str().is_empty() =>
        {
            Some(
                "create mailDraft wants --message-id <local@domain>, --subject TEXT and --path FILE; `deedar create --help`",
            )
        }
        "patch" if tree.trim().is_empty() || diffs.is_empty() => {
            Some("create patch wants --tree TREE and --diff PATH; `deedar create --help`")
        }
        "set" if members.is_empty() => {
            Some("create set wants --member PATH; `deedar create --help`")
        }
        "clip" if clip_sources.is_empty() || path.as_os_str().is_empty() => {
            Some("create clip wants --clip-src PATH and --path FILE; `deedar create --help`")
        }
        "page" if page_url.is_empty() || snapshot.as_os_str().is_empty() => {
            Some("create page wants --page-url URL and --snapshot FILE; `deedar create --help`")
        }
        "form" if blank.trim().is_empty() || fields.is_empty() || path.as_os_str().is_empty() => {
            Some(
                "create form wants --blank NAME, --field name=value and --path FILE; `deedar create --help`",
            )
        }
        "table" if measures.is_empty() => {
            Some("create table wants --measure name=value; `deedar create --help`")
        }
        "procedure" if steps.is_empty() => {
            Some("create procedure wants --step TEXT; `deedar create --help`")
        }
        "event" if when.trim().is_empty() || where_.trim().is_empty() || who.trim().is_empty() => {
            Some(
                "create event wants --when WHEN, --where WHERE and --who WHO; `deedar create --help`",
            )
        }
        _ => None,
    }
}

fn frozen_hint(
    client: &mut Client,
    e: &deed::Error,
    name: &str,
    supersedes: Option<&DeedId>,
) -> String {
    let deed::Error::Frozen(id) = e else {
        return e.to_string();
    };
    if let Some(prior) = supersedes.filter(|prior| prior.as_str() == id) {
        if let Some(line) = revised_by(client, prior) {
            return format!("{e}; {line}");
        }
    }
    format!(
        "{e}; the store has {id} with other content, or it was deleted. \
         A revision takes a new name and points at the old deed: \
         --name {name}-v2 --supersedes {id}"
    )
}

/// `P is already revised by TIP; revise that: --supersedes TIP` when `current`
/// walks off `prior`. A fork or a cycle lists those accessions instead: there
/// is no one deed to pass to `--supersedes`. `None` when `prior` is still the
/// tip, which is a successor file naming a deed that is gone, so the ordinary
/// frozen line still applies.
fn revised_by(client: &mut Client, prior: &DeedId) -> Option<String> {
    match client.current(prior) {
        Ok(tip) if tip.id.as_str() != prior.as_str() => {
            let tip = tip.id;
            Some(format!(
                "{prior} is already revised by {tip}; revise that: --supersedes {tip}"
            ))
        }
        Err(deed::Error::InvalidBody(body)) => {
            let (kind, names) = body.split_once(' ')?;
            if (kind != "fork" && kind != "cycle") || names.split_whitespace().next().is_none() {
                return None;
            }
            Some(format!(
                "{prior} is already revised by {names}; revise one of those"
            ))
        }
        _ => None,
    }
}

fn need(args: &[String], i: &mut usize) -> Result<String, String> {
    let flag = &args[*i];
    let v = args
        .get(*i + 1)
        .ok_or_else(|| format!("{flag} needs a value"))?;
    *i += 1;
    Ok(v.clone())
}

fn format_one(d: &Deed) -> String {
    let mut out = format!(
        "id={} kind={} name={}\npaths={}\nsources={}\nproducedBy={} {}\ngrants={}\nface={}\n",
        d.id,
        d.kind.token(),
        d.name,
        join_paths(&d.paths),
        join_sources(&d.sources),
        d.produced_by.agent_id,
        d.produced_by.activity_id.as_deref().unwrap_or("-"),
        join_grants(&d.grants),
        d.face.as_str(),
    );
    match &d.body {
        Body::Quote {
            excerpt,
            urls,
            edition,
            start,
            end,
        } => {
            out.push_str(&format!(
                "edition={edition} range={start}-{end}\nexcerpt={excerpt}\nquoteUrls={}\n",
                urls.join(",")
            ));
        }
        Body::Set { title, members } => {
            out.push_str(&format!("title={title}\nmembers={}\n", join_paths(members)));
        }
        Body::Patch {
            tree,
            diffs,
            functionaries,
        } => {
            out.push_str(&format!(
                "tree={tree}\ndiffs={}\nfunctionaries={}\n",
                join_paths(diffs),
                functionaries.join(",")
            ));
        }
        Body::MailDraft {
            message_id,
            in_reply_to,
            subject,
            ..
        } => {
            out.push_str(&format!(
                "messageId={}\ninReplyTo={}\nsubject={subject}\n",
                message_id.as_str(),
                in_reply_to
                    .as_ref()
                    .map(MailMessageId::as_str)
                    .unwrap_or("-"),
            ));
        }
        Body::File { path, .. } => {
            out.push_str(&format!("file={}\n", path.display()));
        }
        Body::Clip {
            in_point,
            out_point,
            duration,
            path,
            ..
        } => {
            out.push_str(&format!(
                "clip={} in={in_point} out={out_point} duration={duration}\n",
                path.display()
            ));
        }
        Body::Page { url, snapshot } => {
            out.push_str(&format!("page={url} snapshot={}\n", snapshot.display()));
        }
        Body::Form { blank, path, .. } => {
            out.push_str(&format!("form={blank} path={}\n", path.display()));
        }
        Body::Table { measures } => {
            out.push_str(&format!(
                "measures={}\n",
                measures
                    .iter()
                    .map(|m| format!("{}={}", m.name, m.value))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        Body::Procedure { steps } => {
            out.push_str(&format!("steps={}\n", steps.len()));
        }
        Body::Event { when, where_, who } => {
            out.push_str(&format!("when={when} where={where_} who={who}\n"));
        }
    }
    out
}

/// `deedar list [--kind K] [--agent A] [--text T] [--since ID] [--limit N]`.
///
/// An omitted flag does not constrain. `--kind`, `--agent`, `--text`,
/// `--since` and `--limit` each take one value. The `--kind`, `--agent`
/// and `--text` flags that are set all have to match, and the rows stay
/// in accession order. `--since` is applied before `--limit`. With
/// neither of those two, the list is the one this command printed before.
fn cmd_list(client: &mut Client, url: &str, args: &[String]) -> Result<String, String> {
    let query = parse_list_query(args)?;
    let since = match query.since {
        Some(raw) => Some(resolve_since(client, url, &raw)?),
        None => None,
    };
    let filter = Filter {
        kind: query.kind,
        agent: query.agent,
        text: query.text,
    };
    let rows = if since.is_none() && query.limit.is_none() {
        client.find(&filter).map_err(|e| e.to_string())?
    } else {
        client
            .find_window(&filter, since.as_ref(), query.limit)
            .map_err(|e| e.to_string())?
    };
    Ok(format_list(&rows))
}

struct ListQuery {
    kind: Option<Kind>,
    agent: Option<String>,
    text: Option<String>,
    since: Option<String>,
    limit: Option<usize>,
}

fn parse_list_query(args: &[String]) -> Result<ListQuery, String> {
    let mut kind = None;
    let mut agent = None;
    let mut text = None;
    let mut since = None;
    let mut limit = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--kind" => {
                already_given(kind.is_some(), "--kind")?;
                let raw = list_value(args, &mut i, "--kind")?;
                kind = Some(Kind::parse(&raw).map_err(|_| kind_error(&raw))?);
            }
            "--agent" => {
                already_given(agent.is_some(), "--agent")?;
                agent = Some(list_value(args, &mut i, "--agent")?);
            }
            "--text" => {
                already_given(text.is_some(), "--text")?;
                text = Some(list_value(args, &mut i, "--text")?);
            }
            "--since" => {
                already_given(since.is_some(), "--since")?;
                let raw = list_value(args, &mut i, "--since")?;
                refuse_blank_since(&raw)?;
                since = Some(raw);
            }
            "--limit" => {
                already_given(limit.is_some(), "--limit")?;
                let raw = list_value(args, &mut i, "--limit")?;
                limit = Some(parse_limit(&raw)?);
            }
            other => {
                return Err(format!("{LIST_TAKES}, and also got {other}"));
            }
        }
        i += 1;
    }
    Ok(ListQuery {
        kind,
        agent,
        text,
        since,
        limit,
    })
}

/// What `list` takes, in the words an unknown flag uses.
const LIST_TAKES: &str = "list takes --kind K, --agent A, --text T, --since ID and --limit N";

/// `--kind`, `--agent`, `--text`, `--limit` and `--since` each take one
/// value. A second one is named before that value is read, so two equal
/// values are still a repeat.
fn already_given(set: bool, flag: &str) -> Result<(), String> {
    if set {
        Err(format!(
            "list: {flag} was given more than once; it takes one value"
        ))
    } else {
        Ok(())
    }
}

/// A blank `--since` is not an accession. Whitespace alone is blank too.
fn refuse_blank_since(raw: &str) -> Result<(), String> {
    if raw.trim().is_empty() {
        Err("list: --since needs an accession, not a blank value".into())
    } else {
        Ok(())
    }
}

fn parse_limit(raw: &str) -> Result<usize, String> {
    const WHOLE: &str = "list: --limit needs a whole number of 1 or more";
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WHOLE.into());
    }
    match raw.parse::<usize>() {
        Ok(0) => Err(WHOLE.into()),
        Ok(n) => Ok(n),
        Err(err) if *err.kind() == std::num::IntErrorKind::PosOverflow => Err(limit_too_large()),
        Err(_) => Err(WHOLE.into()),
    }
}

fn limit_too_large() -> String {
    format!(
        "list: --limit is too large; the most it takes is {}",
        usize::MAX
    )
}

/// The accession `--since` names.
///
/// A unique prefix is that one deed, which `get` does not accept. An
/// unknown or ambiguous id is the line `get` prints for it. A tombstoned
/// accession is that line too: `get` resolves the id, then refuses to read
/// the deed.
fn resolve_since(client: &mut Client, url: &str, raw: &str) -> Result<DeedId, String> {
    match client.resolve(raw) {
        Ok(id) => match client.get(&id) {
            Ok(_) => return Ok(id),
            Err(e @ deed::Error::Tombstoned(_)) => return Err(e.to_string()),
            Err(deed::Error::NotFound(_) | deed::Error::InvalidId(_)) => {}
            Err(e) => return Err(e.to_string()),
        },
        Err(deed::Error::NotFound(_) | deed::Error::InvalidId(_)) => {}
        Err(e) => return Err(e.to_string()),
    }
    let (ids, proper_prefix) = deedar::prefix_matches(client, raw).map_err(|e| e.to_string())?;
    if let [only] = ids.as_slice() {
        if proper_prefix {
            return DeedId::parse(only).map_err(|e| e.to_string());
        }
    }
    let line = deedar::explain_accession(
        client,
        raw,
        &format!("deedar --url {url} list"),
        &format!("deedar --url {url} get"),
    )
    .map_err(|e| e.to_string())?;
    Err(line)
}

fn list_value(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    let value = args
        .get(*i + 1)
        .ok_or_else(|| format!("{flag} needs a value"))?;
    *i += 1;
    Ok(value.clone())
}

fn format_list(rows: &[Deed]) -> String {
    let mut out = String::new();
    for d in rows {
        out.push_str(&format!("{}\n", d.label()));
        out.push_str(&format_one(d));
        out.push('\n');
    }
    out
}

fn join_paths(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn join_sources(sources: &[Source]) -> String {
    sources
        .iter()
        .map(|s| match s {
            Source::Deed(id) => format!("deed:{id}"),
            Source::Path(p) => format!("path:{}", p.display()),
            Source::Url(u) => format!("url:{u}"),
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn join_grants(grants: &[Grant]) -> String {
    grants
        .iter()
        .map(|g| match g {
            Grant::Host(h) => format!("host:{h}"),
            Grant::Path(p) => format!("path:{}", p.display()),
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod url_tests {
    use super::*;

    /// One test at a time over HOME, XDG_DATA_HOME and DEEDAR_URL.
    pub(super) static ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Point HOME and XDG at a scratch directory for one closure.
    fn with_home<T>(
        dir: &std::path::Path,
        xdg: Option<&std::path::Path>,
        f: impl FnOnce() -> T,
    ) -> T {
        // Held across the set, the read and the restore. A lock taken only
        // around the set is a lock that guards nothing.
        let guard = ENV.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let old_home = env::var_os("HOME");
        let old_xdg = env::var_os("XDG_DATA_HOME");
        let old_url = env::var_os("DEEDAR_URL");
        env::remove_var("DEEDAR_URL");
        env::set_var("HOME", dir);
        match xdg {
            Some(path) => env::set_var("XDG_DATA_HOME", path),
            None => env::remove_var("XDG_DATA_HOME"),
        }
        let out = f();
        match old_home {
            Some(v) => env::set_var("HOME", v),
            None => env::remove_var("HOME"),
        }
        match old_xdg {
            Some(v) => env::set_var("XDG_DATA_HOME", v),
            None => env::remove_var("XDG_DATA_HOME"),
        }
        if let Some(v) = old_url {
            env::set_var("DEEDAR_URL", v);
        }
        drop(guard);
        out
    }

    #[test]
    fn an_explicit_url_wins_over_everything() {
        let dir = tempfile::tempdir().unwrap();
        with_home(dir.path(), None, || {
            let args = vec![
                "--url".to_string(),
                "file:///somewhere".to_string(),
                "list".into(),
            ];
            let (url, rest) = take_url(&args).unwrap();
            assert_eq!(url, "file:///somewhere");
            assert_eq!(rest, vec!["list".to_string()]);
        });
    }

    #[test]
    fn the_seat_store_is_used_when_it_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join(".local/share/deedar/store");
        std::fs::create_dir_all(&store).unwrap();
        with_home(dir.path(), None, || {
            let (url, _) = take_url(&["list".to_string()]).unwrap();
            assert_eq!(url, format!("file://{}", store.display()));
        });
    }

    #[test]
    fn xdg_moves_the_seat_store() {
        let dir = tempfile::tempdir().unwrap();
        let xdg = dir.path().join("data");
        let store = xdg.join("deedar/store");
        std::fs::create_dir_all(&store).unwrap();
        with_home(dir.path(), Some(&xdg), || {
            let (url, _) = take_url(&["list".to_string()]).unwrap();
            assert_eq!(url, format!("file://{}", store.display()));
        });
    }

    #[test]
    fn no_store_refuses_and_names_the_path_it_wanted() {
        // A read has nothing at the seat path, so it names that path and
        // stops. create and import are the verbs that make the directory.
        let dir = tempfile::tempdir().unwrap();
        with_home(dir.path(), None, || {
            let err = take_url(&["list".to_string()]).unwrap_err();
            assert!(err.contains("DEEDAR_URL is unset"), "{err}");
            assert!(err.contains("no store at"), "{err}");
            assert!(err.contains(".local/share/deedar/store"), "{err}");
            assert!(err.contains("export DEEDAR_URL=file://"), "{err}");
        });
    }

    #[test]
    fn create_and_import_resolve_a_missing_seat_store() {
        // The seat store is one fixed path, not the working directory, so
        // the first write can make it. Naming the path does not create it;
        // opening the store does.
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join(".local/share/deedar/store");
        with_home(dir.path(), None, || {
            for verb in ["create", "import"] {
                let (url, rest) = take_url(&[verb.to_string()]).unwrap();
                assert_eq!(url, format!("file://{}", store.display()), "{verb}");
                assert_eq!(rest, vec![verb.to_string()]);
            }
        });
        assert!(!store.exists());

        let xdg = dir.path().join("data");
        let xdg_store = xdg.join("deedar/store");
        with_home(dir.path(), Some(&xdg), || {
            let (url, _) = take_url(&["create".to_string()]).unwrap();
            assert_eq!(url, format!("file://{}", xdg_store.display()));
        });
        assert!(!xdg_store.exists());
    }

    #[test]
    fn a_file_at_the_seat_path_is_not_a_store_to_create() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join(".local/share/deedar/store");
        std::fs::create_dir_all(store.parent().unwrap()).unwrap();
        std::fs::write(&store, b"not a directory\n").unwrap();
        with_home(dir.path(), None, || {
            let err = take_url(&["create".to_string()]).unwrap_err();
            assert!(err.contains("no store at"), "{err}");
            assert!(err.contains(&store.display().to_string()), "{err}");
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{dispatch, run, EXIT_FAILED};
    use std::time::{SystemTime, UNIX_EPOCH};

    /// The machine's own signing key, when it has one, would sign deeds
    /// into scratch stores that list no signer. The switch is set once, under
    /// the environment lock, before the first scratch store is handed out.
    fn keyless() {
        static OFF: std::sync::Once = std::sync::Once::new();
        OFF.call_once(|| {
            let _env = super::url_tests::ENV
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::env::set_var("DEEDAR_HOST_SIGNING_KEY", "off");
        });
    }

    /// A store of this test's own, named by pid and a counter: macOS reads the
    /// clock in whole microseconds, and two tests on parallel threads can start
    /// in the same one. The clock keeps a recycled pid off an earlier run's store.
    fn tmp_url() -> String {
        keyless();
        static NTH: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let nth = NTH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("deedar-cli-{}-{n}-{nth}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        format!("file://{}", dir.display())
    }

    #[test]
    fn help_does_not_need_a_store() {
        let page = dispatch(vec!["--help".into()]).unwrap();
        assert!(page.code.is_none());
        assert!(page.text.contains("deedar VERB --help"), "{}", page.text);
        let create = dispatch(vec!["create".into(), "--help".into()]).unwrap();
        assert!(create.text.contains("--path FILE"), "{}", create.text);
        let file = dispatch(vec!["create".into(), "file".into(), "--help".into()]).unwrap();
        assert!(
            file.text.contains("create file wants --path FILE"),
            "{}",
            file.text
        );
    }

    /// A misspelled `host` verb is refused, not read as the status check.
    #[test]
    fn host_refuses_a_verb_it_does_not_know() {
        let url = tmp_url();
        let said = run(vec!["--url".into(), url, "host".into(), "acept".into()]).unwrap_err();
        assert!(said.contains("host takes `accept` or nothing"), "{said}");
        assert!(said.contains("`acept`"), "{said}");
    }

    /// A rerun of the same create is a success; other bytes under the
    /// same name are refused with the flags for a revision.
    #[test]
    fn create_again_succeeds_on_the_same_bytes_and_names_a_revision_otherwise() {
        let url = tmp_url();
        let dir = std::path::PathBuf::from(url.trim_start_matches("file://"));
        let survey = dir.join("survey.md");
        std::fs::write(&survey, "first take\n").unwrap();
        let create = || {
            run(vec![
                "--url".into(),
                url.clone(),
                "create".into(),
                "file".into(),
                "--name".into(),
                "survey-md".into(),
                "--path".into(),
                survey.display().to_string(),
                "--agent".into(),
                "saddle".into(),
            ])
        };
        let first = create().expect("first create");
        let again = create().expect("same bytes again");
        assert_eq!(first, again);
        for out in [&first, &again] {
            assert_eq!(
                out.lines().last(),
                Some("accession=deed-file-survey-md"),
                "{out}"
            );
        }
        std::fs::write(&survey, "second take\n").unwrap();
        let err = create().expect_err("other bytes");
        assert!(err.contains("deed frozen: deed-file-survey-md"), "{err}");
        assert!(
            err.contains("--name survey-md-v2 --supersedes deed-file-survey-md"),
            "{err}"
        );
    }

    #[test]
    fn cli_creates_quote_and_gets_it() {
        let url = tmp_url();
        let quote = run(vec![
            "--url".into(),
            url.clone(),
            "create".into(),
            "quote".into(),
            "--id".into(),
            "deed-quote-rfc2094-nll".into(),
            "--name".into(),
            "NLL: lifetimes from the CFG".into(),
            "--excerpt".into(),
            "lifetimes that are based on the control-flow graph".into(),
            "--src-url".into(),
            "https://rust-lang.github.io/rfcs/2094-nll.html".into(),
            "--agent".into(),
            "reader".into(),
        ])
        .expect("create quote");
        assert!(quote.contains("deed-quote-rfc2094-nll"), "{quote}");
        assert!(quote.contains("kind=quote"), "{quote}");
        assert!(
            quote.contains("excerpt=lifetimes that are based on the control-flow graph"),
            "{quote}"
        );

        let got = run(vec![
            "--url".into(),
            url.clone(),
            "get".into(),
            "deed-quote-rfc2094-nll".into(),
        ])
        .expect("get");
        assert!(got.contains("deed-quote-rfc2094-nll"), "{got}");
        assert!(got.contains("kind=quote"), "{got}");
        assert!(
            got.contains("excerpt=lifetimes that are based on the control-flow graph"),
            "{got}"
        );

        let trail = run(vec![
            "--url".into(),
            url,
            "trail".into(),
            "deed-quote-rfc2094-nll".into(),
        ])
        .expect("trail");
        assert!(trail.contains("deed-quote-rfc2094-nll"), "{trail}");
    }

    /// A working set arrives as several ids at once, and the answer a caller
    /// needs is which of them failed rather than that one did.
    #[test]
    fn evidence_over_several_ids_reports_each_and_fails_on_any() {
        let url = tmp_url();
        for slug in ["deed-quote-first", "deed-quote-second"] {
            run(vec![
                "--url".into(),
                url.clone(),
                "create".into(),
                "quote".into(),
                "--id".into(),
                slug.into(),
                "--excerpt".into(),
                "a range in a frozen edition".into(),
                "--src-url".into(),
                "https://example.invalid/edition".into(),
                "--agent".into(),
                "reader".into(),
            ])
            .expect("create quote");
        }

        let both = dispatch(vec![
            "--url".into(),
            url.clone(),
            "evidence".into(),
            "deed-quote-first".into(),
            "deed-quote-second".into(),
        ])
        .expect("evidence over two ids");
        assert!(both.code.is_none(), "{}", both.text);
        assert!(both.text.contains("deed-quote-first ok"), "{}", both.text);
        assert!(both.text.contains("2 of 2 verified"), "{}", both.text);

        // One bad id in a set makes the set untrustworthy, and the report has
        // to name which one rather than stopping at it.
        let mixed = dispatch(vec![
            "--url".into(),
            url,
            "evidence".into(),
            "deed-quote-first".into(),
            "deed-quote-absent".into(),
            "deed-quote-second".into(),
        ])
        .expect("evidence over a set holding one bad id");
        assert_eq!(mixed.code, Some(EXIT_FAILED), "{}", mixed.text);
        assert!(
            mixed.text.contains("deed-quote-absent FAILED"),
            "{}",
            mixed.text
        );
        assert!(
            mixed.text.contains("deed-quote-second ok"),
            "a bad id must not stop the rest of the set: {}",
            mixed.text
        );
        assert!(mixed.text.contains("2 of 3 verified"), "{}", mixed.text);
    }

    /// A citation is written once and the thing it names can be superseded
    /// afterwards. Whatever holds the citations cannot notice that on its own,
    /// so the set form is what tells it which have moved on.
    #[test]
    fn current_over_a_set_names_the_ones_that_moved() {
        let url = tmp_url();
        let quote = |slug: &str, extra: Vec<String>| {
            let mut argv = vec![
                "--url".into(),
                url.clone(),
                "create".into(),
                "quote".into(),
                "--id".into(),
                slug.to_string(),
                "--excerpt".into(),
                "a range in a frozen edition".into(),
                "--src-url".into(),
                "https://example.invalid/edition".into(),
                "--agent".into(),
                "reader".into(),
            ];
            argv.extend(extra);
            run(argv).expect("create quote");
        };
        quote("deed-quote-stable", vec![]);
        quote("deed-quote-first", vec![]);
        quote(
            "deed-quote-second",
            vec!["--supersedes".into(), "deed-quote-first".into()],
        );

        let report = dispatch(vec![
            "--url".into(),
            url,
            "current".into(),
            "deed-quote-stable".into(),
            "deed-quote-first".into(),
        ])
        .expect("current over a set");
        assert_eq!(
            report.code,
            Some(EXIT_FAILED),
            "one of them moved: {}",
            report.text
        );
        assert!(
            report.text.contains("deed-quote-stable current"),
            "{}",
            report.text
        );
        assert!(
            report
                .text
                .contains("deed-quote-first SUPERSEDED by deed-quote-second"),
            "the citation has to name what to cite instead: {}",
            report.text
        );
        assert!(report.text.contains("1 of 2 current"), "{}", report.text);
    }

    /// One id is still the single-deed report it always was, so a caller that
    /// parses that output keeps working.
    #[test]
    fn evidence_over_one_id_keeps_its_own_shape() {
        let url = tmp_url();
        run(vec![
            "--url".into(),
            url.clone(),
            "create".into(),
            "quote".into(),
            "--id".into(),
            "deed-quote-alone".into(),
            "--excerpt".into(),
            "a range in a frozen edition".into(),
            "--src-url".into(),
            "https://example.invalid/edition".into(),
            "--agent".into(),
            "reader".into(),
        ])
        .expect("create quote");

        let one = dispatch(vec![
            "--url".into(),
            url,
            "evidence".into(),
            "deed-quote-alone".into(),
        ])
        .expect("evidence over one id");
        assert!(one.code.is_none());
        assert!(one.text.contains("id=deed-quote-alone ok"), "{}", one.text);
        assert!(
            !one.text.contains("verified"),
            "the single-deed report has no set summary: {}",
            one.text
        );
    }

    #[test]
    fn cli_get_accepts_deed_digest() {
        let url = tmp_url();
        let created = run(vec![
            "--url".into(),
            url.clone(),
            "create".into(),
            "quote".into(),
            "--id".into(),
            "deed-quote-digest-alias".into(),
            "--name".into(),
            "digest alias".into(),
            "--excerpt".into(),
            "canonical bytes have a digest".into(),
            "--src-url".into(),
            "https://example.com/digest".into(),
            "--agent".into(),
            "reader".into(),
        ])
        .expect("create quote");
        assert!(created.contains("deed-quote-digest-alias"), "{created}");

        let mut client = deedar::Client::open(&url).expect("open");
        let deed = client
            .get(&deed::DeedId::parse("deed-quote-digest-alias").unwrap())
            .expect("load");
        let digest = deedar::deed_digest(&deed);
        let got = run(vec!["--url".into(), url, "get".into(), digest]).expect("get digest");
        assert!(got.contains("deed-quote-digest-alias"), "{got}");
        assert!(
            got.contains("excerpt=canonical bytes have a digest"),
            "{got}"
        );
    }

    #[test]
    fn cli_evidence_accepts_a_created_file() {
        let url = tmp_url();
        let dir = std::path::PathBuf::from(url.trim_start_matches("file://"));
        let letter = dir.join("letter.pdf");
        std::fs::write(&letter, b"%PDF-letter").expect("blob");
        run(vec![
            "--url".into(),
            url.clone(),
            "create".into(),
            "file".into(),
            "--id".into(),
            "deed-file-letter".into(),
            "--name".into(),
            "Hospital letter".into(),
            "--path".into(),
            letter.display().to_string(),
            "--media".into(),
            "application/pdf".into(),
            "--agent".into(),
            "reader".into(),
        ])
        .expect("create file");
        let ev = run(vec![
            "--url".into(),
            url,
            "evidence".into(),
            "deed-file-letter".into(),
        ])
        .expect("evidence");
        assert!(ev.contains("id=deed-file-letter"), "{ev}");
        assert!(ev.contains("ok"), "{ev}");
        assert!(ev.contains("producedBy=reader"), "{ev}");
    }
}
