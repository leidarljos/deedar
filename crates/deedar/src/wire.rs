//! Cap'n Proto wire encode/decode of `schema/deedar.capnp`.
//!
//! New frames carry revision 2 (`CapNdeed` magic + LE `u32` rev 2 + LE `u32`
//! length + standard Cap'n Proto serialized `RequestEnvelope` /
//! `ResponseEnvelope`). Revision 1 frames written by earlier stores are still
//! decoded seamlessly on read.

use std::io::Cursor;
use std::path::PathBuf;

use capnp::message::{Builder, ReaderOptions};
use capnp::serialize;
use deed::{
    Body, Deed, DeedId, Error, Evidence, Face, FormField, Grant, Kind, MailMessageId, Measure,
    ProducedBy, Result, Source, Step,
};

use crate::deedar_capnp;
use crate::CreateRequest;

const MAGIC: &[u8; 8] = b"CapNdeed";
const REV_LEGACY: u32 = 1;
const REV_CAPNP: u32 = 2;

const OP_CREATE: u8 = 0;
const OP_GET: u8 = 1;
const OP_LIST: u8 = 2;
const OP_TRAIL: u8 = 3;
const OP_DELETE: u8 = 4;
const OP_EVIDENCE: u8 = 5;
const OP_LEAVE: u8 = 6;
const OP_TIMESTAMP: u8 = 7;
const OP_CURRENT: u8 = 8;
const OP_DEED: u8 = 10;
const OP_DEED_EVIDENCE: u8 = 11;
const OP_DEEDS: u8 = 12;
const OP_OK: u8 = 13;
const OP_ERR: u8 = 14;
const OP_EVIDENCE_OK: u8 = 15;

pub enum Request {
    Create(Box<CreateRequest>),
    Get(DeedId),
    List,
    Trail(DeedId),
    Delete(DeedId),
    Evidence(DeedId),
    Leave { id: DeedId, dest: PathBuf },
    Timestamp(DeedId),
    Current(DeedId),
}

pub enum Response {
    Deed(Deed),
    Created { deed: Deed, evidence: Evidence },
    Deeds(Vec<Deed>),
    Evidence(Evidence),
    Ok,
    Err(String),
}

fn capnp_err(e: impl std::fmt::Display) -> Error {
    Error::Decode(e.to_string())
}

fn reader_options() -> ReaderOptions {
    let mut opts = ReaderOptions::new();
    // 8 Mi words is 64 MiB of decoded structure, enough for a deed frame and
    // short of a multi-hundred-megabyte traversal bomb.
    opts.traversal_limit_in_words(Some(8 * 1024 * 1024));
    opts.nesting_limit(32);
    opts
}

pub fn encode_request(req: &Request) -> Result<Vec<u8>> {
    let mut message = Builder::new_default();
    let mut root = message.init_root::<deedar_capnp::request_envelope::Builder<'_>>();
    match req {
        Request::Create(c) => write_create_params(root.init_create(), c.as_ref()),
        Request::Get(id) => root.set_get(id.as_str()),
        Request::List => root.set_list(()),
        Request::Trail(id) => root.set_trail(id.as_str()),
        Request::Delete(id) => root.set_delete(id.as_str()),
        Request::Evidence(id) => root.set_evidence(id.as_str()),
        Request::Leave { id, dest } => {
            let mut lv = root.init_leave();
            lv.set_id(id.as_str());
            lv.set_dest(dest.to_string_lossy().as_ref());
        }
        Request::Timestamp(id) => root.set_timestamp(id.as_str()),
        Request::Current(id) => root.set_current(id.as_str()),
    }
    let mut payload = Vec::new();
    serialize::write_message(&mut payload, &message).map_err(capnp_err)?;
    wrap(REV_CAPNP, &payload)
}

pub fn decode_request(bytes: &[u8]) -> Result<Request> {
    let (rev, payload) = unwrap(bytes)?;
    match rev {
        REV_CAPNP => decode_request_capnp(payload),
        REV_LEGACY => decode_request_legacy(payload),
        other => Err(Error::Decode(format!("schema rev {other}"))),
    }
}

fn decode_request_capnp(payload: &[u8]) -> Result<Request> {
    let mut cursor = Cursor::new(payload);
    let reader = serialize::read_message(&mut cursor, reader_options()).map_err(capnp_err)?;
    let root = reader
        .get_root::<deedar_capnp::request_envelope::Reader<'_>>()
        .map_err(capnp_err)?;
    match root.which().map_err(capnp_err)? {
        deedar_capnp::request_envelope::Create(c) => {
            let c = c.map_err(capnp_err)?;
            Ok(Request::Create(Box::new(read_create_params(c)?)))
        }
        deedar_capnp::request_envelope::Get(id) => {
            let id = id.map_err(capnp_err)?.to_str().map_err(capnp_err)?;
            Ok(Request::Get(DeedId::parse(id)?))
        }
        deedar_capnp::request_envelope::List(()) => Ok(Request::List),
        deedar_capnp::request_envelope::Trail(id) => {
            let id = id.map_err(capnp_err)?.to_str().map_err(capnp_err)?;
            Ok(Request::Trail(DeedId::parse(id)?))
        }
        deedar_capnp::request_envelope::Delete(id) => {
            let id = id.map_err(capnp_err)?.to_str().map_err(capnp_err)?;
            Ok(Request::Delete(DeedId::parse(id)?))
        }
        deedar_capnp::request_envelope::Evidence(id) => {
            let id = id.map_err(capnp_err)?.to_str().map_err(capnp_err)?;
            Ok(Request::Evidence(DeedId::parse(id)?))
        }
        deedar_capnp::request_envelope::Leave(lv) => {
            let lv = lv.map_err(capnp_err)?;
            let id = lv
                .get_id()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?;
            let dest = lv
                .get_dest()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?;
            Ok(Request::Leave {
                id: DeedId::parse(id)?,
                dest: PathBuf::from(dest),
            })
        }
        deedar_capnp::request_envelope::Timestamp(id) => {
            let id = id.map_err(capnp_err)?.to_str().map_err(capnp_err)?;
            Ok(Request::Timestamp(DeedId::parse(id)?))
        }
        deedar_capnp::request_envelope::Current(id) => {
            let id = id.map_err(capnp_err)?.to_str().map_err(capnp_err)?;
            Ok(Request::Current(DeedId::parse(id)?))
        }
    }
}

pub fn encode_response(resp: &Response) -> Result<Vec<u8>> {
    let mut message = Builder::new_default();
    let mut root = message.init_root::<deedar_capnp::response_envelope::Builder<'_>>();
    match resp {
        Response::Deed(d) => write_deed(root.init_deed(), d),
        Response::Created { deed, evidence } => {
            let mut cr = root.init_created();
            write_deed(cr.reborrow().init_deed(), deed);
            write_evidence(cr.init_evidence(), evidence);
        }
        Response::Deeds(ds) => {
            let count = u32::try_from(ds.len())
                .map_err(|_| Error::Decode("too many deeds in response".into()))?;
            let mut list = root.init_deeds(count);
            for (idx, d) in ds.iter().enumerate() {
                write_deed(list.reborrow().get(idx as u32), d);
            }
        }
        Response::Evidence(ev) => write_evidence(root.init_evidence(), ev),
        Response::Ok => root.set_ok(()),
        Response::Err(e) => root.set_err(e.as_str()),
    }
    let mut payload = Vec::new();
    serialize::write_message(&mut payload, &message).map_err(capnp_err)?;
    wrap(REV_CAPNP, &payload)
}

pub fn decode_response(bytes: &[u8]) -> Result<Response> {
    let (rev, payload) = unwrap(bytes)?;
    match rev {
        REV_CAPNP => decode_response_capnp(payload),
        REV_LEGACY => decode_response_legacy(payload),
        other => Err(Error::Decode(format!("schema rev {other}"))),
    }
}

fn decode_response_capnp(payload: &[u8]) -> Result<Response> {
    let mut cursor = Cursor::new(payload);
    let reader = serialize::read_message(&mut cursor, reader_options()).map_err(capnp_err)?;
    let root = reader
        .get_root::<deedar_capnp::response_envelope::Reader<'_>>()
        .map_err(capnp_err)?;
    match root.which().map_err(capnp_err)? {
        deedar_capnp::response_envelope::Deed(d) => {
            Ok(Response::Deed(read_deed(d.map_err(capnp_err)?)?))
        }
        deedar_capnp::response_envelope::Created(cr) => {
            let cr = cr.map_err(capnp_err)?;
            let deed = read_deed(cr.get_deed().map_err(capnp_err)?)?;
            let evidence = read_evidence(cr.get_evidence().map_err(capnp_err)?)?;
            Ok(Response::Created { deed, evidence })
        }
        deedar_capnp::response_envelope::Deeds(ds) => {
            let ds = ds.map_err(capnp_err)?;
            let mut out = Vec::with_capacity(ds.len() as usize);
            for d in ds.iter() {
                out.push(read_deed(d)?);
            }
            Ok(Response::Deeds(out))
        }
        deedar_capnp::response_envelope::Evidence(ev) => {
            Ok(Response::Evidence(read_evidence(ev.map_err(capnp_err)?)?))
        }
        deedar_capnp::response_envelope::Ok(()) => Ok(Response::Ok),
        deedar_capnp::response_envelope::Err(e) => Ok(Response::Err(
            e.map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?
                .to_string(),
        )),
    }
}

fn write_create_params(mut b: deedar_capnp::create_params::Builder<'_>, c: &CreateRequest) {
    b.set_id(c.id.as_ref().map(DeedId::as_str).unwrap_or(""));
    b.set_name(&c.name);
    {
        let mut sources = b.reborrow().init_sources(c.sources.len() as u32);
        for (idx, s) in c.sources.iter().enumerate() {
            write_source(sources.reborrow().get(idx as u32), s);
        }
    }
    b.set_agent_id(&c.agent_id);
    b.set_activity_id(c.activity_id.as_deref().unwrap_or(""));
    {
        let mut grants = b.reborrow().init_grants(c.grants.len() as u32);
        for (idx, g) in c.grants.iter().enumerate() {
            write_grant(grants.reborrow().get(idx as u32), g);
        }
    }
    write_body(b.reborrow().init_body(), &c.body);
    b.set_supersedes(c.supersedes.as_ref().map(DeedId::as_str).unwrap_or(""));
}

fn read_create_params(r: deedar_capnp::create_params::Reader<'_>) -> Result<CreateRequest> {
    let id = r.get_id().map_err(capnp_err)?.to_str().map_err(capnp_err)?;
    let name = r
        .get_name()
        .map_err(capnp_err)?
        .to_str()
        .map_err(capnp_err)?
        .to_string();
    let mut sources = Vec::new();
    for s in r.get_sources().map_err(capnp_err)?.iter() {
        sources.push(read_source(s)?);
    }
    let agent_id = r
        .get_agent_id()
        .map_err(capnp_err)?
        .to_str()
        .map_err(capnp_err)?
        .to_string();
    let act = r
        .get_activity_id()
        .map_err(capnp_err)?
        .to_str()
        .map_err(capnp_err)?;
    let mut grants = Vec::new();
    for g in r.get_grants().map_err(capnp_err)?.iter() {
        grants.push(read_grant(g)?);
    }
    let body = read_body(r.get_body().map_err(capnp_err)?)?;
    let sup = r
        .get_supersedes()
        .map_err(capnp_err)?
        .to_str()
        .map_err(capnp_err)?;
    Ok(CreateRequest {
        id: if id.is_empty() {
            None
        } else {
            Some(DeedId::parse(id)?)
        },
        name,
        sources,
        agent_id,
        activity_id: if act.is_empty() {
            None
        } else {
            Some(act.to_string())
        },
        grants,
        body,
        supersedes: if sup.is_empty() {
            None
        } else {
            Some(DeedId::parse(sup)?)
        },
    })
}

fn write_source(mut b: deedar_capnp::source::Builder<'_>, s: &Source) {
    match s {
        Source::Deed(id) => b.set_deed(id.as_str()),
        Source::Path(path) => b.set_path(path.to_string_lossy().as_ref()),
        Source::Url(u) => b.set_url(u.as_str()),
    }
}

fn read_source(r: deedar_capnp::source::Reader<'_>) -> Result<Source> {
    match r.which().map_err(capnp_err)? {
        deedar_capnp::source::Deed(id) => {
            let s = id.map_err(capnp_err)?.to_str().map_err(capnp_err)?;
            Ok(Source::deed(DeedId::parse(s)?))
        }
        deedar_capnp::source::Path(p) => {
            let s = p.map_err(capnp_err)?.to_str().map_err(capnp_err)?;
            Ok(Source::path(s))
        }
        deedar_capnp::source::Url(u) => {
            let s = u.map_err(capnp_err)?.to_str().map_err(capnp_err)?;
            Source::url(s)
        }
    }
}

fn write_grant(mut b: deedar_capnp::grant::Builder<'_>, g: &Grant) {
    match g {
        Grant::Host(h) => b.set_host(h.as_str()),
        Grant::Path(p) => b.set_path(p.to_string_lossy().as_ref()),
    }
}

fn read_grant(r: deedar_capnp::grant::Reader<'_>) -> Result<Grant> {
    match r.which().map_err(capnp_err)? {
        deedar_capnp::grant::Host(h) => Ok(Grant::Host(
            h.map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?
                .to_string(),
        )),
        deedar_capnp::grant::Path(p) => Ok(Grant::Path(PathBuf::from(
            p.map_err(capnp_err)?.to_str().map_err(capnp_err)?,
        ))),
    }
}

fn write_produced(mut b: deedar_capnp::produced_by::Builder<'_>, pb: &ProducedBy) {
    b.set_agent_id(&pb.agent_id);
    b.set_activity_id(pb.activity_id.as_deref().unwrap_or(""));
}

fn read_produced(r: deedar_capnp::produced_by::Reader<'_>) -> Result<ProducedBy> {
    let agent_id = r
        .get_agent_id()
        .map_err(capnp_err)?
        .to_str()
        .map_err(capnp_err)?
        .to_string();
    let act = r
        .get_activity_id()
        .map_err(capnp_err)?
        .to_str()
        .map_err(capnp_err)?;
    Ok(ProducedBy {
        agent_id,
        activity_id: if act.is_empty() {
            None
        } else {
            Some(act.to_string())
        },
    })
}

fn to_capnp_kind(k: &Kind) -> deedar_capnp::Kind {
    match k {
        Kind::File => deedar_capnp::Kind::File,
        Kind::Set => deedar_capnp::Kind::Set,
        Kind::Quote => deedar_capnp::Kind::Quote,
        Kind::Patch => deedar_capnp::Kind::Patch,
        Kind::MailDraft => deedar_capnp::Kind::MailDraft,
        Kind::Clip => deedar_capnp::Kind::Clip,
        Kind::Page => deedar_capnp::Kind::Page,
        Kind::Form => deedar_capnp::Kind::Form,
        Kind::Table => deedar_capnp::Kind::Table,
        Kind::Procedure => deedar_capnp::Kind::Procedure,
        Kind::Event => deedar_capnp::Kind::Event,
    }
}

fn from_capnp_kind(k: deedar_capnp::Kind) -> Kind {
    match k {
        deedar_capnp::Kind::File => Kind::File,
        deedar_capnp::Kind::Set => Kind::Set,
        deedar_capnp::Kind::Quote => Kind::Quote,
        deedar_capnp::Kind::Patch => Kind::Patch,
        deedar_capnp::Kind::MailDraft => Kind::MailDraft,
        deedar_capnp::Kind::Clip => Kind::Clip,
        deedar_capnp::Kind::Page => Kind::Page,
        deedar_capnp::Kind::Form => Kind::Form,
        deedar_capnp::Kind::Table => Kind::Table,
        deedar_capnp::Kind::Procedure => Kind::Procedure,
        deedar_capnp::Kind::Event => Kind::Event,
    }
}

fn to_capnp_face(f: Face) -> deedar_capnp::Face {
    match f {
        Face::Syntax => deedar_capnp::Face::Syntax,
        Face::Sheet => deedar_capnp::Face::Sheet,
        Face::Letter => deedar_capnp::Face::Letter,
        Face::Waveform => deedar_capnp::Face::Waveform,
        Face::Document => deedar_capnp::Face::Document,
    }
}

fn from_capnp_face(f: deedar_capnp::Face) -> Face {
    match f {
        deedar_capnp::Face::Syntax => Face::Syntax,
        deedar_capnp::Face::Sheet => Face::Sheet,
        deedar_capnp::Face::Letter => Face::Letter,
        deedar_capnp::Face::Waveform => Face::Waveform,
        deedar_capnp::Face::Document => Face::Document,
    }
}

fn write_body(b: deedar_capnp::body::Builder<'_>, body: &Body) {
    match body {
        Body::File { path, media_type } => {
            let mut f = b.init_file();
            f.set_path(path.to_string_lossy().as_ref());
            f.set_media_type(media_type.as_deref().unwrap_or(""));
        }
        Body::Set { title, members } => {
            let mut s = b.init_set();
            s.set_title(title);
            let mut list = s.init_members(members.len() as u32);
            for (idx, m) in members.iter().enumerate() {
                list.set(idx as u32, m.to_string_lossy().as_ref());
            }
        }
        Body::Quote {
            edition,
            start,
            end,
            excerpt,
            urls,
        } => {
            let mut q = b.init_quote();
            q.set_edition(edition);
            q.set_start(*start);
            q.set_end(*end);
            q.set_excerpt(excerpt);
            let mut list = q.init_urls(urls.len() as u32);
            for (idx, u) in urls.iter().enumerate() {
                list.set(idx as u32, u.as_str());
            }
        }
        Body::Patch {
            tree,
            diffs,
            functionaries,
        } => {
            let mut p = b.init_patch();
            p.set_tree(tree);
            {
                let mut list = p.reborrow().init_diffs(diffs.len() as u32);
                for (idx, d) in diffs.iter().enumerate() {
                    list.set(idx as u32, d.to_string_lossy().as_ref());
                }
            }
            let mut flist = p.init_functionaries(functionaries.len() as u32);
            for (idx, f) in functionaries.iter().enumerate() {
                flist.set(idx as u32, f.as_str());
            }
        }
        Body::MailDraft {
            message_id,
            in_reply_to,
            subject,
            path,
        } => {
            let mut m = b.init_mail_draft();
            m.set_message_id(message_id.as_str());
            m.set_in_reply_to(
                in_reply_to
                    .as_ref()
                    .map(MailMessageId::as_str)
                    .unwrap_or(""),
            );
            m.set_subject(subject);
            m.set_path(path.to_string_lossy().as_ref());
        }
        Body::Clip {
            sources,
            in_point,
            out_point,
            duration,
            path,
        } => {
            let mut c = b.init_clip();
            {
                let mut list = c.reborrow().init_sources(sources.len() as u32);
                for (idx, s) in sources.iter().enumerate() {
                    list.set(idx as u32, s.to_string_lossy().as_ref());
                }
            }
            c.set_in_point(*in_point);
            c.set_out_point(*out_point);
            c.set_duration(*duration);
            c.set_path(path.to_string_lossy().as_ref());
        }
        Body::Page { url, snapshot } => {
            let mut p = b.init_page();
            p.set_url(url);
            p.set_snapshot(snapshot.to_string_lossy().as_ref());
        }
        Body::Form {
            blank,
            fields,
            path,
        } => {
            let mut f = b.init_form();
            f.set_blank(blank);
            {
                let mut list = f.reborrow().init_fields(fields.len() as u32);
                for (idx, field) in fields.iter().enumerate() {
                    let mut entry = list.reborrow().get(idx as u32);
                    entry.set_name(&field.name);
                    entry.set_value(&field.value);
                }
            }
            f.set_path(path.to_string_lossy().as_ref());
        }
        Body::Table { measures } => {
            let t = b.init_table();
            let mut list = t.init_measures(measures.len() as u32);
            for (idx, m) in measures.iter().enumerate() {
                let mut entry = list.reborrow().get(idx as u32);
                entry.set_name(&m.name);
                entry.set_value(&m.value);
            }
        }
        Body::Procedure { steps } => {
            let p = b.init_procedure();
            let mut list = p.init_steps(steps.len() as u32);
            for (idx, s) in steps.iter().enumerate() {
                let mut entry = list.reborrow().get(idx as u32);
                entry.set_text(&s.text);
                entry.set_done(s.done);
            }
        }
        Body::Event { when, where_, who } => {
            let mut e = b.init_event();
            e.set_when(when);
            e.set_where(where_);
            e.set_who(who);
        }
    }
}

fn read_body(r: deedar_capnp::body::Reader<'_>) -> Result<Body> {
    match r.which().map_err(capnp_err)? {
        deedar_capnp::body::File(f) => {
            let f = f.map_err(capnp_err)?;
            let path = f
                .get_path()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?;
            let mt = f
                .get_media_type()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?;
            Ok(Body::File {
                path: PathBuf::from(path),
                media_type: if mt.is_empty() {
                    None
                } else {
                    Some(mt.to_string())
                },
            })
        }
        deedar_capnp::body::Set(s) => {
            let s = s.map_err(capnp_err)?;
            let title = s
                .get_title()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?
                .to_string();
            let mut members = Vec::new();
            for m in s.get_members().map_err(capnp_err)?.iter() {
                members.push(PathBuf::from(
                    m.map_err(capnp_err)?.to_str().map_err(capnp_err)?,
                ));
            }
            Ok(Body::Set { title, members })
        }
        deedar_capnp::body::Quote(q) => {
            let q = q.map_err(capnp_err)?;
            let edition = q
                .get_edition()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?
                .to_string();
            let excerpt = q
                .get_excerpt()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?
                .to_string();
            let mut urls = Vec::new();
            for u in q.get_urls().map_err(capnp_err)?.iter() {
                urls.push(
                    u.map_err(capnp_err)?
                        .to_str()
                        .map_err(capnp_err)?
                        .to_string(),
                );
            }
            Ok(Body::Quote {
                edition,
                start: q.get_start(),
                end: q.get_end(),
                excerpt,
                urls,
            })
        }
        deedar_capnp::body::Patch(p) => {
            let p = p.map_err(capnp_err)?;
            let tree = p
                .get_tree()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?
                .to_string();
            let mut diffs = Vec::new();
            for d in p.get_diffs().map_err(capnp_err)?.iter() {
                diffs.push(PathBuf::from(
                    d.map_err(capnp_err)?.to_str().map_err(capnp_err)?,
                ));
            }
            let mut functionaries = Vec::new();
            for f in p.get_functionaries().map_err(capnp_err)?.iter() {
                functionaries.push(
                    f.map_err(capnp_err)?
                        .to_str()
                        .map_err(capnp_err)?
                        .to_string(),
                );
            }
            Ok(Body::Patch {
                tree,
                diffs,
                functionaries,
            })
        }
        deedar_capnp::body::MailDraft(m) => {
            let m = m.map_err(capnp_err)?;
            let mid = m
                .get_message_id()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?;
            let irt = m
                .get_in_reply_to()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?;
            let subject = m
                .get_subject()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?
                .to_string();
            let path = m
                .get_path()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?;
            Ok(Body::MailDraft {
                message_id: MailMessageId::parse(mid)?,
                in_reply_to: if irt.is_empty() {
                    None
                } else {
                    Some(MailMessageId::parse(irt)?)
                },
                subject,
                path: PathBuf::from(path),
            })
        }
        deedar_capnp::body::Clip(c) => {
            let c = c.map_err(capnp_err)?;
            let mut sources = Vec::new();
            for s in c.get_sources().map_err(capnp_err)?.iter() {
                sources.push(PathBuf::from(
                    s.map_err(capnp_err)?.to_str().map_err(capnp_err)?,
                ));
            }
            let path = c
                .get_path()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?;
            Ok(Body::Clip {
                sources,
                in_point: c.get_in_point(),
                out_point: c.get_out_point(),
                duration: c.get_duration(),
                path: PathBuf::from(path),
            })
        }
        deedar_capnp::body::Page(p) => {
            let p = p.map_err(capnp_err)?;
            let url = p
                .get_url()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?
                .to_string();
            let snapshot = p
                .get_snapshot()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?;
            Ok(Body::Page {
                url,
                snapshot: PathBuf::from(snapshot),
            })
        }
        deedar_capnp::body::Form(f) => {
            let f = f.map_err(capnp_err)?;
            let blank = f
                .get_blank()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?
                .to_string();
            let mut fields = Vec::new();
            for field in f.get_fields().map_err(capnp_err)?.iter() {
                let name = field
                    .get_name()
                    .map_err(capnp_err)?
                    .to_str()
                    .map_err(capnp_err)?
                    .to_string();
                let value = field
                    .get_value()
                    .map_err(capnp_err)?
                    .to_str()
                    .map_err(capnp_err)?
                    .to_string();
                fields.push(FormField { name, value });
            }
            let path = f
                .get_path()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?;
            Ok(Body::Form {
                blank,
                fields,
                path: PathBuf::from(path),
            })
        }
        deedar_capnp::body::Table(t) => {
            let t = t.map_err(capnp_err)?;
            let mut measures = Vec::new();
            for m in t.get_measures().map_err(capnp_err)?.iter() {
                let name = m
                    .get_name()
                    .map_err(capnp_err)?
                    .to_str()
                    .map_err(capnp_err)?
                    .to_string();
                let value = m
                    .get_value()
                    .map_err(capnp_err)?
                    .to_str()
                    .map_err(capnp_err)?
                    .to_string();
                measures.push(Measure { name, value });
            }
            Ok(Body::Table { measures })
        }
        deedar_capnp::body::Procedure(p) => {
            let p = p.map_err(capnp_err)?;
            let mut steps = Vec::new();
            for s in p.get_steps().map_err(capnp_err)?.iter() {
                let text = s
                    .get_text()
                    .map_err(capnp_err)?
                    .to_str()
                    .map_err(capnp_err)?
                    .to_string();
                steps.push(Step {
                    text,
                    done: s.get_done(),
                });
            }
            Ok(Body::Procedure { steps })
        }
        deedar_capnp::body::Event(e) => {
            let e = e.map_err(capnp_err)?;
            let when = e
                .get_when()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?
                .to_string();
            let where_ = e
                .get_where()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?
                .to_string();
            let who = e
                .get_who()
                .map_err(capnp_err)?
                .to_str()
                .map_err(capnp_err)?
                .to_string();
            Ok(Body::Event { when, where_, who })
        }
    }
}

fn write_deed(mut b: deedar_capnp::deed::Builder<'_>, d: &Deed) {
    b.set_id(d.id.as_str());
    b.set_kind(to_capnp_kind(&d.kind));
    b.set_name(&d.name);
    {
        let mut paths = b.reborrow().init_paths(d.paths.len() as u32);
        for (idx, p) in d.paths.iter().enumerate() {
            paths.set(idx as u32, p.to_string_lossy().as_ref());
        }
    }
    {
        let mut sources = b.reborrow().init_sources(d.sources.len() as u32);
        for (idx, s) in d.sources.iter().enumerate() {
            write_source(sources.reborrow().get(idx as u32), s);
        }
    }
    write_produced(b.reborrow().init_produced_by(), &d.produced_by);
    {
        let mut grants = b.reborrow().init_grants(d.grants.len() as u32);
        for (idx, g) in d.grants.iter().enumerate() {
            write_grant(grants.reborrow().get(idx as u32), g);
        }
    }
    b.set_face(to_capnp_face(d.face));
    write_body(b.init_body(), &d.body);
}

fn read_deed(r: deedar_capnp::deed::Reader<'_>) -> Result<Deed> {
    let id = r.get_id().map_err(capnp_err)?.to_str().map_err(capnp_err)?;
    let kind = from_capnp_kind(r.get_kind().map_err(capnp_err)?);
    let name = r
        .get_name()
        .map_err(capnp_err)?
        .to_str()
        .map_err(capnp_err)?
        .to_string();
    let mut paths = Vec::new();
    for p in r.get_paths().map_err(capnp_err)?.iter() {
        paths.push(PathBuf::from(
            p.map_err(capnp_err)?.to_str().map_err(capnp_err)?,
        ));
    }
    let mut sources = Vec::new();
    for s in r.get_sources().map_err(capnp_err)?.iter() {
        sources.push(read_source(s)?);
    }
    let produced_by = read_produced(r.get_produced_by().map_err(capnp_err)?)?;
    let mut grants = Vec::new();
    for g in r.get_grants().map_err(capnp_err)?.iter() {
        grants.push(read_grant(g)?);
    }
    let face = from_capnp_face(r.get_face().map_err(capnp_err)?);
    let body = read_body(r.get_body().map_err(capnp_err)?)?;
    Ok(Deed {
        id: DeedId::parse(id)?,
        kind,
        name,
        paths,
        sources,
        produced_by,
        grants,
        face,
        body,
    })
}

fn write_evidence(mut b: deedar_capnp::evidence::Builder<'_>, ev: &Evidence) {
    b.set_deed_id(ev.deed_id.as_str());
    write_produced(b.reborrow().init_produced_by(), &ev.produced_by);
    {
        let mut grants = b.reborrow().init_grants(ev.grants.len() as u32);
        for (idx, g) in ev.grants.iter().enumerate() {
            write_grant(grants.reborrow().get(idx as u32), g);
        }
    }
    b.set_unix_time(ev.unix_time);
    b.set_signature(&ev.signature);
}

fn read_evidence(r: deedar_capnp::evidence::Reader<'_>) -> Result<Evidence> {
    let deed_id = r
        .get_deed_id()
        .map_err(capnp_err)?
        .to_str()
        .map_err(capnp_err)?;
    let produced_by = read_produced(r.get_produced_by().map_err(capnp_err)?)?;
    let mut grants = Vec::new();
    for g in r.get_grants().map_err(capnp_err)?.iter() {
        grants.push(read_grant(g)?);
    }
    let unix_time = r.get_unix_time();
    let signature = r.get_signature().map_err(capnp_err)?.to_vec();
    Ok(Evidence {
        deed_id: DeedId::parse(deed_id)?,
        produced_by,
        grants,
        unix_time,
        signature,
    })
}

fn wrap(rev: u32, payload: &[u8]) -> Result<Vec<u8>> {
    let len = u32::try_from(payload.len())
        .map_err(|_| Error::Decode("deedar frame exceeds u32 length".into()))?;
    // 8 + 4 + 4: magic, schema revision, payload length.
    let mut out = Vec::with_capacity(16 + payload.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&rev.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn unwrap(bytes: &[u8]) -> Result<(u32, &[u8])> {
    if bytes.len() < 16 || &bytes[..8] != MAGIC {
        return Err(Error::Decode("not a deedar Cap'n frame".into()));
    }
    let rev = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let n = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    let Some(end) = 16usize.checked_add(n) else {
        return Err(Error::Decode("truncated".into()));
    };
    if bytes.len() < end {
        return Err(Error::Decode("truncated".into()));
    }
    if bytes.len() != end {
        return Err(Error::Decode("trailing".into()));
    }
    Ok((rev, &bytes[16..end]))
}

// --- Legacy revision 1 decoder & canonical deed_bytes() ---
// Canonical `deed_bytes()` stays byte-stable so existing SHA-256 digests,
// Merkle log entries, Ed25519 host signatures and handover receipts match.

fn decode_request_legacy(p: &[u8]) -> Result<Request> {
    let (op, rest) = p
        .split_first()
        .ok_or_else(|| Error::Decode("empty".into()))?;
    match *op {
        OP_CREATE => Ok(Request::Create(Box::new(take_create(rest)?))),
        OP_GET => Ok(Request::Get(DeedId::parse(&take_str(rest)?.0)?)),
        OP_LIST => Ok(Request::List),
        OP_TRAIL => Ok(Request::Trail(DeedId::parse(&take_str(rest)?.0)?)),
        OP_DELETE => Ok(Request::Delete(DeedId::parse(&take_str(rest)?.0)?)),
        OP_EVIDENCE => Ok(Request::Evidence(DeedId::parse(&take_str(rest)?.0)?)),
        OP_LEAVE => {
            let (id, r) = take_str(rest)?;
            let (dest, _) = take_str(r)?;
            Ok(Request::Leave {
                id: DeedId::parse(&id)?,
                dest: PathBuf::from(dest),
            })
        }
        OP_TIMESTAMP => Ok(Request::Timestamp(DeedId::parse(&take_str(rest)?.0)?)),
        OP_CURRENT => Ok(Request::Current(DeedId::parse(&take_str(rest)?.0)?)),
        _ => Err(Error::Decode(format!("bad request op {op}"))),
    }
}

fn decode_response_legacy(p: &[u8]) -> Result<Response> {
    let (op, mut rest) = p
        .split_first()
        .ok_or_else(|| Error::Decode("empty".into()))?;
    match *op {
        OP_DEED => Ok(Response::Deed(take_deed(rest)?.0)),
        OP_DEED_EVIDENCE => {
            let (deed, r) = take_deed(rest)?;
            let (evidence, _) = take_evidence(r)?;
            Ok(Response::Created { deed, evidence })
        }
        OP_EVIDENCE_OK => Ok(Response::Evidence(take_evidence(rest)?.0)),
        OP_DEEDS => {
            let (n, next) = take_count(rest)?;
            rest = next;
            let mut out = Vec::new();
            for _ in 0..n {
                let (d, r) = take_deed(rest)?;
                out.push(d);
                rest = r;
            }
            Ok(Response::Deeds(out))
        }
        OP_OK => Ok(Response::Ok),
        OP_ERR => Ok(Response::Err(take_str(rest)?.0)),
        _ => Err(Error::Decode(format!("bad response op {op}"))),
    }
}

fn put_u32(p: &mut Vec<u8>, n: u32) {
    p.extend_from_slice(&n.to_le_bytes());
}

fn put_u64(p: &mut Vec<u8>, n: u64) {
    p.extend_from_slice(&n.to_le_bytes());
}

fn put_f64(p: &mut Vec<u8>, n: f64) {
    p.extend_from_slice(&n.to_le_bytes());
}

fn put_str(p: &mut Vec<u8>, s: &str) {
    put_u32(p, s.len() as u32);
    p.extend_from_slice(s.as_bytes());
}

fn take_u32(p: &[u8]) -> Result<u32> {
    if p.len() < 4 {
        return Err(Error::Decode("u32".into()));
    }
    Ok(u32::from_le_bytes(p[..4].try_into().unwrap()))
}

fn take_u64(p: &[u8]) -> Result<(u64, &[u8])> {
    if p.len() < 8 {
        return Err(Error::Decode("u64".into()));
    }
    Ok((u64::from_le_bytes(p[..8].try_into().unwrap()), &p[8..]))
}

fn take_f64(p: &[u8]) -> Result<(f64, &[u8])> {
    if p.len() < 8 {
        return Err(Error::Decode("f64".into()));
    }
    Ok((f64::from_le_bytes(p[..8].try_into().unwrap()), &p[8..]))
}

fn take_str(p: &[u8]) -> Result<(String, &[u8])> {
    let n = take_u32(p)? as usize;
    let Some(end) = 4usize.checked_add(n) else {
        return Err(Error::Decode("text".into()));
    };
    if p.len() < end {
        return Err(Error::Decode("text".into()));
    }
    let s = std::str::from_utf8(&p[4..end]).map_err(|e| Error::Decode(e.to_string()))?;
    Ok((s.to_string(), &p[end..]))
}

/// A counted run of items. `n` cannot exceed the bytes still in the frame,
/// so a hostile length cannot walk longer than the frame itself.
fn take_count(p: &[u8]) -> Result<(usize, &[u8])> {
    let n = take_u32(p)? as usize;
    let Some(rest) = p.get(4..) else {
        return Err(Error::Decode("count".into()));
    };
    if n > rest.len() {
        return Err(Error::Decode("count exceeds remaining bytes".into()));
    }
    Ok((n, rest))
}

fn take_create(mut p: &[u8]) -> Result<CreateRequest> {
    let (id, r) = take_str(p)?;
    p = r;
    let (name, r) = take_str(p)?;
    p = r;
    let (n, next) = take_count(p)?;
    p = next;
    let mut sources = Vec::new();
    for _ in 0..n {
        let (s, r) = take_source(p)?;
        sources.push(s);
        p = r;
    }
    let (agent, r) = take_str(p)?;
    p = r;
    let (act, r) = take_str(p)?;
    p = r;
    let (ng, next) = take_count(p)?;
    p = next;
    let mut grants = Vec::new();
    for _ in 0..ng {
        let (g, r) = take_grant(p)?;
        grants.push(g);
        p = r;
    }
    let (body, rest) = take_body(p)?;
    let supersedes = if rest.is_empty() {
        None
    } else {
        let (raw, _) = take_str(rest)?;
        if raw.is_empty() {
            None
        } else {
            Some(DeedId::parse(&raw)?)
        }
    };
    Ok(CreateRequest {
        id: if id.is_empty() {
            None
        } else {
            Some(DeedId::parse(&id)?)
        },
        name,
        sources,
        agent_id: agent,
        activity_id: if act.is_empty() { None } else { Some(act) },
        grants,
        body,
        supersedes,
    })
}

fn put_source(p: &mut Vec<u8>, s: &Source) {
    match s {
        Source::Deed(id) => {
            p.push(0);
            put_str(p, id.as_str());
        }
        Source::Path(path) => {
            p.push(1);
            put_str(p, &path.to_string_lossy());
        }
        Source::Url(u) => {
            p.push(2);
            put_str(p, u);
        }
    }
}

fn take_source(p: &[u8]) -> Result<(Source, &[u8])> {
    let tag = *p.first().ok_or_else(|| Error::Decode("source".into()))?;
    let (s, r) = take_str(&p[1..])?;
    let src = match tag {
        0 => Source::deed(DeedId::parse(&s)?),
        1 => Source::path(s),
        2 => Source::url(&s)?,
        _ => return Err(Error::Decode("source tag".into())),
    };
    Ok((src, r))
}

fn put_grant(p: &mut Vec<u8>, g: &Grant) {
    match g {
        Grant::Host(h) => {
            p.push(0);
            put_str(p, h);
        }
        Grant::Path(path) => {
            p.push(1);
            put_str(p, &path.to_string_lossy());
        }
    }
}

fn take_grant(p: &[u8]) -> Result<(Grant, &[u8])> {
    let tag = *p.first().ok_or_else(|| Error::Decode("grant".into()))?;
    let (s, r) = take_str(&p[1..])?;
    let g = match tag {
        0 => Grant::Host(s),
        1 => Grant::Path(PathBuf::from(s)),
        _ => return Err(Error::Decode("grant tag".into())),
    };
    Ok((g, r))
}

fn put_produced(p: &mut Vec<u8>, pb: &ProducedBy) {
    put_str(p, &pb.agent_id);
    put_str(p, pb.activity_id.as_deref().unwrap_or(""));
}

fn take_produced(p: &[u8]) -> Result<(ProducedBy, &[u8])> {
    let (agent, r) = take_str(p)?;
    let (act, r) = take_str(r)?;
    Ok((
        ProducedBy {
            agent_id: agent,
            activity_id: if act.is_empty() { None } else { Some(act) },
        },
        r,
    ))
}

fn put_kind(p: &mut Vec<u8>, k: &Kind) {
    let n = match k {
        Kind::File => 0u8,
        Kind::Set => 1,
        Kind::Quote => 2,
        Kind::Patch => 3,
        Kind::MailDraft => 4,
        Kind::Clip => 5,
        Kind::Page => 6,
        Kind::Form => 7,
        Kind::Table => 8,
        Kind::Procedure => 9,
        Kind::Event => 10,
    };
    p.push(n);
}

fn take_kind(p: &[u8]) -> Result<(Kind, &[u8])> {
    let t = *p.first().ok_or_else(|| Error::Decode("kind".into()))?;
    let k = match t {
        0 => Kind::File,
        1 => Kind::Set,
        2 => Kind::Quote,
        3 => Kind::Patch,
        4 => Kind::MailDraft,
        5 => Kind::Clip,
        6 => Kind::Page,
        7 => Kind::Form,
        8 => Kind::Table,
        9 => Kind::Procedure,
        10 => Kind::Event,
        _ => return Err(Error::Decode("kind tag".into())),
    };
    Ok((k, &p[1..]))
}

fn put_face(p: &mut Vec<u8>, f: Face) {
    p.push(match f {
        Face::Syntax => 0,
        Face::Sheet => 1,
        Face::Letter => 2,
        Face::Waveform => 3,
        Face::Document => 4,
    });
}

fn take_face(p: &[u8]) -> Result<(Face, &[u8])> {
    let t = *p.first().ok_or_else(|| Error::Decode("face".into()))?;
    let f = match t {
        0 => Face::Syntax,
        1 => Face::Sheet,
        2 => Face::Letter,
        3 => Face::Waveform,
        4 => Face::Document,
        _ => return Err(Error::Decode("face tag".into())),
    };
    Ok((f, &p[1..]))
}

fn put_body(p: &mut Vec<u8>, b: &Body) {
    match b {
        Body::File { path, media_type } => {
            p.push(0);
            put_str(p, &path.to_string_lossy());
            put_str(p, media_type.as_deref().unwrap_or(""));
        }
        Body::Set { title, members } => {
            p.push(1);
            put_str(p, title);
            put_u32(p, members.len() as u32);
            for m in members {
                put_str(p, &m.to_string_lossy());
            }
        }
        Body::Quote {
            edition,
            start,
            end,
            excerpt,
            urls,
        } => {
            p.push(2);
            put_str(p, edition);
            put_u64(p, *start);
            put_u64(p, *end);
            put_str(p, excerpt);
            put_u32(p, urls.len() as u32);
            for u in urls {
                put_str(p, u);
            }
        }
        Body::Patch {
            tree,
            diffs,
            functionaries,
        } => {
            p.push(3);
            put_str(p, tree);
            put_u32(p, diffs.len() as u32);
            for d in diffs {
                put_str(p, &d.to_string_lossy());
            }
            put_u32(p, functionaries.len() as u32);
            for f in functionaries {
                put_str(p, f);
            }
        }
        Body::MailDraft {
            message_id,
            in_reply_to,
            subject,
            path,
        } => {
            p.push(4);
            put_str(p, message_id.as_str());
            put_str(
                p,
                in_reply_to
                    .as_ref()
                    .map(MailMessageId::as_str)
                    .unwrap_or(""),
            );
            put_str(p, subject);
            put_str(p, &path.to_string_lossy());
        }
        Body::Clip {
            sources,
            in_point,
            out_point,
            duration,
            path,
        } => {
            p.push(5);
            put_u32(p, sources.len() as u32);
            for s in sources {
                put_str(p, &s.to_string_lossy());
            }
            put_f64(p, *in_point);
            put_f64(p, *out_point);
            put_f64(p, *duration);
            put_str(p, &path.to_string_lossy());
        }
        Body::Page { url, snapshot } => {
            p.push(6);
            put_str(p, url);
            put_str(p, &snapshot.to_string_lossy());
        }
        Body::Form {
            blank,
            fields,
            path,
        } => {
            p.push(7);
            put_str(p, blank);
            put_u32(p, fields.len() as u32);
            for f in fields {
                put_str(p, &f.name);
                put_str(p, &f.value);
            }
            put_str(p, &path.to_string_lossy());
        }
        Body::Table { measures } => {
            p.push(8);
            put_u32(p, measures.len() as u32);
            for m in measures {
                put_str(p, &m.name);
                put_str(p, &m.value);
            }
        }
        Body::Procedure { steps } => {
            p.push(9);
            put_u32(p, steps.len() as u32);
            for s in steps {
                put_str(p, &s.text);
                p.push(u8::from(s.done));
            }
        }
        Body::Event { when, where_, who } => {
            p.push(10);
            put_str(p, when);
            put_str(p, where_);
            put_str(p, who);
        }
    }
}

fn take_body(mut p: &[u8]) -> Result<(Body, &[u8])> {
    let tag = *p.first().ok_or_else(|| Error::Decode("body".into()))?;
    p = &p[1..];
    match tag {
        0 => {
            let (path, r) = take_str(p)?;
            let (mt, r) = take_str(r)?;
            Ok((
                Body::File {
                    path: PathBuf::from(path),
                    media_type: if mt.is_empty() { None } else { Some(mt) },
                },
                r,
            ))
        }
        1 => {
            let (title, r) = take_str(p)?;
            let (n, mut r) = take_count(r)?;
            let mut members = Vec::new();
            for _ in 0..n {
                let (s, nr) = take_str(r)?;
                members.push(PathBuf::from(s));
                r = nr;
            }
            Ok((Body::Set { title, members }, r))
        }
        2 => {
            let (edition, r) = take_str(p)?;
            let (start, r) = take_u64(r)?;
            let (end, r) = take_u64(r)?;
            let (excerpt, r) = take_str(r)?;
            let (n, mut r) = take_count(r)?;
            let mut urls = Vec::new();
            for _ in 0..n {
                let (u, nr) = take_str(r)?;
                urls.push(u);
                r = nr;
            }
            Ok((
                Body::Quote {
                    edition,
                    start,
                    end,
                    excerpt,
                    urls,
                },
                r,
            ))
        }
        3 => {
            let (tree, r) = take_str(p)?;
            let (n, mut r) = take_count(r)?;
            let mut diffs = Vec::new();
            for _ in 0..n {
                let (s, nr) = take_str(r)?;
                diffs.push(PathBuf::from(s));
                r = nr;
            }
            let (nf, next) = take_count(r)?;
            r = next;
            let mut functionaries = Vec::new();
            for _ in 0..nf {
                let (s, nr) = take_str(r)?;
                functionaries.push(s);
                r = nr;
            }
            Ok((
                Body::Patch {
                    tree,
                    diffs,
                    functionaries,
                },
                r,
            ))
        }
        4 => {
            let (mid, r) = take_str(p)?;
            let (irt, r) = take_str(r)?;
            let (subject, r) = take_str(r)?;
            let (path, r) = take_str(r)?;
            Ok((
                Body::MailDraft {
                    message_id: MailMessageId::parse(&mid)?,
                    in_reply_to: if irt.is_empty() {
                        None
                    } else {
                        Some(MailMessageId::parse(&irt)?)
                    },
                    subject,
                    path: PathBuf::from(path),
                },
                r,
            ))
        }
        5 => {
            let (n, mut r) = take_count(p)?;
            let mut sources = Vec::new();
            for _ in 0..n {
                let (s, nr) = take_str(r)?;
                sources.push(PathBuf::from(s));
                r = nr;
            }
            let (in_point, r) = take_f64(r)?;
            let (out_point, r) = take_f64(r)?;
            let (duration, r) = take_f64(r)?;
            let (path, r) = take_str(r)?;
            Ok((
                Body::Clip {
                    sources,
                    in_point,
                    out_point,
                    duration,
                    path: PathBuf::from(path),
                },
                r,
            ))
        }
        6 => {
            let (url, r) = take_str(p)?;
            let (snap, r) = take_str(r)?;
            Ok((
                Body::Page {
                    url,
                    snapshot: PathBuf::from(snap),
                },
                r,
            ))
        }
        7 => {
            let (blank, r) = take_str(p)?;
            let (n, mut r) = take_count(r)?;
            let mut fields = Vec::new();
            for _ in 0..n {
                let (name, nr) = take_str(r)?;
                let (value, nr) = take_str(nr)?;
                fields.push(FormField { name, value });
                r = nr;
            }
            let (path, r) = take_str(r)?;
            Ok((
                Body::Form {
                    blank,
                    fields,
                    path: PathBuf::from(path),
                },
                r,
            ))
        }
        8 => {
            let (n, mut r) = take_count(p)?;
            let mut measures = Vec::new();
            for _ in 0..n {
                let (name, nr) = take_str(r)?;
                let (value, nr) = take_str(nr)?;
                measures.push(Measure { name, value });
                r = nr;
            }
            Ok((Body::Table { measures }, r))
        }
        9 => {
            let (n, mut r) = take_count(p)?;
            let mut steps = Vec::new();
            for _ in 0..n {
                let (text, nr) = take_str(r)?;
                let done = *nr.first().ok_or_else(|| Error::Decode("step".into()))? != 0;
                steps.push(Step { text, done });
                r = &nr[1..];
            }
            Ok((Body::Procedure { steps }, r))
        }
        10 => {
            let (when, r) = take_str(p)?;
            let (where_, r) = take_str(r)?;
            let (who, r) = take_str(r)?;
            Ok((Body::Event { when, where_, who }, r))
        }
        _ => Err(Error::Decode("body tag".into())),
    }
}

pub fn deed_bytes(d: &Deed) -> Vec<u8> {
    let mut p = Vec::new();
    put_deed(&mut p, d);
    p
}

/// A deed from its canonical bytes, as `deed.bin` exports it.
///
/// # Errors
///
/// Fails when the bytes do not decode as one deed exactly.
pub fn deed_from_bytes(bytes: &[u8]) -> Result<Deed> {
    let (deed, rest) = take_deed(bytes)?;
    if rest.is_empty() {
        Ok(deed)
    } else {
        Err(Error::Decode("deed bytes: trailing".into()))
    }
}

fn put_deed(p: &mut Vec<u8>, d: &Deed) {
    put_str(p, d.id.as_str());
    put_kind(p, &d.kind);
    put_str(p, &d.name);
    put_u32(p, d.paths.len() as u32);
    for path in &d.paths {
        put_str(p, &path.to_string_lossy());
    }
    put_u32(p, d.sources.len() as u32);
    for s in &d.sources {
        put_source(p, s);
    }
    put_produced(p, &d.produced_by);
    put_u32(p, d.grants.len() as u32);
    for g in &d.grants {
        put_grant(p, g);
    }
    put_face(p, d.face);
    put_body(p, &d.body);
}

fn take_deed(mut p: &[u8]) -> Result<(Deed, &[u8])> {
    let (id, r) = take_str(p)?;
    p = r;
    let (kind, r) = take_kind(p)?;
    p = r;
    let (name, r) = take_str(p)?;
    p = r;
    let (n, next) = take_count(p)?;
    p = next;
    let mut paths = Vec::new();
    for _ in 0..n {
        let (s, r) = take_str(p)?;
        paths.push(PathBuf::from(s));
        p = r;
    }
    let (ns, next) = take_count(p)?;
    p = next;
    let mut sources = Vec::new();
    for _ in 0..ns {
        let (s, r) = take_source(p)?;
        sources.push(s);
        p = r;
    }
    let (produced_by, r) = take_produced(p)?;
    p = r;
    let (ng, next) = take_count(p)?;
    p = next;
    let mut grants = Vec::new();
    for _ in 0..ng {
        let (g, r) = take_grant(p)?;
        grants.push(g);
        p = r;
    }
    let (face, r) = take_face(p)?;
    p = r;
    let (body, r) = take_body(p)?;
    Ok((
        Deed {
            id: DeedId::parse(&id)?,
            kind,
            name,
            paths,
            sources,
            produced_by,
            grants,
            face,
            body,
        },
        r,
    ))
}

fn take_evidence(mut p: &[u8]) -> Result<(Evidence, &[u8])> {
    let (id, r) = take_str(p)?;
    p = r;
    let (produced_by, r) = take_produced(p)?;
    p = r;
    let (n, next) = take_count(p)?;
    p = next;
    let mut grants = Vec::new();
    for _ in 0..n {
        let (g, r) = take_grant(p)?;
        grants.push(g);
        p = r;
    }
    let (unix_time, r) = take_u64(p)?;
    p = r;
    let sl = take_u32(p)? as usize;
    p = &p[4..];
    if p.len() < sl {
        return Err(Error::Decode("sig".into()));
    }
    let signature = p[..sl].to_vec();
    Ok((
        Evidence {
            deed_id: DeedId::parse(&id)?,
            produced_by,
            grants,
            unix_time,
            signature,
        },
        &p[sl..],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_deed(kind: Kind, body: Body) -> Deed {
        Deed {
            id: DeedId::parse(&format!("deed-{}-sample", kind.token())).unwrap(),
            kind,
            name: "sample".into(),
            paths: vec![PathBuf::from(
                "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            )],
            sources: vec![
                Source::deed(DeedId::parse("deed-file-prev").unwrap()),
                Source::path("/tmp/in"),
                Source::url("https://example.org/doc").unwrap(),
            ],
            produced_by: ProducedBy {
                agent_id: "seat-a".into(),
                activity_id: Some("act-1".into()),
            },
            grants: vec![
                Grant::Host("example.org".into()),
                Grant::Path(PathBuf::from("/tmp")),
            ],
            face: Face::Document,
            body,
        }
    }

    #[test]
    fn capnp_rev2_request_and_response_roundtrip_all_variants() {
        let bodies = vec![
            (
                Kind::File,
                Body::File {
                    path: PathBuf::from("a.txt"),
                    media_type: Some("text/plain".into()),
                },
            ),
            (
                Kind::Set,
                Body::Set {
                    title: "bundle".into(),
                    members: vec![PathBuf::from("m1"), PathBuf::from("m2")],
                },
            ),
            (
                Kind::Quote,
                Body::Quote {
                    edition: "ed1".into(),
                    start: 10,
                    end: 42,
                    excerpt: "hello".into(),
                    urls: vec!["https://example.org/q".into()],
                },
            ),
            (
                Kind::Patch,
                Body::Patch {
                    tree: "abc123".into(),
                    diffs: vec![PathBuf::from("0001.patch")],
                    functionaries: vec!["rev1".into()],
                },
            ),
            (
                Kind::MailDraft,
                Body::MailDraft {
                    message_id: MailMessageId::parse("<a@example.org>").unwrap(),
                    in_reply_to: Some(MailMessageId::parse("<b@example.org>").unwrap()),
                    subject: "subj".into(),
                    path: PathBuf::from("draft.eml"),
                },
            ),
            (
                Kind::Clip,
                Body::Clip {
                    sources: vec![PathBuf::from("a.wav")],
                    in_point: 1.5,
                    out_point: 4.25,
                    duration: 2.75,
                    path: PathBuf::from("clip.wav"),
                },
            ),
            (
                Kind::Page,
                Body::Page {
                    url: "https://example.org/p".into(),
                    snapshot: PathBuf::from("snap.html"),
                },
            ),
            (
                Kind::Form,
                Body::Form {
                    blank: "f1".into(),
                    fields: vec![FormField {
                        name: "k".into(),
                        value: "v".into(),
                    }],
                    path: PathBuf::from("form.pdf"),
                },
            ),
            (
                Kind::Table,
                Body::Table {
                    measures: vec![Measure {
                        name: "m".into(),
                        value: "1.0".into(),
                    }],
                },
            ),
            (
                Kind::Procedure,
                Body::Procedure {
                    steps: vec![Step {
                        text: "step 1".into(),
                        done: true,
                    }],
                },
            ),
            (
                Kind::Event,
                Body::Event {
                    when: "2026-12-07".into(),
                    where_: "lab".into(),
                    who: "owner".into(),
                },
            ),
        ];

        for (kind, body) in bodies {
            let deed = sample_deed(kind, body.clone());
            let frame = encode_response(&Response::Deed(deed.clone())).unwrap();
            assert_eq!(&frame[..8], MAGIC);
            assert_eq!(
                u32::from_le_bytes(frame[8..12].try_into().unwrap()),
                REV_CAPNP
            );
            match decode_response(&frame).unwrap() {
                Response::Deed(got) => assert_eq!(got, deed),
                _ => panic!("expected Response::Deed"),
            }

            let req = Request::Create(Box::new(CreateRequest {
                id: Some(deed.id.clone()),
                name: deed.name.clone(),
                sources: deed.sources.clone(),
                agent_id: deed.produced_by.agent_id.clone(),
                activity_id: deed.produced_by.activity_id.clone(),
                grants: deed.grants.clone(),
                body,
                supersedes: Some(DeedId::parse("deed-file-old").unwrap()),
            }));
            let rframe = encode_request(&req).unwrap();
            assert_eq!(
                u32::from_le_bytes(rframe[8..12].try_into().unwrap()),
                REV_CAPNP
            );
            match decode_request(&rframe).unwrap() {
                Request::Create(got) => {
                    assert_eq!(got.id, Some(deed.id));
                    assert_eq!(
                        got.supersedes,
                        Some(DeedId::parse("deed-file-old").unwrap())
                    );
                }
                _ => panic!("expected Request::Create"),
            }
        }
    }

    #[test]
    fn legacy_rev1_response_still_decodes() {
        let deed = sample_deed(
            Kind::Quote,
            Body::Quote {
                edition: "ed".into(),
                start: 0,
                end: 3,
                excerpt: "abc".into(),
                urls: vec!["https://example.org".into()],
            },
        );
        let mut legacy_payload = vec![OP_DEED];
        put_deed(&mut legacy_payload, &deed);
        let frame = wrap(REV_LEGACY, &legacy_payload).unwrap();
        match decode_response(&frame).unwrap() {
            Response::Deed(got) => assert_eq!(got, deed),
            _ => panic!("expected legacy Response::Deed"),
        }
    }

    #[test]
    fn a_frame_with_trailing_bytes_or_a_huge_count_is_refused() {
        let frame = encode_response(&Response::Ok).unwrap();
        let mut extra = frame.clone();
        extra.push(0);
        match decode_response(&extra) {
            Err(err) => assert!(err.to_string().contains("trailing"), "{err}"),
            Ok(_) => panic!("trailing bytes were accepted"),
        }

        let mut hostile = vec![OP_DEEDS];
        hostile.extend_from_slice(&u32::MAX.to_le_bytes());
        match decode_response_legacy(&hostile) {
            Err(err) => assert!(err.to_string().contains("count"), "{err}"),
            Ok(_) => panic!("a huge count was accepted"),
        }
    }
}
