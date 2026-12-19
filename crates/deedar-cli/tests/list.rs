//! `deedar list` prints the deeds a filter names, and no others.
//!
//! The shelf holds a quote whose excerpt says RFC 9162, a quote that does
//! not, and a file whose name says RFC. `--kind quote --text rfc` keeps the
//! first quote.
//!
//! `--limit` keeps the first N of that list. `--since` keeps the deeds
//! after one accession. The two apply after the other filters, `--since`
//! first.

use std::path::Path;
use std::process::{Command, Output};

fn output(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_deedar"))
        .args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("DEEDAR_HOST_SIGNING_KEY", "off")
        .env_remove("DEEDAR_HOST_KEY")
        .env_remove("DEEDAR_URL")
        .current_dir(home)
        .output()
        .expect("deedar runs")
}

fn deedar(home: &Path, args: &[&str]) -> String {
    let out = output(home, args);
    assert!(
        out.status.success(),
        "deedar {args:?}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr).as_ref(), "");
    String::from_utf8(out.stdout).expect("stdout is utf8")
}

fn refused(home: &Path, args: &[&str], stderr: &str) {
    let out = output(home, args);
    assert_eq!(out.status.code(), Some(1), "{args:?} {:?}", out.status);
    assert_eq!(String::from_utf8_lossy(&out.stdout).as_ref(), "");
    assert_eq!(String::from_utf8_lossy(&out.stderr).as_ref(), stderr);
}

/// Accessions, in the order `list` prints them. One `id=` line per deed.
fn accessions(stdout: &str) -> Vec<&str> {
    stdout
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("id=")?;
            Some(rest.split_once(' ').map(|(id, _)| id).unwrap_or(rest))
        })
        .collect()
}

#[test]
fn list_kind_and_text_prints_only_the_matching_deeds() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let url = format!("file://{}", home.join("store").display());
    let notes = home.join("notes.txt");
    std::fs::write(&notes, b"notes").unwrap();

    deedar(
        home,
        &[
            "--url",
            &url,
            "create",
            "quote",
            "--id",
            "deed-quote-ctlog",
            "--name",
            "ct log",
            "--excerpt",
            "the quote taken from RFC 9162",
            "--src-url",
            "https://example.invalid/ct",
            "--agent",
            "seat",
        ],
    );
    deedar(
        home,
        &[
            "--url",
            &url,
            "create",
            "quote",
            "--id",
            "deed-quote-plain",
            "--name",
            "heat pump",
            "--excerpt",
            "a heat pump moves heat",
            "--src-url",
            "https://example.invalid/heat",
            "--agent",
            "seat",
        ],
    );
    deedar(
        home,
        &[
            "--url",
            &url,
            "create",
            "file",
            "--id",
            "deed-file-notes",
            "--name",
            "RFC notes",
            "--path",
            notes.to_str().unwrap(),
            "--agent",
            "other",
        ],
    );

    let whole = deedar(home, &["--url", &url, "list"]);
    assert_eq!(
        accessions(&whole),
        ["deed-file-notes", "deed-quote-ctlog", "deed-quote-plain"]
    );

    let by_text = deedar(home, &["--url", &url, "list", "--text", "rfc"]);
    assert_eq!(
        accessions(&by_text),
        ["deed-file-notes", "deed-quote-ctlog"]
    );

    let matched = deedar(
        home,
        &["--url", &url, "list", "--kind", "quote", "--text", "rfc"],
    );
    assert_eq!(accessions(&matched), ["deed-quote-ctlog"]);
    assert!(
        matched.contains("excerpt=the quote taken from RFC 9162\n"),
        "{matched}"
    );
    assert!(!matched.contains("deed-quote-plain"), "{matched}");
    assert!(!matched.contains("deed-file-notes"), "{matched}");

    let by_agent = deedar(home, &["--url", &url, "list", "--agent", "other"]);
    assert_eq!(accessions(&by_agent), ["deed-file-notes"]);
}

/// Three deeds. Accession order is the file, then the two quotes, which is
/// not the order they were written.
fn shelf(home: &Path) -> String {
    let url = format!("file://{}", home.join("store").display());
    let notes = home.join("notes.txt");
    std::fs::write(&notes, b"notes").unwrap();
    deedar(
        home,
        &[
            "--url",
            &url,
            "create",
            "quote",
            "--id",
            "deed-quote-ctlog",
            "--name",
            "ct log",
            "--excerpt",
            "the quote taken from the log note",
            "--src-url",
            "https://example.invalid/ct",
            "--agent",
            "seat",
        ],
    );
    deedar(
        home,
        &[
            "--url",
            &url,
            "create",
            "quote",
            "--id",
            "deed-quote-plain",
            "--name",
            "heat pump",
            "--excerpt",
            "a heat pump moves heat",
            "--src-url",
            "https://example.invalid/heat",
            "--agent",
            "seat",
        ],
    );
    deedar(
        home,
        &[
            "--url",
            &url,
            "create",
            "file",
            "--id",
            "deed-file-notes",
            "--name",
            "field notes",
            "--path",
            notes.to_str().unwrap(),
            "--agent",
            "other",
        ],
    );
    url
}

const ORDER: [&str; 3] = ["deed-file-notes", "deed-quote-ctlog", "deed-quote-plain"];

#[test]
fn limit_keeps_the_first_deeds_in_accession_order() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let url = shelf(home);
    let whole = deedar(home, &["--url", &url, "list"]);
    assert_eq!(accessions(&whole), ORDER);
    let first_two = deedar(home, &["--url", &url, "list", "--limit", "2"]);
    assert_eq!(
        accessions(&first_two),
        ["deed-file-notes", "deed-quote-ctlog"]
    );
    assert!(whole.starts_with(first_two.as_str()), "{first_two}");
    let quotes = deedar(
        home,
        &["--url", &url, "list", "--kind", "quote", "--limit", "1"],
    );
    assert_eq!(accessions(&quotes), ["deed-quote-ctlog"]);
}

#[test]
fn since_keeps_the_deeds_after_one_accession() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let url = shelf(home);
    let after_first = deedar(home, &["--url", &url, "list", "--since", "deed-file-notes"]);
    assert_eq!(
        accessions(&after_first),
        ["deed-quote-ctlog", "deed-quote-plain"]
    );
    let by_prefix = deedar(home, &["--url", &url, "list", "--since", "deed-file-n"]);
    assert_eq!(
        accessions(&by_prefix),
        ["deed-quote-ctlog", "deed-quote-plain"]
    );
    let after_last = deedar(
        home,
        &["--url", &url, "list", "--since", "deed-quote-plain"],
    );
    assert_eq!(after_last, "");
}

#[test]
fn since_and_limit_combine_with_the_other_filters() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let url = shelf(home);
    let next_one = deedar(
        home,
        &[
            "--url",
            &url,
            "list",
            "--since",
            "deed-file-notes",
            "--limit",
            "1",
        ],
    );
    assert_eq!(accessions(&next_one), ["deed-quote-ctlog"]);
    let matched = deedar(
        home,
        &[
            "--url",
            &url,
            "list",
            "--kind",
            "quote",
            "--agent",
            "seat",
            "--text",
            "log",
            "--since",
            "deed-file-notes",
            "--limit",
            "5",
        ],
    );
    assert_eq!(accessions(&matched), ["deed-quote-ctlog"]);
    assert!(
        matched.contains("excerpt=the quote taken from the log note\n"),
        "{matched}"
    );
}

#[test]
fn since_unknown_and_ambiguous_are_refused() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let url = shelf(home);
    let list = format!("`deedar --url {url} list`");
    refused(
        home,
        &["--url", &url, "list", "--since", "deed-quote-missing"],
        &format!("deedar: unknown accession deed-quote-missing; {list}\n"),
    );
    refused(
        home,
        &["--url", &url, "list", "--since", "deed-quote"],
        &format!(
            "deedar: ambiguous prefix deed-quote matches 2 deeds, at most 8 in byte order: \
             deed-quote-ctlog, deed-quote-plain; {list}\n"
        ),
    );
}

#[test]
fn limit_zero_negative_and_text_are_refused() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let url = shelf(home);
    let err = "deedar: list: --limit needs a whole number of 1 or more\n";
    for bad in ["0", "-1", "abc"] {
        refused(home, &["--url", &url, "list", "--limit", bad], err);
    }
}

/// `get` resolves a tombstoned accession and then refuses to read it.
/// `--since` uses that same line. A prefix of only that deed is unknown,
/// which is also what `get` prints, because the live shelf no longer has it.
#[test]
fn since_a_tombstoned_accession_is_refused_like_get() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let url = shelf(home);
    deedar(home, &["--url", &url, "delete", "deed-file-notes"]);
    let got = output(home, &["--url", &url, "get", "deed-file-notes"]);
    let listed = output(home, &["--url", &url, "list", "--since", "deed-file-notes"]);
    assert_eq!(got.status.code(), Some(1));
    assert_eq!(listed.status.code(), got.status.code());
    assert_eq!(
        String::from_utf8_lossy(&listed.stdout).as_ref(),
        String::from_utf8_lossy(&got.stdout).as_ref()
    );
    assert_eq!(
        String::from_utf8_lossy(&listed.stderr).as_ref(),
        String::from_utf8_lossy(&got.stderr).as_ref()
    );
    assert_eq!(
        String::from_utf8_lossy(&listed.stderr).as_ref(),
        "deedar: deed tombstoned: deed-file-notes\n"
    );

    let prefix = output(home, &["--url", &url, "get", "deed-file-n"]);
    let since_prefix = output(home, &["--url", &url, "list", "--since", "deed-file-n"]);
    assert_eq!(prefix.status.code(), Some(1));
    assert_eq!(since_prefix.status.code(), prefix.status.code());
    assert_eq!(
        String::from_utf8_lossy(&since_prefix.stderr).as_ref(),
        String::from_utf8_lossy(&prefix.stderr).as_ref()
    );
}

fn quote(home: &Path, url: &str, id: &str) {
    deedar(
        home,
        &[
            "--url",
            url,
            "create",
            "quote",
            "--id",
            id,
            "--name",
            "note",
            "--excerpt",
            "one deed",
            "--src-url",
            "https://example.invalid/one",
            "--agent",
            "seat",
        ],
    );
}

fn too_large() -> String {
    format!(
        "deedar: list: --limit is too large; the most it takes is {}\n",
        usize::MAX
    )
}

const WHOLE: &str = "deedar: list: --limit needs a whole number of 1 or more\n";
const BLANK: &str = "deedar: list: --since needs an accession, not a blank value\n";

fn once(flag: &str) -> String {
    format!("deedar: list: {flag} was given more than once; it takes one value\n")
}

fn unknown(url: &str, id: &str) -> String {
    format!("deedar: unknown accession {id}; `deedar --url {url} list`\n")
}

fn no_store_note(path: &Path) -> String {
    format!(
        "deedar: no store at {} yet; `deedar create --help` shows how to make the first deed, \
         and create makes the store\n",
        path.display()
    )
}

/// A limit past what `usize` can store is too large, and the line names the
/// most this build takes. The largest value is kept.
#[test]
fn an_overlong_limit_is_refused_as_too_large() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let url = shelf(home);
    let long = "9".repeat(40);
    let err = too_large();
    refused(home, &["--url", &url, "list", "--limit", &long], &err);
    refused(
        home,
        &["--url", &url, "list", "--limit", "99999999999999999999"],
        &err,
    );
}

/// `usize::MAX` and a limit at or above the shelf print the same bytes as
/// `list` with no limit. Only zeros, however long, are still not one or more.
#[test]
fn a_limit_at_the_maximum_or_past_the_store_prints_the_whole_list() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let url = shelf(home);
    let whole = deedar(home, &["--url", &url, "list"]);
    let max = usize::MAX.to_string();
    assert_eq!(
        deedar(home, &["--url", &url, "list", "--limit", &max]),
        whole
    );
    assert_eq!(
        deedar(home, &["--url", &url, "list", "--limit", "3"]),
        whole
    );
    assert_eq!(
        deedar(home, &["--url", &url, "list", "--limit", "4"]),
        whole
    );
    let one = deedar(home, &["--url", &url, "list", "--limit", "1"]);
    assert_eq!(accessions(&one), ["deed-file-notes"]);

    let zeros = "0".repeat(30);
    refused(home, &["--url", &url, "list", "--limit", &zeros], WHOLE);
    refused(home, &["--url", &url, "list", "--limit", "00"], WHOLE);
    refused(home, &["--url", &url, "list", "--limit", ""], WHOLE);
    refused(home, &["--url", &url, "list", "--limit", "+1"], WHOLE);
}

/// A blank `--since` used to match the only deed of a one-deed store and
/// print nothing. It is refused there and on the shelf. An empty `--text`
/// still keeps every deed.
#[test]
fn a_blank_since_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let url = format!("file://{}", home.join("store").display());
    quote(home, &url, "deed-quote-only");
    for blank in ["", " ", "\t"] {
        refused(home, &["--url", &url, "list", "--since", blank], BLANK);
    }

    let shelf_home = tempfile::tempdir().unwrap();
    let shelf_home = shelf_home.path();
    let shelf_url = shelf(shelf_home);
    for blank in ["", " ", "\t"] {
        refused(
            shelf_home,
            &["--url", &shelf_url, "list", "--since", blank],
            BLANK,
        );
    }
    refused(
        shelf_home,
        &[
            "--url",
            &shelf_url,
            "list",
            "--since",
            "",
            "--since",
            "deed-file-notes",
        ],
        BLANK,
    );
    let whole = deedar(shelf_home, &["--url", &shelf_url, "list"]);
    assert_eq!(
        deedar(shelf_home, &["--url", &shelf_url, "list", "--text", ""]),
        whole
    );
}

/// A second `--limit` or `--since` is refused, including two equal values
/// and a second flag with another flag between the two.
#[test]
fn a_repeated_limit_or_since_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let url = shelf(home);
    let limit = once("--limit");
    let since = once("--since");
    refused(
        home,
        &["--url", &url, "list", "--limit", "1", "--limit", "2"],
        &limit,
    );
    refused(
        home,
        &["--url", &url, "list", "--limit", "2", "--limit", "2"],
        &limit,
    );
    refused(
        home,
        &[
            "--url",
            &url,
            "list",
            "--since",
            "deed-file-notes",
            "--since",
            "deed-quote-ctlog",
        ],
        &since,
    );
    refused(
        home,
        &[
            "--url", &url, "list", "--limit", "1", "--kind", "quote", "--limit", "2",
        ],
        &limit,
    );
    refused(
        home,
        &[
            "--url",
            &url,
            "list",
            "--since",
            "deed-file-notes",
            "--text",
            "log",
            "--since",
            "deed-quote-plain",
        ],
        &since,
    );
    refused(
        home,
        &["--url", &url, "list", "--limit", "1", "--limit"],
        &limit,
    );
}

/// A `--since` later than every deed is not a way to ask for an empty list.
/// A prefix that matches nothing is the same refusal.
#[test]
fn a_since_after_every_deed_is_an_unknown_accession() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let url = shelf(home);
    for id in ["deed-quote-zzz", "deed-zzz-later", "zzz"] {
        refused(
            home,
            &["--url", &url, "list", "--since", id],
            &unknown(&url, id),
        );
    }
}

/// A store whose only deed was deleted lists nothing. `--limit` does too.
/// An unknown `--since` is refused, and the tombstoned accession is named.
#[test]
fn an_empty_store_lists_nothing_and_refuses_since() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let url = format!("file://{}", home.join("store").display());
    quote(home, &url, "deed-quote-only");
    deedar(home, &["--url", &url, "delete", "deed-quote-only"]);
    assert_eq!(deedar(home, &["--url", &url, "list"]), "");
    assert_eq!(deedar(home, &["--url", &url, "list", "--limit", "3"]), "");
    refused(
        home,
        &["--url", &url, "list", "--since", "deed-x"],
        &unknown(&url, "deed-x"),
    );
    refused(
        home,
        &["--url", &url, "list", "--since", "deed-quote-only"],
        "deedar: deed tombstoned: deed-quote-only\n",
    );
}

/// Good flags at a path with no store still print the note and make no
/// directory. A blank, a repeat, or a limit that is too large is refused,
/// and that path is still not created.
#[test]
fn list_flags_at_a_missing_store_are_checked_before_the_note() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let at = home.join("fresh");
    let url = format!("file://{}", at.display());
    let out = output(
        home,
        &["--url", &url, "list", "--since", "deed-x", "--limit", "2"],
    );
    assert_eq!(out.status.code(), Some(0), "{:?}", out.status);
    assert_eq!(String::from_utf8_lossy(&out.stdout).as_ref(), "");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).as_ref(),
        no_store_note(&at)
    );
    assert!(!at.exists(), "a list made the store");

    refused(home, &["--url", &url, "list", "--since", ""], BLANK);
    refused(home, &["--url", &url, "list", "--since", " "], BLANK);
    refused(home, &["--url", &url, "list", "--since", "\t"], BLANK);
    refused(
        home,
        &["--url", &url, "list", "--limit", "1", "--limit", "2"],
        &once("--limit"),
    );
    refused(
        home,
        &[
            "--url", &url, "list", "--since", "deed-a", "--since", "deed-b",
        ],
        &once("--since"),
    );
    let long = "9".repeat(40);
    refused(
        home,
        &["--url", &url, "list", "--limit", &long],
        &too_large(),
    );
    assert!(!at.exists(), "a refusal made the store");
}

/// Every flag `list` refuses at a store is refused at a path with no store,
/// in the same words, before the note. That path is still not created.
#[test]
fn a_list_flag_refused_at_a_store_is_refused_the_same_at_a_missing_store() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let url = shelf(home);
    let at = home.join("fresh");
    let fresh = format!("file://{}", at.display());
    let bad: [&[&str]; 7] = [
        &["--limit", "0"],
        &["--limit", "abc"],
        &["--limit", "-1"],
        &["--kind", "nope"],
        &["--bogus"],
        &["--since"],
        &["--limit"],
    ];
    for flags in bad {
        let at_store = output(home, &[&["--url", &url, "list"], flags].concat());
        let missing = output(home, &[&["--url", &fresh, "list"], flags].concat());
        assert_eq!(at_store.status.code(), Some(1), "{flags:?}");
        assert_eq!(missing.status.code(), Some(1), "{flags:?}");
        assert_eq!(String::from_utf8_lossy(&missing.stdout).as_ref(), "");
        assert_eq!(missing.stderr, at_store.stderr, "{flags:?}");
    }
    assert!(!at.exists(), "a refusal made the store");
}

/// A second `--kind`, `--agent` or `--text` is refused, equal values
/// included. The line names the flag and says it takes one value.
/// A first `--kind` that is not a kind is still that refusal.
#[test]
fn a_repeated_kind_agent_or_text_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let url = shelf(home);
    let kind = once("--kind");
    let agent = once("--agent");
    let text = once("--text");
    refused(
        home,
        &["--url", &url, "list", "--kind", "file", "--kind", "quote"],
        &kind,
    );
    refused(
        home,
        &[
            "--url", &url, "list", "--kind", "file", "--agent", "seat", "--kind", "quote",
        ],
        &kind,
    );
    refused(
        home,
        &["--url", &url, "list", "--kind", "quote", "--kind", "quote"],
        &kind,
    );
    refused(
        home,
        &["--url", &url, "list", "--kind", "file", "--kind"],
        &kind,
    );
    refused(
        home,
        &["--url", &url, "list", "--agent", "seat", "--agent", "other"],
        &agent,
    );
    refused(
        home,
        &["--url", &url, "list", "--agent", "seat", "--agent", "seat"],
        &agent,
    );
    refused(
        home,
        &["--url", &url, "list", "--agent", "seat", "--agent"],
        &agent,
    );
    refused(
        home,
        &["--url", &url, "list", "--text", "log", "--text", "heat"],
        &text,
    );
    refused(
        home,
        &["--url", &url, "list", "--text", "log", "--text", "log"],
        &text,
    );
    refused(
        home,
        &["--url", &url, "list", "--text", "log", "--text"],
        &text,
    );
    let kinds = "file set quote patch mailDraft clip page form table procedure event";
    let bad_kind = format!("deedar: invalid kind: bogus; kinds: {kinds}; `deedar create --help`\n");
    refused(
        home,
        &["--url", &url, "list", "--kind", "bogus", "--kind", "file"],
        &bad_kind,
    );
}

/// The same repeat is refused at a path with no store.
/// Exit 1, one stderr line, empty stdout, and the path is not created.
#[test]
fn a_repeated_kind_agent_or_text_is_refused_at_a_missing_store() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let at = home.join("fresh");
    let url = format!("file://{}", at.display());
    let kind = once("--kind");
    let agent = once("--agent");
    let text = once("--text");
    refused(
        home,
        &["--url", &url, "list", "--kind", "file", "--kind", "quote"],
        &kind,
    );
    refused(
        home,
        &["--url", &url, "list", "--kind", "quote", "--kind", "quote"],
        &kind,
    );
    refused(
        home,
        &["--url", &url, "list", "--kind", "file", "--kind"],
        &kind,
    );
    refused(
        home,
        &["--url", &url, "list", "--agent", "a", "--agent", "b"],
        &agent,
    );
    refused(
        home,
        &["--url", &url, "list", "--agent", "a", "--agent", "a"],
        &agent,
    );
    refused(
        home,
        &["--url", &url, "list", "--agent", "a", "--agent"],
        &agent,
    );
    refused(
        home,
        &["--url", &url, "list", "--text", "one", "--text", "two"],
        &text,
    );
    refused(
        home,
        &["--url", &url, "list", "--text", "one", "--text", "one"],
        &text,
    );
    refused(
        home,
        &["--url", &url, "list", "--text", "one", "--text"],
        &text,
    );
    assert!(!at.exists(), "a refusal made the store");
}
