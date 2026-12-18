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
