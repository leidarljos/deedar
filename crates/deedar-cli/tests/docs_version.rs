//! The published pages name the version in the workspace `Cargo.toml`.
//!
//! `docs/source/index.rst`, `docs/source/_api_index.rst` and
//! `docs/source/conf.py` name that `version`. The first heading of
//! `docs/source/_changelog_body.rst` matches the first version heading
//! of `CHANGELOG.md`. `bash docs/scripts/export_org_to_rst.sh` writes
//! the pages again.

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("repo root")
        .to_path_buf()
}

/// The `version` in `[workspace.package]` of `Cargo.toml`.
fn workspace_version(text: &str) -> String {
    let mut in_package = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_package = trimmed == "[workspace.package]";
            continue;
        }
        if !in_package {
            continue;
        }
        let Some(after) = trimmed.strip_prefix("version") else {
            continue;
        };
        let Some(after) = after.trim_start().strip_prefix('=') else {
            continue;
        };
        let Some(after) = after.trim_start().strip_prefix('"') else {
            continue;
        };
        let Some((version, _)) = after.split_once('"') else {
            continue;
        };
        if !version.is_empty() {
            return version.to_string();
        }
    }
    panic!("Cargo.toml has no [workspace.package] version");
}

fn read(root: &Path, file: &str) -> String {
    std::fs::read_to_string(root.join(file)).unwrap_or_else(|err| panic!("read {file}: {err}"))
}

/// `docs/source/index.rst` has `This site documents deedar <version>.`.
fn index_rst(root: &Path, version: &str) {
    let file = "docs/source/index.rst";
    let wanted = format!("This site documents deedar {version}.");
    let text = read(root, file);
    let repair = "cog -r @cogfiles.txt && bash docs/scripts/export_org_to_rst.sh";
    assert!(
        text.lines().any(|line| line == wanted),
        "{file} should have `{wanted}`; run `{repair}`",
    );
}

/// `docs/source/_api_index.rst` has `rustdoc <version>.`.
fn api_index(root: &Path, version: &str) {
    let file = "docs/source/_api_index.rst";
    let wanted = format!("rustdoc {version}.");
    let text = read(root, file);
    assert!(
        text.lines().any(|line| line == wanted),
        "{file} should have `{wanted}`; bash docs/scripts/export_org_to_rst.sh",
    );
}

/// `docs/source/conf.py` has `release = "<version>"`.
fn conf_py(root: &Path, version: &str) {
    let file = "docs/source/conf.py";
    let wanted = format!("release = \"{version}\"");
    let text = read(root, file);
    assert!(
        text.lines().any(|line| line == wanted),
        "{file} should have `{wanted}`; run `cog -r @cogfiles.txt`",
    );
}

/// The top heading of `docs/source/_changelog_body.rst` matches
/// `CHANGELOG.md`.
fn changelog_body(root: &Path) {
    let file = "docs/source/_changelog_body.rst";
    let changelog = read(root, "CHANGELOG.md");
    let wanted = changelog
        .lines()
        .find(|line| line.starts_with("## ") && line.contains(" ("))
        .expect("CHANGELOG.md version heading")
        .trim_start_matches("## ")
        .to_string();
    let body = read(root, file);
    let heading = body.lines().find(|line| !line.is_empty()).unwrap_or("");
    assert_eq!(
        heading,
        wanted.as_str(),
        "{file} should have `{wanted}`; bash docs/scripts/export_org_to_rst.sh",
    );
}

#[test]
fn docs_pages_name_the_workspace_version() {
    let root = repo_root();
    let version = workspace_version(&read(&root, "Cargo.toml"));
    index_rst(&root, &version);
    api_index(&root, &version);
    conf_py(&root, &version);
    changelog_body(&root);
}
