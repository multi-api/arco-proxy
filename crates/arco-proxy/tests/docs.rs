//! What the documents say, compared with the source and with each other. Needs no PostgreSQL.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

const OPERATIONS: &str = include_str!("../../../docs/operations.md");

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The Rust files under `dir` but those of tests: no `tests` directory, and not the entry points of the fuzz targets.
fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        if path.is_dir() {
            if name != "tests" {
                sources(&path, out);
            }
        } else if name.ends_with(".rs") && name != "tests.rs" && name != "fuzzing.rs" {
            out.push(path);
        }
    }
}

/// `source` without its test modules and the lines that are comments.
fn code(source: &str) -> String {
    let mut out = String::new();
    let (mut test, mut skipping) = (false, false);
    for line in source.lines() {
        if skipping {
            skipping = line != "}";
        } else if test && line.starts_with("mod ") && line.ends_with('{') {
            skipping = true;
        } else if !line.trim_start().starts_with("//") {
            out.push_str(line);
            out.push('\n');
        }
        test = line == "#[cfg(test)]";
    }
    out
}

/// The string literals that have the form of an SQLSTATE: five digits and capital letters, at least one of them a digit.
/// A byte string is none: codes of the server's are compared with those.
fn sqlstates(code: &str) -> BTreeSet<String> {
    let of_a_code = |b: &u8| b.is_ascii_digit() || b.is_ascii_uppercase();
    let mut found = BTreeSet::new();
    for (i, w) in code.as_bytes().windows(8).enumerate() {
        let [before, b'"', text @ .., b'"'] = w else {
            continue;
        };
        if *before != b'b' && text.iter().all(of_a_code) && text.iter().any(u8::is_ascii_digit) {
            found.insert(code[i + 2..i + 7].to_string());
        }
    }
    found
}

/// The table of errors has a row for each SQLSTATE the proxy sends itself, and no other.
///
/// Most codes reach `error_response` through another function (`farewell`, `refuse`, `fail`, `fatal`, ...) or a variable.
/// So what is collected is every literal of that form in the source of both crates, wherever it stands. Not seen would be a
/// code that is put together at run time, a byte string, and the one place where the proxy passes on a code of the
/// server's in an error of its own (`replay_failed`), which the page describes below the table.
#[test]
fn every_sqlstate_the_proxy_sends_is_explained() {
    let mut files = Vec::new();
    for krate in ["arco-proxy-core", "arco-proxy"] {
        sources(&root().join("crates").join(krate).join("src"), &mut files);
    }
    let mut sent: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for path in files {
        let source = std::fs::read_to_string(&path).unwrap();
        for found in sqlstates(&code(&source)) {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            sent.entry(found).or_default().insert(name);
        }
    }
    let (_, table) = OPERATIONS
        .split_once("\n## Errors the proxy sends\n")
        .expect("the section");
    let table = table.split("\n## ").next().unwrap_or_default();
    let rows: Vec<&str> = table
        .lines()
        .filter_map(|l| l.strip_prefix("| `")?.split_once("` |"))
        .map(|(sqlstate, _)| sqlstate)
        .collect();
    let explained: BTreeSet<&str> = rows.iter().copied().collect();
    assert_eq!(rows.len(), explained.len(), "a code has two rows: {rows:?}");
    let missing: Vec<_> = sent
        .iter()
        .filter(|(c, _)| !explained.contains(c.as_str()))
        .collect();
    let unknown: Vec<_> = explained
        .iter()
        .filter(|c| !sent.contains_key(**c))
        .collect();
    assert!(
        missing.is_empty() && unknown.is_empty(),
        "sent, but not in the table: {missing:?}; in the table, but not sent: {unknown:?}"
    );
}

/// The lines of a Markdown text that are not in a code block.
fn prose(text: &str) -> impl Iterator<Item = &str> {
    let mut fenced = false;
    text.lines().filter(move |line| {
        let fence = line.trim_start().starts_with("```");
        fenced ^= fence;
        !fenced && !fence
    })
}

/// The anchors of a Markdown file: `<a id="...">`, and those that GitHub makes of the headings.
fn anchors(text: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for line in prose(text) {
        let ids = line.split("<a id=\"").skip(1);
        found.extend(ids.filter_map(|r| Some(r.split_once('"')?.0.to_string())));
        let title = line.trim_start_matches('#');
        if title.len() == line.len() || !title.starts_with(' ') {
            continue;
        }
        let slug: String = title
            .trim()
            .to_lowercase()
            .chars()
            .filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_'))
            .map(|c| if c == ' ' { '-' } else { c })
            .collect();
        let again = (1..).map(|n| format!("{slug}-{n}"));
        let mut names = std::iter::once(slug.clone()).chain(again);
        found.insert(names.find(|n| !found.contains(n)).unwrap());
    }
    found
}

/// Every relative link of the documents leads to a file, and to a heading or anchor in it.
#[test]
fn every_link_leads_somewhere() {
    let root = root().canonicalize().unwrap();
    let mut documents: Vec<PathBuf> = [
        "README.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "CHANGELOG.md",
    ]
    .map(|name| root.join(name))
    .into();
    for dir in ["docs", "bench", "fuzz"] {
        let files = std::fs::read_dir(root.join(dir)).unwrap();
        let files = files.map(|f| f.unwrap().path());
        documents.extend(files.filter(|p| p.extension().is_some_and(|e| e == "md")));
    }
    let (mut links, mut broken) = (0, Vec::new());
    for document in &documents {
        let text = std::fs::read_to_string(document).unwrap();
        let name = document.strip_prefix(&root).unwrap().display();
        // A link can go over the end of a line.
        let text = prose(&text).collect::<Vec<_>>().join("\n");
        for rest in text.split("](").skip(1) {
            let (link, _) = rest.split_once(')').expect("the end of a link");
            if link.contains("://") {
                continue;
            }
            links += 1;
            let (file, anchor) = link.split_once('#').unwrap_or((link, ""));
            let target = match file {
                "" => document.clone(),
                _ => document.parent().unwrap().join(file),
            };
            // By name: a link that leaves the repository works in no other place.
            let mut path = PathBuf::new();
            for part in target.components() {
                match part {
                    Component::ParentDir => drop(path.pop()),
                    part => path.push(part),
                }
            }
            if !path.starts_with(&root) || !path.exists() {
                broken.push(format!("{name}: {link}: no such file"));
            } else if !anchor.is_empty() {
                let there = std::fs::read_to_string(&path).unwrap_or_default();
                if !anchors(&there).contains(anchor) {
                    broken.push(format!("{name}: {link}: no such heading"));
                }
            }
        }
    }
    println!("{links} links in {} documents", documents.len());
    assert!(links > 50, "only {links} links found");
    assert!(broken.is_empty(), "{broken:#?}");
}
