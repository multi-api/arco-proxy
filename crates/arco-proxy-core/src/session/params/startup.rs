use std::fmt::Write as _;

use super::classify::{Value, tracked};
use super::{ParamState, SetStmt};

pub(crate) const UNSUPPORTED_OPTIONS: &str =
    "only -c name=value and --name=value are supported in the options startup parameter";
const REPLICATION_UNSUPPORTED: &str = "the proxy does not support replication connections";
pub(crate) const UNSUPPORTED_PARAMETER: &str = "unsupported startup parameter";
const NOT_CARRIED: &str = "unsupported startup parameter: RESET does not undo role, session_authorization, seed and \
     transaction_*, so the proxy cannot carry them";

/// Parameters whose string values PostgreSQL quotes as identifiers in `SET` (`GUC_LIST_QUOTE`): a startup value is a
/// list and is replayed element by element.
const LIST_QUOTE: [&str; 4] = [
    "search_path",
    "temp_tablespaces",
    "local_preload_libraries",
    "session_preload_libraries",
];

pub(super) fn is_list(name: &str) -> bool {
    LIST_QUOTE.contains(&name)
}

/// Whether the startup parameter `replication` asks for an ordinary connection: PostgreSQL's spellings of "false".
fn declines_replication(value: &str) -> bool {
    let v = value.to_ascii_lowercase();
    v == "0"
        || (!v.is_empty() && ("false".starts_with(&v) || "no".starts_with(&v)))
        || (v.len() > 1 && "off".starts_with(&v))
}

/// The client's parameters from its startup packet: every pair but `user`, `database`, `replication`, `options` and
/// `_pq_.*`, after the pairs of `options` (later pairs win, as in PostgreSQL). `Err` is fixed text for FATAL 0A000.
pub(crate) fn startup_state(params: &[(String, String)]) -> Result<ParamState, &'static str> {
    if params
        .iter()
        .any(|(k, v)| k == "replication" && !declines_replication(v))
    {
        return Err(REPLICATION_UNSUPPORTED);
    }
    let mut pairs = Vec::new();
    for (_, v) in params.iter().filter(|(k, _)| k == "options") {
        pairs.extend(parse_options(v).ok_or(UNSUPPORTED_OPTIONS)?);
    }
    pairs.extend(
        params
            .iter()
            .filter(|(k, _)| {
                !matches!(k.as_str(), "user" | "database" | "replication" | "options")
                    && !k.starts_with("_pq_.")
            })
            .cloned(),
    );
    let mut state = ParamState::default();
    for (name, raw) in pairs {
        let name = name.to_ascii_lowercase();
        if !valid_name(&name) {
            return Err(UNSUPPORTED_PARAMETER);
        }
        let value = startup_literal(&name, &raw).ok_or(UNSUPPORTED_PARAMETER)?;
        match tracked(&name, Value::Text(value)) {
            Some(set @ SetStmt::Set { .. }) => state.apply(&set),
            _ => return Err(NOT_CARRIED),
        }
        if !state.within_limits() {
            return Err(UNSUPPORTED_PARAMETER);
        }
    }
    Ok(state)
}

/// Identifiers of `[a-z_][a-z0-9_]*` joined by single dots.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.split('.').all(|part| {
            part.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
                && part
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        })
}

/// The `-c name=value` and `--name=value` pairs of an `options` startup parameter, split at white space with
/// backslash escapes as libpq writes them; dashes in names become underscores, as in PostgreSQL. `None` if it holds
/// anything else.
pub(crate) fn parse_options(options: &str) -> Option<Vec<(String, String)>> {
    let mut words = split_options(options).into_iter();
    let mut pairs = Vec::new();
    while let Some(w) = words.next() {
        let pair = if w == "-c" {
            words.next()?
        } else {
            w.strip_prefix("--")?.to_string()
        };
        let (name, value) = pair.split_once('=')?;
        if name.is_empty() {
            return None;
        }
        pairs.push((name.replace('-', "_"), value.to_string()));
    }
    Some(pairs)
}

fn split_options(options: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut chars = options.chars();
    while let Some(c) = chars.next() {
        if c.is_ascii_whitespace() {
            words.extend(word.take());
            continue;
        }
        let w = word.get_or_insert_with(String::new);
        if c == '\\' {
            w.extend(chars.next());
        } else {
            w.push(c);
        }
    }
    words.extend(word);
    words
}

/// The SQL text of a startup value, for `SET name = `. A list parameter ([`LIST_QUOTE`]) is split as PostgreSQL
/// splits it and each element becomes a literal. `None` if the value contains NUL or the list does not parse.
pub(super) fn startup_literal(name: &str, raw: &str) -> Option<String> {
    if is_list(name) && !raw.trim().is_empty() {
        let elements = split_identifiers(raw)?;
        let literals = elements
            .iter()
            .map(|e| e_literal(e))
            .collect::<Option<Vec<_>>>()?;
        return Some(literals.join(", "));
    }
    e_literal(raw)
}

/// `E'...'` holding `raw`, in ASCII only: `'` doubled, `\` escaped, and anything outside printable ASCII as `\u`
/// or `\U` escapes. It reads the same under every client encoding and every `standard_conforming_strings`.
pub(super) fn e_literal(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len() + 3);
    out.push_str("E'");
    for c in raw.chars() {
        match c {
            '\0' => return None,
            '\'' => out.push_str("''"),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            c if (c as u32) <= 0xFFFF => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => {
                let _ = write!(out, "\\U{:08X}", c as u32);
            }
        }
    }
    out.push('\'');
    Some(out)
}

/// A comma-separated list of identifiers as PostgreSQL's `SplitIdentifierString` reads it: double quotes keep case
/// (`""` for a quote), unquoted names fold to lower case. Between quotes an identifier may be empty: `""` is what
/// `SHOW search_path` gives after `SET search_path = ''`.
pub(super) fn split_identifiers(raw: &str) -> Option<Vec<String>> {
    let b = raw.as_bytes();
    let skip_ws = |mut i: usize| {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };
    let mut out = Vec::new();
    let mut i = skip_ws(0);
    loop {
        if b.get(i) == Some(&b'"') {
            let mut name = Vec::new();
            i += 1;
            loop {
                match b.get(i) {
                    None => return None,
                    Some(b'"') if b.get(i + 1) == Some(&b'"') => {
                        name.push(b'"');
                        i += 2;
                    }
                    Some(b'"') => {
                        i += 1;
                        break;
                    }
                    Some(&c) => {
                        name.push(c);
                        i += 1;
                    }
                }
            }
            out.push(String::from_utf8(name).ok()?);
        } else {
            let start = i;
            while i < b.len() && b[i] != b',' && !b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i == start {
                return None;
            }
            out.push(raw[start..i].to_ascii_lowercase());
        }
        i = skip_ws(i);
        match b.get(i) {
            None => return Some(out),
            Some(b',') => i = skip_ws(i + 1),
            Some(_) => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::MAX_PARAMS;
    use super::super::tests::pairs;
    use super::*;

    #[test]
    fn options_parser() {
        assert_eq!(
            parse_options("-c statement_timeout=5  --lock-timeout=1s -c search_path=a,b"),
            Some(pairs(&[
                ("statement_timeout", "5"),
                ("lock_timeout", "1s"),
                ("search_path", "a,b")
            ]))
        );
        // Backslash-escaped spaces, as libpq writes them; dashes in names become underscores.
        assert_eq!(
            parse_options(r"-c application_name=my\ app\\x --my-app.x=a=b"),
            Some(pairs(&[
                ("application_name", r"my app\x"),
                ("my_app.x", "a=b")
            ]))
        );
        assert_eq!(parse_options(""), Some(vec![]));
        assert_eq!(parse_options("  "), Some(vec![]));
        for bad in [
            "-c",
            "-c x",
            "-cx=1",
            "--x",
            "--=1",
            "-c =1",
            "x=1",
            "-x",
            "-c a=1 -P",
            "-c a=1 b=2",
        ] {
            assert_eq!(parse_options(bad), None, "{bad}");
        }
    }

    /// What `SHOW search_path` gives after `SET search_path = ''`.
    #[test]
    fn an_empty_identifier_is_one() {
        assert_eq!(split_identifiers("\"\""), Some(vec![String::new()]));
        assert_eq!(
            split_identifiers("a, \"\" ,b"),
            Some(vec!["a".into(), String::new(), "b".into()])
        );
        // Without quotes there is none.
        for bad in ["", ",", "a,", "a,,b", "\""] {
            assert_eq!(split_identifiers(bad), None, "{bad}");
        }
    }

    #[test]
    fn startup_parameters_become_ascii_literals() {
        let s = startup_state(&pairs(&[
            ("user", "u"),
            ("database", "d"),
            ("replication", "off"),
            ("_pq_.x", "1"),
            ("options", "-c statement_timeout=5 -c datestyle=SQL"),
            ("DateStyle", "ISO, MDY"),
            ("application_name", "it's \\ caf\u{e9} \u{1F600}"),
            ("search_path", "\"$user\", Public,\"My \"\"S\"\"\""),
        ]))
        .unwrap();
        assert_eq!(s.len(), 4);
        assert_eq!(s.get("statement_timeout"), Some("E'5'"));
        // A later pair wins over the options string; names fold to lower case.
        assert_eq!(s.get("datestyle"), Some("E'ISO, MDY'"));
        assert_eq!(
            s.get("application_name"),
            Some(r"E'it''s \\ caf\u00E9 \U0001F600'")
        );
        assert_eq!(
            s.get("search_path"),
            Some("E'$user', E'public', E'My \"S\"'")
        );
        for v in s.0.values() {
            assert!(v.is_ascii());
        }
        assert_eq!(
            startup_literal("search_path", "a,,b"),
            None,
            "empty element"
        );
        assert_eq!(startup_literal("search_path", ""), Some("E''".into()));
        assert_eq!(
            startup_literal("search_path", "\"\", a"),
            Some("E'', E'a'".into())
        );
        assert_eq!(e_literal("a\0b"), None);
        // Hostile values stay one literal, whatever standard_conforming_strings is.
        assert_eq!(
            e_literal("x'; DROP TABLE t; --"),
            Some("E'x''; DROP TABLE t; --'".into())
        );
        assert_eq!(e_literal(r"x\'"), Some(r"E'x\\'''".into()));

        assert_eq!(
            startup_state(&pairs(&[("options", "-P")])),
            Err(UNSUPPORTED_OPTIONS)
        );
        for bad in [
            "role",
            "session_authorization",
            "seed",
            "SEED",
            "transaction_isolation",
            "transaction_read_only",
            "transaction_deferrable",
        ] {
            for given in [(bad, "1"), ("options", &*format!("-c {bad}=1"))] {
                let state = startup_state(&pairs(&[given]));
                assert_eq!(state, Err(NOT_CARRIED), "{given:?}");
            }
        }
        for bad in ["a b", "x;y", "1x", "a..b", ""] {
            assert_eq!(
                startup_state(&pairs(&[(bad, "1")])),
                Err(UNSUPPORTED_PARAMETER),
                "{bad}"
            );
        }
        let many: Vec<(String, String)> = (0..=MAX_PARAMS)
            .map(|i| (format!("x.p{i}"), "1".into()))
            .collect();
        assert_eq!(startup_state(&many), Err(UNSUPPORTED_PARAMETER));
    }
}
