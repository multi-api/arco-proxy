//! What the server is asked about the settings of a session when the proxy is in doubt, and what the client's record
//! becomes by its answer.

use std::collections::BTreeSet;
use std::fmt;

use bytes::Bytes;

use super::startup::startup_literal;
use super::{MAX_PARAM_BYTES, MAX_PARAMS, ParamState, SetStmt};

/// PostgreSQL cuts every identifier in the text of a statement to this length.
const MAX_IDENTIFIER: usize = 63;

/// Asked besides the names, in the last row.
const ENCODING: &str = "server_encoding";

/// What [`ServerConn::rows`](crate::server::ServerConn::rows) may keep of an answer: the largest one that can become a
/// record.
///
/// - the values: [`MAX_PARAM_BYTES`] (64 KiB) in all, two digits for each byte: 131,072;
/// - for each of [`MAX_PARAMS`] (256) names and for [`ENCODING`], what `rows` charges for a row of four columns
///   (24 + 4 * 32 = 152 on a 64-bit machine), an index of up to 3 digits, a source of up to 20 bytes (`environment
///   variable`) and a length of up to 5 digits: 180 * 257 = 46,260;
/// - the name of the encoding, of up to 63 bytes: 126.
///
/// 177,458 bytes in all.
pub(crate) const MAX_ANSWER_BYTES: usize = 2 * MAX_PARAM_BYTES
    + (MAX_PARAMS + 1)
        * (size_of::<Vec<Option<Bytes>>>() + 4 * size_of::<Option<Bytes>>() + 3 + 20 + 5)
    + 2 * 63;

/// What a row of an answer takes in a message besides the hex of the value: the length word (4), the number of columns
/// (2), the length of each of the four (16), an index of up to 3 digits, a source of up to 20 bytes and a length of up to 5
/// digits.
const ROW_REST: usize = 4 + 2 + 16 + 3 + 20 + 5;

/// Settings that have a value, are not in `pg_settings` and accept no other value, if any: two of older versions, and one
/// that says who the user is. There is nothing to carry.
const FIXED: [&str; 3] = [
    "default_with_oids",
    "is_superuser",
    "ssl_renegotiation_limit",
];

/// The server did not say what the settings are. It tells nothing of their names or values.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Unanswered;

impl fmt::Display for Unanswered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the server did not tell the settings of the session")
    }
}

/// The settings query for these names, the row of each with its place among them. `None` if there are none, or if one
/// is not made of `[a-z0-9_.]`: the caller is to take that as [`Unanswered`].
///
/// The names are put into the text as literals, and this check is what makes that safe: without a quote or a
/// backslash in them they read the same under every `standard_conforming_strings`, `backslash_quote` and client
/// encoding. No value is in the text, since the server may log it.
///
/// Nothing in it is looked up in the client's `search_path`: functions, the operator, the collation and the view are
/// named in `pg_catalog`, with arguments of exactly their types; a literal gets its type from where it stands, not
/// through a cast. (In a database that is not in UTF-8 `convert_to` itself looks for the default conversion there,
/// but only a superuser can make one that does something else.)
///
/// The value comes as hex of its UTF-8, so that `client_encoding` does not change it. The collation is given because
/// names are folded as in English, whatever the language of the database (`IntervalStyle` in Turkish).
///
/// The third column is the length of the value, and one too long for a record is not sent: the proxy would have to hold it
/// all before it could refuse it. Neither is one whose row would be longer than `max_message`, the longest message the
/// proxy takes from the server: that would cost the connection.
pub(crate) fn question(names: &BTreeSet<String>, max_message: usize) -> Option<String> {
    let plain = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'.';
    if names.is_empty() || !names.iter().all(|n| !n.is_empty() && n.bytes().all(plain)) {
        return None;
    }
    let values: Vec<String> = names
        .iter()
        .map(|name| as_the_server_cuts(name))
        .chain([ENCODING.to_string()])
        .enumerate()
        .map(|(i, name)| format!("({i}, '{name}')"))
        .collect();
    const VALUE: &str = "pg_catalog.current_setting(v.n, true)";
    let longest = MAX_PARAM_BYTES.min(max_message.saturating_sub(ROW_REST) / 2);
    Some(format!(
        "SELECT v.i, s.source, pg_catalog.octet_length({VALUE}), \
         CASE WHEN pg_catalog.octet_length({VALUE}) OPERATOR(pg_catalog.>) {longest} THEN NULL \
         ELSE pg_catalog.encode(pg_catalog.convert_to({VALUE}, 'UTF8'), 'hex') END \
         FROM (VALUES {}) AS v(i, n) \
         LEFT JOIN pg_catalog.pg_settings AS s \
         ON pg_catalog.lower(s.name COLLATE pg_catalog.\"C\") OPERATOR(pg_catalog.=) v.n",
        values.join(", ")
    ))
}

/// The name of the setting that `SET name` changes. `current_setting` does not cut what it is given.
fn as_the_server_cuts(name: &str) -> String {
    let parts: Vec<&str> = name
        .split('.')
        .map(|part| &part[..part.len().min(MAX_IDENTIFIER)])
        .collect();
    parts.join(".")
}

/// What the client's record becomes: of `names`, what the session set, else the login value, else nothing. `rows` is
/// what the server answered to [`question`] of the same names.
///
/// The server is the client's own, so nothing is taken for granted: anything but one well-formed row for each name is
/// no answer. Neither is what could not be replayed, or not be replayed as it is: a rejected replay ends the client's
/// session, and a setting left out is lost without a word.
pub(crate) fn answer(
    names: &BTreeSet<String>,
    rows: Vec<Vec<Option<Bytes>>>,
    startup: &ParamState,
) -> Result<ParamState, Unanswered> {
    let mut said = in_order(rows, names.len() + 1)?;
    let encoding = said.pop().and_then(|s| s.value).ok_or(Unanswered)?;
    let mut record = ParamState::default();
    for (name, Said { source, value }) in names.iter().zip(said) {
        // Such a database takes any bytes in a value, but no escape for them (see `e_literal`).
        if encoding == "SQL_ASCII" && value.as_ref().is_some_and(|v| !v.is_ascii()) {
            return Err(Unanswered);
        }
        let set = |value: &str| startup_literal(name, value).ok_or(Unanswered);
        let value = match (source.as_deref(), value) {
            (Some(b"session"), Some(value)) => Some(set(&value)?),
            (Some(b"session"), None) => return Err(Unanswered),
            // The `SET` of it that failed is asked about too.
            (None, _) if FIXED.contains(&name.as_str()) => None,
            // A custom name, which the catalogue does not list. Where its value comes from is not known: it may be a
            // default of the role. So an empty one is recorded too, since it may hide such a default.
            (None, Some(value)) if name.contains('.') => Some(set(&value)?),
            // It has a value, but under another name: `sort_mem` is `work_mem`.
            (None, Some(_)) => return Err(Unanswered),
            (None, None) => None,
            (Some(_), _) => startup.get(name).map(str::to_string),
        };
        if let Some(value) = value {
            record.apply(&SetStmt::Set {
                name: name.clone(),
                value,
            });
        }
    }
    record.within_limits().then_some(record).ok_or(Unanswered)
}

/// What the server said of one setting.
struct Said {
    source: Option<Bytes>,
    value: Option<String>,
}

/// The `count` rows of an answer, each in the place it names.
fn in_order(rows: Vec<Vec<Option<Bytes>>>, count: usize) -> Result<Vec<Said>, Unanswered> {
    if rows.len() != count {
        return Err(Unanswered);
    }
    let mut said: Vec<Option<Said>> = (0..count).map(|_| None).collect();
    for row in rows {
        let [Some(i), source, length, value] = &row[..] else {
            return Err(Unanswered);
        };
        let i: Option<usize> = std::str::from_utf8(i).ok().and_then(|i| i.parse().ok());
        let place = i.and_then(|i| said.get_mut(i)).ok_or(Unanswered)?;
        // A length without a value: it was too long to be sent.
        if place.is_some() || length.is_some() != value.is_some() {
            return Err(Unanswered);
        }
        let value = match value {
            Some(hex) => Some(text(hex).ok_or(Unanswered)?),
            None => None,
        };
        *place = Some(Said {
            source: source.clone(),
            value,
        });
    }
    // As many rows as places, no two in the same one: none is empty.
    said.into_iter().collect::<Option<_>>().ok_or(Unanswered)
}

/// The text whose UTF-8 `hex` is, in lower case as `encode` writes it.
fn text(hex: &[u8]) -> Option<String> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let (pairs, rest) = hex.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let bytes: Option<Vec<u8>> = pairs
        .iter()
        .map(|&[high, low]| Some(digit(high)? << 4 | digit(low)?))
        .collect();
    String::from_utf8(bytes?).ok()
}

#[cfg(test)]
mod tests {
    use super::super::tests::state;
    use super::*;

    fn names(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    fn hex(value: &str) -> String {
        value.bytes().map(|b| format!("{b:02x}")).collect()
    }

    /// A row as the server gives it for the name at `i`.
    fn row(i: usize, source: Option<&str>, value: Option<&str>) -> Vec<Option<Bytes>> {
        let text = |s: &str| Bytes::copy_from_slice(s.as_bytes());
        vec![
            Some(text(&i.to_string())),
            source.map(text),
            value.map(|v| text(&v.len().to_string())),
            value.map(|v| text(&hex(v))),
        ]
    }

    /// The record of `rows`, with the row for the encoding of the database.
    fn answer_in(
        encoding: &str,
        names: &BTreeSet<String>,
        mut rows: Vec<Vec<Option<Bytes>>>,
        login: &ParamState,
    ) -> Result<ParamState, Unanswered> {
        rows.push(row(names.len(), Some("default"), Some(encoding)));
        super::answer(names, rows, login)
    }

    fn answer(
        names: &BTreeSet<String>,
        rows: Vec<Vec<Option<Bytes>>>,
        login: &ParamState,
    ) -> Result<ParamState, Unanswered> {
        answer_in("UTF8", names, rows, login)
    }

    /// The record of one name of which the server says this.
    fn one(
        name: &str,
        source: Option<&str>,
        value: Option<&str>,
        login: &ParamState,
    ) -> Result<ParamState, Unanswered> {
        answer(&names(&[name]), vec![row(0, source, value)], login)
    }

    fn question(names: &BTreeSet<String>) -> Option<String> {
        super::question(names, usize::MAX)
    }

    /// A row with the longest value the question lets through is no longer than the message that may hold it.
    #[test]
    fn a_value_too_long_for_a_message_is_not_asked_for() {
        let app = names(&["app.a"]);
        let of = |max| super::question(&app, max).unwrap();
        let limit = |n: usize| format!("OPERATOR(pg_catalog.>) {n} THEN NULL");
        // The least that `max_server_message` can be: 50 + 2 * 32,743 = 65,536.
        assert!(of(65_536).contains(&limit(32_743)));
        assert!(of(131_122).contains(&limit(MAX_PARAM_BYTES)));
        assert!(of(131_121).contains(&limit(MAX_PARAM_BYTES - 1)));
    }

    #[test]
    fn the_question() {
        assert_eq!(
            question(&names(&["timezone", "app.tenant"])).as_deref(),
            Some(
                "SELECT v.i, s.source, \
                 pg_catalog.octet_length(pg_catalog.current_setting(v.n, true)), \
                 CASE WHEN pg_catalog.octet_length(pg_catalog.current_setting(v.n, true)) \
                 OPERATOR(pg_catalog.>) 65536 THEN NULL \
                 ELSE pg_catalog.encode(pg_catalog.convert_to(\
                 pg_catalog.current_setting(v.n, true), 'UTF8'), 'hex') END \
                 FROM (VALUES (0, 'app.tenant'), (1, 'timezone'), (2, 'server_encoding')) AS v(i, n) \
                 LEFT JOIN pg_catalog.pg_settings AS s \
                 ON pg_catalog.lower(s.name COLLATE pg_catalog.\"C\") OPERATOR(pg_catalog.=) v.n"
            )
        );
        assert_eq!(question(&BTreeSet::new()), None);
        // As PostgreSQL cuts the identifiers of a SET.
        let long = question(&names(&[&format!("a.{}.b", "x".repeat(64))])).unwrap();
        assert!(long.contains(&format!("'a.{}.b'", "x".repeat(63))));
    }

    #[test]
    fn a_name_that_is_not_plain_is_not_asked() {
        for bad in [
            "a'b.c", "a') --", "a\\b.c", "a$b.c", "a b.c", "a\"b.c", "A.b", "a\0.b", "a\n.b",
            "\u{e9}.b", "",
        ] {
            assert_eq!(question(&names(&[bad])), None, "{bad:?}");
            // Nor any other with it.
            assert_eq!(question(&names(&["app.tenant", bad])), None, "{bad:?}");
        }
        assert!(question(&names(&["app_1.tenant", "_x"])).is_some());
    }

    #[test]
    fn each_source_gives_its_record() {
        let none = ParamState::default();
        let login = state(&[("timezone", "E'UTC'"), ("datestyle", "E'SQL'")]);
        let given = state(&[("timezone", "E'UTC'")]);
        for (source, login, want) in [
            ("session", &none, state(&[("timezone", "E'Asia/Tokyo'")])),
            ("session", &login, state(&[("timezone", "E'Asia/Tokyo'")])),
            ("default", &none, none.clone()),
            ("default", &login, given.clone()),
            ("user", &none, none.clone()),
            ("user", &login, given.clone()),
            ("client", &none, none.clone()),
            ("client", &login, given),
            // No other spelling is the session's.
            ("Session", &none, none.clone()),
            ("session ", &none, none.clone()),
        ] {
            let got = one("timezone", Some(source), Some("Asia/Tokyo"), login);
            assert!(got == Ok(want), "{source}");
        }
        // Lists are split; an empty one is a value too.
        for (value, want) in [
            ("\"a,b\", \"c\"\"d\", public", "E'a,b', E'c\"d', E'public'"),
            ("\"\"", "E''"),
            ("", "E''"),
        ] {
            let got = one("search_path", Some("session"), Some(value), &none);
            assert!(got == Ok(state(&[("search_path", want)])), "{value}");
        }
        // Each row goes with its own name, in whatever order they come.
        let rows = vec![
            row(1, Some("session"), Some("UTC")),
            row(0, Some("session"), Some("5s")),
        ];
        let got = answer(&names(&["lock_timeout", "timezone"]), rows, &none);
        let want = state(&[("lock_timeout", "E'5s'"), ("timezone", "E'UTC'")]);
        assert!(got == Ok(want));
    }

    #[test]
    fn custom_names() {
        let none = ParamState::default();
        let login = state(&[("app.tenant", "E'old'")]);
        for (value, login, want) in [
            (Some("\u{d1}u"), &none, Some("E'\\u00D1u'")),
            (Some("new"), &login, Some("E'new'")),
            (None, &none, None),
            (None, &login, None),
            (Some(""), &none, Some("E''")),
            (Some(""), &login, Some("E''")),
        ] {
            let want = want.map_or_else(ParamState::default, |v| state(&[("app.tenant", v)]));
            assert!(
                one("app.tenant", None, value, login) == Ok(want),
                "{value:?}"
            );
        }
    }

    /// The role may have a default for the name, which the empty value hides.
    #[test]
    fn an_empty_custom_value_is_a_value() {
        let none = ParamState::default();
        let empty = one("app.tenant", None, Some(""), &none);
        assert!(empty == Ok(state(&[("app.tenant", "E''")])));
        assert!(one("app.tenant", None, None, &none) == Ok(none));
    }

    /// A few old names, such as `sort_mem`, have a value and no row in `pg_settings`: what was set would be lost.
    #[test]
    fn a_value_under_another_name_is_no_answer() {
        let login = state(&[("sort_mem", "E'1MB'")]);
        for login in [&ParamState::default(), &login] {
            assert!(one("sort_mem", None, Some("64MB"), login).is_err());
        }
        // One that does not exist has no value: the SET of it failed.
        let none = ParamState::default();
        assert!(one("no_such_setting", None, None, &none) == Ok(none));
    }

    /// It has a value and no row in `pg_settings` either, but no client can have set it, and a record of it would fail
    /// every replay.
    #[test]
    fn what_nobody_can_set_is_not_recorded() {
        let none = ParamState::default();
        for name in FIXED {
            assert!(one(name, None, Some("off"), &none) == Ok(none.clone()));
        }
    }

    #[test]
    fn sql_ascii_has_no_escapes() {
        let none = ParamState::default();
        let of = |encoding, name, source, value| {
            let rows = vec![row(0, source, Some(value))];
            answer_in(encoding, &names(&[name]), rows, &none)
        };
        for (name, source) in [("app.a", None), ("application_name", Some("session"))] {
            assert!(of("SQL_ASCII", name, source, "\u{d1}").is_err(), "{name}");
            assert!(of("SQL_ASCII", name, source, "N").is_ok(), "{name}");
            assert!(of("LATIN1", name, source, "\u{d1}").is_ok(), "{name}");
        }
    }

    #[test]
    fn without_the_encoding_there_is_no_answer() {
        let none = ParamState::default();
        let app = names(&["app.a"]);
        let of = |rows| super::answer(&app, rows, &none);
        let a = row(0, None, Some("1"));
        assert!(of(vec![row(1, None, Some("UTF8")), a.clone()]).is_ok());
        assert!(of(vec![a.clone()]).is_err());
        assert!(of(vec![a, row(1, None, None)]).is_err());
    }

    /// The server gives the length of a value that is too long, and not the value.
    #[test]
    fn a_length_without_a_value_is_no_answer() {
        let none = ParamState::default();
        for source in [None, Some("session"), Some("default")] {
            let mut long = row(0, source, Some("1"));
            long[3] = None;
            assert!(answer(&names(&["app.a"]), vec![long], &none).is_err());
        }
    }

    #[test]
    fn a_row_missing_is_no_answer() {
        let two = names(&["app.a", "app.b"]);
        let of = |rows| answer(&two, rows, &ParamState::default());
        let (a, b) = (row(0, None, Some("1")), row(1, None, Some("2")));
        assert!(of(vec![a.clone(), b.clone()]).is_ok());
        assert!(of(vec![]).is_err());
        assert!(of(vec![a.clone()]).is_err());
        assert!(of(vec![a.clone(), a.clone()]).is_err(), "twice");
        assert!(of(vec![a.clone(), b.clone(), b.clone()]).is_err(), "more");
        assert!(of(vec![a.clone(), row(2, None, None)]).is_err(), "range");
        for i in [None, Some("-1"), Some("x"), Some(""), Some("1 ")] {
            let mut bad = b.clone();
            bad[0] = i.map(Bytes::from);
            assert!(of(vec![a.clone(), bad]).is_err(), "{i:?}");
        }
        for columns in [0, 3, 5] {
            let mut bad = b.clone();
            bad.resize(columns, None);
            assert!(of(vec![a.clone(), bad]).is_err(), "{columns} columns");
        }
    }

    #[test]
    fn what_cannot_be_read_is_no_answer() {
        let none = ParamState::default();
        let raw = |name: &str, source: Option<&'static str>, value: &'static [u8]| {
            let row = vec![
                Some(Bytes::from("0")),
                source.map(Bytes::from),
                Some(Bytes::from("1")),
                Some(Bytes::from(value)),
            ];
            answer(&names(&[name]), vec![row], &none)
        };
        assert!(raw("app.a", None, b"4a").is_ok());
        for bad in [
            &b"4"[..],
            b"4g",
            b"4A",
            b"+4",
            b"\\x4a",
            b" 4a",
            b"\xc3\xa9",
        ] {
            assert!(raw("app.a", None, bad).is_err(), "{bad:?}");
        }
        assert!(raw("app.a", None, b"ff").is_err(), "not UTF-8");
        assert!(raw("app.a", None, b"00").is_err(), "NUL");
        let session = Some("session");
        assert!(
            one("timezone", session, None, &none).is_err(),
            "set to NULL"
        );
        for list in ["a,,b", "\"a", "a b"] {
            assert!(
                one("search_path", session, Some(list), &none).is_err(),
                "{list}"
            );
        }
    }

    #[test]
    fn a_record_over_the_limits_is_no_answer() {
        let none = ParamState::default();
        // The name, and E'' around the value.
        let most = "x".repeat(MAX_PARAM_BYTES - "app.a".len() - 3);
        assert!(one("app.a", None, Some(&most), &none).is_ok());
        assert!(one("app.a", None, Some(&format!("{most}x")), &none).is_err());
        let many = |n: usize| {
            let names: BTreeSet<_> = (0..n).map(|i| format!("app.p{i}")).collect();
            let rows = (0..n).map(|i| row(i, None, Some("1"))).collect();
            answer(&names, rows, &ParamState::default())
        };
        assert!(many(MAX_PARAMS).is_ok_and(|r| r.len() == MAX_PARAMS));
        assert!(many(MAX_PARAMS + 1).is_err());
    }

    #[test]
    fn no_answer_says_nothing() {
        let e = one("app.sesame", Some("session"), None, &ParamState::default()).unwrap_err();
        assert_eq!(format!("{e:?}"), "Unanswered");
        assert!(!e.to_string().contains("sesame"));
    }
}
