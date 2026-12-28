//! What the server is asked about the settings of a session when the proxy is in doubt, and what the client's record
//! becomes by its answer.

use std::collections::BTreeSet;
use std::fmt;

use bytes::Bytes;

use super::own::Said;
use super::startup::startup_literal;
use super::state::Touched;
use super::{MAX_PARAM_BYTES, MAX_PARAMS, ParamState};
use crate::server::READ_CHUNK;

/// PostgreSQL cuts every identifier in the text of a statement to this length.
const MAX_IDENTIFIER: usize = 63;

/// Asked besides the names, in the last row.
const ENCODING: &str = "server_encoding";

/// What [`ServerConn::rows`](crate::server::ServerConn::rows) may keep of an answer: the largest one that can become a
/// record.
///
/// - the values: [`MAX_PARAM_BYTES`] (64 KiB) in all, two digits for each byte: 131,072;
/// - for each of [`MAX_PARAMS`] (256) names and for [`ENCODING`], what `rows` charges for a row of [`COLUMNS`]
///   (24 + 8 * 32 = 280 on a 64-bit machine) and [`SHORT_COLUMNS`] (72): 352 * 257 = 90,464;
/// - the name of the encoding, of up to 63 bytes: 126.
///
/// 221,662 bytes in all.
pub(crate) const MAX_ANSWER_BYTES: usize = 2 * MAX_PARAM_BYTES
    + (MAX_PARAMS + 1)
        * (size_of::<Vec<Option<Bytes>>>() + COLUMNS * size_of::<Option<Bytes>>() + SHORT_COLUMNS)
    + 2 * 63;

const COLUMNS: usize = 8;

/// The most that the columns but the value take: an index of 3 digits, a source of 20 bytes (`environment variable`), a
/// length of 5 digits, a type of 7 bytes, a unit of 4, a number of 32 and a boolean.
const SHORT_COLUMNS: usize = 3 + 20 + 5 + 7 + 4 + 32 + 1;

/// What a row of an answer takes in a message besides the hex of the value: the length word (4), the number of columns
/// (2), the length of each (4) and the other columns.
const ROW_REST: usize = 4 + 2 + 4 * COLUMNS + SHORT_COLUMNS;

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
/// The third column is the length of the value, and one whose row would be longer than [`READ_CHUNK`] is not sent: the
/// proxy holds no such row, and would have no answer for the other names either. Neither is one whose row would be longer
/// than `max_message`, the longest message the proxy takes from the server: that would cost the connection. What counts is
/// the length in UTF-8, as it travels; `é` takes one byte in a LATIN1 database and two on its way. The length in the
/// database is looked at first, so that a huge value is not converted: what is too long there is taken to be too long,
/// although a few encodings of Asia take more bytes than UTF-8 does. A value that cannot be converted fails the question.
///
/// The last four are what it takes to recognise a value of the client's in the server's spelling ([`Said::is`]) and the
/// one that `RESET` gives. After a `SET LOCAL` the server calls that one a value of the session.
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
    const SENT: &str = "pg_catalog.convert_to(pg_catalog.current_setting(v.n, true), 'UTF8')";
    let longest = max_message.min(READ_CHUNK).saturating_sub(ROW_REST) / 2;
    Some(format!(
        "SELECT v.i, s.source, pg_catalog.octet_length({VALUE}), \
         CASE WHEN pg_catalog.octet_length({VALUE}) OPERATOR(pg_catalog.>) {longest} THEN NULL \
         WHEN pg_catalog.octet_length({SENT}) OPERATOR(pg_catalog.>) {longest} THEN NULL \
         ELSE pg_catalog.encode({SENT}, 'hex') END, \
         s.vartype, s.unit, \
         CASE WHEN s.vartype OPERATOR(pg_catalog.=) 'integer' OR s.vartype OPERATOR(pg_catalog.=) 'real' \
         THEN s.setting END, \
         s.setting OPERATOR(pg_catalog.=) s.reset_val \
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

/// What the proxy knows of a client's settings at the end of a transaction in doubt.
pub(crate) struct Known<'a> {
    pub(super) startup: &'a ParamState,
    /// The record before the transaction, and what the proxy itself made of it since.
    pub(super) before: &'a ParamState,
    pub(super) tracked: &'a ParamState,
    pub(super) touched: &'a Touched,
    /// Whether the connection that answered reports the parameter.
    pub(super) reported: &'a dyn Fn(&str) -> bool,
}

/// What the client's record becomes by `rows`, the server's answer to [`question`] of `names`.
///
/// Of a parameter that this connection reports, what the session has is the client's: a connection on which such a value
/// is not the one of its record is never handed out. Of any other a function of the client before may have left a value on
/// the connection without a word, so there the answer is evidence only: it decides which of the client's own values is in
/// force ([`own_value`]), and never brings one into the record.
///
/// The server is the client's own, so nothing is taken for granted: anything but one well-formed row for each name is
/// no answer. Neither is what could not be replayed, or not be replayed as it is: a rejected replay ends the client's
/// session, and a setting left out is lost without a word.
pub(crate) fn answer(
    names: &BTreeSet<String>,
    rows: Vec<Vec<Option<Bytes>>>,
    known: &Known<'_>,
) -> Result<ParamState, Unanswered> {
    let mut said = in_order(rows, names.len() + 1)?;
    let encoding = said.pop().and_then(|s| s.value).ok_or(Unanswered)?;
    // What the transaction did not touch stays.
    let mut record = known.tracked.clone();
    for (name, said) in names.iter().zip(said) {
        let value = if FIXED.contains(&name.as_str()) && said.source.is_none() {
            // The `SET` of it that failed is asked about too.
            None
        } else if said.source.is_none() && !name.contains('.') && said.value.is_some() {
            // It has a value, but under another name: `sort_mem` is `work_mem`.
            return Err(Unanswered);
        } else if (known.reported)(name) {
            // Such a database takes any bytes in a value, but no escape for them (see `e_literal`).
            if encoding == "SQL_ASCII" && said.value.as_ref().is_some_and(|v| !v.is_ascii()) {
                return Err(Unanswered);
            }
            session_value(name, &said, known)?
        } else {
            own_value(name, &said, known).map(str::to_string)
        };
        match value {
            Some(value) => record.0.insert(name.clone(), value),
            None => record.0.remove(name),
        };
    }
    record.within_limits().then_some(record).ok_or(Unanswered)
}

/// [`answer`] where all the names are of parameters that PostgreSQL reports: what the server says is what counts.
pub(crate) fn answer_of_the_server(
    names: &BTreeSet<String>,
    rows: Vec<Vec<Option<Bytes>>>,
    startup: &ParamState,
) -> Option<ParamState> {
    let known = Known {
        startup,
        before: startup,
        tracked: &ParamState::default(),
        touched: &Touched::default(),
        reported: &|_| true,
    };
    answer(names, rows, &known).ok()
}

/// The value of a reported parameter, whoever gave it: what the session has, however the client wrote it. Only a `RESET`
/// gives the login value instead of what the session has: where the server names no `SET` as the source; or where the
/// value is the default, the client's last statement of it was a `RESET`, and something that can hide that ran since
/// ([`Touched::reset_masked`]).
fn session_value(name: &str, said: &Said, known: &Known<'_>) -> Result<Option<String>, Unanswered> {
    if said.too_long {
        return Err(Unanswered);
    }
    let startup = known.startup.get(name).map(str::to_string);
    let set = |value: &str| startup_literal(name, value).map(Some).ok_or(Unanswered);
    match (said.source.as_deref(), &said.value) {
        (Some("session"), Some(_)) if said.as_reset && known.touched.reset_masked(name) => {
            Ok(startup)
        }
        (Some("session"), Some(value)) => set(value),
        (Some("session"), None) => Err(Unanswered),
        // A custom name, which the catalogue does not list.
        (None, Some(value)) => set(value),
        (None, None) => Ok(None),
        (Some(_), _) => Ok(startup),
    }
}

/// The value of a parameter that is not reported: the client's own, in its own text, that the server's answer shows to
/// be in force. If it shows none, it is that of another client, or of a function, and what the proxy made of the
/// statements stands.
fn own_value<'a>(name: &str, said: &Said, known: &Known<'a>) -> Option<&'a str> {
    let (startup, before) = (known.startup.get(name), known.before.get(name));
    let tracked = known.tracked.get(name);
    if !known.touched.touches(name) {
        return before;
    }
    if said.source.as_deref().is_some_and(|s| s != "session") {
        // Nothing has been set, or not any more.
        return if known.touched.resets(name) {
            startup
        } else {
            tracked.filter(|_| before.is_some())
        };
    }
    if known.is_reset(name, said) {
        return startup;
    }
    let is = |literal: &&str| said.is(name, literal);
    // Of two that are the same to the server, the later one.
    let own = tracked.filter(is).or(before.filter(is));
    if let Some(value) = own.or_else(|| known.touched.value_that(name, |v| said.is(name, v))) {
        return Some(value);
    }
    // The first `SET` of a custom name leaves it empty when it is undone.
    tracked.filter(|_| before.is_some() || !said.is_empty_custom())
}

impl Known<'_> {
    /// Whether the value said is there because of a `RESET`, although the server does not say so: it calls it a value of
    /// the session if a `SET LOCAL` came after the `RESET`, and does not list a custom name, which is empty then. A `SET`
    /// of that very value looks the same. If there was one, the later of the two is taken for the reason.
    fn is_reset(&self, name: &str, said: &Said) -> bool {
        let empty = said.is_empty_custom();
        if !(said.as_reset || empty) || !self.touched.resets(name) {
            return false;
        }
        // Which of the two came last.
        let reset_last = if empty {
            self.touched.reset_last(name)
        } else {
            self.touched.reset_masked(name)
        };
        if reset_last {
            return true;
        }
        let is = |literal: &str| said.is(name, literal);
        let tracked = self.tracked.get(name);
        !(tracked != self.startup.get(name) && tracked.is_some_and(is))
            && self.touched.value_that(name, is).is_none()
    }
}

/// The `count` rows of an answer, each in the place it names.
fn in_order(rows: Vec<Vec<Option<Bytes>>>, count: usize) -> Result<Vec<Said>, Unanswered> {
    if rows.len() != count {
        return Err(Unanswered);
    }
    let mut said: Vec<Option<Said>> = (0..count).map(|_| None).collect();
    for row in rows {
        let [Some(i), source, length, value, kind, unit, number, as_reset] = &row[..] else {
            return Err(Unanswered);
        };
        let i: Option<usize> = std::str::from_utf8(i).ok().and_then(|i| i.parse().ok());
        let place = i.and_then(|i| said.get_mut(i)).ok_or(Unanswered)?;
        if place.is_some() || (value.is_some() && length.is_none()) {
            return Err(Unanswered);
        }
        let value = match value {
            Some(hex) => Some(text(hex).ok_or(Unanswered)?),
            None => None,
        };
        let word = |column: &Option<Bytes>| match column {
            Some(b) => String::from_utf8(b.to_vec())
                .map(Some)
                .map_err(|_| Unanswered),
            None => Ok(None),
        };
        *place = Some(Said {
            source: word(source)?,
            too_long: length.is_some() && value.is_none(),
            value,
            kind: word(kind)?,
            unit: word(unit)?,
            number: word(number)?,
            as_reset: as_reset.as_deref() == Some(b"t"),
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
            None,
            None,
            None,
            None,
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
        answer_of_the_server(names, rows, login).ok_or(Unanswered)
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
        // 110 + 2 * 32,713 = 65,536: the longest message that is received whole, and the least that `max_server_message`
        // can be.
        assert!(of(65_536).contains(&limit(32_713)));
        assert!(of(65_535).contains(&limit(32_712)));
        assert!(of(usize::MAX).contains(&limit(32_713)));
    }

    #[test]
    fn the_question() {
        assert_eq!(
            question(&names(&["timezone", "app.tenant"])).as_deref(),
            Some(
                "SELECT v.i, s.source, \
                 pg_catalog.octet_length(pg_catalog.current_setting(v.n, true)), \
                 CASE WHEN pg_catalog.octet_length(pg_catalog.current_setting(v.n, true)) \
                 OPERATOR(pg_catalog.>) 32713 THEN NULL \
                 WHEN pg_catalog.octet_length(pg_catalog.convert_to(\
                 pg_catalog.current_setting(v.n, true), 'UTF8')) \
                 OPERATOR(pg_catalog.>) 32713 THEN NULL \
                 ELSE pg_catalog.encode(pg_catalog.convert_to(\
                 pg_catalog.current_setting(v.n, true), 'UTF8'), 'hex') END, \
                 s.vartype, s.unit, \
                 CASE WHEN s.vartype OPERATOR(pg_catalog.=) 'integer' \
                 OR s.vartype OPERATOR(pg_catalog.=) 'real' THEN s.setting END, \
                 s.setting OPERATOR(pg_catalog.=) s.reset_val \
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
        let of = |rows| answer_of_the_server(&app, rows, &none).ok_or(Unanswered);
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
        for columns in [0, 4, 7, 9] {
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
                None,
                None,
                None,
                None,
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

    /// What the client has of `name`, in one case of the rule for a parameter that is not reported.
    struct Case<'a> {
        name: &'a str,
        login: Option<&'a str>,
        before: Option<&'a str>,
        /// What the proxy made of the statements.
        tracked: Option<&'a str>,
        statements: &'a [&'a str],
    }

    impl Case<'_> {
        fn is(&self, row: Vec<Option<Bytes>>, want: Option<&str>) {
            let record =
                |v: Option<&str>| v.map_or_else(ParamState::default, |v| state(&[(self.name, v)]));
            let mut touched = Touched::default();
            for sql in self.statements {
                let stmt = super::super::classify(sql).unwrap();
                touched.add(&stmt);
                touched.ran(&stmt);
            }
            let known = Known {
                startup: &record(self.login),
                before: &record(self.before),
                tracked: &record(self.tracked),
                touched: &touched,
                reported: &|_| false,
            };
            let rows = vec![row, self::row(1, Some("default"), Some("UTF8"))];
            let got = super::answer(&names(&[self.name]), rows, &known).unwrap();
            assert_eq!(got.get(self.name), want, "{:?}", self.statements);
        }
    }

    fn custom(value: Option<&str>) -> Vec<Option<Bytes>> {
        row(0, None, value)
    }

    fn timeout(source: &str, shown: &str, ms: &'static str, as_reset: bool) -> Vec<Option<Bytes>> {
        let mut row = row(0, Some(source), Some(shown));
        row[4] = Some("integer".into());
        row[5] = Some("ms".into());
        row[6] = Some(ms.into());
        row[7] = Some(if as_reset { "t" } else { "f" }.into());
        row
    }

    const TENANT: Case<'_> = Case {
        name: "app.tenant",
        login: None,
        before: None,
        tracked: None,
        statements: &["set app.tenant = 'B'"],
    };

    #[test]
    fn a_value_that_is_none_of_the_client_is_never_taken() {
        // One that another client left, with a `SET` undone, and with one that counts.
        TENANT.is(custom(Some("A")), None);
        Case {
            tracked: Some("'B'"),
            ..TENANT
        }
        .is(custom(Some("A")), Some("'B'"));
        let before = Case {
            before: Some("'old'"),
            tracked: Some("'old'"),
            ..TENANT
        };
        before.is(custom(Some("A")), Some("'old'"));
        // Not named: whatever is said, it is as before.
        let untouched = Case {
            statements: &["set app.other = 'B'"],
            ..before
        };
        for value in [Some("A"), Some(""), None] {
            untouched.is(custom(value), Some("'old'"));
        }
        Case {
            statements: &[],
            ..TENANT
        }
        .is(custom(Some("A")), None);
        // Nor after a RESET, of it or of all.
        for sql in ["reset app.tenant", "reset all"] {
            let reset = Case {
                statements: &[sql],
                login: Some("E'login'"),
                tracked: Some("E'login'"),
                ..TENANT
            };
            reset.is(custom(Some("A")), Some("E'login'"));
            Case {
                login: None,
                tracked: None,
                ..reset
            }
            .is(custom(Some("A")), None);
        }
        // Too long to be sent.
        let mut long = custom(Some("A"));
        long[3] = None;
        before.is(long, Some("'old'"));
        let lock = Case {
            name: "lock_timeout",
            statements: &["set lock_timeout = 222"],
            ..TENANT
        };
        lock.is(timeout("session", "111ms", "111", false), None);
    }

    #[test]
    fn the_answer_tells_which_of_the_values_of_the_client_is_in_force() {
        let two = Case {
            before: Some("'old'"),
            tracked: Some("'old'"),
            statements: &["set app.tenant = 'a'", "set app.tenant = 'b'"],
            ..TENANT
        };
        two.is(custom(Some("a")), Some("'a'"));
        two.is(custom(Some("b")), Some("'b'"));
        two.is(custom(Some("old")), Some("'old'"));
        two.is(custom(Some("B")), Some("'old'"));
        // In the client's own spelling.
        let lock = Case {
            name: "lock_timeout",
            statements: &["set lock_timeout = '7s'"],
            ..TENANT
        };
        lock.is(timeout("session", "7s", "7000", false), Some("'7s'"));
        Case {
            statements: &["set lock_timeout = 7000"],
            ..lock
        }
        .is(timeout("session", "7s", "7000", false), Some("7000"));
        // Nothing is set.
        lock.is(timeout("default", "0", "0", true), None);
        Case {
            login: Some("1"),
            before: Some("1"),
            tracked: Some("1"),
            ..lock
        }
        .is(timeout("default", "0", "0", true), Some("1"));
        // It is no more than a rollback leaves.
        TENANT.is(custom(Some("")), None);
        TENANT.is(custom(None), None);
        Case {
            statements: &["set app.tenant = ''"],
            tracked: Some("''"),
            before: Some("'x'"),
            ..TENANT
        }
        .is(custom(Some("")), Some("''"));
    }

    #[test]
    fn a_reset_gives_the_login_value() {
        for login in [None, Some("E'login'")] {
            for before in [login, Some("'old'")] {
                // Whether the proxy could follow it or not.
                for tracked in [login, before] {
                    let case = Case {
                        login,
                        before,
                        tracked,
                        statements: &["reset app.tenant"],
                        ..TENANT
                    };
                    case.is(custom(Some("")), login);
                    case.is(
                        custom(Some("old")),
                        if before == Some("'old'") {
                            before
                        } else {
                            tracked
                        },
                    );
                    Case {
                        statements: &["reset all"],
                        ..case
                    }
                    .is(custom(Some("")), login);
                }
            }
        }
        // Also where the server calls the default a value of the session.
        let lock = Case {
            name: "lock_timeout",
            login: Some("111"),
            before: Some("222"),
            tracked: Some("222"),
            statements: &["reset lock_timeout"],
        };
        for source in ["default", "session"] {
            lock.is(timeout(source, "0", "0", true), Some("111"));
        }
        lock.is(timeout("session", "222ms", "222", false), Some("222"));
        lock.is(timeout("session", "333ms", "333", false), Some("222"));
    }

    /// Of a reported parameter the server's word counts, however the client wrote the value; but for a `RESET` that came last
    /// and that a `SET LOCAL` or a function hides.
    #[test]
    fn a_reported_default_is_the_login_value_after_a_hidden_reset_only() {
        let login = state(&[("timezone", "E'Asia/Tokyo'")]);
        let utc = state(&[("timezone", "E'UTC'")]);
        for (statements, want) in [
            (&["set x.a = 1", "*"][..], &utc),
            (&["reset timezone", "*"], &login),
            (&["reset all", "*"], &login),
            (&["set timezone = 'UTC'", "reset timezone", "*"], &login),
            // Without that it would have another source: the `RESET` was undone.
            (&["set timezone = 'UTC'", "reset timezone"], &utc),
            (&["reset all", "set timezone = 'utc'"], &utc),
            (&["reset all", "set timezone = 'utc'", "*"], &utc),
            (&["reset timezone", "*", "set timezone = 'utc'"], &utc),
        ] {
            let mut touched = Touched::default();
            for sql in statements {
                match *sql {
                    "*" => touched.mask(),
                    sql => {
                        let stmt = super::super::classify(sql).unwrap();
                        touched.add(&stmt);
                        touched.ran(&stmt);
                    }
                }
            }
            let known = Known {
                startup: &login,
                before: &login,
                tracked: &login,
                touched: &touched,
                reported: &|_| true,
            };
            let of = |source, shown, as_reset: &'static str| {
                let mut row = row(0, Some(source), Some(shown));
                row[7] = Some(as_reset.into());
                let rows = vec![row, self::row(1, Some("default"), Some("UTF8"))];
                super::answer(&names(&["timezone"]), rows, &known).unwrap()
            };
            assert_eq!(&of("session", "UTC", "t"), want, "{statements:?}");
            // Any other value is the session's, and any other source is not.
            assert_eq!(
                of("session", "Europe/Rome", "f").get("timezone"),
                Some("E'Europe/Rome'")
            );
            assert_eq!(of("default", "UTC", "t"), login);
        }
    }

    /// `RESET` of a custom name leaves it empty, and so does a `SET` to nothing.
    #[test]
    fn of_two_that_look_the_same_the_later_counts() {
        let of = |statements| Case {
            login: Some("E'login'"),
            before: Some("E'login'"),
            tracked: Some("E'login'"),
            statements,
            ..TENANT
        };
        of(&["set app.tenant = ''", "reset app.tenant"]).is(custom(Some("")), Some("E'login'"));
        of(&["set app.tenant = ''", "reset all"]).is(custom(Some("")), Some("E'login'"));
        of(&["reset app.tenant", "set app.tenant = ''"]).is(custom(Some("")), Some("''"));
        of(&["reset app.tenant", "set app.tenant = 'x'"]).is(custom(Some("")), Some("E'login'"));
        // Also when it was empty before the transaction.
        for (sql, want) in [
            (&["reset app.tenant"][..], "E'login'"),
            (&["set app.tenant = 'x'"], "''"),
        ] {
            let case = Case {
                before: Some("''"),
                tracked: Some("''"),
                ..of(sql)
            };
            case.is(custom(Some("")), Some(want));
        }
    }
}
