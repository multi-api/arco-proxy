use super::lexer::{Lexer, Tok, Token, Unterminated, is_one_piece};
#[cfg(doc)]
use super::maps::StatementId;

/// What a simple query consisting of exactly one `DEALLOCATE` frees.
#[derive(Debug, PartialEq, Eq)]
pub enum Deallocate {
    All,
    /// The statement name as bytes: folded to lower case (ASCII only, as PostgreSQL does) unless quoted.
    Name(Vec<u8>),
}

/// The bytes a `"..."` identifier stands for: without its quotes, `""` as one.
fn unquoted(text: &[u8]) -> impl Iterator<Item = u8> {
    let body = &text[1..text.len() - 1];
    let mut second = false;
    body.iter().copied().filter(move |&b| {
        second = b == b'"' && !second;
        b != b'"' || second
    })
}

/// Whether the token names a statement of the proxy. For a `U&"..."` identifier, whose `\XXXX`, `\+XXXXXX` and `\\` stand
/// for characters, `true` also when the proxy cannot tell what it names (an invalid escape); that a `UESCAPE` clause
/// may change the escape character is for the caller.
fn may_be_server_name(token: Token<'_>) -> bool {
    match token.kind {
        // One with a doubled quote is none.
        Tok::Quoted => is_server_name(&token.text[1..token.text.len() - 1]),
        Tok::Unicode => unicode_name(&token.text[2..]).is_none_or(|n| is_server_name(n.bytes())),
        _ => false,
    }
}

/// The start of a name, as long as it can be one of the proxy's and one byte more.
#[derive(Default)]
struct Start {
    bytes: [u8; SERVER_NAME_LEN + 1],
    len: usize,
}

impl Start {
    fn push(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if let Some(to) = self.bytes.get_mut(self.len) {
                *to = b;
                self.len += 1;
            }
        }
    }

    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// The name a `U&"..."` identifier (given from its quote on) stands for, in UTF-8. `None`: an escape is invalid.
fn unicode_name(quoted: &[u8]) -> Option<Start> {
    let mut name = Start::default();
    let mut body = unquoted(quoted);
    while let Some(b) = body.next() {
        if b != b'\\' {
            name.push(&[b]);
            continue;
        }
        let mut digits = [0; 6];
        let len = match body.next()? {
            b'\\' => {
                name.push(b"\\");
                continue;
            }
            b'+' => {
                for d in &mut digits {
                    *d = body.next()?;
                }
                6
            }
            first => {
                digits[0] = first;
                for d in &mut digits[1..4] {
                    *d = body.next()?;
                }
                4
            }
        };
        let code = u32::from_str_radix(std::str::from_utf8(&digits[..len]).ok()?, 16).ok()?;
        name.push(char::from_u32(code)?.encode_utf8(&mut [0; 4]).as_bytes());
    }
    Some(name)
}

/// The longest name the proxy takes from SQL text. PostgreSQL cuts identifiers to 63 bytes, so a longer one never names
/// what the client prepared by protocol under it.
pub(crate) const MAX_NAME_BYTES: usize = 1024;

/// Recognises `DEALLOCATE [PREPARE] { name | ALL }` with optional trailing semicolons and whitespace, and nothing
/// else (no comments, no second statement, no name beyond [`MAX_NAME_BYTES`]: those are the server's to answer).
/// Unquoted names fold to lower case as PostgreSQL does; quoted names keep their case, with `""` for a quote.
pub fn parse_deallocate(sql: &[u8]) -> Option<Deallocate> {
    let mut toks = Lexer::new(sql, false);
    let mut next = || toks.next()?.ok();
    if !next()?.is("deallocate") {
        return None;
    }
    let mut target = next()?;
    if target.is("prepare") {
        target = next()?;
    }
    if target.text.len() > MAX_NAME_BYTES {
        return None;
    }
    let what = match target.kind {
        Tok::Word if target.is("all") => Deallocate::All,
        Tok::Word if !target.is("prepare") => Deallocate::Name(target.text.to_ascii_lowercase()),
        Tok::Quoted if target.text.len() > 2 => Deallocate::Name(unquoted(target.text).collect()),
        _ => return None,
    };
    toks.all(|t| t.is_ok_and(|t| t.kind == Tok::Semi))
        .then_some(what)
}

/// The tokens of a text but its comments, from the first that is not a semicolon: PostgreSQL drops empty statements, so
/// `;ROLLBACK` is one statement.
fn statement(sql: &[u8]) -> impl Iterator<Item = Result<Token<'_>, Unterminated>> {
    Lexer::new(sql, false)
        .filter(|t| !matches!(t, Ok(t) if t.kind == Tok::Comment))
        .skip_while(|t| matches!(t, Ok(t) if t.kind == Tok::Semi))
}

/// Whether statement text is a `DISCARD ALL` or `DEALLOCATE [PREPARE] ALL`, after which the server has no prepared
/// statement left. Comments and empty statements before it are skipped.
pub(crate) fn clears_all(sql: &[u8]) -> bool {
    let mut toks = statement(sql);
    let mut next = || toks.next()?.ok();
    let all = match next() {
        Some(t) if t.is("discard") => next(),
        Some(t) if t.is("deallocate") => next().and_then(|t| match t.is("prepare") {
            true => next(),
            false => Some(t),
        }),
        _ => return false,
    };
    all.is_some_and(|t| t.is("all")) && toks.all(|t| t.is_ok_and(|t| t.kind == Tok::Semi))
}

/// The length of [`StatementId::server_name`].
const SERVER_NAME_LEN: usize = 21;

/// Whether `name` has the shape of a statement name the proxy uses on the server, [`StatementId::server_name`].
pub fn is_server_name(name: &[u8]) -> bool {
    name.len() == SERVER_NAME_LEN
        && name.starts_with(b"ARCO_")
        && name[5..]
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

/// Whether SQL text `PREPARE`s or `DEALLOCATE`s a statement under a name of the proxy's server-side shape
/// ([`is_server_name`]), anywhere outside literals and comments: such text could replace or drop a statement other
/// clients share. Unquoted names fold to lower case, so only a quoted (or `U&"..."`) name can match.
///
/// The text is checked both with and without backslash escapes in ordinary literals, since the server's
/// `standard_conforming_strings` is not known here, and a `U&"..."` name whose escapes the proxy cannot decode
/// counts as a match. The server rejects text with a literal or comment that does not end; should it be the proxy that
/// misread it, a name may be hidden in what it took for a literal, so such text counts as a match if it contains `arco_`
/// in any case. If it ends in the reading without backslash escapes, which is the usual one, only a name of the full shape
/// counts: `'C:\'` is a common literal, and a table may well be called `arco_users`. In either reading such text counts if
/// it has a `U&"` and a `PREPARE` or `DEALLOCATE`: the name may be spelled with escapes.
///
/// Residual gap: SQL the server builds and runs itself — `EXECUTE` in PL/pgSQL (`DO` blocks, functions), and
/// statements a function runs through SPI — is not visible here. A statement dropped that way makes the proxy's
/// cache disagree with the server; the connection is then discarded at the end of its transaction (see
/// `Replies::poisoned`), and the shared names are unpredictable (keyed by a per-process secret).
pub fn touches_server_names(sql: &[u8]) -> bool {
    // Cheap filter: a matching name contains `ARCO_` literally, unless spelled with U& escapes.
    let plausible = sql.contains(&b'&') || names_server(sql, false);
    if !plausible {
        return false;
    }
    let hidden = |whole| names_server(sql, whole) || may_name_by_escapes(sql);
    scan_server_names(sql, false).unwrap_or_else(|_| hidden(false))
        || scan_server_names(sql, true).unwrap_or_else(|_| hidden(true))
}

/// Whether the text has a `U&"` and one of the words without which the name after it does no harm, wherever they stand.
fn may_name_by_escapes(sql: &[u8]) -> bool {
    has(sql, b"u&\"") && (has(sql, b"prepare") || has(sql, b"deallocate"))
}

/// Whether `word`, given in lower case, stands anywhere in the text, in any case.
fn has(sql: &[u8], word: &[u8]) -> bool {
    let first = [word[0], word[0].to_ascii_uppercase()];
    let mut starts = sql.iter().enumerate().filter(|(_, b)| first.contains(b));
    starts.any(|(at, _)| {
        sql.get(at..at + word.len())
            .is_some_and(|w| w.eq_ignore_ascii_case(word))
    })
}

/// Whether `arco_` stands anywhere in the text: `whole`, as the start of a name of the proxy.
fn names_server(sql: &[u8], whole: bool) -> bool {
    sql.iter().enumerate().any(|(at, b)| {
        let start = at.wrapping_sub(4);
        *b == b'_'
            && if whole {
                let name = sql.get(start..start.wrapping_add(SERVER_NAME_LEN));
                name.is_some_and(is_server_name)
            } else {
                sql.get(start..at)
                    .is_some_and(|w| w.eq_ignore_ascii_case(b"arco"))
            }
    })
}

fn scan_server_names(sql: &[u8], backslash_quotes: bool) -> Result<bool, Unterminated> {
    // A `UESCAPE` anywhere puts every `U&"..."` name in doubt.
    let (mut found, mut unicode, mut uescape) = (false, false, false);
    // The last token but comments was PREPARE or DEALLOCATE (or both: `DEALLOCATE PREPARE`).
    let mut named_next = false;
    for token in Lexer::new(sql, backslash_quotes) {
        let token = token?;
        if token.kind == Tok::Comment {
            continue;
        }
        if named_next {
            found |= may_be_server_name(token);
            unicode |= token.kind == Tok::Unicode;
        }
        uescape |= token.is("uescape");
        named_next = token.is("prepare") || token.is("deallocate");
    }
    Ok(found || (unicode && uescape))
}

/// Whether statement text is one PostgreSQL accepts in an aborted transaction (its `IsTransactionExitStmt`):
/// `COMMIT`/`END`, `ROLLBACK`/`ABORT` (also `ROLLBACK TO [SAVEPOINT]`), and `PREPARE TRANSACTION`. Not `COMMIT
/// PREPARED` or `ROLLBACK PREPARED`. Decided by the leading key words, comments and semicolons skipped. `None` if it begins like one
/// but does not lex, so the caller cannot tell.
pub fn is_transaction_exit(sql: &[u8]) -> Option<bool> {
    let mut toks = statement(sql);
    let mut next = || toks.next().transpose().ok();
    let is = |t: &Option<Token<'_>>, words: &[&str]| {
        t.as_ref().is_some_and(|t| words.iter().any(|w| t.is(w)))
    };
    let first = next()?;
    let exit = if is(&first, &["commit", "end", "rollback", "abort"]) {
        !is(&next()?, &["prepared"])
    } else {
        is(&first, &["prepare"]) && is(&next()?, &["transaction"])
    };
    if exit && toks.any(|t| t.is_err()) {
        return None;
    }
    Some(exit)
}

/// Whether statement text begins with one of `words`, comments and semicolons skipped.
pub(crate) fn first_word_is(sql: &[u8], words: &[&str]) -> bool {
    matches!(statement(sql).next(), Some(Ok(t)) if words.iter().any(|w| t.is(w)))
}

/// Whether statement text is a `ROLLBACK TO [SAVEPOINT]`.
pub(crate) fn rolls_back_to(sql: &[u8]) -> bool {
    let mut toks = statement(sql);
    let mut next = || toks.next()?.ok();
    if !next().is_some_and(|t| t.is("rollback")) {
        return false;
    }
    let to = match next() {
        Some(t) if t.is("work") || t.is("transaction") => next(),
        t => t,
    };
    to.is_some_and(|t| t.is("to")) && toks.all(|t| t.is_ok())
}

/// What statement text that is no `SET` may do to the settings, and so to what the names in the statements behind it stand
/// for: it calls `set_config`, updates `pg_settings` or is a `DO` that may do so; or it makes a temporary table, which is
/// found before all others. That holds up to the end of the transaction at least.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) struct Shift {
    /// What it sets may be for the session, whichever parameter it is.
    pub(crate) session: bool,
    /// By a table, view or sequence that may outlive the transaction.
    pub(crate) temp: bool,
}

/// The [`Shift`] of a text, whichever of its statements it is, or `None`. It is looked for in both readings of ordinary
/// literals, since the server's `standard_conforming_strings` is not known here. A mention of `set_config` is enough; that
/// it ends with the transaction has to be plain. A `DO` without a word that changes settings is not among them.
pub(crate) fn shifts_names(sql: &[u8]) -> Option<Shift> {
    // Once over the text for all of them: most have none.
    let (mut config, mut temp) = (false, false);
    let (mut several, mut block) = (false, first_word_is(sql, &["do"]));
    for (at, b) in sql.iter().enumerate() {
        let word: &[u8] = match b {
            b's' | b'S' => b"set_config",
            b'u' | b'U' => b"u&\"",
            b't' | b'T' => b"temp",
            b'p' | b'P' => b"pg_settings",
            // Not the `DO` of an `ON CONFLICT`, unless another statement may begin there.
            b'd' | b'D' if several => b"do",
            b';' => {
                several = true;
                continue;
            }
            _ => continue,
        };
        let here = sql.get(at..at + word.len());
        if here.is_some_and(|here| here.eq_ignore_ascii_case(word)) {
            temp |= word == b"temp";
            block |= word == b"do";
            config |= word != b"temp" && word != b"do";
        }
    }
    if !config && !temp && !block {
        return None;
    }
    let mut found = None;
    for backslash_quotes in [false, true] {
        if scan_shifts(sql, backslash_quotes, &mut found).is_err() && config {
            // The server rejects it, unless it is the proxy that misreads it.
            found.get_or_insert_default();
        }
    }
    found
}

fn scan_shifts(
    sql: &[u8],
    backslash_quotes: bool,
    found: &mut Option<Shift>,
) -> Result<(), Unterminated> {
    let mut toks = Lexer::new(sql, backslash_quotes);
    // The two tokens before, comments left out.
    let mut before: [Option<Token<'_>>; 2] = [None; 2];
    // Of the statement in hand: it has a `CREATE`, makes something temporary, and that is dropped `ON COMMIT`.
    let (mut creates, mut temp, mut drops) = (false, false, false);
    // It is a `DO`; it has an `UPDATE`, and a `pg_settings`.
    let (mut block, mut updates, mut settings) = (false, false, false);
    loop {
        let token = match toks.next().transpose() {
            Ok(Some(t)) if t.kind == Tok::Comment => continue,
            Ok(t) => t,
            Err(e) => {
                if temp {
                    found.get_or_insert_default().temp = true;
                }
                return Err(e);
            }
        };
        let Some(token) = token.filter(|t| t.kind != Tok::Semi) else {
            if temp {
                found.get_or_insert_default().temp |= !drops;
            }
            if token.is_none() {
                return Ok(());
            }
            before = [None; 2];
            (creates, temp, drops) = (false, false, false);
            (block, updates, settings) = (false, false, false);
            continue;
        };
        let was = |i: usize, words: &[&str]| {
            before[i].is_some_and(|t: Token<'_>| words.iter().any(|w| t.is(w)))
        };
        // `INSERT INTO temp` is about a table of that name.
        let selects_into = was(0, &["into"]) && !was(1, &["insert", "merge"]);
        creates |= token.is("create");
        temp |= if token.is("temp") || token.is("temporary") {
            selects_into || was(0, &["create", "replace", "local", "global"])
        } else {
            let made = ["table", "view", "sequence", "exists"];
            names_temp_schema(token) && (selects_into || (creates && was(0, &made)))
        };
        drops |= token.is("drop") && was(0, &["commit"]) && was(1, &["on"]);
        block |= before[0].is_none() && token.is("do");
        updates |= token.is("update");
        settings |= is_pg_settings(token);
        // An identifier with an escape character of its own: whatever it names.
        let unread =
            token.is("uescape") && (block || before[0].is_some_and(|t| t.kind == Tok::Unicode));
        if unread || (updates && settings) || (block && may_set(token)) {
            found.get_or_insert_default().session = true;
        }
        if is_set_config(token) {
            let shift = found.get_or_insert_default();
            if !shift.session {
                shift.session = !passes_with_transaction(&mut toks);
            }
        }
        before = [Some(token), before[0]];
    }
}

/// `pg_temp`, or the name of the schema that stands for.
fn names_temp_schema(token: Token<'_>) -> bool {
    let name = match token.kind {
        Tok::Word => token.text,
        Tok::Quoted => &token.text[1..token.text.len() - 1],
        // Whatever it names.
        Tok::Unicode => return true,
        _ => return false,
    };
    let start = name.get(..7);
    start.is_some_and(|s| s.eq_ignore_ascii_case(b"pg_temp"))
        && matches!(name.get(7), None | Some(b'_'))
}

/// For a `U&"..."` identifier `true` also when the proxy cannot tell.
fn is_set_config(token: Token<'_>) -> bool {
    match token.kind {
        Tok::Quoted => &token.text[1..token.text.len() - 1] == b"set_config",
        Tok::Unicode => unicode_name(&token.text[2..]).is_none_or(|n| n.bytes() == b"set_config"),
        _ => token.is("set_config"),
    }
}

/// Reads on behind a `set_config`: whether what it sets ends with the transaction, which only the literal `true` says. It
/// goes no further than it has to, and not behind the end of the call, nor into another one.
fn passes_with_transaction(toks: &mut Lexer<'_>) -> bool {
    let mut next = || loop {
        match toks.next()?.ok()? {
            t if t.kind == Tok::Comment => {}
            t => return Some(t),
        }
    };
    let is = |t: Option<Token<'_>>, p: &[u8]| t.is_some_and(|t| t.text == p);
    let open = next();
    if !is(open, b"(") {
        // Not a call, unless it is an identifier whose escape character is still to come.
        return !open.is_some_and(|t| t.is("uescape"));
    }
    let (mut depth, mut behind) = (0, 2);
    while behind > 0 {
        let Some(token) = next().filter(|t| !is_set_config(*t)) else {
            return false;
        };
        match token.text {
            b"(" | b"[" => depth += 1,
            b")" | b"]" if depth == 0 => return false,
            b")" | b"]" => depth -= 1,
            b"," if depth == 0 => behind -= 1,
            _ => {}
        }
    }
    next().is_some_and(|t| t.is("true")) && is(next(), b")")
}

/// Whether a token of a `DO` is a body that may change a setting: it has one of the words for that, wherever they stand,
/// or could spell one in another way, as a literal that is continued, where the pieces can cut a word in two.
fn may_set(token: Token<'_>) -> bool {
    let words: [&[u8]; 4] = [b"set", b"reset", b"set_config", b"discard"];
    let mut of = token
        .text
        .split(|b| !(b.is_ascii_alphanumeric() || *b == b'_'));
    let escapes = !token.text.starts_with(b"$") && token.text.contains(&b'\\');
    let quote = token.text.iter().position(|b| *b == b'\'');
    let pieces = token.kind == Tok::Other
        && !token.text.starts_with(b"$")
        && quote.is_some_and(|at| !is_one_piece(&token.text[at..]));
    token.kind != Tok::Comment
        && (escapes || pieces || of.any(|w| words.iter().any(|x| w.eq_ignore_ascii_case(x))))
}

/// Whether it is the name `pg_settings`; also when the proxy cannot tell.
fn is_pg_settings(token: Token<'_>) -> bool {
    match token.kind {
        Tok::Quoted => &token.text[1..token.text.len() - 1] == b"pg_settings",
        Tok::Unicode => unicode_name(&token.text[2..]).is_none_or(|n| n.bytes() == b"pg_settings"),
        _ => token.is("pg_settings"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_shifts_names() {
        let of = |session, temp| Some(Shift { session, temp });
        let (passes, stays) = (of(false, false), of(true, false));
        for (sql, want) in [
            ("select 1", None),
            ("select * from templates where temp > 1", None),
            (
                "select 'set_config', $$set_config('search_path', 'a', false)$$",
                None,
            ),
            ("select 1 -- set_config", None),
            ("select set_config('search_path', 'a', true)", passes),
            (
                "SELECT pg_catalog.Set_Config ( 'Search_Path' , $1, TRUE )",
                passes,
            ),
            ("select \"set_config\"('role', f(1, a[2, 3]), true)", passes),
            (
                "select U&\"set\\005fconfig\"('search_path', 'a', true)",
                passes,
            ),
            ("select set_config($1, $2, true)", passes),
            ("select set_config(name, setting, true) from s", passes),
            // Whichever parameter it is.
            ("select set_config('app.tenant', '7', false)", stays),
            ("select set_config('app.tenant', $1, $2) from t", stays),
            ("select set_config('app.tenant', '7')", stays),
            ("drop function set_config", passes),
            ("select set_config('search_path', 'a', false)", stays),
            ("select set_config('search_path', 'a', $1)", stays),
            (
                "select set_config('search_path', 'a', true and false)",
                stays,
            ),
            ("select set_config('search_path', 'a', not true)", stays),
            ("select set_config('role', 'a', 'f')", stays),
            ("select set_config($1, 'a', false)", stays),
            ("select set_config('search' || '_path', 'a', false)", stays),
            (
                "select set_config(is_local => false, setting_name => 'x', new_value => '')",
                stays,
            ),
            ("select set_config(E'search\\137path', 'a', false)", stays),
            ("select set_config('search\\137path', 'a', false)", stays),
            (
                "select set_config('app.a', set_config('search_path', 'a', false), true)",
                stays,
            ),
            (
                "select set_config('role', set_config('search_path', 'a', false), true)",
                stays,
            ),
            (
                "select set_config('app.a', 'b', true), set_config('role', 'b', false)",
                stays,
            ),
            (
                "select U&\"set!005fconfig\" uescape '!' ('app.a', 'a', true)",
                stays,
            ),
            // Hidden in a literal if backslashes are ordinary characters, and the other way round.
            ("select '\\'', set_config('role', 'a', false), '--'", stays),
            ("select '\\', set_config('role', 'a', false), '--'", stays),
            // It ends in one reading only.
            ("select set_config('app.a', 'C:\\', false)", stays),
            ("select set_config", passes),
            ("begin; select set_config('search_path', 'a', true)", passes),
            ("create temp table t (a int)", of(false, true)),
            (
                "CREATE LOCAL TEMPORARY TABLE IF NOT EXISTS t (a int)",
                of(false, true),
            ),
            ("create or replace temp view t as select 1", of(false, true)),
            ("create temp sequence t", of(false, true)),
            ("create temp table t (a int) on commit drop", passes),
            ("create temp table t on commit drop as select 1", passes),
            (
                "create temp table t (a int) on commit delete rows",
                of(false, true),
            ),
            (
                "create temp table t () on commit drop; create temp table s ()",
                of(false, true),
            ),
            ("select 1 as v into temp t", of(false, true)),
            (
                "select 1 as v into temporary table t from s",
                of(false, true),
            ),
            ("create table pg_temp.t (a int)", of(false, true)),
            (
                "create table if not exists \"pg_temp\".t (a int)",
                of(false, true),
            ),
            ("select 1 into pg_temp_3.t", of(false, true)),
            (
                "create temp table t as select set_config('role', 'a', false)",
                of(true, true),
            ),
            // Its body is known by its words.
            ("do $$ begin end $$", None),
            (
                "do $$ begin perform offset_of(1); insert into settings values (1); end $$",
                None,
            ),
            ("do $$ begin update t set a = 1; end $$", stays),
            (
                "DO LANGUAGE plpgsql $x$ begin SET app.a = 'b'; end $x$",
                stays,
            ),
            ("do 'begin reset all; end'", stays),
            ("do E'begin\\nset a = 1; end'", stays),
            ("do U&'begin !0073et a = 1; end' uescape '!'", stays),
            (
                "do $$ begin perform set_config('a.b', 'c', true); end $$",
                stays,
            ),
            ("do $$ begin execute 'discard all'; end $$", stays),
            ("/* c */ do $$ begin set a = 1; end $$", stays),
            ("select 1; do $$ begin set a = 1; end $$", stays),
            ("select 1; do $$ begin end $$", None),
            // Not a `DO`.
            (
                "insert into t values (1) on conflict do update set a = 1",
                None,
            ),
            (
                "select 1; insert into t values (1) on conflict do update set a = 1",
                None,
            ),
            // One body in pieces, which can cut a word in two.
            ("do 'begin se'\n't app.a = ''A''; end'", stays),
            ("do E'begin se' -- c\n 't app.a = 1; end'", stays),
            ("do 'begin null; end'", None),
            ("do E'begin null; end' language plpgsql", None),
            ("call p('set')", None),
            // The view sets what is written to it.
            (
                "update pg_settings set setting = '1' where name = 'a.b'",
                stays,
            ),
            ("update pg_catalog.\"pg_settings\" set setting = '1'", stays),
            ("update U&\"pg\\005fsettings\" set setting = '1'", stays),
            ("select setting from pg_settings", None),
            ("select 1 from pg_settings; update t set a = 1", None),
            ("update t set a = 'pg_settings'", None),
            // Not a relation, or none that is new.
            (
                "create function pg_temp.f() returns int language sql as 'select 1'",
                None,
            ),
            ("create table t as select * from pg_temp.s", None),
            ("insert into temp values (1)", None),
            ("insert into pg_temp.t values (1)", None),
            ("select temp from temporary", None),
            ("drop table pg_temp.t", None),
        ] {
            assert_eq!(shifts_names(sql.as_bytes()), want, "{sql}");
        }
    }

    #[test]
    fn rollback_to_a_savepoint() {
        for sql in [
            "rollback to s",
            "ROLLBACK TO SAVEPOINT \"S\";",
            "rollback work to s",
            "/* c */ Rollback Transaction To Savepoint s",
        ] {
            assert!(rolls_back_to(sql.as_bytes()), "{sql}");
        }
        for sql in [
            "rollback",
            "rollback work",
            "abort",
            "rollback and chain",
            "commit",
            "rollback; select 1 to",
            "rollback /* to s */",
            "rollback to s /* unterminated",
            "",
        ] {
            assert!(!rolls_back_to(sql.as_bytes()), "{sql}");
        }
    }

    #[test]
    fn parse_deallocate_forms() {
        use Deallocate::{All, Name};
        let name = |s: &[u8]| Some(Name(s.to_vec()));
        let p = |s: &str| parse_deallocate(s.as_bytes());
        assert_eq!(p("DEALLOCATE x"), name(b"x"));
        assert_eq!(p("deallocate prepare \"x\""), name(b"x"));
        assert_eq!(p("DEALLOCATE ALL;"), Some(All));
        assert_eq!(p("DEALLOCATE PREPARE all"), Some(All));
        assert_eq!(p("  deallocate  x ;  \n\t"), name(b"x"));
        assert_eq!(
            p("DEALLOCATE pdo_stmt_0000000a"),
            name(b"pdo_stmt_0000000a")
        );
        // Unquoted names fold to lower case, quoted ones keep case and doubled quotes.
        assert_eq!(p("DEALLOCATE Pdo_Stmt"), name(b"pdo_stmt"));
        assert_eq!(p("DEALLOCATE \"My \"\"S\"\"\""), name(b"My \"S\""));
        assert_eq!(p("DEALLOCATE \"ALL\""), name(b"ALL"));
        // Names are bytes: text in another client encoding is not UTF-8.
        assert_eq!(
            parse_deallocate(b"DEALLOCATE \"caf\xe9\""),
            name(b"caf\xe9")
        );
        for not in [
            "select 'deallocate x'",
            "DEALLOCATE",
            "DEALLOCATE PREPARE",
            "DEALLOCATE x y",
            "DEALLOCATE x; select 1",
            "DEALLOCATE \"\"",
            "DEALLOCATE \"x",
            "DEALLOCATEx",
            "DEALLOCATE 1x",
            "DEALLOCATE x -- comment",
            "DISCARD ALL",
        ] {
            assert_eq!(p(not), None, "{not}");
        }
    }

    #[test]
    fn statements_that_clear_all_are_recognised() {
        for sql in [
            "discard all",
            "/* c */ DISCARD -- c\n ALL ; ; -- c",
            "DEALLOCATE ALL",
            "deallocate /* c */ prepare all;",
            ";deallocate all",
            "; /* c */ ;discard all;",
        ] {
            assert!(clears_all(sql.as_bytes()), "{sql}");
        }
        for sql in [
            "",
            "discard",
            "discard plans",
            "discard temp",
            "deallocate prepare",
            "deallocate alls",
            "deallocate \"all\"",
            "discard all; select 1",
            "select 1; discard all",
            ";",
            "discard all /* open",
            "select 'discard all'",
        ] {
            assert!(!clears_all(sql.as_bytes()), "{sql}");
        }
    }

    #[test]
    fn transaction_exit_statements_are_recognised() {
        for sql in [
            "rollback",
            "  /* c */ ROLLBACK TO sp",
            "ROLLBACK TO SAVEPOINT sp",
            "rollback work",
            "end",
            "END TRANSACTION",
            "abort",
            "commit",
            "COMMIT AND CHAIN",
            "-- c\ncommit;",
            "; ;rollback",
            "PREPARE TRANSACTION 'x'",
        ] {
            assert_eq!(is_transaction_exit(sql.as_bytes()), Some(true), "{sql}");
        }
        for sql in [
            "select 1",
            "rollbackx",
            "ROLLBACK PREPARED 'x'",
            "COMMIT PREPARED 'x'",
            "PREPARE p AS select 1",
            "begin",
            "",
            "/* only a comment */",
        ] {
            assert_eq!(is_transaction_exit(sql.as_bytes()), Some(false), "{sql}");
        }
        assert_eq!(is_transaction_exit(b"rollback /* unterminated"), None);
    }

    #[test]
    fn sql_touching_server_names_is_recognised() {
        let name = "\"ARCO_0123456789abcdef\"";
        for sql in [
            format!("PREPARE {name} AS select 1"),
            format!("prepare {name}(int) as select $1"),
            format!("DEALLOCATE {name}"),
            format!("deallocate prepare {name};"),
            format!("select 1; DEALLOCATE {name}"),
            format!("/* x */ DEALLOCATE /* y */ {name}"),
            format!("select 'a''b'; DEALLOCATE {name}"),
            format!("select $q$x$q$; DEALLOCATE {name}"),
            "DEALLOCATE U&\"\\0041RCO_0123456789abcdef\"".to_string(),
            "DEALLOCATE U&\"!0041RCO_0123456789abcdef\" UESCAPE '!'".to_string(),
            // Visible with standard_conforming_strings on (off, the literal never ends).
            format!("select 'a\\'; DEALLOCATE {name}; select 1"),
            // Hidden in a literal with it on, visible with it off.
            format!("select 'a\\''; DEALLOCATE {name}; select 1 --'"),
        ] {
            assert!(touches_server_names(sql.as_bytes()), "{sql}");
        }
        for sql in [
            format!("select 'DEALLOCATE {name}'"),
            format!("select E'\\' DEALLOCATE {name}'"),
            format!("select $$PREPARE {name} AS select 1$$"),
            format!("select $tag$ DEALLOCATE {name} $tag$"),
            format!("select 1 -- DEALLOCATE {name}"),
            format!("select 1 /* PREPARE {name} /* nested */ AS select 1 */"),
            "PREPARE arco_users AS select 1".to_string(),
            "PREPARE ARCO_0123456789abcdef AS select 1".to_string(),
            "DEALLOCATE \"ARCO_0123456789ABCDEF\"".to_string(),
            "DEALLOCATE \"ARCO_users\"".to_string(),
            format!("select {name} from t"),
            "PREPARE TRANSACTION 'ARCO_0123456789abcdef'".to_string(),
            "select * from arco_0123456789abcdef".to_string(),
        ] {
            assert!(!touches_server_names(sql.as_bytes()), "{sql}");
        }
    }

    /// The check for the proxy's names sees all of a long text: a name behind it is found, one inside a comment or a
    /// literal that ends behind it is not.
    #[test]
    fn server_names_are_found_behind_a_long_text() {
        const LONG: usize = 1 << 20;
        let name = "\"ARCO_0123456789abcdef\"";
        let escaped = "U&\"\\0041RCO_0123456789abcdef\"";
        let other = "U&\"!0041RCO_0123456789abcdef\"";
        let hidden = [
            format!("deallocate {name}"),
            format!("deallocate prepare {name}"),
            format!("PREPARE /* c */ {name} as select 1"),
            format!("deallocate {escaped}"),
            format!("prepare {escaped} as select 1"),
            // Not decodable, so it may name anything.
            "deallocate U&\"\\00\"".to_string(),
        ];
        // Text that ends where it stands: what follows is outside.
        let ended = [
            ("", ";", ""),
            ("", "ARCO_ ", ";"),
            ("select '", "a", "';"),
            ("select '", "''", "';"),
            ("select e'", "\\'", "';"),
            ("select $a$", "$b$", "$a$;"),
            ("/*", "/* */", "*/"),
            ("--", "x", "\n"),
            ("select \"", "\"\"", "\";"),
            ("select U&'", "\\0041", "';"),
            ("select ", "a,", "1;"),
        ];
        for (open, fill, close) in ended {
            let long = format!("{open}{}{close}", fill.repeat(LONG / fill.len()));
            for sql in &hidden {
                let text = format!("{long}{sql}");
                assert!(touches_server_names(text.as_bytes()), "{open} {fill} {sql}");
            }
            // The clause that changes the escape character comes last, or first.
            for text in [
                format!("{long}deallocate {other} uescape '!'"),
                format!("deallocate {other};{long}select U&'a' uescape '!'"),
                format!("select U&'a' uescape '!';{long}deallocate {other}"),
            ] {
                assert!(touches_server_names(text.as_bytes()), "{open} {fill}");
            }
            let text = format!("{long}deallocate {other}");
            assert!(!touches_server_names(text.as_bytes()), "{open} {fill}");
        }
        let within = [
            ("select '", "a", "'"),
            ("select e'\\'", "a", "'"),
            ("select $a$", "$b$", "$a$"),
            ("/*", "/* */", "*/"),
            ("--", "x", ""),
        ];
        for (open, fill, close) in within {
            let long = format!("{open}{}", fill.repeat(LONG / fill.len()));
            for sql in &hidden {
                // Its comment ends no line comment, and nests in the other.
                let text = format!("{long} {sql} {close}");
                assert!(
                    !touches_server_names(text.as_bytes()),
                    "{open} {fill} {sql}"
                );
            }
        }
    }

    #[test]
    fn long_names_are_the_servers_to_deallocate() {
        let of = |n: usize| "x".repeat(n);
        assert_eq!(
            parse_deallocate(format!("deallocate {}", of(MAX_NAME_BYTES)).as_bytes()),
            Some(Deallocate::Name(of(MAX_NAME_BYTES).into_bytes()))
        );
        let long = of(MAX_NAME_BYTES + 1);
        assert_eq!(
            parse_deallocate(format!("deallocate {long}").as_bytes()),
            None
        );
        assert_eq!(
            parse_deallocate(format!("deallocate \"{long}\"").as_bytes()),
            None
        );
    }

    #[test]
    fn a_name_after_a_continued_literal_is_seen() {
        let name = "\"ARCO_0123456789abcdef\"";
        for open in [
            r"select E'a'
'\'' , 'x\', 1;",
            r"select E'a' -- c
 '\'' , 'x\', 1;",
        ] {
            let sql = format!("{open} deallocate {name}");
            assert!(touches_server_names(sql.as_bytes()), "{sql}");
        }
        // Read with backslash escapes, the pieces of a `U&'...'` have none.
        let sql = format!("select U&'a'\n'\\', 1; deallocate {name}; select '\\'");
        assert!(touches_server_names(sql.as_bytes()), "{sql}");
    }

    /// Text the proxy cannot read to its end is not known to leave the names alone.
    #[test]
    fn a_name_in_text_that_does_not_end_is_suspect() {
        for sql in [
            "select 'open; deallocate \"ARCO_0123456789abcdef\"",
            "select 1 /* open deallocate \"arco_x\"",
            "select $a$ Arco_",
            "deallocate \"ARCO_0123456789abcdef",
        ] {
            assert!(touches_server_names(sql.as_bytes()), "{sql}");
        }
        for sql in [
            "select 'open",
            "select $a$ marco",
            // It ends when backslashes are ordinary characters, which they may not be: only a name of the proxy counts.
            r"select * from arco_users where path = 'C:\'",
        ] {
            assert!(!touches_server_names(sql.as_bytes()), "{sql}");
        }
        let sql = r#"select 'C:\', "ARCO_0123456789abcdef""#;
        assert!(touches_server_names(sql.as_bytes()));
    }

    /// Bit and hex strings have no escapes, not even a doubled quote, whatever `standard_conforming_strings` says.
    #[test]
    fn bit_strings_have_no_escapes() {
        const NAME: &str = "deallocate \"ARCO_0123456789abcdef\"";
        for b in ["b", "B", "x", "X"] {
            for sql in [
                // The one ends where the server sees it end only if `\` is an ordinary byte in it.
                format!(r"select '\''; alter table a set default {b}'\'; {NAME}; select '--'"),
                // Two literals: the second is an ordinary one.
                format!(r"select '\'', {b}'0''\''; {NAME}; select '--'"),
                // Goes on after a newline, as a bit string.
                format!("select '\\'', {b}'0'\n'\\'; {NAME}; select '--'"),
                // After a number, which PostgreSQL 14 ends where the letter begins.
                format!(r"select '\'', 1{b}'\'; {NAME}; select '--'"),
            ] {
                assert!(touches_server_names(sql.as_bytes()), "{sql}");
            }
        }
        // `n'...'` is an ordinary literal after a key word, and so is one after a longer word.
        for word in ["n", "N", "ab", "_x"] {
            let sql = format!(r"select {word}'\''; {NAME}; select '--'");
            assert!(touches_server_names(sql.as_bytes()), "{sql}");
            let hidden = format!("select {word}' {NAME} '");
            assert!(!touches_server_names(hidden.as_bytes()), "{hidden}");
        }
        assert!(!touches_server_names(
            format!("select x' {NAME} '").as_bytes()
        ));
    }

    /// Text the proxy cannot read to its end is suspect also if a name in it may be spelled with escapes.
    #[test]
    fn an_escaped_name_in_text_that_does_not_end_is_suspect() {
        for (sql, suspect) in [
            (
                r#"deallocate U&"\0041RCO_0123456789abcdef"; select '"#,
                true,
            ),
            (
                r#"select 'C:\'; deallocate u&"!0041RCO_0123456789abcdef" uescape '!'"#,
                true,
            ),
            (
                r#"select '; PREPARE U&"\+000041RCO_0123456789abcdef" as select 1"#,
                true,
            ),
            (r#"select 'C:\', U&"\0041" from t"#, false),
            (r#"select 'C:\'; deallocate a & b"#, false),
        ] {
            assert_eq!(touches_server_names(sql.as_bytes()), suspect, "{sql}");
        }
    }
}
