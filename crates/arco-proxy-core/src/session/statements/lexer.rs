/// What a token of SQL text is, as far as the proxy needs to tell statements apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tok {
    /// An unquoted identifier or key word.
    Word,
    /// A double-quoted identifier.
    Quoted,
    /// A `U&"..."` identifier.
    Unicode,
    Semi,
    Comment,
    /// Anything else: literals, numbers, operators, punctuation, parameters.
    Other,
}

/// A token and the piece of the statement it covers. No `Debug`: it is statement text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Token<'a> {
    pub(crate) kind: Tok,
    pub(crate) text: &'a [u8],
}

impl Token<'_> {
    /// Whether it is the unquoted word `word` (given in lower case), in any case.
    pub(crate) fn is(&self, word: &str) -> bool {
        self.kind == Tok::Word && self.text.eq_ignore_ascii_case(word.as_bytes())
    }
}

/// A literal, identifier or comment is not terminated: the server rejects such text.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Unterminated;

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c >= 0x80
}

fn is_ident_char(c: u8) -> bool {
    is_ident_start(c) || c.is_ascii_digit() || c == b'$'
}

/// Splits SQL text into tokens the way PostgreSQL's scanner delimits them: comments (nested `/* */` and `--`), string
/// literals (`'...'`, `E'...'`, `U&'...'`, dollar-quoted), quoted identifiers. As in its rule `quotecontinue`, a `'...'`
/// that follows such a literal with nothing between them but white space and `--` comments, a newline among them, belongs
/// to it and is read as it is. `B'...'` and `X'...'` have no escapes and end at the first quote. A number ends where
/// PostgreSQL 14 ends it, before a letter that is no exponent: `1e'...'` is a number and an `E'...'` there, and an error in
/// later versions. `N'...'` is a word and an ordinary literal.
///
/// It yields one token at a time and allocates nothing: a client may send 64 MiB of them, and one process serves the
/// clients of many pools. After an error it ends. `tests/classifier_cost.rs` holds its users to that.
#[derive(Clone)]
pub(crate) struct Lexer<'a> {
    sql: &'a [u8],
    at: usize,
    /// A backslash escapes the next byte in every `'...'` literal (`standard_conforming_strings = off`); in `E'...'` it
    /// always does.
    backslash_quotes: bool,
    /// Where a word `e` ended: a literal that begins right there is an `E'...'`.
    e_end: Option<usize>,
}

impl<'a> Lexer<'a> {
    pub(crate) fn new(sql: &'a [u8], backslash_quotes: bool) -> Self {
        Self {
            sql,
            at: 0,
            backslash_quotes,
            e_end: None,
        }
    }

    /// The kind of the token at `start`, which is no whitespace, and the index after it. `None`: it does not end.
    fn token(&self, start: usize) -> Option<(Tok, usize)> {
        let sql = self.sql;
        let after = |from: usize, part: fn(u8) -> bool| {
            sql[from..]
                .iter()
                .position(|&b| !part(b))
                .map_or(sql.len(), |p| from + p)
        };
        let c = sql[start];
        let next = sql.get(start + 1).copied();
        Some(match c {
            b';' => (Tok::Semi, start + 1),
            b'-' if next == Some(b'-') => {
                (Tok::Comment, after(start, |b| b != b'\n' && b != b'\r'))
            }
            b'/' if next == Some(b'*') => (Tok::Comment, skip_comment(sql, start)?),
            b'\'' => {
                let how = if self.backslash_quotes || self.e_end == Some(start) {
                    Quotes::Escaped
                } else {
                    Quotes::Plain
                };
                (Tok::Other, skip_literal(sql, start, how)?)
            }
            b'b' | b'B' | b'x' | b'X' if next == Some(b'\'') => {
                (Tok::Other, skip_literal(sql, start + 1, Quotes::Bits)?)
            }
            b'"' => (Tok::Quoted, skip_quoted(sql, start, b'"', Quotes::Plain)?),
            b'u' | b'U' if next == Some(b'&') && sql.get(start + 2) == Some(&b'"') => (
                Tok::Unicode,
                skip_quoted(sql, start + 2, b'"', Quotes::Plain)?,
            ),
            b'u' | b'U' if next == Some(b'&') && sql.get(start + 2) == Some(&b'\'') => {
                (Tok::Other, skip_literal(sql, start + 2, Quotes::Plain)?)
            }
            b'$' => {
                // `$tag$...$tag$` or `$$...$$`; otherwise a parameter such as `$1`.
                let tag_end = after(start + 1, |b| is_ident_char(b) && b != b'$');
                let is_tag = sql.get(tag_end) == Some(&b'$')
                    && (tag_end == start + 1 || is_ident_start(sql[start + 1]));
                let end = if is_tag {
                    skip_dollar_quoted(sql, tag_end + 1, &sql[start..=tag_end])?
                } else {
                    after(start + 1, |b| b.is_ascii_digit())
                };
                (Tok::Other, end)
            }
            _ if is_ident_start(c) => (Tok::Word, after(start, is_ident_char)),
            b'0'..=b'9' => {
                let digits = |from| after(from, |b| b.is_ascii_digit() || b == b'.');
                let end = digits(start);
                let exponent = match sql.get(end..) {
                    Some([b'e' | b'E', b'+' | b'-', b'0'..=b'9', ..]) => Some(end + 2),
                    Some([b'e' | b'E', b'0'..=b'9', ..]) => Some(end + 1),
                    _ => None,
                };
                (Tok::Other, exponent.map_or(end, digits))
            }
            _ => (Tok::Other, start + 1),
        })
    }
}

impl<'a> Iterator for Lexer<'a> {
    type Item = Result<Token<'a>, Unterminated>;

    fn next(&mut self) -> Option<Self::Item> {
        let rest = &self.sql[self.at..];
        let Some(skipped) = rest.iter().position(|b| !is_space(*b)) else {
            self.at = self.sql.len();
            return None;
        };
        let start = self.at + skipped;
        let Some((kind, end)) = self.token(start) else {
            self.at = self.sql.len();
            return Some(Err(Unterminated));
        };
        self.at = end;
        let token = Token {
            kind,
            text: &self.sql[start..end],
        };
        self.e_end = token.is("e").then_some(end);
        Some(Ok(token))
    }
}

/// The index after the comment `/* ... */` at `start`; comments nest.
fn skip_comment(sql: &[u8], start: usize) -> Option<usize> {
    let mut depth = 1;
    let mut i = start + 2;
    while depth > 0 {
        match (sql.get(i)?, sql.get(i + 1)) {
            (b'/', Some(b'*')) => {
                depth += 1;
                i += 2;
            }
            (b'*', Some(b'/')) => {
                depth -= 1;
                i += 2;
            }
            _ => i += 1,
        }
    }
    Some(i)
}

/// The index after the next `tag` (`$...$`, with no other `$` in it) from `from` on.
fn skip_dollar_quoted(sql: &[u8], from: usize, tag: &[u8]) -> Option<usize> {
    let mut i = from;
    loop {
        // Only a `$` can begin it, and a comparison ends at the next one: time in proportion to the text.
        i += sql[i..].iter().position(|&b| b == b'$')?;
        if sql[i..].starts_with(tag) {
            return Some(i + tag.len());
        }
        i += 1;
    }
}

/// How a quoted piece of text ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quotes {
    /// At a quote that is not doubled.
    Plain,
    /// The same, and a backslash takes the next byte along: `E'...'`.
    Escaped,
    /// At the first quote: `B'...'` and `X'...'` know neither, whatever the server's settings are.
    Bits,
}

/// The index after the string literal whose first quote is at `start`, with all that continues it.
fn skip_literal(sql: &[u8], start: usize, how: Quotes) -> Option<usize> {
    let mut end = skip_quoted(sql, start, b'\'', how)?;
    while let Some(next) = continuation(sql, end) {
        end = skip_quoted(sql, next, b'\'', how)?;
    }
    Some(end)
}

/// Whether `text` is an ordinary string literal that is not continued.
pub(crate) fn is_one_piece(text: &[u8]) -> bool {
    text.first() == Some(&b'\'') && skip_quoted(text, 0, b'\'', Quotes::Plain) == Some(text.len())
}

/// Where the string literal that ended before `at` goes on, if it does.
fn continuation(sql: &[u8], at: usize) -> Option<usize> {
    let (mut i, mut newline) = (at, false);
    loop {
        match *sql.get(i)? {
            b'\'' => return newline.then_some(i),
            b'-' if sql.get(i + 1) == Some(&b'-') => {
                i += sql[i..].iter().position(|b| matches!(b, b'\n' | b'\r'))?;
            }
            b if is_space(b) => {
                newline |= matches!(b, b'\n' | b'\r');
                i += 1;
            }
            _ => return None,
        }
    }
}

/// The index after the literal quoted by `q` that starts at `start`.
fn skip_quoted(sql: &[u8], start: usize, q: u8, how: Quotes) -> Option<usize> {
    let mut i = start + 1;
    loop {
        let c = *sql.get(i)?;
        if how == Quotes::Escaped && c == b'\\' {
            i += 2;
        } else if c == q {
            if how != Quotes::Bits && sql.get(i + 1) == Some(&q) {
                i += 2;
            } else {
                return Some(i + 1);
            }
        } else {
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(sql: &str) -> Vec<&str> {
        let texts = Lexer::new(sql.as_bytes(), false).map(|t| t.map_or("?", text_of));
        texts.collect()
    }

    fn text_of(token: Token<'_>) -> &str {
        std::str::from_utf8(token.text).unwrap()
    }

    /// PostgreSQL's `quotecontinue`: white space and `--` comments with a newline among them.
    #[test]
    fn a_literal_goes_on_after_a_newline() {
        for one in [
            "'a'\n'b'",
            "'a' \t\r 'b'",
            "'a' -- c'\n 'b'",
            "'a'\n--c\n--d\n'b'",
            "'a'\n'b'\n'c'",
            "'a'\n''",
            r"U&'\0061'
              'b'",
        ] {
            assert_eq!(tokens(one), [one]);
            assert_eq!(tokens(&format!("{one}, 1")), [one, ",", "1"]);
        }
        for (two, first) in [
            ("'a' 'b'", "'a'"),
            ("'a'\n/* c */ 'b'", "'a'"),
            ("'a'\n$$b$$", "'a'"),
            ("'a'\nE'b'", "'a'"),
            ("\"a\"\n\"b\"", "\"a\""),
            ("$$a$$\n'b'", "$$a$$"),
        ] {
            assert_eq!(tokens(two)[0], first, "{two}");
        }
        // The pieces are read as the first is.
        assert_eq!(tokens("E'a'\n'\\'' x"), ["E", "'a'\n'\\''", "x"]);
        assert_eq!(tokens("'a'\n'\\' x"), ["'a'\n'\\'", "x"]);
        assert_eq!(tokens("'a'\n'b"), ["?"]);
    }

    /// PostgreSQL 14 reads `1e'...'` as a number and an escape string.
    #[test]
    fn a_number_ends_before_a_letter() {
        let tokens = |sql: &'static str| -> Vec<&'static str> {
            let text =
                |t: Result<Token<'static>, Unterminated>| std::str::from_utf8(t.unwrap().text);
            Lexer::new(sql.as_bytes(), false)
                .map(|t| text(t).unwrap())
                .collect()
        };
        for number in ["1", "1.", "1.5", "1e5", "1E+5", "1.5e-10"] {
            for (literal, pieces) in [
                (r"e'\''", vec!["e", r"'\''"]),
                (r"b'\'", vec![r"b'\'"]),
                (r"X'\'", vec![r"X'\'"]),
                (r"ee'\'", vec!["ee", r"'\'"]),
            ] {
                let sql: &'static str = format!("{number}{literal} x").leak();
                let expected = [&[number][..], &pieces, &["x"]].concat();
                assert_eq!(tokens(sql), expected, "{sql}");
            }
        }
        assert_eq!(tokens("1e 2e+ 0x1F"), ["1", "e", "2", "e", "+", "0", "x1F"]);
    }
}
