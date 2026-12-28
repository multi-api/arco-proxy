//! Whether what the server says of a setting is one of the client's own values.

use super::startup::{is_list, split_identifiers};

/// What the server said of one setting.
#[derive(Default)]
pub(super) struct Said {
    /// Where its value comes from; `None` if `pg_settings` does not list it.
    pub(super) source: Option<String>,
    /// As `SHOW` puts it; `None` if there is none, or if it was not sent.
    pub(super) value: Option<String>,
    /// It has a value that is too long to be sent.
    pub(super) too_long: bool,
    /// `integer`, `real`, `bool`, `enum` or `string`.
    pub(super) kind: Option<String>,
    /// What a number without a unit counts, such as `ms` or `8kB`.
    pub(super) unit: Option<String>,
    /// A number, in that unit.
    pub(super) number: Option<String>,
    /// The value is the one `RESET` gives.
    pub(super) as_reset: bool,
}

impl Said {
    /// It is a custom name without a value, or with an empty one.
    pub(super) fn is_empty_custom(&self) -> bool {
        let empty = self.value.as_ref().is_none_or(|v| v.is_empty());
        self.source.is_none() && !self.too_long && empty
    }

    /// Whether `SET name = literal` gives the value said, as far as that is certain: `literal` is the text of a value in
    /// a record or of a tracked statement. What it says no to may be the same in another spelling (a time zone in
    /// lower case, `on` for `local`).
    pub(super) fn is(&self, name: &str, literal: &str) -> bool {
        let (Some(value), Some(items)) = (&self.value, items(literal)) else {
            return false;
        };
        if is_list(name) {
            // An empty list and a list of one empty name find as much.
            let said = if value.trim().is_empty() {
                Some(vec![String::new()])
            } else {
                split_identifiers(value)
            };
            return said == Some(items);
        }
        let text = items.join(", ");
        if text == *value {
            return true;
        }
        match self.kind.as_deref() {
            Some("bool") => boolean(&text).is_some_and(|b| b == (value == "on")),
            Some("enum") => text.eq_ignore_ascii_case(value),
            Some(kind @ ("integer" | "real")) => {
                let said = self.number.as_deref().and_then(|n| n.parse::<f64>().ok());
                let given = in_units(&text, self.unit.as_deref());
                let (Some(said), Some(given)) = (said, given) else {
                    return false;
                };
                if kind == "integer" {
                    given.round_ties_even() == said
                } else {
                    // The server shows six digits.
                    format!("{given:.5e}") == format!("{said:.5e}")
                }
            }
            _ => false,
        }
    }
}

/// The values of a list as the statement gives them: string literals (`'..'`, `E'..'`), identifiers, words and numbers.
fn items(literal: &str) -> Option<Vec<String>> {
    let mut rest = literal;
    let mut items = Vec::new();
    loop {
        let (item, after) = item(rest)?;
        items.push(item);
        if after.is_empty() {
            return Some(items);
        }
        rest = after.strip_prefix(", ")?;
    }
}

fn item(s: &str) -> Option<(String, &str)> {
    if let Some(s) = s.strip_prefix("E'") {
        return quoted(s, '\'', true);
    }
    match s.chars().next()? {
        q @ ('\'' | '"') => quoted(&s[1..], q, false),
        _ => {
            let (word, after) = s.split_at(s.find(',').unwrap_or(s.len()));
            Some((word.to_ascii_lowercase(), after))
        }
    }
}

/// What stands before the closing `quote`, which is written twice for itself; with `escapes`, as `e_literal` writes them.
fn quoted(s: &str, quote: char, escapes: bool) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = s.chars();
    loop {
        match chars.next()? {
            c if c == quote => match chars.as_str().strip_prefix(quote) {
                Some(after) => {
                    out.push(quote);
                    chars = after.chars();
                }
                None => return Some((out, chars.as_str())),
            },
            '\\' if escapes => {
                let digits = match chars.next()? {
                    'u' => 4,
                    'U' => 8,
                    '\\' => {
                        out.push('\\');
                        continue;
                    }
                    _ => return None,
                };
                let code = chars.as_str().get(..digits)?;
                out.push(char::from_u32(u32::from_str_radix(code, 16).ok()?)?);
                chars = chars.as_str()[digits..].chars();
            }
            c => out.push(c),
        }
    }
}

/// A boolean in full, or a digit.
fn boolean(text: &str) -> Option<bool> {
    let is = |words: [&str; 4]| words.iter().any(|w| text.eq_ignore_ascii_case(w));
    if is(["on", "true", "yes", "1"]) {
        return Some(true);
    }
    is(["off", "false", "no", "0"]).then_some(false)
}

/// `text`, a decimal number that may have a unit, counted in `base`.
fn in_units(text: &str, base: Option<&str>) -> Option<f64> {
    let (number, unit) = split_number(text.trim());
    let digits = number.trim_start_matches(['-', '+']);
    // PostgreSQL reads these as octal in a string.
    let octal = digits.len() > 1 && digits.starts_with('0') && !digits.starts_with("0.");
    let value: f64 = number.parse().ok().filter(|_| !octal)?;
    let unit = unit.trim();
    if unit.is_empty() {
        return Some(value);
    }
    let (kind, size) = unit_size(unit)?;
    // A base such as `8kB` is several of its unit.
    let (count, name) = split_number(base?);
    let count = if count.is_empty() {
        1.0
    } else {
        count.parse().ok()?
    };
    let (base_kind, base_size) = unit_size(name)?;
    (kind == base_kind).then(|| value * size / (count * base_size))
}

fn split_number(text: &str) -> (&str, &str) {
    let number = |c: char| c.is_ascii_digit() || matches!(c, '.' | '-' | '+');
    text.split_at(text.find(|c| !number(c)).unwrap_or(text.len()))
}

/// In bytes, or in microseconds.
fn unit_size(unit: &str) -> Option<(char, f64)> {
    Some(match unit {
        "B" => ('B', 1.0),
        "kB" => ('B', 1024.0),
        "MB" => ('B', 1_048_576.0),
        "GB" => ('B', 1_073_741_824.0),
        "TB" => ('B', 1_099_511_627_776.0),
        "us" => ('t', 1.0),
        "ms" => ('t', 1e3),
        "s" => ('t', 1e6),
        "min" => ('t', 6e7),
        "h" => ('t', 3.6e9),
        "d" => ('t', 8.64e10),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::super::startup::startup_literal;
    use super::*;

    fn said(value: &str, kind: &str, unit: Option<&str>, number: &str) -> Said {
        Said {
            source: Some("session".into()),
            value: Some(value.into()),
            kind: Some(kind.into()),
            unit: unit.map(String::from),
            number: Some(number.into()),
            ..Said::default()
        }
    }

    #[test]
    fn numbers_are_the_same_in_any_unit() {
        let timeout = |shown, ms| said(shown, "integer", Some("ms"), ms);
        for (s, own, other) in [
            (
                timeout("111ms", "111"),
                &["111", "'111'", "'111ms'", "+111", "'111 ms'"][..],
                &["112", "'111s'", "'111kB'", "'0111'", "''", "x"][..],
            ),
            (
                timeout("7s", "7000"),
                &["'7s'", "7000", "'7000ms'"],
                &["7", "'7min'", "'7'"],
            ),
            (
                timeout("1d", "86400000"),
                &["'24h'", "'1440min'", "'1d'"],
                &["'1h'"],
            ),
            (timeout("2ms", "2"), &["'1500us'", "1.5"], &["1"]),
            (
                said("64MB", "integer", Some("kB"), "65536"),
                &["'64MB'", "65536", "'0.0625GB'"],
                &["64", "'64ms'"],
            ),
            (
                said("128MB", "integer", Some("8kB"), "16384"),
                &["'128MB'", "16384"],
                &["128"],
            ),
            (
                said("-1", "integer", None, "-1"),
                &["-1", "'-1'"],
                &["1", "'-1ms'"],
            ),
            (
                said("1.23457", "real", None, "1.23456789"),
                &["1.23456789", "1.23457"],
                &["1.2346"],
            ),
            (said("1.1", "real", None, "1.1"), &["1.10"], &["1.2"]),
        ] {
            let shown = s.value.clone().unwrap();
            for own in own {
                assert!(s.is("x", own), "{own} is {shown}");
            }
            for other in other {
                assert!(!s.is("x", other), "{other} is not {shown}");
            }
        }
    }

    #[test]
    fn words_and_strings() {
        let on = said("on", "bool", None, "");
        assert!(["on", "TRUE", "'yes'", "1"].iter().all(|v| on.is("x", v)));
        assert!(["off", "0", "'x'", "''"].iter().all(|v| !on.is("x", v)));
        let level = said("serializable", "enum", None, "");
        assert!(level.is("x", "'SERIALIZABLE'") && !level.is("x", "'other'"));
        // Text only in full, as it was given.
        for kind in ["string", ""] {
            let s = said("a B", kind, None, "");
            assert!(s.is("x", "'a B'") && s.is("x", "\"a B\"") && s.is("x", "E'a B'"));
            assert!(!s.is("x", "'a b'") && !s.is("x", "'a B'x") && !s.is("x", "'a B"));
        }
        let number = said("111", "string", None, "");
        assert!(number.is("app.a", "111") && !number.is("app.a", "111.0"));
        assert!(!Said::default().is("app.a", "''"), "it has no value");
    }

    #[test]
    fn a_literal_of_the_proxy_is_what_it_was_made_of() {
        for value in ["", "it's", "a\\b", "\u{d1}u\u{1f600}", "E'x', y", "\u{1}\n"] {
            let s = said(value, "string", None, "");
            assert!(s.is("app.a", &startup_literal("app.a", value).unwrap()));
        }
    }

    #[test]
    fn lists_are_compared_by_their_names() {
        let path = |value| said(value, "string", None, "");
        for (value, own) in [
            ("\"$user\", public", "\"$user\", PUBLIC"),
            ("\"a b\", c", "'a b', c"),
            ("\"a, b\"", "'a, b'"),
            ("App,b", "app, 'b'"),
            ("\"\"", "''"),
            ("", "''"),
        ] {
            assert!(path(value).is("search_path", own), "{value}");
        }
        assert!(!path("a, b").is("search_path", "b, a"));
        assert!(!path("a, b").is("search_path", "'a, b'"));
        // Any other list is one text.
        assert!(path("a, b").is("datestyle", "'a, b'") && path("a, b").is("datestyle", "a, b"));
    }
}
