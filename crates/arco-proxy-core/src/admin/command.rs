use std::borrow::Cow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Show {
    Pools,
    Clients,
    Servers,
    Stats,
    Config,
    Version,
    Help,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Command<'a> {
    Show(Show),
    /// The database, or all of them.
    Pause(Option<Cow<'a, str>>),
    Resume(Option<Cow<'a, str>>),
    Reload,
}

impl Command<'_> {
    pub(super) fn word(&self) -> &'static str {
        match self {
            Self::Show(Show::Pools) => "SHOW POOLS",
            Self::Show(Show::Clients) => "SHOW CLIENTS",
            Self::Show(Show::Servers) => "SHOW SERVERS",
            Self::Show(Show::Stats) => "SHOW STATS",
            Self::Show(Show::Config) => "SHOW CONFIG",
            Self::Show(Show::Version) => "SHOW VERSION",
            Self::Show(Show::Help) => "SHOW HELP",
            Self::Pause(_) => "PAUSE",
            Self::Resume(_) => "RESUME",
            Self::Reload => "RELOAD",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Parsed<'a> {
    Empty,
    Unknown,
    Command(Command<'a>),
}

/// Reads one command, with or without a `;` at its end. Anything else, two commands included, is [`Parsed::Unknown`].
pub(super) fn parse(sql: &str) -> Parsed<'_> {
    let sql = sql.trim_ascii();
    let sql = sql.strip_suffix(';').unwrap_or(sql).trim_ascii_end();
    if sql.is_empty() {
        return Parsed::Empty;
    }
    let end = sql.find(|c: char| !c.is_ascii_alphabetic());
    let (word, rest) = sql.split_at(end.unwrap_or(sql.len()));
    let argument = rest.trim_ascii_start();
    let is = |word: &str, command: &str| word.eq_ignore_ascii_case(command);
    let command = if is(word, "SHOW") {
        let shown = [
            ("POOLS", Show::Pools),
            ("CLIENTS", Show::Clients),
            ("SERVERS", Show::Servers),
            ("STATS", Show::Stats),
            ("CONFIG", Show::Config),
            ("VERSION", Show::Version),
            ("HELP", Show::Help),
        ];
        let what = shown.into_iter().find(|(name, _)| is(argument, name));
        what.map(|(_, what)| Command::Show(what))
    } else if is(word, "PAUSE") {
        database(argument).map(Command::Pause)
    } else if is(word, "RESUME") {
        database(argument).map(Command::Resume)
    } else if is(word, "RELOAD") && argument.is_empty() {
        Some(Command::Reload)
    } else {
        None
    };
    command.map_or(Parsed::Unknown, Parsed::Command)
}

/// For [`crate::fuzzing`].
pub(crate) fn parse_any(sql: &str) {
    parse(sql);
}

/// An identifier or nothing (`Some(None)`). `None`: something else. Upper and lower case are kept without quotes too: a
/// command must never act on a database other than the one that was written.
fn database(s: &str) -> Option<Option<Cow<'_, str>>> {
    if s.is_empty() {
        return Some(None);
    }
    if let Some(quoted) = s.strip_prefix('"') {
        let name = quoted.strip_suffix('"')?;
        // Inside, each quote is written twice.
        let quotes_paired = !name.replace("\"\"", "").contains('"');
        return (quotes_paired && !name.is_empty())
            .then(|| Some(Cow::Owned(name.replace("\"\"", "\""))));
    }
    let start = |c: char| c.is_ascii_alphabetic() || c == '_' || !c.is_ascii();
    let part = |c: char| start(c) || c.is_ascii_digit() || c == '$';
    (s.starts_with(start) && s.chars().all(part)).then_some(Some(Cow::Borrowed(s)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pause(name: &str) -> Parsed<'_> {
        Parsed::Command(Command::Pause(Some(name.into())))
    }

    #[test]
    fn commands_parse() {
        for sql in ["SHOW POOLS", "show pools;", " \n Show\t\n pools ; "] {
            assert_eq!(parse(sql), Parsed::Command(Command::Show(Show::Pools)));
        }
        assert_eq!(parse("reload;"), Parsed::Command(Command::Reload));
        assert_eq!(parse("PAUSE;"), Parsed::Command(Command::Pause(None)));
        assert_eq!(parse("RESUME"), Parsed::Command(Command::Resume(None)));
        for sql in ["", ";", "  ;\n"] {
            assert_eq!(parse(sql), Parsed::Empty, "{sql:?}");
        }
        for (sql, name) in [
            ("PAUSE Shop_1$;", "Shop_1$"),
            ("PAUSE bücher", "bücher"),
            ("PAUSE \"my-db\";", "my-db"),
            ("PAUSE \"a;b\"", "a;b"),
            ("PAUSE \"a\"\"b\"", "a\"b"),
            ("PAUSE\"x\"", "x"),
            ("PAUSE \"\"\"\"", "\""),
        ] {
            assert_eq!(parse(sql), pause(name), "{sql}");
        }
        for sql in [
            "PAUSE 1a",
            "PAUSE a;b",
            "PAUSE a.b",
            "PAUSE 'a'",
            "PAUSE \"",
            "PAUSE \"a\"b\"",
            "PAUSE \"a\" \"b\"",
            "PAUSED",
            "SHOW",
            "SHOW POOLS --",
            "/**/ SHOW POOLS",
            "ſHOW POOLS",
            "\u{a0}RELOAD",
            ";;",
            "; RELOAD",
        ] {
            assert_eq!(parse(sql), Parsed::Unknown, "{sql}");
        }
    }
}
