//! Structured logs: one JSON object per line, `ts`, `level`, `event`, then the event's fields.
//!
//! What can be printed is fixed by the code. An event is a name of [`EVENTS`] and typed fields; there is no free-text
//! message built from what a client or a server sends. `docs/operations.md` lists every event and its
//! fields.
//!
//! A call never waits for the output and never panics: the line is queued and a thread of the logger writes it. If the
//! output is not read, lines past [`MAX_QUEUED`] are dropped, and their number is written as `log_dropped` once it is
//! read again. Write errors are ignored.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::hash::Hash;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::time::Instant;

/// Every event name there is.
pub const EVENTS: &[&str] = &[
    "accept_failed",
    "admin_command",
    "admin_connected",
    "admin_refused",
    "client_connected",
    "client_disconnected",
    "client_refused",
    "client_timeout",
    "config_loaded",
    "config_rejected",
    "http_refused",
    "internal",
    "listening",
    "log_dropped",
    "login_failed",
    "login_limited",
    "memory_limit",
    "pool_added",
    "pool_changed",
    "pool_paused",
    "pool_removed",
    "pool_resumed",
    "query_wait_timeout",
    "server_connect_failed",
    "server_lost",
    "shutdown",
    "shutdown_started",
    "startup_failed",
];

/// Lines waiting to be written, at most.
const MAX_QUEUED: usize = 4096;

/// How much an event matters. A logger writes the events at its level and the more severe ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
}

impl Level {
    /// The level named `error`, `warn`, `info` or `debug`.
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Error, Self::Warn, Self::Info, Self::Debug]
            .into_iter()
            .find(|level| level.name() == name)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }
}

/// The value of a field.
#[derive(Debug, Clone, Copy)]
pub enum Value<'a> {
    Str(&'a str),
    U64(u64),
    I64(i64),
    Bool(bool),
    Addr(SocketAddr),
}

static LOGGER: OnceLock<Logger> = OnceLock::new();

/// Sets where the process's events go. Until then, and on a second call, nothing happens.
pub fn init(level: Level, out: Box<dyn Write + Send>) {
    if LOGGER.get().is_none() {
        let _ = LOGGER.set(Logger::new(level, out));
    }
}

/// Logs the event `name`, one of [`EVENTS`].
pub fn event(level: Level, name: &'static str, fields: &[(&'static str, Value<'_>)]) {
    debug_assert!(EVENTS.contains(&name), "{name} is not in EVENTS");
    if let Some(logger) = LOGGER.get() {
        logger.event(level, name, fields);
    }
}

/// Lines dropped so far because the output was not read.
pub fn dropped() -> u64 {
    LOGGER
        .get()
        .map_or(0, |logger| logger.channel.lock().dropped_total)
}

/// Waits up to `limit` for the queued lines to be written. Returns whether they all were.
pub fn flush(limit: Duration) -> bool {
    LOGGER.get().is_none_or(|logger| logger.flush(limit))
}

#[derive(Default)]
struct Queue {
    lines: VecDeque<String>,
    /// Lines dropped since the last `log_dropped` was written, and in all.
    dropped: u64,
    dropped_total: u64,
    /// The writer holds lines it took from the queue.
    writing: bool,
    closed: bool,
}

#[derive(Default)]
struct Channel {
    queue: Mutex<Queue>,
    /// Something was queued.
    queued: Condvar,
    /// Everything taken from the queue was written.
    written: Condvar,
}

impl Channel {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Logger {
    level: Level,
    channel: Arc<Channel>,
}

impl Logger {
    fn new(level: Level, out: Box<dyn Write + Send>) -> Self {
        let channel = Arc::new(Channel::default());
        let writer = channel.clone();
        // Without the thread lines pile up to the cap and are dropped: there is nowhere to report that.
        let _ = std::thread::Builder::new()
            .name("log".into())
            .spawn(move || write_lines(&writer, out));
        Self { level, channel }
    }

    fn event(&self, level: Level, name: &str, fields: &[(&'static str, Value<'_>)]) {
        if level > self.level {
            return;
        }
        let line = encode(level, name, fields);
        let mut queue = self.channel.lock();
        if queue.lines.len() < MAX_QUEUED {
            queue.lines.push_back(line);
        } else {
            queue.dropped += 1;
            queue.dropped_total += 1;
        }
        drop(queue);
        self.channel.queued.notify_one();
    }

    fn flush(&self, limit: Duration) -> bool {
        let queue = self.channel.lock();
        let (queue, _) = self
            .channel
            .written
            .wait_timeout_while(queue, limit, |q| {
                q.writing || q.dropped > 0 || !q.lines.is_empty()
            })
            .unwrap_or_else(PoisonError::into_inner);
        !(queue.writing || queue.dropped > 0 || !queue.lines.is_empty())
    }
}

impl Drop for Logger {
    fn drop(&mut self) {
        self.channel.lock().closed = true;
        self.channel.queued.notify_one();
    }
}

fn write_lines(channel: &Channel, mut out: Box<dyn Write + Send>) {
    loop {
        let (lines, dropped) = {
            let queue = channel.lock();
            let mut queue = channel
                .queued
                .wait_while(queue, |q| q.lines.is_empty() && q.dropped == 0 && !q.closed)
                .unwrap_or_else(PoisonError::into_inner);
            if queue.lines.is_empty() && queue.dropped == 0 {
                return;
            }
            queue.writing = true;
            (
                std::mem::take(&mut queue.lines),
                std::mem::take(&mut queue.dropped),
            )
        };
        for line in lines {
            let _ = out.write_all(line.as_bytes());
        }
        if dropped > 0 {
            let count = [("count", Value::U64(dropped))];
            let _ = out.write_all(encode(Level::Warn, "log_dropped", &count).as_bytes());
        }
        let _ = out.flush();
        channel.lock().writing = false;
        channel.written.notify_all();
    }
}

/// The line of an event, newline included.
pub(crate) fn encode(level: Level, name: &str, fields: &[(&'static str, Value<'_>)]) -> String {
    let mut line = String::with_capacity(160);
    line.push_str("{\"ts\":\"");
    timestamp(&mut line, SystemTime::now());
    line.push_str("\",\"level\":\"");
    line.push_str(level.name());
    line.push_str("\",\"event\":");
    string(&mut line, name);
    for (key, value) in fields {
        line.push(',');
        string(&mut line, key);
        line.push(':');
        // Writing to a String cannot fail.
        let _ = match value {
            Value::Str(s) => {
                string(&mut line, s);
                Ok(())
            }
            Value::U64(n) => write!(line, "{n}"),
            Value::I64(n) => write!(line, "{n}"),
            Value::Bool(b) => write!(line, "{b}"),
            Value::Addr(a) => {
                string(&mut line, &a.to_string());
                Ok(())
            }
        };
    }
    line.push_str("}\n");
    line
}

/// A JSON string. Control characters, the line and paragraph separators and the bidirectional overrides and isolates
/// are escaped, so that a name cannot break a line, drive a terminal or reorder what is shown.
pub fn string(line: &mut String, s: &str) {
    line.push('"');
    for c in s.chars() {
        match c {
            '"' => line.push_str("\\\""),
            '\\' => line.push_str("\\\\"),
            '\n' => line.push_str("\\n"),
            '\r' => line.push_str("\\r"),
            '\t' => line.push_str("\\t"),
            c if c.is_control()
                || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}') =>
            {
                let _ = write!(line, "\\u{:04x}", u32::from(c));
            }
            c => line.push(c),
        }
    }
    line.push('"');
}

/// RFC 3339 in UTC with milliseconds.
pub fn timestamp(out: &mut String, at: SystemTime) {
    let since_epoch = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = since_epoch.as_secs();
    // The date from the day count, in the proleptic Gregorian calendar (H. Hinnant's `civil_from_days`): years are
    // counted from 1 March, so that the leap day is the last one, in eras of 400 years (146097 days).
    let days = secs / 86_400 + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    let _ = write!(
        out,
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        secs / 3600 % 24,
        secs / 60 % 60,
        secs % 60,
        since_epoch.subsec_millis()
    );
}

/// Lets one line per key through in each window and counts what it holds back. Keys beyond the cap share one window,
/// named `None`, so that names a client makes up cannot fill the log or the memory.
pub struct Throttle<K> {
    every: Duration,
    max_keys: usize,
    windows: Mutex<HashMap<Option<K>, Window>>,
}

struct Window {
    /// When the last line of the key was let through.
    since: Instant,
    held: u64,
}

impl<K: Clone + Eq + Hash> Throttle<K> {
    pub fn new(every: Duration, max_keys: usize) -> Self {
        Self {
            every,
            max_keys,
            windows: Mutex::default(),
        }
    }

    /// One more occurrence of `key`. `Some`: write a line now, for this key or (`None`) for the keys beyond the cap,
    /// standing for that many occurrences.
    pub fn hit(&self, key: K) -> Option<(Option<K>, u64)> {
        let now = Instant::now();
        let mut windows = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        let mut key = Some(key);
        if !windows.contains_key(&key) && windows.len() >= self.max_keys {
            key = None;
        }
        match windows.get_mut(&key) {
            Some(window) if now < window.since + self.every => {
                window.held += 1;
                None
            }
            Some(window) => {
                window.since = now;
                Some((key, std::mem::take(&mut window.held) + 1))
            }
            None => {
                windows.insert(
                    key.clone(),
                    Window {
                        since: now,
                        held: 0,
                    },
                );
                Some((key, 1))
            }
        }
    }

    /// The counts held back in windows that have ended (in all of them if `all`), each to be written now. Forgets the
    /// keys that had a quiet window.
    pub fn drain(&self, all: bool) -> Vec<(Option<K>, u64)> {
        let now = Instant::now();
        let mut due = Vec::new();
        let mut windows = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        windows.retain(|key, window| {
            let ended = now >= window.since + self.every;
            if window.held > 0 && (ended || all) {
                due.push((key.clone(), std::mem::take(&mut window.held)));
                window.since = now;
                return true;
            }
            !ended
        });
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use test_support::parse_log_line;

    #[derive(Clone, Default)]
    struct Out(Arc<Mutex<Vec<u8>>>);

    impl Write for Out {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Out {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    const PATIENCE: Duration = Duration::from_secs(10);

    #[test]
    fn line_is_one_json_object() {
        let out = Out::default();
        let logger = Logger::new(Level::Info, Box::new(out.clone()));
        // Controls, the line and paragraph separators and the bidirectional overrides and isolates.
        let hostile =
            "a\"b\\c\nd\u{1}e\u{1b}f\u{7f}é\u{2028}\u{2029}\u{202a}\u{202e}\u{2066}\u{2069}";
        logger.event(
            Level::Warn,
            "login_failed",
            &[
                ("user", Value::Str(hostile)),
                ("count", Value::U64(u64::MAX)),
                ("delta", Value::I64(-3)),
                ("forced", Value::Bool(true)),
                ("peer", Value::Addr("[::1]:5".parse().unwrap())),
            ],
        );
        assert!(logger.flush(PATIENCE));
        let text = out.text();
        assert!(text.ends_with('\n'));
        assert_eq!(text.matches('\n').count(), 1, "{text:?}");
        assert!(!text.trim_end().chars().any(char::is_control), "{text:?}");
        for c in [
            '\u{2028}', '\u{2029}', '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}',
        ] {
            assert!(!text.contains(c), "{c:?} in {text:?}");
            assert!(
                text.contains(&format!("\\u{:04x}", u32::from(c))),
                "{text:?}"
            );
        }
        let members = parse_log_line(text.trim_end()).expect("a JSON object");
        let keys: Vec<&str> = members.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            keys,
            [
                "ts", "level", "event", "user", "count", "delta", "forced", "peer"
            ]
        );
        assert_eq!(members[1].1, "warn");
        assert_eq!(members[2].1, "login_failed");
        assert_eq!(members[3].1, hostile);
        assert_eq!(members[4].1, u64::MAX.to_string());
        assert_eq!(members[5].1, "-3");
        assert_eq!(members[6].1, "true");
        assert_eq!(members[7].1, "[::1]:5");
        // RFC 3339, UTC, milliseconds.
        let ts = &members[0].1;
        let shape: String = ts
            .chars()
            .map(|c| if c.is_ascii_digit() { '0' } else { c })
            .collect();
        assert_eq!(shape, "0000-00-00T00:00:00.000Z", "{ts}");
    }

    #[test]
    fn timestamps_are_civil_dates() {
        let at = |secs: u64, millis: u32| {
            let mut s = String::new();
            timestamp(&mut s, UNIX_EPOCH + Duration::new(secs, millis * 1_000_000));
            s
        };
        assert_eq!(at(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(at(951_782_399, 999), "2000-02-28T23:59:59.999Z");
        assert_eq!(at(951_782_400, 0), "2000-02-29T00:00:00.000Z");
        assert_eq!(at(1_798_761_599, 5), "2026-12-31T23:59:59.005Z");
        assert_eq!(at(4_107_542_400, 0), "2100-03-01T00:00:00.000Z");
    }

    #[test]
    fn debug_is_dropped_at_info() {
        let out = Out::default();
        let logger = Logger::new(Level::Info, Box::new(out.clone()));
        logger.event(Level::Debug, "client_connected", &[]);
        logger.event(Level::Info, "listening", &[]);
        logger.event(Level::Error, "startup_failed", &[]);
        assert!(logger.flush(PATIENCE));
        let text = out.text();
        assert!(!text.contains("client_connected"), "{text}");
        assert!(text.contains("listening") && text.contains("startup_failed"));
        assert_eq!(Level::parse("debug"), Some(Level::Debug));
        assert_eq!(Level::parse("error"), Some(Level::Error));
        assert_eq!(Level::parse("Info"), None);
    }

    /// A stdout that nobody reads costs lines, never time.
    #[test]
    fn a_blocked_output_drops_lines_instead_of_waiting() {
        struct Stuck(Arc<Mutex<()>>, Out);
        impl Write for Stuck {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let _open = self.0.lock().unwrap();
                self.1.write(buf)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let gate = Arc::new(Mutex::new(()));
        let out = Out::default();
        let closed = gate.lock().unwrap();
        let logger = Logger::new(Level::Info, Box::new(Stuck(gate.clone(), out.clone())));
        let start = std::time::Instant::now();
        for _ in 0..3 * MAX_QUEUED {
            logger.event(Level::Info, "listening", &[]);
        }
        assert!(start.elapsed() < PATIENCE);
        assert!(!logger.flush(Duration::from_millis(50)));
        drop(closed);
        assert!(logger.flush(PATIENCE));
        let text = out.text();
        let written = text.matches("\"event\":\"listening\"").count();
        assert!(written <= 2 * MAX_QUEUED, "{written}");
        let dropped: usize = text
            .lines()
            .filter_map(parse_log_line)
            .filter(|l| l[2].1 == "log_dropped")
            .map(|l| l[3].1.parse::<usize>().unwrap())
            .sum();
        assert_eq!(written + dropped, 3 * MAX_QUEUED);
        assert_eq!(logger.channel.lock().dropped_total, dropped as u64);
    }

    #[tokio::test(start_paused = true)]
    async fn a_throttle_counts_what_it_holds_back() {
        let t = Throttle::new(Duration::from_secs(10), 2);
        assert_eq!(t.hit("a"), Some((Some("a"), 1)));
        assert_eq!(t.hit("a"), None);
        assert_eq!(t.hit("a"), None);
        assert_eq!(t.hit("b"), Some((Some("b"), 1)));
        assert_eq!(t.drain(false), [], "no window has ended");
        // Past the cap, new keys share one.
        assert_eq!(t.hit("c"), Some((None, 1)));
        assert_eq!(t.hit("d"), None);
        tokio::time::advance(Duration::from_secs(10)).await;
        let mut due = t.drain(false);
        due.sort();
        assert_eq!(due, [(None, 1), (Some("a"), 2)]);
        // A key that stayed quiet for a window is forgotten and makes room.
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(t.drain(false), []);
        assert_eq!(t.hit("e"), Some((Some("e"), 1)));
        assert_eq!(t.hit("e"), None);
        assert_eq!(t.drain(true), [(Some("e"), 1)], "forced");
        // After a window, the next hit writes at once and carries what was held.
        assert_eq!(t.hit("e"), None);
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(t.hit("e"), Some((Some("e"), 2)));
    }

    /// Every name given to `log::event` in either crate is in [`EVENTS`], as a literal, and
    /// `docs/operations.md` lists them all.
    #[test]
    fn event_names_are_from_the_fixed_list() {
        fn sources(dir: &std::path::Path, out: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    sources(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(std::fs::read_to_string(path).unwrap());
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        sources(&root.join("src"), &mut files);
        sources(&root.join("../arco-proxy/src"), &mut files);
        let call = concat!("log::", "event(");
        let mut seen = 0;
        for file in &files {
            for after in file.split(call).skip(1) {
                let (level, rest) = after.split_once(',').expect("a level and a name");
                assert!(!level.contains('"'), "{level}");
                let name = rest
                    .trim_start()
                    .strip_prefix('"')
                    .and_then(|r| r.split_once('"'))
                    .unwrap_or_else(|| panic!("the name is not a literal: {}", &after[..80]))
                    .0;
                assert!(EVENTS.contains(&name), "{name} is not in EVENTS");
                seen += 1;
            }
        }
        assert!(seen >= 15, "only {seen} calls found");
        let page = std::fs::read_to_string(root.join("../../docs/operations.md")).unwrap();
        for name in EVENTS {
            assert!(
                page.contains(&format!("| `{name}` |")),
                "{name} is not in docs/operations.md"
            );
        }
    }
}
