//! What it costs to look into the text of a statement: no memory in proportion to it, and time in proportion to it. One
//! process holds the pools of many tenants, so what a client of one can make it spend concerns all.
//!
//! Each classifier reads [`long`] bytes (2 MiB, or `ARCO_COST_MIB`) of each text that is all tokens, all name or all literal, in a process of its own
//! (this test binary run again), which reports the growth of its peak address space (`VmPeak`, Linux only). The process
//! runs with glibc's allocator told to map every allocation of a page or more on its own and to keep no spare memory, so
//! the figure is exact to a page or two; [`the_meter_sees_a_few_pages`] checks that.

use std::hint::black_box;
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arco_proxy_core::fuzzing::{self, Transaction};
use arco_proxy_core::protocol::{Message, write_message};

/// Each classifier reads all texts nine times twice over, which takes a build without optimization a minute for 16 MiB. The
/// bound on memory does not depend on the length, so a shorter text serves as well.
fn long() -> usize {
    let mib = std::env::var("ARCO_COST_MIB").map_or(2, |v| v.parse().expect("ARCO_COST_MIB"));
    mib * 1024 * 1024
}
/// The most a classifier may allocate, whatever the text.
const MOST_MEMORY: usize = 16 * 1024;
/// For one text of 16 MiB, in a build without optimization on a busy machine.
const MOST_TIME: Duration = Duration::from_secs(20);

const TEXT: &str = "ARCO_COST_TEXT";
const CLASSIFIER: &str = "ARCO_COST_CLASSIFIER";
const NAME: &str = "\"ARCO_0123456789abcdef\"";

/// A text of [`long`] bytes: `open`, `fill` as often as it fits, `close`.
struct Text {
    name: &'static str,
    open: &'static str,
    fill: &'static str,
    close: &'static str,
}

const fn text(
    name: &'static str,
    open: &'static str,
    fill: &'static str,
    close: &'static str,
) -> Text {
    Text {
        name,
        open,
        fill,
        close,
    }
}

const TEXTS: [Text; 24] = [
    text("semicolons", "", ";", ""),
    text("ARCO_", "", "ARCO_", ""),
    text("ARCO_ apart", "", "ARCO_ ", ""),
    text("ampersands", "", "&", ""),
    text("U&'...'", "", "U&'\\0041' ", ""),
    text("U&\"...\"", "", "U&\"\\0041\" ", ""),
    text("one literal", "'", "a", "'"),
    text("one literal of quotes", "'", "''", "'"),
    text("one literal of backslashes", "E'", "\\\\", "'"),
    text("one literal without end", "'", "a", ""),
    text("one comment", "/*", "a", "*/"),
    text("one line comment", "--", "a", "\n"),
    text("many comments", "", "/**/", ""),
    text("nested comments", "/*", "/**/", "*/"),
    text("nested comments without end", "", "/*", ""),
    text("dollar quotes", "", "$$a$$ ", ""),
    text("one dollar quote", "$a$", "$b$", "$a$"),
    text("a long dollar tag", "$", "a", "$"),
    text("dollars", "", "$", ""),
    text("tokens of one character", "", "a,", ""),
    text("one identifier", "", "A", ""),
    text("one quoted identifier", "\"", "\"\"", "\""),
    text("one U& identifier", "U&\"", "\\0041", "\""),
    text("spaces", "", " ", ""),
];

/// What the text follows. Each classifier reads on after some of them.
const HEADS: [&str; 9] = [
    "",
    "set x = ",
    "set x = 1",
    "set ",
    "set local ",
    "reset ",
    "deallocate ",
    "deallocate x",
    "commit ",
];

impl Text {
    /// Puts the text after `head` into `into`. `suspect`: with a name of the proxy at its end.
    fn write(&self, head: &str, suspect: bool, into: &mut Vec<u8>) {
        into.clear();
        let tail = if suspect { NAME } else { "" };
        let rest = [self.open, self.close, head, tail].concat().len() + 1;
        into.extend_from_slice(head.as_bytes());
        into.extend_from_slice(self.open.as_bytes());
        // In place, by doubling: a second buffer would raise the peak that is measured.
        let from = into.len();
        let end = from + (long() - rest) / self.fill.len() * self.fill.len();
        into.extend_from_slice(self.fill.as_bytes());
        while into.len() < end {
            let more = (end - into.len()).min(into.len() - from);
            into.extend_from_within(from..from + more);
        }
        into.extend_from_slice(self.close.as_bytes());
        into.push(b' ');
        into.extend_from_slice(tail.as_bytes());
    }
}

/// The most address space this process ever had, in bytes.
fn peak() -> Option<usize> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("VmPeak:"))?;
    Some(line.trim().strip_suffix(" kB")?.parse::<usize>().ok()? * 1024)
}

/// How much the peak grows while `run` runs.
fn growth(run: impl FnOnce()) -> usize {
    // Once for nothing: the reading itself allocates.
    peak();
    let before = peak().expect("VmPeak");
    run();
    peak().expect("VmPeak") - before
}

/// Runs the ignored test `name` of this file in a process of its own and returns what it prints after `result:`.
fn alone(name: &str, env: &[(&str, &str)]) -> Vec<usize> {
    let out = Command::new(std::env::current_exe().expect("this program"))
        .args([
            name,
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .envs(env.iter().copied())
        .env("MALLOC_ARENA_MAX", "1")
        .env("MALLOC_MMAP_THRESHOLD_", "4096")
        .env("MALLOC_TOP_PAD_", "0")
        .env("MALLOC_TRIM_THRESHOLD_", "0")
        .output()
        .expect("runs");
    let text = String::from_utf8_lossy(&out.stdout);
    let result = text.lines().find_map(|l| l.split_once("result:"));
    let Some((_, result)) = result.filter(|_| out.status.success()) else {
        panic!(
            "{name} {env:?}: {}\n{text}{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let numbers = result.split_whitespace().map(|n| n.parse().unwrap());
    numbers.collect()
}

#[test]
#[ignore = "run by the_meter_sees_a_few_pages"]
fn meter() {
    let nothing = growth(|| ());
    let block = growth(|| drop(black_box(vec![1u8; 3 * 4096])));
    // More than the block before it, or the peak would not move.
    let small = growth(|| {
        drop(black_box(
            (0..4096).map(|i| Box::new([i; 2])).collect::<Vec<_>>(),
        ))
    });
    println!("\nresult: {nothing} {block} {small}");
}

#[test]
fn the_meter_sees_a_few_pages() {
    if peak().is_none() {
        return println!("skipped: no /proc/self/status");
    }
    let [nothing, block, small] = alone("meter", &[])[..] else {
        panic!("three numbers");
    };
    println!("nothing: {nothing}, 12 KiB: {block}, 4096 small ones: {small}");
    assert_eq!(nothing, 0);
    assert!((3 * 4096..=6 * 4096).contains(&block), "{block}");
    assert!(small >= 64 * 1024, "{small}");
}

#[test]
#[ignore = "run by no_classifier_allocates_with_the_length_of_the_text"]
fn one_text() {
    let var = |name| std::env::var(name).expect(name);
    let (text, classifier) = (var(TEXT), var(CLASSIFIER));
    let text = TEXTS.iter().find(|t| t.name == text).expect("a text");
    let (_, run) = *fuzzing::classifiers()
        .iter()
        .find(|(name, _)| *name == classifier)
        .expect("a classifier");
    let mut sql = Vec::with_capacity(long());
    let (mut slowest, mut most) = (Duration::ZERO, 0);
    for head in HEADS {
        for suspect in [false, true] {
            text.write(head, suspect, &mut sql);
            assert!(sql.len() <= long() && sql.len() > long() - 64);
            most += growth(|| {
                let start = Instant::now();
                run(&sql);
                slowest = slowest.max(start.elapsed());
            });
        }
    }
    println!("\nresult: {most} {}", slowest.as_micros());
}

#[test]
fn no_classifier_allocates_with_the_length_of_the_text() {
    if peak().is_none() {
        return println!("skipped: no /proc/self/status");
    }
    let runs: Vec<_> = fuzzing::classifiers()
        .into_iter()
        .flat_map(|(classifier, _)| TEXTS.iter().map(move |text| (classifier, text.name)))
        .collect();
    let (next, wrong) = (AtomicUsize::new(0), Mutex::new(Vec::new()));
    std::thread::scope(|scope| {
        for _ in 0..std::thread::available_parallelism().map_or(1, usize::from) {
            scope.spawn(|| {
                while let Some((classifier, text)) = runs.get(next.fetch_add(1, Ordering::Relaxed))
                {
                    let env = [(TEXT, *text), (CLASSIFIER, *classifier)];
                    let [memory, micros] = alone("one_text", &env)[..] else {
                        panic!("two numbers");
                    };
                    let took = Duration::from_micros(micros as u64);
                    let line = format!("{classifier}, {text}: {memory} bytes, {took:?}");
                    println!("{line}");
                    if memory > MOST_MEMORY || took > MOST_TIME {
                        wrong.lock().unwrap().push(line);
                    }
                }
            });
        }
    });
    let wrong = wrong.into_inner().unwrap();
    assert!(wrong.is_empty(), "too much:\n{}", wrong.join("\n"));
}

/// The longest value that is still tracked, more or less.
const VALUE: usize = 60_000;
/// The most a client's `SET`s may make its session keep for an open transaction, with what planning a batch of a few
/// messages takes.
const MOST_KEPT: usize = 1024 * 1024;

fn message(tag: u8, payload: Vec<u8>) -> Message {
    let payload = payload.into();
    Message { tag, payload }
}

/// `Parse` of the unnamed statement `sql` and `Bind` of `portal` from it.
fn parse_and_bind(sql: &str, portal: &str) -> [Message; 2] {
    [
        message(b'P', [b"\0", sql.as_bytes(), &[0; 3]].concat()),
        message(b'B', [portal.as_bytes(), &[0; 8]].concat()),
    ]
}

/// What a client can do in a transaction with `SET`s, and the most that may take.
const CASES: [(&str, usize); 7] = [
    // The planning of 10,002 messages takes nearly all of it.
    ("many Executes of one portal", 8 * MOST_KEPT),
    ("many portals", MOST_KEPT),
    ("many portals of one statement", MOST_KEPT),
    ("many portals with long names", MOST_KEPT),
    ("many changes held", MOST_KEPT),
    ("many SETs in one batch", MOST_KEPT),
    // The record before the transaction, and as many names as are collected.
    ("many names beside the record before", MOST_KEPT),
];

#[test]
#[ignore = "run by what_a_transaction_keeps_of_its_sets_is_bounded"]
fn one_transaction() {
    let case = std::env::var(TEXT).expect(TEXT);
    let value = "v".repeat(VALUE);
    let mut t = Transaction::new();
    let set = |i: usize| format!("set x.p{i} = '{value}'");
    let execute = || message(b'E', vec![0; 5]);
    // Made before anything is measured.
    let mut batch = Vec::with_capacity(10_002);
    match &*case {
        "many Executes of one portal" => {
            batch.extend(parse_and_bind(&set(0), ""));
            batch.extend((0..10_000).map(|_| execute()));
        }
        "many SETs in one batch" => {
            for i in 0..256 {
                batch.extend(parse_and_bind(&set(i), ""));
                batch.push(execute());
            }
        }
        _ => {}
    }
    let grown = growth(|| match &*case {
        "many portals" => {
            for i in 0..1024 {
                t.batch(parse_and_bind(&set(i), &format!("portal{i}")).into());
            }
        }
        "many portals of one statement" => {
            for i in 0..1024 {
                t.batch(parse_and_bind(&set(0), &format!("portal{i}")).into());
            }
        }
        "many portals with long names" => {
            for i in 0..1024 {
                t.batch(parse_and_bind("set x.y = 1", &format!("{i}{value}")).into());
            }
        }
        "many changes held" => (0..1024).for_each(|i| t.set(set(i).as_bytes())),
        "many names beside the record before" => {
            t.set(set(0).as_bytes());
            t.commit(b'I');
            t.set(b"set x.a = 1");
            t.commit(b'T');
            // With `x.a`, the last one that fits.
            (0..255).for_each(|i| t.set(format!("set x.n{i:0>247} = 1").as_bytes()));
        }
        _ => {
            let messages = batch.len();
            assert_eq!(t.batch(batch), messages);
        }
    });
    println!("\nresult: {grown} {}", usize::from(t.is_dirty()));
}

#[test]
fn what_a_transaction_keeps_of_its_sets_is_bounded() {
    if peak().is_none() {
        return println!("skipped: no /proc/self/status");
    }
    let results = CASES.map(|(name, most)| {
        let [bytes, reset] = alone("one_transaction", &[(TEXT, name)])[..] else {
            panic!("two numbers");
        };
        println!("{name}: {bytes} bytes");
        // Changes there is no room for are not dropped without a word.
        (bytes <= most, name != "many changes held" || reset == 1)
    });
    assert_eq!(results, [(true, true); 7]);
}

/// Batches of messages that take far more than their bytes.
const BATCHES: [&str; 24] = [
    "Executes",
    "statements",
    "SET statements",
    "long SET statements",
    "unnamed statements",
    "Closes",
    "Closes of statements",
    "Binds of no statement",
    "Binds of no statement, long names",
    "Parses of a name in use",
    "Parses of a name in use, long",
    "long SETs under a name in use, executed",
    "short unnamed SETs, executed",
    "unnamed statements that are refused",
    "statements the connection lacks",
    "statements of the same batch",
    "statements closed and parsed again",
    "short statements of the same batch",
    "rows of one statement",
    "rows of one statement, in 24,000 pairs",
    "statements cleared and used again",
    "statements cleared by an unnamed one",
    "statements prepared again under other paths",
    "short statements prepared again under unknown paths",
];

fn parse_named(name: &str, sql: &str) -> Message {
    message(
        b'P',
        [name.as_bytes(), b"\0", sql.as_bytes(), &[0; 3]].concat(),
    )
}

fn bind_named(name: &str) -> Message {
    message(b'B', [b"\0", name.as_bytes(), &[0; 7]].concat())
}

fn long_text(i: usize) -> String {
    format!("select {i}, '{}'", "x".repeat(8100))
}

/// The messages of one batch, of statements `big0` to `big299` that the client has already.
fn one_batch_of(kind: &str) -> Vec<Message> {
    const MANY: usize = 5000;
    let each = |f: &dyn Fn(usize) -> Message| (0..MANY).map(f).collect::<Vec<_>>();
    let execute = || message(b'E', vec![0; 5]);
    // Goes round one statement more than the connection keeps, right after they came.
    let round = |text: &dyn Fn(usize) -> String, close: bool| {
        let name = |i: usize| format!("{}{}", if close { "big" } else { "new" }, i % 201);
        let mut batch = Vec::new();
        for i in 0..201 {
            if close {
                let old = format!("S{}\0", name(i));
                batch.push(message(b'C', old.into_bytes()));
            }
            batch.push(parse_named(&name(i), &text(i + 1000)));
        }
        batch.extend((0..4 * MANY).map(|i| bind_named(&name(i))));
        batch
    };
    let rows = |rows: usize| {
        let mut batch = vec![parse_named("row", &long_text(1000))];
        for _ in 0..rows {
            batch.extend([bind_named("row"), execute()]);
        }
        batch
    };
    let sets = |many: usize, name: &str, value: &str| {
        let one = |i| {
            let sql = format!("set a.b = '{value}{i}'");
            [parse_named(name, &sql), bind_named(name), execute()]
        };
        (0..many).flat_map(one).collect::<Vec<_>>()
    };
    match kind {
        "Executes" => each(&|_| execute()),
        "statements" => each(&|i| parse_named(&format!("s{i}"), &i.to_string())),
        "SET statements" => each(&|i| parse_named(&format!("s{i}"), &format!("set a.b = {i}"))),
        "long SET statements" => {
            // Kept as `a, a, ..`: less than a page, or the meter would round it up.
            let many = "a,".repeat(1000);
            let set = |i| parse_named(&format!("s{i}"), &format!("set a.b = {many}{i}"));
            each(&set)
        }
        "unnamed statements" => each(&|i| parse_named("", &i.to_string())),
        "Closes" => each(&|i| message(b'C', format!("Ss{i}\0").into_bytes())),
        "Closes of statements" => each(&|i| message(b'C', format!("Sbig{i}\0").into_bytes())),
        "Binds of no statement, long names" => {
            each(&|_| message(b'B', [&b"\0"[..], &[0xFF; 1024], &[0; 7]].concat()))
        }
        "Parses of a name in use" => each(&|i| parse_named("s", &i.to_string())),
        "Parses of a name in use, long" => each(&|i| {
            let sql = i.to_string();
            message(
                b'P',
                [&[0xFF; 1024], &b"\0"[..], sql.as_bytes(), &[0; 3]].concat(),
            )
        }),
        "long SETs under a name in use, executed" => {
            // Text and value fill whole pages, or the meter would round them up.
            sets(500, "big0", &"v".repeat(14 * 4096 - 64))
        }
        "short unnamed SETs, executed" => sets(MANY, "", ""),
        "unnamed statements that are refused" => {
            each(&|_| parse_named("", &format!("prepare {NAME} as select 1")))
        }
        "Binds of no statement" => each(&|i| bind_named(&format!("none{i}"))),
        "statements the connection lacks" => each(&|i| bind_named(&format!("big{}", i % 300))),
        "statements of the same batch" => round(&long_text, false),
        "statements closed and parsed again" => round(&long_text, true),
        "short statements of the same batch" => round(&|i| format!("select {i}"), false),
        "rows of one statement" => rows(MANY),
        // Each time round, all of them are prepared again, under a path of its own: the client's entry of before is kept
        // beside the new one until the batch is answered.
        "statements prepared again under other paths" => {
            let set = |i| format!("set search_path = p{i}");
            let round = |i| {
                let head = [parse_named("", &set(i)), bind_named(""), execute()];
                let binds = (0..300).map(|i| bind_named(&format!("big{i}")));
                head.into_iter().chain(binds).collect::<Vec<_>>()
            };
            (0..60).flat_map(round).collect()
        }
        "short statements prepared again under unknown paths" => {
            let name = |i| format!("n{i}");
            let mut batch: Vec<_> = (0..250)
                .map(|i| parse_named(&name(i), &i.to_string()))
                .collect();
            for _ in 0..60 {
                batch.extend([parse_named("", "set role x"), bind_named(""), execute()]);
                batch.extend((0..250).map(|i| bind_named(&name(i))));
            }
            batch
        }
        "statements cleared and used again" => {
            let one = |i| {
                let clear = parse_named("d", "deallocate all");
                let new = parse_named("s", &format!("select {i}"));
                [new, clear, bind_named("d"), execute()]
            };
            (0..MANY).flat_map(one).collect()
        }
        "statements cleared by an unnamed one" => {
            let clear = [parse_named("", "deallocate all"), bind_named("")];
            let one = |i: usize| [parse_named("s", &i.to_string()), execute()];
            clear.into_iter().chain((0..MANY).flat_map(one)).collect()
        }
        _ => rows(24_000),
    }
}

/// A session with the statements `big0` to `big299`, of which its connection keeps 200.
fn fresh() -> Transaction {
    let mut t = Transaction::new();
    for i in 0..300 {
        t.batch(vec![parse_named(&format!("big{i}"), &long_text(i))]);
    }
    t
}

/// Each message comes in a segment of its own, as from a client that writes them one by one.
fn segments(batch: Vec<Message>) -> Vec<bytes::Bytes> {
    let mut segments = Vec::with_capacity(batch.len());
    for m in batch {
        let mut framed = bytes::BytesMut::with_capacity(5 + m.payload.len());
        write_message(&mut framed, m.tag, &m.payload);
        segments.push(framed.freeze());
    }
    segments
}

#[test]
#[ignore = "run by a_batch_takes_no_more_than_is_counted"]
fn one_batch() {
    let kind = std::env::var(TEXT).expect(TEXT);
    let mut t = fresh();
    let sent = segments(one_batch_of(&kind));
    let messages = sent.len();
    let grown = growth(|| {
        let batch = fuzzing::received(&sent);
        assert_eq!(batch.len(), messages);
        t.batch(batch);
    });
    // Afterwards, or its own copies would hide the growth.
    let counted = fresh().counted(one_batch_of(&kind));
    println!("\nresult: {grown} {counted} {messages}");
}

const WAITING: &str = "ARCO_COST_WAITING";

/// As many sessions as [`WAITING`] says, one after the other, send a batch that the server does not answer, as when its
/// first statement takes long.
#[test]
#[ignore = "run by a_batch_that_waits_takes_no_more_than_is_counted"]
fn batches_that_wait() {
    let var = |name| std::env::var(name).expect(name);
    let (kind, waiting) = (var(TEXT), var(WAITING).parse().expect(WAITING));
    let sent = segments(one_batch_of(&kind));
    let mut sessions: Vec<_> = (0..waiting).map(|_| fresh()).collect();
    let mut kept = Vec::with_capacity(waiting);
    let grown = growth(|| {
        for t in &mut sessions {
            kept.push(t.unanswered(fuzzing::received(&sent)));
        }
    });
    let counted = fresh().counted_unanswered(one_batch_of(&kind));
    println!("\nresult: {grown} {counted} {}", kept.len());
}

/// What is kept of a batch from when it is written until it is answered, which can take as long as a statement runs. The
/// allocator does not give back what is freed between what is kept, so one batch does not tell; but each further one takes
/// the room that the one before it left, and adds what stays.
#[test]
fn a_batch_that_waits_takes_no_more_than_is_counted() {
    if peak().is_none() {
        return println!("skipped: no /proc/self/status");
    }
    const MORE: usize = 8;
    let mut wrong = Vec::new();
    for kind in BATCHES {
        let run = |waiting: usize| {
            let env = [(TEXT, kind), (WAITING, &waiting.to_string())];
            let [grown, counted, _] = alone("batches_that_wait", &env)[..] else {
                panic!("three numbers");
            };
            (grown, counted)
        };
        let ((one, counted), (all, _)) = (run(1), run(1 + MORE));
        let each = all.saturating_sub(one) / MORE;
        println!("{kind}: {each} bytes stay, counted {counted}");
        // The allocator rounds, by less than a page and one per cent.
        if each == 0 || each > counted + counted / 100 + 4096 {
            wrong.push(kind);
        }
    }
    assert!(wrong.is_empty(), "not covered: {wrong:?}");
}

/// As many sessions as [`WAITING`] says, each with 2,000 statements of long names and short texts, send a batch that would
/// close them all, but fails at its first message.
#[test]
#[ignore = "run by a_statement_not_closed_after_all_keeps_one_name"]
fn closes_taken_back() {
    const MANY: usize = 2000;
    let waiting = std::env::var(WAITING)
        .expect(WAITING)
        .parse()
        .expect(WAITING);
    let name = |i: usize| format!("{i:01000}");
    let parses = segments(
        (0..MANY)
            .map(|i| parse_named(&name(i), "select 1"))
            .collect(),
    );
    let mut closes = vec![message(b'E', vec![0; 5])];
    closes.extend((0..MANY).map(|i| message(b'C', format!("S{}\0", name(i)).into_bytes())));
    let closes = segments(closes);
    let mut sessions = Vec::new();
    for _ in 0..waiting {
        let mut t = Transaction::new();
        t.batch(fuzzing::received(&parses));
        sessions.push(t);
    }
    let grown = growth(|| {
        for t in &mut sessions {
            let unanswered = t.unanswered(fuzzing::received(&closes));
            t.refuse(unanswered);
        }
    });
    println!("\nresult: {grown} {}", MANY * 1000);
}

/// A name is part of the message it came with. The one of a `Close` that did not happen does not stay, or a client could
/// hold twice what is counted for its statements, for as long as it likes.
#[test]
fn a_statement_not_closed_after_all_keeps_one_name() {
    if peak().is_none() {
        return println!("skipped: no /proc/self/status");
    }
    const MORE: usize = 8;
    let run = |waiting: usize| {
        let waiting = waiting.to_string();
        alone("closes_taken_back", &[(WAITING, &waiting)])[..]
            .try_into()
            .expect("two numbers")
    };
    let ([one, names], [all, _]): ([usize; 2], [usize; 2]) = (run(1), run(1 + MORE));
    let each = all.saturating_sub(one) / MORE;
    println!("{each} bytes stay of {names} of names");
    assert!(each < names / 20, "{each} bytes stay");
}

/// The proxy's records of a small message, and of a statement it keeps, count toward `memory_limit` by an estimate. It
/// is no smaller than what they take, from the segments they come in to the plan of what is sent.
#[test]
fn a_batch_takes_no_more_than_is_counted() {
    if peak().is_none() {
        return println!("skipped: no /proc/self/status");
    }
    let mut wrong = Vec::new();
    for kind in BATCHES {
        let [grown, counted, messages] = alone("one_batch", &[(TEXT, kind)])[..] else {
            panic!("three numbers");
        };
        let each = counted / messages;
        println!("{messages} messages, {kind}: {grown} bytes, counted {counted} ({each} each)");
        if grown == 0 || grown > counted {
            wrong.push(kind);
        }
    }
    assert!(wrong.is_empty(), "not covered: {wrong:?}");
}

/// What a batch costs in time does not depend on what its messages refer to: planning it does not yield, and the thread
/// serves the clients of other pools as well.
#[test]
fn a_batch_reads_what_is_stored_once() {
    const TIMES: usize = 1000;
    let time = |t: &mut Transaction, batch: Vec<Message>| {
        let start = Instant::now();
        t.batch(batch);
        start.elapsed()
    };
    let binds = |sql: &str| {
        let mut t = Transaction::new();
        t.batch(vec![parse_named("s", sql)]);
        time(&mut t, (0..TIMES).map(|_| bind_named("s")).collect())
    };
    let comment = "x".repeat(1024 * 1024);
    let short = binds("select 1");
    for start in ["select 1", "set a.b = 1", "begin"] {
        let took = binds(&format!("/*{comment}*/{start}"));
        println!("{TIMES} Binds of {start}: {took:?}, of a short one {short:?}");
        assert!(took < 5 * short + Duration::from_millis(50), "{took:?}");
    }
    // More than a connection keeps, so that each has to be prepared again.
    let again = |comment: &str| {
        let mut t = Transaction::new();
        let name = |i: usize| format!("s{}", i % 250);
        t.batch(
            (0..250)
                .map(|i| parse_named(&name(i), &format!("/*{comment}*/select {i}")))
                .collect(),
        );
        time(&mut t, (0..TIMES).map(|i| bind_named(&name(i))).collect())
    };
    let (short, took) = (again(""), again(&comment[..200_000]));
    println!("{TIMES} Binds that prepare again: {took:?}, of a short one {short:?}");
    assert!(took < 5 * short + Duration::from_millis(50), "{took:?}");
    let parses = |mut t: Transaction| {
        let parse = |i| parse_named(&format!("s{i}"), "select 1");
        time(&mut t, (0..TIMES).map(parse).collect())
    };
    let short = parses(Transaction::new());
    let took = parses(Transaction::with_search_path(60_000));
    println!("{TIMES} Parses with a long search_path: {took:?}, without {short:?}");
    assert!(took < 5 * short + Duration::from_millis(50), "{took:?}");
}

/// Not a check: what the classifiers add to an ordinary simple query.
#[test]
#[ignore = "a measurement: run it with --release --nocapture"]
fn an_ordinary_query() {
    let select = "select \"u\".\"id\", \"u\".\"name\", \"u\".\"email\", \"r\".\"name\" as \"role\" from \"users\" as \"u\" \
                  inner join \"roles\" as \"r\" on \"r\".\"id\" = \"u\".\"role_id\" where \"u\".\"email\" = 'a@example.com' \
                  and \"u\".\"id\" > 42 limit 1";
    let row =
        "(1042, 'A name of a person', 'person@example.com', '2026-01-15 10:00:00', null, 3.14)";
    let insert = format!(
        "insert into \"users\" (\"id\", \"name\", \"email\", \"created_at\", \"deleted_at\", \"score\") values {}",
        [row; 23].join(", ")
    );
    for sql in [select, &insert] {
        for (name, run) in fuzzing::classifiers() {
            const TIMES: u32 = 20_000;
            // The best of many rounds: the least disturbed.
            let best = (0..50).map(|_| {
                let start = Instant::now();
                (0..TIMES).for_each(|_| run(black_box(sql.as_bytes())));
                start.elapsed()
            });
            let best = best.min().unwrap().as_nanos() as f64 / f64::from(TIMES);
            println!("{} bytes, {name}: {best:.1} ns", sql.len());
        }
    }
}
