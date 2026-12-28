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
use arco_proxy_core::protocol::Message;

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
const CASES: [(&str, usize); 6] = [
    // The planning of 10,002 messages takes nearly all of it.
    ("many Executes of one portal", 8 * MOST_KEPT),
    ("many portals", MOST_KEPT),
    ("many portals of one statement", MOST_KEPT),
    ("many portals with long names", MOST_KEPT),
    ("many changes held", MOST_KEPT),
    ("many SETs in one batch", MOST_KEPT),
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
    assert_eq!(results, [(true, true); 6]);
}

/// Batches of messages that take far more than their bytes.
const BATCHES: [&str; 5] = [
    "Executes",
    "statements",
    "unnamed statements",
    "Closes",
    "statements the connection lacks",
];

fn many_messages(kind: &str, i: usize) -> Message {
    let parse = |name: String| message(b'P', [name.as_bytes(), &[0; 3]].concat());
    match kind {
        "Executes" => message(b'E', vec![0; 5]),
        "statements" => parse(format!("s{i}\0{i}")),
        "unnamed statements" => parse(format!("\0{i}")),
        "Closes" => message(b'C', format!("Ss{i}\0").into_bytes()),
        _ => {
            let name = format!("\0big{}", i % 300);
            message(b'B', [name.as_bytes(), &[0; 7]].concat())
        }
    }
}

#[test]
#[ignore = "run by a_batch_takes_no_more_than_is_counted"]
fn one_batch() {
    let kind = std::env::var(TEXT).expect(TEXT);
    let mut t = Transaction::new();
    for i in 0..300 {
        let text = format!("select {i}, '{}'", "x".repeat(8000));
        t.batch(vec![message(
            b'P',
            [format!("big{i}\0{text}").as_bytes(), &[0; 3]].concat(),
        )]);
    }
    let messages = || (0..5000).map(|i| many_messages(&kind, i));
    let mut batch = Vec::with_capacity(5000);
    batch.extend(messages());
    let grown = growth(|| {
        t.batch(batch);
    });
    // Afterwards, or its own copies would hide the growth.
    let counted = t.counted(messages().collect());
    let held = counted / 5000;
    println!("\nresult: {grown} {counted} {held}");
}

/// The proxy's records of a small message, and of a statement it keeps, count toward `memory_limit` by an estimate. It
/// is no smaller than what they take.
#[test]
fn a_batch_takes_no_more_than_is_counted() {
    if peak().is_none() {
        return println!("skipped: no /proc/self/status");
    }
    for kind in BATCHES {
        let [grown, counted, each] = alone("one_batch", &[(TEXT, kind)])[..] else {
            panic!("three numbers");
        };
        println!("5000 {kind}: {grown} bytes, counted {counted} ({each} each)");
        assert!(grown > 0 && grown <= counted, "{kind}: {grown}, {counted}");
    }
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
