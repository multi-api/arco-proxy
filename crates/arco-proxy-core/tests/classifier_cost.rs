//! What it costs to look into the text of a statement: no memory in proportion to it, and time in proportion to it. One
//! process holds the pools of many tenants, so what a client of one can make it spend concerns all.
//!
//! Each classifier reads [`LONG`] bytes of each text that is all tokens, all name or all literal, in a process of its own
//! (this test binary run again), which reports the growth of its peak address space (`VmPeak`, Linux only). The process
//! runs with glibc's allocator told to map every allocation of a page or more on its own and to keep no spare memory, so
//! the figure is exact to a page or two; [`the_meter_sees_a_few_pages`] checks that.

use std::hint::black_box;
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arco_proxy_core::fuzzing;

const LONG: usize = 16 * 1024 * 1024;
/// The most a classifier may allocate, whatever the text.
const MOST_MEMORY: usize = 16 * 1024;
/// For one text of [`LONG`] bytes, in a build without optimization on a busy machine.
const MOST_TIME: Duration = Duration::from_secs(20);

const TEXT: &str = "ARCO_COST_TEXT";
const CLASSIFIER: &str = "ARCO_COST_CLASSIFIER";
const NAME: &str = "\"ARCO_0123456789abcdef\"";

/// A text of [`LONG`] bytes: `open`, `fill` as often as it fits, `close`.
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
        let end = from + (LONG - rest) / self.fill.len() * self.fill.len();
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
    let mut sql = Vec::with_capacity(LONG);
    let (mut slowest, mut most) = (Duration::ZERO, 0);
    for head in HEADS {
        for suspect in [false, true] {
            text.write(head, suspect, &mut sql);
            assert!(sql.len() <= LONG && sql.len() > LONG - 64);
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
