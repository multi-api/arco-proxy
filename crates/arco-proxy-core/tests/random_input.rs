//! Random and damaged bytes into every parser of untrusted input: none may panic, hang or take memory it was not sent.
//!
//! [`CASES`] inputs for each parser. One in eight is random bytes; the others are valid messages with a few changes: bits
//! flipped, bytes replaced, cut off, removed, repeated, another message or a piece of one put in, and length fields made
//! wrong. Each input follows from the seed, the parser and its number alone, so a failure, which names all three, comes
//! back with the command it prints.
//!
//! # Time
//!
//! Each input has one second ([`LIMIT`]), with one exception by design. A server may ask for up to 10,000,000 SCRAM
//! iterations, the count its role's password was stored with, and the answer takes that much arithmetic: 3.7 s measured in
//! an optimized build, far more in the one these tests use. The proxy does it away from the threads that serve sessions.
//! So requests for 4,097 to 10,000,000 are left out here (`entry::scram_client`); an ignored test measures the largest.
//!
//! # Memory
//!
//! No message may take more than the 64 MiB a message may have. Two things are measured:
//! - for the reader of messages, the capacity of its buffer after each message, against the bytes that had arrived
//!   (`entry::messages`): a length field alone reserves nothing beyond one read of 64 KiB;
//! - for all parsers, the peak of the memory of the process (`VmHWM`, Linux only), which may not grow by 64 MiB during the
//!   whole run, the long inputs (of one parser at a time) included. It counts memory that was written to, not memory that was only reserved. None of the other parsers
//!   reserves by a number in its input: each builds its result from pieces of the input.

mod entry;

use std::collections::HashMap;
use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use arco_proxy_core::protocol::MAX_MESSAGE_LEN;
use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};

/// Inputs for each parser.
const CASES: u64 = 200_000;
const SEED: u64 = 20_261_222;
/// Longest time for one input.
const LIMIT: Duration = Duration::from_secs(1);
/// Without a sign of life for this long, a parser hangs.
const HANG: Duration = Duration::from_secs(30);

struct Parser {
    name: &'static str,
    run: fn(&[u8]),
    /// Valid inputs to begin with.
    valid: fn() -> Vec<Vec<u8>>,
    /// Pieces that mean something to it.
    pieces: &'static [&'static [u8]],
}

const PARSERS: [Parser; 8] = [
    Parser {
        name: "client messages",
        run: entry::client_messages,
        valid: client_messages,
        pieces: &[
            b"\0",
            b"\0\0",
            b"\0\0\0\x04",
            b"\xff\xff\xff\xff",
            b"P\0\0\0",
            b"S\0\0\0\x04",
        ],
    },
    Parser {
        name: "server messages",
        run: entry::server_messages,
        valid: server_messages,
        pieces: &[
            b"\0",
            b"\0\0\0\x04",
            b"\xff\xff\xff\xff",
            b"C",
            b"M",
            b"SCRAM-SHA-256\0",
        ],
    },
    Parser {
        name: "startup",
        run: entry::startup,
        valid: startup_packets,
        pieces: &[
            b"\0",
            b"options\0",
            b"-c ",
            b"--",
            b"=",
            b"\\",
            b"\"",
            b"search_path\0",
            b",",
        ],
    },
    Parser {
        name: "scram server",
        run: entry::scram_server,
        valid: scram_of_clients,
        pieces: &[
            b",", b"=", b"@", b"\0", b"n,,", b"y,,", b"p=", b"r=", b"m=", b",p=",
        ],
    },
    Parser {
        name: "scram client",
        run: entry::scram_client,
        valid: scram_of_servers,
        pieces: &[
            b",",
            b"=",
            b"@",
            b"\0",
            b"r=@",
            b"i=0",
            b"i=1",
            b"i=4294967296",
            b"s=",
            b"v=",
        ],
    },
    Parser {
        name: "statement",
        run: entry::statement,
        valid: statements,
        pieces: &[
            b"'",
            b"''",
            b"\"",
            b"\\",
            b"E'",
            b"U&\"",
            b"U&'",
            b"$$",
            b"$a$",
            b"/*",
            b"*/",
            b"--",
            b"\n",
            b";",
            b"=",
            b" to ",
            b",",
            b"set ",
            b"reset ",
            b"local ",
            b"deallocate ",
            b"prepare ",
            b"UESCAPE '!'",
            b"\\0041",
            b"\xc3",
        ],
    },
    Parser {
        name: "console",
        run: entry::console,
        valid: console_commands,
        pieces: &[
            b"\"",
            b"\"\"",
            b";",
            b" ",
            b"show ",
            b"pools",
            b"pause ",
            b"\xc3\xa9",
            b"\0",
        ],
    },
    Parser {
        name: "http",
        run: entry::http,
        valid: http_requests,
        pieces: &[
            b"\r\n",
            b"\r\n\r\n",
            b"\n",
            b":",
            b" ",
            b"?",
            b"Host: ",
            b"Origin: ",
            b"Authorization: Basic ",
            b"[::1]",
            b"]",
            b"[",
            b":65536",
            b"=",
        ],
    },
];

fn frame(tag: u8, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len() + 4).unwrap();
    [&[tag], &len.to_be_bytes()[..], payload].concat()
}

fn client_messages() -> Vec<Vec<u8>> {
    vec![
        frame(b'Q', b"set search_path = a, \"B\"; select 1\0"),
        frame(b'P', b"name\0select $1\0\0\x01\0\0\0\x17"),
        frame(b'P', b"\0deallocate all\0\0\0"),
        frame(
            b'B',
            b"portal\0name\0\0\x01\0\0\0\x02\0\0\0\x017\xff\xff\xff\xff\0\x01\0\x01",
        ),
        frame(b'D', b"Sname\0"),
        frame(b'D', b"Pportal\0"),
        frame(b'C', b"Sname\0"),
        frame(b'E', b"portal\0\0\0\0\0"),
        frame(b'S', b""),
        frame(b'H', b""),
        frame(b'X', b""),
        frame(b'F', b"\0\0\x05\x3b\0\0\0\0\0\0"),
        frame(b'd', b"1\tone\n"),
        frame(b'c', b""),
        frame(b'f', b"no\0"),
        frame(b'p', b"SCRAM-SHA-256\0\0\0\0\x08n,,n=,r=x"),
    ]
}

fn server_messages() -> Vec<Vec<u8>> {
    vec![
        frame(b'R', b"\0\0\0\x0aSCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0"),
        frame(b'R', b"\0\0\0\x05salt"),
        frame(b'R', b"\0\0\0\0"),
        frame(b'S', b"TimeZone\0UTC\0"),
        frame(b'K', b"\0\0\0\x01\0\0\0\x02"),
        frame(b'E', b"SERROR\0VERROR\0C42601\0Msyntax error\0P1\0\0"),
        frame(b'N', b"SNOTICE\0C00000\0Mhello\0\0"),
        frame(b'v', b"\0\0\0\0\0\0\0\x01_pq_.x\0"),
        frame(
            b'T',
            b"\0\x01n\0\0\0\0\0\0\0\0\0\0\x17\0\x04\xff\xff\xff\xff\0\0",
        ),
        frame(b'D', b"\0\x01\0\0\0\x011"),
        frame(b'C', b"SELECT 1\0"),
        frame(b'Z', b"I"),
    ]
}

fn startup_packets() -> Vec<Vec<u8>> {
    let packet = |code: u32, rest: &[u8]| {
        let len = u32::try_from(rest.len() + 8).unwrap();
        [&len.to_be_bytes()[..], &code.to_be_bytes(), rest].concat()
    };
    let options =
        b"user\0u\0database\0d\0options\0-c statement_timeout=5 --search-path=\"A\",b\\ c\0\0";
    let settings = b"user\0u\0search_path\0\"$user\", public\0DateStyle\0ISO\0_pq_.x\x001\0replication\0database\0\0";
    vec![
        packet(196_608, options),
        packet(196_610, settings),
        packet(80_877_103, b""),
        packet(80_877_104, b""),
        packet(80_877_102, b"\0\0\0\x01\x01\x02\x03\x04"),
        packet(80_877_102, &[7; 36]),
    ]
}

fn scram_of_clients() -> Vec<Vec<u8>> {
    [
        "n,,n=,r=abc\0c=biws,r=@,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
        "y,,n=*,r=abc\0c=eSws,r=@,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
        "p=tls-server-end-point,,n=,r=abc\0c=cA==,r=@,p=AAAA",
    ]
    .map(|s| s.as_bytes().to_vec())
    .to_vec()
}

fn scram_of_servers() -> Vec<Vec<u8>> {
    [
        "r=@more,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=1\0v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
        "r=@more,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=2,x=y\0e=invalid-proof",
    ]
    .map(|s| s.as_bytes().to_vec())
    .to_vec()
}

fn statements() -> Vec<Vec<u8>> {
    [
        "set search_path = \"$user\", public, 'c'",
        "SET SESSION TimeZone TO 'Europe/Rome';",
        "set time zone interval '+01:00' hour to minute",
        "/* a /* b */ */ set names 'utf8' -- end",
        "set session characteristics as transaction isolation level serializable",
        "set local a.b = 1.5e-3, off",
        "set session authorization default",
        "set x = E'a\\'b' 'c'",
        "reset all; select $a$ $$ $a$",
        "reset \"Some\".thing",
        "deallocate prepare \"ARCO_0123456789abcdef\"",
        "deallocate all",
        "prepare U&\"\\0041RCO!005f0123456789abcdef\" uescape '!' as select 1",
        "begin; commit and chain",
        "rollback to savepoint s",
        "end work",
    ]
    .map(|s| s.as_bytes().to_vec())
    .to_vec()
}

fn console_commands() -> Vec<Vec<u8>> {
    [
        "SHOW POOLS;",
        "show clients",
        "show servers",
        "show stats",
        "show config",
        "show version",
        "show help",
        "pause",
        "PAUSE \"My \"\"db\"\"\";",
        "resume db_1",
        "reload",
    ]
    .map(|s| s.as_bytes().to_vec())
    .to_vec()
}

fn http_requests() -> Vec<Vec<u8>> {
    [
        "GET /status?x=1 HTTP/1.1\r\nHost: 127.0.0.1:9187\r\nOrigin: http://localhost:80\r\n\
         Authorization: Basic YXJjbzpwdw==\r\n\r\n",
        "HEAD / HTTP/1.0\r\nHost: [::1]:80\r\nAccept: */*\r\n\r\n",
        "Basic YXJjbzpwdw==",
        "localhost:9187",
        "[fe80::1]:1",
    ]
    .map(|s| s.as_bytes().to_vec())
    .to_vec()
}

/// The input `case` of the parser number `parser`.
fn input(seed: u64, parser: usize, case: u64, valid: &[Vec<u8>], pieces: &[&[u8]]) -> Vec<u8> {
    let key = seed ^ ((parser as u64 + 1) << 56) ^ case.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut r = StdRng::seed_from_u64(key);
    if r.random_ratio(1, 8) {
        let mut bytes = vec![0; r.random_range(0..200)];
        r.fill_bytes(&mut bytes);
        return bytes;
    }
    let one = |r: &mut StdRng| valid[r.random_range(0..valid.len())].clone();
    let mut bytes = one(&mut r);
    while bytes.len() < 4096 && r.random_ratio(1, 3) {
        bytes.extend(one(&mut r));
    }
    for _ in 0..r.random_range(0..6) {
        change(&mut r, &mut bytes, pieces, &one);
    }
    bytes
}

fn change(
    r: &mut StdRng,
    bytes: &mut Vec<u8>,
    pieces: &[&[u8]],
    valid: &dyn Fn(&mut StdRng) -> Vec<u8>,
) {
    let len = bytes.len();
    let at = r.random_range(0..=len);
    let to = r.random_range(at..=len.min(at + 40));
    match r.random_range(0..9) {
        0 if at < len => bytes[at] ^= 1 << r.random_range(0..8),
        1 if at < len => bytes[at] = r.random(),
        2 => bytes.truncate(at),
        3 => drop(bytes.drain(at..to)),
        4 => {
            let again = bytes[at..to].repeat(r.random_range(1..4));
            bytes.splice(at..at, again);
        }
        5 => {
            let piece = pieces[r.random_range(0..pieces.len())];
            bytes.splice(at..at, piece.iter().copied());
        }
        6 => {
            let mut other = valid(r);
            let from = r.random_range(0..=other.len());
            bytes.splice(at..to, other.drain(from..));
        }
        // A length field: that of a message, that of a startup packet, or four bytes anywhere.
        _ => {
            let at = [1, 0, at][r.random_range(0..3)];
            let wrong = [
                0,
                3,
                4,
                5,
                8,
                10_000,
                10_001,
                0x0400_0000,
                0x0400_0001,
                0x7FFF_FFFF,
                u32::MAX,
                len as u32,
            ];
            if let Some(field) = bytes.get_mut(at..at + 4) {
                field.copy_from_slice(&wrong[r.random_range(0..wrong.len())].to_be_bytes());
            }
        }
    }
}

/// The most memory this process ever had, in bytes.
fn peak_memory() -> Option<usize> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:"))?;
    Some(line.trim().strip_suffix(" kB")?.parse::<usize>().ok()? * 1024)
}

fn number(name: &str) -> Option<u64> {
    let v = std::env::var(name).ok()?;
    Some(
        v.parse()
            .unwrap_or_else(|_| panic!("{name} is no number: {v}")),
    )
}

/// Runs one input. `Err`: what is wrong.
fn check(run: fn(&[u8]), bytes: &[u8]) -> Result<Duration, String> {
    let timed = || {
        let start = Instant::now();
        let ended = catch_unwind(AssertUnwindSafe(|| run(bytes)));
        ended
            .map(|()| start.elapsed())
            .map_err(|_| "it panics (see above)".to_string())
    };
    let took = timed()?;
    if took < LIMIT {
        return Ok(took);
    }
    // The machine may have been busy with something else.
    let again = timed()?;
    if again < LIMIT {
        Ok(again)
    } else {
        Err(format!("it takes {again:?}"))
    }
}

/// One test, because the peak of the memory is that of the whole process.
#[test]
fn no_input_breaks_a_parser() {
    let seed = number("ARCO_RANDOM_SEED").unwrap_or(SEED);
    let only = std::env::var("ARCO_RANDOM_CASE").ok().map(|v| {
        let (name, case) = v
            .rsplit_once(':')
            .expect("ARCO_RANDOM_CASE is <parser>:<number>");
        (name.to_string(), case.parse::<u64>().expect("a number"))
    });
    println!("random input: seed {seed} (ARCO_RANDOM_SEED={seed} repeats it)");
    let before = peak_memory();
    match only {
        Some((name, case)) => {
            let parser = PARSERS
                .iter()
                .position(|p| p.name == name)
                .expect("no such parser");
            watched(&[parser], move |i, at| {
                random_inputs(seed, i, case..case + 1, at)
            });
        }
        None => {
            let all: Vec<_> = (0..PARSERS.len()).collect();
            watched(&all, move |i, at| random_inputs(seed, i, 0..CASES, at));
            // One after another, so that the peak is that of one parser.
            for i in all {
                watched(&[i], long_inputs);
                let peak = peak_memory().unwrap_or(0) / 1024;
                println!(
                    "{}: long inputs, peak memory so far {peak} KiB",
                    PARSERS[i].name
                );
            }
        }
    }
    if let (Some(before), Some(after)) = (before, peak_memory()) {
        println!("peak memory: {before} bytes before, {after} after");
        assert!(
            after - before < MAX_MESSAGE_LEN,
            "memory grew by {} bytes",
            after - before
        );
    }
}

/// Runs `work` for each parser, all at once, and fails if one of them stands still. `work` tells where it is.
fn watched(parsers: &[usize], work: impl Fn(usize, &dyn Fn(String)) + Copy + Send + 'static) {
    let (tell, told) = channel();
    let workers: Vec<_> = parsers
        .iter()
        .map(|&i| {
            let tell = tell.clone();
            std::thread::spawn(move || {
                work(i, &|at| drop(tell.send((i, Some(at)))));
                let _ = tell.send((i, None));
            })
        })
        .collect();
    drop(tell);
    // Which are at work, where, and since when.
    let mut at_work = HashMap::new();
    loop {
        match told.recv_timeout(Duration::from_secs(1)) {
            Ok((i, Some(at))) => drop(at_work.insert(i, (at, Instant::now()))),
            Ok((i, None)) => drop(at_work.remove(&i)),
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if let Some((i, (at, _))) = at_work
            .iter()
            .find(|(_, (_, since))| since.elapsed() > HANG)
            && workers.iter().any(|w| !w.is_finished())
        {
            panic!("{}: no end in sight, {at}", PARSERS[*i].name);
        }
    }
    for w in workers {
        w.join().expect("a parser failed (see above)");
    }
}

fn random_inputs(seed: u64, parser: usize, cases: Range<u64>, at: &dyn Fn(String)) {
    let p = &PARSERS[parser];
    let valid = (p.valid)();
    let (start, mut slowest) = (Instant::now(), Duration::ZERO);
    for case in cases {
        if case % 64 == 0 {
            at(format!("seed {seed}, one of the 64 cases from {case}"));
        }
        let bytes = input(seed, parser, case, &valid, p.pieces);
        match check(p.run, &bytes) {
            Ok(took) => slowest = slowest.max(took),
            Err(what) => panic!(
                "{name}: {what}. To repeat it:\nARCO_RANDOM_SEED={seed} ARCO_RANDOM_CASE='{name}:{case}' scripts/dev \
                 cargo test -p arco-proxy-core --test random_input\nThe input: {}",
                bytes.escape_ascii(),
                name = p.name,
            ),
        }
    }
    println!(
        "{}: {:?}, slowest input {slowest:?}",
        p.name,
        start.elapsed()
    );
}

/// The time a parser takes must grow with the length of its input and no faster: 256 KiB of anything that opens, nests or
/// separates something. (A startup packet has at most 10,000 bytes and the head of an HTTP request 8 KiB.)
fn long_inputs(parser: usize, at: &dyn Fn(String)) {
    let p = &PARSERS[parser];
    let most = match p.name {
        "startup" => 10_000 - 8,
        "http" => 8 * 1024,
        "scram server" | "scram client" => 64 * 1024,
        _ => 256 * 1024,
    };
    let valid = (p.valid)();
    for piece in p
        .pieces
        .iter()
        .copied()
        .chain(valid.iter().map(Vec::as_slice))
    {
        let run = format!("a long run of {}", piece.escape_ascii());
        at(run.clone());
        let long = piece.repeat(most / piece.len());
        let mut inputs = vec![long.clone()];
        for v in &valid {
            let half = v.len() / 2;
            inputs.push([&v[..half], &long, &v[half..]].concat());
        }
        match p.name {
            "startup" => {
                inputs.push([&(most as u32 + 8).to_be_bytes()[..], &[0, 3, 0, 0], &long].concat())
            }
            "client messages" => inputs.push(frame(b'Q', &long)),
            "server messages" => inputs.push(frame(b'E', &long)),
            _ => {}
        }
        for bytes in inputs {
            if let Err(what) = check(p.run, &bytes) {
                panic!("{}: {what} with {run}", p.name);
            }
        }
    }
}

/// The one input that is allowed more than [`LIMIT`]; see the head of this file.
#[test]
#[ignore = "seconds of arithmetic, far more without optimization: run it with --release"]
fn the_most_iterations_a_server_may_ask_for() {
    let start = Instant::now();
    assert!(entry::answers_scram(10_000_000));
    println!("10,000,000 iterations: {:?}", start.elapsed());
    assert!(
        start.elapsed() < Duration::from_secs(20),
        "{:?}",
        start.elapsed()
    );
    let start = Instant::now();
    assert!(!entry::answers_scram(10_000_001));
    assert!(start.elapsed() < LIMIT);
}
