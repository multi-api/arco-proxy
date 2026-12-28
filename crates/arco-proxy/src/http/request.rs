//! What a request says: pure functions of bytes that anyone may send. The random-input tests of the core crate and
//! `fuzz/` include this file as it is, so it uses nothing of the rest of the program.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use zeroize::Zeroizing;

/// The request line and the headers that matter here.
pub struct Request<'a> {
    pub method: &'a [u8],
    /// Without the query.
    pub path: &'a [u8],
    pub hosts: Vec<&'a [u8]>,
    pub origins: Vec<&'a [u8]>,
    pub authorization: Option<&'a [u8]>,
}

impl<'a> Request<'a> {
    /// `None` if it is not HTTP/1.
    pub fn parse(head: &'a [u8]) -> Option<Self> {
        let mut lines = head.strip_suffix(b"\r\n\r\n")?.split(|b| *b == b'\n');
        let mut line = || {
            let line = lines.next()?;
            Some(line.strip_suffix(b"\r").unwrap_or(line))
        };
        let mut words = line()?.split(|b| *b == b' ');
        let (method, target, version) = (words.next()?, words.next()?, words.next()?);
        let known = version == b"HTTP/1.1" || version == b"HTTP/1.0";
        if !known || words.next().is_some() || method.is_empty() || target.is_empty() {
            return None;
        }
        let mut request = Self {
            method,
            path: target.split(|b| *b == b'?').next()?,
            hosts: Vec::new(),
            origins: Vec::new(),
            authorization: None,
        };
        while let Some(line) = line() {
            let colon = line.iter().position(|b| *b == b':')?;
            let (name, value) = (&line[..colon], line[colon + 1..].trim_ascii());
            if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) {
                return None;
            }
            if name.eq_ignore_ascii_case(b"host") {
                request.hosts.push(value);
            } else if name.eq_ignore_ascii_case(b"origin") {
                request.origins.push(value);
            } else if name.eq_ignore_ascii_case(b"authorization") {
                request.authorization = Some(value);
            }
        }
        Some(request)
    }

    pub fn reads(&self) -> bool {
        matches!(self.method, b"GET" | b"HEAD")
    }
}

/// `user:password` of an `Authorization` header with the scheme `Basic`.
pub fn credentials(header: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (scheme, encoded) = header.split_at_checked(6)?;
    if !scheme.eq_ignore_ascii_case(b"basic ") {
        return None;
    }
    BASE64_STANDARD
        .decode(encoded.trim_ascii())
        .ok()
        .map(Zeroizing::new)
}

/// Whether the value of a `Host` header is an IP address or `localhost`, with or without a port.
pub fn is_address(host: &[u8]) -> bool {
    let Ok(host) = std::str::from_utf8(host) else {
        return false;
    };
    // An IPv6 address is in brackets, with colons of its own.
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) if !port.ends_with(']') => (name, Some(port)),
        _ => (host, None),
    };
    let bracketed = name.strip_prefix('[').and_then(|n| n.strip_suffix(']'));
    port.is_none_or(|p| p.parse::<u16>().is_ok())
        && match bracketed {
            Some(ip) => ip.parse::<Ipv6Addr>().is_ok(),
            None => name.eq_ignore_ascii_case("localhost") || name.parse::<Ipv4Addr>().is_ok(),
        }
}

/// Whether `origin` is this listener, as the socket has it: what the client calls it does not count. Browsers send none
/// with the requests of a page to its own site, so a name that leads here works for the status page.
pub fn is_own_origin(origin: &[u8], local: SocketAddr) -> bool {
    let local = SocketAddr::new(local.ip().to_canonical(), local.port());
    let mut own = vec![format!("http://{local}")];
    if local.ip().is_loopback() {
        own.push(format!("http://localhost:{}", local.port()));
    }
    if local.port() == 80 {
        own.push(match local.ip() {
            IpAddr::V4(ip) => format!("http://{ip}"),
            IpAddr::V6(ip) => format!("http://[{ip}]"),
        });
    }
    own.iter()
        .any(|own| own.as_bytes().eq_ignore_ascii_case(origin))
}
