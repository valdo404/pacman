//! Native implementations of the standard PAC helper functions.
//!
//! They are shared by the JavaScript runtime ([`crate::runtime`]) and by the
//! decision tree evaluator ([`crate::logic::PacExpression::evaluate`]), so both
//! execution paths behave identically.

use chrono::{DateTime, Datelike, FixedOffset, Local, Timelike, Utc};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs, UdpSocket};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Name resolution used by `dnsResolve`, `isResolvable`, `isInNet` and `myIpAddress`.
pub trait Resolver: Send + Sync {
    fn resolve(&self, host: &str) -> Option<IpAddr>;
    fn my_ip_address(&self) -> IpAddr;
}

/// Resolver backed by the operating system, with a small TTL cache.
pub struct SystemResolver {
    ttl: Duration,
    cache: Mutex<HashMap<String, (Instant, Option<IpAddr>)>>,
}

impl SystemResolver {
    pub fn new(ttl: Duration) -> Self {
        Self { ttl, cache: Mutex::new(HashMap::new()) }
    }
}

impl Default for SystemResolver {
    fn default() -> Self {
        Self::new(Duration::from_secs(60))
    }
}

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str) -> Option<IpAddr> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(ip);
        }
        let key = host.to_ascii_lowercase();
        if let Some((at, ip)) = self.cache.lock().ok()?.get(&key) {
            if at.elapsed() < self.ttl {
                return *ip;
            }
        }
        let addrs: Vec<IpAddr> = (key.as_str(), 0)
            .to_socket_addrs()
            .map(|it| it.map(|a| a.ip()).collect())
            .unwrap_or_default();
        // PAC scripts expect IPv4 dotted quads first.
        let ip = addrs.iter().find(|ip| ip.is_ipv4()).or(addrs.first()).copied();
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(key, (Instant::now(), ip));
        }
        ip
    }

    fn my_ip_address(&self) -> IpAddr {
        // Connecting a UDP socket sends no packet but selects the outgoing interface.
        UdpSocket::bind("0.0.0.0:0")
            .and_then(|s| s.connect("192.0.2.1:9").map(|_| s))
            .and_then(|s| s.local_addr())
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }
}

/// A fixed resolver, for tests and simulations.
#[derive(Default, Clone)]
pub struct StaticResolver {
    pub hosts: HashMap<String, IpAddr>,
    pub my_ip: Option<IpAddr>,
}

impl Resolver for StaticResolver {
    fn resolve(&self, host: &str) -> Option<IpAddr> {
        host.parse().ok().or_else(|| self.hosts.get(&host.to_ascii_lowercase()).copied())
    }

    fn my_ip_address(&self) -> IpAddr {
        self.my_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }
}

/// Source of the current time for `weekdayRange`, `dateRange` and `timeRange`.
pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<FixedOffset>;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<FixedOffset> {
        Local::now().fixed_offset()
    }
}

/// A frozen clock, for tests and simulations.
pub struct FixedClock(pub DateTime<FixedOffset>);

impl Clock for FixedClock {
    fn now(&self) -> DateTime<FixedOffset> {
        self.0
    }
}

pub fn is_plain_host_name(host: &str) -> bool {
    !host.contains('.')
}

/// Case sensitive, as the reference implementation (`host` ends with `domain`).
pub fn dns_domain_is(host: &str, domain: &str) -> bool {
    host.ends_with(domain)
}

/// Case sensitive, as the reference implementation.
pub fn local_host_or_domain_is(host: &str, hostdom: &str) -> bool {
    host == hostdom || (!host.contains('.') && hostdom.starts_with(&format!("{host}.")))
}

pub fn dns_domain_levels(host: &str) -> usize {
    host.matches('.').count()
}

/// Shell expression matching: `*` matches any sequence, `?` any single character.
pub fn sh_exp_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0, 0);
    let mut backtrack: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            backtrack = Some((pi, ti));
            pi += 1;
        } else if let Some((star, matched)) = backtrack {
            pi = star + 1;
            ti = matched + 1;
            backtrack = Some((star, matched + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

pub fn convert_addr(ip: &str) -> u32 {
    ip.parse::<Ipv4Addr>().map(u32::from).unwrap_or(0)
}

pub fn is_in_net(resolver: &dyn Resolver, host: &str, pattern: &str, mask: &str) -> bool {
    let (Ok(pattern), Ok(mask)) = (pattern.parse::<Ipv4Addr>(), mask.parse::<Ipv4Addr>()) else {
        return false;
    };
    match resolver.resolve(host) {
        Some(IpAddr::V4(ip)) => u32::from(ip) & u32::from(mask) == u32::from(pattern) & u32::from(mask),
        _ => false,
    }
}

/// `isInNetEx(host, "10.0.0.0/8")`: CIDR membership, IPv4 or IPv6.
pub fn is_in_net_ex(resolver: &dyn Resolver, host: &str, prefix: &str) -> bool {
    let Some((net, bits)) = prefix.split_once('/') else { return false };
    let (Ok(net), Ok(bits)) = (net.parse::<IpAddr>(), bits.parse::<u32>()) else { return false };
    match (resolver.resolve(host), net) {
        (Some(IpAddr::V4(ip)), IpAddr::V4(net)) if bits <= 32 => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            u32::from(ip) & mask == u32::from(net) & mask
        }
        (Some(IpAddr::V6(ip)), IpAddr::V6(net)) if bits <= 128 => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            u128::from(ip) & mask == u128::from(net) & mask
        }
        _ => false,
    }
}

pub fn dns_resolve(resolver: &dyn Resolver, host: &str) -> Option<String> {
    resolver.resolve(host).map(|ip| ip.to_string())
}

pub fn is_resolvable(resolver: &dyn Resolver, host: &str) -> bool {
    resolver.resolve(host).is_some()
}

/// Argument of the time based functions: either a number or a string.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum Arg {
    Num(i64),
    Str(String),
}

/// Splits a trailing `"GMT"` argument and returns the time to compare against.
fn reference_time<'a>(clock: &dyn Clock, args: &'a [Arg]) -> (DateTime<FixedOffset>, &'a [Arg]) {
    match args.last() {
        Some(Arg::Str(s)) if s.eq_ignore_ascii_case("GMT") => {
            (clock.now().with_timezone(&Utc).fixed_offset(), &args[..args.len() - 1])
        }
        _ => (clock.now(), args),
    }
}

/// Inclusive range check supporting wrap-around (e.g. FRI..MON, NOV..FEB).
fn in_wrapping_range(value: u32, start: u32, end: u32) -> bool {
    if start <= end {
        start <= value && value <= end
    } else {
        value >= start || value <= end
    }
}

pub fn weekday_index(day: &str) -> Option<u32> {
    ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"]
        .iter()
        .position(|d| d.eq_ignore_ascii_case(day))
        .map(|i| i as u32)
}

pub fn month_index(month: &str) -> Option<u32> {
    ["JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"]
        .iter()
        .position(|m| m.eq_ignore_ascii_case(month))
        .map(|i| i as u32)
}

pub fn weekday_range(clock: &dyn Clock, args: &[Arg]) -> bool {
    let (now, args) = reference_time(clock, args);
    let today = now.weekday().num_days_from_sunday();
    let day = |a: &Arg| match a {
        Arg::Str(s) => weekday_index(s),
        Arg::Num(_) => None,
    };
    match args {
        [d] => day(d) == Some(today),
        [d1, d2] => match (day(d1), day(d2)) {
            (Some(a), Some(b)) => in_wrapping_range(today, a, b),
            _ => false,
        },
        _ => false,
    }
}

/// One bound of a `dateRange` call.
#[derive(Default, Clone, Copy)]
struct DateBound {
    day: Option<u32>,
    month: Option<u32>,
    year: Option<i32>,
}

impl DateBound {
    fn push(&mut self, arg: &Arg) -> Option<()> {
        match arg {
            Arg::Str(s) => self.month = Some(month_index(s)?),
            Arg::Num(n) if (1..=31).contains(n) => self.day = Some(*n as u32),
            Arg::Num(n) if *n > 31 => self.year = Some(*n as i32),
            Arg::Num(_) => return None,
        }
        Some(())
    }

    /// Ordinal used for comparison, restricted to the fields that are set.
    fn key(&self, year: i32, month: u32, day: u32) -> i64 {
        let y = self.year.map(|_| year as i64).unwrap_or(0);
        let m = self.month.map(|_| month as i64).unwrap_or(0);
        let d = self.day.map(|_| day as i64).unwrap_or(0);
        y * 10_000 + m * 100 + d
    }

    fn own_key(&self) -> i64 {
        self.key(self.year.unwrap_or(0), self.month.unwrap_or(0), self.day.unwrap_or(0))
    }
}

pub fn date_range(clock: &dyn Clock, args: &[Arg]) -> bool {
    let (now, args) = reference_time(clock, args);
    let (year, month, day) = (now.year(), now.month0(), now.day());
    let bounds = |slice: &[Arg]| -> Option<DateBound> {
        let mut b = DateBound::default();
        for a in slice {
            b.push(a)?;
        }
        Some(b)
    };
    let (start, end) = match args.len() {
        1 => match bounds(args) {
            Some(b) => (b, b),
            None => return false,
        },
        2 | 4 | 6 => {
            let half = args.len() / 2;
            match (bounds(&args[..half]), bounds(&args[half..])) {
                (Some(a), Some(b)) => (a, b),
                _ => return false,
            }
        }
        _ => return false,
    };
    let current = start.key(year, month, day);
    let (lo, hi) = (start.own_key(), end.own_key());
    if lo <= hi {
        lo <= current && current <= hi
    } else if start.year.is_none() {
        // wraps around the end of the year / month
        current >= lo || current <= hi
    } else {
        false
    }
}

pub fn time_range(clock: &dyn Clock, args: &[Arg]) -> bool {
    let (now, args) = reference_time(clock, args);
    let mut nums = Vec::with_capacity(args.len());
    for a in args {
        match a {
            Arg::Num(n) => nums.push(*n),
            Arg::Str(_) => return false,
        }
    }
    let secs = (now.hour() * 3600 + now.minute() * 60 + now.second()) as i64;
    let (start, end) = match nums.as_slice() {
        [h] => (h * 3600, h * 3600 + 3599),
        [h1, h2] => (h1 * 3600, h2 * 3600 - 1),
        [h1, m1, h2, m2] => (h1 * 3600 + m1 * 60, h2 * 3600 + m2 * 60 - 1),
        [h1, m1, s1, h2, m2, s2] => (h1 * 3600 + m1 * 60 + s1, h2 * 3600 + m2 * 60 + s2),
        _ => return false,
    };
    if start <= end {
        start <= secs && secs <= end
    } else {
        secs >= start || secs <= end
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn clock(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> FixedClock {
        let tz = FixedOffset::east_opt(3600).unwrap();
        FixedClock(tz.with_ymd_and_hms(y, mo, d, h, mi, 0).unwrap())
    }

    fn s(v: &str) -> Arg {
        Arg::Str(v.into())
    }

    #[test]
    fn host_helpers() {
        assert!(is_plain_host_name("intranet"));
        assert!(!is_plain_host_name("www.example.com"));
        assert!(dns_domain_is("www.example.com", ".example.com"));
        assert!(!dns_domain_is("www.EXAMPLE.com", ".example.com"));
        assert!(!dns_domain_is("www.example.org", ".example.com"));
        assert!(local_host_or_domain_is("www", "www.mozilla.org"));
        assert!(local_host_or_domain_is("www.mozilla.org", "www.mozilla.org"));
        assert!(!local_host_or_domain_is("www.google.com", "www.mozilla.org"));
        assert_eq!(dns_domain_levels("www.mozilla.org"), 2);
        assert_eq!(convert_addr("104.16.41.2"), 1745889538);
    }

    #[test]
    fn shell_expressions() {
        assert!(sh_exp_match("http://home.netscape.com/people/ari/index.html", "*/ari/*"));
        assert!(!sh_exp_match("http://home.netscape.com/people/montulli/index.html", "*/ari/*"));
        assert!(sh_exp_match("abc", "a?c"));
        assert!(sh_exp_match("", "*"));
        assert!(!sh_exp_match("abc", "ab"));
        assert!(sh_exp_match("a.b.c", "*.c"));
    }

    #[test]
    fn networks() {
        let mut r = StaticResolver::default();
        r.hosts.insert("intranet.corp".into(), "10.1.2.3".parse().unwrap());
        assert!(is_in_net(&r, "intranet.corp", "10.0.0.0", "255.0.0.0"));
        assert!(is_in_net(&r, "198.95.249.79", "198.95.249.79", "255.255.255.255"));
        assert!(!is_in_net(&r, "unknown.host", "10.0.0.0", "255.0.0.0"));
        assert!(is_resolvable(&r, "intranet.corp"));
        assert!(is_in_net_ex(&r, "intranet.corp", "10.0.0.0/8"));
        assert!(!is_in_net_ex(&r, "intranet.corp", "11.0.0.0/8"));
        assert!(is_in_net_ex(&r, "::1", "::/0"));
        assert!(is_in_net_ex(&r, "10.0.0.1", "0.0.0.0/0"));
        assert!(!is_in_net_ex(&r, "10.0.0.1", "garbage"));
        assert!(!is_in_net_ex(&r, "10.0.0.1", "10.0.0.0/33"));
        assert_eq!(dns_resolve(&r, "intranet.corp").as_deref(), Some("10.1.2.3"));
    }

    #[test]
    fn weekdays() {
        let monday = clock(2024, 1, 1, 10, 0); // 2024-01-01 is a Monday
        assert!(weekday_range(&monday, &[s("MON"), s("FRI")]));
        assert!(weekday_range(&monday, &[s("SAT"), s("MON")]));
        assert!(!weekday_range(&monday, &[s("TUE"), s("FRI")]));
        assert!(weekday_range(&monday, &[s("MON")]));
    }

    #[test]
    fn dates() {
        let c = clock(2024, 3, 15, 10, 0);
        assert!(date_range(&c, &[s("MAR")]));
        assert!(date_range(&c, &[s("JAN"), s("MAR")]));
        assert!(date_range(&c, &[s("NOV"), s("MAR")]));
        assert!(!date_range(&c, &[s("APR"), s("OCT")]));
        assert!(date_range(&c, &[Arg::Num(1), Arg::Num(15)]));
        assert!(date_range(&c, &[Arg::Num(15)]));
        assert!(date_range(&c, &[Arg::Num(2024)]));
        assert!(date_range(&c, &[s("JAN"), Arg::Num(1), s("DEC"), Arg::Num(31)]));
        assert!(!date_range(&c, &[s("MAR"), Arg::Num(16), s("DEC"), Arg::Num(31)]));
        assert!(date_range(&c, &[Arg::Num(1), s("JAN"), Arg::Num(2024), Arg::Num(31), s("DEC"), Arg::Num(2024)]));
        assert!(!date_range(&c, &[Arg::Num(1), s("JAN"), Arg::Num(2025), Arg::Num(31), s("DEC"), Arg::Num(2025)]));
    }

    #[test]
    fn times() {
        let c = clock(2024, 3, 15, 10, 30); // 09:30 GMT
        assert!(time_range(&c, &[Arg::Num(10)]));
        assert!(time_range(&c, &[Arg::Num(9), Arg::Num(17)]));
        assert!(!time_range(&c, &[Arg::Num(12), Arg::Num(17)]));
        assert!(time_range(&c, &[Arg::Num(10), Arg::Num(15), Arg::Num(10), Arg::Num(45)]));
        assert!(time_range(&c, &[Arg::Num(9), s("GMT")]));
        assert!(time_range(&c, &[Arg::Num(22), Arg::Num(11)]));
    }
}
