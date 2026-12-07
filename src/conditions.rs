use boa_engine::ast::Expression;
use boa_engine::ast::expression::access::{PropertyAccess, PropertyAccessField};
use boa_engine::ast::expression::Call;
use boa_engine::ast::expression::literal::LiteralKind;
use boa_engine::ast::expression::operator::unary::UnaryOp;
use boa_engine::ast::expression::operator::Binary;
use boa_engine::ast::expression::operator::binary::{BinaryOp, LogicalOp, RelationalOp};
use boa_engine::interner::Interner;
use crate::logic::ToJs;

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub enum Protocol {
    Http,
    Https,
    Ftp,
}

impl Protocol {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "http:" => Some(Protocol::Http),
            "https:" => Some(Protocol::Https),
            "ftp:" => Some(Protocol::Ftp),
            _ => None,
        }
    }

    pub fn length(&self) -> u32 {
        match self {
            Protocol::Http => 5,  // "http:"
            Protocol::Https => 6, // "https:"
            Protocol::Ftp => 4,   // "ftp:"
        }
    }
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", match self {
            Protocol::Http => "http:",
            Protocol::Https => "https:",
            Protocol::Ftp => "ftp:",
        })
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Weekday {
    fn from_str(s: &str) -> Option<Self> {
        match s.to_uppercase().as_str() {
            "MON" => Some(Weekday::Mon),
            "TUE" => Some(Weekday::Tue),
            "WED" => Some(Weekday::Wed),
            "THU" => Some(Weekday::Thu),
            "FRI" => Some(Weekday::Fri),
            "SAT" => Some(Weekday::Sat),
            "SUN" => Some(Weekday::Sun),
            _ => None,
        }
    }
}

impl std::fmt::Display for Weekday {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", match self {
            Weekday::Mon => "MON",
            Weekday::Tue => "TUE",
            Weekday::Wed => "WED",
            Weekday::Thu => "THU",
            Weekday::Fri => "FRI",
            Weekday::Sat => "SAT",
            Weekday::Sun => "SUN",
        })
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub enum Month {
    Jan,
    Feb,
    Mar,
    Apr,
    May,
    Jun,
    Jul,
    Aug,
    Sep,
    Oct,
    Nov,
    Dec,
}

impl Month {
    fn from_str(s: &str) -> Option<Self> {
        match s.to_uppercase().as_str() {
            "JAN" => Some(Month::Jan),
            "FEB" => Some(Month::Feb),
            "MAR" => Some(Month::Mar),
            "APR" => Some(Month::Apr),
            "MAY" => Some(Month::May),
            "JUN" => Some(Month::Jun),
            "JUL" => Some(Month::Jul),
            "AUG" => Some(Month::Aug),
            "SEP" => Some(Month::Sep),
            "OCT" => Some(Month::Oct),
            "NOV" => Some(Month::Nov),
            "DEC" => Some(Month::Dec),
            _ => None,
        }
    }
}

impl std::fmt::Display for Month {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", match self {
            Month::Jan => "JAN",
            Month::Feb => "FEB",
            Month::Mar => "MAR",
            Month::Apr => "APR",
            Month::May => "MAY",
            Month::Jun => "JUN",
            Month::Jul => "JUL",
            Month::Aug => "AUG",
            Month::Sep => "SEP",
            Month::Oct => "OCT",
            Month::Nov => "NOV",
            Month::Dec => "DEC",
        })
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub enum DateSpec {
    MonthDay { month: Month, day: u8 },
    Month(Month),
    Day(u8),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub enum TimeSpec {
    Hour(u8),
    HourMinute { hour: u8, minute: u8 },
    Gmt(HourMinute),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct HourMinute {
    hour: u8,
    minute: u8,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub enum PacCondition {
    HostMatches(String),
    /// `isInNet(host, pattern, mask)`
    IpInNet(String, String),
    /// `isInNet(myIpAddress(), pattern, mask)`
    MyIpInNet(String, String),
    UrlContains(String),
    IsPlainHostName(),
    DnsDomainIs(String),
    Or(Box<PacCondition>, Box<PacCondition>),
    And(Box<PacCondition>, Box<PacCondition>),
    HostEquals(String),
    UrlProtocol(Protocol),
    LocalHostOrDomainIs(String),
    DnsResolve(),
    ConvertAddr(String),
    DnsDomainLevels(),
    WeekdayRange(Weekday, Weekday),
    DateRange(DateSpec, Option<DateSpec>),
    TimeRange(TimeSpec, Option<TimeSpec>),
    IsResolvable(),
    Boolean(bool),
    UrlMatches(String),
    Not(Box<PacCondition>),
}

impl ToJs for PacCondition {
    fn to_js(&self) -> String {
        match self {
            PacCondition::HostMatches(pattern) =>
                format!("shExpMatch(host, \"{}\")", pattern),
            PacCondition::IpInNet(pattern, mask) =>
                format!("isInNet(host, \"{}\", \"{}\")", pattern, mask),
            PacCondition::MyIpInNet(pattern, mask) =>
                format!("isInNet(myIpAddress(), \"{}\", \"{}\")", pattern, mask),
            PacCondition::UrlContains(text) =>
                format!("url.indexOf(\"{}\") >= 0", text),
            PacCondition::IsPlainHostName() =>
                "isPlainHostName(host)".to_string(),
            PacCondition::DnsDomainIs(domain) =>
                format!("dnsDomainIs(host, \"{}\")", domain),
            PacCondition::Or(left, right) =>
                format!("({}) || ({})", left.to_js(), right.to_js()),
            PacCondition::And(left, right) =>
                format!("({}) && ({})", left.to_js(), right.to_js()),
            PacCondition::HostEquals(domain) =>
                format!("host == \"{}\"", domain),
            PacCondition::UrlProtocol(protocol) =>
                format!("url.substring(0, {}) == '{}'", protocol.length(), protocol),
            PacCondition::LocalHostOrDomainIs(domain) =>
                format!("localHostOrDomainIs(host, \"{}\")", domain),
            PacCondition::DnsResolve() =>
                "dnsResolve(host)".to_string(),
            PacCondition::ConvertAddr(ip) =>
                format!("convert_addr(\"{}\")", ip),
            PacCondition::DnsDomainLevels() =>
                format!("dnsDomainLevels(host)"),
            PacCondition::WeekdayRange(start, end) => {
                format!("weekdayRange(\"{}\", \"{}\")", start, end)
            }
            PacCondition::DateRange(start, Some(end)) => {
                match (start, end) {
                    (DateSpec::MonthDay { month, day }, DateSpec::MonthDay { month: end_month, day: end_day }) => {
                        format!("dateRange(\"{}\", {}, \"{}\", {})", month, day, end_month, end_day)
                    }
                    (DateSpec::Month(month), DateSpec::Month(end_month)) => {
                        format!("dateRange(\"{}\", \"{}\")", month, end_month)
                    }
                    (DateSpec::Day(day), DateSpec::Day(end_day)) => {
                        format!("dateRange({}, {})", day, end_day)
                    }
                    _ => "dateRange()".to_string(), // fallback
                }
            },
            PacCondition::DateRange(start, None) => {
                match start {
                    DateSpec::MonthDay { month, day } => format!("dateRange(\"{}\", {})", month, day),
                    DateSpec::Month(month) => format!("dateRange(\"{}\")", month),
                    DateSpec::Day(day) => format!("dateRange({})", day),
                }
            },
            PacCondition::TimeRange(start, Some(end)) => {
                match (start, end) {
                    (TimeSpec::Hour(h1), TimeSpec::Hour(h2)) => {
                        format!("timeRange({}, {})", h1, h2)
                    }
                    (TimeSpec::HourMinute { hour: h1, minute: m1 },
                        TimeSpec::HourMinute { hour: h2, minute: m2 }) => {
                        format!("timeRange({}, {}, {}, {})", h1, m1, h2, m2)
                    }
                    (TimeSpec::Gmt(t1), TimeSpec::Gmt(t2)) => {
                        format!("timeRange({}, {}, {}, {}, \"GMT\")",
                                t1.hour, t1.minute, t2.hour, t2.minute)
                    }
                    _ => "timeRange()".to_string(), // fallback
                }
            },
            PacCondition::TimeRange(start, None) => {
                match start {
                    TimeSpec::Hour(h) => format!("timeRange({})", h),
                    TimeSpec::HourMinute { hour, minute } => {
                        format!("timeRange({}, {})", hour, minute)
                    }
                    TimeSpec::Gmt(t) => {
                        format!("timeRange({}, {}, \"GMT\")", t.hour, t.minute)
                    }
                }
            },
            PacCondition::IsResolvable() =>
                "isResolvable(host)".to_string(),
            PacCondition::Boolean(value) =>
                value.to_string(),
            PacCondition::UrlMatches(pattern) =>
                format!("shExpMatch(url, \"{}\")", pattern),
            PacCondition::Not(inner) =>
                format!("!({})", inner.to_js()),
        }
    }
}

/// Returns the string value of a string literal expression.
fn lit_str(expr: &Expression, interner: &Interner) -> Option<String> {
    match expr {
        Expression::Literal(lit) => match lit.kind() {
            LiteralKind::String(sym) => interner.resolve(*sym).map(|s| s.to_string()),
            _ => None,
        },
        _ => None,
    }
}

/// Returns the integer value of a numeric literal expression.
fn lit_int(expr: &Expression) -> Option<i64> {
    match expr {
        Expression::Literal(lit) => match lit.kind() {
            LiteralKind::Int(i) => Some(*i as i64),
            LiteralKind::Num(n) if n.fract() == 0.0 => Some(*n as i64),
            _ => None,
        },
        _ => None,
    }
}

fn lit_bool(expr: &Expression) -> Option<bool> {
    match expr {
        Expression::Literal(lit) => match lit.kind() {
            LiteralKind::Bool(b) => Some(*b),
            _ => None,
        },
        _ => None,
    }
}

fn ident_name(expr: &Expression, interner: &Interner) -> Option<String> {
    match expr {
        Expression::Identifier(ident) => interner.resolve(ident.sym()).map(|s| s.to_string()),
        _ => None,
    }
}

/// Matches `<obj>.<method>(...)` and returns `(obj, method, args)`.
fn method_call<'a>(expr: &'a Expression, interner: &Interner) -> Option<(String, String, &'a [Expression])> {
    let Expression::Call(call) = expr else { return None };
    let Expression::PropertyAccess(PropertyAccess::Simple(access)) = call.function() else { return None };
    let PropertyAccessField::Const(field) = access.field() else { return None };
    let obj = ident_name(access.target(), interner)?;
    let method = interner.resolve(field.sym())?.to_string();
    Some((obj, method, call.args()))
}

fn u8_in(v: i64, max: i64) -> Option<u8> {
    (0..=max).contains(&v).then_some(v as u8)
}

pub fn parse_condition(condition: &Expression, interner: &Interner) -> Option<PacCondition> {
    match condition {
        Expression::Binary(binary) => parse_binary_condition(binary, interner),
        Expression::Call(call_expr) => parse_call_condition(call_expr, interner),
        Expression::Parenthesized(p) => parse_condition(p.expression(), interner),
        Expression::Unary(u) if u.op() == UnaryOp::Not => {
            parse_condition(u.target(), interner).map(|c| PacCondition::Not(Box::new(c)))
        }
        other => lit_bool(other).map(PacCondition::Boolean),
    }
}

fn parse_binary_condition(binary: &Binary, interner: &Interner) -> Option<PacCondition> {
    match binary.op() {
        BinaryOp::Logical(LogicalOp::Or) => parse_logical_or(binary, interner),
        BinaryOp::Logical(LogicalOp::And) => parse_logical_and(binary, interner),
        BinaryOp::Relational(RelationalOp::Equal | RelationalOp::StrictEqual) => parse_equality(binary, interner),
        BinaryOp::Relational(RelationalOp::GreaterThanOrEqual) => parse_url_index_of(binary, interner),
        _ => None,
    }
}

fn parse_url_index_of(binary: &Binary, interner: &Interner) -> Option<PacCondition> {
    let (obj, method, args) = method_call(binary.lhs(), interner)?;
    if obj == "url" && method == "indexOf" && lit_int(binary.rhs())? >= 0 {
        return Some(PacCondition::UrlContains(lit_str(args.first()?, interner)?));
    }
    None
}

fn parse_logical_or(binary: &Binary, interner: &Interner) -> Option<PacCondition> {
    let lhs = parse_condition(binary.lhs(), interner)?;
    let rhs = parse_condition(binary.rhs(), interner)?;
    Some(PacCondition::Or(Box::new(lhs), Box::new(rhs)))
}

fn parse_logical_and(binary: &Binary, interner: &Interner) -> Option<PacCondition> {
    let lhs = parse_condition(binary.lhs(), interner)?;
    let rhs = parse_condition(binary.rhs(), interner)?;
    Some(PacCondition::And(Box::new(lhs), Box::new(rhs)))
}

fn parse_equality(binary: &Binary, interner: &Interner) -> Option<PacCondition> {
    parse_host_equals(binary, interner).or_else(|| parse_url_protocol(binary, interner))
}

fn parse_host_equals(binary: &Binary, interner: &Interner) -> Option<PacCondition> {
    if ident_name(binary.lhs(), interner)? == "host" {
        return lit_str(binary.rhs(), interner).map(PacCondition::HostEquals);
    }
    None
}

fn parse_url_protocol(binary: &Binary, interner: &Interner) -> Option<PacCondition> {
    let (obj, method, args) = method_call(binary.lhs(), interner)?;
    if obj == "url" && method == "substring" {
        return parse_url_substring(args, binary.rhs(), interner);
    }
    None
}

fn parse_url_substring(args: &[Expression], rhs: &Expression, interner: &Interner) -> Option<PacCondition> {
    if args.len() != 2 || lit_int(&args[0])? != 0 {
        return None;
    }
    let length = lit_int(&args[1])?;
    let protocol = Protocol::from_str(&lit_str(rhs, interner)?)?;
    (length == protocol.length() as i64).then_some(PacCondition::UrlProtocol(protocol))
}

fn parse_call_condition(call_expr: &Call, interner: &Interner) -> Option<PacCondition> {
    let function_name = ident_name(call_expr.function(), interner)?;
    let args = call_expr.args();

    match function_name.as_str() {
        "isPlainHostName" => single_ident(args).then_some(PacCondition::IsPlainHostName()),
        "dnsDomainIs" => parse_dns_domain_is(args, interner),
        "localHostOrDomainIs" => parse_local_host_or_domain_is(args, interner),
        "dnsResolve" => single_ident(args).then_some(PacCondition::DnsResolve()),
        "convert_addr" => parse_convert_addr(args, interner),
        "dnsDomainLevels" => single_ident(args).then_some(PacCondition::DnsDomainLevels()),
        "shExpMatch" => parse_sh_exp_match(args, interner),
        "weekdayRange" => parse_weekday_range(args, interner),
        "dateRange" => parse_date_range(args, interner),
        "timeRange" => parse_time_range(args, interner),
        "isResolvable" => single_ident(args).then_some(PacCondition::IsResolvable()),
        "isInNet" => parse_is_in_net(args, interner),
        _ => None,
    }
}

fn single_ident(args: &[Expression]) -> bool {
    args.len() == 1 && matches!(&args[0], Expression::Identifier(_))
}

fn parse_dns_domain_is(args: &[Expression], interner: &Interner) -> Option<PacCondition> {
    if args.len() == 2 && matches!(&args[0], Expression::Identifier(_)) {
        return lit_str(&args[1], interner).map(PacCondition::DnsDomainIs);
    }
    None
}

fn parse_local_host_or_domain_is(args: &[Expression], interner: &Interner) -> Option<PacCondition> {
    if args.len() == 2 && matches!(&args[0], Expression::Identifier(_)) {
        return lit_str(&args[1], interner).map(PacCondition::LocalHostOrDomainIs);
    }
    None
}

fn parse_convert_addr(args: &[Expression], interner: &Interner) -> Option<PacCondition> {
    if args.len() == 1 {
        return lit_str(&args[0], interner).map(PacCondition::ConvertAddr);
    }
    None
}

fn parse_sh_exp_match(args: &[Expression], interner: &Interner) -> Option<PacCondition> {
    if args.len() != 2 {
        return None;
    }
    let pattern = lit_str(&args[1], interner)?;
    match ident_name(&args[0], interner)?.as_str() {
        "url" => Some(PacCondition::UrlMatches(pattern)),
        _ => Some(PacCondition::HostMatches(pattern)),
    }
}

fn parse_weekday_range(args: &[Expression], interner: &Interner) -> Option<PacCondition> {
    if args.len() >= 2 {
        let weekday1 = Weekday::from_str(&lit_str(&args[0], interner)?)?;
        let weekday2 = Weekday::from_str(&lit_str(&args[1], interner)?)?;
        return Some(PacCondition::WeekdayRange(weekday1, weekday2));
    }
    None
}

fn parse_is_in_net(args: &[Expression], interner: &Interner) -> Option<PacCondition> {
    if args.len() == 3 {
        let ip = lit_str(&args[1], interner)?;
        let mask = lit_str(&args[2], interner)?;
        let my_ip = matches!(&args[0], Expression::Call(call)
            if ident_name(call.function(), interner).as_deref() == Some("myIpAddress"));
        return Some(if my_ip { PacCondition::MyIpInNet(ip, mask) } else { PacCondition::IpInNet(ip, mask) });
    }
    None
}

fn parse_date_range(args: &[Expression], interner: &Interner) -> Option<PacCondition> {
    let month = |e: &Expression| lit_str(e, interner).and_then(|s| Month::from_str(&s));
    let day = |e: &Expression| lit_int(e).and_then(|d| (1..=31).contains(&d).then_some(d as u8));
    match args {
        // dateRange("JUN")
        [m] => Some(PacCondition::DateRange(DateSpec::Month(month(m)?), None)),
        // dateRange("JAN", "MAR") or dateRange(1, 15)
        [a, b] => {
            if lit_str(a, interner).is_some() {
                Some(PacCondition::DateRange(DateSpec::Month(month(a)?), Some(DateSpec::Month(month(b)?))))
            } else {
                Some(PacCondition::DateRange(DateSpec::Day(day(a)?), Some(DateSpec::Day(day(b)?))))
            }
        }
        // dateRange("JAN", 1, "DEC", 31)
        [m1, d1, m2, d2] => Some(PacCondition::DateRange(
            DateSpec::MonthDay { month: month(m1)?, day: day(d1)? },
            Some(DateSpec::MonthDay { month: month(m2)?, day: day(d2)? }),
        )),
        _ => None,
    }
}

fn parse_time_range(args: &[Expression], interner: &Interner) -> Option<PacCondition> {
    let hour = |e: &Expression| lit_int(e).and_then(|h| u8_in(h, 23));
    let minute = |e: &Expression| lit_int(e).and_then(|m| u8_in(m, 59));
    match args {
        // timeRange(12)
        [h] => Some(PacCondition::TimeRange(TimeSpec::Hour(hour(h)?), None)),
        // timeRange(9, 17)
        [h1, h2] => Some(PacCondition::TimeRange(TimeSpec::Hour(hour(h1)?), Some(TimeSpec::Hour(hour(h2)?)))),
        // timeRange(9, 30, 17, 45)
        [h1, m1, h2, m2] => Some(PacCondition::TimeRange(
            TimeSpec::HourMinute { hour: hour(h1)?, minute: minute(m1)? },
            Some(TimeSpec::HourMinute { hour: hour(h2)?, minute: minute(m2)? }),
        )),
        // timeRange(9, 30, 17, 45, "GMT")
        [h1, m1, h2, m2, tz] => {
            if lit_str(tz, interner)? != "GMT" {
                return None;
            }
            Some(PacCondition::TimeRange(
                TimeSpec::Gmt(HourMinute { hour: hour(h1)?, minute: minute(m1)? }),
                Some(TimeSpec::Gmt(HourMinute { hour: hour(h2)?, minute: minute(m2)? })),
            ))
        }
        _ => None,
    }
}

#[cfg(test)]
mod condition_tests {
    use boa_engine::ast::{Statement, StatementListItem};
    use boa_engine::ast::scope::Scope;
    use boa_parser::{Parser, Source};
    use crate::conditions::{PacCondition, Protocol};
    use super::*;

    fn parse_test_condition(code: &str) -> Option<PacCondition> {
        let mut interner = Interner::default();
        let source = Source::from_bytes(code.as_bytes());
        let parse_result = Parser::new(source)
            .parse_script(&Scope::new_global(), &mut interner)
            .expect("Failed to parse condition");

        match &parse_result.statements().statements()[0] {
            StatementListItem::Statement(statement) => match statement.as_ref() {
                Statement::Expression(expr) => parse_condition(expr, &interner),
                _ => panic!("Expected expression statement"),
            },
            _ => panic!("Expected expression statement"),
        }
    }

    #[test]
    fn test_plain_hostname() {
        let condition = r#"isPlainHostName(host)"#;
        let result = parse_test_condition(condition).unwrap();
        println!("Parsed isPlainHostName: {:?}", result);
        assert!(matches!(result, PacCondition::IsPlainHostName()));
    }

    #[test]
    fn test_dns_domain_is() {
        let condition = r#"dnsDomainIs(host, ".company.com")"#;
        let result = parse_test_condition(condition).unwrap();
        println!("Parsed dnsDomainIs: {:?}", result);
        assert!(matches!(result, PacCondition::DnsDomainIs(d) if d == ".company.com"));
    }

    #[test]
    fn test_local_host_or_domain_is() {
        let condition = r#"localHostOrDomainIs(host, "localhost")"#;
        let result = parse_test_condition(condition).unwrap();
        println!("Parsed localHostOrDomainIs: {:?}", result);
        assert!(matches!(result, PacCondition::LocalHostOrDomainIs(d) if d == "localhost"));
    }

    #[test]
    fn test_dns_resolve() {
        let condition = r#"dnsResolve(host)"#;
        let result = parse_test_condition(condition).unwrap();
        println!("Parsed dnsResolve: {:?}", result);
        assert!(matches!(result, PacCondition::DnsResolve()));
    }

    #[test]
    fn test_convert_addr() {
        let condition = r#"convert_addr("192.168.1.1")"#;
        let result = parse_test_condition(condition).unwrap();
        println!("Parsed convert_addr: {:?}", result);
        assert!(matches!(result, PacCondition::ConvertAddr(ip) if ip == "192.168.1.1"));
    }

    #[test]
    fn test_dns_domain_levels() {
        let condition = r#"dnsDomainLevels(host)"#;
        let result = parse_test_condition(condition).unwrap();
        println!("Parsed dnsDomainLevels: {:?}", result);
        assert!(matches!(result, PacCondition::DnsDomainLevels()));
    }

    #[test]
    fn test_sh_exp_match() {
        let condition = r#"shExpMatch(host, "*.example.com")"#;
        let result = parse_test_condition(condition).unwrap();
        println!("Parsed shExpMatch: {:?}", result);
        assert!(matches!(result, PacCondition::HostMatches(p) if p == "*.example.com"));
    }

    #[test]
    fn test_weekday_range() {
        let condition = r#"weekdayRange("MON", "FRI")"#;
        let result = parse_test_condition(condition).unwrap();
        assert!(matches!(
            result,
            PacCondition::WeekdayRange(Weekday::Mon, Weekday::Fri)
        ));

        assert_eq!(
            result.to_js(),
            "weekdayRange(\"MON\", \"FRI\")"
        );

        // Invalid weekday
        let condition = r#"weekdayRange("INVALID", "FRI")"#;
        assert!(parse_test_condition(condition).is_none());
    }

    #[test]
    fn test_weekday_parsing() {
        assert_eq!(Weekday::from_str("MON"), Some(Weekday::Mon));
        assert_eq!(Weekday::from_str("TUE"), Some(Weekday::Tue));
        assert_eq!(Weekday::from_str("mon"), Some(Weekday::Mon));
        assert_eq!(Weekday::from_str("INVALID"), None);
    }

    #[test]
    fn test_date_range_month_only() {
        let condition = r#"dateRange("JAN", "MAR")"#;
        let result = parse_test_condition(condition).unwrap();
        assert!(matches!(
            result,
            PacCondition::DateRange(
                DateSpec::Month(Month::Jan),
                Some(DateSpec::Month(Month::Mar))
            )
        ));
        assert_eq!(result.to_js(), r#"dateRange("JAN", "MAR")"#);
    }

    #[test]
    fn test_date_range_single_month() {
        let condition = r#"dateRange("JUN")"#;
        let result = parse_test_condition(condition).unwrap();
        assert!(matches!(
            result,
            PacCondition::DateRange(
                DateSpec::Month(Month::Jun),
                None
            )
        ));
        assert_eq!(result.to_js(), r#"dateRange("JUN")"#);
    }

    #[test]
    fn test_date_range_full_date() {
        let condition = r#"dateRange("JAN", 1, "DEC", 31)"#;
        let result = parse_test_condition(condition).unwrap();
        assert!(matches!(
            result,
            PacCondition::DateRange(
                DateSpec::MonthDay { month: Month::Jan, day: 1 },
                Some(DateSpec::MonthDay { month: Month::Dec, day: 31 })
            )
        ));
        assert_eq!(result.to_js(), r#"dateRange("JAN", 1, "DEC", 31)"#);
    }

    #[test]
    fn test_date_range_day_only() {
        let condition = r#"dateRange(1, 15)"#;
        let result = parse_test_condition(condition).unwrap();
        assert!(matches!(
            result,
            PacCondition::DateRange(
                DateSpec::Day(1),
                Some(DateSpec::Day(15))
            )
        ));
        assert_eq!(result.to_js(), "dateRange(1, 15)");
    }

    #[test]
    fn test_invalid_date_range() {
        let condition = r#"dateRange("INVALID", "MAR")"#;
        assert!(parse_test_condition(condition).is_none());

        let condition = r#"dateRange("JAN", 32)"#;  // Invalid day
        assert!(parse_test_condition(condition).is_none());
    }

    #[test]
    fn test_time_range_hours() {
        let condition = r#"timeRange(9, 17)"#;  // 9 AM to 5 PM
        let result = parse_test_condition(condition).unwrap();
        println!("Parsed timeRange: {:?}", result);

        assert!(matches!(
            result,
            PacCondition::TimeRange(
                TimeSpec::Hour(9),
                Some(TimeSpec::Hour(17))
            )
        ));
        assert_eq!(result.to_js(), "timeRange(9, 17)");
    }

    #[test]
    fn test_time_range_hours_minutes() {
        let condition = r#"timeRange(9, 30, 17, 45)"#;  // 9:30 AM to 5:45 PM
        let result = parse_test_condition(condition).unwrap();
        assert!(matches!(
            result,
            PacCondition::TimeRange(
                TimeSpec::HourMinute { hour: 9, minute: 30 },
                Some(TimeSpec::HourMinute { hour: 17, minute: 45 })
            )
        ));
        assert_eq!(result.to_js(), "timeRange(9, 30, 17, 45)");
    }

    #[test]
    fn test_time_range_gmt() {
        let condition = r#"timeRange(9, 30, 17, 45, "GMT")"#;
        let result = parse_test_condition(condition).unwrap();
        assert!(matches!(
            result,
            PacCondition::TimeRange(
                TimeSpec::Gmt(HourMinute { hour: 9, minute: 30 }),
                Some(TimeSpec::Gmt(HourMinute { hour: 17, minute: 45 }))
            )
        ));
        assert_eq!(result.to_js(), "timeRange(9, 30, 17, 45, \"GMT\")");
    }

    #[test]
    fn test_single_time_spec() {
        let condition = r#"timeRange(12)"#;  // Noon
        let result = parse_test_condition(condition).unwrap();
        assert!(matches!(
            result,
            PacCondition::TimeRange(
                TimeSpec::Hour(12),
                None
            )
        ));
        assert_eq!(result.to_js(), "timeRange(12)");

        let condition = r#"timeRange(12, 16)"#;  // 12:30
        let result = parse_test_condition(condition).unwrap();
        assert!(matches!(
            result,
            PacCondition::TimeRange(
                TimeSpec::Hour (12 ),
                Some(TimeSpec::Hour(16)),
            )
        ));
        assert_eq!(result.to_js(), "timeRange(12, 16)");
    }

    #[test]
    fn test_invalid_time_range() {
        let condition = r#"timeRange(25, 0)"#;  // Invalid hour
        assert!(parse_test_condition(condition).is_none());

        let condition = r#"timeRange(12, 60)"#;  // Invalid minute
        assert!(parse_test_condition(condition).is_none());

        let condition = r#"timeRange(9, 30, 17, 45, "UTC")"#;  // Invalid timezone
        assert!(parse_test_condition(condition).is_none());
    }

    #[test]
    fn test_host_equals() {
        let condition = r#"host == "download.microsoft.com""#;
        let result = parse_test_condition(condition).unwrap();
        println!("Parsed host equals: {:?}", result);
        assert!(matches!(result, PacCondition::HostEquals(h) if h == "download.microsoft.com"));
    }

    #[test]
    fn test_is_resolvable() {
        let condition = r#"isResolvable(host)"#;
        let result = parse_test_condition(condition).unwrap();
        println!("Parsed isResolvable: {:?}", result);
        assert!(matches!(result, PacCondition::IsResolvable()));
    }

    #[test]
    fn test_is_in_net() {
        let condition = r#"isInNet(myIpAddress(), "192.168.0.0", "255.255.0.0")"#;
        let result = parse_test_condition(condition).unwrap();
        println!("Parsed isInNet: {:?}", result);
        assert!(matches!(result, PacCondition::MyIpInNet(pattern, mask) if pattern == "192.168.0.0" && mask == "255.255.0.0"));
        let result = parse_test_condition(r#"isInNet(host, "10.0.0.0", "255.0.0.0")"#).unwrap();
        assert_eq!(result, PacCondition::IpInNet("10.0.0.0".into(), "255.0.0.0".into()));
        assert_eq!(result.to_js(), r#"isInNet(host, "10.0.0.0", "255.0.0.0")"#);
    }

    #[test]
    fn test_boolean() {
        let condition = "true";
        let result = parse_test_condition(condition).unwrap();
        println!("Parsed boolean: {:?}", result);
        assert!(matches!(result, PacCondition::Boolean(true)));
    }

    #[test]
    fn test_logical_operators() {
        let condition = r#"isPlainHostName(host) && dnsDomainIs(host, ".company.com")"#;
        let result = parse_test_condition(condition).unwrap();
        println!("Parsed AND condition: {:?}", result);
        assert!(matches!(result, PacCondition::And(_, _)));

        let condition = r#"isPlainHostName(host) || dnsDomainIs(host, ".company.com")"#;
        let result = parse_test_condition(condition).unwrap();
        println!("Parsed OR condition: {:?}", result);
        assert!(matches!(result, PacCondition::Or(_, _)));
    }

    #[test]
    fn test_url_protocol() {
        let condition = r#"url.substring(0, 5) == "http:""#;
        let result = parse_test_condition(condition).unwrap();
        println!("Parsed URL protocol: {:?}", result);
        assert!(matches!(result, PacCondition::UrlProtocol(Protocol::Http)));

        // Test invalid length
        let condition = r#"url.substring(0, 6) == "http:""#;
        assert!(parse_test_condition(condition).is_none());

        // Test all protocols
        let test_cases = vec![
            (r#"url.substring(0, 5) == "http:""#, Protocol::Http),
            (r#"url.substring(0, 6) == "https:""#, Protocol::Https),
            (r#"url.substring(0, 4) == "ftp:""#, Protocol::Ftp),
        ];

        for (condition, expected_protocol) in test_cases {
            let result = parse_test_condition(condition).unwrap();
            assert!(matches!(
                result,
                PacCondition::UrlProtocol(protocol) if protocol == expected_protocol
            ));
        }

        let condition = r#"url.substring(0, 5) == "gttp:""#;
        assert!(parse_test_condition(condition).is_none());
    }

    #[test]
    fn test_url_contains() {
        let condition = r#"url.indexOf("example") >= 0"#;
        let result = parse_test_condition(condition).unwrap();

        assert!(matches!(
            result,
            PacCondition::UrlContains(ref text) if text == "example"
        ));
        assert_eq!(result.to_js(), r#"url.indexOf("example") >= 0"#);

        // Additional test with a different string
        let condition = r#"url.indexOf("test.com") >= 0"#;
        let result = parse_test_condition(condition).unwrap();

        assert!(matches!(
        result,
        PacCondition::UrlContains(ref text) if text == "test.com"
    ));
        assert_eq!(result.to_js(), r#"url.indexOf("test.com") >= 0"#);
    }
}


#[cfg(test)]
mod to_js_tests {
    use crate::logic::{PacExpression, ToJs};
    use crate::proxy_types::ProxyType;
    use super::*;

    #[test]
    fn test_condition_to_js() {
        let condition = PacCondition::Or(
            Box::new(PacCondition::IsPlainHostName()),
            Box::new(PacCondition::DnsDomainIs(".company.com".to_string()))
        );
        let js = condition.to_js();
        println!("Generated condition JS:\n{}", js);
        assert_eq!(js, "(isPlainHostName(host)) || (dnsDomainIs(host, \".company.com\"))");
    }

    #[test]
    fn test_expression_to_js() {
        let expr = PacExpression::Condition(
            Box::new(PacCondition::IsPlainHostName()),
            Box::new(PacExpression::Proxy(ProxyType::Direct)),
            Some(Box::new(PacExpression::Proxy(ProxyType::Generic {
                host: "proxy.example.com".to_string(),
                port: 8080,
            })))
        );
        let js = expr.to_js();
        println!("Generated expression JS:\n{}", js);
        assert_eq!(js, "if (isPlainHostName(host)) { return \"DIRECT\"; } else { return \"PROXY proxy.example.com:8080\"; }");
    }

    #[test]
    fn test_complex_condition_to_js() {
        let condition = PacCondition::And(
            Box::new(PacCondition::IsPlainHostName()),
            Box::new(PacCondition::Or(
                Box::new(PacCondition::DnsDomainIs(".company.com".to_string())),
                Box::new(PacCondition::IpInNet("10.0.0.0".to_string(), "255.0.0.0".to_string()))
            ))
        );
        let js = condition.to_js();
        println!("Generated complex condition JS:\n{}", js);
        assert_eq!(
            js,
            "(isPlainHostName(host)) && ((dnsDomainIs(host, \".company.com\")) || (isInNet(host, \"10.0.0.0\", \"255.0.0.0\")))"
        );
    }

}

/// Inputs of a PAC decision.
pub struct EvalContext<'a> {
    pub url: &'a str,
    pub host: &'a str,
    pub resolver: &'a dyn crate::builtins::Resolver,
    pub clock: &'a dyn crate::builtins::Clock,
}

impl PacCondition {
    /// Evaluates the condition with the same semantics as the JavaScript runtime.
    pub fn evaluate(&self, ctx: &EvalContext) -> bool {
        use crate::builtins::{self as b, Arg};
        let month = |m: &Month| Arg::Str(m.to_string());
        let date = |d: &DateSpec| match d {
            DateSpec::MonthDay { month: m, day } => vec![Arg::Num(*day as i64), month(m)],
            DateSpec::Month(m) => vec![month(m)],
            DateSpec::Day(day) => vec![Arg::Num(*day as i64)],
        };
        let time = |t: &TimeSpec| match t {
            TimeSpec::Hour(h) => vec![Arg::Num(*h as i64)],
            TimeSpec::HourMinute { hour, minute } | TimeSpec::Gmt(HourMinute { hour, minute }) => {
                vec![Arg::Num(*hour as i64), Arg::Num(*minute as i64)]
            }
        };
        match self {
            PacCondition::HostMatches(pattern) => b::sh_exp_match(ctx.host, pattern),
            PacCondition::UrlMatches(pattern) => b::sh_exp_match(ctx.url, pattern),
            PacCondition::IpInNet(pattern, mask) => b::is_in_net(ctx.resolver, ctx.host, pattern, mask),
            PacCondition::MyIpInNet(pattern, mask) => {
                b::is_in_net(ctx.resolver, &ctx.resolver.my_ip_address().to_string(), pattern, mask)
            }
            PacCondition::UrlContains(text) => ctx.url.contains(text.as_str()),
            PacCondition::IsPlainHostName() => b::is_plain_host_name(ctx.host),
            PacCondition::DnsDomainIs(domain) => b::dns_domain_is(ctx.host, domain),
            PacCondition::Or(l, r) => l.evaluate(ctx) || r.evaluate(ctx),
            PacCondition::And(l, r) => l.evaluate(ctx) && r.evaluate(ctx),
            PacCondition::Not(c) => !c.evaluate(ctx),
            PacCondition::HostEquals(host) => ctx.host == host,
            PacCondition::UrlProtocol(protocol) => ctx.url.starts_with(&protocol.to_string()),
            PacCondition::LocalHostOrDomainIs(domain) => b::local_host_or_domain_is(ctx.host, domain),
            PacCondition::DnsResolve() | PacCondition::IsResolvable() => b::is_resolvable(ctx.resolver, ctx.host),
            PacCondition::ConvertAddr(ip) => b::convert_addr(ip) != 0,
            PacCondition::DnsDomainLevels() => b::dns_domain_levels(ctx.host) > 0,
            PacCondition::WeekdayRange(start, end) => {
                b::weekday_range(ctx.clock, &[Arg::Str(start.to_string()), Arg::Str(end.to_string())])
            }
            PacCondition::DateRange(start, end) => {
                let mut args = date(start);
                if let Some(end) = end {
                    args.extend(date(end));
                }
                b::date_range(ctx.clock, &args)
            }
            PacCondition::TimeRange(start, end) => {
                let mut args = time(start);
                if let Some(end) = end {
                    args.extend(time(end));
                }
                if matches!(start, TimeSpec::Gmt(_)) {
                    args.push(Arg::Str("GMT".into()));
                }
                b::time_range(ctx.clock, &args)
            }
            PacCondition::Boolean(value) => *value,
        }
    }
}
