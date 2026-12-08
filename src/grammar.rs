//! The pacman routing grammar.
//!
//! PAC scripts are compiled (see [`crate::analysis`]) into a [`Rulebook`]: a
//! versioned, JSON serializable decision tree that can be stored, diffed,
//! analyzed and evaluated without a JavaScript engine. The grammar is a superset
//! of what PAC can express: extensions such as proxy chains or credential
//! references only exist here, PAC scripts themselves stay standard.
//!
//! Evaluation reuses the native PAC functions of [`crate::builtins`], so a
//! compiled rulebook decides exactly like the original script executed by the
//! JavaScript runtime.

use crate::builtins::{self, Arg, Clock, Resolver};
use crate::proxy_types::ProxyType;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Current version of the grammar.
pub const VERSION: u32 = 1;

/// A compiled set of routing rules.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Rulebook {
    /// Grammar version, see [`VERSION`].
    pub version: u32,
    /// Where the rules come from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceInfo>,
    /// The decision tree.
    pub decision: Node,
    /// Messages produced while compiling.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceInfo {
    /// Format of the original rules, e.g. `pac`.
    pub format: String,
    /// SHA-256 of the original script, hex encoded.
    pub sha256: String,
    /// The original script, kept so that opaque parts can be executed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    pub severity: Severity,
    pub message: String,
    /// The JavaScript fragment the message is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js: Option<String>,
}

/// A node of the decision tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "node", rename_all = "snake_case", deny_unknown_fields)]
pub enum Node {
    /// Use these routes, in failover order.
    Return { routes: Vec<Route> },
    /// Branch on a condition.
    If {
        condition: Condition,
        then: Box<Node>,
        #[serde(rename = "else")]
        otherwise: Box<Node>,
    },
    /// The script returns no value; clients go `DIRECT`.
    Undecided,
    /// The script returns a string that is not a valid proxy list.
    Invalid { result: String },
    /// A part of the script that could not be translated.
    Opaque { js: String },
}

/// What a string condition applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Subject {
    /// The `host` argument of `FindProxyForURL`.
    Host,
    /// `host.toLowerCase()`.
    HostLowercase,
    /// The `url` argument of `FindProxyForURL`.
    Url,
    /// `url.toLowerCase()`.
    UrlLowercase,
    /// `myIpAddress()`.
    MyIp,
    /// `dnsResolve(host)` (the string `"null"` when the host does not resolve).
    ResolvedHost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Comparison {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Comparison {
    pub fn holds(self, left: i64, right: i64) -> bool {
        match self {
            Comparison::Eq => left == right,
            Comparison::Ne => left != right,
            Comparison::Lt => left < right,
            Comparison::Le => left <= right,
            Comparison::Gt => left > right,
            Comparison::Ge => left >= right,
        }
    }

    fn js(self) -> &'static str {
        match self {
            Comparison::Eq => "==",
            Comparison::Ne => "!=",
            Comparison::Lt => "<",
            Comparison::Le => "<=",
            Comparison::Gt => ">",
            Comparison::Ge => ">=",
        }
    }
}

/// A boolean condition. All string comparisons are case sensitive, as in JavaScript.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Condition {
    Const {
        value: bool,
    },
    Not {
        condition: Box<Condition>,
    },
    All {
        conditions: Vec<Condition>,
    },
    Any {
        conditions: Vec<Condition>,
    },
    /// `subject == value`
    Equals {
        subject: Subject,
        value: String,
    },
    /// `subject.indexOf(value) >= 0`
    Contains {
        subject: Subject,
        value: String,
    },
    /// `subject.indexOf(value) == 0`, `subject.substring(0, n) == value`, ...
    StartsWith {
        subject: Subject,
        value: String,
    },
    /// `subject` ends with `value`
    EndsWith {
        subject: Subject,
        value: String,
    },
    /// `shExpMatch(subject, pattern)`
    Matches {
        subject: Subject,
        pattern: String,
    },
    /// `dnsDomainIs(subject, domain)`
    DnsDomainIs {
        subject: Subject,
        domain: String,
    },
    /// `localHostOrDomainIs(subject, hostdom)`
    LocalHostOrDomainIs {
        subject: Subject,
        hostdom: String,
    },
    /// `isPlainHostName(subject)`
    IsPlainHostName {
        subject: Subject,
    },
    /// `dnsDomainLevels(subject) <comparison> value`
    DnsDomainLevels {
        subject: Subject,
        comparison: Comparison,
        value: i64,
    },
    /// `isResolvable(subject)`
    IsResolvable {
        subject: Subject,
    },
    /// `isInNet(subject, pattern, mask)`
    InNet {
        subject: Subject,
        pattern: String,
        mask: String,
    },
    /// `isInNetEx(subject, prefix)`
    InNetEx {
        subject: Subject,
        prefix: String,
    },
    /// `weekdayRange(args...)`
    WeekdayRange {
        args: Vec<Arg>,
    },
    /// `dateRange(args...)`
    DateRange {
        args: Vec<Arg>,
    },
    /// `timeRange(args...)`
    TimeRange {
        args: Vec<Arg>,
    },
    /// A condition that could not be translated.
    Opaque {
        js: String,
    },
}

/// One upstream hop.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Hop {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    /// Name of the credentials to use with this hop (extension, never inlined).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProxyKind {
    /// `PROXY host:port`: HTTP proxy.
    Proxy,
    Http,
    Https,
    Socks,
    Socks4,
    /// Extension: SOCKS4 with the name resolved by the proxy.
    Socks4a,
    Socks5,
}

/// How to reach the target.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Route {
    Direct,
    Proxy {
        #[serde(flatten)]
        hop: Hop,
    },
    /// Extension: go through every hop in order (proxy of proxy).
    Chain {
        hops: Vec<Hop>,
    },
}

impl Route {
    pub fn from_proxy_type(proxy: &ProxyType) -> Vec<Route> {
        let hop = |kind, host: &String, port: &u16| Route::Proxy { hop: Hop { kind, host: host.clone(), port: *port, auth: None } };
        match proxy {
            ProxyType::Direct => vec![Route::Direct],
            ProxyType::Generic { host, port } => vec![hop(ProxyKind::Proxy, host, port)],
            ProxyType::Http { host, port } => vec![hop(ProxyKind::Http, host, port)],
            ProxyType::Https { host, port } => vec![hop(ProxyKind::Https, host, port)],
            ProxyType::Socks { host, port } => vec![hop(ProxyKind::Socks, host, port)],
            ProxyType::Socks4 { host, port } => vec![hop(ProxyKind::Socks4, host, port)],
            ProxyType::Socks4a { host, port } => vec![hop(ProxyKind::Socks4a, host, port)],
            ProxyType::Socks5 { host, port } => vec![hop(ProxyKind::Socks5, host, port)],
            ProxyType::ProxyFallbackChain(list) => list.iter().flat_map(Route::from_proxy_type).collect(),
        }
    }

    /// Parses a `FindProxyForURL` result such as `PROXY a:3128; DIRECT`.
    pub fn parse_list(result: &str) -> Option<Vec<Route>> {
        let result = result.trim();
        if result.is_empty() {
            return None;
        }
        ProxyType::from_str(result).map(|p| Route::from_proxy_type(&p))
    }
}

impl Hop {
    pub fn to_proxy_type(&self) -> ProxyType {
        let (host, port) = (self.host.clone(), self.port);
        match self.kind {
            ProxyKind::Proxy => ProxyType::Generic { host, port },
            ProxyKind::Http => ProxyType::Http { host, port },
            ProxyKind::Https => ProxyType::Https { host, port },
            ProxyKind::Socks => ProxyType::Socks { host, port },
            ProxyKind::Socks4 => ProxyType::Socks4 { host, port },
            ProxyKind::Socks4a => ProxyType::Socks4a { host, port },
            ProxyKind::Socks5 => ProxyType::Socks5 { host, port },
        }
    }
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Route::Direct => f.write_str("DIRECT"),
            Route::Proxy { hop } => write!(f, "{}", hop.to_proxy_type()),
            Route::Chain { hops } => {
                let hops: Vec<String> = hops.iter().map(|h| h.to_proxy_type().to_string()).collect();
                write!(f, "CHAIN [{}]", hops.join(" > "))
            }
        }
    }
}

/// Inputs of a decision.
pub struct Context<'a> {
    pub url: &'a str,
    pub host: &'a str,
    pub resolver: &'a dyn Resolver,
    pub clock: &'a dyn Clock,
}

/// The rulebook contains opaque parts that only the JavaScript runtime can decide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Indeterminate(pub String);

impl fmt::Display for Indeterminate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cannot decide statically: {}", self.0)
    }
}

impl std::error::Error for Indeterminate {}

/// Result of a decision.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome<'a> {
    Routes(&'a [Route]),
    Undecided,
    Invalid(&'a str),
}

impl Outcome<'_> {
    /// Routes to use, with the same conventions as browsers (no decision means `DIRECT`).
    pub fn routes(&self) -> Option<Vec<Route>> {
        match self {
            Outcome::Routes(routes) => Some(routes.to_vec()),
            Outcome::Undecided => Some(vec![Route::Direct]),
            Outcome::Invalid(_) => None,
        }
    }
}

impl Subject {
    fn value(self, ctx: &Context) -> String {
        match self {
            Subject::Host => ctx.host.to_string(),
            Subject::HostLowercase => ctx.host.to_lowercase(),
            Subject::Url => ctx.url.to_string(),
            Subject::UrlLowercase => ctx.url.to_lowercase(),
            Subject::MyIp => ctx.resolver.my_ip_address().to_string(),
            Subject::ResolvedHost => builtins::dns_resolve(ctx.resolver, ctx.host).unwrap_or_else(|| "null".into()),
        }
    }

    pub fn js(self) -> &'static str {
        match self {
            Subject::Host => "host",
            Subject::HostLowercase => "host.toLowerCase()",
            Subject::Url => "url",
            Subject::UrlLowercase => "url.toLowerCase()",
            Subject::MyIp => "myIpAddress()",
            Subject::ResolvedHost => "dnsResolve(host)",
        }
    }
}

impl Condition {
    pub fn evaluate(&self, ctx: &Context) -> Result<bool, Indeterminate> {
        Ok(match self {
            Condition::Const { value } => *value,
            Condition::Not { condition } => !condition.evaluate(ctx)?,
            // Three-valued logic: an opaque operand only matters if no other operand decides.
            Condition::All { conditions } => {
                let mut unknown = None;
                for c in conditions {
                    match c.evaluate(ctx) {
                        Ok(false) => return Ok(false),
                        Ok(true) => {}
                        Err(e) => unknown = unknown.or(Some(e)),
                    }
                }
                return unknown.map_or(Ok(true), Err);
            }
            Condition::Any { conditions } => {
                let mut unknown = None;
                for c in conditions {
                    match c.evaluate(ctx) {
                        Ok(true) => return Ok(true),
                        Ok(false) => {}
                        Err(e) => unknown = unknown.or(Some(e)),
                    }
                }
                return unknown.map_or(Ok(false), Err);
            }
            Condition::Equals { subject, value } => subject.value(ctx) == *value,
            Condition::Contains { subject, value } => subject.value(ctx).contains(value.as_str()),
            Condition::StartsWith { subject, value } => subject.value(ctx).starts_with(value.as_str()),
            Condition::EndsWith { subject, value } => subject.value(ctx).ends_with(value.as_str()),
            Condition::Matches { subject, pattern } => builtins::sh_exp_match(&subject.value(ctx), pattern),
            Condition::DnsDomainIs { subject, domain } => builtins::dns_domain_is(&subject.value(ctx), domain),
            Condition::LocalHostOrDomainIs { subject, hostdom } => builtins::local_host_or_domain_is(&subject.value(ctx), hostdom),
            Condition::IsPlainHostName { subject } => builtins::is_plain_host_name(&subject.value(ctx)),
            Condition::DnsDomainLevels { subject, comparison, value } => {
                comparison.holds(builtins::dns_domain_levels(&subject.value(ctx)) as i64, *value)
            }
            Condition::IsResolvable { subject } => builtins::is_resolvable(ctx.resolver, &subject.value(ctx)),
            Condition::InNet { subject, pattern, mask } => builtins::is_in_net(ctx.resolver, &subject.value(ctx), pattern, mask),
            Condition::InNetEx { subject, prefix } => builtins::is_in_net_ex(ctx.resolver, &subject.value(ctx), prefix),
            Condition::WeekdayRange { args } => builtins::weekday_range(ctx.clock, args),
            Condition::DateRange { args } => builtins::date_range(ctx.clock, args),
            Condition::TimeRange { args } => builtins::time_range(ctx.clock, args),
            Condition::Opaque { js } => return Err(Indeterminate(js.clone())),
        })
    }

    pub fn not(self) -> Condition {
        match self {
            Condition::Const { value } => Condition::Const { value: !value },
            Condition::Not { condition } => *condition,
            other => Condition::Not { condition: Box::new(other) },
        }
    }

    pub fn and(self, other: Condition) -> Condition {
        Condition::All { conditions: vec![self, other] }.simplify()
    }

    pub fn or(self, other: Condition) -> Condition {
        Condition::Any { conditions: vec![self, other] }.simplify()
    }

    /// Flattens nested conjunctions / disjunctions and folds constants.
    /// Boolean simplification: constants, flattening, duplicates, complements
    /// (`x && !x`) and absorption (`x || (x && y)`, `x || (!x && y)`).
    pub fn simplify(self) -> Condition {
        match self {
            Condition::Not { condition } => condition.simplify().not(),
            Condition::All { conditions } => Self::junction(conditions, true),
            Condition::Any { conditions } => Self::junction(conditions, false),
            other => other,
        }
    }

    /// Simplifies `all(conditions)` (`and`) or `any(conditions)`.
    fn junction(conditions: Vec<Condition>, and: bool) -> Condition {
        let (identity, absorbing) = (and, !and);
        let mut flat: Vec<Condition> = Vec::new();
        for c in conditions.into_iter().map(Condition::simplify) {
            match c {
                Condition::Const { value } if value == identity => {}
                Condition::Const { .. } => return Condition::Const { value: absorbing },
                Condition::All { conditions } if and => flat.extend(conditions),
                Condition::Any { conditions } if !and => flat.extend(conditions),
                other => {
                    if !flat.contains(&other) {
                        flat.push(other)
                    }
                }
            }
        }
        flat.dedup();
        let mut unique: Vec<Condition> = Vec::new();
        for c in flat {
            if !unique.contains(&c) {
                unique.push(c);
            }
        }
        if unique.iter().any(|c| unique.contains(&c.clone().not())) {
            return Condition::Const { value: absorbing };
        }

        // Absorption against the members of the opposite kind.
        let mut changed = false;
        let mut i = 0;
        while i < unique.len() {
            let inner = match &unique[i] {
                Condition::Any { conditions } if and => Some(conditions.clone()),
                Condition::All { conditions } if !and => Some(conditions.clone()),
                _ => None,
            };
            if let Some(inner) = inner {
                let others = |c: &Condition| unique.iter().enumerate().any(|(j, o)| j != i && o == c);
                if inner.iter().any(others) {
                    // x && (x || y) == x
                    unique.remove(i);
                    changed = true;
                    continue;
                }
                let kept: Vec<Condition> = inner.iter().filter(|c| !others(&(*c).clone().not())).cloned().collect();
                if kept.len() != inner.len() {
                    // x && (!x || y) == x && y
                    unique[i] = Self::junction(kept, !and);
                    changed = true;
                }
            }
            i += 1;
        }
        if changed {
            return Self::junction(unique, and);
        }
        match unique.len() {
            0 => Condition::Const { value: identity },
            1 => unique.pop().expect("one element"),
            _ if and => Condition::All { conditions: unique },
            _ => Condition::Any { conditions: unique },
        }
    }

    pub fn is_opaque(&self) -> bool {
        match self {
            Condition::Opaque { .. } => true,
            Condition::Not { condition } => condition.is_opaque(),
            Condition::All { conditions } | Condition::Any { conditions } => conditions.iter().any(Condition::is_opaque),
            _ => false,
        }
    }

    /// Standard PAC (JavaScript) expression.
    pub fn to_js(&self) -> String {
        let s = |v: &str| serde_json::to_string(v).expect("string serialization");
        let args = |args: &[Arg]| {
            args.iter()
                .map(|a| match a {
                    Arg::Num(n) => n.to_string(),
                    Arg::Str(v) => s(v),
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let join = |conditions: &[Condition], op: &str| conditions.iter().map(|c| format!("({})", c.to_js())).collect::<Vec<_>>().join(op);
        match self {
            Condition::Const { value } => value.to_string(),
            Condition::Not { condition } => format!("!({})", condition.to_js()),
            Condition::All { conditions } => join(conditions, " && "),
            Condition::Any { conditions } => join(conditions, " || "),
            Condition::Equals { subject, value } => format!("{} == {}", subject.js(), s(value)),
            Condition::Contains { subject, value } => format!("{}.indexOf({}) >= 0", subject.js(), s(value)),
            Condition::StartsWith { subject, value } => format!("{}.indexOf({}) == 0", subject.js(), s(value)),
            Condition::EndsWith { subject, value } => {
                format!("{0}.substring({0}.length - {1}) == {2}", subject.js(), value.chars().count(), s(value))
            }
            Condition::Matches { subject, pattern } => format!("shExpMatch({}, {})", subject.js(), s(pattern)),
            Condition::DnsDomainIs { subject, domain } => format!("dnsDomainIs({}, {})", subject.js(), s(domain)),
            Condition::LocalHostOrDomainIs { subject, hostdom } => {
                format!("localHostOrDomainIs({}, {})", subject.js(), s(hostdom))
            }
            Condition::IsPlainHostName { subject } => format!("isPlainHostName({})", subject.js()),
            Condition::DnsDomainLevels { subject, comparison, value } => {
                format!("dnsDomainLevels({}) {} {}", subject.js(), comparison.js(), value)
            }
            Condition::IsResolvable { subject } => format!("isResolvable({})", subject.js()),
            Condition::InNet { subject, pattern, mask } => {
                format!("isInNet({}, {}, {})", subject.js(), s(pattern), s(mask))
            }
            Condition::InNetEx { subject, prefix } => format!("isInNetEx({}, {})", subject.js(), s(prefix)),
            Condition::WeekdayRange { args: a } => format!("weekdayRange({})", args(a)),
            Condition::DateRange { args: a } => format!("dateRange({})", args(a)),
            Condition::TimeRange { args: a } => format!("timeRange({})", args(a)),
            Condition::Opaque { js } => js.clone(),
        }
    }
}

impl Node {
    pub fn evaluate(&self, ctx: &Context) -> Result<Outcome<'_>, Indeterminate> {
        let mut node = self;
        loop {
            match node {
                Node::Return { routes } => return Ok(Outcome::Routes(routes)),
                Node::Undecided => return Ok(Outcome::Undecided),
                Node::Invalid { result } => return Ok(Outcome::Invalid(result)),
                Node::Opaque { js } => return Err(Indeterminate(js.clone())),
                Node::If { condition, then, otherwise } => {
                    node = if condition.evaluate(ctx)? { then } else { otherwise };
                }
            }
        }
    }

    /// Folds constant conditions and merges branches that lead to the same result.
    pub fn simplify(self) -> Node {
        match self {
            Node::If { condition, then, otherwise } => {
                let condition = condition.simplify();
                let (then, otherwise) = (then.simplify(), otherwise.simplify());
                match condition {
                    Condition::Const { value: true } => then,
                    Condition::Const { value: false } => otherwise,
                    _ if then == otherwise => then,
                    // if (a) X else if (b) X else Y  =>  if (a || b) X else Y
                    condition => match otherwise {
                        Node::If { condition: inner, then: inner_then, otherwise: inner_else } if *inner_then == then => {
                            Node::If { condition: condition.or(inner), then: Box::new(then), otherwise: inner_else }
                        }
                        otherwise => Node::If { condition, then: Box::new(then), otherwise: Box::new(otherwise) },
                    },
                }
            }
            other => other,
        }
    }

    pub fn is_static(&self) -> bool {
        match self {
            Node::Opaque { .. } => false,
            Node::If { condition, then, otherwise } => !condition.is_opaque() && then.is_static() && otherwise.is_static(),
            _ => true,
        }
    }

    /// Number of nodes and conditions, a rough measure of complexity.
    pub fn size(&self) -> usize {
        match self {
            Node::If { then, otherwise, .. } => 1 + then.size() + otherwise.size(),
            _ => 1,
        }
    }

    /// All distinct routes the tree can produce.
    pub fn routes(&self) -> Vec<&Route> {
        let mut out: Vec<&Route> = Vec::new();
        self.collect_routes(&mut out);
        out
    }

    fn collect_routes<'a>(&'a self, out: &mut Vec<&'a Route>) {
        match self {
            Node::Return { routes } => {
                for r in routes {
                    if !out.contains(&r) {
                        out.push(r);
                    }
                }
            }
            Node::If { then, otherwise, .. } => {
                then.collect_routes(out);
                otherwise.collect_routes(out);
            }
            _ => {}
        }
    }

    /// Body of a standard `FindProxyForURL` function. Extensions are lowered with a comment.
    pub fn to_js(&self, indent: usize) -> String {
        let pad = "    ".repeat(indent);
        match self {
            Node::Return { routes } => {
                let mut comments = Vec::new();
                let parts: Vec<String> = routes
                    .iter()
                    .map(|r| match r {
                        Route::Chain { hops } => {
                            comments.push(format!("{r} is a pacman extension; only its first hop is exported"));
                            hops.first().map(|h| h.to_proxy_type().to_string()).unwrap_or_else(|| "DIRECT".into())
                        }
                        other => other.to_string(),
                    })
                    .collect();
                let comments: String = comments.iter().map(|c| format!("{pad}// {c}\n")).collect();
                format!("{comments}{pad}return {};\n", serde_json::to_string(&parts.join("; ")).expect("string"))
            }
            Node::Undecided => format!("{pad}return;\n"),
            Node::Invalid { result } => format!("{pad}return {};\n", serde_json::to_string(result).expect("string")),
            Node::Opaque { js } => format!("{pad}{js}\n"),
            Node::If { condition, then, otherwise } => {
                let mut out = format!("{pad}if ({}) {{\n{}{pad}}}", condition.to_js(), then.to_js(indent + 1));
                match otherwise.as_ref() {
                    Node::Undecided => out.push('\n'),
                    otherwise => out.push_str(&format!(" else {{\n{}{pad}}}\n", otherwise.to_js(indent + 1))),
                }
                out
            }
        }
    }

    /// Indented, human readable rendering.
    pub fn pretty(&self) -> String {
        let mut out = String::new();
        self.pretty_into(&mut out, 0);
        out
    }

    fn pretty_into(&self, out: &mut String, depth: usize) {
        let pad = "  ".repeat(depth);
        match self {
            Node::Return { routes } => {
                let routes: Vec<String> = routes.iter().map(|r| r.to_string()).collect();
                out.push_str(&format!("{pad}=> {}\n", routes.join("; ")));
            }
            Node::Undecided => out.push_str(&format!("{pad}=> (no decision: DIRECT)\n")),
            Node::Invalid { result } => out.push_str(&format!("{pad}=> INVALID {result:?}\n")),
            Node::Opaque { js } => out.push_str(&format!("{pad}=> OPAQUE {js}\n")),
            Node::If { condition, then, otherwise } => {
                out.push_str(&format!("{pad}if {}\n", condition.to_js()));
                then.pretty_into(out, depth + 1);
                out.push_str(&format!("{pad}else\n"));
                otherwise.pretty_into(out, depth + 1);
            }
        }
    }
}

impl Rulebook {
    pub fn new(decision: Node) -> Self {
        Self { version: VERSION, source: None, decision, diagnostics: Vec::new() }
    }

    pub fn from_json(json: &str) -> Result<Self, String> {
        let rulebook: Rulebook = serde_json::from_str(json).map_err(|e| e.to_string())?;
        if rulebook.version != VERSION {
            return Err(format!("unsupported grammar version {} (expected {VERSION})", rulebook.version));
        }
        Ok(rulebook)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("rulebook serialization")
    }

    /// JSON Schema of the grammar.
    pub fn json_schema() -> String {
        serde_json::to_string_pretty(&schemars::schema_for!(Rulebook)).expect("schema serialization")
    }

    pub fn is_static(&self) -> bool {
        self.decision.is_static()
    }

    /// Exports the rules as a standard PAC script.
    pub fn to_pac(&self) -> String {
        format!("function FindProxyForURL(url, host) {{\n{}}}\n", self.decision.to_js(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtins::{FixedClock, StaticResolver};
    use chrono::{FixedOffset, TimeZone};

    fn hop(kind: ProxyKind, host: &str, port: u16) -> Hop {
        Hop { kind, host: host.into(), port, auth: None }
    }

    fn sample() -> Rulebook {
        Rulebook::new(Node::If {
            condition: Condition::Any {
                conditions: vec![
                    Condition::IsPlainHostName { subject: Subject::Host },
                    Condition::DnsDomainIs { subject: Subject::Host, domain: ".corp".into() },
                ],
            },
            then: Box::new(Node::Return { routes: vec![Route::Direct] }),
            otherwise: Box::new(Node::If {
                condition: Condition::TimeRange { args: vec![Arg::Num(8), Arg::Num(18), Arg::Str("GMT".into())] },
                then: Box::new(Node::Return {
                    routes: vec![
                        Route::Chain { hops: vec![hop(ProxyKind::Http, "a", 3128), hop(ProxyKind::Socks5, "b", 1080)] },
                        Route::Proxy { hop: Hop { auth: Some("corp".into()), ..hop(ProxyKind::Proxy, "c", 8080) } },
                    ],
                }),
                otherwise: Box::new(Node::Undecided),
            }),
        })
    }

    #[test]
    fn json_round_trip_and_format() {
        let rulebook = sample();
        let json = rulebook.to_json();
        assert_eq!(Rulebook::from_json(&json).unwrap(), rulebook);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["decision"]["node"], "if");
        assert_eq!(value["decision"]["condition"]["op"], "any");
        assert_eq!(value["decision"]["else"]["then"]["routes"][0]["type"], "chain");
        assert_eq!(value["decision"]["else"]["then"]["routes"][1]["auth"], "corp");
        assert_eq!(value["decision"]["else"]["condition"]["args"], serde_json::json!([8, 18, "GMT"]));
    }

    #[test]
    fn rejects_unknown_versions_and_fields() {
        let mut json: serde_json::Value = serde_json::from_str(&sample().to_json()).unwrap();
        json["version"] = 2.into();
        assert!(Rulebook::from_json(&json.to_string()).unwrap_err().contains("version"));
        json["version"] = 1.into();
        json["decision"]["typo"] = true.into();
        assert!(Rulebook::from_json(&json.to_string()).is_err());
    }

    #[test]
    fn schema_is_valid_json() {
        let schema: serde_json::Value = serde_json::from_str(&Rulebook::json_schema()).unwrap();
        assert_eq!(schema["title"], "Rulebook");
    }

    #[test]
    fn evaluation() {
        let rulebook = sample();
        let resolver = StaticResolver::default();
        let tz = FixedOffset::east_opt(0).unwrap();
        let day = FixedClock(tz.with_ymd_and_hms(2024, 1, 1, 10, 0, 0).unwrap());
        let night = FixedClock(tz.with_ymd_and_hms(2024, 1, 1, 22, 0, 0).unwrap());
        let ctx = |host: &'static str, clock: &'static FixedClock| Context { url: "http://x/", host, resolver: &resolver, clock };
        let day: &'static FixedClock = Box::leak(Box::new(day));
        let night: &'static FixedClock = Box::leak(Box::new(night));
        assert_eq!(rulebook.decision.evaluate(&ctx("intranet", day)).unwrap(), Outcome::Routes(&[Route::Direct]));
        assert_eq!(rulebook.decision.evaluate(&ctx("a.corp", night)).unwrap().routes(), Some(vec![Route::Direct]));
        assert!(matches!(rulebook.decision.evaluate(&ctx("www.example.com", day)).unwrap(), Outcome::Routes(r) if r.len() == 2));
        assert_eq!(rulebook.decision.evaluate(&ctx("www.example.com", night)).unwrap(), Outcome::Undecided);

        let opaque = Node::If {
            condition: Condition::Opaque { js: "foo()".into() },
            then: Box::new(Node::Undecided),
            otherwise: Box::new(Node::Undecided),
        };
        assert!(!opaque.is_static());
        assert_eq!(opaque.evaluate(&ctx("a", day)), Err(Indeterminate("foo()".into())));
        assert!(rulebook.is_static());
        assert_eq!(rulebook.decision.size(), 5);
        assert_eq!(rulebook.decision.routes().len(), 3);
    }

    #[test]
    fn simplification() {
        let direct = || Box::new(Node::Return { routes: vec![Route::Direct] });
        let proxy = || Box::new(Node::Return { routes: vec![Route::Proxy { hop: hop(ProxyKind::Proxy, "p", 1) }] });
        let plain = Condition::IsPlainHostName { subject: Subject::Host };
        let corp = Condition::DnsDomainIs { subject: Subject::Host, domain: ".corp".into() };

        let node = Node::If {
            condition: plain.clone(),
            then: direct(),
            otherwise: Box::new(Node::If { condition: corp.clone(), then: direct(), otherwise: proxy() }),
        };
        assert_eq!(
            node.simplify(),
            Node::If { condition: Condition::Any { conditions: vec![plain.clone(), corp.clone()] }, then: direct(), otherwise: proxy() }
        );
        let node = Node::If { condition: Condition::Const { value: true }.and(plain.clone()), then: direct(), otherwise: direct() };
        assert_eq!(node.simplify(), *direct());
        let c = Condition::All {
            conditions: vec![
                Condition::Const { value: true },
                Condition::Not { condition: Box::new(Condition::Not { condition: Box::new(corp.clone()) }) },
            ],
        };
        assert_eq!(c.simplify(), corp);
        assert_eq!(plain.clone().or(Condition::Const { value: true }), Condition::Const { value: true });
        assert_eq!(plain.clone().and(Condition::Const { value: false }), Condition::Const { value: false });
    }

    #[test]
    fn boolean_laws() {
        let a = Condition::IsPlainHostName { subject: Subject::Host };
        let b = Condition::DnsDomainIs { subject: Subject::Host, domain: ".corp".into() };
        let c = Condition::IsResolvable { subject: Subject::Host };
        let any = |v: Vec<Condition>| Condition::Any { conditions: v };
        let all = |v: Vec<Condition>| Condition::All { conditions: v };
        let t = Condition::Const { value: true };
        let f = Condition::Const { value: false };

        // duplicates
        assert_eq!(any(vec![a.clone(), b.clone(), a.clone()]).simplify(), any(vec![a.clone(), b.clone()]));
        assert_eq!(all(vec![a.clone(), a.clone()]).simplify(), a);
        // complements
        assert_eq!(any(vec![a.clone(), b.clone(), a.clone().not()]).simplify(), t);
        assert_eq!(all(vec![b.clone(), a.clone().not(), a.clone()]).simplify(), f);
        // absorption
        assert_eq!(any(vec![a.clone(), all(vec![a.clone(), b.clone()])]).simplify(), a);
        assert_eq!(all(vec![a.clone(), any(vec![b.clone(), a.clone()])]).simplify(), a);
        assert_eq!(any(vec![a.clone(), all(vec![a.clone().not(), b.clone()])]).simplify(), any(vec![a.clone(), b.clone()]));
        assert_eq!(all(vec![a.clone(), any(vec![a.clone().not(), b.clone()])]).simplify(), all(vec![a.clone(), b.clone()]));
        assert_eq!(
            any(vec![a.clone(), all(vec![a.clone().not(), b.clone().not(), c.clone()]), b.clone()]).simplify(),
            any(vec![a.clone(), c.clone(), b.clone()])
        );
        // nothing to do
        assert_eq!(any(vec![all(vec![a.clone(), b.clone()]), c.clone()]).simplify(), any(vec![all(vec![a.clone(), b.clone()]), c.clone()]));
        assert_eq!(any(vec![]).simplify(), f);
        assert_eq!(all(vec![]).simplify(), t);
    }

    #[test]
    fn pac_export() {
        let pac = sample().to_pac();
        assert!(pac.contains(r#"if ((isPlainHostName(host)) || (dnsDomainIs(host, ".corp"))) {"#), "{pac}");
        assert!(pac.contains(r#"timeRange(8, 18, "GMT")"#));
        assert!(pac.contains("pacman extension"));
        assert!(pac.contains(r#"return "HTTP a:3128; PROXY c:8080";"#), "{pac}");
        assert!(sample().decision.pretty().contains("CHAIN [HTTP a:3128 > SOCKS5 b:1080]"));
    }
}
