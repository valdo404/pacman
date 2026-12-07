//! Static analysis of PAC scripts.
//!
//! Translates the `FindProxyForURL` function of a PAC script into a
//! [`PacExpression`] decision tree. Only a declarative subset of JavaScript is
//! supported (if / else chains, returns of string literals and the well-known
//! PAC predicates). Scripts relying on variables, loops or arbitrary code are
//! rejected with [`AnalysisError::Unsupported`]: they can still be executed by
//! the runtime evaluator in [`crate::runtime`].

use crate::conditions::parse_condition;
use crate::logic::PacExpression;
use boa_engine::ast::declaration::Declaration;
use boa_engine::ast::expression::literal::LiteralKind;
use boa_engine::ast::scope::Scope;
use boa_engine::ast::statement::{If, Return};
use boa_engine::ast::{Expression, Statement, StatementListItem};
use boa_engine::interner::Interner;
use boa_parser::{Parser, Source};
use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum AnalysisError {
    Syntax(String),
    MissingFindProxyForURL,
    Unsupported(String),
}

impl fmt::Display for AnalysisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AnalysisError::Syntax(e) => write!(f, "syntax error: {e}"),
            AnalysisError::MissingFindProxyForURL => write!(f, "no FindProxyForURL function found"),
            AnalysisError::Unsupported(what) => write!(f, "not statically analyzable: {what}"),
        }
    }
}

impl std::error::Error for AnalysisError {}

type Result<T> = std::result::Result<T, AnalysisError>;

/// Parses a PAC script and builds the decision tree of `FindProxyForURL`.
pub fn analyze(source: &str) -> Result<PacExpression> {
    let mut interner = Interner::default();
    let script = Parser::new(Source::from_bytes(source.as_bytes()))
        .parse_script(&Scope::new_global(), &mut interner)
        .map_err(|e| AnalysisError::Syntax(e.to_string()))?;

    for item in script.statements().statements() {
        if let StatementListItem::Declaration(decl) = item {
            if let Declaration::FunctionDeclaration(function) = decl.as_ref() {
                if interner.resolve(function.name().sym()).map(|n| n.to_string()).as_deref()
                    == Some("FindProxyForURL")
                {
                    let statements = flatten(function.body().statements())?;
                    return sequence(&statements, &interner)?
                        .ok_or_else(|| AnalysisError::Unsupported("FindProxyForURL may not return".into()));
                }
            }
        }
    }
    Err(AnalysisError::MissingFindProxyForURL)
}

/// Keeps only statements; declarations (`var`, nested functions, ...) are not supported.
fn flatten(items: &[StatementListItem]) -> Result<Vec<&Statement>> {
    let mut out = Vec::new();
    for item in items {
        match item {
            StatementListItem::Statement(statement) => match statement.as_ref() {
                Statement::Empty => {}
                Statement::Block(block) => out.extend(flatten(block.statement_list().statements())?),
                other => out.push(other),
            },
            StatementListItem::Declaration(_) => {
                return Err(AnalysisError::Unsupported("declarations inside FindProxyForURL".into()))
            }
        }
    }
    Ok(out)
}

/// Translates a statement sequence. `None` means control may fall through the end.
fn sequence(statements: &[&Statement], interner: &Interner) -> Result<Option<PacExpression>> {
    let Some((first, rest)) = statements.split_first() else {
        return Ok(None);
    };
    match first {
        Statement::Return(ret) => parse_return(ret, interner).map(Some),
        Statement::If(if_stmt) => parse_if(if_stmt, rest, interner).map(Some),
        Statement::Block(block) => {
            let mut all = flatten(block.statement_list().statements())?;
            all.extend_from_slice(rest);
            sequence(&all, interner)
        }
        Statement::Empty => sequence(rest, interner),
        other => Err(AnalysisError::Unsupported(format!("statement {:?}", discriminant_name(other)))),
    }
}

fn branch(statement: &Statement, interner: &Interner) -> Result<Option<PacExpression>> {
    let items = [statement];
    let flat = match statement {
        Statement::Block(block) => flatten(block.statement_list().statements())?,
        _ => items.to_vec(),
    };
    sequence(&flat, interner)
}

fn parse_if(if_stmt: &If, rest: &[&Statement], interner: &Interner) -> Result<PacExpression> {
    let condition = parse_condition(if_stmt.cond(), interner)
        .ok_or_else(|| AnalysisError::Unsupported("condition".into()))?;
    let otherwise = match if_stmt.else_node() {
        Some(else_stmt) => match branch(else_stmt, interner)? {
            Some(expr) => Some(expr),
            None => sequence(rest, interner)?,
        },
        None => sequence(rest, interner)?,
    };
    let then = match branch(if_stmt.body(), interner)? {
        Some(expr) => expr,
        None => return Err(AnalysisError::Unsupported("if branch without return".into())),
    };
    Ok(PacExpression::Condition(Box::new(condition), Box::new(then), otherwise.map(Box::new)))
}

fn parse_return(ret: &Return, interner: &Interner) -> Result<PacExpression> {
    let unsupported = || AnalysisError::Unsupported("return value must be a string literal".into());
    match ret.target() {
        Some(Expression::Literal(lit)) => match lit.kind() {
            LiteralKind::String(sym) => {
                let value = interner.resolve(*sym).ok_or_else(unsupported)?.to_string();
                PacExpression::from_proxy_string(&value)
                    .ok_or_else(|| AnalysisError::Unsupported(format!("proxy string {value:?}")))
            }
            _ => Err(unsupported()),
        },
        _ => Err(unsupported()),
    }
}

fn discriminant_name(statement: &Statement) -> &'static str {
    match statement {
        Statement::Var(_) => "var",
        Statement::Expression(_) => "expression",
        Statement::Switch(_) => "switch",
        Statement::Throw(_) => "throw",
        Statement::Try(_) => "try",
        Statement::Labelled(_) => "label",
        Statement::Break(_) | Statement::Continue(_) => "break/continue",
        Statement::ForLoop(_) | Statement::ForInLoop(_) | Statement::ForOfLoop(_)
        | Statement::WhileLoop(_) | Statement::DoWhileLoop(_) => "loop",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conditions::{PacCondition, Protocol};
    use crate::logic::ToJs;
    use crate::proxy_types::ProxyType;

    fn generic(host: &str, port: u16) -> ProxyType {
        ProxyType::Generic { host: host.to_string(), port }
    }

    #[test]
    fn company_pac_file() {
        let pac = r#"
            function FindProxyForURL(url, host)
            {
                if (isPlainHostName(host) || dnsDomainIs(host, ".company.com"))
                    return "DIRECT";
                else
                    return "PROXY myproxy.company.com:8080; DIRECT";
            }
        "#;
        let expr = analyze(pac).unwrap();
        let PacExpression::Condition(condition, then, Some(otherwise)) = expr else {
            panic!("expected a condition with else branch");
        };
        assert_eq!(
            *condition,
            PacCondition::Or(
                Box::new(PacCondition::IsPlainHostName()),
                Box::new(PacCondition::DnsDomainIs(".company.com".into()))
            )
        );
        assert_eq!(*then, PacExpression::Proxy(ProxyType::Direct));
        assert_eq!(
            *otherwise,
            PacExpression::Proxy(ProxyType::ProxyFallbackChain(vec![generic("myproxy.company.com", 8080), ProxyType::Direct]))
        );
    }

    #[test]
    fn blocks_are_equivalent_to_single_statements() {
        let with_blocks = r#"
        function FindProxyForURL(url, host) {
            if (isPlainHostName(host) || dnsDomainIs(host, ".company.com")) {
                return "DIRECT";
            } else {
                return "PROXY myproxy.company.com:8080; DIRECT";
            }
        }"#;
        let without = r#"
        function FindProxyForURL(url, host) {
            if (isPlainHostName(host) || dnsDomainIs(host, ".company.com")) return "DIRECT";
            return "PROXY myproxy.company.com:8080; DIRECT";
        }"#;
        assert_eq!(analyze(with_blocks).unwrap(), analyze(without).unwrap());
    }

    #[test]
    fn else_if_chain() {
        let pac = r#"
    function FindProxyForURL(url, host)
    {
        if (isInNet(host, "10.0.1.0", "255.255.255.0")) {
            return "DIRECT";
        } else if (url.substring(0, 5) == "http:") {
            return "PROXY 10.0.1.1:3128";
        } else if (url.substring(0, 6) == "https:") {
            return "PROXY 10.0.1.1:3128";
        } else {
            return "DIRECT";
        }
    }
"#;
        let expected = PacExpression::Condition(
            Box::new(PacCondition::IpInNet("10.0.1.0".into(), "255.255.255.0".into())),
            Box::new(PacExpression::Proxy(ProxyType::Direct)),
            Some(Box::new(PacExpression::Condition(
                Box::new(PacCondition::UrlProtocol(Protocol::Http)),
                Box::new(PacExpression::Proxy(generic("10.0.1.1", 3128))),
                Some(Box::new(PacExpression::Condition(
                    Box::new(PacCondition::UrlProtocol(Protocol::Https)),
                    Box::new(PacExpression::Proxy(generic("10.0.1.1", 3128))),
                    Some(Box::new(PacExpression::Proxy(ProxyType::Direct))),
                ))),
            ))),
        );
        let expr = analyze(pac).unwrap();
        assert_eq!(expr, expected);
        // The generated JavaScript must be re-analyzable into the same tree.
        let js = format!("function FindProxyForURL(url, host) {{ {} }}", expr.to_js());
        assert_eq!(analyze(&js).unwrap(), expected);
    }

    #[test]
    fn sequential_ifs_without_else() {
        let pac = r#"
function FindProxyForURL(url, host) {
// If URL has no dots in host name, send traffic direct.
    if (isPlainHostName(host)) return "DIRECT";
// If specific URL needs to bypass proxy, send traffic direct.
    if (shExpMatch(url,"*bluecoat.com*") ||
     shExpMatch(url,"*cacheflow.com*"))
     return "DIRECT";
// If IP address is internal send direct.
     if (isInNet(host, "10.0.0.0", "255.0.0.0") ||
         isInNet(host, "172.16.0.0", "255.240.0.0") ||
         isInNet(host, "192.168.0.0", "255.255.0.0") ||
         isInNet(host, "216.52.23.0", "255.255.255.0") ||
         isInNet(host, "127.0.0.0", "255.255.255.0") ||
         isInNet(host, "192.41.79.240", "255.255.255.255"))
   return "DIRECT";
// All other traffic uses below proxies, in fail-over order.
      return "PROXY proxy.threatpulse.net:8080; DIRECT";
      return "PROXY 199.19.250.164:8080; DIRECT";
}
"#;
        let mut expr = analyze(pac).unwrap();
        let mut depth = 0;
        while let PacExpression::Condition(_, then, Some(otherwise)) = expr {
            assert_eq!(*then, PacExpression::Proxy(ProxyType::Direct));
            expr = *otherwise;
            depth += 1;
        }
        assert_eq!(depth, 3);
        // the unreachable second return is ignored
        assert_eq!(
            expr,
            PacExpression::Proxy(ProxyType::ProxyFallbackChain(vec![generic("proxy.threatpulse.net", 8080), ProxyType::Direct]))
        );
    }

    #[test]
    fn variables_are_not_analyzable() {
        let pac = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/complicated.pac")).unwrap();
        assert!(matches!(analyze(&pac), Err(AnalysisError::Unsupported(_))));
    }

    #[test]
    fn invalid_proxy_strings_are_rejected() {
        // templated placeholders are not valid proxy addresses
        let pac = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/variables.pac")).unwrap();
        assert!(matches!(analyze(&pac), Err(AnalysisError::Unsupported(_))));
    }

    #[test]
    fn missing_function() {
        assert_eq!(analyze("function foo() { return 1; }"), Err(AnalysisError::MissingFindProxyForURL));
        assert!(matches!(analyze("function ("), Err(AnalysisError::Syntax(_))));
    }

    /// The decision tree and the JavaScript runtime must agree.
    #[test]
    fn analysis_matches_runtime() {
        use crate::builtins::{FixedClock, StaticResolver};
        use crate::conditions::EvalContext;
        use crate::runtime::{find_proxy_once, parse_result, Environment};
        use chrono::{FixedOffset, TimeZone};
        use std::sync::Arc;

        let pac = r#"
        function FindProxyForURL(url, host) {
            if (isPlainHostName(host) || localHostOrDomainIs(host, "www.corp.example")) return "DIRECT";
            if (isInNet(host, "10.0.0.0", "255.0.0.0") || isInNet(myIpAddress(), "192.168.0.0", "255.255.0.0")) return "DIRECT";
            if (shExpMatch(url, "*://*.blocked.example/*")) return "PROXY sink.example:1";
            if (url.substring(0, 4) == "ftp:" || url.indexOf("/private/") >= 0) return "SOCKS5 socks.example:1080";
            if (weekdayRange("SAT", "SUN") && timeRange(8, 20)) return "PROXY weekend.example:3128";
            if (dateRange("DEC", 24, "DEC", 26) || !dnsDomainIs(host, ".example")) return "PROXY holiday.example:3128; DIRECT";
            return "PROXY default.example:3128; DIRECT";
        }"#;
        let tree = analyze(pac).unwrap();
        let mut resolver = StaticResolver::default();
        resolver.hosts.insert("db.example".into(), "10.4.4.4".parse().unwrap());
        resolver.my_ip = Some("172.16.0.5".parse().unwrap());
        let resolver = Arc::new(resolver);
        let tz = FixedOffset::east_opt(3600).unwrap();
        let instants = [
            tz.with_ymd_and_hms(2024, 12, 25, 9, 0, 0).unwrap(),
            tz.with_ymd_and_hms(2024, 6, 1, 9, 0, 0).unwrap(), // saturday
            tz.with_ymd_and_hms(2024, 6, 3, 22, 0, 0).unwrap(),
        ];
        let requests = [
            ("http://intranet/", "intranet"),
            ("http://www/", "www"),
            ("http://db.example/", "db.example"),
            ("https://a.blocked.example/x", "a.blocked.example"),
            ("ftp://files.example/", "files.example"),
            ("http://site.example/private/doc", "site.example"),
            ("http://site.example/", "site.example"),
            ("http://www.other.org/", "www.other.org"),
        ];
        for instant in instants {
            let clock = Arc::new(FixedClock(instant));
            let env = Environment { resolver: resolver.clone(), clock: clock.clone() };
            for (url, host) in requests {
                let ctx = EvalContext { url, host, resolver: resolver.as_ref(), clock: clock.as_ref() };
                let from_tree = tree.evaluate(&ctx).cloned().unwrap();
                let from_js = parse_result(&find_proxy_once(pac, env.clone(), url, host).unwrap()).unwrap();
                let from_tree = match from_tree {
                    ProxyType::ProxyFallbackChain(chain) => chain,
                    single => vec![single],
                };
                assert_eq!(from_tree, from_js, "{url} at {instant}");
            }
        }
    }
}
