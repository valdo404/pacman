use super::*;
use crate::builtins::{Clock, FixedClock, StaticResolver};
use crate::grammar::{Context, Indeterminate, Route};
use crate::runtime::{self, Environment};
use chrono::{FixedOffset, TimeZone};
use std::net::IpAddr;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Differential harness: the compiled rulebook must agree with the boa runtime.
// ---------------------------------------------------------------------------

const HOSTS: &[&str] = &[
    "localhost",
    "intranet",
    "www.example.com",
    "WWW.Example.COM",
    "example.com",
    "foo.corp.example.com",
    "bar.Corp.Example.com",
    "a.b.c.d.e.f",
    "10.1.2.3",
    "192.168.1.5",
    "172.16.0.1",
    "api.github.com",
    "github.com",
    "example.org",
    "unknown.invalid",
    "news.bbc.co.uk",
];

const PATHS: &[&str] = &["/", "/admin/index.html", "/Secure/x?q=1", "/download/file.zip"];
const SCHEMES: &[&str] = &["http", "https", "ftp", "ws"];

fn resolver() -> StaticResolver {
    let mut hosts = std::collections::HashMap::new();
    for (h, ip) in [
        ("www.example.com", "93.184.216.34"),
        ("example.com", "93.184.216.34"),
        ("intranet", "10.0.0.5"),
        ("localhost", "127.0.0.1"),
        ("foo.corp.example.com", "10.20.30.40"),
        ("bar.corp.example.com", "10.20.30.41"),
        ("api.github.com", "140.82.112.6"),
        ("github.com", "140.82.112.3"),
        ("news.bbc.co.uk", "212.58.244.1"),
    ] {
        hosts.insert(h.to_string(), ip.parse::<IpAddr>().unwrap());
    }
    StaticResolver { hosts, my_ip: Some("10.0.0.42".parse().unwrap()) }
}

fn clocks() -> Vec<FixedClock> {
    let tz = FixedOffset::east_opt(3600).unwrap();
    vec![
        FixedClock(tz.with_ymd_and_hms(2024, 1, 8, 10, 30, 0).unwrap()), // Monday morning
        FixedClock(tz.with_ymd_and_hms(2024, 6, 15, 23, 45, 0).unwrap()), // Saturday night
        FixedClock(tz.with_ymd_and_hms(2024, 12, 25, 7, 0, 0).unwrap()), // Wednesday, Christmas
    ]
}

fn runtime_routes(script: &mut runtime::Script, url: &str, host: &str) -> Option<Vec<Route>> {
    let raw = script.find_proxy_raw(url, host).ok()?;
    let proxies = runtime::parse_result(&raw).ok()?;
    Some(proxies.iter().flat_map(Route::from_proxy_type).collect())
}

fn tree_routes(
    book: &Rulebook,
    url: &str,
    host: &str,
    resolver: &StaticResolver,
    clock: &dyn Clock,
) -> Result<Option<Vec<Route>>, Indeterminate> {
    let ctx = Context { url, host, resolver, clock };
    Ok(book.decision.evaluate(&ctx)?.routes())
}

struct Report {
    checked: usize,
    indeterminate: usize,
}

/// Compares the compiled rulebook with the JavaScript runtime on the whole input grid.
fn differential(source: &str) -> Report {
    let book = compile(source).unwrap_or_else(|e| panic!("cannot compile: {e}\n{source}"));
    differential_book(source, &book)
}

fn differential_book(source: &str, book: &Rulebook) -> Report {
    let resolver = resolver();
    let mut report = Report { checked: 0, indeterminate: 0 };
    for clock in clocks() {
        let now = clock.0;
        let env = Environment { resolver: Arc::new(resolver.clone()), clock: Arc::new(FixedClock(now)) };
        let mut script = runtime::Script::new(source, env).unwrap_or_else(|e| panic!("runtime rejects script: {e}\n{source}"));
        for host in HOSTS {
            for scheme in SCHEMES {
                for path in PATHS {
                    let url = format!("{scheme}://{host}{path}");
                    match tree_routes(book, &url, host, &resolver, &clock) {
                        Ok(tree) => {
                            let js = runtime_routes(&mut script, &url, host);
                            assert_eq!(
                                tree,
                                js,
                                "disagreement for {url} at {now}\nscript:\n{source}\nrulebook:\n{}",
                                book.decision.pretty()
                            );
                            report.checked += 1;
                        }
                        Err(_) => report.indeterminate += 1,
                    }
                }
            }
        }
    }
    report
}

/// The script must compile to a fully static rulebook that agrees with the runtime everywhere.
fn assert_static(source: &str) -> Rulebook {
    let book = compile(source).unwrap_or_else(|e| panic!("cannot compile: {e}\n{source}"));
    assert!(book.is_static(), "expected a static rulebook for\n{source}\ngot\n{}", book.decision.pretty());
    let report = differential_book(source, &book);
    assert_eq!(report.indeterminate, 0);
    book
}

fn fpu(body: &str) -> String {
    format!("function FindProxyForURL(url, host) {{\n{body}\n}}")
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[test]
fn syntax_errors_are_reported_with_positions() {
    let err = compile("function FindProxyForURL(url, host) {\n  return \"DIRECT\"\n  if (\n}").unwrap_err();
    let CompileError::Syntax(errors) = &err else { panic!("{err:?}") };
    assert!(!errors.is_empty());
    assert!(errors[0].starts_with("4:") || errors[0].starts_with("3:"), "{errors:?}");
    assert!(err.to_string().starts_with("syntax error"));
}

#[test]
fn missing_entry_point() {
    assert_eq!(compile("function foo() { return 'DIRECT'; }").unwrap_err(), CompileError::MissingFindProxyForURL);
    assert_eq!(compile("var FindProxyForURL = 3;").unwrap_err(), CompileError::MissingFindProxyForURL);
    assert!(CompileError::MissingFindProxyForURL.to_string().contains("FindProxyForURL"));
}

// ---------------------------------------------------------------------------
// Basic constructs
// ---------------------------------------------------------------------------

#[test]
fn constant_results() {
    let book = assert_static(&fpu(r#"return "PROXY proxy.example.com:8080; DIRECT";"#));
    assert_eq!(book.decision.pretty().lines().count(), 1);
    assert_static(&fpu(r#"return "DIRECT";"#));
    assert_static(&fpu(r#"return "SOCKS5 s:1080; HTTPS h:443; HTTP p:80; SOCKS4 s4:1; SOCKS s:2";"#));
    // no return at all, empty string, null, undefined: DIRECT
    assert_static(&fpu(""));
    assert_static(&fpu(r#"return "";"#));
    assert_static(&fpu("return null;"));
    assert_static(&fpu("return undefined;"));
    assert_static(&fpu("return;"));
}

#[test]
fn invalid_results_are_kept() {
    let book = compile(&fpu(r#"return "GARBAGE here";"#)).unwrap();
    assert!(book.is_static());
    assert!(matches!(book.decision, Node::Invalid { .. }));
    differential(&fpu(r#"return "GARBAGE here";"#));
    differential(&fpu("return 42;"));
}

#[test]
fn builtins_on_host() {
    for cond in [
        "isPlainHostName(host)",
        r#"dnsDomainIs(host, ".example.com")"#,
        r#"dnsDomainIs(host, "example.com")"#,
        r#"localHostOrDomainIs(host, "www.example.com")"#,
        r#"localHostOrDomainIs(host, "intranet")"#,
        "dnsDomainLevels(host) > 2",
        "dnsDomainLevels(host) == 0",
        "1 < dnsDomainLevels(host)",
        r#"shExpMatch(host, "*.example.*")"#,
        r#"shExpMatch(url, "https://*")"#,
        r#"shExpMatch(url, "*/admin/*")"#,
        r#"shExpMatch(host, "10.?.*")"#,
        "isResolvable(host)",
        r#"isInNet(host, "10.0.0.0", "255.0.0.0")"#,
        r#"isInNet(dnsResolve(host), "93.184.0.0", "255.255.0.0")"#,
        r#"isInNet(myIpAddress(), "10.0.0.0", "255.255.255.0")"#,
        r#"isInNetEx(host, "10.0.0.0/8")"#,
        r#"dnsResolve(host) == "10.0.0.5""#,
        r#"myIpAddress() == "10.0.0.42""#,
        r#"weekdayRange("MON", "FRI")"#,
        r#"weekdayRange("SAT")"#,
        r#"timeRange(8, 18)"#,
        r#"timeRange(23, 30, 0, 0)"#,
        r#"dateRange("DEC")"#,
        r#"dateRange(1, "JAN", 2024, 30, "JUN", 2024)"#,
    ] {
        assert_static(&fpu(&format!(r#"if ({cond}) return "PROXY yes:1"; return "DIRECT";"#)));
    }
}

#[test]
fn string_operations() {
    for cond in [
        r#"host == "intranet""#,
        r#"host === "intranet""#,
        r#""intranet" != host"#,
        r#"host !== "localhost""#,
        r#"url.substring(0, 5) == "http:""#,
        r#"url.substr(0, 6) == "https:""#,
        r#"url.slice(0, 4) == "ftp:""#,
        r#"url.indexOf("/admin") != -1"#,
        r#"url.indexOf("/admin") >= 0"#,
        r#"url.indexOf("https") == 0"#,
        r#"host.indexOf("github") > -1"#,
        r#"url.startsWith("ws:")"#,
        r#"host.endsWith(".com")"#,
        r#"host.includes("corp")"#,
        r#"host.toLowerCase() == "www.example.com""#,
        r#"dnsDomainIs(host.toLowerCase(), ".example.com")"#,
        r#"url.toLowerCase().indexOf("secure") >= 0"#,
        r#"shExpMatch(host.toLowerCase(), "*.corp.*")"#,
        r#"host.toUpperCase() == "INTRANET""#,
        r#"/github\.com$/.test(host)"#,
        r#"host.match(/^10\./)"#,
        r#"host.length > 10"#,
        r#"host.length == 9"#,
        r#"url.length <= 20"#,
        r#"url.substring(4, 5) == "s""#,
        r#"url.substring(7) == "intranet/""#,
        r#"url.substr(5, 3) == "//w""#,
        r#"url.slice(4, 8) == "s://""#,
        r#"url.charAt(4) == ":""#,
        r#"url.substring(8, 0) == "https://""#,
        r#"host.substring(3, 3) == """#,
        r#"host.substring(20) == """#,
        r#"host.substring(4, 40) == "example.com""#,
        r#"host.substring(4, 40)"#,
        r#"url.substring(0, 3) == "ws:""#,
        r#"url.substring(0, 100) == "ftp://github.com/""#,
        r#"`${host}` == "github.com""#,
        r#"dnsResolve(host).length > 3"#,
        // truthiness of request dependent values
        "url",
        "host.toLowerCase()",
        "myIpAddress()",
        "dnsResolve(host)",
        "host.length",
        "url.indexOf('x')",
        "url.indexOf('')",
        "dnsDomainLevels(host)",
        "url.substring(3)",
        "url.substring(30)",
        "host.substring(2, 2)",
        // comparisons with constants of other types
        "dnsResolve(host) == null",
        "dnsResolve(host) === null",
        "dnsResolve(host) == undefined",
        "dnsResolve(host) != '10.0.0.5'",
        "isPlainHostName(host) == 1",
        "isPlainHostName(host) == 0",
        "(host == 'intranet') == 'x'",
        "(host == 'intranet') === true",
        "host == null",
        "url.substring(0, 4) == undefined",
        "[] == null",
        "host.length != 9",
        "host.length < 9.5",
        "host.length >= 10.2",
        "host.length == 7.5",
        "host.length === NaN",
        "url.indexOf('/') > 0",
        "url.indexOf('/') < 0",
        "url.indexOf('//') != 0.5",
        "dnsDomainLevels(host) < 1.5",
        "dnsDomainLevels(host) > 0.5",
        "dnsDomainLevels(host) == 0.5",
        "dnsDomainLevels(host) != NaN",
        "2 > dnsDomainLevels(host)",
        "-1 == url.indexOf('admin')",
        "url.charAt(0) == 'h'",
        "url.substring(0, 0) == ''",
        "url.substring(0, 4) == 'ftp:/'",
        "host.substring(0) == 'intranet'",
        "url.slice(0, 5) == 'http:'",
        "url.substr(0) == url",
        "(isPlainHostName(host) ? 1 : 2) > 1",
        "typeof (isPlainHostName(host) ? 'a' : 'b') == 'string'",
    ] {
        differential(&fpu(&format!(r#"if ({cond}) return "PROXY yes:1"; return "DIRECT";"#)));
    }
}

#[test]
fn boolean_operators() {
    for cond in [
        r#"isPlainHostName(host) || dnsDomainIs(host, ".corp.example.com")"#,
        r#"!isPlainHostName(host) && !isResolvable(host)"#,
        r#"!(isPlainHostName(host) || host == "localhost")"#,
        r#"(isPlainHostName(host) && host != "intranet") || shExpMatch(url, "ftp:*")"#,
        r#"true && isPlainHostName(host)"#,
        r#"false || isPlainHostName(host)"#,
        r#"!!isPlainHostName(host)"#,
    ] {
        assert_static(&fpu(&format!(r#"if ({cond}) return "PROXY yes:1"; else return "DIRECT";"#)));
    }
}

#[test]
fn ternaries_and_value_expressions() {
    assert_static(&fpu(r#"return isPlainHostName(host) ? "DIRECT" : "PROXY p:1";"#));
    assert_static(&fpu(r#"return (isPlainHostName(host) ? "PROXY a:1" : "PROXY b:2") + "; DIRECT";"#));
    assert_static(&fpu(r#"var p = isPlainHostName(host) ? "a" : "b"; return "PROXY " + p + ":3128";"#));
    assert_static(&fpu(r#"return isPlainHostName(host) && "DIRECT" || "PROXY p:1";"#));
    assert_static(&fpu(r#"var x = dnsDomainIs(host, ".com"); if (x) return "PROXY c:1"; return "DIRECT";"#));
    assert_static(&fpu(r#"var proxy = "PROXY p:1"; if (dnsDomainIs(host, ".org")) proxy = "PROXY o:2"; return proxy;"#));
    assert_static(&fpu(r#"var s = "PROXY "; s += "p:1"; return s;"#));
    assert_static(&fpu(r#"return `PROXY ${isPlainHostName(host) ? "a" : "b"}:1`;"#));
}

#[test]
fn variables_and_constants() {
    assert_static(
        r#"
        var PROXY = "PROXY proxy.corp:3128";
        var DIRECT = "DIRECT";
        const BYPASS = [".example.com", ".github.com"];
        let fallback = PROXY + "; " + DIRECT;
        function FindProxyForURL(url, host) {
            if (isPlainHostName(host)) return DIRECT;
            return fallback;
        }"#,
    );
    // reassigned globals
    assert_static(
        r#"
        var p = "PROXY a:1";
        p = "PROXY b:2";
        function FindProxyForURL(url, host) { return p; }"#,
    );
    // scoping: the inner `let` does not leak
    assert_static(&fpu(r#"let p = "PROXY a:1"; { let p = "PROXY b:2"; } return p;"#));
    // var hoisting
    assert_static(&fpu(r#"if (isPlainHostName(host)) { var p = "DIRECT"; } else { p = "PROXY x:1"; } return p;"#));
}

#[test]
fn helper_functions_are_inlined() {
    assert_static(
        r#"
        function isInternal(h) {
            return isPlainHostName(h) || dnsDomainIs(h, ".corp.example.com") || isInNet(h, "10.0.0.0", "255.0.0.0");
        }
        function proxyFor(kind) { return kind == "s" ? "HTTPS secure:443" : "PROXY plain:3128"; }
        function FindProxyForURL(url, host) {
            if (isInternal(host)) return "DIRECT";
            return proxyFor(url.substring(0, 6) == "https:" ? "s" : "p") + "; DIRECT";
        }"#,
    );
    // function expressions, arrows, recursion with a static bound
    assert_static(
        r#"
        var check = function (h) { return dnsDomainIs(h, ".org"); };
        var sq = (x) => x * x;
        function fact(n) { return n <= 1 ? 1 : n * fact(n - 1); }
        function FindProxyForURL(url, host) {
            if (check(host)) return "PROXY org:" + sq(fact(3));
            return "DIRECT";
        }"#,
    );
    // nested function declaration and closure
    assert_static(
        r#"
        function FindProxyForURL(url, host) {
            var suffix = ".example.com";
            function inside(h) { return dnsDomainIs(h, suffix); }
            return inside(host) ? "PROXY in:1" : "DIRECT";
        }"#,
    );
}

#[test]
fn loops_over_constant_arrays() {
    assert_static(
        r#"
        var bypass = ["*.example.com", "*.github.com", "localhost", "10.*"];
        function FindProxyForURL(url, host) {
            for (var i = 0; i < bypass.length; i++) {
                if (shExpMatch(host, bypass[i])) return "DIRECT";
            }
            return "PROXY p:1";
        }"#,
    );
    assert_static(
        r#"
        var nets = [["10.0.0.0", "255.0.0.0"], ["192.168.0.0", "255.255.0.0"], ["172.16.0.0", "255.240.0.0"]];
        function FindProxyForURL(url, host) {
            var ip = dnsResolve(host);
            for (var n of nets) if (isInNet(ip, n[0], n[1])) return "DIRECT";
            return "PROXY p:1";
        }"#,
    );
    assert_static(
        r#"
        var routes = { ".corp.example.com": "PROXY corp:1", ".github.com": "PROXY gh:2" };
        function FindProxyForURL(url, host) {
            for (var suffix in routes) {
                if (dnsDomainIs(host, suffix)) return routes[suffix];
            }
            return "DIRECT";
        }"#,
    );
    assert_static(
        r#"
        function FindProxyForURL(url, host) {
            var domains = ["a.com", "b.com", "example.com"];
            var i = 0;
            while (i < domains.length) {
                if (domains[i] == "b.com") { i++; continue; }
                if (dnsDomainIs(host, domains[i])) break;
                i++;
            }
            if (i < domains.length) return "PROXY found:" + i;
            do { i--; } while (i > 10);
            return "DIRECT";
        }"#,
    );
    assert_static(
        r#"
        var list = ["github.com", "example.org"];
        function FindProxyForURL(url, host) {
            var found = false;
            list.forEach(function (d) { if (dnsDomainIs(host, d)) found = true; });
            return found ? "PROXY f:1" : "DIRECT";
        }"#,
    );
    assert_static(
        r#"
        var list = ["github.com", "example.org", "corp.example.com"];
        function FindProxyForURL(url, host) {
            if (list.some(function (d) { return dnsDomainIs(host, d); })) return "PROXY some:1";
            if (list.every((d) => !shExpMatch(host, "*" + d))) return "DIRECT";
            var hit = list.find((d) => host.endsWith(d));
            var at = list.findIndex((d) => host == d);
            var upper = list.map((d) => d.toUpperCase()).filter((d) => d.length > 10);
            return "PROXY " + (hit ? "found" : "none") + at + upper.length + ":1";
        }"#,
    );
}

#[test]
fn loops_depending_on_the_request_are_opaque() {
    let source = fpu(r#"var n = 0; while (more(host, n)) { n++; } return n > 10 ? "PROXY long:1" : "DIRECT";"#);
    let book = compile(&source).unwrap();
    assert!(!book.is_static());
    assert!(!book.diagnostics.is_empty());
    let report = differential(&source);
    assert!(report.indeterminate > 0);
}

#[test]
fn loops_with_request_dependent_conditions() {
    assert_static(&fpu(r#"var i = 0; while (i < 5 && dnsDomainLevels(host) > i) i++; return "PROXY l" + i + ":1";"#));
    assert_static(&fpu(r#"for (var i = 0; i < 12 && i < host.length; i++) {} return i > 10 ? "PROXY long:1" : "DIRECT";"#));
    assert_static(&fpu(r#"var n = 0; do { n++; } while (n < 3 && !isPlainHostName(host)); return "PROXY n" + n + ":1";"#));
    // too many symbolic iterations: opaque
    let book = compile(&fpu(r#"var i = 0; while (url.length > i) i++; return "PROXY l:" + i;"#)).unwrap();
    assert!(!book.is_static());
}

#[test]
fn global_code_depending_on_the_environment() {
    let source = r#"
        var office = isInNet(myIpAddress(), "10.0.0.0", "255.0.0.0");
        if (!office) { [0].sort(function () {}); }
        function FindProxyForURL(url, host) { return office ? "PROXY office:3128" : "DIRECT"; }
    "#;
    let book = compile(source).unwrap();
    assert!(!book.is_static());
    // the office branch is decided, the other one is not
    let report = differential_book(source, &book);
    assert!(report.checked > 0);
}

#[test]
fn switch_statements() {
    assert_static(&fpu(r#"
        switch (host) {
            case "intranet": return "DIRECT";
            case "localhost":
            case "127.0.0.1": return "DIRECT";
            case "github.com": { var p = "PROXY gh:1"; return p; }
            default: break;
        }
        switch (url.substring(0, 4)) {
            case "ftp:": return "PROXY ftp:21";
            case "http":
                if (url.substring(4, 5) == "s") return "HTTPS sec:443";
                // fall through
            default:
                return "PROXY plain:80";
        }"#));
    // default in the middle
    assert_static(&fpu(r#"
        var r = "";
        switch (dnsDomainLevels(host)) {
            case 0: r = "DIRECT"; break;
            default: r = "PROXY many:1"; break;
            case 1: r = "PROXY one:1";
        }
        return r;"#));
}

#[test]
fn exceptions_and_unsupported_code() {
    // try/catch around static code
    differential(&fpu(r#"try { return isPlainHostName(host) ? "DIRECT" : "PROXY p:1"; } catch (e) { return "DIRECT"; }"#));
    // unknown functions make the rulebook opaque but evaluation still works elsewhere
    let source = fpu(r#"if (isPlainHostName(host)) return "DIRECT"; return pickProxy(host);"#);
    let book = compile(&source).unwrap();
    assert!(!book.is_static());
    assert!(book.decision.pretty().contains("pickProxy"));
    let resolver = resolver();
    let clock = &clocks()[0];
    assert_eq!(tree_routes(&book, "http://intranet/", "intranet", &resolver, clock).unwrap(), Some(vec![Route::Direct]));
    assert!(tree_routes(&book, "http://a.com/", "a.com", &resolver, clock).is_err());

    for body in [
        r#"return eval("'DIRECT'");"#,
        r#"var d = new Date(); return d.getHours() > 12 ? "DIRECT" : "PROXY p:1";"#,
        r#"if (Math.random() > 0.5) return "DIRECT"; return "PROXY p:1";"#,
        r#"throw "boom";"#,
    ] {
        let book = compile(&fpu(body)).unwrap();
        assert!(!book.is_static(), "{body}");
    }
}

#[test]
fn unknown_side_effects_are_never_ignored() {
    for body in [
        // an unsupported method receiving a callback may change anything
        r#"var found = false; [1, 2].sort(function (a, b) { found = true; return a - b; }); return found ? "PROXY f:1" : "DIRECT";"#,
        // unsupported mutation of an array
        r#"var l = ["a"]; l.push(host); return l.length > 1 ? "PROXY f:1" : "DIRECT";"#,
        r#"var o = { l: [] }; o.l.push(1); return o.l.length ? "PROXY f:1" : "DIRECT";"#,
        // eval may assign local variables
        r#"var p = "DIRECT"; eval("p = 'PROXY e:1'"); return p;"#,
        // a helper that throws
        r#"function f() { throw "x"; } var p = "DIRECT"; f(); return p;"#,
    ] {
        let source = fpu(body);
        let book = compile(&source).unwrap();
        assert!(!book.is_static(), "{body}\n{}", book.decision.pretty());
        differential_book(&source, &book);
    }
    // global code with unknown effects: the whole decision is opaque
    let book =
        compile(r#"var p = "DIRECT"; [0].sort(function () { p = "PROXY x:1"; }); function FindProxyForURL(url, host) { return p; }"#)
            .unwrap();
    assert!(matches!(book.decision, Node::Opaque { .. }), "{}", book.decision.pretty());
}

#[test]
fn ported_structural_cases() {
    use crate::grammar::{Hop, ProxyKind};
    let proxy = |host: &str, port| Route::Proxy { hop: Hop { kind: ProxyKind::Proxy, host: host.into(), port, auth: None } };
    let ret = |routes: Vec<Route>| Box::new(Node::Return { routes });

    let company = assert_static(
        r#"
        function FindProxyForURL(url, host)
        {
            if (isPlainHostName(host) || dnsDomainIs(host, ".company.com"))
                return "DIRECT";
            else
                return "PROXY myproxy.company.com:8080; DIRECT";
        }"#,
    );
    assert_eq!(
        company.decision,
        Node::If {
            condition: Condition::Any {
                conditions: vec![
                    Condition::IsPlainHostName { subject: Subject::Host },
                    Condition::DnsDomainIs { subject: Subject::Host, domain: ".company.com".into() },
                ]
            },
            then: ret(vec![Route::Direct]),
            otherwise: ret(vec![proxy("myproxy.company.com", 8080), Route::Direct]),
        }
    );
    let without_blocks = compile(
        r#"
        function FindProxyForURL(url, host) {
            if (isPlainHostName(host) || dnsDomainIs(host, ".company.com")) return "DIRECT";
            return "PROXY myproxy.company.com:8080; DIRECT";
        }"#,
    )
    .unwrap();
    assert_eq!(without_blocks.decision, company.decision);

    let chain = assert_static(
        r#"
        function FindProxyForURL(url, host) {
            if (isInNet(host, "10.0.1.0", "255.255.255.0")) {
                return "DIRECT";
            } else if (url.substring(0, 5) == "http:") {
                return "PROXY 10.0.1.1:3128";
            } else if (url.substring(0, 6) == "https:") {
                return "PROXY 10.0.1.1:3128";
            } else {
                return "DIRECT";
            }
        }"#,
    );
    // the two proxy branches are merged
    assert_eq!(
        chain.decision,
        Node::If {
            condition: Condition::InNet { subject: Subject::Host, pattern: "10.0.1.0".into(), mask: "255.255.255.0".into() },
            then: ret(vec![Route::Direct]),
            otherwise: Box::new(Node::If {
                condition: Condition::Any {
                    conditions: vec![
                        Condition::StartsWith { subject: Subject::Url, value: "http:".into() },
                        Condition::StartsWith { subject: Subject::Url, value: "https:".into() },
                    ]
                },
                then: ret(vec![proxy("10.0.1.1", 3128)]),
                otherwise: ret(vec![Route::Direct]),
            }),
        }
    );

    let sequential = assert_static(
        r#"
        function FindProxyForURL(url, host) {
            if (isPlainHostName(host)) return "DIRECT";
            if (shExpMatch(url,"*bluecoat.com*") || shExpMatch(url,"*cacheflow.com*")) return "DIRECT";
            if (isInNet(host, "10.0.0.0", "255.0.0.0") ||
                isInNet(host, "172.16.0.0", "255.240.0.0") ||
                isInNet(host, "192.168.0.0", "255.255.0.0"))
                return "DIRECT";
            return "PROXY proxy.threatpulse.net:8080; DIRECT";
            return "PROXY 199.19.250.164:8080; DIRECT";
        }"#,
    );
    // consecutive tests leading to the same result are merged into one
    let Node::If { condition: Condition::Any { conditions }, then, otherwise } = &sequential.decision else {
        panic!("{}", sequential.decision.pretty())
    };
    assert_eq!(conditions.len(), 6);
    assert_eq!(**then, Node::Return { routes: vec![Route::Direct] });
    assert_eq!(**otherwise, Node::Return { routes: vec![proxy("proxy.threatpulse.net", 8080), Route::Direct] });

    // templated placeholders are not valid proxy addresses
    let variables = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/variables.pac")).unwrap();
    let book = compile(&variables).unwrap();
    assert!(book.decision.pretty().contains("INVALID"), "{}", book.decision.pretty());
}

#[test]
fn unreachable_code_and_early_returns() {
    assert_static(&fpu(r#"return "DIRECT"; return "PROXY never:1";"#));
    assert_static(&fpu(r#"if (true) return "PROXY a:1"; else return "PROXY b:2";"#));
    assert_static(&fpu(r#"if (0) { return "PROXY a:1"; } return "DIRECT";"#));
    assert_static(&fpu(r#"
        if (isPlainHostName(host)) {
            if (host == "intranet") return "PROXY i:1";
        } else if (dnsDomainIs(host, ".com")) {
            return "PROXY c:1";
        }
        return "DIRECT";"#));
}

#[test]
fn no_duplication_of_continuations() {
    // Each `if` without a return must not duplicate the rest of the function.
    let mut body = String::from("var p = \"DIRECT\";\n");
    for i in 0..30 {
        body.push_str(&format!("if (dnsDomainIs(host, \".d{i}.com\")) p = \"PROXY p{i}:1\";\n"));
    }
    body.push_str("return p;");
    let book = compile(&fpu(&body)).unwrap();
    assert!(book.is_static());
    assert!(book.decision.size() < 10_000, "tree too large: {}", book.decision.size());

    // Long `||` / `&&` chains must stay linear.
    let tests: Vec<String> = (0..60).map(|i| format!("dnsDomainIs(host, \".d{i}.com\")")).collect();
    for operator in [" || ", " && "] {
        let source = fpu(&format!("if ({}) return \"PROXY p:1\"; return \"DIRECT\";", tests.join(operator)));
        let book = assert_static(&source);
        assert!(book.to_json().len() < 20_000, "{} bytes", book.to_json().len());
    }
}

// ---------------------------------------------------------------------------
// Realistic corpus
// ---------------------------------------------------------------------------

#[test]
fn examples_directory() {
    for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/examples")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("pac") {
            continue;
        }
        let source = std::fs::read_to_string(&path).unwrap();
        let book = compile(&source).unwrap();
        let report = differential_book(&source, &book);
        assert!(report.checked > 0, "{}: nothing could be decided statically", path.display());
        // complicated.pac builds a glob from dnsResolve(host): only that test stays opaque.
        if !path.ends_with("complicated.pac") {
            assert!(book.is_static(), "{}:\n{}", path.display(), book.decision.pretty());
        }
    }
}

const CORPORATE: &str = r#"
// Typical corporate PAC file
var proxy = "PROXY proxy1.corp.example.com:8080; PROXY proxy2.corp.example.com:8080; DIRECT";
var direct = "DIRECT";

var internalDomains = [".corp.example.com", ".intra.example.com", ".local"];
var directHosts = ["github.com", "api.github.com"];

function isInternal(host) {
    if (isPlainHostName(host)) return true;
    for (var i = 0; i < internalDomains.length; i++) {
        if (dnsDomainIs(host, internalDomains[i])) return true;
    }
    return false;
}

function FindProxyForURL(url, host) {
    host = host.toLowerCase();
    if (isInternal(host)) return direct;
    if (shExpMatch(host, "*.example.org") || host == "example.org") return "PROXY dmz.example.com:3128";
    for (var j in directHosts) {
        if (host == directHosts[j]) return direct;
    }
    var ip = dnsResolve(host);
    if (isInNet(ip, "10.0.0.0", "255.0.0.0") ||
        isInNet(ip, "172.16.0.0", "255.240.0.0") ||
        isInNet(ip, "192.168.0.0", "255.255.0.0") ||
        isInNet(ip, "127.0.0.0", "255.0.0.0"))
        return direct;
    if (url.substring(0, 4) == "ftp:") return "PROXY ftp-proxy.corp.example.com:2121";
    if (weekdayRange("SAT", "SUN") || !timeRange(7, 20)) return "PROXY night.corp.example.com:8080; " + direct;
    return proxy;
}
"#;

const SCHOOL: &str = r#"
function FindProxyForURL(url, host) {
    var lhost = host.toLowerCase();
    var blocked = ["*.facebook.com", "*.tiktok.com", "*games*"];
    for (var b = 0; b < blocked.length; b++)
        if (shExpMatch(lhost, blocked[b])) return "PROXY 127.0.0.1:9";
    switch (true) {
        case dnsDomainIs(lhost, ".bbc.co.uk"):
            return "PROXY news.school:3128";
        case isInNet(myIpAddress(), "10.0.0.0", "255.255.255.0"):
            return "PROXY lab.school:3128; DIRECT";
    }
    var levels = dnsDomainLevels(lhost);
    if (levels >= 4) return "SOCKS5 deep.school:1080";
    return url.indexOf("https://") === 0 ? "HTTPS secure.school:443" : "PROXY web.school:3128";
}
"#;

const TABLE_DRIVEN: &str = r#"
var RULES = [
    { match: "*.corp.example.com", route: "DIRECT" },
    { match: "*.github.com",       route: "PROXY gh.example.com:3128" },
    { match: "10.*",               route: "DIRECT" },
];
var DEFAULT = "PROXY default.example.com:3128; DIRECT";

function route(host) {
    for (var k = 0; k < RULES.length; k++) {
        var rule = RULES[k];
        if (shExpMatch(host, rule.match)) return rule.route;
    }
    return null;
}

function FindProxyForURL(url, host) {
    var r = route(host);
    if (r != null) return r;
    if (!isResolvable(host)) return "DIRECT";
    return DEFAULT;
}
"#;

#[test]
fn realistic_corpus_is_static_and_correct() {
    for source in [CORPORATE, SCHOOL, TABLE_DRIVEN] {
        assert_static(source);
    }
}

// ---------------------------------------------------------------------------
// Grammar round trips
// ---------------------------------------------------------------------------

#[test]
fn rulebook_json_round_trip() {
    for source in [CORPORATE, SCHOOL, TABLE_DRIVEN] {
        let book = compile_with(source, &Options { embed_script: true }).unwrap();
        let source_info = book.source.as_ref().unwrap();
        assert_eq!(source_info.script.as_deref(), Some(source));
        assert_eq!(source_info.sha256.len(), 64);
        let json = book.to_json();
        let back = Rulebook::from_json(&json).unwrap();
        assert_eq!(back, book);
    }
    let book = compile(CORPORATE).unwrap();
    assert!(book.source.as_ref().map(|s| s.script.is_none()).unwrap_or(true));
}

#[test]
fn exported_pac_is_equivalent() {
    for source in [CORPORATE, SCHOOL, TABLE_DRIVEN] {
        let book = compile(source).unwrap();
        let exported = book.to_pac();
        // The exported script behaves like the original ...
        differential_book(&exported, &book);
        // ... and recompiles to an equivalent, static rulebook.
        let again = compile(&exported).unwrap();
        assert!(again.is_static());
        differential_book(source, &again);
    }
}

#[test]
fn opaque_parts_survive_export() {
    let source = fpu(r#"if (dnsDomainIs(host, ".com")) return "PROXY c:1"; return pick(host, url);"#);
    let book = compile(&source).unwrap();
    let exported = book.to_pac();
    assert!(exported.contains("pick(host, url)"), "{exported}");
}

// ---------------------------------------------------------------------------
// Random scripts
// ---------------------------------------------------------------------------

mod generated {
    use super::*;
    use proptest::prelude::*;

    fn condition() -> impl Strategy<Value = String> {
        let leaf = prop_oneof![
            Just("isPlainHostName(host)".to_string()),
            prop::sample::select(vec![".com", ".example.com", "example.com", ".corp.example.com", ".uk"])
                .prop_map(|d| format!(r#"dnsDomainIs(host, "{d}")"#)),
            prop::sample::select(vec!["*.example.*", "*github*", "10.*", "https:*", "*/admin/*", "ftp://*"])
                .prop_flat_map(|p| prop::sample::select(vec!["host", "url"]).prop_map(move |s| format!(r#"shExpMatch({s}, "{p}")"#))),
            (0..5u8, prop::sample::select(vec!["<", "<=", ">", ">=", "==", "!="]))
                .prop_map(|(n, op)| format!("dnsDomainLevels(host) {op} {n}")),
            prop::sample::select(vec!["10.0.0.0/255.0.0.0", "93.184.0.0/255.255.0.0", "140.82.0.0/255.255.0.0"]).prop_map(|n| {
                let (net, mask) = n.split_once('/').unwrap();
                format!(r#"isInNet(host, "{net}", "{mask}")"#)
            }),
            Just("isResolvable(host)".to_string()),
            prop::sample::select(vec!["intranet", "github.com", "WWW.Example.COM"]).prop_map(|h| format!(r#"host == "{h}""#)),
            prop::sample::select(vec!["/admin", "https", "zip"]).prop_map(|s| format!(r#"url.indexOf("{s}") >= 0"#)),
            prop::sample::select(vec!["http:", "https", "ftp:/"]).prop_map(|s| format!(r#"url.substring(0, {}) == "{s}""#, s.len())),
            prop::sample::select(vec![r#"weekdayRange("MON", "FRI")"#, "timeRange(9, 17)", r#"dateRange("DEC")"#]).prop_map(String::from),
            Just(r#"host.toLowerCase() == "www.example.com""#.to_string()),
        ];
        leaf.prop_recursive(3, 12, 2, |inner| {
            prop_oneof![
                inner.clone().prop_map(|c| format!("!({c})")),
                (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("({a} && {b})")),
                (inner.clone(), inner).prop_map(|(a, b)| format!("({a} || {b})")),
            ]
        })
    }

    fn result() -> impl Strategy<Value = String> {
        prop::sample::select(vec![
            r#""DIRECT""#,
            r#""PROXY a.example:3128""#,
            r#""PROXY b.example:8080; DIRECT""#,
            r#""SOCKS5 s.example:1080""#,
            r#""HTTPS h.example:443; PROXY a.example:3128""#,
            "null",
        ])
        .prop_map(String::from)
    }

    fn statement() -> impl Strategy<Value = String> {
        let leaf = prop_oneof![
            result().prop_map(|r| format!("return {r};")),
            result().prop_map(|r| format!("p = {r};")),
            (condition(), result(), result()).prop_map(|(c, a, b)| format!("p = {c} ? {a} : {b};")),
        ];
        leaf.prop_recursive(3, 16, 3, |inner| {
            prop_oneof![
                (condition(), inner.clone()).prop_map(|(c, s)| format!("if ({c}) {{ {s} }}")),
                (condition(), inner.clone(), inner.clone()).prop_map(|(c, a, b)| format!("if ({c}) {{ {a} }} else {{ {b} }}")),
                prop::collection::vec(inner, 1..4).prop_map(|v| v.join("\n")),
            ]
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, .. ProptestConfig::default() })]

        #[test]
        fn random_scripts_agree_with_runtime(statements in prop::collection::vec(statement(), 1..4)) {
            let source = fpu(&format!("var p = \"PROXY default:1\";\n{}\nreturn p;", statements.join("\n")));
            let book = compile(&source).unwrap();
            prop_assert!(book.is_static(), "not static:\n{}\n{}", source, book.decision.pretty());
            let report = differential_book(&source, &book);
            prop_assert_eq!(report.indeterminate, 0);
            // the JSON form decides the same way
            let back = Rulebook::from_json(&book.to_json()).unwrap();
            prop_assert_eq!(&back, &book);
        }
    }
}

// ---------------------------------------------------------------------------
// Compile-time evaluation: values must match the JavaScript engine exactly.
// ---------------------------------------------------------------------------

/// Compiles `return "" + (expression)` and returns the folded string, or `None` if the
/// expression was not evaluated at compile time.
fn folded(expression: &str) -> Option<String> {
    let book = compile(&fpu(&format!("return '' + ({expression});"))).unwrap();
    match book.decision {
        Node::Invalid { result } => Some(result),
        Node::Undecided => Some(String::new()),
        Node::Return { routes } => Some(routes.iter().map(|r| r.to_string()).collect::<Vec<_>>().join("; ")),
        _ => None,
    }
}

fn evaluated(expression: &str) -> String {
    let env = Environment { resolver: Arc::new(resolver()), clock: Arc::new(FixedClock(clocks()[0].0)) };
    let mut script = runtime::Script::new(&fpu(&format!("return '' + ({expression});")), env).unwrap();
    script.find_proxy_raw("http://www.example.com/", "www.example.com").unwrap()
}

#[test]
fn constant_folding_matches_javascript() {
    let expressions = [
        // numbers and conversions
        "1 + 2",
        "'3' * '4'",
        "10 / 4",
        "10 % 3",
        "7 - '2'",
        "-'5'",
        "+''",
        "+' 12 '",
        "+'0x1F'",
        "+'1e3'",
        "+'abc'",
        "1 / 0",
        "-1 / 0",
        "0 / 0",
        "true + 1",
        "null + 1",
        "undefined + 1",
        "[] + 1",
        "[1, 2] + ''",
        "[1, [2, 3]] + ''",
        "({}) + ''",
        "1.5 + ''",
        "0.1 + 0.2",
        "1e21",
        "1e-7",
        "123456789012",
        "-0",
        "-1.5",
        "2e-3",
        "1.25e+30",
        "Infinity",
        "NaN",
        "-'-3'",
        "+true",
        "+null",
        "+undefined",
        "+[]",
        "+'  '",
        // equality and comparisons
        "null == undefined",
        "null === undefined",
        "1 == '1'",
        "1 === '1'",
        "0 == ''",
        "'a' < 'b'",
        "'B' < 'a'",
        "2 < '10'",
        "'2' < '10'",
        "NaN < 1",
        "1 <= 1",
        "null >= 0",
        "true == 1",
        "NaN == NaN",
        "'1' != 1",
        "'1' !== 1",
        "null == 0",
        "undefined == false",
        "'' == false",
        "3 > 2 > 1",
        // operators
        "(1, 2, 3)",
        "1 ? 'a' : 'b'",
        "0 || 'x'",
        "'' && 'y'",
        "null ?? 'z'",
        "0 ?? 'z'",
        "!0",
        "!''",
        "!'a'",
        "!!NaN",
        "void 0",
        "typeof 1",
        "typeof 'a'",
        "typeof null",
        "typeof undefined",
        "typeof []",
        "typeof {}",
        "typeof function () {}",
        "typeof isPlainHostName",
        "typeof notDefined",
        "typeof host",
        "typeof url.length",
        "typeof (host == 'a')",
        "typeof (host ? 1 : 2)",
        "`a${1 + 1}b`",
        "`${[1, 2]}`",
        // arrays and objects
        "[null, undefined, 3].join('-')",
        "[1, 2, 3].indexOf(2)",
        "[1, 2].includes(3)",
        "[1].concat([2, 3], 4).join()",
        "'abc'.length",
        "'abc'[1]",
        "'abc'[5]",
        "[1, 2, 3][1]",
        "[1, 2, 3].length",
        "[1, , 3].length",
        "({ a: 1, 'b': 2, 3: 'c' })[3]",
        "({ a: { b: 'deep' } }).a.b",
        "({ a: 1 }).zz",
        // strings
        "'  a b '.trim()",
        "'ABC'.toLowerCase()",
        "'abc'.toUpperCase()",
        "'hello'.indexOf('l')",
        "'hello'.indexOf('l', 3)",
        "'hello'.lastIndexOf('l')",
        "'hello'.charAt(1)",
        "'hello'.charAt(9)",
        "'hello'.substring(3, 1)",
        "'hello'.substring(-2)",
        "'hello'.substring(2)",
        "'hello'.slice(-3)",
        "'hello'.slice(1, -1)",
        "'hello'.slice(3, 1)",
        "'hello'.substr(-3, 2)",
        "'hello'.substr(1)",
        "'hello'.substr(1, 0)",
        "'a,b,,c'.split(',')",
        "'abc'.split('')",
        "'abc'.split()",
        "'a-b-c'.replace('-', '+')",
        "'ab'.concat('cd', 1)",
        "'abc'.startsWith('ab')",
        "'abc'.endsWith('bc')",
        "'abc'.includes('d')",
        "'x'.toString()",
        // PAC functions on constants
        "convert_addr('10.0.0.1')",
        "isPlainHostName('a.b')",
        "dnsDomainLevels('a.b.c')",
        "dnsDomainIs('a.b.com', '.b.com')",
        "localHostOrDomainIs('www', 'www.x.com')",
        "shExpMatch('abc', 'a*')",
        "isInNet('10.1.2.3', '10.0.0.0', '255.0.0.0')",
        "isInNetEx('10.1.2.3', '10.0.0.0/8')",
        "isResolvable('1.2.3.4')",
        "dnsResolve('1.2.3.4')",
        "alert('x')",
        // functions, scopes and statements
        "(function () { var a = 1; a += 2; a -= 1; a *= 3; a /= 2; a %= 2; return a; })()",
        "(function (a, b) { return b; })(1)",
        "(() => { let s = 0; for (let i = 0; i < 5; i++) s += i; return s; })()",
        "(function f(n) { return n ? n + f(n - 1) : 0; })(4)",
        "(function () { var x; x ||= 'a'; var y = 1; y &&= 2; var z = null; z ??= 3; return x + y + z; })()",
        "(function () { var s = ''; for (var c of 'abc') s = c + s; return s; })()",
        "(function () { var s = ''; for (var k in 'ab') s += k; for (var j in [5, 6]) s += j; return s; })()",
        "(function () { var i = 0; do { i++; } while (i < 3); return i; })()",
        "(function () { switch (3) { case 1: return 'a'; case 3: return 'c'; } })()",
        "(function () { var a = 1; { let a = 2; } return a; })()",
        "(function () { return typeof g; function g() {} })()",
        "(function () { var i = 10, j = i++ + ++i; return i + ':' + j; })()",
        "(function () { var n = 0; while (true) { if (++n > 4) break; } return n; })()",
        "(function () { var t = 0; for (var i = 0; i < 4; i++) { if (i % 2) continue; t += i; } return t; })()",
        "[3, 1, 2].map(function (x) { return x * 2; }).join(':')",
        "[1, 2, 3].filter((x) => x > 1).length",
        "[1, 2, 3].some((x) => x > 2)",
        "[1, 2, 3].every((x) => x > 2)",
        "[1, 2, 3].find((x) => x > 1)",
        "[1, 2, 3].findIndex((x) => x > 5)",
        "(function () { var r = []; [1, 2].forEach(function (x, i, all) { r = r.concat([x + i + all.length]); }); return r; })()",
    ];
    let mut opaque = Vec::new();
    for expression in expressions {
        match folded(expression) {
            Some(value) => {
                let js = evaluated(expression);
                // "undefined", "null" and "" all mean "no decision"
                let js = if js == "undefined" || js == "null" { String::new() } else { js };
                assert_eq!(value, js, "{expression}");
            }
            None => opaque.push(expression),
        }
    }
    assert!(opaque.is_empty(), "not folded: {opaque:?}");
}

#[test]
fn unsupported_constructs_are_opaque() {
    for body in [
        "var [a, b] = [1, 2]; return a;",
        "var { a } = { a: 1 }; return a;",
        "for (var [a] of [[1]]) {} return 'DIRECT';",
        "outer: for (;;) { break outer; } return 'DIRECT';",
        "with ({}) { } return 'DIRECT';",
        "class A {} return 'DIRECT';",
        "var x = [...[1]]; return x;",
        "var o = { ...{} }; return o;",
        "var o = { get a() { return 1; } }; return o.a;",
        "var o = { [host]: 1 }; return o;",
        "return Math.max(1, 2);",
        "return pick(...[host]);",
        "function f(...r) { return r; } return f(1);",
        "function f({ a }) { return a; } return f({});",
        "return (1)();",
        "return host - 1;",
        "return url < host;",
        "return host == url;",
        "return [host] == 1;",
        "return dnsResolve(host).toUpperCase();",
        "return url.substring(host.length);",
        "return url.substring(-1, 3) == 'x';",
        "return url.substring(1, 3) == '*x';",
        "return url.indexOf(host) == 0;",
        "return url.indexOf('/') == 4;",
        "return host.split('.');",
        "return host.trim();",
        "return [1].filter((x) => isPlainHostName(host)).length;",
        "return dnsDomainIs(host, url);",
        "return isInNet(host, url, '255.0.0.0');",
        "return weekdayRange(host);",
        "return sortIpAddressList('1.1.1.1');",
        "return convert_addr(host);",
        "return ({}).x.y;",
        "var a = [1]; a[0] = host; return a[0];",
        "var o = {}; o.k = 1; return o.k;",
        "[host] = [1]; return 'DIRECT';",
        "return typeof dnsResolve(host);",
        "return typeof x.y;",
        "return -host;",
        "return host ?? 'x';",
        "return dnsResolve(host) ?? 'x';",
        "return url.length < host.length;",
        "return host.length == 1e9;",
    ] {
        let source = fpu(body);
        let book = compile(&source).unwrap_or_else(|e| panic!("{body}: {e}"));
        assert!(!book.is_static(), "{body}\n{}", book.decision.pretty());
        assert!(!book.diagnostics.is_empty(), "{body}");
        differential_book(&source, &book);
    }
}
