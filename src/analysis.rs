//! Compiler from PAC scripts to the pacman [grammar](crate::grammar).
//!
//! The script is parsed with oxc and executed *symbolically*: the `url` and
//! `host` arguments of `FindProxyForURL` are symbolic values, everything that
//! does not depend on them (variables, string operations, helper functions,
//! loops over constant arrays, `switch`, ...) is evaluated at compile time, and
//! every test that depends on the request becomes a [`Condition`] of the
//! decision tree.
//!
//! Constructs that cannot be translated exactly become `opaque` nodes or
//! conditions, with a diagnostic; the rest of the tree stays usable and the
//! opaque parts can be decided by the JavaScript runtime.

use crate::builtins::{self, Arg, StaticResolver};
use crate::grammar::{Comparison, Condition, Diagnostic, Node, Route, Rulebook, Severity, SourceInfo, Subject};
use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};
use oxc_syntax::operator::{
    AssignmentOperator, BinaryOperator, LogicalOperator, UnaryOperator, UpdateOperator,
};
use std::collections::BTreeMap;
use std::fmt;

const MAX_STEPS: usize = 2_000_000;
const MAX_LOOP_ITERATIONS: usize = 10_000;
/// Iterations unrolled when the loop condition depends on the request.
const MAX_SYMBOLIC_ITERATIONS: usize = 64;
const MAX_CALL_DEPTH: usize = 64;
const MAX_TREE_SIZE: usize = 200_000;

/// PAC helper functions provided by the runtime.
pub const PAC_FUNCTIONS: &[&str] = &[
    "isPlainHostName",
    "dnsDomainIs",
    "localHostOrDomainIs",
    "isResolvable",
    "isResolvableEx",
    "isInNet",
    "isInNetEx",
    "dnsResolve",
    "dnsResolveEx",
    "myIpAddress",
    "myIpAddressEx",
    "sortIpAddressList",
    "dnsDomainLevels",
    "shExpMatch",
    "convert_addr",
    "weekdayRange",
    "dateRange",
    "timeRange",
    "alert",
];

#[derive(Debug, Clone, PartialEq)]
pub enum CompileError {
    Syntax(Vec<String>),
    MissingFindProxyForURL,
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompileError::Syntax(errors) => write!(f, "syntax error: {}", errors.join("; ")),
            CompileError::MissingFindProxyForURL => write!(f, "no FindProxyForURL function found"),
        }
    }
}

impl std::error::Error for CompileError {}

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Keep the original script in the rulebook, so that opaque parts can be executed.
    pub embed_script: bool,
}

/// Compiles a PAC script into a rulebook.
pub fn compile(source: &str) -> Result<Rulebook, CompileError> {
    compile_with(source, &Options::default())
}

pub fn compile_with(source: &str, options: &Options) -> Result<Rulebook, CompileError> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::cjs()).parse();
    if parsed.fatal_error || parsed.diagnostics.has_errors() {
        let errors = parsed.diagnostics.errors().map(|e| {
            let (line, column) = line_column(source, e.labels.first().map(|l| l.offset() as u32).unwrap_or(0));
            format!("{line}:{column}: {e}")
        });
        return Err(CompileError::Syntax(errors.collect()));
    }

    let mut compiler = Compiler::new(source);
    let decision = compiler.run(&parsed.program)?;
    let mut decision = decision.simplify();
    if decision.size() > MAX_TREE_SIZE {
        compiler.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            message: format!("decision tree too large ({} nodes)", decision.size()),
            js: None,
        });
        decision = Node::Opaque { js: "FindProxyForURL(url, host)".into() };
    }
    let mut rulebook = Rulebook::new(decision);
    rulebook.diagnostics = compiler.diagnostics;
    rulebook.source = Some(SourceInfo {
        format: "pac".into(),
        sha256: sha256_hex(source.as_bytes()),
        script: options.embed_script.then(|| source.to_string()),
    });
    Ok(rulebook)
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

fn line_column(source: &str, offset: u32) -> (usize, usize) {
    let before = &source[..(offset as usize).min(source.len())];
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().map(|l| l.chars().count()).unwrap_or(0) + 1;
    (line, column)
}

/// A symbolic JavaScript value.
#[derive(Debug, Clone, PartialEq)]
enum Val {
    Undefined,
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Array(Vec<Val>),
    Object(Vec<(String, Val)>),
    /// A user defined function: index in the function table, depth of its defining scope.
    Function(usize, usize),
    /// A PAC helper function.
    Builtin(&'static str),
    /// A string that depends on the request.
    Subject(Subject),
    /// `subject.substring(start, end)`, up to the end of the string when `end` is `None`
    Substring(Subject, usize, Option<usize>),
    /// `subject.length`
    Length(Subject),
    /// `subject.indexOf(value)`
    IndexOf(Subject, String),
    /// `dnsDomainLevels(subject)`
    Levels(Subject),
    /// A boolean that depends on the request.
    Cond(Condition),
    /// `condition ? a : b`
    Choice(Box<Condition>, Box<Val>, Box<Val>),
    /// A value that cannot be computed.
    Unknown(Box<Unknown>),
}

#[derive(Debug, Clone, PartialEq)]
struct Unknown {
    js: String,
    reason: String,
    at: Option<(usize, usize)>,
    /// Execution stopped here (opaque statement): what follows, side effects included, is unknown.
    halted: bool,
}

impl Val {
    fn choice(condition: Condition, a: Val, b: Val) -> Val {
        match condition.simplify() {
            Condition::Const { value: true } => a,
            Condition::Const { value: false } => b,
            _ if a == b => a,
            condition => Val::Choice(Box::new(condition), Box::new(a), Box::new(b)),
        }
    }

    fn is_const(&self) -> bool {
        matches!(self, Val::Undefined | Val::Null | Val::Bool(_) | Val::Num(_) | Val::Str(_))
    }
}

/// Lexical environment: a stack of scopes, the first one being the global scope.
#[derive(Debug, Clone, PartialEq, Default)]
struct State {
    scopes: Vec<BTreeMap<String, Val>>,
    /// Index of the scope of the current function (where `var` declarations go).
    function_scope: usize,
}

impl State {
    fn lookup(&self, name: &str) -> Option<&Val> {
        self.scopes.iter().rev().find_map(|scope| scope.get(name))
    }

    fn assign(&mut self, name: &str, value: Val) {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(slot) = scope.get_mut(name) {
                *slot = value;
                return;
            }
        }
        // Assigning an undeclared variable creates a global.
        self.scopes[0].insert(name.to_string(), value);
    }

    fn declare_var(&mut self, name: &str, value: Option<Val>) {
        let scope = &mut self.scopes[self.function_scope];
        match value {
            Some(value) => {
                scope.insert(name.to_string(), value);
            }
            None => {
                scope.entry(name.to_string()).or_insert(Val::Undefined);
            }
        }
    }

    fn declare_lexical(&mut self, name: &str, value: Val) {
        self.scopes.last_mut().expect("at least one scope").insert(name.to_string(), value);
    }

    fn merge(condition: &Condition, a: State, b: State) -> State {
        if a == b || a.scopes.len() != b.scopes.len() {
            return a;
        }
        let function_scope = a.function_scope;
        let scopes = a
            .scopes
            .into_iter()
            .zip(b.scopes)
            .map(|(mut sa, mut sb)| {
                let names: Vec<String> = sa.keys().chain(sb.keys()).cloned().collect();
                let mut merged = BTreeMap::new();
                for name in names {
                    if merged.contains_key(&name) {
                        continue;
                    }
                    let va = sa.remove(&name).unwrap_or(Val::Undefined);
                    let vb = sb.remove(&name).unwrap_or(Val::Undefined);
                    merged.insert(name, Val::choice(condition.clone(), va, vb));
                }
                merged
            })
            .collect();
        State { scopes, function_scope }
    }
}

/// Result of executing statements.
#[derive(Debug, Clone, PartialEq)]
enum Flow {
    /// Execution continues after the statement.
    Fall(State),
    Break(State),
    Continue(State),
    Return(Val, State),
    Fork(Condition, Box<Flow>, Box<Flow>),
    /// Placeholder for leaves removed while restructuring.
    Unreachable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leaf {
    Fall,
    Break,
    Continue,
}

impl Flow {
    fn fork(condition: Condition, a: Flow, b: Flow) -> Flow {
        match condition.simplify() {
            Condition::Const { value: true } => a,
            Condition::Const { value: false } => b,
            condition => match (a, b) {
                (Flow::Unreachable, b) => b,
                (a, Flow::Unreachable) => a,
                (a, b) => Flow::Fork(condition, Box::new(a), Box::new(b)),
            },
        }
    }

    fn is_leaf(&self, kind: Leaf) -> bool {
        matches!(
            (self, kind),
            (Flow::Fall(_), Leaf::Fall) | (Flow::Break(_), Leaf::Break) | (Flow::Continue(_), Leaf::Continue)
        )
    }

    fn count(&self, kind: Leaf) -> usize {
        match self {
            Flow::Fork(_, a, b) => a.count(kind) + b.count(kind),
            leaf if leaf.is_leaf(kind) => 1,
            _ => 0,
        }
    }

    fn take_state(self) -> Option<State> {
        match self {
            Flow::Fall(s) | Flow::Break(s) | Flow::Continue(s) => Some(s),
            _ => None,
        }
    }

    /// State reaching the leaves of `kind`, merged along the fork conditions.
    fn merged_state(&self, kind: Leaf) -> Option<State> {
        match self {
            Flow::Fork(c, a, b) => match (a.merged_state(kind), b.merged_state(kind)) {
                (Some(sa), Some(sb)) => Some(State::merge(c, sa, sb)),
                (sa, sb) => sa.or(sb),
            },
            leaf if leaf.is_leaf(kind) => leaf.clone().take_state(),
            _ => None,
        }
    }

    /// Condition under which execution reaches a leaf of `kind`.
    fn reaches(&self, kind: Leaf) -> Condition {
        match self {
            Flow::Fork(c, a, b) => {
                let (ra, rb) = (a.reaches(kind), b.reaches(kind));
                c.clone().and(ra).or(c.clone().not().and(rb))
            }
            leaf if leaf.is_leaf(kind) => Condition::Const { value: true },
            _ => Condition::Const { value: false },
        }
    }

    fn replace(self, kind: Leaf, with: &mut dyn FnMut(State) -> Flow) -> Flow {
        match self {
            Flow::Fork(c, a, b) => {
                let a = a.replace(kind, with);
                let b = b.replace(kind, with);
                Flow::fork(c, a, b)
            }
            leaf if leaf.is_leaf(kind) => with(leaf.take_state().expect("leaf state")),
            other => other,
        }
    }

    fn map_states(self, f: &mut dyn FnMut(State) -> State) -> Flow {
        match self {
            Flow::Fall(s) => Flow::Fall(f(s)),
            Flow::Break(s) => Flow::Break(f(s)),
            Flow::Continue(s) => Flow::Continue(f(s)),
            Flow::Return(v, s) => Flow::Return(v, f(s)),
            Flow::Fork(c, a, b) => Flow::Fork(c, Box::new(a.map_states(f)), Box::new(b.map_states(f))),
            Flow::Unreachable => Flow::Unreachable,
        }
    }
}

/// How a loop iterates.
enum LoopKind<'a> {
    /// `for (; test; update)`, `while (test)`, `do ... while (test)`
    Test { test: Option<&'a Expression<'a>>, update: Option<&'a Expression<'a>>, check_first: bool },
    /// `for (x of values)` / `for (x in object)`
    Values(Vec<Val>, &'a ForStatementLeft<'a>),
}

/// A user defined function.
#[derive(Clone, Copy)]
enum Callable<'a> {
    Function(&'a Function<'a>),
    Arrow(&'a ArrowFunctionExpression<'a>),
}

impl<'a> Callable<'a> {
    fn span(self) -> Span {
        match self {
            Callable::Function(f) => f.span,
            Callable::Arrow(f) => f.span,
        }
    }

    fn params(self) -> &'a FormalParameters<'a> {
        match self {
            Callable::Function(f) => &f.params,
            Callable::Arrow(f) => &f.params,
        }
    }

    fn body(self) -> Option<&'a FunctionBody<'a>> {
        match self {
            Callable::Function(f) => f.body.as_deref(),
            Callable::Arrow(f) => match &f.body {
                ArrowFunctionBody::FunctionBody(body) => Some(body),
                _ => None,
            },
        }
    }

    /// `(x) => expression`
    fn expression_body(self) -> Option<&'a Expression<'a>> {
        match self {
            Callable::Arrow(f) => f.body.as_expression(),
            _ => None,
        }
    }
}

/// Names declared with `var` in a function body (not in nested functions).
fn collect_vars<'a>(statement: &'a Statement<'a>, out: &mut Vec<&'a str>) {
    let declaration = |d: &'a VariableDeclaration<'a>, out: &mut Vec<&'a str>| {
        if d.kind == VariableDeclarationKind::Var {
            for declarator in &d.declarations {
                if let BindingPattern::BindingIdentifier(id) = &declarator.id {
                    out.push(id.name.as_str());
                }
            }
        }
    };
    match statement {
        Statement::VariableDeclaration(d) => declaration(d, out),
        Statement::BlockStatement(b) => b.body.iter().for_each(|s| collect_vars(s, out)),
        Statement::IfStatement(s) => {
            collect_vars(&s.consequent, out);
            if let Some(alternate) = &s.alternate {
                collect_vars(alternate, out);
            }
        }
        Statement::ForStatement(s) => {
            if let Some(ForStatementInit::VariableDeclaration(d)) = &s.init {
                declaration(d, out);
            }
            collect_vars(&s.body, out);
        }
        Statement::ForInStatement(s) => {
            if let ForStatementLeft::VariableDeclaration(d) = &s.left {
                declaration(d, out);
            }
            collect_vars(&s.body, out);
        }
        Statement::ForOfStatement(s) => {
            if let ForStatementLeft::VariableDeclaration(d) = &s.left {
                declaration(d, out);
            }
            collect_vars(&s.body, out);
        }
        Statement::WhileStatement(s) => collect_vars(&s.body, out),
        Statement::DoWhileStatement(s) => collect_vars(&s.body, out),
        Statement::LabeledStatement(s) => collect_vars(&s.body, out),
        Statement::SwitchStatement(s) => s.cases.iter().flat_map(|c| c.consequent.iter()).for_each(|s| collect_vars(s, out)),
        Statement::TryStatement(s) => {
            s.block.body.iter().for_each(|s| collect_vars(s, out));
            if let Some(handler) = &s.handler {
                handler.body.body.iter().for_each(|s| collect_vars(s, out));
            }
            if let Some(finalizer) = &s.finalizer {
                finalizer.body.iter().for_each(|s| collect_vars(s, out));
            }
        }
        _ => {}
    }
}

struct Compiler<'a> {
    source: &'a str,
    functions: Vec<Callable<'a>>,
    diagnostics: Vec<Diagnostic>,
    steps: usize,
    depth: usize,
    /// Set when an operation may have side effects that the analysis cannot follow.
    effects: bool,
}

impl<'a> Compiler<'a> {
    fn new(source: &'a str) -> Self {
        Self { source, functions: Vec::new(), diagnostics: Vec::new(), steps: 0, depth: 0, effects: false }
    }

    fn run(&mut self, program: &'a Program<'a>) -> Result<Node, CompileError> {
        let mut state = State { scopes: vec![BTreeMap::new()], function_scope: 0 };
        let statements: Vec<&'a Statement<'a>> = program.body.iter().collect();
        self.hoist_vars(&statements, &mut state);
        self.hoist(&statements, &mut state);
        let declared = matches!(state.lookup("FindProxyForURL"), Some(Val::Function(..)));
        let flow = self.exec_seq(&statements, state);
        let Some(state) = flow.merged_state(Leaf::Fall) else {
            return match (declared, flow) {
                (true, Flow::Return(Val::Unknown(u), _)) => {
                    self.report(&u);
                    Ok(Node::Opaque { js: u.js })
                }
                (true, _) => Ok(Node::Opaque { js: "FindProxyForURL(url, host)".into() }),
                (false, _) => Err(CompileError::MissingFindProxyForURL),
            };
        };

        let Some(Val::Function(index, depth)) = state.lookup("FindProxyForURL").cloned() else {
            return Err(CompileError::MissingFindProxyForURL);
        };
        let args = vec![Val::Subject(Subject::Url), Val::Subject(Subject::Host)];
        let (value, _) = self.call(index, depth, args, &state);
        let node = self.to_node(value);
        // Global code that stops on some paths (e.g. depending on myIpAddress()).
        Ok(match flow.reaches(Leaf::Fall).simplify() {
            Condition::Const { value: true } => node,
            condition => Node::If {
                condition,
                then: Box::new(node),
                otherwise: Box::new(Node::Opaque { js: "global code".into() }),
            },
        })
    }

    // ---------------------------------------------------------------- helpers

    fn js(&self, span: Span) -> String {
        let text = span.source_text(self.source).split_whitespace().collect::<Vec<_>>().join(" ");
        if text.chars().count() > 200 {
            format!("{}…", text.chars().take(200).collect::<String>())
        } else {
            text
        }
    }

    fn unknown(&self, span: Span, reason: impl Into<String>) -> Val {
        Val::Unknown(Box::new(Unknown {
            js: self.js(span),
            reason: reason.into(),
            at: Some(line_column(self.source, span.start)),
            halted: false,
        }))
    }

    fn report(&mut self, unknown: &Unknown) {
        let location = unknown.at.map(|(l, c)| format!("{l}:{c}: ")).unwrap_or_default();
        let message = format!("{location}{}", unknown.reason);
        if !self.diagnostics.iter().any(|d| d.message == message) {
            self.diagnostics.push(Diagnostic { severity: Severity::Warning, message, js: Some(unknown.js.clone()) });
        }
    }

    fn budget(&mut self, span: Span) -> Option<Val> {
        self.steps += 1;
        (self.steps > MAX_STEPS).then(|| self.unknown(span, "analysis budget exhausted"))
    }

    // ---------------------------------------------------------- conversions

    /// JavaScript truthiness of a value, as a condition.
    fn truth(&mut self, value: &Val) -> Condition {
        let c = match value {
            Val::Undefined | Val::Null => Condition::Const { value: false },
            Val::Bool(b) => Condition::Const { value: *b },
            Val::Num(n) => Condition::Const { value: *n != 0.0 && !n.is_nan() },
            Val::Str(s) => Condition::Const { value: !s.is_empty() },
            Val::Array(_) | Val::Object(_) | Val::Function(..) | Val::Builtin(_) => Condition::Const { value: true },
            Val::Subject(Subject::ResolvedHost) => Condition::IsResolvable { subject: Subject::Host },
            Val::Subject(Subject::MyIp) => Condition::Const { value: true },
            Val::Subject(s) => Condition::Equals { subject: *s, value: String::new() }.not(),
            Val::Substring(s, start, end) => match substring_equals(*s, *start, *end, "") {
                Some(empty) => empty.not(),
                None => Condition::Const { value: true },
            },
            Val::Length(s) => length_condition(*s, Comparison::Ne, 0.0).unwrap_or(Condition::Const { value: true }),
            Val::IndexOf(s, v) => index_condition(*s, v, Comparison::Ne, 0.0).unwrap_or(Condition::Const { value: true }),
            Val::Levels(s) => Condition::DnsDomainLevels { subject: *s, comparison: Comparison::Ne, value: 0 },
            Val::Cond(c) => c.clone(),
            Val::Choice(c, a, b) => {
                let c = c.as_ref().clone();
                match (self.truth(a), self.truth(b)) {
                    // c ? true : b  ==  c || b
                    (Condition::Const { value: true }, tb) => c.or(tb),
                    (Condition::Const { value: false }, tb) => c.not().and(tb),
                    (ta, Condition::Const { value: true }) => c.not().or(ta),
                    (ta, Condition::Const { value: false }) => c.and(ta),
                    // `a || b` is `a ? a : b`: c || b
                    (ta, tb) if ta == c => c.or(tb),
                    // `a && b` is `a ? b : a`: c && b
                    (ta, tb) if tb == c => c.and(ta),
                    (ta, tb) => c.clone().and(ta).or(c.not().and(tb)),
                }
            }
            Val::Unknown(u) => {
                self.report(u);
                Condition::Opaque { js: u.js.clone() }
            }
        };
        c.simplify()
    }

    /// Converts a `FindProxyForURL` result into a decision node.
    fn to_node(&mut self, value: Val) -> Node {
        match value {
            Val::Undefined | Val::Null => Node::Undecided,
            Val::Choice(c, a, b) => {
                let (a, b) = (self.to_node(*a), self.to_node(*b));
                Node::If { condition: *c, then: Box::new(a), otherwise: Box::new(b) }
            }
            Val::Unknown(u) => {
                self.report(&u);
                Node::Opaque { js: u.js }
            }
            Val::Cond(c) => Node::If {
                condition: c,
                then: Box::new(Node::Invalid { result: "true".into() }),
                otherwise: Box::new(Node::Invalid { result: "false".into() }),
            },
            other => match to_js_string(&other) {
                Some(result) => {
                    if result.trim().is_empty() || result == "undefined" || result == "null" {
                        Node::Undecided
                    } else {
                        match Route::parse_list(&result) {
                            Some(routes) => Node::Return { routes },
                            None => Node::Invalid { result },
                        }
                    }
                }
                None => {
                    let unknown = Unknown {
                        js: "return".into(),
                        reason: "the returned proxy string depends on the request".into(),
                        at: None,
                        halted: false,
                    };
                    self.report(&unknown);
                    Node::Opaque { js: describe(&other) }
                }
            },
        }
    }

    // ----------------------------------------------------------- statements

    /// Registers the function declarations of a statement list (hoisting).
    fn hoist(&mut self, statements: &[&'a Statement<'a>], state: &mut State) {
        for statement in statements {
            if let Statement::FunctionDeclaration(function) = statement {
                if let Some(id) = &function.id {
                    self.functions.push(Callable::Function(function));
                    let value = Val::Function(self.functions.len() - 1, state.scopes.len());
                    state.scopes.last_mut().expect("scope").insert(id.name.as_str().to_string(), value);
                }
            }
        }
    }

    /// Declares the `var` variables of a function or program body as `undefined`.
    fn hoist_vars(&mut self, statements: &[&'a Statement<'a>], state: &mut State) {
        let mut names = Vec::new();
        for statement in statements {
            collect_vars(statement, &mut names);
        }
        for name in names {
            state.declare_var(name, None);
        }
    }

    fn exec_seq(&mut self, statements: &[&'a Statement<'a>], state: State) -> Flow {
        let Some((first, rest)) = statements.split_first() else {
            return Flow::Fall(state);
        };
        let flow = self.exec(first, state);
        if rest.is_empty() {
            return flow;
        }
        self.then(flow, Leaf::Fall, &mut |c, s| c.exec_seq(rest, s))
    }

    /// Continues every leaf of `kind` with `next`. Leaves are merged first so
    /// that the continuation is analyzed (and emitted) only once.
    fn then(&mut self, flow: Flow, kind: Leaf, next: &mut dyn FnMut(&mut Self, State) -> Flow) -> Flow {
        match flow.count(kind) {
            0 => flow,
            1 => {
                let mut next = Some(next);
                let mut this = Some(self);
                flow.replace(kind, &mut |s| {
                    let (c, n) = (this.take().expect("single leaf"), next.take().expect("single leaf"));
                    n(c, s)
                })
            }
            _ => {
                let reaches = flow.reaches(kind);
                let state = flow.merged_state(kind).expect("leaves exist");
                let continuation = next(self, state);
                let rest = flow.replace(kind, &mut |_| Flow::Unreachable);
                Flow::fork(reaches, continuation, rest)
            }
        }
    }

    fn exec_block(&mut self, statements: &'a [Statement<'a>], mut state: State) -> Flow {
        state.scopes.push(BTreeMap::new());
        let statements: Vec<&'a Statement<'a>> = statements.iter().collect();
        self.hoist(&statements, &mut state);
        let flow = self.exec_seq(&statements, state);
        flow.map_states(&mut |mut s| {
            s.scopes.pop();
            s
        })
    }

    fn opaque_statement(&mut self, span: Span, reason: &str, state: State) -> Flow {
        let mut value = self.unknown(span, reason);
        if let Val::Unknown(u) = &mut value {
            u.halted = true;
        }
        Flow::Return(value, state)
    }

    /// Executes a statement. A statement whose side effects cannot be known
    /// (e.g. a callback passed to an unsupported method) halts the analysis
    /// of the current path.
    fn exec(&mut self, statement: &'a Statement<'a>, state: State) -> Flow {
        let saved = std::mem::replace(&mut self.effects, false);
        let flow = self.exec_statement(statement, state);
        if std::mem::replace(&mut self.effects, saved) {
            return self.opaque_statement(statement.span(), "side effects unknown at compile time", State::default());
        }
        flow
    }

    fn exec_statement(&mut self, statement: &'a Statement<'a>, mut state: State) -> Flow {
        if let Some(exhausted) = self.budget(statement.span()) {
            return Flow::Return(exhausted, state);
        }
        match statement {
            Statement::BlockStatement(block) => self.exec_block(&block.body, state),
            Statement::EmptyStatement(_) | Statement::DebuggerStatement(_) | Statement::FunctionDeclaration(_) => {
                Flow::Fall(state)
            }
            Statement::ExpressionStatement(e) => {
                self.eval(&e.expression, &mut state);
                Flow::Fall(state)
            }
            Statement::VariableDeclaration(declaration) => {
                match self.declare(declaration, &mut state) {
                    Ok(()) => Flow::Fall(state),
                    Err(span) => self.opaque_statement(span, "destructuring declarations are not supported", state),
                }
            }
            Statement::IfStatement(s) => {
                let test = self.eval(&s.test, &mut state);
                let condition = self.truth(&test);
                match condition {
                    Condition::Const { value: true } => self.exec(&s.consequent, state),
                    Condition::Const { value: false } => match &s.alternate {
                        Some(alternate) => self.exec(alternate, state),
                        None => Flow::Fall(state),
                    },
                    condition => {
                        let then = self.exec(&s.consequent, state.clone());
                        let otherwise = match &s.alternate {
                            Some(alternate) => self.exec(alternate, state),
                            None => Flow::Fall(state),
                        };
                        Flow::fork(condition, then, otherwise)
                    }
                }
            }
            Statement::ReturnStatement(r) => {
                let value = match &r.argument {
                    Some(argument) => self.eval(argument, &mut state),
                    None => Val::Undefined,
                };
                Flow::Return(value, state)
            }
            Statement::BreakStatement(b) if b.label.is_none() => Flow::Break(state),
            Statement::ContinueStatement(c) if c.label.is_none() => Flow::Continue(state),
            Statement::ForStatement(s) => {
                state.scopes.push(BTreeMap::new());
                match &s.init {
                    Some(ForStatementInit::VariableDeclaration(declaration)) => {
                        if let Err(span) = self.declare(declaration, &mut state) {
                            return self.opaque_statement(span, "destructuring declarations are not supported", state);
                        }
                    }
                    Some(init) => {
                        if let Some(e) = init.as_expression() {
                            self.eval(e, &mut state);
                        }
                    }
                    None => {}
                }
                let kind = LoopKind::Test { test: s.test.as_ref(), update: s.update.as_ref(), check_first: true };
                let flow = self.run_loop(statement.span(), &kind, &s.body, state, 0);
                flow.map_states(&mut |mut st| {
                    st.scopes.pop();
                    st
                })
            }
            Statement::WhileStatement(s) => {
                let kind = LoopKind::Test { test: Some(&s.test), update: None, check_first: true };
                self.run_loop(statement.span(), &kind, &s.body, state, 0)
            }
            Statement::DoWhileStatement(s) => {
                let kind = LoopKind::Test { test: Some(&s.test), update: None, check_first: false };
                self.run_loop(statement.span(), &kind, &s.body, state, 0)
            }
            Statement::ForOfStatement(s) => {
                let iterable = self.eval(&s.right, &mut state);
                match iterable {
                    Val::Array(items) => self.run_values(statement.span(), items, &s.left, &s.body, state),
                    Val::Str(text) => {
                        let items = text.chars().map(|c| Val::Str(c.to_string())).collect();
                        self.run_values(statement.span(), items, &s.left, &s.body, state)
                    }
                    _ => self.opaque_statement(statement.span(), "for...of over a value unknown at compile time", state),
                }
            }
            Statement::ForInStatement(s) => {
                let object = self.eval(&s.right, &mut state);
                let keys = match object {
                    Val::Array(items) => (0..items.len()).map(|i| Val::Str(i.to_string())).collect(),
                    Val::Object(fields) => fields.into_iter().map(|(k, _)| Val::Str(k)).collect(),
                    Val::Str(text) => (0..text.chars().count()).map(|i| Val::Str(i.to_string())).collect(),
                    _ => return self.opaque_statement(statement.span(), "for...in over a value unknown at compile time", state),
                };
                self.run_values(statement.span(), keys, &s.left, &s.body, state)
            }
            Statement::SwitchStatement(s) => self.exec_switch(s, state),
            Statement::BreakStatement(_) | Statement::ContinueStatement(_) | Statement::LabeledStatement(_) => {
                self.opaque_statement(statement.span(), "labels are not supported", state)
            }
            Statement::ThrowStatement(_) => self.opaque_statement(statement.span(), "throw is not supported", state),
            Statement::TryStatement(_) => self.opaque_statement(statement.span(), "try/catch is not supported", state),
            Statement::WithStatement(_) => self.opaque_statement(statement.span(), "with is not supported", state),
            _ => self.opaque_statement(statement.span(), "unsupported statement", state),
        }
    }

    /// Declares the variables of a `var` / `let` / `const` declaration. Returns the span of an unsupported binding.
    fn declare(&mut self, declaration: &'a VariableDeclaration<'a>, state: &mut State) -> Result<(), Span> {
        for declarator in &declaration.declarations {
            let BindingPattern::BindingIdentifier(id) = &declarator.id else {
                return Err(declarator.span);
            };
            let value = declarator.init.as_ref().map(|init| self.eval(init, state));
            let name = id.name.as_str();
            match declaration.kind {
                VariableDeclarationKind::Var => state.declare_var(name, value),
                _ => state.declare_lexical(name, value.unwrap_or(Val::Undefined)),
            }
        }
        Ok(())
    }

    fn bind_loop_variable(&mut self, left: &'a ForStatementLeft<'a>, value: Val, state: &mut State) -> Result<(), Span> {
        match left {
            ForStatementLeft::VariableDeclaration(declaration) => {
                let [declarator] = declaration.declarations.as_slice() else { return Err(declaration.span) };
                let BindingPattern::BindingIdentifier(id) = &declarator.id else { return Err(declarator.span) };
                match declaration.kind {
                    VariableDeclarationKind::Var => state.declare_var(id.name.as_str(), Some(value)),
                    _ => state.declare_lexical(id.name.as_str(), value),
                }
                Ok(())
            }
            ForStatementLeft::AssignmentTargetIdentifier(id) => {
                state.assign(id.name.as_str(), value);
                Ok(())
            }
            other => Err(other.span()),
        }
    }

    fn run_values(&mut self, span: Span, items: Vec<Val>, left: &'a ForStatementLeft<'a>, body: &'a Statement<'a>, state: State) -> Flow {
        let kind = LoopKind::Values(items, left);
        let flow = self.iterate(span, &kind, body, state, 0);
        flow.replace(Leaf::Break, &mut Flow::Fall)
    }

    fn run_loop(&mut self, span: Span, kind: &LoopKind<'a>, body: &'a Statement<'a>, state: State, iteration: usize) -> Flow {
        let flow = self.iterate(span, kind, body, state, iteration);
        flow.replace(Leaf::Break, &mut Flow::Fall)
    }

    /// Unrolls a loop whose iterations are known at compile time.
    fn iterate(&mut self, span: Span, kind: &LoopKind<'a>, body: &'a Statement<'a>, mut state: State, iteration: usize) -> Flow {
        if iteration > MAX_LOOP_ITERATIONS {
            return self.opaque_statement(span, "loop has too many iterations", state);
        }
        match kind {
            LoopKind::Test { test, check_first, .. } => {
                if let (Some(test), true) = (test, *check_first || iteration > 0) {
                    let value = self.eval(test, &mut state);
                    match self.truth(&value) {
                        Condition::Const { value: false } => return Flow::Fall(state),
                        Condition::Const { value: true } => {}
                        condition if !condition.is_opaque() && iteration < MAX_SYMBOLIC_ITERATIONS => {
                            // Unroll symbolically: one fork per iteration.
                            let exit = Flow::Fall(state.clone());
                            let continued = self.loop_body(span, kind, body, state, iteration);
                            return Flow::fork(condition, continued, exit);
                        }
                        _ => return self.opaque_statement(span, "loop condition depends on the request", state),
                    }
                }
            }
            LoopKind::Values(items, left) => {
                let Some(item) = items.get(iteration) else { return Flow::Fall(state) };
                if let Err(binding) = self.bind_loop_variable(left, item.clone(), &mut state) {
                    return self.opaque_statement(binding, "unsupported loop variable", state);
                }
            }
        }
        self.loop_body(span, kind, body, state, iteration)
    }

    /// Executes one iteration of a loop body, then the next iterations.
    fn loop_body(&mut self, span: Span, kind: &LoopKind<'a>, body: &'a Statement<'a>, state: State, iteration: usize) -> Flow {
        let flow = self.exec(body, state).replace(Leaf::Continue, &mut Flow::Fall);
        self.then(flow, Leaf::Fall, &mut |c, mut s| {
            if let LoopKind::Test { update: Some(update), .. } = kind {
                c.eval(update, &mut s);
            }
            c.iterate(span, kind, body, s, iteration + 1)
        })
    }

    fn exec_switch(&mut self, s: &'a SwitchStatement<'a>, mut state: State) -> Flow {
        let discriminant = self.eval(&s.discriminant, &mut state);
        // Statements executed when entering at case `i` (fall-through semantics).
        let tail = |i: usize| -> Vec<&'a Statement<'a>> { s.cases[i..].iter().flat_map(|c| c.consequent.iter()).collect() };
        let default = s.cases.iter().position(|c| c.test.is_none());

        let mut conditions = Vec::new();
        for case in &s.cases {
            if let Some(test) = &case.test {
                let value = self.eval(test, &mut state);
                let equal = self.equals(&discriminant, &value, true, test.span());
                conditions.push(Some(self.truth(&equal)));
            } else {
                conditions.push(None);
            }
        }

        let mut flow = match default {
            Some(index) => self.exec_seq(&tail(index), state.clone()),
            None => Flow::Fall(state.clone()),
        };
        for (index, condition) in conditions.into_iter().enumerate().rev() {
            if let Some(condition) = condition {
                let entered = self.exec_seq(&tail(index), state.clone());
                flow = Flow::fork(condition, entered, flow);
            }
        }
        flow.replace(Leaf::Break, &mut Flow::Fall)
    }

    // ---------------------------------------------------------- expressions

    fn eval(&mut self, expression: &'a Expression<'a>, state: &mut State) -> Val {
        match self.eval_expression(expression, state) {
            Val::Cond(Condition::Const { value }) => Val::Bool(value),
            value => value,
        }
    }

    fn eval_expression(&mut self, expression: &'a Expression<'a>, state: &mut State) -> Val {
        if let Some(exhausted) = self.budget(expression.span()) {
            return exhausted;
        }
        match expression {
            Expression::BooleanLiteral(b) => Val::Bool(b.value),
            Expression::NullLiteral(_) => Val::Null,
            Expression::NumericLiteral(n) => Val::Num(n.value),
            Expression::StringLiteral(s) => Val::Str(s.value.display().to_string()),
            Expression::TemplateLiteral(t) => {
                let mut out = Val::Str(String::new());
                for (i, quasi) in t.quasis.iter().enumerate() {
                    let text = match quasi.value.cooked.and_then(|c| c.as_str()) {
                        Some(text) => text.to_string(),
                        None => quasi.value.raw.as_str().to_string(),
                    };
                    out = self.binary(BinaryOperator::Addition, out, Val::Str(text), expression.span());
                    if let Some(e) = t.expressions.get(i) {
                        let value = self.eval(e, state);
                        out = self.binary(BinaryOperator::Addition, out, value, expression.span());
                    }
                }
                out
            }
            Expression::Identifier(id) => self.identifier(id.name.as_str(), id.span, state),
            Expression::ArrayExpression(array) => {
                let mut items = Vec::new();
                for element in &array.elements {
                    match element {
                        ArrayExpressionElement::SpreadElement(_) => {
                            return self.unknown(expression.span(), "spread elements are not supported")
                        }
                        ArrayExpressionElement::Elision(_) => items.push(Val::Undefined),
                        other => match other.as_expression() {
                            Some(e) => items.push(self.eval(e, state)),
                            None => return self.unknown(expression.span(), "unsupported array element"),
                        },
                    }
                }
                Val::Array(items)
            }
            Expression::ObjectExpression(object) => {
                let mut fields: Vec<(String, Val)> = Vec::new();
                for property in &object.properties {
                    let ObjectPropertyKind::ObjectProperty(p) = property else {
                        return self.unknown(expression.span(), "spread properties are not supported");
                    };
                    if p.kind != PropertyKind::Init || p.method {
                        return self.unknown(expression.span(), "getters, setters and methods are not supported");
                    }
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str().to_string(),
                        PropertyKey::StringLiteral(s) => s.value.display().to_string(),
                        PropertyKey::NumericLiteral(n) => js_number(n.value),
                        _ => return self.unknown(expression.span(), "computed property keys are not supported"),
                    };
                    let value = self.eval(&p.value, state);
                    fields.retain(|(k, _)| *k != key);
                    fields.push((key, value));
                }
                Val::Object(fields)
            }
            Expression::ParenthesizedExpression(p) => self.eval(&p.expression, state),
            Expression::SequenceExpression(s) => {
                let mut last = Val::Undefined;
                for e in &s.expressions {
                    last = self.eval(e, state);
                }
                last
            }
            Expression::FunctionExpression(function) => {
                self.functions.push(Callable::Function(function));
                Val::Function(self.functions.len() - 1, state.scopes.len())
            }
            Expression::ArrowFunctionExpression(arrow) => {
                self.functions.push(Callable::Arrow(arrow));
                Val::Function(self.functions.len() - 1, state.scopes.len())
            }
            Expression::UnaryExpression(u) => self.unary(u, state),
            Expression::BinaryExpression(b) => {
                let left = self.eval(&b.left, state);
                let right = self.eval(&b.right, state);
                self.binary(b.operator, left, right, expression.span())
            }
            Expression::LogicalExpression(l) => self.logical(l, state),
            Expression::ConditionalExpression(c) => {
                let test = self.eval(&c.test, state);
                match self.truth(&test) {
                    Condition::Const { value: true } => self.eval(&c.consequent, state),
                    Condition::Const { value: false } => self.eval(&c.alternate, state),
                    condition => {
                        let mut other = state.clone();
                        let a = self.eval(&c.consequent, state);
                        let b = self.eval(&c.alternate, &mut other);
                        *state = State::merge(&condition, std::mem::take(state), other);
                        Val::choice(condition, a, b)
                    }
                }
            }
            Expression::AssignmentExpression(a) => self.assign(a, state),
            Expression::UpdateExpression(u) => self.update(u, state),
            Expression::CallExpression(call) => self.call_expression(call, state),
            Expression::StaticMemberExpression(m) => {
                let object = self.eval(&m.object, state);
                self.lift(vec![object], &mut |c, v| c.property(&v[0], m.property.name.as_str(), expression.span()))
            }
            Expression::ComputedMemberExpression(m) => {
                let object = self.eval(&m.object, state);
                let key = self.eval(&m.expression, state);
                match to_js_string(&key) {
                    Some(key) => self.lift(vec![object], &mut |c, v| c.property(&v[0], &key, expression.span())),
                    None => self.unknown(expression.span(), "computed property depends on the request"),
                }
            }
            Expression::RegExpLiteral(_) => self.unknown(expression.span(), "regular expressions are not supported"),
            _ => self.unknown(expression.span(), "unsupported expression"),
        }
    }

    fn identifier(&mut self, name: &str, span: Span, state: &State) -> Val {
        if let Some(value) = state.lookup(name) {
            return value.clone();
        }
        if let Some(builtin) = PAC_FUNCTIONS.iter().find(|f| **f == name) {
            return Val::Builtin(builtin);
        }
        match name {
            "undefined" => Val::Undefined,
            "NaN" => Val::Num(f64::NAN),
            "Infinity" => Val::Num(f64::INFINITY),
            _ => self.unknown(span, format!("unknown identifier `{name}`")),
        }
    }

    fn typeof_value(value: &Val) -> Option<&'static str> {
        Some(match value {
            Val::Undefined => "undefined",
            Val::Null | Val::Array(_) | Val::Object(_) => "object",
            Val::Bool(_) | Val::Cond(_) => "boolean",
            Val::Num(_) | Val::IndexOf(..) | Val::Levels(_) | Val::Length(_) => "number",
            Val::Str(_) | Val::Substring(..) => "string",
            Val::Subject(Subject::ResolvedHost) => return None,
            Val::Subject(_) => "string",
            Val::Function(..) | Val::Builtin(_) => "function",
            Val::Choice(_, a, b) => {
                let (ta, tb) = (Self::typeof_value(a)?, Self::typeof_value(b)?);
                return (ta == tb).then_some(ta);
            }
            Val::Unknown(_) => return None,
        })
    }

    fn unary(&mut self, u: &'a UnaryExpression<'a>, state: &mut State) -> Val {
        if u.operator == UnaryOperator::Typeof {
            // typeof on an undeclared identifier is "undefined", not an error.
            if let Expression::Identifier(id) = &u.argument {
                let name = id.name.as_str();
                if state.lookup(name).is_none() && !PAC_FUNCTIONS.contains(&name) {
                    return Val::Str("undefined".into());
                }
            }
        }
        let value = self.eval(&u.argument, state);
        let span = u.span;
        self.lift(vec![value], &mut |c, v| match (u.operator, &v[0]) {
            (UnaryOperator::LogicalNot, value) => match c.truth(value) {
                Condition::Const { value } => Val::Bool(!value),
                condition => Val::Cond(condition.not()),
            },
            (UnaryOperator::Typeof, value) => match Self::typeof_value(value) {
                Some(t) => Val::Str(t.into()),
                None => c.unknown(span, "typeof of a value unknown at compile time"),
            },
            (UnaryOperator::Void, _) => Val::Undefined,
            (UnaryOperator::UnaryNegation, value) if to_primitive(value).is_some() => {
                Val::Num(-to_number(&to_primitive(value).expect("primitive")))
            }
            (UnaryOperator::UnaryPlus, value) if to_primitive(value).is_some() => {
                Val::Num(to_number(&to_primitive(value).expect("primitive")))
            }
            _ => c.unknown(span, "unsupported unary operation"),
        })
    }

    fn logical(&mut self, l: &'a LogicalExpression<'a>, state: &mut State) -> Val {
        let left = self.eval(&l.left, state);
        self.short_circuit(l.operator, left, &l.right, l.span, state)
    }

    /// `left && right`, `left || right`, `left ?? right`: `right` is only evaluated when needed.
    fn short_circuit(&mut self, operator: LogicalOperator, left: Val, right: &'a Expression<'a>, span: Span, state: &mut State) -> Val {
        let condition = match operator {
            LogicalOperator::Coalesce => match &left {
                Val::Undefined | Val::Null => Condition::Const { value: false },
                v if v.is_const() || matches!(v, Val::Subject(s) if *s != Subject::ResolvedHost) => {
                    Condition::Const { value: true }
                }
                Val::Subject(Subject::ResolvedHost) => Condition::IsResolvable { subject: Subject::Host },
                _ => return self.unknown(span, "?? on a value unknown at compile time"),
            },
            _ => self.truth(&left),
        };
        // `a && b`: b is evaluated when a is truthy; `a || b` and `a ?? b` when it is not.
        let evaluates_right = match operator {
            LogicalOperator::And => condition.clone(),
            _ => condition.clone().not(),
        };
        match evaluates_right.clone().simplify() {
            Condition::Const { value: false } => left,
            Condition::Const { value: true } => self.eval(right, state),
            evaluates_right => {
                let mut other = state.clone();
                let right = self.eval(right, &mut other);
                *state = State::merge(&evaluates_right, other, std::mem::take(state));
                match operator {
                    LogicalOperator::And => Val::choice(condition, right, left),
                    _ => Val::choice(condition, left, right),
                }
            }
        }
    }

    fn assign(&mut self, a: &'a AssignmentExpression<'a>, state: &mut State) -> Val {
        match &a.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let name = id.name.as_str();
                let value = match a.operator {
                    AssignmentOperator::Assign => self.eval(&a.right, state),
                    op => {
                        let current = self.identifier(name, id.span, state);
                        match (op.to_binary_operator(), op.to_logical_operator()) {
                            (Some(binary), _) => {
                                let value = self.eval(&a.right, state);
                                self.binary(binary, current, value, a.span)
                            }
                            // `x ||= y` is `x = x || y` for a variable
                            (None, Some(logical)) => self.short_circuit(logical, current, &a.right, a.span, state),
                            (None, None) => self.unknown(a.span, "unsupported assignment"),
                        }
                    }
                };
                state.assign(name, value.clone());
                value
            }
            target => {
                let value = self.eval(&a.right, state);
                // Mutating an object or array: forget the base variable.
                match target.as_member_expression().and_then(|m| base_identifier(m.object())) {
                    Some(base) => {
                        let unknown = self.unknown(a.span, "object mutation is not supported");
                        state.assign(base, unknown);
                    }
                    // destructuring or exotic targets: anything may change
                    None => self.effects = true,
                }
                value
            }
        }
    }

    fn update(&mut self, u: &'a UpdateExpression<'a>, state: &mut State) -> Val {
        let SimpleAssignmentTarget::AssignmentTargetIdentifier(id) = &u.argument else {
            return self.unknown(u.span, "unsupported update target");
        };
        let name = id.name.as_str();
        let current = self.identifier(name, id.span, state);
        let span = u.span;
        let old = self.lift(vec![current], &mut |c, v| {
            if v[0].is_const() {
                Val::Num(to_number(&v[0]))
            } else {
                c.unknown(span, "update of a value unknown at compile time")
            }
        });
        let delta = if u.operator == UpdateOperator::Increment { 1.0 } else { -1.0 };
        let new = self.lift(vec![old.clone()], &mut |_, v| match &v[0] {
            Val::Num(n) => Val::Num(n + delta),
            other => other.clone(),
        });
        state.assign(name, new.clone());
        if u.prefix { new } else { old }
    }

    /// Applies `f` to `values`, splitting on `Choice` values so that `f` only sees plain values.
    fn lift(&mut self, values: Vec<Val>, f: &mut dyn FnMut(&mut Self, Vec<Val>) -> Val) -> Val {
        let Some(index) = values.iter().position(|v| matches!(v, Val::Choice(..))) else {
            return f(self, values);
        };
        let Val::Choice(condition, a, b) = values[index].clone() else { unreachable!() };
        let mut left = values.clone();
        left[index] = *a;
        let mut right = values;
        right[index] = *b;
        let a = self.lift(left, f);
        let b = self.lift(right, f);
        Val::choice(*condition, a, b)
    }

    fn binary(&mut self, operator: BinaryOperator, left: Val, right: Val, span: Span) -> Val {
        self.lift(vec![left, right], &mut |c, v| {
            let (a, b) = (&v[0], &v[1]);
            match operator {
                BinaryOperator::Equality => c.equals(a, b, false, span),
                BinaryOperator::StrictEquality => c.equals(a, b, true, span),
                BinaryOperator::Inequality => { let e = c_equals(c, a, b, false, span); c.not_val(e) },
                BinaryOperator::StrictInequality => { let e = c_equals(c, a, b, true, span); c.not_val(e) },
                BinaryOperator::LessThan => c.compare(a, Comparison::Lt, b, span),
                BinaryOperator::LessEqualThan => c.compare(a, Comparison::Le, b, span),
                BinaryOperator::GreaterThan => c.compare(a, Comparison::Gt, b, span),
                BinaryOperator::GreaterEqualThan => c.compare(a, Comparison::Ge, b, span),
                BinaryOperator::Addition => match (to_primitive_string(a), to_primitive_string(b)) {
                    _ if a.is_const() && b.is_const() && !matches!(a, Val::Str(_)) && !matches!(b, Val::Str(_)) => {
                        Val::Num(to_number(a) + to_number(b))
                    }
                    (Some(x), Some(y)) => Val::Str(x + &y),
                    _ => c.unknown(span, "string built from the request"),
                },
                BinaryOperator::Subtraction | BinaryOperator::Multiplication | BinaryOperator::Division | BinaryOperator::Remainder
                    if a.is_const() && b.is_const() =>
                {
                    let (x, y) = (to_number(a), to_number(b));
                    Val::Num(match operator {
                        BinaryOperator::Subtraction => x - y,
                        BinaryOperator::Multiplication => x * y,
                        BinaryOperator::Division => x / y,
                        _ => x % y,
                    })
                }
                _ => c.unknown(span, "unsupported binary operation"),
            }
        })
    }

    fn not_val(&mut self, value: Val) -> Val {
        match value {
            Val::Bool(b) => Val::Bool(!b),
            Val::Cond(c) => Val::Cond(c.not()),
            other => other,
        }
    }

    /// `a == b` (or `===` when strict), with no `Choice` operands.
    fn equals(&mut self, a: &Val, b: &Val, strict: bool, span: Span) -> Val {
        if a.is_const() && b.is_const() {
            return Val::Bool(const_equals(a, b, strict));
        }
        let (dynamic, constant) = if b.is_const() { (a, b) } else { (b, a) };
        if !constant.is_const() {
            return self.unknown(span, "comparison between two values unknown at compile time");
        }
        let cond = |c: Condition| Val::Cond(c.simplify());
        match (dynamic, constant) {
            (Val::Subject(Subject::ResolvedHost), Val::Null) => cond(Condition::IsResolvable { subject: Subject::Host }.not()),
            (Val::Subject(Subject::ResolvedHost), Val::Undefined) if !strict => {
                cond(Condition::IsResolvable { subject: Subject::Host }.not())
            }
            (Val::Subject(Subject::ResolvedHost), Val::Str(v)) => cond(
                Condition::IsResolvable { subject: Subject::Host }
                    .and(Condition::Equals { subject: Subject::ResolvedHost, value: v.clone() }),
            ),
            (Val::Subject(_) | Val::Substring(..) | Val::Length(_), Val::Null | Val::Undefined) => Val::Bool(false),
            (Val::Subject(s), Val::Str(v)) => cond(Condition::Equals { subject: *s, value: v.clone() }),
            (Val::Substring(s, start, end), Val::Str(v)) => match substring_equals(*s, *start, *end, v) {
                Some(c) => cond(c),
                None => self.unknown(span, "substring comparison with glob characters"),
            },
            (Val::Length(s), Val::Num(k)) => match length_condition(*s, Comparison::Eq, *k) {
                Some(c) => cond(c),
                None => self.unknown(span, "length comparison out of range"),
            },
            (Val::IndexOf(s, v), Val::Num(k)) => match index_condition(*s, v, Comparison::Eq, *k) {
                Some(c) => cond(c),
                None => self.unknown(span, "unsupported indexOf comparison"),
            },
            (Val::Levels(s), Val::Num(k)) => cond(levels_condition(*s, Comparison::Eq, *k)),
            (Val::Cond(c), Val::Bool(b)) => cond(if *b { c.clone() } else { c.clone().not() }),
            (Val::Cond(c), Val::Num(n)) if !strict && (*n == 0.0 || *n == 1.0) => {
                cond(if *n == 1.0 { c.clone() } else { c.clone().not() })
            }
            (Val::Cond(_), _) => Val::Bool(false),
            (Val::Unknown(u), _) => self.unknown(span, u.reason.clone()),
            (Val::Array(_) | Val::Object(_) | Val::Function(..) | Val::Builtin(_), Val::Null | Val::Undefined) => Val::Bool(false),
            _ => self.unknown(span, "unsupported comparison"),
        }
    }

    /// `a <op> b` for relational operators.
    fn compare(&mut self, a: &Val, comparison: Comparison, b: &Val, span: Span) -> Val {
        if a.is_const() && b.is_const() {
            let result = match (a, b) {
                (Val::Str(x), Val::Str(y)) => comparison.holds_ord(x.cmp(y)),
                _ => {
                    let (x, y) = (to_number(a), to_number(b));
                    !x.is_nan() && !y.is_nan() && comparison.holds_ord(x.partial_cmp(&y).expect("not NaN"))
                }
            };
            return Val::Bool(result);
        }
        let (dynamic, comparison, constant) = if b.is_const() { (a, comparison, b) } else { (b, comparison.flip(), a) };
        let Val::Num(k) = constant else {
            return self.unknown(span, "unsupported comparison");
        };
        match dynamic {
            Val::IndexOf(s, v) => match index_condition(*s, v, comparison, *k) {
                Some(c) => Val::Cond(c.simplify()),
                None => self.unknown(span, "unsupported indexOf comparison"),
            },
            Val::Levels(s) => Val::Cond(levels_condition(*s, comparison, *k)),
            Val::Length(s) => match length_condition(*s, comparison, *k) {
                Some(c) => Val::Cond(c),
                None => self.unknown(span, "length comparison out of range"),
            },
            Val::Unknown(u) => self.unknown(span, u.reason.clone()),
            _ => self.unknown(span, "unsupported comparison"),
        }
    }

    fn property(&mut self, object: &Val, name: &str, span: Span) -> Val {
        match (object, name) {
            (Val::Str(s), "length") => Val::Num(s.encode_utf16().count() as f64),
            (Val::Array(items), "length") => Val::Num(items.len() as f64),
            (Val::Array(items), index) => match index.parse::<usize>() {
                Ok(i) => items.get(i).cloned().unwrap_or(Val::Undefined),
                Err(_) => Val::Undefined,
            },
            (Val::Str(s), index) => match index.parse::<usize>() {
                Ok(i) => s.chars().nth(i).map(|c| Val::Str(c.to_string())).unwrap_or(Val::Undefined),
                Err(_) => Val::Undefined,
            },
            (Val::Object(fields), key) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()).unwrap_or(Val::Undefined),
            (Val::Subject(s), "length") if *s != Subject::ResolvedHost => Val::Length(*s),
            (Val::Unknown(u), _) => self.unknown(span, u.reason.clone()),
            _ => self.unknown(span, format!("property `{name}` unknown at compile time")),
        }
    }

    // ---------------------------------------------------------------- calls

    fn call_expression(&mut self, call: &'a CallExpression<'a>, state: &mut State) -> Val {
        let mut args = Vec::new();
        for argument in &call.arguments {
            match argument.as_expression() {
                Some(e) => args.push(self.eval(e, state)),
                None => return self.unknown(call.span, "spread arguments are not supported"),
            }
        }
        match &call.callee {
            Expression::StaticMemberExpression(m) => {
                let receiver = self.eval(&m.object, state);
                let method = m.property.name.as_str();
                if let (Val::Array(items), Some(Val::Function(index, depth))) = (&receiver, args.first()) {
                    if let Some(value) = self.array_callback(method, items, *index, *depth, state, call.span) {
                        return value;
                    }
                }
                let callback = args.iter().any(|a| matches!(a, Val::Function(..)));
                let mutable = may_hold_object(&receiver);
                let mut values = vec![receiver];
                values.extend(args);
                let result = self.lift(values, &mut |c, v| c.method(&v[0], method, &v[1..], call.span));
                if contains_unknown(&result) {
                    if callback {
                        // the callback may change anything
                        self.effects = true;
                    } else if mutable {
                        // the method may mutate its receiver
                        match base_identifier(&m.object) {
                            Some(name) => {
                                let unknown = self.unknown(call.span, format!("`{method}` may modify `{name}`"));
                                state.assign(name, unknown);
                            }
                            None => self.effects = true,
                        }
                    }
                }
                result
            }
            callee => {
                let function = self.eval(callee, state);
                match function {
                    Val::Function(index, depth) => self.call_in(index, depth, args, state),
                    Val::Builtin(name) => self.lift(args, &mut |c, v| c.builtin(name, &v, call.span)),
                    Val::Unknown(u) if matches!(callee, Expression::Identifier(id) if id.name == "eval" || id.name == "Function") => {
                        self.effects = true;
                        self.unknown(call.span, u.reason.clone())
                    }
                    Val::Unknown(u) => self.unknown(call.span, u.reason.clone()),
                    _ => self.unknown(call.span, "call of a value that is not a function"),
                }
            }
        }
    }

    /// Calls a user defined function from the caller's environment, propagating its side effects.
    fn call_in(&mut self, index: usize, depth: usize, args: Vec<Val>, state: &mut State) -> Val {
        let (value, new_state) = self.call(index, depth, args, state);
        for (i, scope) in new_state.scopes.into_iter().take(depth).enumerate() {
            if let Some(slot) = state.scopes.get_mut(i) {
                *slot = scope;
            }
        }
        value
    }

    /// `array.forEach(fn)`, `some`, `every`, `find`, `findIndex`, `filter`, `map`.
    fn array_callback(&mut self, method: &str, items: &[Val], index: usize, depth: usize, state: &mut State, span: Span) -> Option<Val> {
        if !matches!(method, "forEach" | "some" | "every" | "find" | "findIndex" | "filter" | "map") {
            return None;
        }
        let array = Val::Array(items.to_vec());
        let mut results = Vec::new();
        let mut symbolic = false;
        for (i, item) in items.iter().enumerate() {
            let before = (symbolic && method != "forEach" && method != "map").then(|| state.clone());
            let value = self.call_in(index, depth, vec![item.clone(), Val::Num(i as f64), array.clone()], state);
            if before.is_some_and(|b| b != *state) {
                // a later call only happens on some paths: its side effects cannot be tracked
                self.effects = true;
            }
            let truth = self.truth(&value);
            let stop = match (method, &truth) {
                ("some" | "find" | "findIndex", Condition::Const { value: true }) => true,
                ("every", Condition::Const { value: false }) => true,
                _ => false,
            };
            symbolic |= !matches!(truth, Condition::Const { .. });
            results.push((item.clone(), value, truth));
            if stop {
                break;
            }
        }
        Some(match method {
            "forEach" => Val::Undefined,
            "map" => Val::Array(results.into_iter().map(|(_, v, _)| v).collect()),
            "some" => Val::Cond(Condition::Any { conditions: results.into_iter().map(|(_, _, t)| t).collect() }.simplify()),
            "every" => Val::Cond(Condition::All { conditions: results.into_iter().map(|(_, _, t)| t).collect() }.simplify()),
            "find" | "findIndex" => {
                let mut value = if method == "find" { Val::Undefined } else { Val::Num(-1.0) };
                for (i, (item, _, truth)) in results.into_iter().enumerate().rev() {
                    let found = if method == "find" { item } else { Val::Num(i as f64) };
                    value = Val::choice(truth, found, value);
                }
                value
            }
            _ => {
                // filter
                let mut kept = Vec::new();
                for (item, _, truth) in results {
                    match truth {
                        Condition::Const { value: true } => kept.push(item),
                        Condition::Const { value: false } => {}
                        _ => return Some(self.unknown(span, "filter with a predicate that depends on the request")),
                    }
                }
                Val::Array(kept)
            }
        })
    }

    /// Calls a user defined function; returns its value and the resulting environment.
    fn call(&mut self, index: usize, depth: usize, args: Vec<Val>, state: &State) -> (Val, State) {
        let function = self.functions[index];
        if self.depth >= MAX_CALL_DEPTH {
            return (self.unknown(function.span(), "recursion is too deep"), state.clone());
        }
        if function.params().rest.is_some() {
            return (self.unknown(function.span(), "rest parameters are not supported"), state.clone());
        }
        let mut scopes: Vec<BTreeMap<String, Val>> = state.scopes.iter().take(depth).cloned().collect();
        let mut locals = BTreeMap::new();
        // A named function expression can refer to itself.
        if let Callable::Function(f) = function {
            if let Some(id) = &f.id {
                locals.insert(id.name.as_str().to_string(), Val::Function(index, depth));
            }
        }
        for (i, parameter) in function.params().items.iter().enumerate() {
            let BindingPattern::BindingIdentifier(id) = &parameter.pattern else {
                return (self.unknown(parameter.span, "destructuring parameters are not supported"), state.clone());
            };
            locals.insert(id.name.as_str().to_string(), args.get(i).cloned().unwrap_or(Val::Undefined));
        }
        scopes.push(locals);
        let mut callee = State { function_scope: scopes.len() - 1, scopes };
        if let Some(expression) = function.expression_body() {
            self.depth += 1;
            let value = self.eval(expression, &mut callee);
            self.depth -= 1;
            callee.scopes.truncate(depth);
            return (value, callee);
        }
        let Some(body) = function.body() else {
            return (Val::Undefined, state.clone());
        };
        let statements: Vec<&'a Statement<'a>> = body.statements.iter().collect();
        self.hoist_vars(&statements, &mut callee);
        self.hoist(&statements, &mut callee);

        self.depth += 1;
        let flow = self.exec_seq(&statements, callee);
        self.depth -= 1;
        if halts(&flow) {
            self.effects = true;
        }
        let (value, mut result) = self.flow_value(flow);
        result.scopes.truncate(depth);
        (value, result)
    }

    /// Collapses a function body flow into its returned value and final environment.
    fn flow_value(&mut self, flow: Flow) -> (Val, State) {
        match flow {
            Flow::Return(value, state) => (value, state),
            Flow::Fall(state) => (Val::Undefined, state),
            Flow::Break(state) | Flow::Continue(state) => (Val::Undefined, state),
            Flow::Unreachable => (Val::Undefined, State::default()),
            Flow::Fork(c, a, b) => {
                let (va, sa) = self.flow_value(*a);
                let (vb, sb) = self.flow_value(*b);
                let state = State::merge(&c, sa, sb);
                (Val::choice(c, va, vb), state)
            }
        }
    }

    fn builtin(&mut self, name: &'static str, args: &[Val], span: Span) -> Val {
        let arg = |i: usize| args.get(i).cloned().unwrap_or(Val::Undefined);
        let text = |i: usize| to_js_string(&arg(i));
        let subject = |i: usize| match arg(i) {
            Val::Subject(s) => Some(s),
            _ => None,
        };
        let unknown = |c: &mut Self| c.unknown(span, format!("{name}() with arguments unknown at compile time"));
        let resolver = StaticResolver::default();

        match name {
            "alert" => Val::Undefined,
            // The runtime reports a single address for the Ex variant too.
            "myIpAddress" | "myIpAddressEx" => Val::Subject(Subject::MyIp),
            "dnsResolve" => match (subject(0), text(0)) {
                (Some(Subject::Host | Subject::HostLowercase | Subject::ResolvedHost), _) => Val::Subject(Subject::ResolvedHost),
                (Some(Subject::MyIp), _) => Val::Subject(Subject::MyIp),
                (None, Some(t)) if t.parse::<std::net::IpAddr>().is_ok() => Val::Str(t),
                _ => unknown(self),
            },
            "isPlainHostName" => match (subject(0), text(0)) {
                (Some(s), _) => Val::Cond(Condition::IsPlainHostName { subject: s }),
                (None, Some(t)) => Val::Bool(builtins::is_plain_host_name(&t)),
                _ => unknown(self),
            },
            "dnsDomainLevels" => match (subject(0), text(0)) {
                (Some(s), _) => Val::Levels(s),
                (None, Some(t)) => Val::Num(builtins::dns_domain_levels(&t) as f64),
                _ => unknown(self),
            },
            "convert_addr" => match text(0) {
                Some(t) => Val::Num(builtins::convert_addr(&t) as f64),
                None => unknown(self),
            },
            "dnsDomainIs" | "localHostOrDomainIs" | "shExpMatch" => {
                let Some(pattern) = text(1) else { return unknown(self) };
                match (subject(0), text(0)) {
                    (Some(s), _) => Val::Cond(match name {
                        "dnsDomainIs" => Condition::DnsDomainIs { subject: s, domain: pattern },
                        "localHostOrDomainIs" => Condition::LocalHostOrDomainIs { subject: s, hostdom: pattern },
                        _ => Condition::Matches { subject: s, pattern },
                    }),
                    (None, Some(t)) => Val::Bool(match name {
                        "dnsDomainIs" => builtins::dns_domain_is(&t, &pattern),
                        "localHostOrDomainIs" => builtins::local_host_or_domain_is(&t, &pattern),
                        _ => builtins::sh_exp_match(&t, &pattern),
                    }),
                    _ => unknown(self),
                }
            }
            "isResolvable" | "isResolvableEx" => match (subject(0), text(0)) {
                (Some(s), _) => Val::Cond(Condition::IsResolvable { subject: s }),
                (None, Some(t)) if t.parse::<std::net::IpAddr>().is_ok() => Val::Bool(true),
                _ => unknown(self),
            },
            "isInNet" => {
                let (Some(pattern), Some(mask)) = (text(1), text(2)) else { return unknown(self) };
                match (subject(0), text(0)) {
                    (Some(s), _) => Val::Cond(Condition::InNet { subject: s, pattern, mask }),
                    (None, Some(t)) if t.parse::<std::net::IpAddr>().is_ok() => {
                        Val::Bool(builtins::is_in_net(&resolver, &t, &pattern, &mask))
                    }
                    _ => unknown(self),
                }
            }
            "isInNetEx" => {
                let Some(prefix) = text(1) else { return unknown(self) };
                match (subject(0), text(0)) {
                    (Some(s), _) => Val::Cond(Condition::InNetEx { subject: s, prefix }),
                    (None, Some(t)) if t.parse::<std::net::IpAddr>().is_ok() => {
                        Val::Bool(builtins::is_in_net_ex(&resolver, &t, &prefix))
                    }
                    _ => unknown(self),
                }
            }
            "weekdayRange" | "dateRange" | "timeRange" => {
                let mut converted = Vec::new();
                for value in args {
                    converted.push(match value {
                        Val::Num(n) => Arg::Num(*n as i64),
                        other => match to_js_string(other) {
                            Some(s) => Arg::Str(s),
                            None => return unknown(self),
                        },
                    });
                }
                Val::Cond(match name {
                    "weekdayRange" => Condition::WeekdayRange { args: converted },
                    "dateRange" => Condition::DateRange { args: converted },
                    _ => Condition::TimeRange { args: converted },
                })
            }
            _ => self.unknown(span, format!("{name}() is not supported by the static analysis")),
        }
    }

    fn method(&mut self, receiver: &Val, method: &str, args: &[Val], span: Span) -> Val {
        let text = |i: usize| args.get(i).and_then(to_js_string);
        match receiver {
            Val::Str(s) => match string_method(s, method, args) {
                Some(value) => value,
                None => self.unknown(span, format!("string method `{method}` is not supported")),
            },
            Val::Array(items) => match (method, args) {
                ("indexOf", [needle, ..]) if needle.is_const() => {
                    Val::Num(items.iter().position(|i| const_equals(i, needle, true)).map(|p| p as f64).unwrap_or(-1.0))
                }
                ("includes", [needle, ..]) if needle.is_const() => {
                    Val::Bool(items.iter().any(|i| const_equals(i, needle, true)))
                }
                ("join", _) => {
                    let separator = text(0).unwrap_or_else(|| ",".into());
                    let parts: Option<Vec<String>> = items
                        .iter()
                        .map(|i| match i {
                            Val::Undefined | Val::Null => Some(String::new()),
                            other => to_js_string(other),
                        })
                        .collect();
                    match parts {
                        Some(parts) => Val::Str(parts.join(&separator)),
                        None => self.unknown(span, "join of values unknown at compile time"),
                    }
                }
                ("concat", rest) => {
                    let mut out = items.clone();
                    for value in rest {
                        match value {
                            Val::Array(more) => out.extend(more.iter().cloned()),
                            other => out.push(other.clone()),
                        }
                    }
                    Val::Array(out)
                }
                _ => self.unknown(span, format!("array method `{method}` is not supported")),
            },
            Val::Subject(Subject::ResolvedHost) => {
                self.unknown(span, format!("`{method}` on dnsResolve(), which may be null"))
            }
            Val::Subject(subject) => {
                let s = *subject;
                match method {
                    "toLowerCase" | "toLocaleLowerCase" => Val::Subject(match s {
                        Subject::Host => Subject::HostLowercase,
                        Subject::Url => Subject::UrlLowercase,
                        other => other,
                    }),
                    "toString" | "valueOf" => Val::Subject(s),
                    "indexOf" if args.len() == 1 => match text(0) {
                        Some(v) => Val::IndexOf(s, v),
                        None => self.unknown(span, "indexOf with an argument unknown at compile time"),
                    },
                    "startsWith" | "endsWith" | "includes" if args.len() == 1 => match text(0) {
                        Some(value) => Val::Cond(match method {
                            "startsWith" => Condition::StartsWith { subject: s, value },
                            "endsWith" => Condition::EndsWith { subject: s, value },
                            _ => Condition::Contains { subject: s, value },
                        }),
                        None => self.unknown(span, format!("{method} with an argument unknown at compile time")),
                    },
                    "substring" | "substr" | "slice" | "charAt" => match substring_range(method, args) {
                        Some((0, None)) => Val::Subject(s),
                        Some((start, end)) => Val::Substring(s, start, end),
                        None => self.unknown(span, format!("{method} with negative or unknown bounds")),
                    },
                    "split" if s == Subject::MyIp => match text(0) {
                        // An address never contains the separator: a single element.
                        Some(sep) if !sep.is_empty() && !sep.chars().any(|c| c.is_ascii_hexdigit() || c == '.' || c == ':') => {
                            Val::Array(vec![Val::Subject(s)])
                        }
                        _ => self.unknown(span, "split of an address"),
                    },
                    _ => self.unknown(span, format!("method `{method}` on the request is not supported")),
                }
            }
            Val::Unknown(u) => self.unknown(span, u.reason.clone()),
            _ => self.unknown(span, format!("method `{method}` is not supported")),
        }
    }
}

/// Whether a flow stops on an opaque statement.
fn halts(flow: &Flow) -> bool {
    match flow {
        Flow::Return(Val::Unknown(u), _) => u.halted,
        Flow::Fork(_, a, b) => halts(a) || halts(b),
        _ => false,
    }
}

fn contains_unknown(value: &Val) -> bool {
    match value {
        Val::Unknown(_) => true,
        Val::Choice(_, a, b) => contains_unknown(a) || contains_unknown(b),
        _ => false,
    }
}

fn may_hold_object(value: &Val) -> bool {
    match value {
        Val::Array(_) | Val::Object(_) | Val::Unknown(_) => true,
        Val::Choice(_, a, b) => may_hold_object(a) || may_hold_object(b),
        _ => false,
    }
}

/// `a` in `a`, `a.b`, `a[0].c`...
fn base_identifier<'a>(expression: &'a Expression<'a>) -> Option<&'a str> {
    match expression {
        Expression::Identifier(id) => Some(id.name.as_str()),
        Expression::StaticMemberExpression(m) => base_identifier(&m.object),
        Expression::ComputedMemberExpression(m) => base_identifier(&m.object),
        Expression::ParenthesizedExpression(p) => base_identifier(&p.expression),
        _ => None,
    }
}

/// `c.equals(...)` usable inside closures borrowing `c` mutably.
fn c_equals(c: &mut Compiler, a: &Val, b: &Val, strict: bool, span: Span) -> Val {
    c.equals(a, b, strict, span)
}

trait OrdComparison {
    fn holds_ord(self, ordering: std::cmp::Ordering) -> bool;
    fn flip(self) -> Self;
}

impl OrdComparison for Comparison {
    fn holds_ord(self, ordering: std::cmp::Ordering) -> bool {
        use std::cmp::Ordering::*;
        match self {
            Comparison::Eq => ordering == Equal,
            Comparison::Ne => ordering != Equal,
            Comparison::Lt => ordering == Less,
            Comparison::Le => ordering != Greater,
            Comparison::Gt => ordering == Greater,
            Comparison::Ge => ordering != Less,
        }
    }

    /// `k <op> x` is `x <flip(op)> k`.
    fn flip(self) -> Self {
        match self {
            Comparison::Lt => Comparison::Gt,
            Comparison::Le => Comparison::Ge,
            Comparison::Gt => Comparison::Lt,
            Comparison::Ge => Comparison::Le,
            other => other,
        }
    }
}

fn compare_f64(comparison: Comparison, x: f64, k: f64) -> bool {
    match x.partial_cmp(&k) {
        Some(ordering) => comparison.holds_ord(ordering),
        None => comparison == Comparison::Ne,
    }
}

/// `subject.indexOf(value) <comparison> k`.
///
/// The index is either -1 (absent), 0 (prefix) or >= 1. The comparison must have
/// the same outcome for every index >= 1, otherwise `None` is returned.
fn index_condition(subject: Subject, value: &str, comparison: Comparison, k: f64) -> Option<Condition> {
    if value.is_empty() {
        return Some(Condition::Const { value: compare_f64(comparison, 0.0, k) });
    }
    let absent = compare_f64(comparison, -1.0, k);
    let start = compare_f64(comparison, 0.0, k);
    let middle = compare_f64(comparison, 1.0, k);
    // The outcome is constant for all indexes >= 1 only when k < 1.
    if k >= 1.0 && !(comparison == Comparison::Eq && k.fract() != 0.0) && !(comparison == Comparison::Ne && k.fract() != 0.0) {
        return None;
    }
    let contains = || Condition::Contains { subject, value: value.to_string() };
    let starts = || Condition::StartsWith { subject, value: value.to_string() };
    let mut any = Vec::new();
    if absent {
        any.push(contains().not());
    }
    if start {
        any.push(starts());
    }
    if middle {
        any.push(contains().and(starts().not()));
    }
    Some(Condition::Any { conditions: any }.simplify())
}

/// `dnsDomainLevels(subject) <comparison> k`.
fn levels_condition(subject: Subject, comparison: Comparison, k: f64) -> Condition {
    if k.is_nan() {
        return Condition::Const { value: comparison == Comparison::Ne };
    }
    if k.fract() != 0.0 {
        // levels are integers
        return match comparison {
            Comparison::Eq => Condition::Const { value: false },
            Comparison::Ne => Condition::Const { value: true },
            Comparison::Lt | Comparison::Le => Condition::DnsDomainLevels { subject, comparison: Comparison::Le, value: k.floor() as i64 },
            Comparison::Gt | Comparison::Ge => Condition::DnsDomainLevels { subject, comparison: Comparison::Ge, value: k.ceil() as i64 },
        };
    }
    Condition::DnsDomainLevels { subject, comparison, value: k as i64 }
}

/// Bounds of `substring`/`substr`/`slice`/`charAt` with constant, non negative arguments.
fn substring_range(method: &str, args: &[Val]) -> Option<(usize, Option<usize>)> {
    let index = |i: usize| -> Option<Option<usize>> {
        match args.get(i) {
            None | Some(Val::Undefined) => Some(None),
            Some(v) if v.is_const() => {
                let n = to_number(v);
                let n = if n.is_nan() { 0.0 } else { n.trunc() };
                (n >= 0.0 && n <= 1e9).then_some(Some(n as usize))
            }
            _ => None,
        }
    };
    let start = index(0)?.unwrap_or(0);
    let second = index(1)?;
    Some(match method {
        "substring" => match second {
            None => (start, None),
            Some(end) => (start.min(end), Some(start.max(end))),
        },
        "substr" => (start, second.map(|n| start + n)),
        "slice" => (start, second.map(|end| end.max(start))),
        _ => (start, Some(start + 1)), // charAt
    })
}

fn has_glob(value: &str) -> bool {
    value.contains(['*', '?'])
}

/// `subject.substring(start, end) == value`, expressed with globs (`?` matches one character).
fn substring_equals(subject: Subject, start: usize, end: Option<usize>, value: &str) -> Option<Condition> {
    let n = value.chars().count();
    let skip = "?".repeat(start);
    let glob = |pattern: String| -> Option<Condition> {
        (!has_glob(value)).then_some(Condition::Matches { subject, pattern })
    };
    // The substring is empty exactly when the subject has at most `start` characters.
    let empty = || -> Condition {
        if start == 0 {
            Condition::Equals { subject, value: String::new() }
        } else {
            Condition::Matches { subject, pattern: format!("{}*", "?".repeat(start + 1)) }.not()
        }
    };
    match end {
        Some(end) if end <= start => Some(Condition::Const { value: n == 0 }),
        _ if n == 0 => Some(empty()),
        // the substring runs to the end: the subject is exactly `skip + value`
        None => {
            if start == 0 {
                Some(Condition::Equals { subject, value: value.to_string() })
            } else {
                glob(format!("{skip}{value}"))
            }
        }
        Some(end) => {
            let width = end - start;
            if n > width {
                Some(Condition::Const { value: false })
            } else if n == width {
                if start == 0 {
                    Some(Condition::StartsWith { subject, value: value.to_string() })
                } else {
                    glob(format!("{skip}{value}*"))
                }
            } else if start == 0 {
                // shorter than the window: the subject ends right after `value`
                Some(Condition::Equals { subject, value: value.to_string() })
            } else {
                glob(format!("{skip}{value}"))
            }
        }
    }
}

/// `subject.length <comparison> k`, with globs.
fn length_condition(subject: Subject, comparison: Comparison, k: f64) -> Option<Condition> {
    const MAX: f64 = 4096.0;
    let at_least = |m: f64| -> Option<Condition> {
        if m <= 0.0 {
            Some(Condition::Const { value: true })
        } else if m > MAX {
            None
        } else {
            Some(Condition::Matches { subject, pattern: format!("{}*", "?".repeat(m as usize)) })
        }
    };
    if k.is_nan() {
        return Some(Condition::Const { value: comparison == Comparison::Ne });
    }
    let exactly = |k: f64| -> Option<Condition> {
        if k < 0.0 || k.fract() != 0.0 {
            Some(Condition::Const { value: false })
        } else if k > MAX {
            None
        } else {
            Some(Condition::Matches { subject, pattern: "?".repeat(k as usize) })
        }
    };
    Some(match comparison {
        Comparison::Ge => at_least(k.ceil())?,
        Comparison::Gt => at_least(k.floor() + 1.0)?,
        Comparison::Lt => at_least(k.ceil())?.not(),
        Comparison::Le => at_least(k.floor() + 1.0)?.not(),
        Comparison::Eq => exactly(k)?,
        Comparison::Ne => exactly(k)?.not(),
    }
    .simplify())
}

fn describe(value: &Val) -> String {
    match value {
        Val::Subject(s) => s.js().to_string(),
        Val::Substring(s, start, Some(end)) => format!("{}.substring({start}, {end})", s.js()),
        Val::Substring(s, start, None) => format!("{}.substring({start})", s.js()),
        Val::Length(s) => format!("{}.length", s.js()),
        Val::IndexOf(s, v) => format!("{}.indexOf({v:?})", s.js()),
        Val::Levels(s) => format!("dnsDomainLevels({})", s.js()),
        other => format!("{other:?}"),
    }
}

/// JavaScript `Number(value)` for constants.
fn to_number(value: &Val) -> f64 {
    match value {
        Val::Undefined => f64::NAN,
        Val::Null => 0.0,
        Val::Bool(b) => f64::from(u8::from(*b)),
        Val::Num(n) => *n,
        Val::Str(s) => {
            let s = s.trim();
            if s.is_empty() {
                0.0
            } else if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                i64::from_str_radix(hex, 16).map(|n| n as f64).unwrap_or(f64::NAN)
            } else {
                match s {
                    "Infinity" | "+Infinity" => f64::INFINITY,
                    "-Infinity" => f64::NEG_INFINITY,
                    _ => s.parse::<f64>().ok().filter(|_| !s.contains(['e', 'E']) || s.parse::<f64>().is_ok()).unwrap_or(f64::NAN),
                }
            }
        }
        _ => f64::NAN,
    }
}

/// JavaScript number to string conversion (common cases).
fn js_number(n: f64) -> String {
    if n.is_nan() {
        return "NaN".into();
    }
    if n.is_infinite() {
        return if n > 0.0 { "Infinity".into() } else { "-Infinity".into() };
    }
    if n == 0.0 {
        return "0".into();
    }
    // Number::toString: shortest round-trip digits, then placement of the decimal point.
    let sign = if n < 0.0 { "-" } else { "" };
    let scientific = format!("{:e}", n.abs());
    let (mantissa, exponent) = scientific.split_once('e').expect("exponent");
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i32;
    let point = exponent.parse::<i32>().expect("exponent") + 1;
    let body = if k <= point && point <= 21 {
        format!("{digits}{}", "0".repeat((point - k) as usize))
    } else if 0 < point && point <= 21 {
        format!("{}.{}", &digits[..point as usize], &digits[point as usize..])
    } else if -6 < point && point <= 0 {
        format!("0.{}{digits}", "0".repeat((-point) as usize))
    } else {
        let e = point - 1;
        let e = if e >= 0 { format!("+{e}") } else { e.to_string() };
        if k == 1 { format!("{digits}e{e}") } else { format!("{}.{}e{e}", &digits[..1], &digits[1..]) }
    };
    format!("{sign}{body}")
}

/// `String(value)` for values known at compile time.
fn to_js_string(value: &Val) -> Option<String> {
    Some(match value {
        Val::Undefined => "undefined".into(),
        Val::Null => "null".into(),
        Val::Bool(b) => b.to_string(),
        Val::Num(n) => js_number(*n),
        Val::Str(s) => s.clone(),
        Val::Array(items) => {
            let parts: Option<Vec<String>> = items
                .iter()
                .map(|i| match i {
                    Val::Undefined | Val::Null => Some(String::new()),
                    other => to_js_string(other),
                })
                .collect();
            parts?.join(",")
        }
        Val::Object(_) => "[object Object]".into(),
        _ => return None,
    })
}

/// `ToPrimitive` for values known at compile time (arrays and objects become strings).
fn to_primitive(value: &Val) -> Option<Val> {
    match value {
        v if v.is_const() => Some(v.clone()),
        Val::Array(_) | Val::Object(_) => to_js_string(value).map(Val::Str),
        _ => None,
    }
}

/// Operand of `+` converted to a string, for constant operands.
fn to_primitive_string(value: &Val) -> Option<String> {
    to_js_string(value)
}

fn const_equals(a: &Val, b: &Val, strict: bool) -> bool {
    match (a, b) {
        (Val::Undefined, Val::Undefined) | (Val::Null, Val::Null) => true,
        (Val::Undefined, Val::Null) | (Val::Null, Val::Undefined) => !strict,
        (Val::Bool(x), Val::Bool(y)) => x == y,
        (Val::Num(x), Val::Num(y)) => x == y,
        (Val::Str(x), Val::Str(y)) => x == y,
        _ if strict => false,
        (Val::Undefined | Val::Null, _) | (_, Val::Undefined | Val::Null) => false,
        _ if a.is_const() && b.is_const() => to_number(a) == to_number(b),
        _ => false,
    }
}

fn clamp_index(i: f64, len: usize) -> usize {
    if i.is_nan() || i <= 0.0 {
        0
    } else {
        (i as usize).min(len)
    }
}

fn relative_index(i: f64, len: usize) -> usize {
    if i.is_nan() {
        0
    } else if i < 0.0 {
        len.saturating_sub((-i) as usize)
    } else {
        (i as usize).min(len)
    }
}

/// String methods evaluated at compile time.
fn string_method(s: &str, method: &str, args: &[Val]) -> Option<Val> {
    let chars: Vec<char> = s.chars().collect();
    let len = chars.len();
    let text = |i: usize| args.get(i).and_then(to_js_string);
    let num = |i: usize| args.get(i).map(to_number);
    let slice = |a: usize, b: usize| chars[a..b.max(a)].iter().collect::<String>();
    Some(match method {
        "toLowerCase" | "toLocaleLowerCase" => Val::Str(s.to_lowercase()),
        "toUpperCase" | "toLocaleUpperCase" => Val::Str(s.to_uppercase()),
        "trim" => Val::Str(s.trim().to_string()),
        "toString" | "valueOf" => Val::Str(s.to_string()),
        "indexOf" => {
            let needle = text(0)?;
            let from = clamp_index(num(1).unwrap_or(0.0), len);
            let haystack: String = chars[from..].iter().collect();
            Val::Num(haystack.find(&needle).map(|byte| (haystack[..byte].chars().count() + from) as f64).unwrap_or(-1.0))
        }
        "lastIndexOf" => {
            let needle = text(0)?;
            Val::Num(s.rfind(&needle).map(|byte| s[..byte].chars().count() as f64).unwrap_or(-1.0))
        }
        "startsWith" => Val::Bool(s.starts_with(&text(0)?)),
        "endsWith" => Val::Bool(s.ends_with(&text(0)?)),
        "includes" => Val::Bool(s.contains(&text(0)?)),
        "charAt" => Val::Str(chars.get(num(0).unwrap_or(0.0) as usize).map(|c| c.to_string()).unwrap_or_default()),
        "substring" => {
            let a = clamp_index(num(0).unwrap_or(0.0), len);
            let b = match args.get(1) {
                Some(Val::Undefined) | None => len,
                Some(v) => clamp_index(to_number(v), len),
            };
            Val::Str(slice(a.min(b), a.max(b)))
        }
        "slice" => {
            let a = relative_index(num(0).unwrap_or(0.0), len);
            let b = match args.get(1) {
                Some(Val::Undefined) | None => len,
                Some(v) => relative_index(to_number(v), len),
            };
            Val::Str(slice(a, b))
        }
        "substr" => {
            let a = relative_index(num(0).unwrap_or(0.0), len);
            let count = match args.get(1) {
                Some(Val::Undefined) | None => len,
                Some(v) => clamp_index(to_number(v), len),
            };
            Val::Str(slice(a, (a + count).min(len)))
        }
        "split" => match args.first() {
            None | Some(Val::Undefined) => Val::Array(vec![Val::Str(s.to_string())]),
            Some(separator) => {
                let separator = to_js_string(separator)?;
                if separator.is_empty() {
                    Val::Array(chars.iter().map(|c| Val::Str(c.to_string())).collect())
                } else {
                    Val::Array(s.split(separator.as_str()).map(|p| Val::Str(p.to_string())).collect())
                }
            }
        },
        "concat" => {
            let mut out = s.to_string();
            for a in args {
                out.push_str(&to_js_string(a)?);
            }
            Val::Str(out)
        }
        "replace" => {
            let (from, to) = (text(0)?, text(1)?);
            Val::Str(s.replacen(&from, &to, 1))
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests;
