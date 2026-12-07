use crate::logic::ProxyType::Direct;
use crate::conditions::PacCondition;
use crate::proxy_types::ProxyType;

pub trait ToJs {
    fn to_js(&self) -> String;
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub enum PacExpression {
    Proxy(ProxyType),
    /// condition, if branch, optional else branch (`None`: falls through, i.e. no proxy decision)
    Condition(Box<PacCondition>, Box<PacExpression>, Option<Box<PacExpression>>),
}

impl ToJs for PacExpression {
    fn to_js(&self) -> String {
        match self {
            PacExpression::Proxy(proxy) => format!("return \"{}\";", proxy.to_js()),
            PacExpression::Condition(cond, if_branch, else_branch) => {
                let mut js = format!("if ({}) {{ {} }}", cond.to_js(), if_branch.to_js());
                if let Some(else_expr) = else_branch {
                    js.push_str(&format!(" else {{ {} }}", else_expr.to_js()));
                }
                js
            }
        }
    }
}

impl PacExpression {
    /// Human readable, indented rendering of the decision tree.
    pub fn pretty(&self) -> String {
        let mut out = String::new();
        self.pretty_into(&mut out, 0);
        out
    }

    fn pretty_into(&self, out: &mut String, depth: usize) {
        let pad = "  ".repeat(depth);
        match self {
            PacExpression::Proxy(proxy) => out.push_str(&format!("{pad}=> {proxy}\n")),
            PacExpression::Condition(condition, then, otherwise) => {
                out.push_str(&format!("{pad}if {}\n", condition.to_js()));
                then.pretty_into(out, depth + 1);
                match otherwise {
                    Some(otherwise) => {
                        out.push_str(&format!("{pad}else\n"));
                        otherwise.pretty_into(out, depth + 1);
                    }
                    None => out.push_str(&format!("{pad}else\n{pad}  => (no decision)\n")),
                }
            }
        }
    }

    /// Walks the decision tree. `None` means the script returns no decision.
    pub fn evaluate(&self, ctx: &crate::conditions::EvalContext) -> Option<&ProxyType> {
        match self {
            PacExpression::Proxy(proxy) => Some(proxy),
            PacExpression::Condition(condition, then, otherwise) => {
                if condition.evaluate(ctx) {
                    then.evaluate(ctx)
                } else {
                    otherwise.as_ref().and_then(|e| e.evaluate(ctx))
                }
            }
        }
    }

    pub fn from_proxy_string(proxy_str: &str) -> Option<PacExpression> {
        if proxy_str == "DIRECT" {
            return Some(PacExpression::Proxy(Direct));
        }

        ProxyType::from_str(proxy_str).map(PacExpression::Proxy)
    }
}
