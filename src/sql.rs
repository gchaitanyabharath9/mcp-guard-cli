//! Read-only SQL validation on the `sqlparser` AST.
//!
//! Accepts exactly one `SELECT`-shaped statement (including CTEs and set
//! operations), rejects every other statement kind, blocks a list of
//! side-effecting or file/network-reaching functions, and requires every
//! referenced relation to be on an allowlist.

use sqlparser::ast::{
    Expr, Ident, ObjectName, Query, SetExpr, Statement, TableFactor, Visit, Visitor,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;
use sqlparser::tokenizer::{Token, Tokenizer};
use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

/// Functions that read files, sleep, shell out, or reach other hosts.
pub const DANGEROUS_FUNCTIONS: &[&str] = &[
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "lo_import",
    "lo_export",
    "dblink",
    "dblink_exec",
    "xp_cmdshell",
    "sleep",
    "pg_sleep",
    "query_to_xml",
    "copy_to",
    "inet_server_addr",
];

#[derive(Default)]
struct Collector {
    relations: Vec<String>,
    /// `WITH` names visible in each enclosing query, innermost last.
    scopes: Vec<HashSet<String>>,
    /// Names visible inside each `WITH` body, keyed by the body's address in the tree.
    cte_bodies: HashMap<*const Query, HashSet<String>>,
    blocked_fn: Option<String>,
    side_effect: Option<&'static str>,
}

/// An identifier as PostgreSQL compares it: unquoted names fold to lower case, quoted names
/// keep their case. A quoted plain lower-case name is the same name as the unquoted one; any
/// other quoted name keeps its quotes, so it cannot be mistaken for an unquoted or dotted name.
fn folded(ident: &Ident) -> String {
    let v = &ident.value;
    let plain = v.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        && v.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '$');
    match ident.quote_style {
        None => v.to_lowercase(),
        Some('"') if plain => v.clone(),
        Some(_) => ident.to_string(),
    }
}

fn folded_name(name: &ObjectName) -> String {
    let parts: Vec<String> = name
        .0
        .iter()
        .map(|p| p.as_ident().map_or_else(|| p.to_string(), folded))
        .collect();
    parts.join(".")
}

/// Only reads may appear anywhere in a query. `SELECT ... INTO` creates a table, a `WITH`
/// body can hold `INSERT`/`UPDATE`/`DELETE`, and the `TABLE name` shorthand reads a relation
/// the parser does not report, so anything not listed here is rejected.
fn side_effect_of(body: &SetExpr) -> Option<&'static str> {
    match body {
        SetExpr::Select(s) if s.into.is_some() => Some("SELECT ... INTO creates a table"),
        SetExpr::SetOperation { left, right, .. } => {
            side_effect_of(left).or_else(|| side_effect_of(right))
        }
        SetExpr::Query(q) => side_effect_of(&q.body),
        SetExpr::Select(_) | SetExpr::Values(_) => None,
        _ => Some("only SELECT-shaped queries are permitted (no writes or TABLE shorthand)"),
    }
}

impl Collector {
    /// Compares names without their quotes: `"pg_sleep"()` is `pg_sleep()`.
    fn check_function(&mut self, name: &ObjectName) -> ControlFlow<()> {
        let last = name
            .0
            .last()
            .and_then(|p| p.as_ident())
            .map(|i| i.value.to_lowercase())
            .unwrap_or_default();
        if DANGEROUS_FUNCTIONS.contains(&last.as_str()) {
            self.blocked_fn = Some(last);
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }
}

impl Visitor for Collector {
    type Break = ();

    fn pre_visit_query(&mut self, q: &Query) -> ControlFlow<()> {
        if !q.locks.is_empty() {
            self.side_effect = Some("locking clauses (FOR UPDATE/SHARE) are not read-only");
        }
        if let Some(why) = side_effect_of(&q.body) {
            self.side_effect = Some(why);
        }
        let mut visible = self
            .cte_bodies
            .remove(&(q as *const Query))
            .or_else(|| self.scopes.last().cloned())
            .unwrap_or_default();
        if let Some(with) = &q.with {
            let names: Vec<String> = with
                .cte_tables
                .iter()
                .map(|c| folded(&c.alias.name))
                .collect();
            // A body sees the earlier names; with RECURSIVE it sees all of them.
            for (i, cte) in with.cte_tables.iter().enumerate() {
                let mut inside = visible.clone();
                let upto = if with.recursive { names.len() } else { i };
                inside.extend(names[..upto].iter().cloned());
                self.cte_bodies.insert(&*cte.query as *const Query, inside);
            }
            visible.extend(names);
        }
        self.scopes.push(visible);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _q: &Query) -> ControlFlow<()> {
        self.scopes.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_relation(&mut self, rel: &ObjectName) -> ControlFlow<()> {
        let name = folded_name(rel);
        let from_with = rel.0.len() == 1 && self.scopes.last().is_some_and(|s| s.contains(&name));
        if !from_with {
            self.relations.push(name.to_lowercase());
        }
        ControlFlow::Continue(())
    }

    /// A function in `FROM` is not a `WITH` name, even if one is spelled the same, and with
    /// `LATERAL` the parser reports it neither as a relation nor as an expression.
    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<()> {
        let name = match factor {
            TableFactor::Function { name, .. }
            | TableFactor::Table {
                name,
                args: Some(_),
                ..
            } => name,
            _ => return ControlFlow::Continue(()),
        };
        self.relations.push(folded_name(name).to_lowercase());
        self.check_function(name)
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<()> {
        if let Expr::Function(f) = expr {
            return self.check_function(&f.name);
        }
        ControlFlow::Continue(())
    }
}

/// SQL arguments longer than this are rejected before parsing.
pub const MAX_SQL_BYTES: usize = 1024 * 1024;

/// SQL up to this length is checked on the caller's thread. Its parse tree is at most about
/// 2,000 levels deep, well inside a 1 MiB stack.
const INLINE_SQL_BYTES: usize = 4 * 1024;

/// Stack reserved per byte of SQL when checking longer input on its own thread.
///
/// Operator, cast, subscript and `UNION` chains are parsed in a loop into a left-deep tree,
/// so tree depth grows with input length and is not limited by the parser's recursion limit.
/// The tree is then walked and dropped recursively. Measured worst case (sqlparser 0.64,
/// debug build): about 95 bytes of stack per byte of SQL. 256 leaves a margin. The stack is
/// reserved address space; pages are committed only as they are used.
const STACK_BYTES_PER_SQL_BYTE: usize = 256;

/// Returns the sorted list of relations the query reads, or the reason it was rejected.
///
/// Input longer than [`MAX_SQL_BYTES`] is rejected. Input longer than 4 KiB is checked on a
/// dedicated thread whose stack is sized from its length, so a deeply chained expression
/// cannot overflow the caller's stack. If that thread cannot be started or fails, the query
/// is rejected.
pub fn validate_read_only_sql(
    sql: &str,
    allowed_relations: &HashSet<String>,
) -> Result<Vec<String>, String> {
    if sql.len() > MAX_SQL_BYTES {
        return Err(format!("SQL argument exceeds {MAX_SQL_BYTES} bytes"));
    }
    if sql.len() <= INLINE_SQL_BYTES {
        return check_read_only_sql(sql, allowed_relations);
    }
    let stack = 1024 * 1024 + sql.len() * STACK_BYTES_PER_SQL_BYTE;
    std::thread::scope(|s| {
        match std::thread::Builder::new()
            .name("mcp-guard-sql".into())
            .stack_size(stack)
            .spawn_scoped(s, || check_read_only_sql(sql, allowed_relations))
        {
            Ok(h) => h
                .join()
                .unwrap_or_else(|_| Err("SQL check could not run: checker failed".into())),
            Err(e) => Err(format!("SQL check could not run: {e}")),
        }
    })
}

/// Describe a parse failure without quoting the SQL: parser messages repeat the offending token,
/// which can be a string literal holding a secret. Only the position is kept.
fn parse_error(e: &sqlparser::parser::ParserError) -> String {
    use sqlparser::parser::ParserError;
    if let ParserError::RecursionLimitExceeded = e {
        return "SQL parse error: nesting too deep".into();
    }
    let msg = e.to_string();
    match msg.rfind(" at Line: ") {
        Some(i) => {
            let pos = &msg[i + " at Line: ".len()..];
            match pos.split_once(", Column: ") {
                Some((l, c))
                    if l.bytes().all(|b| b.is_ascii_digit())
                        && c.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    format!("SQL parse error: invalid syntax at line {l}, column {c}")
                }
                _ => "SQL parse error: invalid syntax".into(),
            }
        }
        None => "SQL parse error: invalid syntax".into(),
    }
}

/// `U&"..."` spells a name with escapes. The parser reads it as `u & "..."`, which would hide
/// the real name. Text that cannot be tokenized is rejected too.
fn has_unicode_escaped_identifier(sql: &str) -> bool {
    let Ok(tokens) = Tokenizer::new(&PostgreSqlDialect {}, sql).tokenize() else {
        return true;
    };
    tokens.windows(3).any(|w| {
        matches!(
            w,
            [Token::Word(u), Token::Ampersand, Token::Word(name)]
                if u.quote_style.is_none()
                    && u.value.eq_ignore_ascii_case("u")
                    && name.quote_style == Some('"')
        )
    })
}

fn check_read_only_sql(
    sql: &str,
    allowed_relations: &HashSet<String>,
) -> Result<Vec<String>, String> {
    let statements = Parser::parse_sql(&PostgreSqlDialect {}, sql).map_err(|e| parse_error(&e))?;

    if statements.len() != 1 {
        return Err("exactly one statement is permitted (stacked statements blocked)".into());
    }
    let query = match &statements[0] {
        Statement::Query(q) => q,
        _ => return Err("only SELECT-shaped queries are permitted".into()),
    };

    if has_unicode_escaped_identifier(sql) {
        return Err("Unicode-escaped identifiers (U&\"...\") are not permitted".into());
    }

    let mut c = Collector::default();
    let _ = query.visit(&mut c);
    if let Some(why) = c.side_effect {
        return Err(why.into());
    }
    if let Some(f) = c.blocked_fn {
        return Err(format!("blocked function '{f}'"));
    }

    let allowed: HashSet<String> = allowed_relations.iter().map(|r| r.to_lowercase()).collect();
    let mut seen: Vec<String> = c.relations;
    seen.sort();
    seen.dedup();

    if seen.is_empty() {
        return Err("query must read at least one allowlisted relation".into());
    }
    for r in &seen {
        if !allowed.contains(r) {
            return Err(format!("relation '{r}' is not allowlisted"));
        }
    }
    Ok(seen)
}
