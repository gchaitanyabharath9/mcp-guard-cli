//! Read-only SQL validation on PostgreSQL's own parser (`libpg_query`).
//!
//! Accepts exactly one `SELECT` (including CTEs, set operations and `VALUES`) that reads only
//! allowlisted relations. Everything is denied unless listed here: parse-tree node types,
//! functions and cast targets.
//!
//! This inspects the statement only. It does not know what the database resolves a name to:
//! a user-defined function, operator or view can do anything, so run queries with a
//! least-privilege, read-only role as well. In particular PostgreSQL reads `alias.name` as
//! `name(alias)` when there is no such column, which only [`SqlOptions::allowed_columns`] can
//! rule out. Nor does it bound what a query costs the server: set memory limits and timeouts.

use serde_json::{Map, Value};
use std::collections::HashSet;

/// Built-in functions a query may call. All of them only compute from their arguments.
/// A policy can permit more with `allowed_functions`.
#[rustfmt::skip]
pub const ALLOWED_FUNCTIONS: &[&str] = &[
    // aggregates and window functions
    "count", "sum", "avg", "min", "max", "bool_and", "bool_or", "every", "string_agg", "array_agg",
    "json_agg", "jsonb_agg", "json_object_agg", "jsonb_object_agg", "stddev", "stddev_pop",
    "stddev_samp", "variance", "var_pop", "var_samp", "corr", "percentile_cont", "percentile_disc",
    "mode", "row_number", "rank", "dense_rank", "percent_rank", "cume_dist", "ntile", "lag", "lead",
    "first_value", "last_value", "nth_value",
    // strings
    "lower", "upper", "initcap", "length", "char_length", "character_length", "octet_length",
    "substr", "substring", "btrim", "ltrim", "rtrim", "position", "strpos", "overlay", "replace",
    "translate", "split_part", "concat", "concat_ws", "left", "right", "reverse", "starts_with",
    "like_escape", "similar_to_escape", "regexp_replace", "regexp_matches", "regexp_split_to_array",
    "to_char", "to_number", "md5",
    // numbers
    "abs", "ceil", "ceiling", "floor", "round", "trunc", "mod", "power", "sqrt", "exp", "ln", "log",
    "sign", "width_bucket",
    // dates and times
    "now", "date_part", "date_trunc", "extract", "age", "to_date", "to_timestamp", "make_date",
    "make_interval", "timezone", "overlaps",
    // arrays and JSON
    "unnest", "array_length", "cardinality", "array_to_string", "string_to_array",
    "array_position", "json_extract_path_text", "jsonb_extract_path_text", "jsonb_array_length",
    "json_array_length", "jsonb_array_elements", "json_array_elements", "jsonb_array_elements_text",
    "json_build_object", "jsonb_build_object", "json_build_array", "jsonb_build_array", "to_json",
    "to_jsonb", "row_to_json",
];

/// Types a value may be cast to. `regclass` and the other catalog types are left out.
#[rustfmt::skip]
const ALLOWED_TYPES: &[&str] = &[
    "bool", "int2", "int4", "int8", "numeric", "float4", "float8", "text", "varchar", "bpchar",
    "date", "time", "timetz", "timestamp", "timestamptz", "interval", "uuid", "json", "jsonb",
    "bytea",
];

/// Parse-tree node types a query may contain.
#[rustfmt::skip]
const ALLOWED_NODES: &[&str] = &[
    "SelectStmt", "ResTarget", "ColumnRef", "String", "Integer", "Float", "Boolean", "BitString",
    "AConst", "AStar", "AExpr", "BoolExpr", "NullTest", "BooleanTest", "CaseExpr", "CaseWhen",
    "CoalesceExpr", "MinMaxExpr", "SubLink", "RangeVar", "JoinExpr", "RangeSubselect",
    "RangeFunction", "FuncCall", "CommonTableExpr", "SortBy", "WindowDef", "TypeCast", "List",
    "AArrayExpr", "RowExpr", "AIndirection", "AIndices", "GroupingSet", "GroupingFunc",
    "SqlvalueFunction", "CollateClause", "NamedArgExpr",
];

/// A relation as `(schema, name)`; the schema is empty when the query does not give one.
type Relation = (String, String);

/// Calls per query to functions whose result can be many times the size of their input.
const MAX_EXPANDING_CALLS: usize = 4;

/// `WITH` entries per query.
const MAX_CTES: usize = 64;

/// What a query may use beyond the built-in rules.
#[derive(Default)]
pub struct SqlOptions<'a> {
    /// Functions permitted besides [`ALLOWED_FUNCTIONS`] (`name` or `schema.name`).
    pub allowed_functions: Option<&'a HashSet<String>>,
    /// If not empty, every name written after a dot (`alias.name`, `(value).name`) must be in it.
    pub allowed_columns: Option<&'a HashSet<String>>,
    /// Permit `WITH RECURSIVE`, which can run forever.
    pub allow_recursive: bool,
}

struct Check<'a> {
    functions: &'a HashSet<String>,
    columns: Option<&'a HashSet<String>>,
    allow_recursive: bool,
    expanding_calls: usize,
    ctes: usize,
    relations: Vec<Relation>,
}

impl Check<'_> {
    fn column(&self, name: &str) -> Result<(), String> {
        match self.columns {
            Some(columns) if !columns.contains(name) => {
                Err(format!("'.{name}' is not in allowed_columns"))
            }
            _ => Ok(()),
        }
    }
}

fn text<'v>(map: &'v Map<String, Value>, key: &str) -> &'v str {
    map.get(key).and_then(Value::as_str).unwrap_or("")
}

fn filled(map: &Map<String, Value>, key: &str) -> bool {
    match map.get(key) {
        None | Some(Value::Null) => false,
        Some(Value::Array(a)) => !a.is_empty(),
        Some(_) => true,
    }
}

/// The strings of a name list such as `pg_catalog.lower`.
fn name_parts(value: Option<&Value>) -> Result<Vec<&str>, String> {
    let list = value.and_then(Value::as_array).ok_or("unreadable name")?;
    list.iter()
        .map(|item| {
            item.pointer("/node/String/sval")
                .and_then(Value::as_str)
                .ok_or_else(|| "unreadable name".to_string())
        })
        .collect()
}

/// An operator written `OPERATOR(schema.op)` can be any function, so only plain ones pass.
fn plain_operator(map: &Map<String, Value>, key: &str) -> Result<(), String> {
    if filled(map, key) && name_parts(map.get(key))?.len() > 1 {
        return Err("schema-qualified operators are not permitted".into());
    }
    Ok(())
}

impl Check<'_> {
    fn walk(&mut self, value: &Value, with_names: &HashSet<String>) -> Result<(), String> {
        match value {
            Value::Array(items) => items.iter().try_for_each(|v| self.walk(v, with_names)),
            Value::Object(map) if map.contains_key("from_clause") => self.select(map, with_names),
            Value::Object(map) => {
                if let Some(Value::Object(node)) = map.get("node") {
                    for (kind, body) in node {
                        self.node(kind, body, with_names)?;
                    }
                    return Ok(());
                }
                map.values().try_for_each(|v| self.walk(v, with_names))
            }
            _ => Ok(()),
        }
    }

    fn select(&mut self, map: &Map<String, Value>, outer: &HashSet<String>) -> Result<(), String> {
        if filled(map, "into_clause") {
            return Err("SELECT ... INTO creates a table".into());
        }
        if filled(map, "locking_clause") {
            return Err("locking clauses (FOR UPDATE/SHARE) are not read-only".into());
        }
        let mut visible = outer.clone();
        if let Some(with) = map.get("with_clause").and_then(Value::as_object) {
            let ctes = with
                .get("ctes")
                .and_then(Value::as_array)
                .ok_or("unreadable WITH")?;
            let recursive = with
                .get("recursive")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if recursive && !self.allow_recursive {
                return Err("WITH RECURSIVE is not permitted".into());
            }
            self.ctes += ctes.len();
            if self.ctes > MAX_CTES {
                return Err(format!("more than {MAX_CTES} WITH entries"));
            }
            let names = ctes
                .iter()
                .map(|c| {
                    c.pointer("/node/CommonTableExpr/ctename")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .ok_or_else(|| "unreadable WITH".to_string())
                })
                .collect::<Result<Vec<_>, _>>()?;
            // A body sees the earlier names; with RECURSIVE it sees all of them.
            for (i, cte) in ctes.iter().enumerate() {
                let mut inside = outer.clone();
                let upto = if recursive { names.len() } else { i };
                inside.extend(names[..upto].iter().cloned());
                self.walk(cte, &inside)?;
            }
            visible.extend(names);
        }
        map.iter()
            .filter(|(key, _)| key.as_str() != "with_clause")
            .try_for_each(|(_, v)| self.walk(v, &visible))
    }

    fn node(
        &mut self,
        kind: &str,
        body: &Value,
        with_names: &HashSet<String>,
    ) -> Result<(), String> {
        if !ALLOWED_NODES.contains(&kind) {
            return Err(format!(
                "only SELECT-shaped queries are permitted ({kind} is not allowed)"
            ));
        }
        let Some(map) = body.as_object() else {
            return Ok(());
        };
        match kind {
            "RangeVar" => {
                let (catalog, schema, name) = (
                    text(map, "catalogname"),
                    text(map, "schemaname"),
                    text(map, "relname"),
                );
                if !catalog.is_empty() {
                    return Err("database-qualified relation names are not permitted".into());
                }
                // `t AS a(y)` renames a column, after which `a.x` can call the function `x`.
                let renamed = map.get("alias").and_then(Value::as_object);
                if self.columns.is_some() && renamed.is_some_and(|a| filled(a, "colnames")) {
                    return Err("column alias lists on a relation are not permitted".into());
                }
                if !(schema.is_empty() && with_names.contains(name)) {
                    self.relations.push((schema.into(), name.into()));
                }
            }
            "FuncCall" => {
                let parts = name_parts(map.get("funcname"))?;
                // A quoted name may itself contain a dot; it must not match `schema.name`.
                let dotted = parts.iter().any(|p| p.contains('.'));
                let listed = !dotted
                    && match parts.as_slice() {
                        [name] | ["pg_catalog", name] => {
                            ALLOWED_FUNCTIONS.contains(name) || self.functions.contains(*name)
                        }
                        [_, _] => self.functions.contains(&parts.join(".")),
                        _ => false,
                    };
                if !listed {
                    return Err(format!("blocked function '{}'", parts.join(".")));
                }
                if matches!(parts.last(), Some(&("replace" | "regexp_replace"))) {
                    self.expanding_calls += 1;
                    if self.expanding_calls > MAX_EXPANDING_CALLS {
                        return Err(format!(
                            "more than {MAX_EXPANDING_CALLS} replace/regexp_replace calls"
                        ));
                    }
                }
            }
            "TypeCast" => {
                let cast = map.get("type_name").ok_or("unreadable cast")?;
                let parts = name_parts(cast.get("names"))?;
                let listed = matches!(
                    parts.as_slice(),
                    [name] | ["pg_catalog", name] if ALLOWED_TYPES.contains(name)
                );
                if !listed {
                    return Err(format!("cast to '{}' is not allowed", parts.join(".")));
                }
            }
            // `a.name` can call the function `name` on the row `a`.
            "ColumnRef" => {
                if let Some([_, .., last]) = map
                    .get("fields")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                {
                    if let Some(name) = last.pointer("/node/String/sval").and_then(Value::as_str) {
                        self.column(name)?;
                    }
                }
            }
            // So can `(value).name`, which is rarely needed, so it also takes a listed column.
            "AIndirection" => {
                let fields = map.get("indirection").and_then(Value::as_array);
                for field in fields.into_iter().flatten() {
                    if let Some(name) = field.pointer("/node/String/sval").and_then(Value::as_str) {
                        if self.columns.is_none() {
                            return Err("'(value).name' needs allowed_columns".into());
                        }
                        self.column(name)?;
                    }
                }
            }
            "AExpr" => plain_operator(map, "name")?,
            "SubLink" => plain_operator(map, "oper_name")?,
            "SortBy" => plain_operator(map, "use_op")?,
            // 1 to 9 are CURRENT_DATE, CURRENT_TIME and the other clock values.
            "SqlvalueFunction" => {
                let op = map.get("op").and_then(Value::as_i64).unwrap_or(0);
                if !(1..=9).contains(&op) {
                    return Err("session information functions are not allowed".into());
                }
            }
            "SelectStmt" => return self.select(map, with_names),
            _ => {}
        }
        map.values().try_for_each(|v| self.walk(v, with_names))
    }
}

/// Reads an allowlist entry the way PostgreSQL reads a name: unquoted parts fold ASCII letters
/// to lower case, `"quoted"` parts are exact and `""` inside them is one quote. A malformed
/// entry gives `None` and matches nothing.
fn allowed_relation(entry: &str) -> Option<Relation> {
    let mut parts = vec![String::new()];
    let mut quoted = false;
    let mut chars = entry.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                parts.last_mut()?.push('"');
            }
            '"' => quoted = !quoted,
            '.' if !quoted => parts.push(String::new()),
            _ => {
                let c = if quoted { c } else { c.to_ascii_lowercase() };
                parts.last_mut()?.push(c);
            }
        }
    }
    if quoted || parts.len() > 2 || parts.iter().any(String::is_empty) {
        return None;
    }
    let name = parts.pop()?;
    Some((parts.pop().unwrap_or_default(), name))
}

fn shown((schema, name): &Relation) -> String {
    if schema.is_empty() {
        name.clone()
    } else {
        format!("{schema}.{name}")
    }
}

/// SQL arguments longer than this are rejected before parsing.
pub const MAX_SQL_BYTES: usize = 64 * 1024;

/// Stack for the checking thread: a base plus this much per byte of SQL. The parser and its
/// tree encoder recurse once per level of nesting, which grows with input length. The stack is
/// reserved address space; pages are committed only as they are used.
const BASE_STACK_BYTES: usize = 4 * 1024 * 1024;
const STACK_BYTES_PER_SQL_BYTE: usize = 256;

/// Returns the sorted list of relations the query reads, or the reason it was rejected.
///
/// Input longer than [`MAX_SQL_BYTES`] is rejected. The check runs on a dedicated thread whose
/// stack is sized from the input, so it does not depend on the caller's. If that thread cannot
/// be started or fails, the query is rejected.
pub fn validate_read_only_sql(
    sql: &str,
    allowed_relations: &HashSet<String>,
) -> Result<Vec<String>, String> {
    validate_read_only_sql_with(sql, allowed_relations, &SqlOptions::default())
}

/// [`validate_read_only_sql`] with [`SqlOptions`].
pub fn validate_read_only_sql_with(
    sql: &str,
    allowed_relations: &HashSet<String>,
    options: &SqlOptions<'_>,
) -> Result<Vec<String>, String> {
    if sql.len() > MAX_SQL_BYTES {
        return Err(format!("SQL argument exceeds {MAX_SQL_BYTES} bytes"));
    }
    let stack = BASE_STACK_BYTES + sql.len() * STACK_BYTES_PER_SQL_BYTE;
    std::thread::scope(|s| {
        match std::thread::Builder::new()
            .name("mcp-guard-sql".into())
            .stack_size(stack)
            .spawn_scoped(s, || check_read_only_sql(sql, allowed_relations, options))
        {
            Ok(h) => h
                .join()
                .unwrap_or_else(|_| Err("SQL check could not run: checker failed".into())),
            Err(e) => Err(format!("SQL check could not run: {e}")),
        }
    })
}

/// With `standard_conforming_strings=off` a backslash in a plain `'...'` literal moves where
/// the string ends, so the server would read a different query from the one checked here.
fn plain_literals_without_backslash(sql: &str) -> Result<(), String> {
    let scanned = pg_query::scan(sql)
        .map_err(|_| "SQL parse error: invalid syntax or nesting too deep".to_string())?;
    for token in scanned.tokens {
        let text = sql
            .get(token.start as usize..token.end as usize)
            .unwrap_or("");
        if text.starts_with('\'') && text.contains('\\') {
            return Err("backslash in a string literal: write it as E'...' or $$...$$".into());
        }
    }
    Ok(())
}

fn check_read_only_sql(
    sql: &str,
    allowed_relations: &HashSet<String>,
    options: &SqlOptions<'_>,
) -> Result<Vec<String>, String> {
    plain_literals_without_backslash(sql)?;
    // Parser messages repeat the offending token, which can hold a secret, so none is quoted.
    let tree = pg_query::parse(sql, 0)
        .map_err(|_| "SQL parse error: invalid syntax or nesting too deep".to_string())?
        .protobuf;
    let [statement] = tree.stmts.as_slice() else {
        return Err("exactly one statement is permitted (stacked statements blocked)".into());
    };
    let statement = serde_json::to_value(&statement.stmt)
        .map_err(|_| "SQL check could not run: unreadable parse tree".to_string())?;
    if statement.pointer("/node/SelectStmt").is_none() {
        return Err("only SELECT-shaped queries are permitted".into());
    }

    let none = HashSet::new();
    let mut check = Check {
        functions: options.allowed_functions.unwrap_or(&none),
        columns: options.allowed_columns.filter(|c| !c.is_empty()),
        allow_recursive: options.allow_recursive,
        expanding_calls: 0,
        ctes: 0,
        relations: Vec::new(),
    };
    check.walk(&statement, &HashSet::new())?;

    let allowed: HashSet<Relation> = allowed_relations
        .iter()
        .filter_map(|r| allowed_relation(r))
        .collect();
    check.relations.sort();
    check.relations.dedup();
    if check.relations.is_empty() {
        return Err("query must read at least one allowlisted relation".into());
    }
    if let Some(other) = check.relations.iter().find(|r| !allowed.contains(r)) {
        return Err(format!("relation '{}' is not allowlisted", shown(other)));
    }
    Ok(check.relations.iter().map(shown).collect())
}
