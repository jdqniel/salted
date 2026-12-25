//! `salted.toml` parsing and rule lookup.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use toml::Value;

use crate::catalog::TableName;

pub const STARTER: &str = include_str!("starter.toml");

const TYPES: &str = "email, phone, name, hash, uuid, redact, null, ip, json, keep";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub kind: Kind,
    pub preserve_null: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Email,
    Phone,
    Name { part: NamePart, unique: bool },
    Hash { length: usize },
    Uuid,
    Redact { value: String },
    Null,
    Ip,
    Json(Vec<JsonRule>),
    Keep,
}

impl Kind {
    pub fn label(&self) -> &'static str {
        match self {
            Kind::Email => "email",
            Kind::Phone => "phone",
            Kind::Name { .. } => "name",
            Kind::Hash { .. } => "hash",
            Kind::Uuid => "uuid",
            Kind::Redact { .. } => "redact",
            Kind::Null => "null",
            Kind::Ip => "ip",
            Kind::Json(_) => "json",
            Kind::Keep => "keep",
        }
    }

    /// Whether the output depends on the input.
    pub fn needs_value(&self) -> bool {
        !matches!(self, Kind::Redact { .. } | Kind::Null | Kind::Keep)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamePart {
    Full,
    First,
    Last,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonRule {
    pub path: JsonPath,
    pub rule: Rule,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonPath {
    /// A bare key, matched at any depth.
    Key(String),
    /// A dot path from the root; `*` matches any key.
    Path(Vec<String>),
}

impl JsonPath {
    fn parse(text: &str) -> Result<Self, String> {
        let (rooted, body) = match text.strip_prefix("$.") {
            Some(body) => (true, body),
            None => (false, text),
        };
        let segments: Vec<String> = body.split('.').map(str::to_owned).collect();
        if segments.iter().any(String::is_empty) {
            return Err(format!("invalid JSON key {text:?}"));
        }
        Ok(if rooted || segments.len() > 1 {
            JsonPath::Path(segments)
        } else {
            JsonPath::Key(body.to_owned())
        })
    }

    pub fn matches(&self, path: &[&str]) -> bool {
        match self {
            JsonPath::Key(key) => path.last() == Some(&key.as_str()),
            JsonPath::Path(segments) => {
                segments.len() == path.len()
                    && segments.iter().zip(path).all(|(s, p)| s == "*" || s == p)
            }
        }
    }
}

#[derive(Debug)]
pub struct TableRules {
    pub table: TableName,
    pub columns: HashMap<String, Rc<Rule>>,
}

#[derive(Debug)]
pub struct Config {
    pub salt: Option<String>,
    columns: HashMap<String, Rc<Rule>>,
    /// Schema-qualified entries first, so they win over bare table names.
    pub tables: Vec<TableRules>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    salt: Option<String>,
    #[serde(default)]
    columns: BTreeMap<String, Value>,
    #[serde(default)]
    tables: BTreeMap<String, BTreeMap<String, Value>>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                bail!(
                    "{} not found; run `salted init` to create one",
                    path.display()
                )
            }
            other => other.with_context(|| format!("cannot read {}", path.display()))?,
        };
        Self::parse(&text).with_context(|| format!("invalid config {}", path.display()))
    }

    /// Parses and validates, reporting every bad rule at once.
    pub fn parse(text: &str) -> Result<Self> {
        let raw: RawConfig = toml::from_str(text)?;
        let mut errors = Vec::new();
        let columns = parse_columns("columns", raw.columns, &mut errors);
        let mut tables = Vec::new();
        let mut seen = HashSet::new();
        for (key, rules) in raw.tables {
            let scope = format!("tables.{key:?}");
            let table = TableName::from_key(&key);
            if table.name.is_empty() || key.matches('.').count() > 1 {
                errors.push(format!("{scope}: expected \"table\" or \"schema.table\""));
            }
            if !seen.insert(table.clone()) {
                errors.push(format!("{scope}: table is configured twice"));
            }
            let columns = parse_columns(&scope, rules, &mut errors);
            tables.push(TableRules { table, columns });
        }
        tables.sort_by_key(|t| t.table.schema.is_none());

        if raw.salt.as_deref() == Some("") {
            errors.push("salt: must not be empty".into());
        }
        if errors.is_empty() && columns.is_empty() && tables.iter().all(|t| t.columns.is_empty()) {
            errors.push("no rules: add a [columns] or [tables.<name>] section".into());
        }
        if !errors.is_empty() {
            bail!("\n  {}", errors.join("\n  "));
        }
        Ok(Self {
            salt: raw.salt,
            columns,
            tables,
        })
    }

    pub fn global(&self, column: &str) -> Option<&Rc<Rule>> {
        self.columns.get(column)
    }

    pub fn has_globals(&self) -> bool {
        !self.columns.is_empty()
    }

    pub fn rule_count(&self) -> usize {
        self.columns.len() + self.tables.iter().map(|t| t.columns.len()).sum::<usize>()
    }
}

fn parse_columns(
    scope: &str,
    raw: BTreeMap<String, Value>,
    errors: &mut Vec<String>,
) -> HashMap<String, Rc<Rule>> {
    let mut columns = HashMap::new();
    for (name, value) in raw {
        match parse_rule(value) {
            Ok(rule) => {
                if columns.insert(name.to_lowercase(), Rc::new(rule)).is_some() {
                    errors.push(format!("{scope}.{name}: column is configured twice"));
                }
            }
            Err(e) => errors.push(format!("{scope}.{name}: {e}")),
        }
    }
    columns
}

/// Accepts `"email"` or `{ type = "email", ... }`.
fn parse_rule(value: Value) -> Result<Rule, String> {
    let mut options = match value {
        Value::String(kind) => toml::Table::from_iter([("type".to_owned(), Value::String(kind))]),
        Value::Table(table) => table,
        other => {
            return Err(format!(
                "expected a type name or a table, got {}",
                other.type_str()
            ));
        }
    };
    let kind = match options.remove("type") {
        Some(Value::String(kind)) => kind,
        Some(_) => return Err("`type` must be a string".into()),
        None => {
            return Err(
                "missing `type` (for a schema-qualified table write [tables.\"schema.table\"])"
                    .into(),
            );
        }
    };
    let preserve_null = take_bool(&mut options, "preserve_null", true)?;
    let kind = match kind.as_str() {
        "email" => Kind::Email,
        "phone" => Kind::Phone,
        "uuid" => Kind::Uuid,
        "null" => Kind::Null,
        "ip" => Kind::Ip,
        "keep" => Kind::Keep,
        "name" => Kind::Name {
            part: match take_string(&mut options, "part")?.as_deref() {
                None | Some("full") => NamePart::Full,
                Some("first") => NamePart::First,
                Some("last") => NamePart::Last,
                Some(other) => {
                    return Err(format!(
                        "unknown part {other:?}; expected full, first or last"
                    ));
                }
            },
            unique: take_bool(&mut options, "unique", false)?,
        },
        "hash" => Kind::Hash {
            length: match options.remove("length") {
                None => 32,
                Some(Value::Integer(n @ 8..=64)) => n as usize,
                Some(_) => return Err("`length` must be an integer from 8 to 64".into()),
            },
        },
        "redact" => Kind::Redact {
            value: take_string(&mut options, "value")?.unwrap_or_else(|| "[REDACTED]".into()),
        },
        "json" => Kind::Json(parse_json_keys(options.remove("keys"))?),
        other => return Err(format!("unknown type {other:?}; expected one of {TYPES}")),
    };
    if let Some(key) = options.keys().next() {
        return Err(format!("unknown option `{key}` for type {}", kind.label()));
    }
    Ok(Rule {
        kind,
        preserve_null,
    })
}

fn parse_json_keys(keys: Option<Value>) -> Result<Vec<JsonRule>, String> {
    let entries: Vec<(String, Value)> = match keys {
        Some(Value::Array(items)) => items
            .into_iter()
            .map(|item| match item {
                Value::String(key) => Ok((key, Value::String("redact".into()))),
                _ => Err("`keys` must contain strings".to_owned()),
            })
            .collect::<Result<_, _>>()?,
        Some(Value::Table(table)) => table.into_iter().collect(),
        _ => return Err("json needs `keys`: a list, or a table of key = type".into()),
    };
    if entries.is_empty() {
        return Err("`keys` must not be empty".into());
    }
    let mut rules = Vec::new();
    for (key, value) in entries {
        let rule = parse_rule(value).map_err(|e| format!("key {key:?}: {e}"))?;
        if matches!(rule.kind, Kind::Json(_)) {
            return Err(format!("key {key:?}: json rules cannot be nested"));
        }
        let path = JsonPath::parse(&key)?;
        rules.push(JsonRule { path, rule });
    }
    // Explicit paths win over keys that match anywhere.
    rules.sort_by_key(|r| matches!(r.path, JsonPath::Key(_)));
    Ok(rules)
}

fn take_string(options: &mut toml::Table, key: &str) -> Result<Option<String>, String> {
    match options.remove(key) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

fn take_bool(options: &mut toml::Table, key: &str, default: bool) -> Result<bool, String> {
    match options.remove(key) {
        None => Ok(default),
        Some(Value::Boolean(value)) => Ok(value),
        Some(_) => Err(format!("`{key}` must be true or false")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn error(text: &str) -> String {
        format!("{:#}", Config::parse(text).unwrap_err())
    }

    #[test]
    fn starter_is_valid() {
        assert!(Config::parse(STARTER).unwrap().rule_count() > 10);
    }

    #[test]
    fn reports_every_bad_rule() {
        let e = error(
            "[columns]\na = 'emial'\nb = { type = 'hash', length = 4 }\nc = { type = 'json' }\nd = { type = 'email', nope = 1 }",
        );
        for needle in ["columns.a", "emial", "8 to 64", "needs `keys`", "`nope`"] {
            assert!(e.contains(needle), "{needle} missing in {e}");
        }
    }

    #[test]
    fn rejects_structural_mistakes() {
        assert!(error("").contains("no rules"));
        assert!(error("colums = 1").contains("colums"));
        assert!(error("salt = ''\n[columns]\na = 'email'").contains("salt"));
        assert!(error("[tables.public.users]\nemail = 'email'").contains("schema.table"));
        assert!(error("[columns]\nEmail = 'email'\nemail = 'keep'").contains("twice"));
    }
}
