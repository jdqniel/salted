//! The streaming rewrite: walks SQL statements, copies everything through, and replaces
//! only the values that rules select.
//!
//! Anything ambiguous in a table that rules may touch is an error. Aborting is safe;
//! passing through a value that should have been scrubbed is not.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::ops::Range;
use std::rc::Rc;

use anyhow::{Context, Result, bail};
use clap::ValueEnum;

use crate::catalog::{Catalog, Column, TableName};
use crate::config::{Config, Kind as RuleKind, Rule};
use crate::lexer::{Kind, Lexer};
use crate::stats::Stats;
use crate::transform::{Output, Transformer};
use crate::value::{
    Literal, Token, copy_decode, copy_encode_into, parse_literal, quote_into, unquote,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Dialect {
    /// Detect from the first statement
    Auto,
    Postgres,
    Sqlite,
}

pub struct Report {
    pub stats: Stats,
    pub warnings: Vec<String>,
}

/// Scrubs `input` into `output`.
pub fn scrub<R: Read, W: Write>(
    input: R,
    output: W,
    config: &Config,
    salt: &[u8],
    dialect: Dialect,
) -> Result<Report> {
    let mut lex = Lexer::new(input);
    lex.sqlite = dialect == Dialect::Sqlite;
    let mut scrubber = Scrubber {
        lex,
        out: output,
        tok: Vec::new(),
        config,
        transformer: Transformer::new(salt),
        dialect,
        catalog: Catalog::default(),
        plans: HashMap::new(),
        stats: Stats::default(),
        used: HashSet::new(),
        scratch: Vec::new(),
    };
    if let Err(e) = scrubber.run() {
        return Err(e.context(format!("input line {}", scrubber.lex.line())));
    }
    Ok(Report {
        warnings: scrubber.unused_rules(),
        stats: scrubber.stats,
    })
}

/// How to treat each column of one table.
struct Plan {
    table: TableName,
    stats: usize,
    /// Rule and its stats index, by column position.
    rules: Vec<Option<(Rc<Rule>, usize)>>,
    names: Vec<String>,
    /// Positions left when a dump omits generated columns.
    stored: Vec<usize>,
}

impl Plan {
    /// Maps value positions to column positions, given how many values a row has.
    fn position(&self, value: usize, total: usize) -> usize {
        if total == self.rules.len() {
            value
        } else {
            self.stored[value]
        }
    }

    fn check_width(&self, total: usize) -> Result<()> {
        if total != self.rules.len() && total != self.stored.len() {
            bail!(
                "row in {} has {total} values but {} columns",
                self.table,
                self.rules.len()
            );
        }
        Ok(())
    }
}

struct Scrubber<'a, R, W> {
    lex: Lexer<R>,
    out: W,
    /// Raw bytes of the current token.
    tok: Vec<u8>,
    config: &'a Config,
    transformer: Transformer,
    dialect: Dialect,
    catalog: Catalog,
    plans: HashMap<String, Option<Rc<Plan>>>,
    stats: Stats,
    /// `(index in config.tables, column)` of every table rule that found its column.
    used: HashSet<(usize, String)>,
    scratch: Vec<u8>,
}

const SEMI: Kind = Kind::Punct(b';');
const OPEN: Kind = Kind::Punct(b'(');
const CLOSE: Kind = Kind::Punct(b')');
const COMMA: Kind = Kind::Punct(b',');

impl<R: Read, W: Write> Scrubber<'_, R, W> {
    fn run(&mut self) -> Result<()> {
        self.reject_binary()?;
        loop {
            let kind = self.next()?;
            match kind {
                Kind::Eof => break,
                SEMI => {}
                Kind::Punct(b'\\') => self.psql_command()?,
                Kind::Word => self.statement()?,
                _ => self.finish(kind)?,
            }
        }
        self.out.flush()?;
        Ok(())
    }

    fn reject_binary(&mut self) -> Result<()> {
        if self.lex.starts_with(b"PGDMP")? {
            bail!(
                "this is a pg_dump custom-format archive; convert it with `pg_restore -f - <file>` or dump with --format=plain"
            );
        }
        if self.lex.starts_with(b"SQLite format 3\0")? {
            bail!("this is a SQLite database file; pipe `sqlite3 <file> .dump` instead");
        }
        for magic in [&b"\x1f\x8b"[..], b"\x28\xb5\x2f\xfd", b"BZh"] {
            if self.lex.starts_with(magic)? {
                bail!("the input is compressed; decompress it first");
            }
        }
        for bom in [&b"\xff\xfe"[..], b"\xfe\xff"] {
            if self.lex.starts_with(bom)? {
                bail!("the input is UTF-16; convert it to UTF-8 first");
            }
        }
        if self.lex.starts_with(b"\xef\xbb\xbf")? {
            self.tok.clear();
            self.lex.take(3, &mut self.tok);
            self.out.write_all(&self.tok)?;
        }
        Ok(())
    }

    /// Copies through to the next significant token and leaves it, already written, in `tok`.
    fn next(&mut self) -> Result<Kind> {
        loop {
            self.tok.clear();
            let kind = self.lex.next(&mut self.tok)?;
            self.out.write_all(&self.tok)?;
            if kind != Kind::Space {
                return Ok(kind);
            }
        }
    }

    fn is(&self, kind: Kind, word: &str) -> bool {
        kind == Kind::Word && self.tok.eq_ignore_ascii_case(word.as_bytes())
    }

    fn upper(&self) -> String {
        String::from_utf8_lossy(&self.tok).to_ascii_uppercase()
    }

    /// Copies the rest of a statement, given its latest token.
    fn finish(&mut self, mut kind: Kind) -> Result<()> {
        let mut depth = 0i64;
        loop {
            match kind {
                OPEN => depth += 1,
                CLOSE => depth -= 1,
                SEMI if depth <= 0 => return Ok(()),
                Kind::Eof if depth > 0 => bail!("input ends inside parentheses"),
                Kind::Eof => return Ok(()),
                _ => {}
            }
            kind = self.next()?;
        }
    }

    /// Copies a statement whose body may hold `BEGIN ...; ... END`: SQLite triggers and
    /// Postgres `BEGIN ATOMIC` functions.
    fn finish_routine(&mut self) -> Result<()> {
        let mut blocks = 0i64;
        let mut after_dot = false;
        loop {
            let kind = self.next()?;
            if kind == Kind::Word && !after_dot {
                match self.upper().as_str() {
                    "BEGIN" | "CASE" => blocks += 1,
                    "END" => blocks -= 1,
                    _ => {}
                }
            }
            after_dot = kind == Kind::Punct(b'.');
            match kind {
                SEMI if blocks <= 0 => return Ok(()),
                Kind::Eof if blocks > 0 => bail!("input ends inside a BEGIN block"),
                Kind::Eof => return Ok(()),
                _ => {}
            }
        }
    }

    fn psql_command(&mut self) -> Result<()> {
        self.tok.clear();
        self.lex.read_line(&mut self.tok)?;
        self.out.write_all(&self.tok)?;
        let command = self.tok.split(u8::is_ascii_whitespace).next();
        if matches!(command, Some(b"connect" | b"c")) {
            // pg_dumpall: the next database has its own tables.
            self.catalog.clear();
            self.plans.clear();
        }
        Ok(())
    }

    fn statement(&mut self) -> Result<()> {
        let keyword = self.upper();
        if self.dialect == Dialect::Auto {
            let sqlite = keyword == "PRAGMA" || keyword == "BEGIN";
            self.dialect = if sqlite {
                Dialect::Sqlite
            } else {
                Dialect::Postgres
            };
            self.lex.sqlite = sqlite;
        }
        match keyword.as_str() {
            "COPY" if self.dialect == Dialect::Postgres => self.copy(),
            "INSERT" | "REPLACE" => self.insert(),
            "CREATE" => self.create(),
            "ALTER" => self.alter(),
            "SET" => self.set(),
            _ => {
                let kind = self.next()?;
                self.finish(kind)
            }
        }
    }

    fn set(&mut self) -> Result<()> {
        let mut kind = self.next()?;
        if self.is(kind, "standard_conforming_strings") {
            self.next()?;
            kind = self.next()?;
            let value = self.upper();
            self.lex.backslash_strings = value.trim_matches('\'') == "OFF";
        }
        self.finish(kind)
    }

    // ---- DDL -------------------------------------------------------------------------

    fn create(&mut self) -> Result<()> {
        loop {
            let kind = self.next()?;
            if kind != Kind::Word {
                return self.finish(kind);
            }
            match self.upper().as_str() {
                "OR" | "REPLACE" | "TEMP" | "TEMPORARY" | "UNLOGGED" | "FOREIGN" | "GLOBAL"
                | "LOCAL" | "CONSTRAINT" => {}
                "TABLE" => return self.create_table(),
                "FUNCTION" | "PROCEDURE" | "TRIGGER" => return self.finish_routine(),
                _ => return self.finish(kind),
            }
        }
    }

    fn create_table(&mut self) -> Result<()> {
        let mut kind = self.next()?;
        if self.is(kind, "if") {
            self.next()?;
            self.next()?;
            kind = self.next()?;
        }
        let Some((table, mut kind)) = self.table_name(kind)? else {
            return self.finish(kind);
        };
        let mut own = None;
        let mut parents = Vec::new();
        if kind == OPEN {
            own = self.column_definitions()?;
            kind = self.next()?;
        }
        let mut depth = 0;
        while kind != Kind::Eof && !(kind == SEMI && depth == 0) {
            if self.is(kind, "inherits") {
                self.next()?;
                loop {
                    let first = self.next()?;
                    let Some((parent, after)) = self.table_name(first)? else {
                        bail!("cannot read the INHERITS list of {table}");
                    };
                    parents.push(parent);
                    if after != COMMA {
                        break;
                    }
                }
            } else if self.is(kind, "partition") {
                kind = self.next()?;
                if self.is(kind, "of") {
                    let first = self.next()?;
                    if let Some((parent, after)) = self.table_name(first)? {
                        parents.push(parent);
                        own = Some(Vec::new());
                        kind = after;
                        continue;
                    }
                }
            }
            match kind {
                OPEN => depth += 1,
                CLOSE => depth -= 1,
                _ => {}
            }
            kind = self.next()?;
        }
        self.catalog.define(&table, own, parents);
        self.plans.clear();
        self.note_columns(&table);
        Ok(())
    }

    /// Reads column definitions up to the closing parenthesis. `None` if the list is
    /// not self-contained (`LIKE other_table`).
    fn column_definitions(&mut self) -> Result<Option<Vec<Column>>> {
        let mut columns: Vec<Column> = Vec::new();
        let mut complete = true;
        let mut depth = 1;
        let mut item_start = true;
        let mut in_column = false;
        let mut after_as = false;
        loop {
            let kind = self.next()?;
            if item_start && kind != CLOSE {
                item_start = false;
                in_column = false;
                let keyword = if kind == Kind::Word {
                    self.upper()
                } else {
                    String::new()
                };
                match keyword.as_str() {
                    "CONSTRAINT" | "PRIMARY" | "UNIQUE" | "CHECK" | "FOREIGN" | "EXCLUDE" => {}
                    "LIKE" => complete = false,
                    _ => {
                        let Some(name) = self.identifier(kind) else {
                            bail!("cannot read a column definition");
                        };
                        columns.push(Column {
                            name,
                            generated: false,
                        });
                        in_column = true;
                    }
                }
                continue;
            }
            match kind {
                OPEN => {
                    if let (true, true, Some(column)) =
                        (depth == 1 && after_as, in_column, columns.last_mut())
                    {
                        column.generated = true;
                    }
                    depth += 1;
                }
                CLOSE => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(complete.then_some(columns));
                    }
                }
                COMMA if depth == 1 => item_start = true,
                Kind::Eof => bail!("input ends inside CREATE TABLE"),
                _ => {}
            }
            after_as = self.is(kind, "as");
        }
    }

    fn alter(&mut self) -> Result<()> {
        let mut kind = self.next()?;
        if self.is(kind, "foreign") {
            kind = self.next()?;
        }
        if !self.is(kind, "table") {
            return self.finish(kind);
        }
        kind = self.next()?;
        while self.is(kind, "only") || self.is(kind, "if") || self.is(kind, "exists") {
            kind = self.next()?;
        }
        let Some((table, kind)) = self.table_name(kind)? else {
            return self.finish(kind);
        };
        if kind != Kind::Word {
            return self.finish(kind);
        }
        let action = self.upper();
        let kind = self.next()?;
        let target = self.upper();
        match action.as_str() {
            "ATTACH" => {
                let first = self.next()?;
                let Some((child, kind)) = self.table_name(first)? else {
                    bail!("cannot read ATTACH PARTITION on {table}");
                };
                self.catalog.add_parent(child, table);
                self.plans.clear();
                return self.finish(kind);
            }
            "ADD" | "DROP" | "RENAME"
                if !matches!(
                    target.as_str(),
                    "CONSTRAINT" | "PRIMARY" | "UNIQUE" | "FOREIGN" | "CHECK" | "EXCLUDE"
                ) =>
            {
                self.catalog.forget_columns(&table);
                self.plans.clear();
            }
            _ => {}
        }
        self.finish(kind)
    }

    /// Reads `[schema.]table` starting at the current token; also returns the token after it.
    fn table_name(&mut self, kind: Kind) -> Result<Option<(TableName, Kind)>> {
        let Some(mut name) = self.identifier(kind) else {
            return Ok(None);
        };
        let mut schema = None;
        let mut kind = self.next()?;
        while kind == Kind::Punct(b'.') {
            let part = self.next()?;
            let Some(part) = self.identifier(part) else {
                bail!("cannot read the name after {name:?}.");
            };
            schema = Some(std::mem::replace(&mut name, part));
            kind = self.next()?;
        }
        Ok(Some((TableName { schema, name }, kind)))
    }

    /// The current token as a lowercased identifier. SQLite also accepts `'name'`.
    fn identifier(&self, kind: Kind) -> Option<String> {
        let bytes = match kind {
            Kind::Word => self.tok.clone(),
            Kind::QuotedIdent | Kind::Str(crate::lexer::StrKind::Plain) => unquote(&self.tok),
            _ => return None,
        };
        Some(String::from_utf8_lossy(&bytes).to_lowercase())
    }

    /// Reads `a, b, c)`. `None`, with the token that broke it, if it is not a plain list.
    fn column_list(&mut self) -> Result<Result<Vec<String>, Kind>> {
        let mut columns = Vec::new();
        loop {
            let kind = self.next()?;
            if kind == CLOSE && columns.is_empty() {
                return Ok(Ok(columns));
            }
            let Some(name) = self.identifier(kind) else {
                return Ok(Err(kind));
            };
            columns.push(name);
            match self.next()? {
                COMMA => {}
                CLOSE => return Ok(Ok(columns)),
                other => return Ok(Err(other)),
            }
        }
    }

    // ---- Rules -----------------------------------------------------------------------

    /// The rule for a column: own table, then ancestors, then `[columns]`.
    fn rule_for(&mut self, lineage: &[TableName], column: &str) -> Option<Rc<Rule>> {
        for table in lineage {
            for (i, rules) in self.config.tables.iter().enumerate() {
                if rules.table.matches(table) {
                    if let Some(rule) = rules.columns.get(column) {
                        self.used.insert((i, column.to_owned()));
                        return Some(rule.clone());
                    }
                }
            }
        }
        if lineage[0].is_internal() {
            return None;
        }
        self.config.global(column).cloned()
    }

    fn may_apply(&self, lineage: &[TableName]) -> bool {
        (self.config.has_globals() && !lineage[0].is_internal())
            || lineage
                .iter()
                .any(|t| self.config.tables.iter().any(|r| r.table.matches(t)))
    }

    /// Marks the table rules that a definition satisfies, even if the table has no rows.
    fn note_columns(&mut self, table: &TableName) {
        let names: Vec<String> = self
            .catalog
            .columns(table)
            .unwrap_or_default()
            .iter()
            .map(|c| c.name.clone())
            .collect();
        let lineage = self.catalog.lineage(table);
        for name in names {
            self.rule_for(&lineage, &name);
        }
    }

    /// `None` when nothing in the table needs scrubbing.
    fn plan(&mut self, table: &TableName, listed: Option<&[String]>) -> Result<Option<Rc<Plan>>> {
        let mut key = table.to_string();
        for column in listed.unwrap_or_default() {
            key.push('\0');
            key.push_str(column);
        }
        if let Some(plan) = self.plans.get(&key) {
            return Ok(plan.clone());
        }
        let lineage = self.catalog.lineage(table);
        let columns: Vec<Column> = match (listed, self.catalog.columns(table)) {
            (Some(names), _) => names
                .iter()
                .map(|name| Column {
                    name: name.clone(),
                    generated: false,
                })
                .collect(),
            (None, Some(columns)) => columns.to_vec(),
            (None, None) if !self.may_apply(&lineage) => Vec::new(),
            (None, None) => bail!(
                "rows for {table} do not name their columns and the dump has no usable CREATE TABLE for it; include the schema or use `pg_dump --column-inserts`"
            ),
        };
        let mut rules = Vec::new();
        for column in &columns {
            let rule = self.rule_for(&lineage, &column.name);
            rules.push(rule.filter(|r| r.kind != RuleKind::Keep));
        }
        let plan = if rules.iter().all(Option::is_none) {
            None
        } else {
            let stats = self.stats.table(&table.to_string());
            let table_stats = &mut self.stats.tables[stats];
            Some(Rc::new(Plan {
                table: table.clone(),
                stats,
                rules: rules
                    .into_iter()
                    .zip(&columns)
                    .map(|(rule, column)| {
                        let rule = rule?;
                        let index = table_stats.column(&column.name, rule.kind.label());
                        Some((rule, index))
                    })
                    .collect(),
                stored: (0..columns.len())
                    .filter(|i| !columns[*i].generated)
                    .collect(),
                names: columns.into_iter().map(|c| c.name).collect(),
            }))
        };
        self.plans.insert(key, plan.clone());
        Ok(plan)
    }

    fn unused_rules(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        for (i, rules) in self.config.tables.iter().enumerate() {
            for column in rules.columns.keys() {
                if !self.used.contains(&(i, column.clone())) {
                    warnings.push(format!(
                        "rule {}.{column} matched nothing in this dump",
                        rules.table
                    ));
                }
            }
        }
        warnings.sort();
        warnings
    }

    // ---- COPY ------------------------------------------------------------------------

    fn copy(&mut self) -> Result<()> {
        let kind = self.next()?;
        let Some((table, mut kind)) = self.table_name(kind)? else {
            return self.finish(kind); // COPY (query) TO ...
        };
        let mut listed = None;
        if kind == OPEN {
            match self.column_list()? {
                Ok(columns) => listed = Some(columns),
                Err(_) => bail!("cannot read the column list of COPY {table}"),
            }
            kind = self.next()?;
        }
        if !self.is(kind, "from") {
            return self.finish(kind);
        }
        kind = self.next()?;
        if !self.is(kind, "stdin") {
            return self.finish(kind);
        }
        let mut has_options = false;
        loop {
            match self.next()? {
                SEMI => break,
                Kind::Eof => bail!("input ends inside COPY {table}"),
                _ => has_options = true,
            }
        }
        self.tok.clear();
        self.lex.read_line(&mut self.tok)?;
        self.out.write_all(&self.tok)?;
        if !self.tok.trim_ascii().is_empty() {
            bail!("unexpected text after COPY {table} ... FROM stdin;");
        }

        let plan = self.plan(&table, listed.as_deref())?;
        if plan.is_some() && has_options {
            bail!("COPY {table} uses options; only the default text format is supported");
        }
        let mut line = Vec::new();
        loop {
            line.clear();
            if !self.lex.read_line(&mut line)? {
                bail!("input ends inside the COPY data of {table}; the dump looks truncated");
            }
            let body = line.strip_suffix(b"\n").unwrap_or(&line);
            let body = body.strip_suffix(b"\r").unwrap_or(body);
            if body == b"\\." {
                self.out.write_all(&line)?;
                return Ok(());
            }
            match &plan {
                Some(plan) => {
                    self.copy_row(plan, body)?;
                    self.out.write_all(&line[body.len()..])?;
                }
                None => self.out.write_all(&line)?,
            }
        }
    }

    fn copy_row(&mut self, plan: &Plan, row: &[u8]) -> Result<()> {
        let total = memchr::memchr_iter(b'\t', row).count() + 1;
        plan.check_width(total)?;
        self.stats.tables[plan.stats].rows += 1;
        self.scratch.clear();
        for (i, field) in row.split(|b| *b == b'\t').enumerate() {
            if i > 0 {
                self.scratch.push(b'\t');
            }
            let position = plan.position(i, total);
            let Some((rule, stat)) = &plan.rules[position] else {
                self.scratch.extend_from_slice(field);
                continue;
            };
            let value = copy_decode(field);
            let output = self
                .transformer
                .apply(rule, value.as_deref())
                .with_context(|| format!("{}.{}", plan.table, plan.names[position]))?;
            match output {
                Output::Keep => {
                    self.scratch.extend_from_slice(field);
                    continue;
                }
                Output::Null => self.scratch.extend_from_slice(b"\\N"),
                Output::Text(text) => copy_encode_into(&text, &mut self.scratch),
            }
            self.stats.tables[plan.stats].columns[*stat].values += 1;
        }
        self.out.write_all(&self.scratch)?;
        Ok(())
    }

    // ---- INSERT ----------------------------------------------------------------------

    fn insert(&mut self) -> Result<()> {
        // Skips `OR IGNORE` and friends.
        loop {
            let kind = self.next()?;
            if self.is(kind, "into") {
                break;
            }
            if kind != Kind::Word {
                return self.finish(kind);
            }
        }
        let kind = self.next()?;
        let Some((table, mut kind)) = self.table_name(kind)? else {
            bail!("cannot read the table name of an INSERT");
        };
        if self.is(kind, "as") {
            self.next()?;
            kind = self.next()?;
        }
        let mut listed = None;
        if kind == OPEN {
            match self.column_list()? {
                Ok(columns) => listed = Some(columns),
                Err(_) => bail!("cannot read the column list of INSERT INTO {table}"),
            }
            kind = self.next()?;
        }
        let Some(plan) = self.plan(&table, listed.as_deref())? else {
            return self.finish(kind);
        };
        while !self.is(kind, "values") {
            match (kind, self.upper().as_str()) {
                (Kind::Word, "DEFAULT") => {
                    kind = self.next()?;
                    return self.finish(kind);
                }
                (Kind::Word, "OVERRIDING" | "SYSTEM" | "USER" | "VALUE") => {}
                _ => {
                    bail!("INSERT INTO {table} is not a plain VALUES list, which is not supported")
                }
            }
            kind = self.next()?;
        }

        let mut row = Vec::new();
        let mut tokens = Vec::new();
        loop {
            match self.next()? {
                OPEN => {
                    let values = self.read_row(&mut row, &mut tokens)?;
                    self.insert_row(&plan, &row, &tokens, &values)?;
                }
                COMMA => {}
                SEMI | Kind::Eof => return Ok(()),
                Kind::Word => break, // ON CONFLICT, RETURNING
                _ => bail!("unexpected token after a row of {table}"),
            }
        }
        loop {
            match self.next()? {
                SEMI | Kind::Eof => return Ok(()),
                Kind::Str(_) | Kind::Dollar => {
                    bail!("INSERT INTO {table} has literals after its rows, which is not supported")
                }
                _ => {}
            }
        }
    }

    /// Buffers one row up to its closing parenthesis; returns each value's token range.
    fn read_row(
        &mut self,
        row: &mut Vec<u8>,
        tokens: &mut Vec<Token>,
    ) -> Result<Vec<Range<usize>>> {
        row.clear();
        tokens.clear();
        let mut values = Vec::new();
        let mut first = 0;
        let mut depth = 0;
        loop {
            let start = row.len();
            let kind = self.lex.next(row)?;
            match kind {
                Kind::Eof => bail!("input ends inside a row; the dump looks truncated"),
                OPEN | Kind::Punct(b'[') => depth += 1,
                CLOSE if depth == 0 => {
                    values.push(first..tokens.len());
                    return Ok(values);
                }
                CLOSE | Kind::Punct(b']') => depth -= 1,
                COMMA if depth == 0 => {
                    values.push(first..tokens.len());
                    first = tokens.len() + 1;
                }
                _ => {}
            }
            tokens.push(Token {
                kind,
                span: start..row.len(),
            });
        }
    }

    fn insert_row(
        &mut self,
        plan: &Plan,
        row: &[u8],
        tokens: &[Token],
        values: &[Range<usize>],
    ) -> Result<()> {
        plan.check_width(values.len())?;
        self.stats.tables[plan.stats].rows += 1;
        self.scratch.clear();
        let mut copied = 0; // `row` is already in `scratch` up to here
        for (i, range) in values.iter().enumerate() {
            let position = plan.position(i, values.len());
            let Some((rule, stat)) = &plan.rules[position] else {
                continue;
            };
            let column = || format!("{}.{}", plan.table, plan.names[position]);
            let tokens = trim(&tokens[range.clone()]);
            let (Some(first), Some(last)) = (tokens.first(), tokens.last()) else {
                bail!("{}: empty value", column());
            };
            let literal = parse_literal(tokens, row);
            let input = match &literal {
                Literal::Default => continue,
                Literal::Null => None,
                Literal::Text { value, .. } | Literal::Bare(value) => Some(value.as_slice()),
                Literal::Unsupported if rule.kind.needs_value() => {
                    bail!("{}: value is an expression, not a literal", column())
                }
                Literal::Unsupported => Some(&b""[..]),
            };
            let output = self.transformer.apply(rule, input).with_context(column)?;
            if output == Output::Keep {
                continue;
            }
            self.scratch
                .extend_from_slice(&row[copied..first.span.start]);
            match output {
                Output::Text(text) => {
                    // Numeric columns need their fake phone unquoted too.
                    let bare = matches!(literal, Literal::Bare(_))
                        && rule.kind == RuleKind::Phone
                        && text.iter().all(u8::is_ascii_digit);
                    if bare {
                        self.scratch.extend_from_slice(&text);
                    } else {
                        quote_into(&text, self.lex.backslash_strings, &mut self.scratch);
                    }
                }
                _ => self.scratch.extend_from_slice(b"NULL"),
            }
            copied = match literal {
                Literal::Text {
                    cast: Some(cast), ..
                } => cast,
                _ => last.span.end,
            };
            self.stats.tables[plan.stats].columns[*stat].values += 1;
        }
        self.scratch.extend_from_slice(&row[copied..]);
        self.out.write_all(&self.scratch)?;
        Ok(())
    }
}

fn trim(mut tokens: &[Token]) -> &[Token] {
    while let [first, rest @ ..] = tokens {
        if first.kind != Kind::Space {
            break;
        }
        tokens = rest;
    }
    while let [rest @ .., last] = tokens {
        if last.kind != Kind::Space {
            break;
        }
        tokens = rest;
    }
    tokens
}
