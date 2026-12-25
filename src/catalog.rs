//! Table definitions learned from the dump's own DDL.
//!
//! `sqlite3 .dump` and `pg_dump --inserts` omit column names from INSERTs, and Postgres
//! partitions are dumped under their own names, so both need the preceding schema.

use std::collections::HashMap;

/// A lowercased, optionally schema-qualified table name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TableName {
    pub schema: Option<String>,
    pub name: String,
}

impl TableName {
    pub fn from_key(key: &str) -> Self {
        let key = key.to_lowercase();
        match key.split_once('.') {
            Some((schema, name)) => Self {
                schema: Some(schema.into()),
                name: name.into(),
            },
            None => Self {
                schema: None,
                name: key,
            },
        }
    }

    /// Equal names whose schemas do not contradict each other.
    pub fn matches(&self, other: &Self) -> bool {
        self.name == other.name
            && (self.schema.is_none() || other.schema.is_none() || self.schema == other.schema)
    }

    /// Engine-owned tables, which [columns] rules must not corrupt.
    pub fn is_internal(&self) -> bool {
        self.name.starts_with("sqlite_") || self.schema.as_deref() == Some("pg_catalog")
    }
}

impl std::fmt::Display for TableName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(schema) = &self.schema {
            write!(f, "{schema}.")?;
        }
        f.write_str(&self.name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub name: String,
    /// `GENERATED ALWAYS AS (...)` columns, which dumps may leave out of rows.
    pub generated: bool,
}

#[derive(Default)]
pub struct Catalog {
    columns: HashMap<TableName, Vec<Column>>,
    parents: HashMap<TableName, Vec<TableName>>,
}

impl Catalog {
    pub fn clear(&mut self) {
        self.columns.clear();
        self.parents.clear();
    }

    pub fn columns(&self, table: &TableName) -> Option<&[Column]> {
        self.columns.get(table).map(Vec::as_slice)
    }

    /// Records a table. Inherited columns come first, as Postgres orders them.
    /// `own` is `None` when the DDL does not spell the columns out.
    pub fn define(&mut self, table: &TableName, own: Option<Vec<Column>>, parents: Vec<TableName>) {
        self.columns.remove(table);
        let mut all: Option<Vec<Column>> = Some(Vec::new());
        for parent in &parents {
            merge(&mut all, self.columns.get(parent).cloned());
        }
        merge(&mut all, own);
        if let Some(all) = all {
            self.columns.insert(table.clone(), all);
        }
        self.parents.insert(table.clone(), parents);
    }

    /// Forgets the columns of a table altered in a way salted does not track.
    pub fn forget_columns(&mut self, table: &TableName) {
        self.columns.remove(table);
    }

    pub fn add_parent(&mut self, child: TableName, parent: TableName) {
        self.parents.entry(child).or_default().push(parent);
    }

    /// The table followed by its partition or inheritance ancestors, nearest first.
    pub fn lineage(&self, table: &TableName) -> Vec<TableName> {
        let mut chain = vec![table.clone()];
        let mut i = 0;
        while i < chain.len() {
            for parent in self.parents.get(&chain[i]).into_iter().flatten() {
                if !chain.contains(parent) {
                    chain.push(parent.clone());
                }
            }
            i += 1;
        }
        chain
    }
}

fn merge(all: &mut Option<Vec<Column>>, more: Option<Vec<Column>>) {
    match (all.as_mut(), more) {
        (Some(all), Some(more)) => {
            for column in more {
                if !all.iter().any(|c| c.name == column.name) {
                    all.push(column);
                }
            }
        }
        _ => *all = None,
    }
}
