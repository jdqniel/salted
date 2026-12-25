//! Per-table counters for `--stats`.

use std::fmt;

#[derive(Debug, Default)]
pub struct Stats {
    pub tables: Vec<TableStats>,
}

#[derive(Debug)]
pub struct TableStats {
    pub name: String,
    pub rows: u64,
    pub columns: Vec<ColumnStats>,
}

#[derive(Debug)]
pub struct ColumnStats {
    pub name: String,
    pub kind: &'static str,
    /// Values replaced; preserved NULLs do not count.
    pub values: u64,
}

impl Stats {
    pub fn table(&mut self, name: &str) -> usize {
        if let Some(i) = self.tables.iter().position(|t| t.name == name) {
            return i;
        }
        self.tables.push(TableStats {
            name: name.to_owned(),
            rows: 0,
            columns: Vec::new(),
        });
        self.tables.len() - 1
    }
}

impl TableStats {
    pub fn column(&mut self, name: &str, kind: &'static str) -> usize {
        if let Some(i) = self.columns.iter().position(|c| c.name == name) {
            return i;
        }
        self.columns.push(ColumnStats {
            name: name.to_owned(),
            kind,
            values: 0,
        });
        self.columns.len() - 1
    }
}

impl fmt::Display for Stats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let columns: usize = self.tables.iter().map(|t| t.columns.len()).sum();
        let rows: u64 = self.tables.iter().map(|t| t.rows).sum();
        let values: u64 = self
            .tables
            .iter()
            .flat_map(|t| &t.columns)
            .map(|c| c.values)
            .sum();
        write!(
            f,
            "scrubbed {values} values in {} tables, {columns} columns, {rows} rows",
            self.tables.len()
        )?;
        for table in &self.tables {
            write!(f, "\n  {} ({} rows)", table.name, table.rows)?;
            for column in &table.columns {
                write!(
                    f,
                    "\n    {:<24} {:<8} {}",
                    column.name, column.kind, column.values
                )?;
            }
        }
        Ok(())
    }
}
