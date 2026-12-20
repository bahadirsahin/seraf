//! Writes a finished database as a SQL script: the schema as the release made it, one INSERT
//! per row, and the two pragmas. Shared by the generators; it uses only `rusqlite`, so it
//! compiles unchanged against every release.

use std::fmt::Write as _;
use std::path::Path;

use rusqlite::Connection;
use rusqlite::types::ValueRef;

fn literal(value: ValueRef<'_>) -> String {
    match value {
        ValueRef::Null => "NULL".to_owned(),
        ValueRef::Integer(i) => i.to_string(),
        ValueRef::Text(t) => format!("'{}'", String::from_utf8_lossy(t).replace('\'', "''")),
        ValueRef::Blob(b) => {
            let mut out = String::from("X'");
            for byte in b {
                write!(out, "{byte:02x}").unwrap();
            }
            out.push('\'');
            out
        }
        ValueRef::Real(_) => unreachable!("the schema has no real columns"),
    }
}

/// The script for the database at `path`. Close every store on it first, so that the
/// write-ahead log is folded into the file.
pub fn script(path: &Path, header: &str) -> String {
    let conn = Connection::open(path).unwrap();
    let mut out = String::from(header);

    let objects = |kind: &str| -> Vec<(String, String)> {
        let mut stmt = conn
            .prepare(
                "SELECT name, sql FROM sqlite_master WHERE type = ?1 AND sql IS NOT NULL \
                 AND name NOT LIKE 'sqlite_%' ORDER BY rowid",
            )
            .unwrap();
        stmt.query_map([kind], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };

    // Tables first, then the rows, then the indexes and triggers, so that no trigger fires
    // while the rows are loaded.
    let tables = objects("table");
    for (_, sql) in &tables {
        writeln!(out, "{sql};\n").unwrap();
    }
    for (table, _) in &tables {
        let mut stmt = conn
            .prepare(&format!("SELECT * FROM \"{table}\" ORDER BY rowid"))
            .or_else(|_| conn.prepare(&format!("SELECT * FROM \"{table}\"")))
            .unwrap();
        let columns: Vec<String> = stmt.column_names().map(str::to_owned).collect();
        let mut rows = stmt.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            let values: Vec<String> = (0..columns.len())
                .map(|i| literal(row.get_ref(i).unwrap()))
                .collect();
            writeln!(
                out,
                "INSERT INTO \"{table}\" ({}) VALUES ({});",
                columns.join(", "),
                values.join(", ")
            )
            .unwrap();
        }
    }
    out.push('\n');
    for kind in ["index", "trigger", "view"] {
        for (_, sql) in objects(kind) {
            writeln!(out, "{sql};").unwrap();
        }
    }
    let pragma = |name: &str| -> i64 {
        conn.pragma_query_value(None, name, |r| r.get(0)).unwrap()
    };
    writeln!(out, "\nPRAGMA application_id = {};", pragma("application_id")).unwrap();
    writeln!(out, "PRAGMA user_version = {};", pragma("user_version")).unwrap();
    out
}
