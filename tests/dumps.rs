//! Whole-dump behavior through the library API.

use std::io::Read;

use salted::config::Config;
use salted::scrub::{Dialect, Report, scrub};

const RULES: &str = r#"
[columns]
email = "email"

[tables.users]
phone = "phone"
full_name = "name"
profile = { type = "json", keys = { email = "email", "contact.phone" = "phone", ssn = "redact" } }
secret = "null"
"#;

fn try_run(sql: &str, rules: &str, salt: &str) -> anyhow::Result<(String, Report)> {
    let config = Config::parse(rules)?;
    let mut out = Vec::new();
    let report = scrub(
        sql.as_bytes(),
        &mut out,
        &config,
        salt.as_bytes(),
        Dialect::Auto,
    )?;
    Ok((String::from_utf8(out)?, report))
}

fn run(sql: &str, rules: &str) -> String {
    try_run(sql, rules, "salt").unwrap().0
}

fn fails(sql: &str, rules: &str) -> String {
    match try_run(sql, rules, "salt") {
        Ok((out, _)) => panic!("expected an error, got:\n{out}"),
        Err(e) => format!("{e:#}"),
    }
}

/// The fake value for one input, via a one-column table.
fn fake(kind: &str, value: &str) -> String {
    let out = run(
        &format!("INSERT INTO t (c) VALUES ('{value}');"),
        &format!("[columns]\nc = {kind}"),
    );
    out.split('\'').nth(1).unwrap().to_owned()
}

const COPY: &str = concat!(
    "\\restrict abc'\n",
    "SET standard_conforming_strings = on;\n",
    "CREATE FUNCTION public.f() RETURNS text LANGUAGE sql AS $$ SELECT ';''COPY users' $$;\n",
    "COPY public.users (id, email, phone, full_name, profile, secret, bio) FROM stdin;\n",
    "1\tada@corp.com\t+1555\tAda L\t{\"email\": \"ada@corp.com\", \"note\": \"a\\\\nb\", \"n\": 1.50}\tshh\ttab\\there\n",
    "2\t\\N\t\\N\t\\N\t\\N\t\\N\t\\N\n",
    "\\.\n",
    "\n",
    "COPY public.orders (id, email, total) FROM stdin;\n",
    "9\tada@corp.com\t10\n",
    "\\.\n",
    "COPY public.other (a) FROM stdin;\n",
    "it's; raw\n",
    "\\.\n",
    "\\unrestrict abc\n",
);

#[test]
fn postgres_copy() {
    let out = run(COPY, RULES);
    let email = fake("'email'", "ada@corp.com");
    let row = format!(
        "1\t{email}\t{}\t{}\t{{\"email\":\"{email}\",\"note\":\"a\\\\nb\",\"n\":1.50}}\t\\N\ttab\\there\n",
        fake("'phone'", "+1555"),
        fake("'name'", "Ada L"),
    );
    assert!(out.contains(&row), "{out}");
    assert!(out.contains("2\t\\N\t\\N\t\\N\t\\N\t\\N\t\\N\n"));
    assert!(
        out.contains(&format!("9\t{email}\t10\n")),
        "JOIN key differs"
    );
    assert!(out.contains("it's; raw\n\\.\n\\unrestrict abc\n"));
    assert!(!out.contains("corp.com"));
}

#[test]
fn copy_values_are_decoded_before_hashing() {
    let sql = "COPY t (c) FROM stdin;\na\\\\b\\tc\n\\.\n";
    let out = run(sql, "[columns]\nc = 'hash'");
    assert!(
        out.contains(&fake("'hash'", "a\\b\tc")),
        "COPY and INSERT disagree: {out}"
    );
}

#[test]
fn copy_replacements_are_escaped() {
    let out = run(
        "COPY t (c) FROM stdin;\nx\n\\.\n",
        "[columns]\nc = { type = 'redact', value = \"a\\tb\\\\\" }",
    );
    assert!(out.contains("\na\\tb\\\\\n"), "{out}");
}

#[test]
fn copy_with_crlf_and_empty_fields() {
    let out = run(
        "COPY t (id, c) FROM stdin;\r\n1\tx\r\n2\t\r\n\\.\r\n",
        "[columns]\nc = 'redact'",
    );
    assert_eq!(
        out,
        "COPY t (id, c) FROM stdin;\r\n1\t[REDACTED]\r\n2\t[REDACTED]\r\n\\.\r\n"
    );
}

#[test]
fn insert_multi_row_quotes_and_nulls() {
    let sql = "INSERT INTO public.users (id, email, bio) VALUES\n\t(1, 'o''brien@corp.com', 'it''s; (ok), fine'),\n\t(2, NULL, NULL),\n\t(-3, 'b@corp.com' , '');\nSELECT 1;\n";
    let out = run(sql, RULES);
    let expected = sql
        .replace("o''brien@corp.com", &fake("'email'", "o''brien@corp.com"))
        .replace("b@corp.com", &fake("'email'", "b@corp.com"));
    assert_eq!(out, expected);
}

#[test]
fn insert_casts_expressions_and_defaults() {
    let out = run(
        "INSERT INTO users (id, profile, email) OVERRIDING SYSTEM VALUE VALUES (1, '{\"ssn\":1}'::jsonb, DEFAULT) ON CONFLICT DO NOTHING;",
        RULES,
    );
    assert_eq!(
        out,
        "INSERT INTO users (id, profile, email) OVERRIDING SYSTEM VALUE VALUES (1, '{\"ssn\":\"[REDACTED]\"}'::jsonb, DEFAULT) ON CONFLICT DO NOTHING;"
    );
    // `redact` and `null` do not need to understand the value.
    let out = run("INSERT INTO users (secret) VALUES (f('a', 1));", RULES);
    assert_eq!(out, "INSERT INTO users (secret) VALUES (NULL);");
}

#[test]
fn numeric_phones_stay_numeric() {
    let out = run("INSERT INTO users (phone) VALUES (5551234);", RULES);
    let digits = fake("'phone'", "5551234");
    assert_eq!(out, format!("INSERT INTO users (phone) VALUES ({digits});"));
}

#[test]
fn backslash_strings_when_standard_conforming_strings_is_off() {
    let out = run(
        "SET standard_conforming_strings = off;\nINSERT INTO users (email, bio) VALUES ('a\\'b@corp.com', '\\\\');",
        RULES,
    );
    let email = fake("'email'", "a''b@corp.com");
    assert!(
        out.ends_with(&format!("VALUES ('{email}', '\\\\');")),
        "{out}"
    );
}

const SQLITE: &str = r#"PRAGMA foreign_keys=OFF;
BEGIN TRANSACTION;
CREATE TABLE users(
  id INTEGER PRIMARY KEY, -- it's the key
  [email] TEXT CHECK (length(email) > 0),
  "full_name" VARCHAR(10, 2),
  shout TEXT GENERATED ALWAYS AS (upper(email)) VIRTUAL,
  bio TEXT,
  UNIQUE(email)
);
INSERT INTO users VALUES(1,'ada@corp.com','Ada L','bio;x');
INSERT INTO users VALUES(2,replace('a\nb@corp.com','\n',char(10)),NULL,X'00ff');
CREATE TABLE IF NOT EXISTS "order items"(id INTEGER, email TEXT);
INSERT INTO "order items" VALUES(7,'ada@corp.com');
INSERT INTO sqlite_sequence VALUES('users',2);
CREATE TRIGGER t AFTER INSERT ON users BEGIN
  INSERT INTO log(email) VALUES (NEW.email);
  UPDATE users SET bio = CASE WHEN 1 THEN 'a' ELSE 'b' END;
END;
INSERT INTO "order items" VALUES(8,'ada@corp.com');
COMMIT;
"#;

#[test]
fn sqlite_dump_without_column_lists() {
    let out = run(SQLITE, RULES);
    let email = fake("'email'", "ada@corp.com");
    let expected = SQLITE
        .replace("'ada@corp.com'", &format!("'{email}'"))
        .replace("'Ada L'", &format!("'{}'", fake("'name'", "Ada L")))
        .replace(
            r"replace('a\nb@corp.com','\n',char(10))",
            &format!("'{}'", fake("'email'", "a\nb@corp.com")),
        );
    assert_eq!(out, expected);
}

#[test]
fn internal_tables_ignore_global_rules() {
    let sql = "INSERT INTO sqlite_sequence VALUES('users',2);\nINSERT INTO sqlite_schema(type,name) VALUES('table','x');\n";
    assert_eq!(run(sql, "[columns]\nname = 'name'"), sql);
}

#[test]
fn same_salt_same_output_other_salt_other_output() {
    for sql in [COPY, SQLITE] {
        let a = try_run(sql, RULES, "one").unwrap().0;
        assert_eq!(a, try_run(sql, RULES, "one").unwrap().0);
        assert_ne!(a, try_run(sql, RULES, "two").unwrap().0);
    }
}

#[test]
fn partitions_and_children_inherit_rules() {
    let sql = "CREATE TABLE public.users (id int, phone text) PARTITION BY RANGE (id);
CREATE TABLE public.users_1 (id int, phone text);
CREATE TABLE public.vips (tier int) INHERITS (public.users);
ALTER TABLE ONLY public.users ATTACH PARTITION public.users_1 FOR VALUES FROM (0) TO (9);
COPY public.users_1 (id, phone) FROM stdin;
1\t+1555
\\.
INSERT INTO public.vips VALUES (1, '+1555', 3);
";
    let out = run(sql, "[tables.'public.users']\nphone = 'phone'");
    let phone = fake("'phone'", "+1555");
    assert!(out.contains(&format!("1\t{phone}\n")), "{out}");
    assert!(out.contains(&format!("(1, '{phone}', 3)")), "{out}");
}

#[test]
fn table_rules_beat_globals_and_schemas_are_respected() {
    let rules = "[columns]\nc = 'redact'\n[tables.a]\nc = 'keep'\n[tables.'x.a']\nc = { type = 'redact', value = 'X' }";
    let out = run(
        "INSERT INTO y.a (c) VALUES ('1'); INSERT INTO x.a (C) VALUES ('1'); INSERT INTO \"B\" (\"C\") VALUES ('1');",
        rules,
    );
    assert_eq!(
        out,
        "INSERT INTO y.a (c) VALUES ('1'); INSERT INTO x.a (C) VALUES ('X'); INSERT INTO \"B\" (\"C\") VALUES ('[REDACTED]');"
    );
}

#[test]
fn ambiguity_is_an_error() {
    let cases = [
        ("INSERT INTO users VALUES (1);", "do not name their columns"),
        (
            "CREATE TABLE users (id int, email text); INSERT INTO users VALUES (1);",
            "1 values but 2 columns",
        ),
        (
            "CREATE TABLE users (id int, email text); ALTER TABLE users ADD COLUMN x int; INSERT INTO users VALUES (1, 'a', 2);",
            "do not name their columns",
        ),
        ("INSERT INTO users (email) SELECT 'a';", "plain VALUES"),
        (
            "INSERT INTO users (email) VALUES ('a' || 'b');",
            "expression",
        ),
        (
            "INSERT INTO users (email) VALUES ('a') ON CONFLICT DO UPDATE SET email = 'b';",
            "literals after its rows",
        ),
        (
            "COPY users (email) FROM stdin WITH (FORMAT csv);\na\n\\.\n",
            "options",
        ),
        ("COPY users (email) FROM stdin;\na\tb\n\\.\n", "2 values"),
        ("COPY users (email) FROM stdin;\na\n", "truncated"),
        ("INSERT INTO users (email) VALUES ('a", "truncated"),
        ("PGDMP\x01\x02", "pg_restore"),
        ("SQLite format 3\0", ".dump"),
    ];
    for (sql, expected) in cases {
        let e = fails(sql, RULES);
        assert!(e.contains(expected), "{sql}\n  -> {e}");
    }
    let config = Config::parse(RULES).unwrap();
    let gzip = &b"\x1f\x8b\x08"[..];
    assert!(scrub(gzip, Vec::new(), &config, b"s", Dialect::Auto).is_err());
}

#[test]
fn errors_name_the_place_but_not_the_value() {
    let e = fails(
        "COPY users (id, profile) FROM stdin;\n1\t{}\n2\t{hunter2\n\\.\n",
        RULES,
    );
    assert!(e.contains("users.profile") && e.contains("line 4"), "{e}");
    assert!(!e.contains("hunter2"));
}

#[test]
fn warns_about_rules_that_match_nothing() {
    let (_, report) = try_run(
        "CREATE TABLE users (id int, phone text);",
        "[tables.users]\nphone = 'phone'\nemial = 'email'",
        "s",
    )
    .unwrap();
    assert_eq!(report.warnings.len(), 1);
    assert!(report.warnings[0].contains("users.emial"));
}

#[test]
fn stats_count_replaced_values() {
    let (_, report) = try_run(COPY, RULES, "s").unwrap();
    let users = &report.stats.tables[0];
    assert_eq!((users.name.as_str(), users.rows), ("public.users", 2));
    let email = &users.columns[0];
    assert_eq!((email.name.as_str(), email.values), ("email", 1));
    assert_eq!(report.stats.tables.len(), 2);
}

/// Hands out a few bytes per read, to put a buffer boundary inside every token.
struct Trickle<'a>(&'a [u8], usize);

impl Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.1.min(self.0.len()).min(buf.len());
        buf[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

#[test]
fn output_does_not_depend_on_read_boundaries() {
    let config = Config::parse(RULES).unwrap();
    for sql in [COPY, SQLITE] {
        let whole = run(sql, RULES);
        for size in [1, 2, 3, 7] {
            let mut out = Vec::new();
            let input = Trickle(sql.as_bytes(), size);
            scrub(input, &mut out, &config, b"salt", Dialect::Auto).unwrap();
            assert_eq!(String::from_utf8(out).unwrap(), whole, "{size}-byte reads");
        }
    }
}

#[test]
fn untouched_dumps_are_byte_identical() {
    for sql in [COPY, SQLITE] {
        assert_eq!(run(sql, "[columns]\nnothing_here = 'email'"), sql);
    }
}
