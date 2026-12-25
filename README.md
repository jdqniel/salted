# salted

[![CI](https://github.com/jdqniel/salted/actions/workflows/ci.yml/badge.svg)](https://github.com/jdqniel/salted/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Streaming PII scrubber for Postgres and SQLite SQL dumps. Replaces emails, phones, names, tokens, and JSON secrets with fakes derived from a secret salt, so the same input always gives the same fake and JOINs still work.

```sh
pg_dump prod | salted scrub -c salted.toml > safe.sql
```

```sh
cargo install --git https://github.com/jdqniel/salted
```

Requires Rust 1.85+.

## Usage

```sh
salted init                                  # write a starter salted.toml
salted check -c salted.toml                  # validate it
export SALTED_SALT="$(openssl rand -hex 32)" # keep it to get the same fakes next time

pg_dump prod | salted scrub --stats | psql dev
sqlite3 app.db .dump | salted scrub | sqlite3 safe.db
salted scrub dump.sql -o safe.sql
```

```diff
 COPY public.users (id, email, profile) FROM stdin;
-1	ada@corp.com	{"plan": "pro", "ssn": "078-05-1120"}
+1	user_41c1f0a2b7d93e58@example.invalid	{"plan":"pro","ssn":"[REDACTED]"}
```

| `scrub` flag | |
| --- | --- |
| `-c, --config <PATH>` | Rules to apply (default `salted.toml`) |
| `-o, --output <FILE>` | Write a file instead of stdout; it appears only if the run succeeds |
| `--salt <STRING>` | Salt; wins over `SALTED_SALT`, which wins over `salt` in the config. Visible in `ps`, so prefer the variable |
| `--ephemeral-salt` | Random salt: fakes differ on every run |
| `--dialect <auto\|postgres\|sqlite>` | Default `auto` |
| `--stats` | Summary of tables, columns, and rows on stderr |

## Config

```toml
# Every table that has a column with this name.
[columns]
email = "email"
phone = "phone"
api_key = { type = "hash", length = 40 }

# One table, in any schema. Wins over [columns].
[tables.products]
name = "keep"

# One table in one schema. Partitions and inherited tables follow their parent.
[tables."public.users"]
full_name = "name"
notes = { type = "redact", value = "n/a" }
profile = { type = "json", keys = { email = "email", "contact.phone" = "phone", ssn = "redact" } }
settings = { type = "json", keys = ["token", "$.secret"] }  # a list redacts
```

| Type | Output | Options |
| --- | --- | --- |
| `email` | `user_<16 hex>@example.invalid` | |
| `phone` | `+999` and 12 digits (unassigned country code); no `+` if the input is only digits | |
| `name` | `Nora Castro` | `part = "full"`, `"first"` or `"last"`; `unique = true` adds a suffix |
| `hash` | 32 hex characters | `length = 8..64` |
| `uuid` | v4-formatted UUID | |
| `ip` | `192.0.2.x` or `198.51.100.x` (RFC 5737) | |
| `redact` | `[REDACTED]` | `value = "..."` |
| `null` | `NULL` | |
| `json` | Same document with the chosen keys scrubbed | `keys = [...]` or `{ key = type }` |
| `keep` | Unchanged; opts out of `[columns]` | |

- NULL stays NULL. Set `preserve_null = false` on a rule to replace it too.
- JSON keys: `token` matches at any depth, `a.b` and `$.token` match from the root, `*` matches any key. Paths go through arrays.
- A fake depends on the salt, the type, and the exact value. Use the same type on both sides of a JOIN.
- `name` and `ip` have few possible outputs, so different inputs can collide. For a UNIQUE column use `unique = true` or `hash`.

## Safety

- **Fails closed.** Expressions, invalid JSON, unknown column order, and truncated input in a table with rules abort with a non-zero exit. When piping to another tool, use `set -o pipefail`.
- **Warns about table rules that match nothing,** such as a misspelled column.
- **The salt is a secret.** Anyone who has it can test guesses against the fakes. This is pseudonymization, not anonymization.
- **Only rows are scrubbed.** Columns without a rule pass through, as do `UPDATE` statements, large objects, comments, defaults, view and function bodies, and SQLite full-text index tables. Review the dump before you share it.
- **Plain SQL only.** Convert custom-format archives with `pg_restore -f - file.dump`.

Memory use is bounded by the largest row, not the size of the dump.

```sh
make check   # fmt, clippy, unit + integration tests
```

License: [MIT](LICENSE).
