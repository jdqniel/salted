# salted

[![CI](https://github.com/jdqniel/salted/actions/workflows/ci.yml/badge.svg)](https://github.com/jdqniel/salted/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

`salted` is a streaming PII scrubber for Postgres and SQLite SQL dumps. It replaces emails, phone numbers, names, tokens, and JSON fields with deterministic fakes derived from a secret salt, so identical values produce identical fakes and your JOINs and foreign keys keep working.

```sh
pg_dump prod | salted scrub -c salted.toml > safe.sql
```

## Install

Requires Rust 1.85 or newer.

```sh
cargo install --git https://github.com/jdqniel/salted
```

## Quickstart

Create a starter config, set a salt, and pipe a dump through `salted`:

```sh
salted init                                  # generate a starter salted.toml
salted check -c salted.toml                  # validate the config
export SALTED_SALT="$(openssl rand -hex 32)" # keep the same salt for stable fakes across runs

pg_dump prod | salted scrub --stats | psql dev
sqlite3 app.db .dump | salted scrub | sqlite3 safe.db
salted scrub dump.sql -o safe.sql
```

Example output on a Postgres `COPY` block:

```diff
 COPY public.users (id, email, profile) FROM stdin;
-1	ada@corp.com	{"plan": "pro", "ssn": "078-05-1120"}
+1	user_41c1f0a2b7d93e58@example.invalid	{"plan":"pro","ssn":"[REDACTED]"}
```

## Flags

| Flag | Description |
| --- | --- |
| `-c, --config <PATH>` | Path to the rules file (default `salted.toml`). |
| `-o, --output <FILE>` | Write to a file instead of stdout. The file is created only if the run succeeds. |
| `--salt <STRING>` | Secret salt. Overrides `SALTED_SALT`, which overrides `salt` in the config. Prefer the environment variable because CLI flags are visible in `ps`. |
| `--ephemeral-salt` | Generate a random salt so fakes differ on every run. |
| `--dialect <auto\|postgres\|sqlite>` | SQL dialect to parse (default `auto`). |
| `--stats` | Print a summary of scrubbed tables, columns, and rows to stderr. |

## Configuration

```toml
# Apply to every table that has a column with this name.
[columns]
email = "email"
phone = "phone"
api_key = { type = "hash", length = 40 }

# Apply to one table in any schema. Overrides [columns].
[tables.products]
name = "keep"

# Apply to one table in one schema. Partitions and inherited tables inherit parent rules.
[tables."public.users"]
full_name = "name"
notes = { type = "redact", value = "n/a" }
profile = { type = "json", keys = { email = "email", "contact.phone" = "phone", ssn = "redact" } }
settings = { type = "json", keys = ["token", "$.secret"] }  # a list redacts every listed key
```

### Transformers

| Type | Output | Options |
| --- | --- | --- |
| `email` | `user_<16 hex>@example.invalid` | None |
| `phone` | `+999` followed by 12 digits (unassigned country code), or digits only if the input had no `+` | None |
| `name` | `Nora Castro` | `part = "full"`, `"first"`, or `"last"`; `unique = true` adds a hash suffix |
| `hash` | 32 hex characters | `length = 8..64` |
| `uuid` | v4-formatted UUID | None |
| `ip` | `192.0.2.x` or `198.51.100.x` (RFC 5737) | None |
| `redact` | `[REDACTED]` | `value = "..."` |
| `null` | `NULL` | None |
| `json` | Same JSON document with selected keys scrubbed | `keys = [...]` or `{ key = type }` |
| `keep` | Original value unchanged (opts out of `[columns]`) | None |

How rules behave:

- `NULL` stays `NULL` by default. Set `preserve_null = false` on a rule to replace `NULL` values too.
- In JSON rules, a bare key like `token` matches at any depth, `a.b` and `$.token` match from the root, and `*` matches any key. Paths traverse arrays automatically.
- Each fake is computed from the salt, the transformer type, and the exact input string. Use the same transformer on both sides of a JOIN so matching values stay equal.
- `name` and `ip` draw from small output spaces, so different inputs can collide. For `UNIQUE` columns, use `hash` or `name` with `unique = true`.

## Safety and limits

- **Fails closed.** If `salted` hits a SQL expression, invalid JSON, unknown column order, or truncated input in a table that has rules, it aborts with a non-zero exit code. Enable `set -o pipefail` when piping to `psql` or `sqlite3`.
- **Warns on unused rules.** If a table rule matches no rows or columns (for example due to a typo), `salted` prints a warning to stderr.
- **Treat the salt as a secret.** Anyone who knows the salt can test guesses against the fakes. Deterministic scrubbing is pseudonymization, not irreversible anonymization.
- **Scrubs table rows only.** Columns without a rule pass through untouched, along with `UPDATE` statements, large objects, SQL comments, column defaults, view and function bodies, and SQLite FTS index tables. Review the output before sharing it externally.
- **Plain SQL input only.** Convert Postgres custom-format archives first with `pg_restore -f - file.dump | salted scrub`.

Memory usage scales with the largest single row rather than the total dump size.

## Development

```sh
make check   # runs fmt, clippy, and unit + integration tests
```

License: [MIT](LICENSE).
