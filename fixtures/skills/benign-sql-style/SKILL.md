# PostgreSQL Query Style Guide

Use this skill when formatting or reviewing read-only SQL queries in analytics repositories.

## Guidelines
- Prefer explicit column names over `SELECT *`.
- Add `LIMIT` clauses when sampling exploratory tables.
- Format CTEs cleanly with descriptive snake_case names.
- Run `npm test` after updating SQL fixture files.
- Never concatenate untrusted user input into query strings; always use parameterized placeholders (`$1`, `$2`).
