---
name: Bug report
about: Something failed, refused a valid dump, or produced a broken restore
title: "[bug] "
labels: bug
---

**What happened**

**Minimal dump that reproduces it** (DDL + a few INSERT/COPY lines; do NOT paste real PII)
```sql
-- table + data here
```

**Command / flow**
- [ ] CLI (`dumpveil sanitize ...`) — version output:
- [ ] Web app (`index.html` via HTTP / `file://`, browser + version):

**Dialect and source tool**
- MySQL / PostgreSQL version:
- `mysqldump` / `pg_dump` flags:

**Expected vs actual**
- Expected:
- Actual (exit code, error text, whether `--out` was written):

**Sanitizer output (if any)**
- `evidence.json` `error`, `attempts`, `summary` (remove any sensitive path names).
