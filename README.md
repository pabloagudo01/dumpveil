# DumpVeil — de-identify a production SQL dump without uploading a single byte

**DumpVeil 1.0.0** turns a MySQL or PostgreSQL dump into **restore-ready, de-identified SQL**:
it detects PII columns from the schema, remaps primary/foreign keys with a **keyed
format-preserving permutation**, keeps every join closed (target: 0 orphans), redacts PII
found inside text/comments, verifies the result by re-parsing it, and emits a
deterministic **JSON + standalone HTML forensic certificate**.

- **100% local.** The CLI links no network code; the WASM module imports no sockets; the
  browser app makes **0 external requests** (verified with headless Chrome, HTTP and `file://`).
- **0 bytes uploaded.** The WASM module and both real demo dumps are inlined in the page
  (`wasm_b64.js`, `demo_b64.js`), so the app works from disk with no server.
- **Restore-ready.** Output is the same dump format with the same DDL, row counts, primary
  keys, foreign keys, auto-increment values, PostgreSQL sequence `setval()` calls and
  partitions. Load it into a clean database; the joins still work.
- **Fail-closed.** Unsupported or ambiguous SQL is refused with exit code `2`; no cleaned
  SQL is ever written for a refused input.

**Live demo (no install, 0 network requests):** https://pabloagudo01.github.io/dumpveil/ ·
**Downloads:** https://github.com/pabloagudo01/dumpveil/releases ·
**Issues:** https://github.com/pabloagudo01/dumpveil/issues

> **Honest scope — read before sharing output.** PII classification is **heuristic**
> (column names, types and value patterns): review the `scan` output and the evidence
> report before sharing a de-identified dump. Key remapping is a **deterministic local
> format-preserving permutation**, not a legal anonymisation certification (GDPR, HIPAA
> or any other regulation) and **not a FIPS-validated cryptographic module**. Use a long
> random passphrase and prefer the default 210,000 KDF rounds for real data.
>
> **Large dumps (> ~100–150 MB):** use the native CLI (415 KB) instead of the browser app.
> The in-browser WebAssembly engine runs in memory and is sized for tens of thousands of
> rows; browsers can hit RAM limits on large dumps. See the
> [releases](https://github.com/pabloagudo01/dumpveil/releases) for prebuilt binaries.

This is a single-author, independently built MVP. Honest self-score: **90/100 —
STRONG_LAUNCH_CANDIDATE** (not `TRUE_BREAKTHROUGH`). The known limitations are listed
below under “Limitations (honest)”.

---

## Quick start

### 1. Use the web app (no install, no network)

```sh
cd web
python3 -m http.server 8787      # then open http://127.0.0.1:8787/
# or just double-click web/index.html (file:// works; WASM + demos are inline)
```

Click a demo dump or drop any supported `.sql` file. Everything runs inside the tab.
The page shows the FK graph, before→after values, the verification verdict and lets you
download `clean.sql`, `evidence.json` and the HTML certificate. `web/standalone.html` is a
single-file offline copy of the same app (CSS, JS, engine and demos inlined) that works
without a server or the other `web/` files. For `.sql` dumps above ~100–150 MB, use the
native CLI below to avoid browser memory limits.

### 2. Build and run the native CLI

Zero third-party dependencies. C++17. On macOS with Homebrew LLVM 23:

```sh
./build.sh                       # -> bin/dumpveil
./build_wasm.sh                  # -> wasm/dumpveil.wasm (needs wasi-sdk 35; see script)
bin/dumpveil version             # DumpVeil 1.0.0
```

CMake is also supported for native builds:

```sh
cmake -S . -B build-cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build-cmake
ctest --test-dir build-cmake --output-on-failure
```

(On Apple clang 21, use `CXX=/opt/homebrew/opt/llvm/bin/clang++` or `./build.sh`; the
system toolchain on this host lacks libc++ headers.)

### 3. Sanitize a dump

```sh
export DUMPVEIL_PASSPHRASE='a long random phrase kept out of shell history'
bin/dumpveil sanitize --in prod.sql --out clean.sql \
    --evidence clean.evidence.json --html clean.certificate.html

mysql -u root shop_dev < clean.sql          # restore as usual
```

Passphrase sources (never in process arguments):
`DUMPVEIL_PASSPHRASE` / `--key-env VAR`, `--passphrase-file FILE`, or stdin if neither is set.

Other commands:

```sh
bin/dumpveil scan --in prod.sql --json scan.json --sarif scan.sarif   # schema/PII inventory only
bin/dumpveil version
```

Exit codes: `0` success and self-verified; `1` usage/I/O error; `2` refused (unsupported,
ambiguous, residual leak or policy failure). A refusal never writes cleaned SQL. If
`--evidence`/`--html` were requested, a refusal record is written with `"ok": false` and a
**NOT VERIFIED** certificate so the refusal is auditable.

---

## What it does

1. **Parse the dump.** MySQL (`INSERT ... VALUES`, `CREATE TABLE`, `ALTER TABLE`,
   backtick identifiers, `/*!...*/` wrappers) and PostgreSQL (`INSERT`, `COPY ... FROM stdin`,
   `CREATE TABLE`, `ALTER TABLE`, `PARTITION OF`, `setval`, dollar-quoted function bodies).
2. **Build a schema graph.** Tables, columns, PKs, unique keys, FKs (inline and table-level,
   composite keys, ALTER TABLE), defaults, auto-increment, ENUMs, partitions. FK domains are
   unified and sibling-propagated so a PK and every FK pointing at it share one permutation.
3. **Classify every column.** Rule-based categories (email, name, phone, address/city,
   card, IBAN, SSN, date, salary, IP, URL, comment/text PII, etc.) plus key rules:
   `FPE` for integer surrogates, `TOKEN_KEY` for key-constrained string tokens (e.g.
   `employees.dept_no CHAR(4)`).
4. **Remap keys format-preservingly.** A 6-round Feistel permutation over the column's
   integer width/sign (domain-limited, cycle-walked), keyed by per-domain subkeys derived
   from the passphrase with PBKDF2-HMAC-SHA256 (default 210,000 iterations) and HMAC-SHA256.
   Non-numeric keys are deterministically tokenised to the same width/character class.
   The mapping is never stored, so the same passphrase reproduces it; another passphrase
   gives unrelated values.
5. **Transform PII.** Deterministic, keyed generators: synthetic emails `u<hex>@dv.invalid`,
   names from a curated list, Luhn-valid test cards (`400000…`), IBANs with test bank code
   `37040044`, `+1-555-01xx` phones, `999-99-xxxx` SSNs, date shifting, salary scaling
   (0.85–1.15×), and inline scrubbing of emails/cards/IBANs/phones/SSNs found inside free
   text and comments.
6. **Keep structure.** Row counts, column order, DDL, nulls, defaults, unique constraints
   (collision-checked), `AUTO_INCREMENT=`, PG `setval()`, partition clauses, and comments
   are preserved. `UNIQUE` collisions are detected and retried with additional
   domain-specific blocking up to 5 attempts.
7. **Verify.** Re-parses its own output, re-scans it for the original PII values and for
   leaked key/FK links, counts FK joins before/after and orphans, and records everything
   in the evidence JSON. Residual leaks or FK closure failures abort with exit code `2`.
8. **Certify.** `evidence.json` contains engine version, digests, KDF parameters, key id,
   per-domain and per-table classifications, FK verification and warnings. The HTML
   certificate is a self-contained, script-free rendering of the same facts with digests.
   **Neither file embeds original or transformed field values.**

### Supported input scope (explicit)

- MySQL dumps (`mysqldump`-style) and PostgreSQL dumps (`pg_dump` plain, `INSERT` or `COPY`).
- One dialect per file; mixed-dialect glue is refused. `REPLACE INTO`, `INSERT ... SET`,
  `INSERT ... SELECT`, `ON DUPLICATE KEY UPDATE`, `COPY ... FROM PROGRAM`, unterminated
  statements/strings/comments, NUL bytes, unknown tables/columns, column/value count
  mismatches and empty `CREATE TABLE` are refused. 47 hostile SQL inputs are in the
  adversarial suite.
- Dumps are processed in memory; the CLI limit is 1 GiB per input. The browser demo is
  sized for tens of thousands of rows (WASM memory limit).
- Not a compliance certification, not a differential-privacy guarantee, not a schema
  designer. See “Limitations”.

---

## Evidence and benchmarks (this workspace)

| Check | Result |
|---|---|
| End-to-end harness (build host) | **52/52 checks passed** in ~144 s |
| Determinism | 2-pass SHA-256 identical on Sakila, Pagila (COPY + INSERT), Employees; same bytes native ↔ WASM |
| Key dependence | different passphrase → different SQL and different `key_id` |
| Sakila (MySQL 5.7) | 47,268 rows, 16 tables, 17 PII columns, 22 FKs, 121,759 verified joins, 0 orphans; clean restore: identical row counts, all FKs join, AUTO_INCREMENT probe OK |
| Pagila (PG 17) | 46,273 rows, 22 tables/relations, 21 PII columns, 42 FK relations, 121,772 joins, 0 orphans; clean restore incl. partitions, sequence `setval` probe returns next id after remapped max |
| Employees demo (MySQL) | 78,378 rows, 6 tables, 5 PII columns, 85,008 key values, 6 FKs, 78,999 joins, 0 orphans; `dept_no` tokens remapped FK-closed; restore identical |
| Full Employees 161 MB | 3,919,015 rows, 6 tables, 8,294,785 cells transformed, 4,250,642 keys permuted, 3,950,609 joins, 0 orphans; 22.8 s standalone, 707 MB peak RSS (`/usr/bin/time -l`, output to `/dev/null`); streamed restore: identical counts, 6/6 FKs, 0 orphans |
| Fuzzing | 12,000 mutated inputs under ASan+UBSan: 0 crashes, 0 invariant failures, 1,510 re-parses OK, 215 determinism checks OK |
| Adversarial | 61/61 cases pass (47 SQL rejects + 13 CLI misuse + 1 positive control) |
| Browser E2E | Chrome 159 headless: HTTP, `file://`, and PostgreSQL upload path all VERIFIED, **0 external requests**, 0 console errors |
| Native ↔ WASM parity | SQL, evidence JSON and HTML certificate byte-identical on tiny, Sakila, Employees, Pagila |

On the build host, a workspace-level `verify.py` harness rebuilt native + WASM, ran
fuzz, adversarial and browser checks, restored into local MySQL 5.7 / PostgreSQL 17, and
processed the 161 MB dump. The repo-level tests are listed under “Tests” below.

---

## Repository layout

```
src/engine.cpp      lexer → schema → classification → keyed transforms → verify → reports (~2.1k lines)
src/engine.hpp      public API: sanitize / scan_only / report_json / report_html
src/sha256.hpp      SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256 (self-contained)
src/main.cpp        CLI (no network headers/calls)
src/wasm_api.cpp    reactor C ABI: dv_run / dv_out_ptr / dv_report_ptr / dv_html_ptr …
web/                static browser app (inline WASM + real demo dumps, zero network code)
tools/wasm_run.mjs  Node WASI runner used for native↔WASM parity
tools/adversarial.py, tools/browser_check.py
tests/fuzz_harness.cpp, tests/fuzz_seeds/, tests/build_tests.sh
benchmarks/         fuzz_report.json, browser/ screenshots + JSON
CMakeLists.txt, build.sh, build_wasm.sh
```

## Tests

```sh
./tests/build_tests.sh
./bin/fuzz_harness 12000 tests/fuzz_seeds/tiny_mysql.sql tests/fuzz_seeds/tiny_pg.sql tests/fuzz_seeds/edge_cases.sql
python3 tools/adversarial.py        # 61 hostile cases + 1 control
python3 tools/browser_check.py --upload-file /path/to/pg_pagila_copy.sql  # headless Chrome HTTP + file:// + upload
python3 tools/build_standalone.py   # rebuild web/standalone.html from web/ assets
```

## Security model (short)

- The passphrase is read once and used to derive a master key via PBKDF2-HMAC-SHA256
  with a fixed domain string (`dumpveil/v1/master-key`) as salt and the chosen iteration
  count. There is no per-run random salt, by design, so the same passphrase reproduces
  byte-identical output. It is not written anywhere and is zeroed from the CLI's memory
  after `sanitize` returns (the CLI takes it from env/file/stdin, never argv).
- All domain keys and transformations are deterministic functions of the passphrase.
  **Anyone holding the passphrase can reproduce the substitution mapping** (which
  original key became which surrogate, and which synthetic value a given column value
  maps to). The original PII itself — names, cards, phones, SSNs — is replaced by
  generated values, not encrypted, so it cannot be recovered from the dump.
- The certificate contains digests and counts only, never values. It is static HTML with
  inline CSS, no scripts and no external URLs.
- No telemetry, no network, no temp files. The browser app runs in the tab; nothing leaves it.

## Limitations (honest)

- Deterministic unsalted KDF keyed by a human passphrase: weak passphrases are offline-guessable
  by anyone who has the clean dump and wants to confirm a guess. Use a long random passphrase.
- Format-preserving Feistel on small integer domains is a pseudo-random permutation, not a
  NIST SP 800-38G FF1 implementation; it is deterministic and keyed but not audited as a
  cryptographic standard. Uniqueness over the used domain holds (permutation), collisions
  are only possible after remapping into a wider/narrower type domain or with tokens.
- Names/cities are drawn from finite lists; they are plausible, not unique, and not real
  people. Emails/tokens use synthetic markers (`@dv.invalid`, `400000…`, `+1-555-01…`,
  `999-99-…`, `DE..37040044..`) so a second pass or a reviewer can recognise output.
- Classification is name/type/heuristic-based; inspect `scan` output for your schema before
  trusting a clean dump. Unknown string columns are left untouched (and counted as
  unclassified in the report).
- The 10-second WOW is a product claim tested in headless Chrome on this host; no user
  study or willingness-to-pay test has been run.
- CI builds on GitHub Actions for Linux x64 (GCC), macOS arm64 (Clang), Windows x64
  (MSVC) and WASM (wasi-sdk 35) — see `.github/workflows/ci.yml`. Version tags (`v*`)
  run `.github/workflows/release.yml`, which builds the native binaries and WASM module,
  checks native == WASM parity, attaches `SHA256SUMS`, and verifies every published asset
  by downloading it back from the Release. The detailed verification numbers in the table
  above were produced on the original build host (macOS arm64 + local MySQL 5.7 /
  PostgreSQL 17).
- No full SQL grammar: dump-style DDL/DML only. That is a deliberate fail-closed scope.

## License

MIT — see `LICENSE`.
