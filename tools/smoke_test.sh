#!/bin/sh
# Native smoke test used by CI and release builds: version, sanitize a tiny dump,
# check the verdict/redaction/honest-scope certificate text, and scan mode.
set -eu
BIN="$1"
[ -x "$BIN" ] || { echo "binary not found or not executable: $BIN" >&2; exit 1; }
"$BIN" version
TMP="$(mktemp -d 2>/dev/null || mktemp -d -t dvsmoke)"
if command -v cygpath >/dev/null 2>&1; then TMP="$(cygpath -m "$TMP")"; fi
trap 'rm -rf "$TMP"' EXIT INT TERM
cat > "$TMP/tiny.sql" <<'SQL'
CREATE TABLE people (id INT PRIMARY KEY, email VARCHAR(80), full_name VARCHAR(80));
CREATE TABLE orders (id INT PRIMARY KEY, person_id INT NOT NULL, FOREIGN KEY (person_id) REFERENCES people(id));
INSERT INTO people VALUES (101,'alice@example.com','Alice Martin'),(102,'bob@example.com','Bob Jones');
INSERT INTO orders VALUES (1,101),(2,102);
SQL
DUMPVEIL_PASSPHRASE='ci-test-passphrase-not-a-secret' "$BIN" sanitize --in "$TMP/tiny.sql" \
  --out "$TMP/clean.sql" --evidence "$TMP/evidence.json" --html "$TMP/cert.html" --iterations 1000
grep -q '"verify_pass": true' "$TMP/evidence.json"
if grep -q 'alice@example.com' "$TMP/clean.sql"; then echo "email leaked" >&2; exit 1; fi
if grep -q 'Alice Martin' "$TMP/clean.sql"; then echo "name leaked" >&2; exit 1; fi
grep -q 'Honest scope' "$TMP/cert.html"
grep -q 'heuristic' "$TMP/cert.html"
"$BIN" scan --in "$TMP/tiny.sql" --json "$TMP/scan.json" --sarif "$TMP/scan.sarif"
grep -q 'sarif' "$TMP/scan.sarif"
echo "smoke OK: $("$BIN" version)"
