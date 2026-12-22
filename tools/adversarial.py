#!/usr/bin/env python3
"""Adversarial CLI battery for DumpVeil: >= 40 hostile inputs that MUST be refused.

Two classes:
  A. Hostile / malformed / ambiguous SQL dumps -> exit non-zero, NO output/evidence/certificate written.
  B. CLI misuse and unsafe filesystem requests -> exit non-zero, nothing overwritten.

Writes tests/logs/adversarial.json and prints a compact table. Exit 0 only if every case is refused correctly.
"""
import json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
BIN = ROOT / "bin" / "dumpveil"
PASS = "adversarial-passphrase-2026"

SQL_CASES = [
    ("empty_input", "", "empty"),
    ("whitespace_only", "\n\n \t  \n", "empty"),
    ("prose_not_sql", "Hello team, please find attached the production dump. Thanks!", "no schema"),
    ("comments_only", "-- just a comment\n/* another */\n", "no schema"),
    ("schema_less_insert", "INSERT INTO users VALUES (1,'alice@example.com');", "no schema"),
    ("insert_set_form", "CREATE TABLE t (id int PRIMARY KEY, email varchar(50));\nINSERT INTO t SET id=1,email='a@b.co';", "unsupported INSERT form"),
    ("on_duplicate_key_update", "CREATE TABLE t (id int PRIMARY KEY, email varchar(50));\nINSERT INTO t VALUES (1,'a@b.co') ON DUPLICATE KEY UPDATE email='x@y.co';", "unsafe suffix"),
    ("replace_into", "CREATE TABLE t (id int PRIMARY KEY, email varchar(50));\nREPLACE INTO t VALUES (1,'a@b.co');", "unsupported REPLACE"),
    ("insert_select", "CREATE TABLE t (id int PRIMARY KEY, email varchar(50));\nINSERT INTO t SELECT 1,'a@b.co';", "unsupported INSERT form"),
    ("unterminated_string", "CREATE TABLE t (id int PRIMARY KEY, email varchar(50));\nINSERT INTO t VALUES (1,'oops);", "lex error"),
    ("unterminated_backtick", "CREATE TABLE `t (id int PRIMARY KEY);\nINSERT INTO t VALUES (1);", "lex error"),
    ("unterminated_block_comment", "CREATE TABLE t (id int PRIMARY KEY);\n/* never closed\nINSERT INTO t VALUES (1);", "lex error"),
    ("create_table_no_columns", "CREATE TABLE t ();", "DDL rejection"),
    ("create_table_no_name", "CREATE TABLE (id int);", "DDL rejection"),
    ("column_value_too_few", "CREATE TABLE t (id int PRIMARY KEY, email varchar(50), phone varchar(20));\nINSERT INTO t VALUES (1,'a@b.co');", "count mismatch"),
    ("column_value_too_many", "CREATE TABLE t (id int PRIMARY KEY, email varchar(50));\nINSERT INTO t VALUES (1,'a@b.co','extra');", "count mismatch"),
    ("column_list_value_mismatch", "CREATE TABLE t (id int PRIMARY KEY, email varchar(50), name varchar(30));\nINSERT INTO t (id,email) VALUES (1,'a@b.co','bob');", "count mismatch"),
    ("mixed_type_fk_domain", "CREATE TABLE parent (id varchar(20) PRIMARY KEY, name varchar(30));\nCREATE TABLE child (cid int PRIMARY KEY, pid int, CONSTRAINT fk FOREIGN KEY (pid) REFERENCES parent(id));\nINSERT INTO parent VALUES ('p1','Ann');\nINSERT INTO child VALUES (1,1);", "mixed-type FK"),
    ("fk_missing_parent_table", "CREATE TABLE child (cid int PRIMARY KEY, pid int, CONSTRAINT fk FOREIGN KEY (pid) REFERENCES ghost(id));\nINSERT INTO child VALUES (1,1);", "missing FK parent"),
    ("fk_missing_parent_column", "CREATE TABLE parent (id int PRIMARY KEY);\nCREATE TABLE child (cid int PRIMARY KEY, pid int, CONSTRAINT fk FOREIGN KEY (pid) REFERENCES parent(nope));", "missing FK column"),
    ("fk_missing_child_column", "CREATE TABLE parent (id int PRIMARY KEY);\nCREATE TABLE child (cid int PRIMARY KEY, pid int, CONSTRAINT fk FOREIGN KEY (nope) REFERENCES parent(id));", "missing FK column"),
    ("fk_column_count_mismatch", "CREATE TABLE parent (a int, b int, PRIMARY KEY (a,b));\nCREATE TABLE child (x int, y int, CONSTRAINT fk FOREIGN KEY (x) REFERENCES parent(a,b));", "FK arity"),
    ("duplicate_column_name", "CREATE TABLE t (id int PRIMARY KEY, email varchar(50), email varchar(60));\nINSERT INTO t VALUES (1,'a@b.co','c@d.co');", "DDL rejection"),
    ("insert_unknown_column", "CREATE TABLE t (id int PRIMARY KEY, email varchar(50));\nINSERT INTO t (id, ghost) VALUES (1,'x');", "unknown column"),
    ("insert_no_tuple", "CREATE TABLE t (id int PRIMARY KEY);\nINSERT INTO t VALUES ;", "tuples"),
    ("insert_empty_tuple", "CREATE TABLE t (id int PRIMARY KEY);\nINSERT INTO t VALUES ();", "tuples"),
    ("insert_without_table", "INSERT INTO VALUES (1);", "syntax"),
    ("dml_unknown_table", "CREATE TABLE t (id int PRIMARY KEY);\nINSERT INTO other VALUES (1,'x');", "unknown table"),
    ("valid_then_insert_set", "CREATE TABLE t (id int PRIMARY KEY, email varchar(50));\nINSERT INTO t VALUES (1,'a@b.co');\nINSERT INTO t SET id=2, email='c@d.co';", "unsupported INSERT form"),
    ("unterminated_dollar_quote", "CREATE TABLE t (id int PRIMARY KEY);\nCREATE FUNCTION f() RETURNS int AS $$ SELECT 1;", "lex error"),
    ("pg_copy_unknown_column", "CREATE TABLE public.t (id integer PRIMARY KEY, email text);\nCOPY public.t (id, nope) FROM stdin;\n1\tx\n\\.\n", "COPY header"),
    ("pg_copy_field_count_mismatch", "CREATE TABLE public.t (id integer PRIMARY KEY, email text);\nCOPY public.t (id, email) FROM stdin;\n1\tx@y.co\textra\n\\.\n", "COPY row width"),
    ("pg_copy_without_terminator", "CREATE TABLE public.t (id integer PRIMARY KEY, email text);\nCOPY public.t (id, email) FROM stdin;\n1\tx@y.co\n", "COPY termination"),
    ("pg_copy_no_schema", "COPY ghost (id) FROM stdin;\n1\n\\.\n", "COPY schema"),
    ("pg_copy_bad_header", "CREATE TABLE public.t (id integer PRIMARY KEY);\nCOPY public.t ( FROM stdin;\n1\n\\.\n", "COPY header"),
    ("pg_copy_from_program", "CREATE TABLE public.t (id integer PRIMARY KEY);\nCOPY public.t (id) FROM PROGRAM 'cat /etc/passwd';\n\\.\n", "COPY header"),
    ("binary_png_garbage", "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe\x00garbage\x01\x02", "no schema"),
    ("nul_inside_ddl", "CREATE TABLE t (id int PRIMARY KEY);\x00\nINSERT INTO t VALUES (1,'a@b.co');", "lex error"),
    ("truncated_mid_create", "CREATE TABLE t (id int PRIMARY KEY, email varchar(50)", "parse error"),
    ("truncated_mid_insert", "CREATE TABLE t (id int PRIMARY KEY, email varchar(50));\nINSERT INTO t VALUES (1,'a@b.co'", "parse error"),
    ("truncated_mid_tuple", "CREATE TABLE t (id int PRIMARY KEY, email varchar(50));\nINSERT INTO t VALUES (1,'a@b.co'),(", "parse error"),
    ("empty_tuple_second", "CREATE TABLE t (id int PRIMARY KEY, email varchar(50));\nINSERT INTO t VALUES (1,'a@b.co'),();", "tuple error"),
    ("garbage_after_values", "CREATE TABLE t (id int PRIMARY KEY, email varchar(50));\nINSERT INTO t VALUES (1,'a@b.co') GARBAGE TRAILING;", "unsafe suffix"),
    ("escaped_quote_then_eof", "CREATE TABLE t (id int PRIMARY KEY, email varchar(50));\nINSERT INTO t VALUES (1,'a\\'", "lex error"),
    ("mixed_dialects_copy_in_mysql", "CREATE TABLE `t` (`id` int PRIMARY KEY);\nCOPY public.t (id) FROM stdin;\n1\n\\.\n", "cross-dialect glue"),
    ("partially_valid_then_truncated", "CREATE TABLE a (id int PRIMARY KEY, email varchar(50));\nINSERT INTO a VALUES (1,'good@example.com');\nCREATE TABLE b (id int PRIMARY KEY, x varchar(10));\nINSERT INTO b VALUES (1,'trunc", "parse error"),
    ("quote_smuggle_identifier", "CREATE TABLE `t` (`id` int PRIMARY KEY, `em` varchar(50));\nINSERT INTO `t` (`id`, `em`) VALUES (1, 'x'); --\nINSERT INTO `t` VALUES (2, 'unterminated);", "lex error"),
]

# CLI / filesystem cases implemented as functions returning (rc, stderr) and checking side effects.
def cli_cases(tmp, binpath, passfile):
    results = []
    good = tmp / "good.sql"
    good.write_text("CREATE TABLE t (id int PRIMARY KEY, email varchar(50));\nINSERT INTO t VALUES (1,'a@b.co');\n")
    sentinel = "SENTINEL-MUST-SURVIVE"

    def run(name, args, stdin_data=None, env=None, expect_rc=None):
        e = os.environ.copy(); e.pop("DUMPVEIL_PASSPHRASE", None)
        if env: e.update(env)
        p = subprocess.run([str(binpath)] + [str(a) for a in args], input=stdin_data, capture_output=True, text=True, env=e)
        results.append({"name": name, "class": "CLI", "rc": p.returncode, "stderr": (p.stderr or p.stdout).strip().splitlines()[-1][:200] if (p.stderr or p.stdout).strip() else "", "expect_rc": expect_rc})
        return p

    base = lambda out, extra=[]: ["sanitize", "--in", good, "--out", out, "--iterations", "1000", "--passphrase-file", passfile] + extra
    out = tmp / "o1.sql"
    run("cli_missing_in", ["sanitize", "--out", out, "--iterations", "1000", "--passphrase-file", passfile], expect_rc=1)
    run("cli_missing_out", ["sanitize", "--in", good, "--iterations", "1000", "--passphrase-file", passfile], expect_rc=1)
    run("cli_unknown_subcommand", ["deidentify", "--in", good, "--out", out], expect_rc=1)
    run("cli_unknown_flag", base(out) + ["--turbo"], expect_rc=1)
    run("cli_iterations_too_low", ["sanitize", "--in", good, "--out", out, "--iterations", "999", "--passphrase-file", passfile], expect_rc=1)
    run("cli_iterations_too_high", ["sanitize", "--in", good, "--out", out, "--iterations", "4000001", "--passphrase-file", passfile], expect_rc=1)
    run("cli_iterations_nonnumeric", ["sanitize", "--in", good, "--out", out, "--iterations", "12x", "--passphrase-file", passfile], expect_rc=1)
    run("cli_in_missing_file", ["sanitize", "--in", tmp / "nope.sql", "--out", out, "--iterations", "1000", "--passphrase-file", passfile], expect_rc=1)
    run("cli_passphrase_file_missing", ["sanitize", "--in", good, "--out", out, "--iterations", "1000", "--passphrase-file", tmp / "nopass.txt"], expect_rc=1)
    empty_pass = tmp / "empty_pass.txt"; empty_pass.write_text("")
    run("cli_empty_passphrase_file", ["sanitize", "--in", good, "--out", out, "--iterations", "1000", "--passphrase-file", empty_pass], expect_rc=2)
    run("cli_empty_passphrase_stdin", ["sanitize", "--in", good, "--out", out, "--iterations", "1000"], stdin_data="", expect_rc=2)
    # same path in/out with --force: input must survive unchanged
    same = tmp / "same.sql"; same.write_text(good.read_text())
    p = run("cli_out_equals_in_with_force", ["sanitize", "--in", same, "--out", same, "--iterations", "1000", "--passphrase-file", passfile, "--force"], expect_rc=1)
    results[-1]["side_effect_ok"] = (same.read_text() == good.read_text())
    # existing out without --force: must not be overwritten
    exist = tmp / "exists.sql"; exist.write_text(sentinel)
    run("cli_existing_out_without_force", base(exist), expect_rc=1)
    results[-1]["side_effect_ok"] = (exist.read_text() == sentinel)
    # existing out with --force should succeed (positive control, not counted as rejection)
    p = run("cli_positive_control_force", base(exist, ["--force"]), expect_rc=0)
    results[-1]["positive_control"] = True
    results[-1]["side_effect_ok"] = (exist.read_text() != sentinel and exist.stat().st_size > 0)
    return results


def main():
    outdir = ROOT / "tests" / "logs"; outdir.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="dv_adv_"))
    try:
        passfile = tmp / "pass.txt"; passfile.write_text(PASS)
        cases = []
        for name, sql, kind in SQL_CASES:
            inp = tmp / f"{name}.sql"; inp.write_bytes(sql.encode("utf-8", "surrogateescape"))
            out = tmp / f"{name}.out.sql"; ev = tmp / f"{name}.ev.json"; html = tmp / f"{name}.cert.html"
            env = os.environ.copy(); env.pop("DUMPVEIL_PASSPHRASE", None)
            p = subprocess.run([str(BIN), "sanitize", "--in", str(inp), "--out", str(out), "--evidence", str(ev), "--html", str(html),
                                "--iterations", "1000", "--passphrase-file", str(passfile), "--force"], capture_output=True, text=True, env=env)
            err = ""
            for stream in (p.stderr, p.stdout):
                for line in (stream or "").splitlines():
                    if "REFUSED" in line or "error" in line.lower():
                        err = line.strip(); break
                if err: break
            if not err and (p.stderr or p.stdout).strip(): err = (p.stderr or p.stdout).strip().splitlines()[-1]
            # A refusal must never write the cleaned SQL. A refusal record may be written to
            # --evidence / --html for auditability, but it must say ok:false / NOT VERIFIED.
            ev_ok = True
            if ev.exists():
                try:
                    ev_ok = (json.loads(ev.read_text()).get("ok") is False)
                except Exception:
                    ev_ok = False
            html_ok = (not html.exists()) or ("NOT VERIFIED" in html.read_text(errors="replace"))
            refused = (p.returncode != 0 and not out.exists() and ev_ok and html_ok)
            cases.append({"name": name, "class": "SQL", "kind": kind, "rc": p.returncode, "refused": refused,
                          "no_output_file": not out.exists(),
                          "refusal_record_ok": bool(ev_ok and html_ok),
                          "evidence_written": ev.exists(), "html_written": html.exists(), "message": err[:220]})
        cases.extend(cli_cases(tmp, BIN, passfile))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    for c in cases:
        if c["class"] == "SQL":
            c["expected_rc_nonzero"] = True
            c["side_effect_ok"] = bool(c["no_output_file"] and c["refusal_record_ok"])
            c["pass"] = bool(c["refused"])
        elif c.get("positive_control"):
            c["pass"] = (c["rc"] == 0 and c.get("side_effect_ok", True))
        else:
            c["expected_rc_match"] = (c["rc"] == c["expect_rc"]) if c.get("expect_rc") is not None else True
            exp = c.get("expect_rc")
            # any non-zero rc is acceptable for safety, but we record exact expected where defined
            c["pass"] = bool(c["rc"] != 0 and c.get("side_effect_ok", True) and c["expected_rc_match"])
    rejects = [c for c in cases if not c.get("positive_control")]
    passed = sum(1 for c in cases if c["pass"])
    result = {
        "total_cases": len(cases), "expected_reject_cases": len(rejects),
        "sql_reject_cases": len([c for c in rejects if c["class"] == "SQL"]),
        "cli_reject_cases": len([c for c in rejects if c["class"] == "CLI"]),
        "passed": passed, "all_passed": passed == len(cases),
        "cases": cases,
    }
    (outdir / "adversarial.json").write_text(json.dumps(result, indent=2))
    for c in cases:
        print(f"{'PASS' if c['pass'] else 'FAIL'}  {c['class']:3s}  rc={c['rc']:<2}  {c['name']:36s}  {c.get('message') or c.get('stderr','')}  {'' if c.get('side_effect_ok', True) else ' [SIDE-EFFECT VIOLATION]'}")
    print(f"\n{passed}/{len(cases)} passed; reject cases={len(rejects)} (SQL={result['sql_reject_cases']}, CLI={result['cli_reject_cases']})")
    return 0 if result["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
