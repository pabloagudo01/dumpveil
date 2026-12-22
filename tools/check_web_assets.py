#!/usr/bin/env python3
"""Pre-deploy / pre-release consistency checks for the DumpVeil static site.

Verifies:
  * required web/ files exist (including dumpveil.wasm and standalone.html)
  * web/dumpveil.wasm matches wasm_b64.js and (when present) wasm/dumpveil.wasm
  * web/standalone.html is byte-identical to a fresh rebuild from web/ sources
  * mandatory honest-scope and large-dump advisory notices are present in the web UI,
    the standalone single-file app and README.md
  * app.js contains no network APIs
  * no placeholder URLs, mailto links or absolute local paths remain in public files

Usage: python3 tools/check_web_assets.py [--wasm PATH]
"""
import argparse
import base64
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"

REQUIRED_WEB = [
    "index.html", "styles.css", "app.js", "wasm_b64.js", "demo_b64.js",
    "dumpveil.wasm", "standalone.html", "robots.txt", "sitemap.xml",
    "favicon.svg", "og.svg",
]

FORBIDDEN_TEXT = [
    "dumpveil." "dev",
    "github.com/" "dumpveil/dumpveil",
    "mail" "to:",
    "/" "Users/",
    "C:" "\\Users\\",
]

# Notices required in web/index.html, web/standalone.html and README.md.
NOTICE_CHECKS = {
    "web UI / standalone": [
        ("heuristic classification", "heuristic"),
        ("GDPR mention", "GDPR"),
        ("FIPS mention", "FIPS"),
        ("415 KB CLI", "415 KB"),
        ("100–150 MB advisory", "100–150 MB"),
    ],
    "README": [
        ("heuristic classification", "heuristic"),
        ("GDPR mention", "GDPR"),
        ("FIPS mention", "FIPS"),
        ("415 KB CLI", "415 KB"),
        ("100–150 MB advisory", "100–150 MB"),
    ],
}


def fail(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)
    raise SystemExit(1)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--wasm", default=None, help="extra built wasm (e.g. wasm/dumpveil.wasm) to compare")
    args = ap.parse_args()

    for name in REQUIRED_WEB:
        if not (WEB / name).is_file():
            fail(f"missing web/{name}")

    wasm = (WEB / "dumpveil.wasm").read_bytes()
    if wasm[:4] != b"\x00asm":
        fail("web/dumpveil.wasm is not a WebAssembly module")

    m = re.search(r'window\.DUMPVEIL_WASM_B64="([A-Za-z0-9+/=]+)"', (WEB / "wasm_b64.js").read_text(encoding="ascii"))
    if not m:
        fail("could not parse window.DUMPVEIL_WASM_B64 from web/wasm_b64.js")
    if base64.b64decode(m.group(1)) != wasm:
        fail("web/wasm_b64.js does not decode to web/dumpveil.wasm")

    for extra in filter(None, [args.wasm, str(ROOT / "wasm" / "dumpveil.wasm") if (ROOT / "wasm" / "dumpveil.wasm").is_file() else None]):
        if Path(extra).read_bytes() != wasm:
            fail(f"{extra} differs from web/dumpveil.wasm (rebuild web assets)")

    with tempfile.TemporaryDirectory(prefix="dv_standalone_") as td:
        tmp = Path(td) / "standalone.html"
        r = subprocess.run([sys.executable, str(ROOT / "tools" / "build_standalone.py"), "--out", str(tmp)],
                           capture_output=True, text=True)
        if r.returncode != 0:
            fail(f"build_standalone.py failed: {r.stderr.strip()}")
        if tmp.read_bytes() != (WEB / "standalone.html").read_bytes():
            fail("web/standalone.html is stale: rebuild with python3 tools/build_standalone.py")

    app = (WEB / "app.js").read_text(encoding="utf-8")
    for bad in ("fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon"):
        if bad in app:
            fail(f"web/app.js contains network API: {bad}")

    index = (WEB / "index.html").read_text(encoding="utf-8")
    standalone = (WEB / "standalone.html").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    for label, text in (("web/index.html", index), ("web/standalone.html", standalone)):
        for needle in ("standalone.html", "dumpveil.wasm", "https://pabloagudo01.github.io/dumpveil/"):
            if needle not in text:
                fail(f"{label} is missing expected reference: {needle}")
        for desc, needle in NOTICE_CHECKS["web UI / standalone"]:
            if needle not in text:
                fail(f"{label} is missing mandatory notice ({desc}): {needle}")
    for desc, needle in NOTICE_CHECKS["README"]:
        if needle not in readme:
            fail(f"README.md is missing mandatory notice ({desc}): {needle}")

    engine = (ROOT / "src" / "engine.cpp").read_text(encoding="utf-8")
    for needle in ("Honest scope.", "heuristic", "FIPS-validated"):
        if needle not in engine:
            fail(f"src/engine.cpp certificate footer is missing notice text: {needle}")

    public_files = [ROOT / "README.md", ROOT / "src" / "main.cpp", ROOT / "src" / "engine.cpp"]
    public_files += [p for p in WEB.iterdir() if p.is_file() and p.name != "standalone.html"]
    public_files += [ROOT / ".github" / "workflows" / "ci.yml", ROOT / ".github" / "workflows" / "pages.yml",
                     ROOT / ".github" / "workflows" / "release.yml", ROOT / ".github" / "RELEASE_NOTES.md"]
    public_files += [ROOT / ".github" / "ISSUE_TEMPLATE" / "pro_inquiry.md"]
    for f in public_files:
        if not f.is_file():
            continue
        txt = f.read_text(encoding="utf-8", errors="replace")
        for bad in FORBIDDEN_TEXT:
            if bad in txt:
                fail(f"forbidden placeholder/path {bad!r} found in {f.relative_to(ROOT)}")
    for bad in FORBIDDEN_TEXT:
        if bad in standalone:
            fail(f"forbidden placeholder/path {bad!r} found in web/standalone.html")

    print(f"web assets OK: wasm {len(wasm)} bytes, standalone {len(standalone)} bytes, "
          f"b64 decodes, notices present, no network APIs, no placeholders")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
