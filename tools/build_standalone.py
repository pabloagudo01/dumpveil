#!/usr/bin/env python3
"""Build web/standalone.html: a single-file offline copy of the DumpVeil browser app.

It inlines web/styles.css, web/wasm_b64.js, web/demo_b64.js and web/app.js into
web/index.html, and embeds favicon.svg as a data URI. The output works from file://
with no server and no sibling files, and still makes zero network requests.
"""
import argparse
import base64
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=str(WEB / "standalone.html"), help="output path (default: web/standalone.html)")
    args = ap.parse_args()
    html = (WEB / "index.html").read_text(encoding="utf-8")
    css = (WEB / "styles.css").read_text(encoding="utf-8")
    app = (WEB / "app.js").read_text(encoding="utf-8")
    wasm = (WEB / "wasm_b64.js").read_text(encoding="utf-8")
    demo = (WEB / "demo_b64.js").read_text(encoding="utf-8")
    favicon = base64.b64encode((WEB / "favicon.svg").read_bytes()).decode("ascii")

    for name, text in (("app.js", app), ("wasm_b64.js", wasm), ("demo_b64.js", demo)):
        if "</script" in text.lower():
            sys.exit(f"cannot inline {name}: it contains a closing script tag")
    if "</style" in css.lower():
        sys.exit("cannot inline styles.css: it contains a closing style tag")

    replacements = [
        ('<link rel="icon" href="favicon.svg" type="image/svg+xml">',
         f'<link rel="icon" href="data:image/svg+xml;base64,{favicon}" type="image/svg+xml">'),
        ('<link rel="stylesheet" href="styles.css">', "<style>\n" + css + "\n</style>"),
        ('<script src="wasm_b64.js"></script>', "<script>\n" + wasm + "\n</script>"),
        ('<script src="demo_b64.js"></script>', "<script>\n" + demo + "\n</script>"),
        ('<script src="app.js"></script>', "<script>\n" + app + "\n</script>"),
    ]
    for old, new in replacements:
        if old not in html:
            sys.exit(f"expected tag not found in web/index.html: {old}")
        html = html.replace(old, new, 1)

    out = Path(args.out)
    out.write_text(html, encoding="utf-8")
    try:
        shown = str(out.resolve().relative_to(ROOT))
    except ValueError:
        shown = str(out)
    print(f"wrote {shown} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
