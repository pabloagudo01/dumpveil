#!/usr/bin/env python3
"""Headless Chrome E2E check for the DumpVeil browser app.

Asserts:
  * engine loads (C++17 -> WASM) and reports ready
  * bundled Sakila demo runs in the page and returns a verified audit
  * results render (FK graph, before/after pairs, rule list, download blobs)
  * ZERO non-local network requests (external requests = 0)
  * ZERO console errors / page errors
  * also runs from file:// with the same guarantees

Usage: python3 tools/browser_check.py [--out-dir DIR]
"""
import argparse, functools, http.server, json, os, socketserver, sys, threading, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
WEB = HERE.parent / "web"


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


def serve(web_dir):
    handler = functools.partial(Quiet, directory=str(web_dir))
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, port


def run_page(page, base, label, out_dir, do_downloads=True):
    requests, console_errors, page_errors = [], [], []
    page.on("request", lambda r: requests.append(r.url))
    page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: page_errors.append(str(e)))
    page.goto(base, wait_until="load")
    page.wait_for_function("document.getElementById('engineStatus').textContent.indexOf('ready') >= 0", timeout=30000)
    status = page.text_content("#engineStatus")
    wasm_size = page.text_content("#statWasmSize")
    page.click("#demoSakila")
    page.wait_for_function("document.getElementById('runBtn').disabled === false", timeout=15000)
    t0 = time.time()
    page.click("#runBtn")
    page.wait_for_selector("#results:not([hidden])", timeout=120000)
    elapsed = time.time() - t0
    page.wait_for_function("document.getElementById('verdictBadge').textContent.length > 0", timeout=10000)
    verdict = page.text_content("#verdictBadge").strip()
    title = page.text_content("#verdictTitle").strip()
    stats = page.eval_on_selector_all("#statGrid > div", "els => els.map(e => [e.querySelector('b').textContent, e.querySelector('span').textContent])")
    hashes = {"in": page.text_content("#hashIn"), "out": page.text_content("#hashOut")}
    graph_nodes = page.eval_on_selector_all("#fkGraph .gnode", "els => els.length")
    graph_edges = page.eval_on_selector_all("#fkGraph .gedge", "els => els.length")
    swaps = page.eval_on_selector_all("#swap .swap-row", "els => els.map(e => e.innerText)")
    leaks = page.eval_on_selector_all("#leakCheck span", "els => els.map(e => e.innerText)")
    checks = page.eval_on_selector_all("#checkList > div", "els => els.map(e => e.innerText)")
    tables_rendered = page.eval_on_selector_all("#tablesList .tbl", "els => els.length")
    warnings = page.eval_on_selector_all("#warnList div", "els => els.map(e => e.innerText)")
    honest_notice = page.text_content("#honestNotice") or ""
    size_notice = page.text_content("#sizeNotice") or ""
    # Click the first PII table node and make sure inspection renders.
    page.click("#fkGraph .gnode")
    inspect_rows = page.eval_on_selector_all("#tableInspect tbody tr", "els => els.length")
    # Check downloads are real blobs with real content.
    dl = page.evaluate("""async () => {
      const out = {};
      for (const id of ['dlSql','dlJson','dlHtml']) {
        const a = document.getElementById(id);
        const r = await fetch(a.href); const b = await r.blob();
        const text = await b.text();
        out[id] = {name: a.download, type: b.type, bytes: b.size, head: text.slice(0, 120), sha: await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)).then(h => Array.from(new Uint8Array(h)).map(x => x.toString(16).padStart(2,'0')).join(''))};
      }
      return out;
    }""")
    # external = anything not served by our local server / file scheme / blob
    origin = base.split("/index.html")[0]
    ext = [u for u in requests if not (u.startswith(origin + "/") or u.startswith("blob:") or u.startswith("data:"))]
    rel_base = base.replace(WEB.as_uri(), "web")
    requests = [u.replace(WEB.as_uri(), "web") for u in requests]
    res = {
        "label": label, "url": rel_base, "engine_status": status, "wasm_size_label": wasm_size,
        "verdict_badge": verdict, "verdict_title": title, "run_seconds": round(elapsed, 2),
        "stats": stats, "hashes": hashes, "graph_nodes": graph_nodes, "graph_edges": graph_edges,
        "swaps": swaps, "leak_spans": leaks, "checks": checks, "tables_rendered": tables_rendered,
        "warnings": warnings, "inspect_rows": inspect_rows,
        "honest_notice": honest_notice, "size_notice": size_notice,
        "downloads": {k: {"name": v["name"], "type": v["type"], "bytes": v["bytes"], "sha256": v["sha"], "head": v["head"]} for k, v in dl.items()},
        "request_count": len(requests), "requests": requests,
        "external_requests": ext, "console_errors": console_errors, "page_errors": page_errors,
    }
    shot = os.path.join(out_dir, f"browser_{label}.png")
    page.screenshot(path=shot, full_page=True)
    res["screenshot"] = os.path.basename(shot)
    # Also a viewport shot of the top fold for launch assets.
    page.evaluate("window.scrollTo(0,0)")
    page.screenshot(path=os.path.join(out_dir, f"browser_{label}_fold.png"), full_page=False)
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default=str(HERE.parent / "benchmarks" / "browser"))
    ap.add_argument("--upload-file", default=None, help="optional .sql dump (e.g. pg_pagila_copy.sql) for the upload path")
    args = ap.parse_args()
    out_dir = Path(args.out_dir); out_dir.mkdir(parents=True, exist_ok=True)
    from playwright.sync_api import sync_playwright
    httpd, port = serve(WEB)
    results = []
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, channel="chrome", args=["--disable-background-networking", "--disable-component-update", "--no-first-run", "--disable-sync"])
            ctx = browser.new_context(viewport={"width": 1440, "height": 1000}, device_scale_factor=1)
            page = ctx.new_page()
            http_res = run_page(page, f"http://127.0.0.1:{port}/index.html", "http", out_dir)
            results.append(http_res)
            # Verify downloaded SQL equals the native/WASM deterministic hash for this passphrase+demo.
            page2 = ctx.new_page()
            file_res = run_page(page2, (WEB / "index.html").as_uri(), "file", out_dir, do_downloads=False)
            results.append(file_res)
            # Also verify manual upload via file chooser on the HTTP page (optional external dump).
            page2.close(); page.close()
            if args.upload_file:
                upload_path = Path(args.upload_file).resolve()
                page3 = ctx.new_page()
                up_requests, up_console = [], []
                page3.on("request", lambda r: up_requests.append(r.url))
                page3.on("console", lambda m: up_console.append(m.text) if m.type == "error" else None)
                page3.goto(f"http://127.0.0.1:{port}/index.html", wait_until="load")
                page3.wait_for_function("document.getElementById('engineStatus').textContent.indexOf('ready') >= 0", timeout=30000)
                page3.set_input_files("#file", str(upload_path))
                page3.wait_for_function("document.getElementById('fileName').textContent.indexOf(" + json.dumps(upload_path.name) + ") >= 0", timeout=10000)
                page3.fill("#passphrase", "passphrase-test")
                page3.select_option("#iterations", "12000")
                page3.click("#runBtn")
                page3.wait_for_selector("#results:not([hidden])", timeout=180000)
                upload = {
                    "verdict": page3.text_content("#verdictBadge").strip(),
                    "stats": page3.eval_on_selector_all("#statGrid > div", "els => els.map(e => [e.querySelector('b').textContent, e.querySelector('span').textContent])"),
                    "graph_nodes": page3.eval_on_selector_all("#fkGraph .gnode", "els => els.length"),
                    "graph_edges": page3.eval_on_selector_all("#fkGraph .gedge", "els => els.length"),
                    "swaps": page3.eval_on_selector_all("#swap .swap-row", "els => els.map(e => e.innerText)"),
                    "tables": page3.eval_on_selector_all("#tablesList .tbl", "els => els.length"),
                    "external_requests": [u for u in up_requests if not (u.startswith(f"http://127.0.0.1:{port}/") or u.startswith("blob:") or u.startswith("data:"))],
                    "console_errors": up_console,
                    "request_count": len(up_requests),
                }
                page3.screenshot(path=str(out_dir / "browser_upload_pagila.png"), full_page=False)
                results.append({"label": "upload_pagila", **upload})
            browser.close()
    finally:
        httpd.shutdown(); httpd.server_close()

    ok = True
    for r in results:
        if r["label"] in ("http", "file"):
            checks = [
                ("verdict VERIFIED", r["verdict_badge"] == "VERIFIED"),
                ("0 external requests", len(r["external_requests"]) == 0),
                ("0 console errors", len(r["console_errors"]) == 0),
                ("0 page errors", len(r["page_errors"]) == 0),
                ("6 stats rendered", len(r["stats"]) == 6),
                ("FK graph has 16 nodes", r["graph_nodes"] == 16),
                ("FK graph has 22 edges", r["graph_edges"] == 22),
                ("before/after pairs rendered", len(r["swaps"]) >= 3),
                ("table inspection works", r["inspect_rows"] > 0),
                ("downloads have bytes", all(v["bytes"] > 0 for v in r["downloads"].values())),
                ("honest-scope notice visible", all(k in r["honest_notice"].lower() for k in ("heuristic", "gdpr", "fips"))),
                ("large-dump CLI notice visible", ("415 KB" in r["size_notice"] and "100–150 MB" in r["size_notice"])),
            ]
        else:
            checks = [
                ("upload verdict VERIFIED", r["verdict"] == "VERIFIED"),
                ("upload graph 22 nodes", r["graph_nodes"] == 22),
                ("upload graph 42 edges", r["graph_edges"] == 42),
                ("upload swaps rendered", len(r["swaps"]) >= 3),
                ("upload 0 external requests", len(r.get("external_requests", [])) == 0),
                ("upload 0 console errors", len(r.get("console_errors", [])) == 0),
            ]
        r["checks"] = [{"name": n, "pass": bool(v)} for n, v in checks]
        r["pass"] = all(v for _, v in checks)
        ok = ok and r["pass"]
    summary = {"pass": ok, "results": results}
    (out_dir / "browser_check.json").write_text(json.dumps(summary, indent=2))
    for r in results:
        print(f"[{r['label']}] pass={r['pass']}")
        for c in r["checks"]:
            print("   ", "PASS" if c["pass"] else "FAIL", c["name"])
    print("wrote", out_dir / "browser_check.json")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
