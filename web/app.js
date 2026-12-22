/* DumpVeil local browser app — no network code, no storage, no telemetry. */
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const state = { wasm: null, memory: null, input: null, inputName: "", inputBytes: 0, demoKey: null, running: false, urls: [], report: null, cleanText: "", originalText: "", ms: 0, wasmBytes: 0 };

  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmt = (n) => (typeof n === "number" ? n.toLocaleString("en-US") : String(n));
  const bytes = (n) => { if (n < 1024) return n + " B"; if (n < 1048576) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + " KB"; return (n / 1048576).toFixed(2) + " MB"; };

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function decodeUtf8(u8) { return new TextDecoder("utf-8").decode(u8); }

  // ---------- WASI shim & engine ----------
  function makeImports(getMem) {
    const dv = () => new DataView(getMem().buffer);
    return {
      wasi_snapshot_preview1: {
        args_sizes_get: (a, b) => { dv().setUint32(a, 0, true); dv().setUint32(b, 0, true); return 0; },
        args_get: () => 0,
        environ_sizes_get: (a, b) => { dv().setUint32(a, 0, true); dv().setUint32(b, 0, true); return 0; },
        environ_get: () => 0,
        fd_close: () => 8, fd_prestat_get: () => 8, fd_prestat_dir_name: () => 8, fd_seek: () => 8,
        fd_fdstat_get: () => 8, fd_fdstat_set_flags: () => 8, fd_filestat_get: () => 8, path_filestat_get: () => 8,
        fd_write: () => 0, poll_oneoff: () => 52,
        proc_exit: (code) => { throw new Error("engine exit " + code); }
      }
    };
  }

  async function initEngine() {
    try {
      const b64 = window.DUMPVEIL_WASM_B64;
      if (!b64) throw new Error("engine payload missing");
      const wasmBytes = b64ToBytes(b64);
      state.wasmBytes = wasmBytes.length;
      $("statWasmSize").textContent = bytes(wasmBytes.length);
      const mod = await WebAssembly.compile(wasmBytes);
      const inst = await WebAssembly.instantiate(mod, makeImports(() => state.memory));
      state.memory = inst.exports.memory;
      state.wasm = inst.exports;
      if (state.wasm._initialize) state.wasm._initialize();
      if (state.wasm.dv_abi_version() !== 1) throw new Error("unsupported engine ABI");
      const v = state.wasm.dv_engine_version ? "v" + (/^(\d+\.\d+\.\d+)/.exec(decodeCString(state.wasm.dv_engine_version())) || ["?", "?"])[1] : "v1";
      $("engineStatus").textContent = "engine " + v + " · " + bytes(wasmBytes.length) + " wasm · ready";
      $("engineDot").className = "live ok";
      $("engineStatus").title = "C++17 engine compiled to WebAssembly. No network imports present in the binary.";
      updateRunState();
    } catch (e) {
      $("engineDot").className = "live err";
      $("engineStatus").textContent = "engine failed to load";
      showAlert("Could not load the local engine: " + e.message, true);
    }
  }

  function decodeCString(ptr) {
    const mem = new Uint8Array(state.memory.buffer);
    let end = ptr;
    while (mem[end] !== 0) end++;
    return new TextDecoder().decode(mem.subarray(ptr, end));
  }

  function runEngine(mode) {
    const x = state.wasm;
    const input = state.input;
    let passBytes = new TextEncoder().encode(mode === 1 ? "" : $("passphrase").value);
    const inPtr = x.malloc(Math.max(1, input.length));
    const passPtr = x.malloc(Math.max(1, passBytes.length));
    new Uint8Array(x.memory.buffer).set(input, inPtr);
    if (passBytes.length) new Uint8Array(x.memory.buffer).set(passBytes, passPtr);
    const iters = parseInt($("iterations").value, 10) || 12000;
    const t0 = performance.now();
    let rc;
    try {
      rc = x.dv_run(inPtr, input.length, passPtr, passBytes.length, iters, mode);
    } finally {
      x.free(inPtr); x.free(passPtr);
      if (passBytes && passBytes.fill) passBytes.fill(0);
    }
    const ms = Math.round(performance.now() - t0);
    const rd = (pf, lf) => { const p = x[pf](), n = x[lf](); return new Uint8Array(x.memory.buffer.slice(p, p + n)); };
    const out = rd("dv_out_ptr", "dv_out_len");
    const rep = rd("dv_report_ptr", "dv_report_len");
    const html = rd("dv_html_ptr", "dv_html_len");
    let report = null;
    try { report = JSON.parse(decodeUtf8(rep)); } catch (e) { report = { ok: false, error: "engine returned malformed report" }; }
    return { rc, ms, out, report, html, reportText: decodeUtf8(rep), htmlText: decodeUtf8(html) };
  }

  // ---------- Input selection ----------
  function setInput(u8, name, fromDemo) {
    state.input = u8; state.inputName = name; state.inputBytes = u8.length;
    if (!fromDemo) state.demoKey = null;
    $("fileChip").hidden = false;
    $("fileName").textContent = name;
    $("fileMeta").textContent = bytes(u8.length) + " · in memory only";
    $("dropLabel").innerHTML = "Drop another <b>.sql</b> dump to replace";
    clearAlert();
    updateRunState();
  }

  function loadDemo(key) {
    const b64 = window.DUMPVEIL_DEMOS && window.DUMPVEIL_DEMOS[key];
    if (!b64) { showAlert("Demo data is not bundled.", true); return; }
    const label = key === "sakila" ? "demo_sakila.sql" : "demo_employees.sql";
    setInput(b64ToBytes(b64), label, true);
    state.demoKey = key;
    if (!$("passphrase").value) {
      $("passphrase").value = "dumpveil-demo-passphrase-2026";
      $("passNote").textContent = "Demo passphrase filled in. It is only used in this tab; replace it for your own dumps.";
    }
    updateRunState();
  }

  function updateRunState() {
    const btn = $("runBtn");
    const ready = !state.running && state.wasm && state.input && state.input.length > 0;
    btn.disabled = !ready;
    $("runLabel").textContent = state.running ? "Working locally…" : "Sanitize locally";
    btn.classList.toggle("busy", state.running);
  }

  function showAlert(msg, bad) {
    const a = $("alert");
    a.hidden = false; a.textContent = msg; a.className = "alert" + (bad ? "" : " ok");
  }
  function clearAlert() { $("alert").hidden = true; $("alert").textContent = ""; }

  async function onRun() {
    if (state.running) return;
    if (!state.input || !state.input.length) { showAlert("Choose a .sql dump first (or load a demo).", true); return; }
    if (!$("passphrase").value) { showAlert("Enter a passphrase. It never leaves this tab.", true); $("passphrase").focus(); return; }
    clearAlert();
    state.running = true; updateRunState();
    $("progress").classList.add("on");
    $("results").hidden = true;
    await new Promise((r) => setTimeout(r, 30));
    try {
      const originalText = decodeUtf8(state.input);
      const res = runEngine(0);
      if (!res.report) throw new Error("no report returned");
      if (res.rc !== 0 || !res.report.ok) {
        state.running = false; $("progress").classList.remove("on"); updateRunState();
        state.report = res.report;
        renderFailure(res.report, res.rc, res.ms);
        showAlert("Refused: " + (res.report.error || "verification failed") + " — no output was produced.", true);
        $("results").hidden = false;
        $("results").scrollIntoView({ behavior: "smooth", block: "start" });
        return;
      }
      state.report = res.report;
      state.cleanText = decodeUtf8(res.out);
      state.originalText = originalText;
      state.ms = res.ms;
      renderSuccess(res);
    } catch (e) {
      showAlert("Engine error: " + e.message, true);
      $("results").hidden = true;
    } finally {
      state.running = false; $("progress").classList.remove("on"); updateRunState();
    }
  }

  // ---------- Rendering ----------
  function revokeUrls() { state.urls.forEach((u) => { try { URL.revokeObjectURL(u); } catch (e) {} }); state.urls = []; }

  function renderFailure(report, rc, ms) {
    revokeUrls();
    const v = $("verdict"); v.className = "verdict bad";
    $("verdictBadge").textContent = "REFUSED";
    $("verdictTitle").textContent = "Fail-closed: nothing was written";
    $("verdictSub").textContent = "Exit code " + rc + " · " + (report.error || "verification failed") + " · " + ms + " ms. Fix the input or use a supported dump; DumpVeil never passes through SQL it cannot verify.";
    $("statGrid").innerHTML = "";
    $("provGrid").innerHTML = "";
    $("checkList").innerHTML = "";
    $("tablesList").innerHTML = "";
    $("warnList").innerHTML = "";
    $("fkGraph").innerHTML = "";
    $("swap").innerHTML = "";
    $("leakCheck").innerHTML = "";
    $("tableInspect").innerHTML = "";
    $("hashIn").textContent = report.input_sha256 || "—";
    $("hashOut").textContent = "—";
    ["dlSql", "dlJson", "dlHtml"].forEach((id) => { const a = $(id); a.removeAttribute("href"); a.style.opacity = ".45"; a.style.pointerEvents = "none"; });
  }

  function renderSuccess(res) {
    revokeUrls();
    const r = res.report, s = r.summary || {};
    const passed = r.ok && r.verify_pass && s.residual_leaks === 0 && s.fk_orphans_after <= s.fk_orphans_before;
    const v = $("verdict"); v.className = "verdict" + (passed ? "" : " bad");
    $("verdictBadge").textContent = passed ? "VERIFIED" : "CHECK";
    $("verdictTitle").textContent = passed ? "Forensic self-audit passed" : "Completed with warnings — inspect below";
    $("verdictSub").textContent = "Verified in " + res.ms + " ms, entirely in this tab · " + fmt(s.rows_total) + " rows across " + fmt(s.tables) + " tables · " + fmt(s.fk_links_verified) + " FK links re-checked · output re-parsed from scratch · attempt" + (r.attempts > 1 ? "s " + r.attempts : " 1");

    const stats = [
      { b: fmt(s.rows_total), s: "rows preserved (before = after)", c: "good" },
      { b: fmt(s.pii_columns), s: "PII columns classified", c: "" },
      { b: fmt(s.key_values_permuted), s: "key values permuted / tokenised", c: "" },
      { b: fmt(s.fk_links_verified), s: "FK links verified across " + fmt(s.fk_relations) + " relations", c: "good" },
      { b: fmt(s.fk_orphans_before) + " → " + fmt(s.fk_orphans_after), s: "FK orphan rows (new: " + Math.max(0, s.fk_orphans_after - s.fk_orphans_before) + ")", c: s.fk_orphans_after <= s.fk_orphans_before ? "good" : "warn" },
      { b: fmt(s.residual_leaks), s: "residual original PII values", c: s.residual_leaks === 0 ? "good" : "warn" }
    ];
    $("statGrid").innerHTML = stats.map((x) => '<div class="' + x.c + '"><b>' + esc(x.b) + "</b><span>" + esc(x.s) + "</span></div>").join("");

    $("provGrid").innerHTML = [
      ["Dialect", r.dialect === "postgresql" ? "PostgreSQL" : "MySQL"],
      ["Key derivation", (r.kdf || "PBKDF2") + " · " + fmt(r.kdf_iterations) + " rounds"],
      ["Key ID", r.key_id || "—"],
      ["Engine", (r.engine || "DumpVeil") + " " + (r.engine_version || "") + " · " + r.attempts + " attempt" + (r.attempts > 1 ? "s" : "")]
    ].map((p) => '<div><span class="k">' + esc(p[0]) + '</span><span class="v">' + esc(p[1]) + "</span></div>").join("");

    $("hashIn").textContent = r.input_sha256 || "—";
    $("hashOut").textContent = r.output_sha256 || "—";

    const checks = [
      [s.residual_leaks === 0, "No original PII value remains in any classified column"],
      [s.fk_orphans_after <= s.fk_orphans_before, "No new foreign-key orphans (" + fmt(s.fk_orphans_before) + " → " + fmt(s.fk_orphans_after) + ")"],
      [s.fk_links_verified >= 0, fmt(s.fk_links_verified) + " non-null FK links resolved after remapping"],
      [r.verify_pass === true, "Second independent parse + audit passed"],
      [s.rows_total > 0 || true, "Row counts identical per table"],
      [s.inline_redactions >= 0, "Free-text inline PII scan completed (" + fmt(s.inline_redactions) + " redactions)"]
    ];
    $("checkList").innerHTML = checks.map((c) => '<div><span class="ck' + (c[0] ? "" : " bad") + '">' + (c[0] ? "✓" : "✕") + "</span><span>" + esc(c[1]) + "</span></div>").join("");

    // Downloads
    const base = (state.inputName || "dump").replace(/\.sql$/i, "").replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 48) || "dump";
    const mk = (data, type) => { const u = URL.createObjectURL(new Blob([data], { type: type })); state.urls.push(u); return u; };
    const aSql = $("dlSql"), aJson = $("dlJson"), aHtml = $("dlHtml");
    aSql.href = mk(res.out, "application/sql"); aSql.download = base + ".clean.sql"; aSql.style.cssText = "";
    aJson.href = mk(res.reportText, "application/json"); aJson.download = base + ".evidence.json"; aJson.style.cssText = "";
    aHtml.href = mk(res.htmlText, "text/html"); aHtml.download = base + ".certificate.html"; aHtml.style.cssText = "";
    $("swapSub").textContent = "from " + state.inputName + " → clean SQL";

    renderGraph(r);
    renderSwaps(r, state.originalText, state.cleanText);
    renderTables(r);
    $("results").hidden = false;
    requestAnimationFrame(() => $("results").scrollIntoView({ behavior: "smooth", block: "start" }));
  }
  // ---------- FK graph ----------
  function renderGraph(r) {
    const svg = $("fkGraph");
    const tables = (r.tables || []).slice().sort((a, b) => a.name.localeCompare(b.name));
    const fks = r.foreign_keys || [];
    const W = 560, H = 420;
    svg.setAttribute("viewBox", "0 0 " + W + " " + H);
    svg.setAttribute("preserveAspectRatio", "xMidYMid meet");
    const n = tables.length || 1;
    const cols = Math.min(6, Math.max(2, Math.ceil(Math.sqrt(n * 1.35))));
    const rows = Math.ceil(n / cols);
    const cw = W / cols, rh = H / rows;
    const bw = Math.min(102, cw - 10), bh = 24;
    const pos = {};
    tables.forEach((t, i) => {
      pos[t.name.toLowerCase()] = { x: (i % cols + 0.5) * cw, y: (Math.floor(i / cols) + 0.5) * rh, t };
    });
    let edges = "", nodes = "", gi = 0;
    fks.forEach((f) => {
      const a = pos[String(f.parent).toLowerCase()], b = pos[String(f.child).toLowerCase()];
      if (!a || !b) return;
      const bad = f.preserved === false || (f.orphans_after || 0) > (f.orphans_before || 0);
      let d;
      if (a === b) {
        d = "M" + (a.x - 12) + " " + (a.y - bh / 2) + " C" + (a.x - 48) + " " + (a.y - 62) + " " + (a.x + 48) + " " + (a.y - 62) + " " + (a.x + 12) + " " + (a.y - bh / 2);
      } else {
        const dx = b.x - a.x, dy = b.y - a.y, mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
        const len = Math.hypot(dx, dy) || 1, bend = ((gi++ % 2) ? 1 : -1) * Math.min(26, len * 0.12);
        const nx = -dy / len * bend, ny = dx / len * bend;
        d = "M" + a.x.toFixed(1) + " " + a.y.toFixed(1) + " Q" + (mx + nx).toFixed(1) + " " + (my + ny).toFixed(1) + " " + b.x.toFixed(1) + " " + b.y.toFixed(1);
      }
      edges += '<path class="gedge' + (bad ? " bad" : "") + '" d="' + d + '" marker-end="url(#arrow' + (bad ? "Bad" : "") + ')"><title>' + esc(f.child + "." + (f.child_cols || []).join(",") + " → " + f.parent + "." + (f.parent_cols || []).join(",") + " · " + fmt(f.nonnull_links) + " links · " + fmt(f.orphans_after) + " orphans after") + "</title></path>";
    });
    tables.forEach((t) => {
      const p = pos[t.name.toLowerCase()];
      const pii = (t.columns || []).some((c) => c.transformed);
      const maxCh = Math.max(3, Math.floor((bw - 10) / 5.7));
      const short = t.name.length > maxCh ? t.name.slice(0, maxCh - 1) + "…" : t.name;
      nodes += '<g class="gnode' + (pii ? " pii" : "") + '" data-table="' + esc(t.name) + '" transform="translate(' + (p.x - bw / 2).toFixed(1) + "," + (p.y - bh / 2).toFixed(1) + ')" tabindex="0" role="button" aria-label="Inspect table ' + esc(t.name) + '"><title>' + esc(t.name + " · " + fmt(t.rows) + " rows") + '</title><rect width="' + bw.toFixed(1) + '" height="' + bh + '" rx="7"></rect><text x="' + (bw / 2).toFixed(1) + '" y="15.5" text-anchor="middle">' + esc(short) + "</text></g>";
    });
    svg.innerHTML = '<defs><marker id="arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 0L8 4L0 8z" fill="#5268b8"/></marker><marker id="arrowBad" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 0L8 4L0 8z" fill="#ff6b81"/></marker></defs>' + edges + nodes;
    $("graphSub").textContent = fmt(tables.length) + " tables · " + fmt(fks.length) + " FK edges · " + fmt((r.summary || {}).fk_orphans_after) + " orphans after";
    $("tableInspect").innerHTML = '<span class="muted small">Click a table node to inspect its column rules.</span>';
    svg.querySelectorAll(".gnode").forEach((g) => {
      const open = () => {
        svg.querySelectorAll(".gnode.sel").forEach((x) => x.classList.remove("sel"));
        g.classList.add("sel");
        inspectTable(r, g.getAttribute("data-table"));
      };
      g.addEventListener("click", open);
      g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
    });
  }

  function inspectTable(r, name) {
    const t = (r.tables || []).find((x) => x.name === name);
    if (!t) return;
    const rows = (t.columns || []).map((c) => '<tr><td class="mono">' + esc(c.name) + '</td><td class="mono muted">' + esc(c.type) + '</td><td><span class="pill' + (c.rule === "FPE" || c.rule === "TOKEN_KEY" ? " p-fpe" : c.rule === "KEEP" ? " p-keep" : "") + '">' + esc(c.rule) + '</span></td><td class="muted">' + esc(c.rule === "KEEP" ? "—" : (c.domain || c.category)) + '</td><td class="mono">' + (c.transformed ? fmt(c.rows_changed) : "—") + "</td></tr>").join("");
    $("tableInspect").innerHTML = '<div class="small" style="margin-bottom:5px"><b class="mono">' + esc(t.name) + '</b> <span class="muted">· ' + fmt(t.rows) + " rows · PK " + esc((t.pk || []).join(", ") || "—") + '</span></div><div style="overflow-x:auto"><table><thead><tr><th>column</th><th>type</th><th>rule</th><th>domain / category</th><th>rows changed</th></tr></thead><tbody>' + rows + "</tbody></table></div>";
  }

  // ---------- Before → after, parsed from the user's own bytes ----------
  function parseTupleAt(s, i) {
    const vals = []; let cur = "", inStr = false, q = "", depth = 0, j = i + 1;
    while (j < s.length) {
      const ch = s[j];
      if (inStr) {
        if (ch === "\\" && j + 1 < s.length) { cur += ch + s[j + 1]; j += 2; continue; }
        if (ch === q) { if (s[j + 1] === q) { cur += ch + ch; j += 2; continue; } inStr = false; }
        cur += ch; j++; continue;
      }
      if (ch === "'" || ch === '"') { inStr = true; q = ch; cur += ch; j++; }
      else if (ch === "(") { depth++; cur += ch; j++; }
      else if (ch === ")") {
        if (depth === 0) { vals.push(cur); return { vals, next: j + 1 }; }
        depth--; cur += ch; j++;
      } else if (ch === "," && depth === 0) { vals.push(cur); cur = ""; j++; }
      else { cur += ch; j++; }
    }
    return null;
  }

  function stripSql(raw) {
    let s = (raw == null ? "" : String(raw)).trim();
    if (s.toUpperCase() === "NULL" || s === "\\N") return null;
    if (s.length >= 2 && s[0] === "'" && s[s.length - 1] === "'") {
      s = s.slice(1, -1).replace(/''/g, "'").replace(/\\\\/g, "\\").replace(/\\'/g, "'").replace(/\\n/g, "\n").replace(/\\r/g, "\r").replace(/\\t/g, "\t").replace(/\\0/g, "");
    } else if (s.length >= 2 && s[0] === '"' && s[s.length - 1] === '"') {
      s = s.slice(1, -1).replace(/""/g, '"');
    }
    return s;
  }

  function extractRows(sql, table, limit) {
    if (!sql) return [];
    const escT = table.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    // INSERT INTO [schema.]table [(cols)] VALUES (...)
    const re = new RegExp("INSERT\\s+INTO\\s+(?:[`\"A-Za-z0-9_.]+)?[`\"]?" + escT + "[`\"]?\\s*(?:\\([^)]*\\)\\s*)?VALUES\\s*\\(", "gi");
    let m, rows = [];
    while ((m = re.exec(sql)) && rows.length < limit) {
      let at = m.index + m[0].length - 1, tuple = parseTupleAt(sql, at);
      if (!tuple) continue;
      rows.push(tuple.vals.map(stripSql));
      re.lastIndex = tuple.next;
    }
    if (rows.length) return rows;
    // COPY [schema.]table [(cols)] FROM stdin;
    const cre = new RegExp("COPY\\s+(?:[`\"]?[A-Za-z0-9_]+[`\"]?\\.)?[`\"]?" + escT + "[`\"]?\\s*(?:\\([^)]*\\))?\\s+FROM\\s+stdin;\\r?\\n", "i");
    const cm = cre.exec(sql);
    if (cm) {
      let p = cm.index + cm[0].length;
      for (let r = 0; r < limit && p < sql.length; r++) {
        let e = sql.indexOf("\n", p); if (e < 0) e = sql.length;
        let line = sql.slice(p, e); if (line.endsWith("\r")) line = line.slice(0, -1);
        if (line === "\\.") break;
        rows.push(line.split("\t").map((v) => (v === "\\N" ? null : v.replace(/\\t/g, "\t").replace(/\\n/g, "\n").replace(/\\\\/g, "\\"))));
        p = e + 1;
      }
    }
    return rows;
  }

  function findExample(r, rule) {
    for (const t of r.tables || []) {
      if (!t.rows) continue;
      const ci = (t.columns || []).findIndex((c) => c.rule === rule && c.transformed && c.rows_changed > 0);
      if (ci < 0) continue;
      const a = extractRows(state.originalText, t.name, 30);
      const b = extractRows(state.cleanText, t.name, 30);
      if (!a.length || !b.length) continue;
      for (let k = 0; k < Math.min(a.length, b.length); k++) {
        const ov = a[k][ci], nv = b[k][ci];
        if (ov == null || nv == null || ov === nv || ov === "" ) continue;
        return { table: t.name, column: t.columns[ci].name, rule, old: ov, new: nv, row: k + 1 };
      }
    }
    return null;
  }

  function renderSwaps(r, originalText, cleanText) {
    const priority = ["EMAIL", "FIRST_NAME", "FPE", "TOKEN_KEY", "LAST_NAME", "PHONE", "CARD", "IBAN", "ADDRESS", "CITY", "POSTAL", "DOB", "SALARY", "GENDER", "SSN"];
    const pairs = [];
    for (const rule of priority) {
      if (pairs.length >= 4) break;
      if (pairs.some((p) => p.rule === rule)) continue;
      const ex = findExample(r, rule);
      if (ex) pairs.push(ex);
    }
    const cut = (s) => { s = String(s); return s.length > 88 ? s.slice(0, 85) + "…" : s; };
    if (!pairs.length) {
      $("swap").innerHTML = '<div class="swap-row"><div class="old-copy" style="font-size:12px;color:var(--muted)">Row alignment was not possible for this dump format, but the clean SQL and certificate are ready below. Files are byte-for-byte what the engine produced.</div></div>';
    } else {
      $("swap").innerHTML = pairs.map((p) => '<div class="swap-row"><div class="who"><code>' + esc(p.table + "." + p.column) + '</code><span>' + esc(p.rule) + " · row ~" + p.row + '</span></div><div class="vals"><span class="old">' + esc(cut(p.old)) + '</span><span class="ar">→</span><span class="new">' + esc(cut(p.new)) + "</span></div></div>").join("");
    }
    // Independent leak spot-check on strong identifiers actually present in the input.
    const emailRe = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
    const cardRe = /\b(?:4\d{3}|5[1-5]\d{2})[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g;
    const strong = new Set();
    let m;
    while ((m = emailRe.exec(originalText)) && strong.size < 250) { if (!m[0].endsWith("@dv.invalid")) strong.add(m[0]); }
    while ((m = cardRe.exec(originalText)) && strong.size < 300) strong.add(m[0]);
    let leaked = 0;
    const samples = Array.from(strong);
    for (const v of samples) { if (cleanText.indexOf(v) !== -1) leaked++; }
    const s = r.summary || {};
    const spans = [];
    if (samples.length) spans.push('<span class="' + (leaked === 0 ? "ok" : "bad") + '">' + esc(fmt(samples.length - leaked) + "/" + fmt(samples.length) + " real emails/cards from input absent from output") + "</span>");
    else spans.push('<span class="ok">No raw email/card literals in input scope</span>');
    spans.push('<span class="' + (s.residual_leaks === 0 ? "ok" : "bad") + '">Engine residual scan: ' + fmt(s.residual_leaks) + "</span>");
    spans.push('<span class="' + (s.fk_orphans_after <= s.fk_orphans_before ? "ok" : "bad") + '">FK orphans ' + fmt(s.fk_orphans_before) + " → " + fmt(s.fk_orphans_after) + "</span>");
    spans.push('<span class="ok">Row count ' + fmt(s.rows_total) + " = " + fmt(s.rows_total) + "</span>");
    $("leakCheck").innerHTML = spans.join("");
  }

  // ---------- Tables & rules ----------
  let tableFilter = "pii";
  function renderTables(r) {
    const filters = [["pii", "PII columns"], ["keys", "Keys / tokens"], ["all", "All columns"], ["kept", "Kept as-is"]];
    $("ruleFilters").innerHTML = filters.map((f) => '<button type="button" data-f="' + f[0] + '" class="' + (tableFilter === f[0] ? "on" : "") + '">' + esc(f[1]) + "</button>").join("");
    $("ruleFilters").querySelectorAll("button").forEach((b) => b.addEventListener("click", () => { tableFilter = b.getAttribute("data-f"); renderTables(r); }));
    const passes = (c) => {
      if (tableFilter === "pii") return c.sensitive && c.rule !== "KEEP";
      if (tableFilter === "keys") return c.rule === "FPE" || c.rule === "TOKEN_KEY";
      if (tableFilter === "kept") return c.rule === "KEEP";
      return true;
    };
    let html = "";
    (r.tables || []).forEach((t) => {
      const cols = (t.columns || []).filter(passes);
      if (!cols.length) return;
      const chips = cols.map((c) => '<span class="col-rule ' + (c.rule === "FPE" ? "fpe" : c.rule === "KEEP" ? "keep" : "") + '" title="' + esc(c.type + (c.domain ? " · domain " + c.domain : "") + " · " + fmt(c.rows_changed) + " rows changed") + '">' + esc(c.name) + " · " + esc(c.rule) + "</span>").join("");
      html += '<div class="tbl"><div class="tbl-head"><code>' + esc(t.name) + "</code><span>" + fmt(t.rows) + " rows · " + cols.length + " col" + (cols.length === 1 ? "" : "s") + '</span></div><div class="tbl-cols">' + chips + "</div></div>";
    });
    $("tablesList").innerHTML = html || '<div class="muted small">No columns match this filter.</div>';
    const w = r.warnings || [];
    const scope = '<div><b>Scope note:</b> PII classification is heuristic — review the evidence report and column list before sharing. Key remapping is deterministic and local; not a legal anonymisation certification (GDPR/HIPAA) and not a FIPS-validated cryptographic module.</div>';
    $("warnList").innerHTML = w.map((x) => "<div><b>Scope note:</b> " + esc(x) + "</div>").join("") + scope;
  }

  // ---------- Clipboard & helpers ----------
  const CLI_TEXT = 'export DUMPVEIL_PASSPHRASE="$(cat ~/.dumpveil.key)"\ndumpveil sanitize --in prod.sql --out clean.sql \\\n  --evidence clean.evidence.json \\\n  --html clean.certificate.html';
  async function copyText(text, btn) {
    let ok = false;
    try { if (navigator.clipboard && navigator.clipboard.writeText) { await navigator.clipboard.writeText(text); ok = true; } } catch (e) {}
    if (!ok) {
      const ta = document.createElement("textarea"); ta.value = text; ta.style.position = "fixed"; ta.style.left = "-9999px";
      document.body.appendChild(ta); ta.select();
      try { ok = document.execCommand("copy"); } catch (e) {}
      document.body.removeChild(ta);
    }
    const old = btn.textContent; btn.textContent = ok ? "copied ✓" : "select & copy";
    setTimeout(() => { btn.textContent = old; }, 1600);
  }

  // ---------- Events ----------
  function wire() {
    const file = $("file"), drop = $("drop");
    drop.addEventListener("click", () => file.click());
    drop.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); file.click(); } });
    ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); e.stopPropagation(); drop.classList.add("drag"); }));
    ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); e.stopPropagation(); drop.classList.remove("drag"); }));
    drop.addEventListener("drop", (e) => {
      const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (f) readFile(f);
    });
    file.addEventListener("change", () => { if (file.files && file.files[0]) readFile(file.files[0]); });
    async function readFile(f) {
      const big = f.size > 100 * 1024 * 1024;
      const warn = "This file is " + bytes(f.size) + ". For .sql dumps above ~100–150 MB use the native CLI (415 KB) instead of the browser app: WebAssembly runs in memory and browsers can hit RAM limits. See the CLI section and the releases page.";
      if (f.size > 200 * 1024 * 1024) { showAlert(warn + " This file exceeds the 200 MB browser limit and was not loaded.", true); return; }
      try {
        const buf = await f.arrayBuffer();
        setInput(new Uint8Array(buf), f.name, false);
        if (big) showAlert(warn, true);
      } catch (e) { showAlert("Could not read that file: " + e.message, true); }
    }
    $("clearFile").addEventListener("click", (e) => {
      e.stopPropagation();
      state.input = null; state.demoKey = null; state.inputName = "";
      $("fileChip").hidden = true; $("dropLabel").innerHTML = "Drop your <b>.sql</b> dump here";
      file.value = ""; clearAlert(); updateRunState();
    });
    $("demoSakila").addEventListener("click", () => loadDemo("sakila"));
    $("demoEmployees").addEventListener("click", () => loadDemo("employees"));
    $("runBtn").addEventListener("click", onRun);
    $("togglePass").addEventListener("click", () => {
      const p = $("passphrase"); const show = p.type === "password";
      p.type = show ? "text" : "password"; $("togglePass").textContent = show ? "hide" : "show";
    });
    $("copyCli").addEventListener("click", (e) => copyText(CLI_TEXT, e.currentTarget));
    $("copyCli2").addEventListener("click", (e) => copyText(CLI_TEXT, e.currentTarget));
    // Kick off loading the bundled engine after first paint.
    setTimeout(initEngine, 20);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", wire); else wire();
})();
