// Node runner for the DumpVeil WASM reactor — used for native<->WASM parity tests and CI.
// Usage: node tools/wasm_run.mjs <in.sql> <passphrase> <iterations> <mode:0|1> <out.sql> <report.json> <cert.html>
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const wasmPath = path.join(here, "..", "wasm", "dumpveil.wasm");
const [inPath, pass, itersArg, modeArg, outPath, reportPath, htmlPath] = process.argv.slice(2);
if (!inPath) { console.error("usage: node tools/wasm_run.mjs <in> <pass> <iters> <mode> <out> <report> <html>"); process.exit(1); }

let lastStderr = "";
function makeWasiImports(getMem) {
  const dv = () => new DataView(getMem().buffer);
  return {
    wasi_snapshot_preview1: {
      args_sizes_get: (a, b) => { dv().setUint32(a, 0, true); dv().setUint32(b, 0, true); return 0; },
      args_get: () => 0,
      environ_sizes_get: (a, b) => { dv().setUint32(a, 0, true); dv().setUint32(b, 0, true); return 0; },
      environ_get: () => 0,
      fd_close: () => 0, fd_prestat_get: () => 8, fd_prestat_dir_name: () => 8, fd_seek: () => 8,
      fd_fdstat_get: () => 8, fd_fdstat_set_flags: () => 8, fd_filestat_get: () => 8, path_filestat_get: () => 8,
      fd_write: (fd, iovs, n, nwritten) => {
        const m = new Uint8Array(getMem().buffer), d = new DataView(getMem().buffer);
        let total = 0;
        for (let i = 0; i < n; i++) {
          const p = d.getUint32(iovs + i * 8, true), l = d.getUint32(iovs + i * 8 + 4, true);
          if (fd === 2 && total < 8192) lastStderr += new TextDecoder().decode(m.subarray(p, p + Math.min(l, 8192 - total)));
          total += l;
        }
        d.setUint32(nwritten, total, true); return 0;
      },
      poll_oneoff: () => 52,
      proc_exit: (code) => { throw new Error("WASI proc_exit(" + code + ")"); },
    },
  };
}

const bytes = fs.readFileSync(wasmPath);
const mod = await WebAssembly.compile(bytes);
let memory = null;
const inst = await WebAssembly.instantiate(mod, makeWasiImports(() => memory));
memory = inst.exports.memory;
const x = inst.exports;
if (x._initialize) x._initialize();
if (x.dv_abi_version() !== 1) { console.error("unexpected ABI"); process.exit(1); }

const input = fs.readFileSync(inPath);
const passBytes = new TextEncoder().encode(pass);
const inPtr = x.malloc(Math.max(1, input.length));
const passPtr = x.malloc(Math.max(1, passBytes.length));
new Uint8Array(x.memory.buffer).set(input, inPtr);
new Uint8Array(x.memory.buffer).set(passBytes, passPtr);
const t0 = performance.now();
const rc = x.dv_run(inPtr, input.length, passPtr, passBytes.length, parseInt(itersArg || "12000", 10), parseInt(modeArg || "0", 10));
const ms = Math.round(performance.now() - t0);
const rd = (ptrFn, lenFn) => { const p = x[ptrFn](), n = x[lenFn](); return Buffer.from(new Uint8Array(x.memory.buffer, p, n)); };
const out = rd("dv_out_ptr", "dv_out_len");
const rep = rd("dv_report_ptr", "dv_report_len");
const html = rd("dv_html_ptr", "dv_html_len");
if (outPath) fs.writeFileSync(outPath, out);
if (reportPath) fs.writeFileSync(reportPath, rep);
if (htmlPath) fs.writeFileSync(htmlPath, html);
x.free(inPtr); x.free(passPtr);
const report = JSON.parse(rep.toString("utf8") || "{}");
console.error(JSON.stringify({ rc, ms, out_bytes: out.length, report_bytes: rep.length, html_bytes: html.length, wasm_bytes: bytes.length, ok: report.ok, error: report.error || "", output_sha256: report.output_sha256 || "", summary: report.summary || {} }));
process.exit(rc);
