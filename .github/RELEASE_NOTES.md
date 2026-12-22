# DumpVeil 1.0.0

Local SQL-dump de-identification for MySQL and PostgreSQL dumps: heuristic PII detection,
keyed format-preserving key remapping, foreign-key-preserving rewrites, independent
verification and a forensic certificate — entirely on your machine.

- **Live browser app (no install, 0 network requests):** https://pabloagudo01.github.io/dumpveil/
- **Single-file offline app:** download `dumpveil-1.0.0-standalone.html` below and open it in a browser
- **Source, issues and docs:** https://github.com/pabloagudo01/dumpveil

## Assets

| Asset | Platform / purpose |
| --- | --- |
| `dumpveil-windows-x64.exe` | Native CLI, Windows x64, built with MSVC |
| `dumpveil-linux-x64` | Native CLI, Linux x64, built with GCC |
| `dumpveil-macos-arm64` | Native CLI, macOS arm64 (Apple Silicon), built with Clang |
| `dumpveil-1.0.0.wasm` | WebAssembly reactor module (wasi-sdk 35), parity-tested against the native CLI |
| `dumpveil-1.0.0.wasi` | Optional WASI command build of the CLI |
| `dumpveil-1.0.0-standalone.html` | Single-file offline web app (CSS, JS, WASM and demos inlined) |
| `SHA256SUMS` | SHA-256 digests for all assets above |

Verify your download:

```sh
sha256sum -c SHA256SUMS
```

## Honest scope — read before sharing output

- **PII classification is heuristic** (column names, types and value patterns). Review the
  column list and the `evidence.json` report before sharing any de-identified dump.
- Key remapping is a **deterministic local format-preserving permutation**. It is **not** a
  legal anonymisation certification (GDPR, HIPAA or any other regulation) and **not** a
  FIPS-validated cryptographic module. Use a long random passphrase and keep it safe.
- **Large dumps (> ~100–150 MB):** use the native CLI (415 KB) instead of the browser app.
  The browser WebAssembly engine runs in memory and browsers can hit RAM limits on large
  dumps.

## Verification in this release workflow

Every tag release is built on GitHub Actions: Linux x64 with GCC, macOS arm64 with Clang,
Windows x64 with MSVC, plus WASM with wasi-sdk 35. The WASM build is checked byte-for-byte
against the native build (SQL output, evidence JSON and HTML certificate). The published
release assets are downloaded back from the Release and verified against `SHA256SUMS` before
the workflow succeeds. See the attached workflow run logs for build IDs.
