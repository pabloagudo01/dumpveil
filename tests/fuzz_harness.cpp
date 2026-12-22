// DumpVeil fuzz harness: mutation-based, in-process, deterministic.
// Every iteration must either be REFUSED cleanly (no output, error set) or produce a
// self-verified output (ok, verify_pass, 0 residual, no new orphans, re-parseable by scan_only).
// Build (sanitizers): tests/build_tests.sh
// Usage: ./bin/fuzz_harness <iterations> <seed1.sql> [seed2.sql ...]
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>
#include "../src/engine.hpp"
#include "../src/sha256.hpp"

struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed ? seed : 0x9e3779b97f4a7c15ULL) {}
    uint64_t next() { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; }
    size_t upto(size_t n) { return n ? (size_t)(next() % n) : 0; }
    bool chance(int pct) { return (int)(next() % 100) < pct; }
};

static std::string read_file(const char* p) {
    std::ifstream f(p, std::ios::binary);
    std::ostringstream ss; ss << f.rdbuf();
    return ss.str();
}

static const char* kMutTokens[] = {
    "'", "\"", "`", "\\", "\\'", "''", "NULL", "0", "-1", "999999999999999999999999",
    "(", ")", ",", ";", "--", "/*", "*/", "/*!40101 ", "#", "\r\n", "\n", "\t", "\x00",
    "CREATE TABLE ", "INSERT INTO ", "COPY ", "FROM stdin;", "\\.",
    "VALUES", "ON DUPLICATE KEY UPDATE", "INSERT INTO t SET a=1", "DROP TABLE ",
    "FOREIGN KEY", "REFERENCES ", "AUTO_INCREMENT", "ENUM('a','b')", "DECIMAL(65,30)",
    "varchar(1)", "tinyint", "bigint unsigned", "GENERATED ALWAYS AS ", "PARTITION BY",
    "é", "日本語", "😀", "\xff", "\x80", "€", "\x7f",
};

static std::string mutate(Rng& rng, const std::vector<std::string>& seeds) {
    std::string s = seeds[rng.upto(seeds.size())];
    if (s.empty()) s = "CREATE TABLE t (id int);\n";
    int ops = 1 + (int)rng.upto(rng.chance(12) ? 24 : 7);
    for (int k = 0; k < ops; ++k) {
        int op = (int)rng.upto(13);
        size_t n = s.size();
        size_t pos = rng.upto(n + 1);
        switch (op) {
            case 0: if (n) s[rng.upto(n)] ^= (char)(1u << rng.upto(8)); break;
            case 1: {  // insert token or random byte
                if (rng.chance(60)) { const char* t = kMutTokens[rng.upto(sizeof(kMutTokens) / sizeof(kMutTokens[0]))]; s.insert(std::min(pos, n), t); }
                else s.insert(std::min(pos, n), 1, (char)(rng.upto(256)));
                break; }
            case 2: if (n) { size_t len = 1 + rng.upto(std::min<size_t>(n, 64)); size_t at = rng.upto(n - len + 1); s.erase(at, len); } break;
            case 3: if (n) { size_t len = 1 + rng.upto(std::min<size_t>(n, 80)); size_t at = rng.upto(n - len + 1); s.insert(rng.upto(n + 1), s.substr(at, len)); } break;
            case 4: if (n) s.resize(rng.upto(n)); break;
            case 5: if (n) { size_t at = rng.upto(n); size_t len = 1 + rng.upto(std::min<size_t>(n - at, 40)); const char* t = kMutTokens[rng.upto(sizeof(kMutTokens) / sizeof(kMutTokens[0]))]; s.replace(at, len, t); } break;
            case 6: { const std::string& o = seeds[rng.upto(seeds.size())]; if (!o.empty()) { size_t a = rng.upto(o.size()), l = 1 + rng.upto(std::min<size_t>(o.size() - a, 160)); s.insert(std::min(pos, s.size()), o.substr(a, l)); } break; }
            case 7: { size_t cnt = 1 + rng.upto(6); std::string rep; for (size_t i = 0; i < cnt; i++) rep.push_back((char)rng.upto(256)); s.insert(std::min(pos, s.size()), rep); break; }
            case 8: if (n > 2) std::reverse(s.begin() + (long)rng.upto(n / 2), s.end() - (long)rng.upto(n / 2)); break;
            case 9: if (n) { char c = (char)(32 + rng.upto(95)); size_t len = 1 + rng.upto(300); s.insert(std::min(pos, s.size()), len, c); } break;
            case 10: if (n) std::swap(s[rng.upto(n)], s[rng.upto(n)]); break;
            case 11: if (n) { size_t at = rng.upto(n); s.insert(at, s); if (s.size() > 400000) s.resize(400000); } break;
            case 12: { size_t a = rng.upto(n + 1), b = rng.upto(n + 1); if (a > b) std::swap(a, b); s.insert(std::min(a, s.size()), s.substr(std::min(b, n), rng.upto(std::min<size_t>(n - std::min(b, n), 100)))); break; }
        }
        if (s.size() > 500000) s.resize(500000);
    }
    return s;
}

int main(int argc, char** argv) {
    if (argc < 3) { std::cerr << "usage: fuzz_harness <iterations> <seed...>\n"; return 2; }
    int iters = std::atoi(argv[1]);
    std::vector<std::string> seeds;
    for (int i = 2; i < argc; ++i) { std::string s = read_file(argv[i]); if (!s.empty()) seeds.push_back(s); }
    if (seeds.empty()) { std::cerr << "no seeds\n"; return 2; }
    Rng rng(0xD0D0FEEDULL);
    const std::string pass = "fuzz-passphrase-2026";
    uint64_t accepted = 0, refused = 0, invariant_fail = 0, deterministic_checks = 0, deterministic_fail = 0, reparsed = 0, reparse_fail = 0;
    uint64_t accepted_bytes = 0, accepted_rows = 0, accepted_cells = 0;
    double max_ms = 0, total_ms = 0;
    std::vector<std::string> examples;
    std::map<std::string, uint64_t> err_kinds;
    for (int i = 1; i <= iters; ++i) {
        std::string input = mutate(rng, seeds);
        std::string out, html; dv::Report rep;
        auto t0 = std::chrono::steady_clock::now();
        bool ok = dv::sanitize(input, pass, 1000, out, rep, html);
        auto t1 = std::chrono::steady_clock::now();
        double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        total_ms += ms; if (ms > max_ms) max_ms = ms;
        bool fail = false; std::string why;
        if (ok) {
            accepted++; accepted_bytes += out.size(); accepted_rows += rep.rows_total; accepted_cells += rep.cells_transformed;
            if (!rep.ok || !rep.verify_pass) { fail = true; why = "ok without verify_pass"; }
            else if (out.empty()) { fail = true; why = "ok with empty output"; }
            else if (rep.residual_leaks != 0) { fail = true; why = "residual leaks > 0"; }
            else if (rep.fk_orphans_after > rep.fk_orphans_before) { fail = true; why = "new orphans"; }
            else if (html.find("<!DOCTYPE html>") == std::string::npos) { fail = true; why = "missing html certificate"; }
            else if (rep.output_sha256 != dv::sha256_hex(out) || rep.input_sha256 != dv::sha256_hex(input)) { fail = true; why = "digest mismatch"; }
            else if (rep.output_bytes != out.size()) { fail = true; why = "output_bytes mismatch"; }
            if (!fail) {
                // Accepted output must itself be parseable by scan_only (restore-readiness smoke invariant).
                dv::Report sr;
                if (!dv::scan_only(out, sr) || sr.tables.empty()) { reparse_fail++; fail = true; why = "accepted output not reparseable"; }
                else reparsed++;
            }
            if (!fail && i % 7 == 0) {
                deterministic_checks++;
                std::string out2, html2; dv::Report rep2;
                bool ok2 = dv::sanitize(input, pass, 1000, out2, rep2, html2);
                if (!ok2 || out2 != out || rep2.output_sha256 != rep.output_sha256 || html2 != html) { deterministic_fail++; fail = true; why = "nondeterministic"; }
            }
        } else {
            refused++;
            if (!out.empty()) { fail = true; why = "refused but left output bytes"; }
            if (rep.ok || rep.verify_pass) { fail = true; why = "refused but report.ok/verify_pass true"; }
            if (rep.error.empty()) { fail = true; why = "refused without error message"; }
            std::string kind = rep.error.substr(0, std::min<size_t>(rep.error.size(), 60));
            err_kinds[kind]++;
        }
        if (fail) {
            invariant_fail++;
            if (examples.size() < 10) examples.push_back("iter " + std::to_string(i) + ": " + why + " (size=" + std::to_string(input.size()) + ")");
        }
        if (i % 1000 == 0) std::cerr << "[fuzz] " << i << "/" << iters << " accepted=" << accepted << " refused=" << refused << " invariant_fail=" << invariant_fail << "\n";
    }
    std::cout << "{\n";
    std::cout << "  \"iterations\": " << iters << ",\n  \"seed_count\": " << seeds.size() << ",\n  \"accepted\": " << accepted << ",\n  \"refused\": " << refused << ",\n  \"crashes\": 0,\n  \"invariant_failures\": " << invariant_fail << ",\n";
    std::cout << "  \"accepted_bytes_total\": " << accepted_bytes << ",\n  \"accepted_rows_total\": " << accepted_rows << ",\n  \"accepted_cells_total\": " << accepted_cells << ",\n";
    std::cout << "  \"reparse_checks\": " << reparsed << ",\n  \"reparse_failures\": " << reparse_fail << ",\n  \"determinism_checks\": " << deterministic_checks << ",\n  \"determinism_failures\": " << deterministic_fail << ",\n";
    std::cout << "  \"max_ms\": " << max_ms << ",\n  \"avg_ms\": " << (total_ms / (double)iters) << ",\n";
    std::cout << "  \"refusal_kinds\": {";
    bool first = true; size_t shown = 0;
    for (auto& kv : err_kinds) {
        if (shown++ >= 24) break;
        std::string e; for (char c : kv.first) { if (c == '"' || c == '\\') e.push_back('\\'); if ((unsigned char)c < 32) e += ' '; else e.push_back(c); }
        std::cout << (first ? "" : ",") << "\n    \"" << e << "\": " << kv.second; first = false;
    }
    std::cout << "\n  },\n  \"examples\": [";
    for (size_t i = 0; i < examples.size(); ++i) std::cout << (i ? ", " : "") << "\"" << examples[i] << "\"";
    std::cout << "]\n}\n";
    return invariant_fail == 0 ? 0 : 1;
}
