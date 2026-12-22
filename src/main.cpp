// DumpVeil CLI — 100% local SQL-dump de-identification.
// No network code is linked into this binary; everything happens in-process.
#include "engine.hpp"
#include "sha256.hpp"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#if defined(_WIN32)
#include <io.h>
#define DV_ISATTY _isatty
#define DV_FILENO _fileno
#else
#include <unistd.h>
#define DV_ISATTY isatty
#define DV_FILENO fileno
#endif

static bool read_file(const std::string& path, std::string& out, std::string& err) {
    if (path == "-") {
        std::ostringstream ss; ss << std::cin.rdbuf(); out = ss.str(); return true;
    }
    std::ifstream f(path, std::ios::binary);
    if (!f) { err = "cannot open input file: " + path + " (" + std::strerror(errno) + ")"; return false; }
    std::ostringstream ss; ss << f.rdbuf();
    if (f.bad()) { err = "I/O error while reading: " + path; return false; }
    out = ss.str(); return true;
}
static bool write_file(const std::string& path, const std::string& data, std::string& err) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) { err = "cannot open output file: " + path + " (" + std::strerror(errno) + ")"; return false; }
    f.write(data.data(), (std::streamsize)data.size());
    f.flush();
    if (!f) { err = "I/O error while writing: " + path; return false; }
    return true;
}
static bool file_exists(const std::string& path) {
    std::ifstream f(path, std::ios::binary); return (bool)f;
}
static std::string trim_line(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '\t')) s.pop_back();
    return s;
}
static void usage(std::ostream& o) {
    o << "DumpVeil " << dv::ENGINE_VERSION << " — local SQL dump de-identification (zero network, zero upload)\n\n"
      << "USAGE\n"
      << "  dumpveil sanitize --in <dump.sql|-> --out <clean.sql> [options]\n"
      << "  dumpveil scan     --in <dump.sql|-> [--json <file>] [--sarif <file>]\n"
      << "  dumpveil version\n\n"
      << "SANITIZE OPTIONS\n"
      << "  --in <file>            Source SQL dump (MySQL or PostgreSQL, INSERT or COPY format)\n"
      << "  --out <file>           Destination for the clean, restore-ready SQL\n"
      << "  --evidence <file>      Write the deterministic JSON forensic certificate\n"
      << "  --html <file>          Write the standalone HTML forensic certificate\n"
      << "  --iterations <n>       PBKDF2-HMAC-SHA256 iterations (default 210000)\n"
      << "  --key-env <VAR>        Read the passphrase from environment variable VAR (default DUMPVEIL_PASSPHRASE)\n"
      << "  --passphrase-file <f>  Read the passphrase from the first line of file f\n"
      << "  --force                Overwrite --out if it already exists\n\n"
      << "  If no passphrase source is given, the passphrase is read from stdin (one line).\n"
      << "  The passphrase never appears in process arguments or in the output.\n\n"
      << "EXIT CODES\n"
      << "  0  success (sanitize verified / scan parsed)\n"
      << "  1  usage or I/O error\n"
      << "  2  refused: unsupported or ambiguous SQL, residual leak, or policy failure\n\n"
      << "Typical workflow:\n"
      << "  mysqldump -u root -p shop > prod.sql\n"
      << "  DUMPVEIL_PASSPHRASE='long random phrase' dumpveil sanitize --in prod.sql --out clean.sql \\\n"
      << "      --evidence clean.evidence.json --html clean.certificate.html\n"
      << "  mysql -u root shop_dev < clean.sql   # restores unchanged, joins intact\n";
}

struct Args {
    std::string cmd, in, out, evidence, html, json, sarif, pass_file, key_env = "DUMPVEIL_PASSPHRASE";
    int iterations = 210000;
    bool force = false;
};

int main(int argc, char** argv) {
    std::ios::sync_with_stdio(false);
    if (argc < 2) { usage(std::cerr); return 1; }
    Args a; a.cmd = argv[1];
    if (a.cmd == "--help" || a.cmd == "-h" || a.cmd == "help") { usage(std::cout); return 0; }
    if (a.cmd == "version" || a.cmd == "--version") { std::cout << "DumpVeil " << dv::ENGINE_VERSION << "\n"; return 0; }
    if (a.cmd != "sanitize" && a.cmd != "scan") { std::cerr << "error: unknown command '" << a.cmd << "'\n\n"; usage(std::cerr); return 1; }
    for (int i = 2; i < argc; ++i) {
        std::string k = argv[i];
        auto need = [&](std::string& dst) -> bool {
            if (i + 1 >= argc) { std::cerr << "error: option " << k << " requires a value\n"; return false; }
            dst = argv[++i]; return true;
        };
        bool ok = true;
        if (k == "--in") ok = need(a.in);
        else if (k == "--out") ok = need(a.out);
        else if (k == "--evidence") ok = need(a.evidence);
        else if (k == "--html") ok = need(a.html);
        else if (k == "--json") ok = need(a.json);
        else if (k == "--sarif") ok = need(a.sarif);
        else if (k == "--passphrase-file") ok = need(a.pass_file);
        else if (k == "--key-env") ok = need(a.key_env);
        else if (k == "--iterations") { std::string v; ok = need(v); if (ok) { char* endp = nullptr; errno = 0; long it = std::strtol(v.c_str(), &endp, 10); a.iterations = (errno != 0 || !endp || *endp != '\0' || it < 1000 || it > 4000000) ? -1 : (int)it; if (a.iterations < 0) { std::cerr << "error: --iterations must be between 1000 and 4000000\n"; return 1; } } }
        else if (k == "--force") a.force = true;
        else if (k == "--help" || k == "-h") { usage(std::cout); return 0; }
        else { std::cerr << "error: unknown option '" << k << "'\n"; return 1; }
        if (!ok) return 1;
    }
    if (a.in.empty()) { std::cerr << "error: --in is required\n"; return 1; }

    std::string err, input;
    if (!read_file(a.in, input, err)) { std::cerr << "error: " << err << "\n"; return 1; }

    if (a.cmd == "scan") {
        dv::Report r;
        if (!dv::scan_only(input, r)) { std::cerr << "error: " << r.error << "\n"; if (!a.json.empty()) { std::string e2; write_file(a.json, dv::report_json(r), e2); } return 2; }
        std::string js = dv::report_json(r);
        if (!a.json.empty()) { if (!write_file(a.json, js, err)) { std::cerr << "error: " << err << "\n"; return 1; } }
        if (!a.sarif.empty()) {
            std::ostringstream s;
            s << "{\n  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n  \"version\": \"2.1.0\",\n  \"runs\": [{\n    \"tool\": {\"driver\": {\"name\": \"DumpVeil\", \"version\": \"" << dv::ENGINE_VERSION << "\", \"informationUri\": \"https://github.com/pabloagudo01/dumpveil\"}},\n    \"results\": [\n";
            bool first = true;
            for (auto& tb : r.tables) for (auto& c : tb.columns) {
                if (!c.sensitive) continue;
                if (!first) s << ",\n"; first = false;
                s << "      {\"ruleId\": \"" << c.category << "\", \"level\": \"warning\", \"message\": {\"text\": \"Column " << tb.name << "." << c.name << " classified as " << c.category << " (rule " << c.rule << ", type " << c.type << ")\"}, \"locations\": [{\"physicalLocation\": {\"artifactLocation\": {\"uri\": \"input.sql\"}, \"region\": {\"startLine\": 1}, \"logicalLocations\": [{\"fullyQualifiedName\": \"" << tb.name << "." << c.name << "\"}]}}]}";
            }
            s << "\n    ]\n  }]\n}\n";
            if (!write_file(a.sarif, s.str(), err)) { std::cerr << "error: " << err << "\n"; return 1; }
        }
        std::cout << js;
        std::cerr << "[dumpveil] scan ok: " << r.pii_columns << " PII columns across " << r.tables.size() << " tables (" << r.fk_relations << " foreign keys)\n";
        return 0;
    }

    // sanitize
    if (a.out.empty()) { std::cerr << "error: --out is required for sanitize\n"; return 1; }
    if (a.out == a.in) { std::cerr << "error: --out must differ from --in (DumpVeil never overwrites the source dump)\n"; return 1; }
    if (!a.force && file_exists(a.out)) { std::cerr << "error: --out already exists (use --force to overwrite): " << a.out << "\n"; return 1; }
    std::string pass;
    if (!a.pass_file.empty()) {
        std::string pf; if (!read_file(a.pass_file, pf, err)) { std::cerr << "error: " << err << "\n"; return 1; }
        size_t nl = pf.find_first_of("\r\n"); pass = nl == std::string::npos ? pf : pf.substr(0, nl);
    } else {
        const char* env = std::getenv(a.key_env.c_str());
        if (env && *env) pass = env;
        else if (!DV_ISATTY(DV_FILENO(stdin))) { if (!std::getline(std::cin, pass)) pass.clear(); pass = trim_line(pass); }
        else { std::cerr << "Passphrase (input hidden is not available in this build; keep it out of shell history): "; std::getline(std::cin, pass); pass = trim_line(pass); }
    }
    if (pass.empty()) { std::cerr << "error: passphrase must not be empty (use --passphrase-file or set " << a.key_env << ")\n"; return 2; }

    std::string out, html; dv::Report r;
    bool ok = dv::sanitize(input, pass, a.iterations, out, r, html);
    pass.assign(pass.size(), '\0'); pass.clear(); // wipe our copy of the passphrase
    if (ok) {
        // Defence in depth: verify the engine-reported digest against the actual bytes before touching disk.
        std::string actual = dv::sha256_hex(out);
        if (actual != r.output_sha256 || out.size() != r.output_bytes) { ok = false; r.ok = false; r.error = "internal digest mismatch before write"; }
    }
    if (ok) {
        if (!write_file(a.out, out, err)) { std::cerr << "error: " << err << "\n"; return 1; }
    }
    if (!a.evidence.empty()) { if (!write_file(a.evidence, dv::report_json(r), err)) { std::cerr << "error: " << err << "\n"; return 1; } }
    if (!a.html.empty()) { if (!write_file(a.html, html, err)) { std::cerr << "error: " << err << "\n"; return 1; } }
    if (!ok) {
        std::cerr << "[dumpveil] REFUSED: " << r.error << "\n";
        if (a.evidence.empty() && a.html.empty()) std::cout << dv::report_json(r);
        return 2;
    }
    std::cerr << "[dumpveil] OK  dialect=" << r.dialect << "  rows=" << r.rows_total << "  tables=" << r.tables.size()
              << "  cells_transformed=" << r.cells_transformed << "  pii_columns=" << r.pii_columns
              << "  keys_permuted=" << r.key_values_permuted << "  fks=" << r.fk_relations
              << "  fk_links=" << r.fk_links_verified << "  orphans=" << r.fk_orphans_before << "->" << r.fk_orphans_after
              << "  residual=" << r.residual_leaks << "  attempts=" << r.attempts << "\n";
    std::cerr << "[dumpveil] wrote " << a.out << " (" << r.output_bytes << " bytes)  input_sha256=" << r.input_sha256.substr(0, 16)
              << "...  output_sha256=" << r.output_sha256.substr(0, 16) << "...  key_id=" << r.key_id << "\n";
    if (a.evidence.empty() && a.html.empty()) std::cout << dv::report_json(r);
    return 0;
}
