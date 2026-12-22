// DumpVeil — C ABI exported from WebAssembly (browser / Node).
// Runs the exact same engine as the CLI on in-memory buffers: no filesystem, no network, no threads.
#include <cstdint>
#include <cstring>
#include <string>
#include "engine.hpp"

static std::string g_out, g_report, g_html;
static int g_rc = 1;

extern "C" {

uint32_t dv_abi_version() { return 1; }

// mode: 0 = sanitize, 1 = scan-only. Returns: 0 ok, 2 refused (see report JSON error), 1 internal/empty.
int dv_run(const uint8_t* in, uint32_t in_len, const uint8_t* pass, uint32_t pass_len, int iterations, int mode) {
    g_out.clear(); g_report.clear(); g_html.clear(); g_rc = 1;
    if (!in || in_len == 0) {
        dv::Report r; r.error = "input is empty"; g_report = dv::report_json(r); g_rc = 2; return g_rc;
    }
    std::string input((const char*)in, (size_t)in_len);
    if (mode == 1) {
        dv::Report r;
        bool ok = dv::scan_only(input, r);
        g_report = dv::report_json(r);
        g_rc = ok ? 0 : 2;
        return g_rc;
    }
    if (!pass || pass_len == 0) {
        dv::Report r; r.error = "passphrase must not be empty"; g_report = dv::report_json(r); g_rc = 2; return g_rc;
    }
    std::string passphrase((const char*)pass, (size_t)pass_len);
    dv::Report r;
    bool ok = dv::sanitize(input, passphrase, iterations, g_out, r, g_html);
    passphrase.assign(passphrase.size(), '\0');
    g_report = dv::report_json(r);
    if (!ok) { g_out.clear(); g_rc = 2; return g_rc; }
    g_rc = 0; return g_rc;
}

const uint8_t* dv_out_ptr() { return (const uint8_t*)g_out.data(); }
uint32_t dv_out_len() { return (uint32_t)g_out.size(); }
const uint8_t* dv_report_ptr() { return (const uint8_t*)g_report.data(); }
uint32_t dv_report_len() { return (uint32_t)g_report.size(); }
const uint8_t* dv_html_ptr() { return (const uint8_t*)g_html.data(); }
uint32_t dv_html_len() { return (uint32_t)g_html.size(); }
int dv_rc() { return g_rc; }
const char* dv_engine_version() { return dv::ENGINE_VERSION; }

} // extern "C"
