#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace dv {

static const char* ENGINE_VERSION = "1.0.0";

struct ColumnReport {
    std::string name, type, category, rule, domain;
    bool sensitive = false;
    bool transformed = false;
    bool unique_member = false;
    uint64_t rows_changed = 0;
};
struct TableReport {
    std::string name;
    uint64_t rows = 0, rows_before = 0;
    int inserts = 0, copies = 0;
    std::vector<std::string> pk;
    std::vector<ColumnReport> columns;
};
struct FKReport {
    std::string child, parent;
    std::vector<std::string> child_cols, parent_cols;
    uint64_t nonnull_links = 0, orphans_before = 0, orphans_after = 0;
    bool preserved = false;
};
struct Report {
    bool ok = false;
    std::string error;
    std::string engine_version = ENGINE_VERSION;
    std::string dialect;
    std::string input_sha256, output_sha256, key_id;
    uint64_t input_bytes = 0, output_bytes = 0;
    int kdf_iterations = 0;
    std::vector<TableReport> tables;
    std::vector<FKReport> fks;
    uint64_t rows_total = 0, cells_transformed = 0, pii_columns = 0, transformed_columns = 0;
    uint64_t fk_relations = 0, fk_links_verified = 0, fk_orphans_before = 0, fk_orphans_after = 0;
    uint64_t residual_leaks = 0, inline_redactions = 0, comment_redactions = 0, metadata_warnings = 0;
    uint64_t unclassified_text_columns = 0, unclassified_string_columns = 0;
    uint64_t key_values_permuted = 0, unique_guards = 0, names_collision_avoided = 0, attempts = 1;
    bool verify_pass = false;
    std::vector<std::string> warnings;
    std::vector<std::string> domains;
};

// Runs the complete pipeline. key may be empty (fixed public demo key is never used by engine).
bool sanitize(const std::string& input, const std::string& passphrase, int kdf_iters,
              std::string& output, Report& report, std::string& html);

// Produces evidence JSON from a report.
std::string report_json(const Report& r);

// Produces a standalone, zero-network HTML certificate.
std::string report_html(const Report& r);

// Performs only schema + PII classification (used by tests / scan).
bool scan_only(const std::string& input, Report& report);

} // namespace dv
