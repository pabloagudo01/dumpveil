#include "engine.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

#include <cstdarg>
namespace dv {
namespace {
static bool dv_debug() { static int d = -1; if (d < 0) d = std::getenv("DUMPVEIL_DEBUG") ? 1 : 0; return d != 0; }
#define DVDBG(...) do { if (dv_debug()) { fprintf(stderr, "[dbg] " __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

// ---------------------------------------------------------------------------
// Small text utilities
// ---------------------------------------------------------------------------
static inline std::string lower(std::string s) { for (auto& c : s) c = (char)std::tolower((unsigned char)c); return s; }
static inline std::string upper(std::string s) { for (auto& c : s) c = (char)std::toupper((unsigned char)c); return s; }
static inline std::string trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && std::isspace((unsigned char)s[a])) ++a;
    while (b > a && std::isspace((unsigned char)s[b-1])) --b;
    return s.substr(a, b - a);
}
static inline bool ieq(const std::string& a, const std::string& b) { return lower(a) == lower(b); }
static inline bool starts_with(const std::string& s, size_t pos, const char* lit) {
    size_t n = strlen(lit); return pos + n <= s.size() && s.compare(pos, n, lit) == 0;
}
static inline bool istarts_with(const std::string& s, size_t pos, const char* lit) {
    size_t n = strlen(lit); if (pos + n > s.size()) return false;
    for (size_t i = 0; i < n; ++i) if (std::tolower((unsigned char)s[pos+i]) != std::tolower((unsigned char)lit[i])) return false;
    return true;
}
static inline bool is_word_char(unsigned char c) { return std::isalnum(c) || c == '_' || c == '$' || c >= 0x80; }
static inline std::string rtrim(const std::string& s) { size_t b = s.size(); while (b && std::isspace((unsigned char)s[b-1])) --b; return s.substr(0,b); }
static inline std::string join(const std::vector<std::string>& v, const std::string& sep) {
    std::string o; for (size_t i = 0; i < v.size(); ++i) { if (i) o += sep; o += v[i]; } return o;
}

// Fast keyed 64-bit hash used for leak fingerprints only (never emitted as a value).
static inline uint64_t mix64(uint64_t z) {
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
static inline uint64_t rotl64(uint64_t x, int r) { return (x << r) | (x >> (64 - r)); }
static uint64_t keyed64(const uint8_t k[32], const std::string& label, const std::string& value) {
    uint64_t a, b, c, d; memcpy(&a, k, 8); memcpy(&b, k+8, 8); memcpy(&c, k+16, 8); memcpy(&d, k+24, 8);
    uint64_t h = a ^ mix64(b ^ 0x9e3779b97f4a7c15ULL);
    for (unsigned char ch : label) { h ^= ch; h *= 0x100000001b3ULL; h = rotl64(h, 27) * 0x3c79ac492ba7b653ULL + c; }
    h ^= 0xff; h *= 0x100000001b3ULL;
    for (unsigned char ch : value) { h ^= ch; h *= 0x100000001b3ULL; h = rotl64(h, 31) ^ d; }
    return mix64(h ^ c ^ (d << 1));
}
static uint64_t hmac64(const uint8_t key[32], const std::string& msg) {
    uint8_t o[32]; hmac_sha256(key, 32, msg.data(), msg.size(), o); uint64_t x; memcpy(&x, o, 8); return x;
}

// ---------------------------------------------------------------------------
// Dialect + statement walker
// ---------------------------------------------------------------------------
enum class Dialect { MySQL, Postgres };

struct Stmt {
    size_t start = 0, text_end = 0, end = 0;
    bool copy = false;
    size_t copy_data_start = 0, copy_data_end = 0, copy_term_start = 0;
    std::string keyword;
};

static size_t skip_line_comment(const std::string& s, size_t i, size_t n) {
    while (i < n && s[i] != '\n') ++i; return i;
}
static size_t skip_block_comment(const std::string& s, size_t i, size_t n, bool* ok = nullptr) {
    int depth = 0;
    while (i < n) {
        if (i + 1 < n && s[i] == '/' && s[i+1] == '*') { ++depth; i += 2; continue; }
        if (i + 1 < n && s[i] == '*' && s[i+1] == '/') { --depth; i += 2; if (depth == 0) return i; continue; }
        ++i;
    }
    if (ok) *ok = false;
    return n;
}
static size_t skip_ws_comments(const std::string& s, size_t i, size_t n, Dialect d) {
    while (i < n) {
        unsigned char c = (unsigned char)s[i];
        if (std::isspace(c)) { ++i; continue; }
        if (c == '-' && i + 1 < n && s[i+1] == '-') { i = skip_line_comment(s, i+2, n); continue; }
        if (c == '#' && d == Dialect::MySQL) { i = skip_line_comment(s, i+1, n); continue; }
        if (c == '/' && i + 1 < n && s[i+1] == '*') { i = skip_block_comment(s, i, n); continue; }
        break;
    }
    return i;
}
static std::string read_keyword(const std::string& s, size_t& i, size_t n) {
    size_t st = i; while (i < n && (std::isalnum((unsigned char)s[i]) || s[i] == '_')) ++i;
    return upper(s.substr(st, i - st));
}
static std::string first_keyword(const std::string& s, size_t a, size_t b, Dialect d) {
    size_t i = skip_ws_comments(s, a, b, d);
    if (i >= b) return "";
    if (!(std::isalpha((unsigned char)s[i]) || s[i] == '_')) return "";
    return read_keyword(s, i, b);
}
static bool contains_ci(const std::string& s, size_t a, size_t b, const char* lit) {
    size_t n = strlen(lit); if (b < a || a + n > b) return false;
    for (size_t i = a; i + n <= b; ++i) if (istarts_with(s, i, lit)) return true;
    return false;
}
static size_t skip_single_quoted(const std::string& s, size_t i, size_t n, Dialect d, bool esc, bool* ok = nullptr) {
    // i points at opening quote
    (void)d;
    ++i;
    while (i < n) {
        char c = s[i];
        if (c == '\\' && esc) { i += 2; continue; }
        if (c == '\'') {
            if (i + 1 < n && s[i+1] == '\'') { i += 2; continue; }
            return i + 1;
        }
        ++i;
    }
    if (ok) *ok = false;
    return n;
}
static size_t skip_double_quoted(const std::string& s, size_t i, size_t n, bool* ok = nullptr) {
    ++i;
    while (i < n) {
        if (s[i] == '"') { if (i + 1 < n && s[i+1] == '"') { i += 2; continue; } return i + 1; }
        ++i;
    }
    if (ok) *ok = false;
    return n;
}
static size_t skip_backtick(const std::string& s, size_t i, size_t n, bool* ok = nullptr) {
    ++i;
    while (i < n) {
        if (s[i] == '`') { if (i + 1 < n && s[i+1] == '`') { i += 2; continue; } return i + 1; }
        ++i;
    }
    if (ok) *ok = false;
    return n;
}
static bool dollar_tag_at(const std::string& s, size_t i, size_t n, std::string& tag, size_t& after) {
    if (i >= n || s[i] != '$') return false;
    size_t j = i + 1;
    if (j < n && (std::isalpha((unsigned char)s[j]) || s[j] == '_' || (unsigned char)s[j] >= 0x80)) {
        ++j;
        while (j < n && (std::isalnum((unsigned char)s[j]) || s[j] == '_' || (unsigned char)s[j] >= 0x80)) ++j;
    }
    if (j < n && s[j] == '$') { tag = s.substr(i, j - i + 1); after = j + 1; return true; }
    return false;
}

// Iterate top-level statements. Callback returns false to stop.
template <class F>
static bool walk_statements(const std::string& s, Dialect d, F&& fn, std::string* err = nullptr) {
    size_t n = s.size(), pos = 0;
    while (pos < n) {
        // DELIMITER blocks (mysql client directives): copy raw until a DELIMITER line.
        size_t ws = pos; while (ws < n && (s[ws] == ' ' || s[ws] == '\t' || s[ws] == '\r' || s[ws] == '\n')) ++ws;
        if (ws < n && istarts_with(s, ws, "DELIMITER") && (ws + 9 >= n || std::isspace((unsigned char)s[ws+9]))) {
            size_t p = ws; while (p < n && s[p] != '\n') ++p;
            if (p < n) ++p;
            // Continue until a line whose trimmed content starts with DELIMITER
            while (p < n) {
                size_t q = p; while (q < n && (s[q] == ' ' || s[q] == '\t')) ++q;
                size_t line_end = q; while (line_end < n && s[line_end] != '\n') ++line_end;
                if (istarts_with(s, q, "DELIMITER")) { p = line_end < n ? line_end + 1 : n; break; }
                p = line_end < n ? line_end + 1 : n;
            }
            Stmt st; st.start = pos; st.text_end = p; st.end = p; st.keyword = "RAW";
            if (!fn(st)) return true; pos = p; continue;
        }
        size_t i = pos; bool closed = false;
        while (i < n) {
            char c = s[i];
            if (c == '\'') {
                bool esc = (d == Dialect::MySQL);
                if (d == Dialect::Postgres && i > 0 && (s[i-1] == 'E' || s[i-1] == 'e') && (i < 2 || !is_word_char((unsigned char)s[i-2]))) esc = true;
                bool qok = true; i = skip_single_quoted(s, i, n, d, esc, &qok);
                if (!qok) { if (err) *err = "unterminated string literal"; return false; }
                continue;
            }
            if (c == '"') {
                bool qok = true; i = skip_double_quoted(s, i, n, &qok);
                if (!qok) { if (err) *err = "unterminated quoted identifier"; return false; }
                continue;
            }
            if (c == '`' && d == Dialect::MySQL) {
                bool qok = true; i = skip_backtick(s, i, n, &qok);
                if (!qok) { if (err) *err = "unterminated backtick identifier"; return false; }
                continue;
            }
            if (c == '`' && d == Dialect::Postgres) {
                if (err) *err = "backtick-quoted identifier in a PostgreSQL-dialect dump (mixed-dialect glue refused)";
                return false;
            }
            if (c == '-' && i + 1 < n && s[i+1] == '-') { i = skip_line_comment(s, i+2, n); continue; }
            if (c == '#' && d == Dialect::MySQL) { i = skip_line_comment(s, i+1, n); continue; }
            if (c == '/' && i + 1 < n && s[i+1] == '*') {
                bool cok = true; i = skip_block_comment(s, i, n, &cok);
                if (!cok) { if (err) *err = "unterminated block comment"; return false; }
                continue;
            }
            if (c == '$' && d == Dialect::MySQL && i + 1 < n && s[i+1] == '$') {
                if (err) *err = "dollar-quoted string is only supported in PostgreSQL mode";
                return false;
            }
            if (c == '$' && d == Dialect::Postgres) {
                std::string tag; size_t after;
                if (dollar_tag_at(s, i, n, tag, after)) {
                    size_t e = s.find(tag, after);
                    if (e == std::string::npos) { if (err) *err = "unterminated dollar-quoted string"; return false; }
                    i = e + tag.size(); continue;
                }
            }
            if (c == ';') { closed = true; break; }
            ++i;
        }
        if (!closed) {
            // Fail closed: every SQL statement in a supported dump must end with ';'.
            // Trailing whitespace/comments (no keyword) after the last statement are allowed.
            size_t te = n;
            std::string kwd = first_keyword(s, pos, te, d);
            if (!kwd.empty()) {
                if (err) *err = "unterminated statement at end of input (missing ';')";
                return false;
            }
            break;
        }
        Stmt st; st.start = pos; st.text_end = i; st.end = i + 1; st.keyword = first_keyword(s, pos, i, d);
        if (st.keyword == "REPLACE") {
            if (err) *err = "REPLACE statements are not supported (fail-closed: only INSERT ... VALUES is rewritten)";
            return false;
        }
        if (st.keyword == "COPY") {
            if (d != Dialect::Postgres) { if (err) *err = "COPY statement found in a MySQL-dialect dump (refusing mixed-dialect glue)"; return false; }
            if (!contains_ci(s, pos, i, "FROM STDIN")) { if (err) *err = "unsupported COPY form: only COPY ... FROM stdin is accepted (FROM PROGRAM/FROM file refused)"; return false; }
            st.copy = true;
            size_t ds = i + 1;
            if (ds < n && s[ds] == '\r') ++ds;
            if (ds < n && s[ds] == '\n') ++ds;
            st.copy_data_start = ds;
            size_t p = ds; bool found_term = false;
            while (p < n) {
                size_t line_end = p; while (line_end < n && s[line_end] != '\n') ++line_end;
                size_t le = line_end; if (le > p && s[le-1] == '\r') --le;
                if (le - p == 2 && s[p] == '\\' && s[p+1] == '.') {
                    st.copy_term_start = p;
                    st.copy_data_end = p;
                    st.end = line_end < n ? line_end + 1 : n;
                    found_term = true;
                    break;
                }
                p = line_end < n ? line_end + 1 : n;
            }
            if (!found_term) { if (err) *err = "COPY block without \\. terminator"; return false; }
        }
        if (!fn(st)) return true;
        pos = st.end;
    }
    return true;
}

// ---------------------------------------------------------------------------
// DDL tokenizer and schema model
// ---------------------------------------------------------------------------
struct Tok {
    std::string s;
    bool quoted = false, str = false, sym = false;
};
static std::string kw(const Tok& t) { return (t.quoted || t.str || t.sym) ? std::string() : upper(t.s); }
static std::vector<Tok> lex_sql(const std::string& s, size_t a, size_t b, Dialect d) {
    std::vector<Tok> out; size_t i = a;
    while (i < b) {
        unsigned char c = (unsigned char)s[i];
        if (std::isspace(c)) { ++i; continue; }
        if (c == '-' && i + 1 < b && s[i+1] == '-') { i = skip_line_comment(s, i+2, b); continue; }
        if (c == '#' && d == Dialect::MySQL) { i = skip_line_comment(s, i+1, b); continue; }
        if (c == '/' && i + 1 < b && s[i+1] == '*') { i = skip_block_comment(s, i, b); continue; }
        if (c == '\'') {
            size_t j = skip_single_quoted(s, i, b, d, d == Dialect::MySQL);
            size_t inner_end = (j > i + 1) ? j - 1 : j; std::string v;
            for (size_t k = i + 1; k < inner_end; ++k) { if (s[k] == '\'' && k + 1 < inner_end && s[k+1] == '\'') { v += '\''; ++k; } else v += s[k]; }
            out.push_back({v, false, true, false}); i = j; continue;
        }
        if (c == '`' || c == '"') {
            char q = (char)c; size_t j = i + 1; std::string v;
            while (j < b) { if (s[j] == q) { if (j + 1 < b && s[j+1] == q) { v += q; j += 2; continue; } ++j; break; } v += s[j++]; }
            out.push_back({v, true, false, false}); i = j; continue;
        }
        if (std::isalpha(c) || c == '_' || c >= 0x80) {
            size_t j = i; while (j < b && is_word_char((unsigned char)s[j])) ++j;
            out.push_back({s.substr(i, j - i), false, false, false}); i = j; continue;
        }
        if (std::isdigit(c)) {
            size_t j = i; while (j < b && (std::isdigit((unsigned char)s[j]) || s[j] == '.')) ++j;
            out.push_back({s.substr(i, j - i), false, false, false}); i = j; continue;
        }
        out.push_back({std::string(1, (char)c), false, false, true}); ++i;
    }
    return out;
}

struct Column {
    std::string name, norm, raw_type;
    enum Kind { Int, Num, Str, Date, Other } kind = Other;
    int int_bits = 32; bool is_unsigned = false; bool auto_increment = false;
    int max_len = 0;
    bool nullable = true;
    bool is_pk = false, is_fk = false, is_unique = false, inline_text = false;
    std::string seq_name;
    // classification
    std::string category = "unclassified", rule = "KEEP", domain;
    bool sensitive = false, transformed = false;
    // runtime stats
    uint64_t rows_changed = 0;
    std::vector<std::string> samples;
};
struct FK { std::string child, parent; std::vector<std::string> child_cols, parent_cols; };
struct Table {
    std::string name;
    std::vector<Column> cols;
    std::vector<std::string> pk;
    std::vector<std::vector<std::string>> uniques;
    int inserts = 0, copies = 0;
    uint64_t rows = 0, rows_before = 0;
};
struct Schema {
    std::vector<Table> tables;
    std::unordered_map<std::string, int> idx;
    std::vector<FK> fks;
    std::unordered_map<std::string, std::pair<std::string,std::string>> seq_to_col; // seq -> table, col
    std::vector<std::pair<std::string,std::string>> partitions; // parent, child
    int find(const std::string& n) const { auto it = idx.find(lower(n)); return it == idx.end() ? -1 : it->second; }
    int find_col(int t, const std::string& c) const {
        for (size_t i = 0; i < tables[t].cols.size(); ++i) if (tables[t].cols[i].norm == lower(c)) return (int)i;
        return -1;
    }
    int ensure_table(const std::string& n) {
        int t = find(n); if (t >= 0) return t; Table tb; tb.name = n; tables.push_back(tb); idx[lower(n)] = (int)tables.size()-1; return (int)tables.size()-1;
    }
    Column& ensure_col(int t, const std::string& n) {
        int c = find_col(t, n); if (c >= 0) return tables[t].cols[c];
        Column col; col.name = n; col.norm = lower(n); tables[t].cols.push_back(col); return tables[t].cols.back();
    }
};

static std::string tok_ident(const Tok& t) { return lower(t.s); }
static int parse_qualified(const std::vector<Tok>& ts, size_t& i, size_t e, std::string& out) {
    if (i >= e || ts[i].sym || ts[i].str) return 0;
    std::string last = tok_ident(ts[i]); ++i;
    while (i + 1 < e && ts[i].sym && ts[i].s == "." && !ts[i+1].sym && !ts[i+1].str) { last = tok_ident(ts[i+1]); i += 2; }
    out = last; return 1;
}
static bool parse_ident_list(const std::vector<Tok>& ts, size_t& i, size_t e, std::vector<std::string>& out) {
    out.clear();
    if (i >= e || !(ts[i].sym && ts[i].s == "(")) return false;
    ++i;
    while (i < e) {
        if (ts[i].sym && ts[i].s == ")") { ++i; return !out.empty(); }
        if (ts[i].sym && ts[i].s == ",") { ++i; continue; }
        if (ts[i].sym || ts[i].str) return false;
        out.push_back(tok_ident(ts[i])); ++i;
        // optional prefix length / sort direction
        while (i < e && !(ts[i].sym && (ts[i].s == "," || ts[i].s == ")"))) ++i;
    }
    return false;
}
static void classify_type(Column& c, const std::vector<Tok>& type_tokens) {
    std::string ty; for (auto& t : type_tokens) { if (!ty.empty()) ty += " "; ty += t.str ? ("'" + t.s + "'") : t.s; }
    c.raw_type = trim(ty);
    std::string lo = lower(c.raw_type);
    c.is_unsigned = lo.find("unsigned") != std::string::npos;
    std::string base = lo; size_t sp = base.find_first_of(" ("); if (sp != std::string::npos) base = base.substr(0, sp);
    if (base == "tinyint") { c.kind = Column::Int; c.int_bits = 8; }
    else if (base == "smallint" || base == "smallserial") { c.kind = Column::Int; c.int_bits = 16; }
    else if (base == "mediumint") { c.kind = Column::Int; c.int_bits = 24; }
    else if (base == "int" || base == "integer" || base == "int4" || base == "serial" || base == "serial4") { c.kind = Column::Int; c.int_bits = 32; }
    else if (base == "bigint" || base == "int8" || base == "bigserial" || base == "serial8") { c.kind = Column::Int; c.int_bits = 64; }
    else if (base == "bool" || base == "boolean") c.kind = Column::Other;
    else if (base == "decimal" || base == "numeric" || base == "float" || base == "double" || base == "real" || base == "money") c.kind = Column::Num;
    else if (base == "date" || base == "datetime" || base == "timestamp" || base == "timestamptz" || base == "time") c.kind = Column::Date;
    else if (base == "char" || base == "varchar" || base == "text" || base == "tinytext" || base == "mediumtext" || base == "longtext" || base == "enum" || base == "set" || base == "uuid" || base == "json" || base == "jsonb" || base == "bpchar" || base == "character") c.kind = Column::Str;
    else c.kind = Column::Other;
    if (base == "serial" || base == "serial4" || base == "bigserial" || base == "serial8" || base == "smallserial" || base == "serial2") c.auto_increment = true;
    // length / precision
    size_t lp = lo.find('('), rp = lo.find(')', lp == std::string::npos ? 0 : lp);
    if (lp != std::string::npos && rp != std::string::npos && rp > lp + 1) {
        std::string inside = trim(lo.substr(lp + 1, rp - lp - 1));
        if (!inside.empty() && std::isdigit((unsigned char)inside[0])) c.max_len = atoi(inside.c_str());
    }
    if (c.kind == Column::Str && (base == "text" || base == "mediumtext" || base == "longtext" || base == "json" || base == "jsonb")) c.inline_text = true;
}

static bool is_col_constraint_kw(const std::string& k) {
    static const std::set<std::string> S = {"NOT","NULL","DEFAULT","PRIMARY","UNIQUE","REFERENCES","AUTO_INCREMENT","AUTOINCREMENT","GENERATED","COLLATE","CHECK","COMMENT","CONSTRAINT","ON","CHARACTER","CHARSET","ENABLE","DISABLE","STORAGE","IDENTITY"};
    return S.count(k) != 0;
}

static void add_fk(Schema& sc, const std::string& child, const std::vector<std::string>& cc, const std::string& parent, const std::vector<std::string>& pc) {
    FK f; f.child = lower(child); f.parent = lower(parent);
    for (auto& x : cc) f.child_cols.push_back(lower(x));
    for (auto& x : pc) f.parent_cols.push_back(lower(x));
    if (f.child_cols.empty() || f.parent_cols.empty()) return;
    for (auto& e : sc.fks) if (e.child == f.child && e.parent == f.parent && e.child_cols == f.child_cols && e.parent_cols == f.parent_cols) return;
    sc.fks.push_back(f);
}

static void parse_create_table(Schema& sc, const std::vector<Tok>& ts, size_t i, size_t e) {
    // CREATE [TEMPORARY|UNLOGGED] TABLE [IF NOT EXISTS] name (...)
    std::string k; if (i < e) k = kw(ts[i]);
    if (k != "CREATE") return;
    ++i;
    while (i < e) { std::string x = kw(ts[i]); if (x == "TEMPORARY" || x == "TEMP" || x == "UNLOGGED" || x == "GLOBAL" || x == "LOCAL") ++i; else break; }
    if (i >= e) return; if (kw(ts[i]) != "TABLE") return; ++i;
    if (i + 1 < e && kw(ts[i]) == "IF" && kw(ts[i+1]) == "NOT") { i += 2; if (i < e && kw(ts[i]) == "EXISTS") ++i; }
    std::string tname; if (!parse_qualified(ts, i, e, tname)) return;
    int ti = sc.ensure_table(tname);
    if (i < e && kw(ts[i]) == "PARTITION" && i + 1 < e && kw(ts[i+1]) == "OF") {
        // CREATE TABLE child PARTITION OF parent [(col WITH OPTIONS ...)] FOR VALUES ... / DEFAULT
        size_t p = i + 2; std::string parent;
        if (!parse_qualified(ts, p, e, parent)) return;
        sc.partitions.push_back({lower(parent), lower(tname)});
        size_t q = p;
        while (q < e && kw(ts[q]) != "FOR" && kw(ts[q]) != "DEFAULT" && !(ts[q].sym && ts[q].s == "(")) ++q;
        if (q >= e || !(ts[q].sym && ts[q].s == "(")) return; // no column list: columns are inherited from the parent
        i = q;
    }
    if (i >= e || !(ts[i].sym && ts[i].s == "(")) return;
    size_t close = i; int depth = 0;
    for (; close < e; ++close) { if (ts[close].sym && ts[close].s == "(") ++depth; else if (ts[close].sym && ts[close].s == ")") { --depth; if (depth == 0) break; } }
    if (close >= e) return;
    // split items by top-level commas
    std::vector<std::pair<size_t,size_t>> items; size_t st = i + 1; depth = 0;
    for (size_t p = i + 1; p <= close; ++p) {
        bool at_end = (p == close);
        if (!at_end) { if (ts[p].sym && ts[p].s == "(") ++depth; else if (ts[p].sym && ts[p].s == ")") --depth; }
        if (at_end || (depth == 0 && ts[p].sym && ts[p].s == ",")) { if (p > st) items.push_back({st, p}); st = p + 1; }
    }
    Table& tb = sc.tables[ti];
    for (auto& it : items) {
        size_t a = it.first, b = it.second; if (a >= b) continue;
        std::string first = kw(ts[a]);
        // table-level constraints
        size_t cpos = a;
        if (first == "CONSTRAINT") { ++cpos; if (cpos < b && !ts[cpos].sym && !ts[cpos].str) ++cpos; if (cpos >= b) continue; first = kw(ts[cpos]); }
        if (first == "PRIMARY" && cpos + 1 < b && kw(ts[cpos+1]) == "KEY") {
            size_t p = cpos + 2; std::vector<std::string> cols;
            if (parse_ident_list(ts, p, b, cols)) { tb.pk = cols; for (auto& cn : cols) { int ci = sc.find_col(ti, cn); if (ci >= 0) { tb.cols[ci].is_pk = true; tb.cols[ci].nullable = false; } } }
            continue;
        }
        if (first == "FOREIGN" && cpos + 1 < b && kw(ts[cpos+1]) == "KEY") {
            size_t p = cpos + 2; std::vector<std::string> cc, pc; std::string parent;
            if (!parse_ident_list(ts, p, b, cc)) continue;
            if (p < b && kw(ts[p]) == "REFERENCES") ++p;
            if (!parse_qualified(ts, p, b, parent)) continue;
            if (p < b && parse_ident_list(ts, p, b, pc)) { add_fk(sc, tname, cc, parent, pc); for (auto& cn : cc) { int ci = sc.find_col(ti, cn); if (ci >= 0) tb.cols[ci].is_fk = true; } }
            continue;
        }
        if (first == "UNIQUE") {
            size_t p = cpos + 1;
            if (p < b && (kw(ts[p]) == "KEY" || kw(ts[p]) == "INDEX")) ++p;
            if (p < b && !(ts[p].sym && ts[p].s == "(")) ++p; // index name
            std::vector<std::string> cols;
            if (p < b && parse_ident_list(ts, p, b, cols)) { tb.uniques.push_back(cols); for (auto& cn : cols) { int ci = sc.find_col(ti, cn); if (ci >= 0) tb.cols[ci].is_unique = true; } }
            continue;
        }
        if (first == "KEY" || first == "INDEX" || first == "CHECK" || first == "EXCLUDE") continue;
        // FULLTEXT / SPATIAL introduce an index only when followed by KEY or INDEX; otherwise they are ordinary column names (e.g. Pagila's film.fulltext).
        if ((first == "FULLTEXT" || first == "SPATIAL") && a + 1 < b && (kw(ts[a+1]) == "KEY" || kw(ts[a+1]) == "INDEX")) continue;
        if (ts[a].sym || ts[a].str) continue;
        // column definition
        std::string cname = tok_ident(ts[a]);
        Column col; col.name = ts[a].s; col.norm = cname;
        size_t p = a + 1, type_end = p; depth = 0;
        while (type_end < b) {
            if (ts[type_end].sym && ts[type_end].s == "(") ++depth;
            else if (ts[type_end].sym && ts[type_end].s == ")") --depth;
            if (depth == 0 && type_end > p && is_col_constraint_kw(kw(ts[type_end]))) break;
            // type is enum('M','F') / set: first token "enum" followed by paren is type
            if (depth == 0 && type_end > p && (kw(ts[type_end]) == "ENUM" || kw(ts[type_end]) == "SET")) break;
            ++type_end;
        }
        std::vector<Tok> tt(ts.begin() + p, ts.begin() + type_end);
        classify_type(col, tt);
        // constraints from type_end to b
        for (size_t q = type_end; q < b; ++q) {
            std::string k2 = kw(ts[q]);
            if (k2 == "PRIMARY") col.is_pk = true;
            if (k2 == "UNIQUE") col.is_unique = true;
            if (k2 == "AUTO_INCREMENT" || k2 == "AUTOINCREMENT") col.auto_increment = true;
            if (k2 == "NOT" && q + 1 < b && kw(ts[q+1]) == "NULL") col.nullable = false;
            if (k2 == "DEFAULT" && q + 1 < b && kw(ts[q+1]) == "NULL") col.nullable = true;
            if (k2 == "REFERENCES" && q + 1 < b) {
                size_t r = q + 1; std::string parent; std::vector<std::string> pc;
                if (parse_qualified(ts, r, b, parent) && r < b && parse_ident_list(ts, r, b, pc)) { add_fk(sc, tname, {cname}, parent, pc); col.is_fk = true; }
            }
            if (k2 == "NEXTVAL") {
                for (size_t r = q + 1; r < b; ++r) if (ts[r].str) {
                    std::string sq = lower(ts[r].s); size_t dot = sq.rfind('.'); if (dot != std::string::npos) sq = sq.substr(dot + 1);
                    col.seq_name = sq; break;
                }
            }
        }
        if (col.auto_increment && col.seq_name.empty() && col.kind == Column::Int) col.seq_name = cname + "_seq"; // overwritten below by table-prefixed name
        // replace existing or append
        int existing = sc.find_col(ti, cname);
        if (existing >= 0) tb.cols[existing] = col; else { tb.cols.push_back(col); existing = (int)tb.cols.size() - 1; }
        if (tb.cols[existing].is_pk) tb.pk.push_back(cname);
        if (tb.cols[existing].auto_increment && tb.cols[existing].kind == Column::Int) {
            std::string sq = tb.cols[existing].seq_name;
            if (sq.empty() || sq == cname + "_seq") { sq = lower(tname) + "_" + cname + "_seq"; tb.cols[existing].seq_name = sq; }
            sc.seq_to_col[sq] = {lower(tname), cname};
        } else if (!tb.cols[existing].seq_name.empty()) sc.seq_to_col[tb.cols[existing].seq_name] = {lower(tname), cname};
    }
}

static void parse_alter_table(Schema& sc, const std::vector<Tok>& ts, size_t i, size_t e) {
    // ALTER TABLE [ONLY] [IF EXISTS] name action...
    ++i; if (i >= e) return; if (kw(ts[i]) != "TABLE") return; ++i;
    if (i < e && kw(ts[i]) == "ONLY") ++i;
    if (i + 1 < e && kw(ts[i]) == "IF" && kw(ts[i+1]) == "EXISTS") i += 2;
    std::string tname; if (!parse_qualified(ts, i, e, tname)) return;
    std::string tn = lower(tname);
    // find ATTACH PARTITION anywhere
    for (size_t q = i; q < e; ++q) if (kw(ts[q]) == "ATTACH" && q + 2 < e && kw(ts[q+1]) == "PARTITION") {
        size_t r = q + 2; std::string child; if (parse_qualified(ts, r, e, child)) sc.partitions.push_back({tn, lower(child)});
    }
    // actions split by top-level commas
    std::vector<std::pair<size_t,size_t>> acts; size_t st = i; int depth = 0;
    for (size_t p = i; p <= e; ++p) {
        bool end = (p == e);
        if (!end) { if (ts[p].sym && ts[p].s == "(") ++depth; else if (ts[p].sym && ts[p].s == ")") --depth; }
        if (end || (depth == 0 && ts[p].sym && ts[p].s == ",")) { if (p > st) acts.push_back({st, p}); st = p + 1; }
    }
    for (auto& ac : acts) {
        size_t a = ac.first, b = ac.second, p = a;
        if (p >= b) continue;
        std::string k = kw(ts[p]);
        if (k == "ADD") {
            ++p; if (p >= b) continue;
            if (kw(ts[p]) == "CONSTRAINT") { ++p; if (p < b && !ts[p].sym && !ts[p].str) ++p; }
            if (p >= b) continue;
            std::string k2 = kw(ts[p]);
            if (k2 == "PRIMARY" && p + 1 < b && kw(ts[p+1]) == "KEY") {
                size_t r = p + 2; std::vector<std::string> cols;
                if (parse_ident_list(ts, r, b, cols)) { int ti = sc.find(tn); if (ti >= 0) { auto& tb = sc.tables[ti]; if (tb.pk.empty()) tb.pk = cols; for (auto& cn : cols) { int ci = sc.find_col(ti, cn); if (ci >= 0) { tb.cols[ci].is_pk = true; tb.cols[ci].nullable = false; } } } }
            } else if (k2 == "FOREIGN" && p + 1 < b && kw(ts[p+1]) == "KEY") {
                size_t r = p + 2; std::vector<std::string> cc, pc; std::string parent;
                if (parse_ident_list(ts, r, b, cc) && r < b && kw(ts[r]) == "REFERENCES") {
                    ++r; if (parse_qualified(ts, r, b, parent) && parse_ident_list(ts, r, b, pc)) { add_fk(sc, tn, cc, parent, pc); int ti = sc.find(tn); if (ti >= 0) for (auto& cn : cc) { int ci = sc.find_col(ti, cn); if (ci >= 0) sc.tables[ti].cols[ci].is_fk = true; } }
                }
            } else if (k2 == "UNIQUE") {
                size_t r = p + 1; if (r < b && (kw(ts[r]) == "KEY" || kw(ts[r]) == "INDEX")) ++r; if (r < b && !(ts[r].sym && ts[r].s == "(")) ++r;
                std::vector<std::string> cols; int ti = sc.find(tn);
                if (ti >= 0 && r < b && parse_ident_list(ts, r, b, cols)) { sc.tables[ti].uniques.push_back(cols); for (auto& cn : cols) { int ci = sc.find_col(ti, cn); if (ci >= 0) sc.tables[ti].cols[ci].is_unique = true; } }
            }
        } else if (k == "ALTER") {
            ++p; if (p < b && kw(ts[p]) == "COLUMN") ++p;
            if (p >= b) continue; std::string cname = tok_ident(ts[p]);
            for (size_t q = p; q < b; ++q) if (kw(ts[q]) == "NEXTVAL") {
                for (size_t r = q + 1; r < b; ++r) if (ts[r].str) { std::string sq = lower(ts[r].s); size_t dot = sq.rfind('.'); if (dot != std::string::npos) sq = sq.substr(dot + 1); sc.seq_to_col[sq] = {tn, cname}; if (sc.find(tn) >= 0) { int ci = sc.find_col(sc.find(tn), cname); if (ci >= 0) sc.tables[sc.find(tn)].cols[ci].seq_name = sq; } break; }
            }
        }
    }
}

static void parse_ddl(Schema& sc, const std::string& s, const Stmt& st, Dialect d) {
    if (st.keyword == "CREATE") {
        auto ts = lex_sql(s, st.start, st.text_end, d);
        if (!ts.empty() && kw(ts[0]) == "CREATE") {
            // skip to TABLE possibly after OR REPLACE / TEMP etc. Only plain CREATE TABLE matters for schema.
            size_t i = 1; while (i < ts.size()) { std::string k = kw(ts[i]); if (k == "TABLE") break; if (k == "OR" || k == "REPLACE" || k == "TEMPORARY" || k == "TEMP" || k == "UNLOGGED" || k == "GLOBAL" || k == "LOCAL") ++i; else { i = ts.size(); break; } }
            if (i < ts.size() && kw(ts[i]) == "TABLE") parse_create_table(sc, ts, 0, ts.size());
        }
    } else if (st.keyword == "ALTER") {
        auto ts = lex_sql(s, st.start, st.text_end, d);
        parse_alter_table(sc, ts, 0, ts.size());
    }
}

// ---------------------------------------------------------------------------
// Data row parsing (INSERT ... VALUES and COPY)
// ---------------------------------------------------------------------------
struct Cell {
    enum Kind { Null, Str, Num, Other } kind = Other;
    std::string raw;   // exact source token
    std::string val;   // unescaped string / numeric text
};

static bool parse_cell_span(const std::string& s, size_t& i, size_t end, Dialect d, Cell& out, std::string& err) {
    while (i < end && std::isspace((unsigned char)s[i])) ++i;
    size_t a = i; if (i >= end) { err = "empty value in tuple"; return false; }
    if (s[i] == '\'' ) {
        size_t j = skip_single_quoted(s, i, end, d, d == Dialect::MySQL);
        if (j > end || j == end && (j == 0 || s[j-1] != '\'')) { err = "unterminated string literal in row"; return false; }
        // verify closing quote present
        if (end == 0 || j > end || s[j-1] != '\'') { err = "unterminated string literal in row"; return false; }
        out.kind = Cell::Str; out.raw = trim(s.substr(a, j - a));
        std::string v;
        for (size_t k = i + 1; k + 1 < j; ++k) {
            if (s[k] == '\'' && k + 2 < j && s[k+1] == '\'') { v += '\''; ++k; continue; }
            if (s[k] == '\\' && d == Dialect::MySQL && k + 2 < j) {
                char n = s[k+1]; ++k;
                switch (n) { case '0': v += '\0'; break; case 'n': v += '\n'; break; case 'r': v += '\r'; break; case 't': v += '\t'; break; case 'b': v += '\b'; break; case 'Z': v += '\x1a'; break; default: v += n; }
                continue;
            }
            v += s[k];
        }
        out.val = v; i = j;
    } else if (s[i] == '-' && i + 1 < end && (std::isdigit((unsigned char)s[i+1]) || s[i+1] == '.')) {
        size_t j = i + 1;
        while (j < end && (std::isdigit((unsigned char)s[j]) || s[j] == '.' || s[j] == 'e' || s[j] == 'E' || s[j] == '+' || s[j] == '-')) ++j;
        out.kind = Cell::Num; out.raw = s.substr(a, j - a); out.val = out.raw; i = j;
    } else if (std::isdigit((unsigned char)s[i])) {
        size_t j = i;
        while (j < end && (std::isdigit((unsigned char)s[j]) || s[j] == '.' || s[j] == 'e' || s[j] == 'E' || s[j] == '+' || s[j] == '-')) ++j;
        // bare hex like 0xAB
        if (j == i + 1 && i + 1 < end && (s[i+1] == 'x' || s[i+1] == 'X')) { j = i + 2; while (j < end && std::isxdigit((unsigned char)s[j])) ++j; }
        out.kind = Cell::Num; out.raw = s.substr(a, j - a); out.val = out.raw; i = j;
    } else {
        // expression, NULL, hex comment, etc. Scan until top-level ',' or ')' preserving nested parens/comments/strings.
        size_t j = i; int depth = 0;
        while (j < end) {
            char c = s[j];
            if (c == '\'') { j = skip_single_quoted(s, j, end, d, d == Dialect::MySQL); continue; }
            if (c == '/' && j + 1 < end && s[j+1] == '*') { j = skip_block_comment(s, j, end); continue; }
            if (c == '(') { ++depth; ++j; continue; }
            if (c == ')') { if (depth == 0) break; --depth; ++j; continue; }
            if (c == ',' && depth == 0) break;
            ++j;
        }
        std::string tok = trim(s.substr(a, j - a));
        if (tok.empty()) { err = "empty token in tuple"; return false; }
        if (ieq(tok, "NULL")) { out.kind = Cell::Null; out.raw = tok; out.val = ""; }
        else if (istarts_with(tok, 0, "0x") || istarts_with(tok, 0, "X'") || istarts_with(tok, 0, "B'")) { out.kind = Cell::Other; out.raw = tok; out.val = tok; }
        else if (tok.find("/*!") != std::string::npos) { out.kind = Cell::Other; out.raw = tok; out.val = tok; }
        else { out.kind = Cell::Other; out.raw = tok; out.val = tok; }
        i = j;
    }
    while (i < end && std::isspace((unsigned char)s[i])) ++i;
    return true;
}

struct Row {
    int table = -1;
    std::vector<int> cols; // schema column indices for each cell
    std::vector<Cell> cells;
};

struct InsertView {
    int table = -1;
    std::string tname;
    size_t prefix_end = 0;       // raw prefix ends right before '(' of first tuple
    size_t tuple_start = 0, tuples_end = 0;
    size_t suffix_start = 0;     // raw suffix after last tuple ')' up to text_end
    std::vector<int> cols;
    std::vector<Cell> cells;     // flattened ncols per tuple
    std::vector<size_t> tuple_offsets; // start offsets of cells in cells
    uint64_t ntuples = 0;
};

// Parse an INSERT/REPLACE statement. Requires schema; returns false with error if unsupported/malformed.
static bool parse_insert(const Schema& sc, const std::string& s, size_t a, size_t b, Dialect d, InsertView& v, std::string& err, bool strict) {
    size_t i = skip_ws_comments(s, a, b, d);
    size_t kwstart = i; std::string k = read_keyword(s, i, b);
    if (k != "INSERT" && k != "REPLACE") { err = "not an INSERT"; return false; }
    if (k == "INSERT") {
        // optional modifiers
        for (;;) {
            size_t save = i; size_t j = skip_ws_comments(s, i, b, d); std::string w = read_keyword(s, j, b);
            if (w == "LOW_PRIORITY" || w == "DELAYED" || w == "HIGH_PRIORITY" || w == "IGNORE" || w == "OVERWRITE") { i = j; continue; }
            if (w == "OR") { j = skip_ws_comments(s, j, b, d); std::string w2 = read_keyword(s, j, b); if (w2 == "REPLACE" || w2 == "IGNORE" || w2 == "UPDATE") { i = j; continue; } }
            i = save; break;
        }
    }
    i = skip_ws_comments(s, i, b, d);
    std::string into = read_keyword(s, i, b);
    if (into == "INTO") i = skip_ws_comments(s, i, b, d);
    else if (k == "INSERT") { err = "unsupported INSERT form"; return false; }
    // table name (allow schema.name and quoted)
    std::string tname;
    for (;;) {
        i = skip_ws_comments(s, i, b, d);
        if (i >= b) { err = "INSERT without table"; return false; }
        if (s[i] == '`') { size_t j = skip_backtick(s, i, b); tname = s.substr(i + 1, j - i - 2); i = j; tname = lower(tname); }
        else if (s[i] == '"') { size_t j = skip_double_quoted(s, i, b); tname = s.substr(i + 1, j - i - 2); i = j; tname = lower(tname); }
        else { size_t j = i; while (j < b && (is_word_char((unsigned char)s[j]))) ++j; tname = lower(s.substr(i, j - i)); i = j; }
        size_t j = skip_ws_comments(s, i, b, d);
        if (j < b && s[j] == '.') { i = j + 1; continue; }
        break;
    }
    v.table = sc.find(tname); v.tname = tname;
    if (v.table < 0) { err = "DML references table without known schema: " + tname; return false; }
    const Table& tb = sc.tables[v.table];
    i = skip_ws_comments(s, i, b, d);
    // optional PARTITION (...)
    {
        size_t j = i; std::string w = read_keyword(s, j, b);
        if (w == "PARTITION") { j = skip_ws_comments(s, j, b, d); if (j < b && s[j] == '(') { int dep = 0; do { if (s[j] == '(') ++dep; else if (s[j] == ')') --dep; ++j; } while (j < b && dep); } i = skip_ws_comments(s, j, b, d); }
    }
    // optional column list
    std::vector<std::string> collist; bool has_collist = false;
    if (i < b && s[i] == '(') {
        has_collist = true; ++i;
        while (i < b) {
            i = skip_ws_comments(s, i, b, d); if (i >= b) break;
            if (s[i] == ')') { ++i; break; }
            if (s[i] == ',') { ++i; continue; }
            std::string cn;
            if (s[i] == '`') { size_t j = skip_backtick(s, i, b); cn = s.substr(i+1, j-i-2); i = j; }
            else if (s[i] == '"') { size_t j = skip_double_quoted(s, i, b); cn = s.substr(i+1, j-i-2); i = j; }
            else { size_t j = i; while (j < b && is_word_char((unsigned char)s[j])) ++j; cn = s.substr(i, j-i); i = j; }
            collist.push_back(lower(cn));
        }
        i = skip_ws_comments(s, i, b, d);
    }
    std::string vals = read_keyword(s, i, b);
    if (vals != "VALUES" && vals != "VALUE") { err = "unsupported INSERT form (only INSERT ... VALUES is safe): table " + tname; return false; }
    if (has_collist) {
        for (auto& cn : collist) { int ci = sc.find_col(v.table, cn); if (ci < 0) { err = "INSERT names unknown column " + cn + " in table " + tname; return false; } v.cols.push_back(ci); }
    } else {
        for (size_t ci = 0; ci < tb.cols.size(); ++ci) v.cols.push_back((int)ci);
    }
    i = skip_ws_comments(s, i, b, d);
    v.prefix_end = i;
    if (i >= b || s[i] != '(') { err = "INSERT VALUES without tuple: table " + tname; return false; }
    v.tuple_start = i;
    // Parse all tuples until optional suffix
    for (;;) {
        i = skip_ws_comments(s, i, b, d);
        if (i >= b || s[i] != '(') { err = "expected '(' in VALUES: table " + tname; return false; }
        ++i; size_t nc = 0;
        for (;;) {
            Cell c; if (!parse_cell_span(s, i, b, d, c, err)) { err += " (table " + tname + ")"; return false; }
            v.cells.push_back(c); ++nc;
            i = skip_ws_comments(s, i, b, d);
            if (i < b && s[i] == ',') { ++i; continue; }
            if (i < b && s[i] == ')') { ++i; break; }
            err = "malformed tuple in table " + tname; return false;
        }
        if (nc != v.cols.size()) { err = "column/value count mismatch in table " + tname + " (" + std::to_string(nc) + " values vs " + std::to_string(v.cols.size()) + " columns)"; return false; }
        v.tuple_offsets.push_back(v.cells.size() - nc); ++v.ntuples;
        v.tuples_end = i;
        i = skip_ws_comments(s, i, b, d);
        if (i < b && s[i] == ',') { ++i; continue; }
        break;
    }
    v.suffix_start = i;
    std::string tail = trim(s.substr(i, b - i));
    if (!tail.empty()) {
        // ON DUPLICATE KEY UPDATE / ON CONFLICT / RETURNING would bypass the rewrite -> fail closed
        if (strict) { err = "unsupported INSERT suffix after VALUES in table " + tname + ": " + tail.substr(0, 40); return false; }
    }
    return true;
}

static void copy_unescape(const std::string& s, std::string& out) {
    out.clear();
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '\\' || i + 1 >= s.size()) { out += s[i]; continue; }
        char c = s[++i];
        switch (c) {
            case 'b': out += '\b'; break; case 'f': out += '\f'; break; case 'n': out += '\n'; break;
            case 'r': out += '\r'; break; case 't': out += '\t'; break; case 'v': out += '\v'; break;
            case '\\': out += '\\'; break;
            case 'x': { if (i + 2 < s.size() && std::isxdigit((unsigned char)s[i+1]) && std::isxdigit((unsigned char)s[i+2])) { char h[3] = {s[i+1], s[i+2], 0}; out += (char)strtol(h, nullptr, 16); i += 2; } else out += 'x'; break; }
            default:
                if (c >= '0' && c <= '7') { char o[4] = {c, '0', '0', 0}; int k = 1; while (k < 3 && i + 1 < s.size() && s[i+1] >= '0' && s[i+1] <= '7') { o[k++] = s[++i]; } out += (char)strtol(o, nullptr, 8); }
                else out += c;
        }
    }
}
static void copy_escape(const std::string& v, std::string& out) {
    out.clear(); out.reserve(v.size() + 8);
    for (char c : v) {
        switch (c) { case '\\': out += "\\\\"; break; case '\t': out += "\\t"; break; case '\n': out += "\\n"; break; case '\r': out += "\\r"; break; case '\b': out += "\\b"; break; case '\f': out += "\\f"; break; case '\v': out += "\\v"; break; default: out += c; }
    }
}
static std::string sql_escape_string(const std::string& v, Dialect d) {
    std::string o; o.reserve(v.size() + 8); o += '\'';
    for (char c : v) {
        if (c == '\'') o += "''";
        else if (c == '\\' && d == Dialect::MySQL) o += "\\\\";
        else if (c == '\0') { if (d == Dialect::MySQL) o += "\\0"; }
        else o += c;
    }
    o += '\''; return o;
}

// Iterate every data row in the dump. Callback: bool(int table, const InsertView/Copy info...)
struct DataRow {
    int table = -1;
    std::vector<int> cols;
    std::vector<Cell> cells;
};
// Returns false on fatal parse error; cb returns false to abort.
template <class CB>
static bool iterate_rows(const std::string& s, const Schema& sc, Dialect d, CB&& cb, std::string& err, bool strict, bool copy_strict = true) {
    bool stopped = false;
    bool ok = walk_statements(s, d, [&](const Stmt& st) -> bool {
        if (st.copy) {
            // parse header: COPY [schema.]table (cols) FROM stdin
            auto ts = lex_sql(s, st.start, st.text_end, d);
            size_t i = 0; if (i < ts.size() && kw(ts[i]) == "COPY") ++i;
            std::string tname; if (!parse_qualified(ts, i, ts.size(), tname)) { err = "cannot parse COPY header"; return false; }
            std::vector<std::string> cols; if (i < ts.size() && ts[i].sym && ts[i].s == "(") parse_ident_list(ts, i, ts.size(), cols);
            int ti = sc.find(tname);
            if (ti < 0) {
                if (strict) { err = "COPY references table without known schema: " + tname; return false; }
                return true;
            }
            const Table& tb = sc.tables[ti];
            std::vector<int> cidx;
            if (cols.empty()) for (size_t c = 0; c < tb.cols.size(); ++c) cidx.push_back((int)c);
            else for (auto& cn : cols) { int ci = sc.find_col(ti, cn); if (ci < 0) { if (strict) { err = "COPY names unknown column " + cn; return false; } return true; } cidx.push_back(ci); }
            size_t p = st.copy_data_start, de = st.copy_data_end;
            while (p < de) {
                size_t le = p; while (le < de && s[le] != '\n') ++le;
                size_t l2 = le; if (l2 > p && s[l2-1] == '\r') --l2;
                DataRow r; r.table = ti; r.cols = cidx;
                size_t fs = p;
                for (size_t k = p; k <= l2; ++k) {
                    if (k == l2 || s[k] == '\t') {
                        std::string raw = s.substr(fs, k - fs); Cell c;
                        if (raw == "\\N") { c.kind = Cell::Null; c.raw = raw; c.val = ""; }
                        else { c.kind = Cell::Str; c.raw = raw; copy_unescape(raw, c.val); }
                        r.cells.push_back(c); fs = k + 1;
                    }
                }
                if (r.cells.size() != cidx.size()) {
                    if (strict) { err = "COPY row field count mismatch in table " + tname + " (" + std::to_string(r.cells.size()) + " vs " + std::to_string(cidx.size()) + ")"; return false; }
                } else if (!cb(r)) { stopped = true; return false; }
                p = le < de ? le + 1 : de;
            }
            return true;
        }
        if (st.keyword == "INSERT" || st.keyword == "REPLACE") {
            InsertView v;
            if (!parse_insert(sc, s, st.start, st.text_end, d, v, err, strict)) {
                if (!strict) { err.clear(); return true; }
                return false;
            }
            for (uint64_t t = 0; t < v.ntuples; ++t) {
                DataRow r; r.table = v.table; r.cols = v.cols;
                size_t off = v.tuple_offsets[t];
                r.cells.assign(v.cells.begin() + off, v.cells.begin() + off + v.cols.size());
                if (!cb(r)) { stopped = true; return false; }
            }
        }
        return true;
    }, &err);
    if (!ok) return false;
    (void)stopped;
    return true;
}

// ---------------------------------------------------------------------------
// DSU, classification, validators
// ---------------------------------------------------------------------------
struct Dsu {
    std::vector<int> p;
    explicit Dsu(int n = 0) : p(n) { for (int i = 0; i < n; ++i) p[i] = i; }
    int find(int x) { while (p[x] != x) { p[x] = p[p[x]]; x = p[x]; } return x; }
    void unite(int a, int b) { a = find(a); b = find(b); if (a != b) { if (a < b) p[b] = a; else p[a] = b; } }
};

static bool valid_email(const std::string& v) {
    if (v.size() < 6 || v.size() > 254) return false;
    size_t at = v.find('@'); if (at == std::string::npos || at == 0 || at + 3 >= v.size()) return false;
    if (v.find('@', at + 1) != std::string::npos) return false;
    if (std::isspace((unsigned char)v[0]) || std::isspace((unsigned char)v.back())) return false;
    for (size_t i = 0; i < at; ++i) if (std::isspace((unsigned char)v[i])) return false;
    std::string dom = v.substr(at + 1);
    if (dom.find('.') == std::string::npos || dom.front() == '.' || dom.back() == '.') return false;
    size_t lastdot = dom.rfind('.'); if (dom.size() - lastdot - 1 < 2) return false;
    for (char c : dom) if (!(std::isalnum((unsigned char)c) || c == '.' || c == '-')) return false;
    return true;
}
static bool luhn_ok(const std::string& digits) {
    if (digits.size() < 13 || digits.size() > 19) return false;
    int sum = 0; bool alt = false;
    for (int i = (int)digits.size() - 1; i >= 0; --i) {
        if (!std::isdigit((unsigned char)digits[i])) return false;
        int d = digits[i] - '0'; if (alt) { d *= 2; if (d > 9) d -= 9; }
        sum += d; alt = !alt;
    }
    return sum % 10 == 0;
}
static std::string digits_only(const std::string& v) { std::string o; for (char c : v) if (std::isdigit((unsigned char)c)) o += c; return o; }
static int mod97_raw(const std::string& s) {
    int rem = 0;
    for (char raw : s) {
        char c = (char)std::toupper((unsigned char)raw);
        if (c >= '0' && c <= '9') rem = (rem * 10 + (c - '0')) % 97;
        else if (c >= 'A' && c <= 'Z') rem = (rem * 100 + (c - 'A' + 10)) % 97;
        else return -1;
    }
    return rem;
}
static int iban_mod97(const std::string& iban) {
    if (iban.size() < 4) return -1;
    return mod97_raw(iban.substr(4) + iban.substr(0, 4));
}
static bool valid_iban(const std::string& raw) {
    std::string s; for (char c : raw) if (!std::isspace((unsigned char)c)) s += (char)std::toupper((unsigned char)c);
    if (s.size() < 15 || s.size() > 34) return false;
    if (!(s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z' && std::isdigit((unsigned char)s[2]) && std::isdigit((unsigned char)s[3]))) return false;
    return iban_mod97(s) == 1;
}
static bool is_uuid_str(const std::string& v) {
    if (v.size() != 36) return false;
    for (size_t i = 0; i < 36; ++i) { if (i == 8 || i == 13 || i == 18 || i == 23) { if (v[i] != '-') return false; } else if (!std::isxdigit((unsigned char)v[i])) return false; }
    return true;
}
static bool valid_ipv4(const std::string& v) {
    int parts = 0, cur = 0, digits = 0;
    for (size_t i = 0; i <= v.size(); ++i) {
        if (i == v.size() || v[i] == '.') { if (!digits || cur > 255) return false; ++parts; cur = 0; digits = 0; if (i == v.size()) break; }
        else if (std::isdigit((unsigned char)v[i])) { cur = cur * 10 + (v[i] - '0'); ++digits; if (digits > 3) return false; }
        else return false;
    }
    return parts == 4;
}
static bool looks_phone(const std::string& v) {
    int d = 0, sep = 0; bool plus = false; size_t a = 0, b = v.size();
    while (a < b && std::isspace((unsigned char)v[a])) ++a; while (b > a && std::isspace((unsigned char)v[b-1])) --b;
    if (a >= b) return false;
    for (size_t i = a; i < b; ++i) {
        char c = v[i];
        if (std::isdigit((unsigned char)c)) ++d;
        else if (c == '+' && i == a) plus = true;
        else if (c == ' ' || c == '-' || c == '(' || c == ')' || c == '.') ++sep;
        else return false;
    }
    if (d < 7 || d > 15) return false;
    return plus || (sep >= 1 && !std::isdigit((unsigned char)v[a]) == false && sep >= 2) || (v[a] == '(');
}
static bool looks_dob(const std::string& v) {
    if (v.size() < 8) return false; int dig = 0, dash = 0; for (char c : v) { if (std::isdigit((unsigned char)c)) ++dig; else if (c == '-' || c == '/' || c == '.') ++dash; else if (c != ' ' && c != ':' && c != 'T') return false; }
    return dig >= 8 && dash >= 2;
}
static bool str_contains(const std::string& h, const char* sub) { return h.find(sub) != std::string::npos; }
static std::string compact_name(const std::string& n) { std::string o; for (char c : n) if (std::isalnum((unsigned char)c)) o += (char)std::tolower((unsigned char)c); return o; }

static void classify_column(Table& tb, Column& c) {
    std::string n = lower(c.norm), comp = compact_name(c.norm);
    bool is_str = c.kind == Column::Str, is_int = c.kind == Column::Int, is_num = c.kind == Column::Num, is_date = c.kind == Column::Date;
    auto set = [&](const char* cat, const char* rule, bool sens = true) { c.category = cat; c.rule = rule; c.sensitive = sens; };
    if (is_int || is_num) {
        if (str_contains(comp, "salary") || str_contains(comp, "wage") || str_contains(comp, "income") || str_contains(comp, "compensation") || str_contains(comp, "salario") || str_contains(comp, "sueldo") || str_contains(comp, "bonus")) set("financial.salary", "SALARY");
        else if (comp == "ssn" || comp == "dni" || comp == "nie" || comp == "cpf" || comp == "nid" || comp == "nationalid" || comp == "socialsecurity" || comp == "taxid") set("identity.national_id", is_int ? "SSN_NUM" : "SSN");
        else if (comp == "cardnumber" || comp == "creditcard" || comp == "cardno" || comp == "pan") set("financial.card", "CARD_NUM");
        else if (comp == "phone" || comp == "mobile" || comp == "telefono" || comp == "tel" || comp == "cell") set("contact.phone", "PHONE_NUM");
        else set("unclassified", "KEEP", false);
        return;
    }
    if (is_date) {
        if (str_contains(comp, "birth") || comp == "dob" || str_contains(comp, "birthdate") || str_contains(comp, "nacimiento") || str_contains(comp, "birthday") || comp == "fechaNacimiento") set("identity.dob", "DOB");
        else set("unclassified", "KEEP", false);
        return;
    }
    if (!is_str) { set("unclassified", "KEEP", false); return; }
    // 1) Strong name signals
    if (str_contains(n, "email") || str_contains(n, "e_mail") || n == "mail" || str_contains(comp, "emailaddress")) set("contact.email", "EMAIL");
    else if (str_contains(n, "phone") || str_contains(n, "mobile") || str_contains(n, "telefono") || str_contains(comp, "phone") || n == "tel" || n == "cell" || comp == "telefono") set("contact.phone", "PHONE");
    else if (comp == "firstname" || comp == "givenname" || comp == "forename" || comp == "nombrepila" || comp == "nombre") set("person.first_name", "FIRST_NAME");
    else if (comp == "lastname" || comp == "surname" || comp == "familyname" || comp == "apellido" || comp == "apellidos" || comp == "secondname") set("person.last_name", "LAST_NAME");
    else if (comp == "fullname" || comp == "displayname" || comp == "personname" || comp == "customername" || comp == "contactname" || comp == "employeename" || comp == "clientname" || comp == "patientname" || comp == "membername") set("person.full_name", "FULL_NAME");
    else if (comp == "username" || comp == "userlogin" || comp == "login" || comp == "handle" || comp == "nickname" || comp == "nick") set("identity.username", "USERNAME");
    else if (str_contains(n, "address") || str_contains(n, "street") || str_contains(n, "addr") || str_contains(comp, "address") || n == "calle" || n == "direccion") set("contact.address", "ADDRESS");
    else if (comp == "city" || comp == "town" || comp == "ciudad" || comp == "municipio" || comp == "localidad") set("contact.city", "CITY");
    else if (str_contains(comp, "postal") || comp == "zip" || comp == "zipcode" || comp == "postcode" || comp == "cp" || comp == "codigopostal") set("contact.postal_code", "POSTAL");
    else if (comp == "iban" || comp == "bankiban" || comp == "bankaccount" || comp == "accountnumber" || comp == "numerocuenta") set("financial.iban", "IBAN");
    else if (comp == "cardnumber" || comp == "creditcard" || comp == "cardno" || comp == "pan" || comp == "card") set("financial.card", "CARD");
    else if (comp == "ssn" || comp == "socialsecurity" || comp == "socialsecuritynumber" || comp == "nationalid" || comp == "passport" || comp == "passportnumber" || comp == "dni" || comp == "nie" || comp == "taxid" || comp == "cpf" || comp == "curp" || comp == "rfc") set("identity.national_id", "SSN");
    else if (comp == "ip" || comp == "ipaddress" || comp == "ipaddr" || comp == "remoteaddr" || comp == "clientip" || comp == "ipv4" || comp == "ipv6") set("network.ip", "IP");
    else if (str_contains(comp, "password") || str_contains(comp, "passwd") || comp == "pwd" || str_contains(comp, "secret") || str_contains(comp, "apikey") || str_contains(comp, "accesstoken") || str_contains(comp, "refreshtoken") || str_contains(comp, "privatekey") || str_contains(comp, "authtoken") || comp == "token" || comp == "bearer" || comp == "sessionid") set("credential.secret", "SECRET");
    else if (comp == "uuid" || comp == "guid" || comp == "customeruuid" || comp == "useruuid") set("identity.uuid", "UUID");
    else if (comp == "gender" || comp == "sex" || comp == "sexo" || comp == "genero") set("demographic.gender", "GENDER");
    else if (n == "name" || n == "full_name" || n == "nombre_completo") {
        int total = 0, spaced = 0;
        for (auto& v : c.samples) { if (v.empty()) continue; ++total; if (v.find(' ') != std::string::npos) ++spaced; }
        std::string tn = lower(tb.name);
        bool person_table = tn.find("customer") != std::string::npos || tn.find("client") != std::string::npos || tn.find("contact") != std::string::npos || tn.find("employee") != std::string::npos || tn.find("user") != std::string::npos || tn.find("person") != std::string::npos || tn.find("staff") != std::string::npos || tn.find("member") != std::string::npos || tn.find("patient") != std::string::npos || tn.find("student") != std::string::npos || tn.find("supplier") != std::string::npos;
        bool non_person = tn.find("film") != std::string::npos || tn.find("product") != std::string::npos || tn.find("item") != std::string::npos || tn.find("category") != std::string::npos || tn.find("country") != std::string::npos || tn.find("city") != std::string::npos || tn.find("language") != std::string::npos || tn.find("company") != std::string::npos || tn.find("store") != std::string::npos;
        if (!non_person && total >= 2 && (person_table || spaced * 10 >= total * 6)) set("person.full_name", "FULL_NAME");
    }
    // 2) Value-pattern signals (only if still unclassified)
    if (c.category == "unclassified") {
        int total = 0, em = 0, ib = 0, cc = 0, ip = 0, ph = 0, uu = 0;
        for (auto& v : c.samples) {
            std::string t = trim(v); if (t.empty()) continue; ++total;
            if (valid_email(t)) ++em;
            if (valid_iban(t)) ++ib;
            if (luhn_ok(digits_only(t)) && digits_only(t).size() >= 13 && digits_only(t).size() <= 19) ++cc;
            if (valid_ipv4(t)) ++ip;
            if (looks_phone(t)) ++ph;
            if (is_uuid_str(t)) ++uu;
        }
        if (total > 0) {
            if (em * 10 >= total * 6 && em >= 1) set("contact.email", "EMAIL");
            else if (ib * 10 >= total * 7 && ib >= 1) set("financial.iban", "IBAN");
            else if (cc * 10 >= total * 7 && cc >= 1) set("financial.card", "CARD");
            else if (ip * 10 >= total * 7 && ip >= 1) set("network.ip", "IP");
            else if (uu * 10 >= total * 7 && uu >= 1) set("identity.uuid", "UUID");
            else if (ph * 10 >= total * 8 && ph >= 2) set("contact.phone", "PHONE");
        }
    }
    // 3) Free text automatic inline scrub
    if (c.category == "unclassified") {
        if (c.inline_text || comp == "notes" || comp == "note" || comp == "description" || comp == "comment" || comp == "comments" || comp == "message" || comp == "bio" || comp == "remarks" || comp == "observations") { c.category = "free_text.inline_scan"; c.rule = "INLINE"; c.sensitive = true; }
        else { c.category = "unclassified"; c.rule = "KEEP"; c.sensitive = false; }
    }
    if (c.kind == Column::Str && c.category == "unclassified") c.inline_text = c.inline_text; // untouched
}

static bool id_like_name(const std::string& norm) {
    if (norm == "id" || norm == "uuid" || norm == "guid" || norm == "code" || norm == "key" || norm == "no" || norm == "number") return true;
    static const char* suf[] = {"_id","_uuid","_guid","_code","_key","_no","_num","_number","id_uuid"};
    for (auto s : suf) { size_t n = strlen(s); if (norm.size() >= n && norm.compare(norm.size() - n, n, s) == 0) return true; }
    return false;
}

// Small synthetic dictionaries (deliberately uncommon so collisions with real names are rare).
static const char* FIRST_NAMES[] = {"Zoraya","Kael","Nivara","Ovidio","Elowen","Tarek","Marisol","Amory","Sunniva","Dorian","Yara","Lucian","Iskra","Mateo","Alba","Kenji","Freya","Soren","Nadia","Cyrus","Lior","Anouk","Rafael","Mireia","Tobias","Selene","Idris","Paloma","Bastian","Noor","Emeric","Ximena","Thiago","Ainhoa","Casimir","Leire","Ronan","Siham","Dante","Vesna","Aurelio","Naia","Hugo","Zainab","Oriol","Celine","Malik","Irati","Bruno","Lia","Amaru","Gaia","Nolan","Safa","Dario","Alma","Kiran","Vera","Sami","Julia","Ivo","Nerea","Luca","Maren","Hector","Salma","Otto","Aitana","Ravi","Cloe","Biel","Amara","Teo","Zaira","Lars","Noemi","Iker","Aya","Ciro","Bruna","Enzo","Lina","Saul","Maya","Adrian","Nour","Gael","Irene","Hakim","Rita","Dilan","Olga","Nico","Sara","Levi","Vega","Aron","Mina","Izan","Cora", nullptr};
static const char* LAST_NAMES[] = {"Valdoria","Kentaro","Mireles","Oakhart","Sandoval","Ferreira","Novak","Lindqvist","Aparicio","Brennan","Castell","Duarte","Eriksen","Fontaine","Gallardo","Halvorsen","Ibarra","Jansen","Kowalski","Lombardi","Marchetti","Nakamura","Okafor","Pereira","Quintero","Rasmussen","Salvatore","Takahashi","Ueda","Vasquez","Winslow","Xu","Yamamoto","Zavala","Almeida","Baptiste","Carvalho","Delgado","Esposito","Falk","Grigoryan","Herrera","Iversen","Jimenez","Keller","Larsen","Mendoza","Nilsson","Ortega","Palmieri","Quintana","Rios","Sorensen","Torres","Ulrich","Vargas","Whitaker","Xiong","Yilmaz","Zamora","Aranda","Benitez","Cortes","Dominguez","Escobar","Fuentes","Guzman","Holloway","Iniesta","Jurado","Kovac","Ledesma","Molina","Navarro","Orellana","Pizarro","Robles","Serrano","Tapia","Urbina","Valencia","Zepeda", nullptr};
static const char* STREETS[] = {"Alder","Birch","Cedar","Dunlin","Elm","Fennel","Garnet","Harbor","Iris","Juniper","Kestrel","Laurel","Maple","Nettle","Orchid","Pebble","Quartz","Rowan","Saffron","Thistle","Umber","Violet","Willow","Yarrow", nullptr};
static const char* CITIES[] = {"Valleclaro","Puerto Nimbo","Villalinde","Montealba","Cala Serena","Fuentehierro","Prado Nuevo","Ribaverde","Torreluz","Almadela","Camposol","Dunas Altas","Laderos","Miramar del Valle","Ojo de Agua","Peñaflor","Rincón Claro","Sierra Azul","Tierra Nova","Ventolera", nullptr};
static int dict_n(const char* const* a) { int n = 0; while (a[n]) ++n; return n; }

// ---------------------------------------------------------------------------
// Engine context, DSU/domain unification, synthetic generators
// ---------------------------------------------------------------------------
struct DomainState { std::unordered_map<std::string,std::string> cache; std::unordered_set<std::string> used; };
struct ColMeta {
    int root = -1;
    bool fpe = false;
    std::string domain_label, domain_short;
    uint64_t fk[6] = {0,0,0,0,0,0};
    bool uniqueish = false;
    int fit_max_len = 0;
    std::unordered_map<std::string,std::string> cache;
    std::unordered_set<std::string> used;
    unsigned long long out_max = 0;
};
struct EngineCtx {
    std::vector<uint8_t> master;
    std::string key_id;
    Schema sc;
    Dsu dsu;
    std::vector<int> base;
    std::vector<ColMeta> cm;
    std::unordered_map<int, DomainState> dstate;
    std::unordered_map<std::string, std::unordered_set<uint64_t>> orig_fp, blocked_fp;
    uint64_t guards = 0, inline_redactions = 0, comment_redactions = 0, names_avoided = 0;
};

static int col_global_index(const EngineCtx& ctx, int ti, int ci) { return ctx.base[ti] + ci; }

static std::vector<uint8_t> ctx_hmac(const EngineCtx& ctx, const std::string& msg) {
    std::vector<uint8_t> o(32); hmac_sha256(ctx.master.data(), 32, msg.data(), msg.size(), o.data()); return o;
}
static uint64_t bytes_u64(const uint8_t* p) { uint64_t x = 0; for (int i = 0; i < 8; ++i) x |= ((uint64_t)p[i]) << (8*i); return x; }

static std::string rule_of(const Column& c) { return c.rule; }
static bool is_global_rule(const std::string& r) {
    return r == "EMAIL" || r == "FIRST_NAME" || r == "LAST_NAME" || r == "FULL_NAME" || r == "PHONE" || r == "ADDRESS" || r == "CITY" || r == "POSTAL" || r == "IBAN" || r == "CARD" || r == "SSN" || r == "IP" || r == "SECRET" || r == "USERNAME";
}
static std::string norm_for_fp(const std::string& rule, const std::string& v) {
    if (rule == "EMAIL" || rule == "USERNAME" || rule == "SECRET" || rule == "FIRST_NAME" || rule == "LAST_NAME" || rule == "FULL_NAME" || rule == "ADDRESS" || rule == "CITY") return lower(trim(v));
    if (rule == "PHONE") return digits_only(v);
    if (rule == "IBAN") { std::string s; for (char c : v) if (!std::isspace((unsigned char)c)) s += (char)std::toupper((unsigned char)c); return s; }
    if (rule == "CARD") return digits_only(v);
    if (rule == "POSTAL" || rule == "SSN" || rule == "IP" || rule == "DOB" || rule == "GENDER" || rule == "SALARY") return lower(trim(v));
    return v;
}
static uint64_t fp_of(const EngineCtx& ctx, const std::string& rule, const std::string& v) {
    return keyed64(ctx.master.data(), "fp:" + rule, norm_for_fp(rule, v));
}

static bool parse_i128(const std::string& s, long long& out) {
    if (s.empty()) return false; size_t i = 0; bool neg = false; if (s[i] == '-') { neg = true; ++i; } if (i >= s.size()) return false;
    unsigned long long v = 0; for (; i < s.size(); ++i) { if (!std::isdigit((unsigned char)s[i])) return false; v = v * 10 + (unsigned)(s[i] - '0'); }
    if (neg) { if (v > 9223372036854775808ULL) return false; out = (v == 9223372036854775808ULL) ? (-9223372036854775807LL - 1) : -(long long)v; return true; }
    if (v > 9223372036854775807ULL) return false; out = (long long)v; return true;
}
static bool parse_u64_only(const std::string& s, unsigned long long& out) {
    if (s.empty()) return false; unsigned long long v = 0;
    for (char c : s) { if (!std::isdigit((unsigned char)c)) return false; unsigned d = (unsigned)(c - '0'); if (v > (18446744073709551615ULL - d) / 10) return false; v = v * 10 + d; }
    out = v; return true;
}

static std::string gen_email(const EngineCtx& ctx, const std::string& value, int max_len) {
    auto h = ctx_hmac(ctx, "email:" + lower(trim(value)));
    std::string hx; static const char* H = "0123456789abcdef"; for (int i = 0; i < 16; ++i) { hx += H[h[i] >> 4]; hx += H[h[i] & 15]; }
    std::string out = "u" + hx + "@dv.invalid";
    if (max_len > 0 && (int)out.size() > max_len) {
        int avail = max_len - 12; // "@dv.invalid" = 11 + one local char
        if (avail >= 1) out = "u" + hx.substr(0, std::min((int)hx.size(), avail - 1)) + "@dv.invalid";
        else out = ("t" + hx).substr(0, std::max(1, max_len));
    }
    return out;
}
static std::string gen_iban(const EngineCtx& ctx, const std::string& value) {
    auto h = ctx_hmac(ctx, "iban:" + lower(trim(value)));
    uint64_t n = bytes_u64(h.data()); char bban[30]; snprintf(bban, sizeof(bban), "37040044%010llu", (unsigned long long)(n % 10000000000ULL));
    std::string rearr = std::string(bban) + "DE00"; int rem = mod97_raw(rearr); int chk = 98 - rem;
    char cc[3]; snprintf(cc, sizeof(cc), "%02d", chk);
    return std::string("DE") + cc + bban;
}
static std::string gen_card(const EngineCtx& ctx, const std::string& value, int nonce = 0) {
    auto h = ctx_hmac(ctx, "card:" + lower(trim(value)) + ":" + std::to_string(nonce));
    uint64_t n = bytes_u64(h.data());
    // Test-range BIN 400000 (ISO/IEC 7812 test range): never matches real cardholders, and lets the inline scanner recognise its own output.
    std::string body = "400000"; char buf[32]; snprintf(buf, sizeof(buf), "%09llu", (unsigned long long)(n % 1000000000ULL)); body += buf; // 15 digits
    int sum = 0; bool alt = true; // compute check for 16th digit: traverse body right-to-left doubling every other
    for (int i = (int)body.size() - 1; i >= 0; --i) { int d = body[i] - '0'; if (alt) { d *= 2; if (d > 9) d -= 9; } sum += d; alt = !alt; }
    int chk = (10 - (sum % 10)) % 10; body += char('0' + chk); return body;
}
static std::string gen_phone(const EngineCtx& ctx, const std::string& value, int nonce, int max_len) {
    auto h = ctx_hmac(ctx, "phone:" + lower(trim(value)) + ":" + std::to_string(nonce));
    uint64_t a = bytes_u64(h.data()), b = bytes_u64(h.data() + 8);
    char ex[3]; snprintf(ex, sizeof(ex), "%02llu", (unsigned long long)(a % 100));
    char ext[10]; snprintf(ext, sizeof(ext), "%06llu", (unsigned long long)(b % 1000000ULL));
    std::string full = std::string("+1-555-01") + ex + " x" + ext; // 19 chars, 10^8 combinations, digits total 14 (<=15 so the inline scanner recognises it)
    if (max_len > 0 && (int)full.size() > max_len) {
        if (max_len >= 8) { std::string s = std::string("555-01") + ex; if ((int)s.size() > max_len) s = s.substr(0, max_len); return s; }
        return ("5" + std::string(ext)).substr(0, std::max(1, max_len));
    }
    return full;
}
static std::string gen_uuid(const EngineCtx& ctx, const std::string& value) {
    auto h = ctx_hmac(ctx, "uuid:" + lower(trim(value)));
    h[6] = (uint8_t)((h[6] & 0x0f) | 0x80); h[8] = (uint8_t)((h[8] & 0x3f) | 0x80);
    static const char* H = "0123456789abcdef"; std::string hx; for (int i = 0; i < 16; ++i) { hx += H[h[i] >> 4]; hx += H[h[i] & 15]; }
    return hx.substr(0,8) + "-" + hx.substr(8,4) + "-" + hx.substr(12,4) + "-" + hx.substr(16,4) + "-" + hx.substr(20,12);
}
static std::string gen_dob(const EngineCtx& ctx, const std::string& value, int nonce) {
    auto h = ctx_hmac(ctx, "dob:" + trim(value) + ":" + std::to_string(nonce));
    uint64_t n = bytes_u64(h.data());
    int year = 1960 + (int)(n % 41), month = 1 + (int)((n >> 8) % 12), day = 1 + (int)((n >> 16) % 28);
    char b[32]; snprintf(b, sizeof(b), "%04d-%02d-%02d", year, month, day); std::string o = b;
    if (trim(value).size() > 10) o += " 00:00:00";
    return o;
}
static std::string gen_token(const EngineCtx& ctx, const std::string& dom_label, const std::string& value, int nonce, int max_len) {
    auto h = ctx_hmac(ctx, "tok:" + dom_label + ":" + value + ":" + std::to_string(nonce));
    static const char* H = "0123456789abcdef"; std::string hx; for (int i = 0; i < 16; ++i) { hx += H[h[i] >> 4]; hx += H[h[i] & 15]; }
    std::string o = "t" + hx;
    if (max_len > 0 && (int)o.size() > max_len) o = o.substr(0, std::max(1, max_len));
    return o;
}
static std::string fit_len(const std::string& s, int max_len) { if (max_len > 0 && (int)s.size() > max_len) return s.substr(0, max_len); return s; }

static std::string gen_rule_value(const EngineCtx& ctx, const std::string& rule, const std::string& orig, int nonce, int max_len) {
    if (rule == "FIRST_NAME") { auto h = ctx_hmac(ctx, "first:" + lower(trim(orig)) + ":" + std::to_string(nonce)); int n = dict_n(FIRST_NAMES); return fit_len(FIRST_NAMES[bytes_u64(h.data()) % n], max_len); }
    if (rule == "LAST_NAME") { auto h = ctx_hmac(ctx, "last:" + lower(trim(orig)) + ":" + std::to_string(nonce)); int n = dict_n(LAST_NAMES); return fit_len(LAST_NAMES[bytes_u64(h.data()) % n], max_len); }
    if (rule == "FULL_NAME") { auto h = ctx_hmac(ctx, "full:" + lower(trim(orig)) + ":" + std::to_string(nonce)); int nf = dict_n(FIRST_NAMES), nl = dict_n(LAST_NAMES); uint64_t a = bytes_u64(h.data()), b = bytes_u64(h.data() + 8), c = bytes_u64(h.data() + 16); std::string f = FIRST_NAMES[a % nf], l = LAST_NAMES[b % nl]; char mid = (char)('A' + (c % 26)); std::string cand = f + " " + mid + ". " + l; if (max_len > 0 && (int)cand.size() > max_len) cand = f + " " + l; return fit_len(cand, max_len); }
    if (rule == "PHONE") return gen_phone(ctx, orig, nonce, max_len);
    if (rule == "ADDRESS") { auto h = ctx_hmac(ctx, "addr:" + lower(trim(orig)) + ":" + std::to_string(nonce)); uint64_t n = bytes_u64(h.data()); int ns = dict_n(STREETS); char b[64]; snprintf(b, sizeof(b), "%d %s Street", 1 + (int)(n % 999), STREETS[(n >> 16) % ns]); return fit_len(b, max_len); }
    if (rule == "CITY") { auto h = ctx_hmac(ctx, "city:" + lower(trim(orig)) + ":" + std::to_string(nonce)); int n = dict_n(CITIES); return fit_len(CITIES[bytes_u64(h.data()) % n], max_len); }
    if (rule == "POSTAL") { auto h = ctx_hmac(ctx, "postal:" + lower(trim(orig)) + ":" + std::to_string(nonce)); uint64_t n = bytes_u64(h.data()); char b[16]; snprintf(b, sizeof(b), "%05llu", (unsigned long long)(n % 100000ULL)); std::string o = b; if (max_len > 0 && max_len < 5) o = o.substr(0, max_len); return o; }
    if (rule == "IBAN") { std::string o = gen_iban(ctx, orig + ":" + std::to_string(nonce)); return fit_len(o, max_len); }
    if (rule == "CARD") { std::string o = gen_card(ctx, orig, nonce); return fit_len(o, max_len); }
    if (rule == "SSN") { auto h = ctx_hmac(ctx, "ssn:" + lower(trim(orig)) + ":" + std::to_string(nonce)); uint64_t n = bytes_u64(h.data()); char b[32]; snprintf(b, sizeof(b), "999-99-%04llu", (unsigned long long)(n % 10000ULL)); return fit_len(b, max_len); }
    if (rule == "IP") { auto h = ctx_hmac(ctx, "ip:" + lower(trim(orig)) + ":" + std::to_string(nonce)); uint64_t n = bytes_u64(h.data()); int net = (int)(n % 3); char b[64]; if (trim(orig).find(':') != std::string::npos) snprintf(b, sizeof(b), "2001:db8::%llx", (unsigned long long)(n & 0xffff)); else if (net == 0) snprintf(b, sizeof(b), "192.0.2.%llu", (unsigned long long)(1 + (n >> 8) % 254)); else if (net == 1) snprintf(b, sizeof(b), "198.51.100.%llu", (unsigned long long)(1 + (n >> 8) % 254)); else snprintf(b, sizeof(b), "203.0.113.%llu", (unsigned long long)(1 + (n >> 8) % 254)); return fit_len(b, max_len); }
    if (rule == "SECRET") { auto h = ctx_hmac(ctx, "secret:" + orig + ":" + std::to_string(nonce)); static const char* H = "0123456789abcdef"; std::string hx; for (int i = 0; i < 8; ++i) { hx += H[h[i] >> 4]; hx += H[h[i] & 15]; } return fit_len("redacted_" + hx, max_len); }
    if (rule == "USERNAME") { auto h = ctx_hmac(ctx, "user:" + lower(trim(orig)) + ":" + std::to_string(nonce)); static const char* H = "0123456789abcdef"; std::string hx; for (int i = 0; i < 8; ++i) { hx += H[h[i] >> 4]; hx += H[h[i] & 15]; } return fit_len("anon_" + hx, max_len); }
    if (rule == "DOB") return fit_len(gen_dob(ctx, orig, nonce), max_len);
    if (rule == "UUID") { std::string o = gen_uuid(ctx, orig); return fit_len(o, max_len); }
    if (rule == "GENDER") { std::string lo = lower(trim(orig)); if (lo == "f" || lo == "female" || lo == "femenino" || lo == "woman" || lo == "mujer") return "F"; if (lo == "m" || lo == "male" || lo == "masculino" || lo == "man" || lo == "hombre") return "M"; auto h = ctx_hmac(ctx, "gender:" + lo + ":" + std::to_string(nonce)); return std::string((h[0] & 1) ? "M" : "F"); }
    return fit_len(orig, max_len);
}

static bool prepare_context(EngineCtx& ctx, std::string& err) {
    Schema& sc = ctx.sc;
    // Partitions declared as "CREATE TABLE child PARTITION OF parent" without a column list inherit the parent's columns.
    for (auto& pr : sc.partitions) {
        int pt = sc.find(pr.first), ct = sc.find(pr.second);
        if (pt >= 0 && ct >= 0 && sc.tables[ct].cols.empty()) {
            sc.tables[ct].cols = sc.tables[pt].cols;
            for (auto& c : sc.tables[ct].cols) { c.is_pk = c.is_fk = c.is_unique = false; c.rows_changed = 0; c.samples.clear(); }
        }
    }
    int total = 0; ctx.base.resize(sc.tables.size());
    for (size_t t = 0; t < sc.tables.size(); ++t) { ctx.base[t] = total; total += (int)sc.tables[t].cols.size(); }
    ctx.dsu = Dsu(total);
    // Resolve original FKs + mark columns.
    for (auto& f : sc.fks) {
        int ct = sc.find(f.child), pt = sc.find(f.parent);
        if (ct < 0 || pt < 0) { err = "FK references missing table: " + f.child + " -> " + f.parent; return false; }
        if (f.child_cols.size() != f.parent_cols.size()) { err = "FK column count mismatch: " + f.child; return false; }
        for (size_t k = 0; k < f.child_cols.size(); ++k) {
            int cc = sc.find_col(ct, f.child_cols[k]), pc = sc.find_col(pt, f.parent_cols[k]);
            if (cc < 0 || pc < 0) { err = "FK references missing column: " + f.child + "." + f.child_cols[k] + " -> " + f.parent + "." + f.parent_cols[k]; return false; }
            sc.tables[ct].cols[cc].is_fk = true; ctx.dsu.unite(ctx.base[ct] + cc, ctx.base[pt] + pc);
        }
    }
    // Inherit partition domains: PK columns, FKs declared on the parent, and FK domains declared on
    // sibling partitions. pg_dump can omit cloned FKs on recently attached partitions (seen in Pagila
    // v3.1.0 payment_p2022_07); without sibling propagation that partition would silently get a
    // different key permutation and break joins. Fail-safe: treat every partition's FK as inherited by
    // the whole partition family on the same column names.
    for (int pass = 0; pass < 4; ++pass) {
        size_t nf = sc.fks.size();
        for (auto& pr : sc.partitions) {
            int pt = sc.find(pr.first), ct = sc.find(pr.second); if (pt < 0 || ct < 0) continue;
            auto& par = sc.tables[pt];
            for (auto& pkc : par.pk) { int a = sc.find_col(pt, pkc), b = sc.find_col(ct, pkc); if (a >= 0 && b >= 0) ctx.dsu.unite(ctx.base[pt] + a, ctx.base[ct] + b); }
            for (size_t fi = 0; fi < nf; ++fi) {
                FK f = sc.fks[fi];
                if (f.child == pr.first) {
                    bool ok = true; for (auto& cn : f.child_cols) if (sc.find_col(ct, cn) < 0) { ok = false; break; }
                    if (ok) {
                        for (size_t k = 0; k < f.child_cols.size(); ++k) {
                            int a = sc.find_col(pt, f.child_cols[k]), b = sc.find_col(ct, f.child_cols[k]);
                            if (a >= 0 && b >= 0) ctx.dsu.unite(ctx.base[pt] + a, ctx.base[ct] + b);
                        }
                        add_fk(sc, pr.second, f.child_cols, f.parent, f.parent_cols);
                        for (auto& cn : f.child_cols) { int ci = sc.find_col(ct, cn); if (ci >= 0) sc.tables[ct].cols[ci].is_fk = true; }
                    }
                }
                if (f.child == pr.second) {
                    for (size_t k = 0; k < f.child_cols.size(); ++k) {
                        int bc = sc.find_col(ct, f.child_cols[k]), bp = sc.find_col(pt, f.child_cols[k]);
                        if (bc >= 0 && bp >= 0) ctx.dsu.unite(ctx.base[ct] + bc, ctx.base[pt] + bp);
                    }
                    add_fk(sc, pr.first, f.child_cols, f.parent, f.parent_cols);
                    for (auto& sib : sc.partitions) {
                        if (sib.first != pr.first || sib.second == pr.second) continue;
                        int st = sc.find(sib.second); if (st < 0) continue;
                        bool ok = true; for (auto& cn : f.child_cols) if (sc.find_col(st, cn) < 0) { ok = false; break; }
                        if (!ok) continue;
                        for (size_t k = 0; k < f.child_cols.size(); ++k) { int bs = sc.find_col(st, f.child_cols[k]), bc = sc.find_col(ct, f.child_cols[k]); if (bs >= 0 && bc >= 0) ctx.dsu.unite(ctx.base[st] + bs, ctx.base[ct] + bc); }
                        add_fk(sc, sib.second, f.child_cols, f.parent, f.parent_cols);
                        for (auto& cn : f.child_cols) { int ci = sc.find_col(st, cn); if (ci >= 0) sc.tables[st].cols[ci].is_fk = true; }
                    }
                }
            }
        }
    }
    // Build groups.
    std::unordered_map<int, std::vector<int>> groups;
    for (size_t t = 0; t < sc.tables.size(); ++t) for (size_t c = 0; c < sc.tables[t].cols.size(); ++c) groups[ctx.dsu.find(ctx.base[t] + (int)c)].push_back(ctx.base[t] + (int)c);
    ctx.cm.assign(total, ColMeta());
    for (auto& g : groups) {
        int root = g.first; auto& mem = g.second;
        std::vector<std::string> labels, shorts; int maxbits = 8; bool all_uns = true, any_int = false, any_str = true, any_pk = false, any_sens = false, any_idlike = false; int min_len = 0;
        for (int idx : mem) {
            int ti = -1, ci = -1; for (size_t t = 0; t < sc.tables.size(); ++t) if (idx >= ctx.base[t] && idx < ctx.base[t] + (int)sc.tables[t].cols.size()) { ti = (int)t; ci = idx - ctx.base[t]; break; }
            Column& col = sc.tables[ti].cols[ci]; std::string full = lower(sc.tables[ti].name) + "." + col.norm; labels.push_back(full); shorts.push_back(full);
            if (col.kind == Column::Int) { any_int = true; any_str = false; maxbits = std::max(maxbits, col.int_bits); if (!col.is_unsigned) all_uns = false; }
            else if (col.kind == Column::Str) { all_uns = false; } else { any_str = false; all_uns = false; }
            if (col.is_pk) any_pk = true; if (col.is_fk) any_pk = true;
            if (col.sensitive) any_sens = true; if (id_like_name(col.norm)) any_idlike = true;
            if (col.kind == Column::Str) { int ml = col.max_len > 0 ? col.max_len : 0; if (min_len == 0 || (ml > 0 && ml < min_len)) min_len = ml; }
        }
        std::sort(labels.begin(), labels.end()); std::sort(shorts.begin(), shorts.end());
        std::string dlabel = join(labels, ",") + "|" + std::to_string(maxbits) + (all_uns ? "u" : "s");
        std::string dshort = shorts[0] + (shorts.size() > 1 ? "+" + std::to_string(shorts.size() - 1) : "");
        // Mixed-type foreign-key domains cannot be remapped injectively in both types -> fail closed.
        bool any_non_int = false, any_unique = false, any_autoinc = false;
        for (int idx : mem) {
            int ti = -1, ci = -1; for (size_t t = 0; t < sc.tables.size(); ++t) if (idx >= ctx.base[t] && idx < ctx.base[t] + (int)sc.tables[t].cols.size()) { ti = (int)t; ci = idx - ctx.base[t]; break; }
            Column& col = sc.tables[ti].cols[ci];
            if (col.kind != Column::Int) any_non_int = true;
            if (col.is_unique) any_unique = true; if (col.auto_increment) any_autoinc = true;
        }
        // Schema-level key evidence (PK/FK/UNIQUE/AUTO_INCREMENT) is required before a *string* column is tokenised.
        // A column merely named "*_code"/"*_id" (e.g. address.postal_code) keeps its semantic rule (POSTAL) instead.
        // Integer identifiers without constraints are still permuted per-column when their name is id-like.
        bool key_schema = any_pk || any_unique || any_autoinc;
        bool is_key_group = key_schema || (any_int && any_idlike);
        if (any_int && any_non_int && any_pk) { err = "mixed-type foreign key domain is not supported by the FPE engine: " + dshort; return false; }
        std::string chosen;
        if (any_int) { if (is_key_group) chosen = "FPE"; }
        else if (any_str && is_key_group && (any_idlike || any_sens)) {
            chosen = "TOKEN_KEY";
            // Sensitive semantic class wins across a shared FK domain.
            for (int idx : mem) { int ti = -1, ci = -1; for (size_t t = 0; t < sc.tables.size(); ++t) if (idx >= ctx.base[t] && idx < ctx.base[t] + (int)sc.tables[t].cols.size()) { ti = (int)t; ci = idx - ctx.base[t]; break; } const std::string& rr = sc.tables[ti].cols[ci].rule; if (rr == "EMAIL") { chosen = "EMAIL"; break; } if (rr == "UUID") chosen = "UUID"; else if (chosen == "TOKEN_KEY" && rr == "USERNAME") chosen = "USERNAME"; else if (chosen == "TOKEN_KEY" && rr == "SSN") chosen = "SSN"; else if (chosen == "TOKEN_KEY" && rr == "PHONE") chosen = "PHONE"; }
        }
        for (int idx : mem) {
            int ti = -1, ci = -1; for (size_t t = 0; t < sc.tables.size(); ++t) if (idx >= ctx.base[t] && idx < ctx.base[t] + (int)sc.tables[t].cols.size()) { ti = (int)t; ci = idx - ctx.base[t]; break; }
            Column& col = sc.tables[ti].cols[ci]; ColMeta& m = ctx.cm[idx]; m.root = root; m.domain_label = dlabel; m.domain_short = dshort; m.uniqueish = col.is_unique || col.is_pk || col.is_fk; m.fit_max_len = min_len;
            if (chosen == "FPE" && col.kind == Column::Int) {
                m.fpe = true; col.rule = "FPE"; col.category = "key.surrogate_int"; col.sensitive = false; col.transformed = true; col.domain = dshort;
                // All members of a key domain share one key so parent and child stay aligned.
                auto fh = ctx_hmac(ctx, "fpe:" + dlabel); for (int r = 0; r < 4; ++r) m.fk[r] = bytes_u64(fh.data() + 8*r);
                m.fk[4] = mix64(m.fk[0] ^ (m.fk[1] + 0x9e3779b97f4a7c15ULL)); m.fk[5] = mix64(m.fk[2] ^ m.fk[3] ^ 0xd1b54a32d192ed03ULL);
            } else if (!chosen.empty() && chosen != "FPE") {
                if (chosen == "TOKEN_KEY") { col.rule = "TOKEN_KEY"; col.category = "key.token"; col.sensitive = false; col.transformed = true; col.domain = dshort; }
                else { if (col.rule != chosen) { col.rule = chosen; if (col.category == "unclassified") col.category = "key." + lower(chosen); } col.transformed = true; col.domain = dshort; }
            }
        }
    }
    return true;
}

// Inline scrub of strong PII patterns inside free text and SQL comments.
static bool email_local_char(char c) { return std::isalnum((unsigned char)c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-'; }
static bool email_dom_char(char c) { return std::isalnum((unsigned char)c) || c == '.' || c == '-'; }
static std::string scrub_inline_text(const EngineCtx& ctx, const std::string& in, uint64_t& matches) {
    std::string out; out.reserve(in.size() + 16); size_t i = 0, n = in.size();
    while (i < n) {
        char c = in[i];
        // email
        if (email_local_char(c)) {
            size_t j = i; while (j < n && email_local_char(in[j])) ++j;
            if (j < n && in[j] == '@') {
                size_t k = j + 1; while (k < n && email_dom_char(in[k])) ++k;
                if (k < n && (in[k] == ',' || in[k] == '.' || in[k] == ';' || in[k] == ')' || std::isspace((unsigned char)in[k]))) { /* trailing dot belongs to sentence; test prefix later */ }
                std::string cand = in.substr(i, k - i);
                while (!cand.empty() && cand.back() == '.') { cand.pop_back(); --k; }
                std::string lc = lower(cand);
                bool synth = lc.size() >= 11 && lc.compare(lc.size() - 11, 11, "@dv.invalid") == 0;
                if (valid_email(cand) && !synth && (k >= n || !email_local_char(in[k]))) { out += gen_email(ctx, cand, 0); ++matches; i = k; continue; }
            }
        }
        // IBAN candidate
        if (std::isalpha((unsigned char)c) && i + 3 < n && std::isalpha((unsigned char)in[i+1]) && std::isdigit((unsigned char)in[i+2]) && std::isdigit((unsigned char)in[i+3])) {
            size_t k = i; while (k < n && (std::isalnum((unsigned char)in[k]) || in[k] == ' ') && k - i < 42) ++k;
            size_t rawlen = k - i; std::string raw = in.substr(i, rawlen);
            std::string cand = trim(raw);
            // "DE" + check + test bank code 37040044 + 10 digits is DumpVeil's own synthetic format (idempotent re-scan).
            bool synth_iban = (cand.size() == 22 && starts_with(cand, 0, "DE") && cand.compare(4, 8, "37040044") == 0);
            if (valid_iban(cand)) { if (synth_iban) out += raw; else { out += gen_iban(ctx, cand); ++matches; } i += rawlen; continue; }
        }
        // numeric clusters: phone / card / SSN
        if (std::isdigit((unsigned char)c) || c == '+' || c == '(') {
            size_t k = i; while (k < n && (std::isdigit((unsigned char)in[k]) || in[k] == '+' || in[k] == '-' || in[k] == '(' || in[k] == ')' || in[k] == '.' || in[k] == ' ')) ++k;
            size_t ke = k; while (ke > i && (in[ke-1] == ' ' || in[ke-1] == '.' || in[ke-1] == '-')) --ke;
            std::string cand = in.substr(i, ke - i); std::string dg = digits_only(cand);
            bool ssn_like = false; if (cand.size() == 11 && cand[3] == '-' && cand[6] == '-') { ssn_like = true; for (size_t z = 0; z < 11; ++z) if (z != 3 && z != 6 && !std::isdigit((unsigned char)cand[z])) ssn_like = false; }
            bool synth_ssn = (cand.size() >= 7 && cand.compare(0, 7, "999-99-") == 0);
            if (ssn_like) {
                if (synth_ssn) out += cand;
                else { auto h = ctx_hmac(ctx, "ssn:" + cand); char b[32]; snprintf(b, sizeof(b), "999-99-%04llu", (unsigned long long)(bytes_u64(h.data()) % 10000ULL)); out += b; ++matches; }
                i = ke; continue;
            }
            if (dg.size() >= 13 && dg.size() <= 19 && luhn_ok(dg)) {
                bool synth_card = (dg.size() == 16 && dg.compare(0, 6, "400000") == 0);
                if (synth_card) out += cand; else { out += gen_card(ctx, dg); ++matches; }
                i = ke; continue;
            }
            if (dg.size() >= 9 && dg.size() <= 15 && (cand.find('+') != std::string::npos || cand.find(' ') != std::string::npos || cand.find('-') != std::string::npos || cand.find('(') != std::string::npos)) {
                // Require an explicit phone separator pattern so a run of numbers is not misread.
                int seps = 0; for (char z : cand) if (z == ' ' || z == '-' || z == '(' || z == ')') ++seps;
                if (cand.compare(0, 9, "+1-555-01") == 0) { out += cand; i = ke; continue; }
                if (seps >= 2 || cand[0] == '+') { out += gen_phone(ctx, dg, 0, 0); ++matches; i = ke; continue; }
            }
        }
        out += c; ++i;
    }
    return out;
}

static uint64_t feistel_perm(uint64_t x, int bits, const uint64_t k[6]) {
    int half = bits / 2; uint64_t mask = (half >= 32) ? 0xffffffffULL : ((1ULL << half) - 1ULL);
    uint64_t L = (x >> half) & mask, R = x & mask;
    for (int r = 0; r < 6; ++r) { uint64_t f = mix64(R ^ k[r] ^ (0x9e3779b97f4a7c15ULL * (uint64_t)(r + 1))) & mask; uint64_t nL = R; uint64_t nR = (L ^ f) & mask; L = nL; R = nR; }
    return (L << half) | R;
}
static uint64_t fpe_map(uint64_t x, int bits, bool is_unsigned, const uint64_t k[6]) {
    if (x == 0) return 0;
    uint64_t tmax;
    if (bits == 8) tmax = is_unsigned ? 255ULL : 127ULL;
    else if (bits == 16) tmax = is_unsigned ? 65535ULL : 32767ULL;
    else if (bits == 24) tmax = is_unsigned ? 16777215ULL : 8388607ULL;
    else if (bits == 32) tmax = is_unsigned ? 4294967295ULL : 2147483647ULL;
    else tmax = is_unsigned ? 18446744073709551615ULL : 9223372036854775807ULL;
    uint64_t limit = tmax - 1;
    if (x > limit) return x;
    uint64_t y = x; int guard = 0;
    do { y = feistel_perm(y, bits, k); ++guard; } while ((y == 0 || y > limit) && guard < 1000);
    if (y == 0 || y > limit) return x; // cannot happen for valid domain
    return y;
}

static std::vector<std::string> enum_values(const std::string& raw_type) {
    std::vector<std::string> out; std::string lo = lower(trim(raw_type)); if (lo.compare(0, 4, "enum") != 0) return out;
    size_t i = 0, n = raw_type.size();
    while (i < n) {
        if (raw_type[i] != '\'') { ++i; continue; }
        size_t j = i + 1; std::string v;
        while (j < n) {
            if (raw_type[j] == '\'') { if (j + 1 < n && raw_type[j + 1] == '\'') { v += '\''; j += 2; continue; } break; }
            if (raw_type[j] == '\\' && j + 1 < n) { v += raw_type[j + 1]; j += 2; continue; }
            v += raw_type[j]; ++j;
        }
        out.push_back(v); i = j + 1;
    }
    return out;
}

struct TOut { bool changed = false; bool is_str = false; bool is_null = false; std::string text; };

static bool transform_cell(EngineCtx& ctx, int ti, int ci, const Cell& cell, TOut& out) {
    out = TOut(); const Column& col = ctx.sc.tables[ti].cols[ci]; const std::string& rule = col.rule; int gi = col_global_index(ctx, ti, ci); ColMeta& m = ctx.cm[gi];
    if (rule == "KEEP" || (rule == "INLINE" && cell.kind != Cell::Str)) return true;
    if (cell.kind == Cell::Null) return true;
    std::string orig = (cell.kind == Cell::Str) ? cell.val : cell.raw;
    if (rule == "FPE") {
        if (cell.kind != Cell::Num && cell.kind != Cell::Str) return true;
        // Determine domain width/sign from the domain label suffix.
        int bits = col.int_bits; bool uns = col.is_unsigned;
        // Use widest type/sign across the domain by scanning columns sharing this root.
        for (size_t t = 0; t < ctx.sc.tables.size(); ++t) for (size_t c = 0; c < ctx.sc.tables[t].cols.size(); ++c) {
            int j = ctx.base[t] + (int)c; if (ctx.cm[j].root != m.root || !ctx.cm[j].fpe) continue;
            bits = std::max(bits, ctx.sc.tables[t].cols[c].int_bits); if (!ctx.sc.tables[t].cols[c].is_unsigned) uns = false;
        }
        unsigned long long y = 0;
        if (uns) { unsigned long long x = 0; if (!parse_u64_only(trim(orig), x)) return true; y = fpe_map(x, bits, true, m.fk); }
        else { long long x = 0; if (!parse_i128(trim(orig), x) || x <= 0) return true; y = fpe_map((uint64_t)x, bits, false, m.fk); }
        if (y == 0) return true;
        if (!uns && bits < 64 && y > (unsigned long long)((1ULL << (bits - 1)) - 1)) return true;
        std::string ys = std::to_string(y);
        if (ys == trim(orig)) return true;
        out.changed = true; out.is_str = false; out.text = ys; if (y > m.out_max) m.out_max = y; return true;
    }
    if (rule == "SALARY") {
        if (cell.kind != Cell::Num && cell.kind != Cell::Str) return true;
        auto h = ctx_hmac(ctx, "salary:" + trim(orig)); uint64_t n = bytes_u64(h.data()); double factor = 0.85 + (double)(n % 31) / 100.0;
        if (col.kind == Column::Int) {
            long long v = 0; if (!parse_i128(trim(orig), v)) return true; long long r = (long long)((double)v * factor + 0.5); if (r == v) r += 1; if (r < 0) r = 0;
            out.changed = (r != v); out.text = std::to_string(r); out.is_str = false; return true;
        } else {
            double v = strtod(orig.c_str(), nullptr); double r = v * factor; if (r == v) r += 0.01; char b[64]; snprintf(b, sizeof(b), "%.2f", r); out.changed = trim(orig) != b; out.text = b; out.is_str = false; return true;
        }
    }
    if (rule == "PHONE_NUM" || rule == "SSN_NUM" || rule == "CARD_NUM") {
        auto h = ctx_hmac(ctx, rule + ":" + trim(orig)); uint64_t n = bytes_u64(h.data()); unsigned long long v;
        if (rule == "PHONE_NUM") v = 1000000000ULL + n % 8999999999ULL;
        else if (rule == "SSN_NUM") v = 100000000ULL + n % 899999999ULL;
        else v = 4000000000000000ULL + n % 999999999999999ULL;
        std::string s = std::to_string(v); out.changed = s != trim(orig); out.is_str = false; out.text = s; return true;
    }
    if (cell.kind != Cell::Str) return true;
    const std::string& v = cell.val; int max_len = m.fit_max_len;
    if (rule == "EMAIL") {
        ctx.orig_fp[rule].insert(fp_of(ctx, rule, v));
        std::string cand = gen_email(ctx, v, max_len);
        if (cand != v) { out.changed = true; out.is_str = true; out.text = cand; }
        return true;
    }
    if (rule == "UUID") {
        std::string cand = fit_len(gen_uuid(ctx, v), max_len);
        if (cand != v) { out.changed = true; out.is_str = true; out.text = cand; }
        return true;
    }
    if (rule == "INLINE") {
        uint64_t hits = 0; std::string cand = scrub_inline_text(ctx, v, hits);
        ctx.inline_redactions += hits;
        if (cand != v) { out.changed = true; out.is_str = true; out.text = cand; }
        return true;
    }
    if (rule == "TOKEN_KEY") {
        auto& ds = ctx.dstate[m.root]; auto it = ds.cache.find(v); if (it != ds.cache.end()) { out.changed = (it->second != v); out.is_str = true; out.text = it->second; return true; }
        std::string cand;
        for (int nonce = 0; nonce < 1000; ++nonce) { cand = gen_token(ctx, m.domain_label, v, nonce, max_len > 0 ? max_len : 0); if (!ds.used.count(cand) && cand != v) break; ctx.guards++; }
        ds.cache[v] = cand; ds.used.insert(cand); out.changed = (cand != v); out.is_str = true; out.text = cand; return true;
    }
    // Per-column deterministic dictionary / token classes
    if (!(rule == "EMAIL" || rule == "FIRST_NAME" || rule == "LAST_NAME" || rule == "FULL_NAME" || rule == "PHONE" || rule == "ADDRESS" || rule == "CITY" || rule == "POSTAL" || rule == "DOB" || rule == "IBAN" || rule == "CARD" || rule == "SSN" || rule == "IP" || rule == "SECRET" || rule == "USERNAME" || rule == "GENDER" || rule == "UUID")) return true;
    std::string key = norm_for_fp(rule, v);
    if (is_global_rule(rule)) { ctx.orig_fp[rule].insert(fp_of(ctx, rule, v)); }
    auto it = m.cache.find(key); if (it != m.cache.end()) { out.changed = (it->second != v); out.is_str = true; out.text = it->second; return true; }
    std::vector<std::string> ev = (rule == "GENDER") ? enum_values(col.raw_type) : std::vector<std::string>();
    if (rule == "GENDER" && !ev.empty() && ev.size() < 2) return true; // single-value enum cannot change without breaking the schema
    std::string cand; bool accepted = false;
    for (int nonce = 0; nonce < 2000; ++nonce) {
        if (!ev.empty()) {
            size_t at = ev.size(); for (size_t z = 0; z < ev.size(); ++z) if (ev[z] == v) { at = z; break; }
            cand = ev[((at == ev.size() ? 0 : at) + 1 + (size_t)(nonce % (int)(ev.size() - 1))) % ev.size()];
            if (cand == v) { ++ctx.guards; continue; }
        } else cand = gen_rule_value(ctx, rule, v, nonce, max_len);
        if (cand.empty() || cand == v) { ++ctx.guards; continue; }
        if (is_global_rule(rule)) {
            uint64_t fp = fp_of(ctx, rule, cand);
            bool hit = ctx.orig_fp[rule].count(fp) != 0; auto bit = ctx.blocked_fp.find(rule); if (!hit && bit != ctx.blocked_fp.end()) hit = bit->second.count(fp) != 0;
            if (hit) { ++ctx.guards; ++ctx.names_avoided; continue; }
        }
        if (m.uniqueish && m.used.count(cand)) { ++ctx.guards; continue; }
        accepted = true; break;
    }
    if (!accepted) { // extremely unlikely fallback
        for (int nonce = 0; nonce < 100 && !accepted; ++nonce) { cand = gen_token(ctx, "fallback:" + std::string(col.name), v, nonce, max_len); if (cand != v && !(m.uniqueish && m.used.count(cand))) accepted = true; }
        if (!accepted) cand = fit_len(v + "_x", max_len > 0 ? max_len : 0); // last resort, still changes value
    }
    m.cache[key] = cand; if (m.uniqueish) m.used.insert(cand);
    if (cand != v) { out.changed = true; out.is_str = true; out.text = cand; }
    return true;
}

// ---------------------------------------------------------------------------
// Raw-statement helpers, comment scrubbing, SQL audit
// ---------------------------------------------------------------------------
static std::string scrub_comments_in_raw(const EngineCtx& ctx, const std::string& raw, Dialect d, uint64_t& reds) {
    std::string out; out.reserve(raw.size()); size_t i = 0, n = raw.size();
    while (i < n) {
        char c = raw[i];
        if (c == '\'') { size_t j = skip_single_quoted(raw, i, n, d, d == Dialect::MySQL); out.append(raw, i, j - i); i = j; continue; }
        if (c == '"') { size_t j = skip_double_quoted(raw, i, n); out.append(raw, i, j - i); i = j; continue; }
        if (c == '`' && d == Dialect::MySQL) { size_t j = skip_backtick(raw, i, n); out.append(raw, i, j - i); i = j; continue; }
        if ((c == '-' && i + 1 < n && raw[i+1] == '-') || (c == '#' && d == Dialect::MySQL)) {
            size_t p = i + ((c == '#') ? 1 : 2), le = p; while (le < n && raw[le] != '\n') ++le;
            uint64_t hits = 0; std::string body = raw.substr(p, le - p); std::string nb = scrub_inline_text(ctx, body, hits); reds += hits;
            out.append(raw, i, p - i); out += nb; i = le; continue;
        }
        if (c == '/' && i + 1 < n && raw[i+1] == '*') {
            size_t j = skip_block_comment(raw, i, n); size_t ce = (j >= 2 && j <= n) ? j - 2 : j;
            uint64_t hits = 0; std::string body = raw.substr(i + 2, ce - (i + 2)); std::string nb = scrub_inline_text(ctx, body, hits); reds += hits;
            out += "/*"; out += nb; out += "*/"; i = j; continue;
        }
        out += c; ++i;
    }
    return out;
}
static uint64_t count_emails_in_text(const std::string& s) {
    uint64_t n = 0; size_t i = 0, len = s.size();
    while (i < len) {
        if (email_local_char(s[i])) { size_t j = i; while (j < len && email_local_char(s[j])) ++j; if (j < len && s[j] == '@') { size_t k = j + 1; while (k < len && email_dom_char(s[k])) ++k; std::string c = s.substr(i, k - i); while (!c.empty() && c.back() == '.') c.pop_back(); if (valid_email(c)) { ++n; i = k; continue; } } }
        ++i;
    }
    return n;
}
static std::string create_table_name(const std::string& raw, Dialect d) {
    auto ts = lex_sql(raw, 0, raw.size(), d); size_t i = 0;
    if (i < ts.size() && kw(ts[i]) == "CREATE") ++i; else return "";
    while (i < ts.size()) { std::string k = kw(ts[i]); if (k == "TEMPORARY" || k == "TEMP" || k == "UNLOGGED" || k == "GLOBAL" || k == "LOCAL") ++i; else break; }
    if (i >= ts.size() || kw(ts[i]) != "TABLE") return ""; ++i;
    if (i + 1 < ts.size() && kw(ts[i]) == "IF" && kw(ts[i+1]) == "NOT") { i += 2; if (i < ts.size() && kw(ts[i]) == "EXISTS") ++i; }
    std::string name; if (!parse_qualified(ts, i, ts.size(), name)) return ""; return name;
}
static std::string rewrite_auto_increment(const std::string& raw, uint64_t newval) {
    std::string lo = upper(raw); size_t pos = 0;
    while ((pos = lo.find("AUTO_INCREMENT", pos)) != std::string::npos) {
        size_t j = pos + 14; while (j < lo.size() && std::isspace((unsigned char)lo[j])) ++j;
        // avoid matching column attribute AUTO_INCREMENT followed by comma/NOT (only option has '=')
        if (j < lo.size() && lo[j] == '=') { ++j; while (j < lo.size() && std::isspace((unsigned char)lo[j])) ++j; size_t ds = j; while (j < lo.size() && std::isdigit((unsigned char)lo[j])) ++j; if (j > ds) { std::string o = raw; o.replace(ds, j - ds, std::to_string(newval)); return o; } }
        pos += 14;
    }
    return raw;
}
static std::string rewrite_setval(const std::string& raw, const EngineCtx& ctx) {
    size_t p = lower(raw).find("setval"); if (p == std::string::npos) return raw;
    size_t i = p + 6, n = raw.size(); while (i < n && std::isspace((unsigned char)raw[i])) ++i; if (i >= n || raw[i] != '(') return raw; ++i;
    while (i < n && std::isspace((unsigned char)raw[i])) ++i; if (i >= n || raw[i] != '\'') return raw; size_t ss = ++i; while (i < n && raw[i] != '\'') ++i; if (i >= n) return raw; std::string seq = lower(raw.substr(ss, i - ss)); ++i;
    size_t dot = seq.rfind('.'); if (dot != std::string::npos) seq = seq.substr(dot + 1);
    auto it = ctx.sc.seq_to_col.find(seq); if (it == ctx.sc.seq_to_col.end()) return raw;
    int ti = ctx.sc.find(it->second.first), ci = ti >= 0 ? ctx.sc.find_col(ti, it->second.second) : -1; if (ci < 0) return raw;
    int root = ctx.cm[ctx.base[ti] + ci].root; unsigned long long mx = 0;
    for (size_t j = 0; j < ctx.cm.size(); ++j) if (ctx.cm[j].root == root) mx = std::max(mx, ctx.cm[j].out_max);
    if (mx == 0) return raw;
    while (i < n && raw[i] != ',') ++i; if (i >= n) return raw; ++i; while (i < n && std::isspace((unsigned char)raw[i])) ++i;
    size_t ns = i; if (i < n && (raw[i] == '-' || raw[i] == '+')) ++i; while (i < n && std::isdigit((unsigned char)raw[i])) ++i; if (i == ns) return raw;
    std::string o = raw; o.replace(ns, i - ns, std::to_string(mx)); return o;
}
struct FkRef { int fk; bool child; std::vector<int> cols; };
struct FkAudit { std::vector<std::unordered_set<uint64_t>> parent; std::vector<std::vector<uint64_t>> child; };
static uint64_t hash_tuple(const EngineCtx& ctx, const std::string& s) { return keyed64(ctx.master.data(), "fk", s); }
static void audit_row(const EngineCtx& ctx, int ti, const std::vector<int>& cols, const std::vector<Cell>& cells, const std::vector<std::vector<FkRef>>& refs, FkAudit& au) {
    if (ti < 0 || ti >= (int)refs.size()) return;
    for (auto& ref : refs[ti]) {
        std::string key; bool any_null = false, ok = true;
        for (size_t k = 0; k < ref.cols.size(); ++k) {
            int want = ref.cols[k], pos = -1; for (size_t z = 0; z < cols.size(); ++z) if (cols[z] == want) { pos = (int)z; break; }
            if (pos < 0) { ok = false; break; }
            const Cell& c = cells[pos]; if (c.kind == Cell::Null) { any_null = true; break; }
            if (k) key += '\x1f';
            key += (c.kind == Cell::Str) ? c.val : c.raw;
        }
        if (!ok) continue;
        if (ref.child) { if (!any_null) au.child[ref.fk].push_back(hash_tuple(ctx, key)); }
        else if (!any_null) au.parent[ref.fk].insert(hash_tuple(ctx, key));
    }
}
static std::vector<std::vector<FkRef>> build_fk_refs(const EngineCtx& ctx) {
    const Schema& sc = ctx.sc; std::vector<std::vector<FkRef>> refs(sc.tables.size());
    for (size_t f = 0; f < sc.fks.size(); ++f) {
        const FK& fk = sc.fks[f]; int ct = sc.find(fk.child), pt = sc.find(fk.parent);
        if (ct >= 0) { FkRef r; r.fk = (int)f; r.child = true; for (auto& cn : fk.child_cols) r.cols.push_back(sc.find_col(ct, cn)); refs[ct].push_back(r); }
        if (pt >= 0) { FkRef r; r.fk = (int)f; r.child = false; for (auto& cn : fk.parent_cols) r.cols.push_back(sc.find_col(pt, cn)); refs[pt].push_back(r); }
    }
    return refs;
}
static std::vector<unsigned long long> compute_orphans(const FkAudit& au, std::vector<unsigned long long>* links = nullptr) {
    std::vector<unsigned long long> o(au.child.size(), 0);
    for (size_t f = 0; f < au.child.size(); ++f) {
        if (links) links->push_back(au.child[f].size());
        for (uint64_t h : au.child[f]) if (!au.parent[f].count(h)) ++o[f];
    }
    return o;
}
static bool parse_copy_header(const std::string& s, const Stmt& st, Dialect d, const Schema& sc, int& ti, std::string& tname, std::vector<int>& cidx, std::string& err) {
    auto ts = lex_sql(s, st.start, st.text_end, d); size_t i = 0; if (i < ts.size() && kw(ts[i]) == "COPY") ++i;
    if (!parse_qualified(ts, i, ts.size(), tname)) { err = "cannot parse COPY header"; return false; }
    std::vector<std::string> cols; if (i < ts.size() && ts[i].sym && ts[i].s == "(") parse_ident_list(ts, i, ts.size(), cols);
    ti = sc.find(tname); if (ti < 0) { err = "COPY references table without known schema: " + tname; return false; }
    const Table& tb = sc.tables[ti];
    if (cols.empty()) for (size_t c = 0; c < tb.cols.size(); ++c) cidx.push_back((int)c);
    else for (auto& cn : cols) { int ci = sc.find_col(ti, cn); if (ci < 0) { err = "COPY names unknown column " + cn; return false; } cidx.push_back(ci); }
    return true;
}

// ---------------------------------------------------------------------------
// Rewrite + independent verification pass
// ---------------------------------------------------------------------------
static void reset_attempt(EngineCtx& ctx, Report& r) {
    for (auto& tb : ctx.sc.tables) { tb.rows = 0; tb.rows_before = 0; tb.inserts = 0; tb.copies = 0; for (auto& c : tb.cols) c.rows_changed = 0; }
    for (auto& m : ctx.cm) { m.cache.clear(); m.used.clear(); m.out_max = 0; }
    ctx.dstate.clear(); ctx.orig_fp.clear(); ctx.guards = ctx.inline_redactions = ctx.comment_redactions = ctx.names_avoided = 0;
    r.tables.clear(); r.fks.clear(); r.warnings.clear(); r.domains.clear();
    r.rows_total = r.cells_transformed = r.pii_columns = r.transformed_columns = 0;
    r.fk_relations = r.fk_links_verified = r.fk_orphans_before = r.fk_orphans_after = 0;
    r.residual_leaks = r.inline_redactions = r.comment_redactions = r.metadata_warnings = 0;
    r.unclassified_text_columns = r.unclassified_string_columns = r.key_values_permuted = r.unique_guards = r.names_collision_avoided = 0;
    r.verify_pass = false; r.ok = false; r.error.clear();
}

// returns 0 = full success, 2 = residual leaks (retry may help), 1 = hard failure
static int sanitize_attempt(EngineCtx& ctx, const std::string& input, Dialect d, std::string& output, Report& r, std::vector<std::string>& residual_values) {
    Schema& sc = ctx.sc; reset_attempt(ctx, r); residual_values.clear();
    const std::string& s = input; output.clear(); output.reserve(s.size() + s.size() / 8 + 1024);
    auto refs = build_fk_refs(ctx); FkAudit before; before.parent.resize(sc.fks.size()); before.child.resize(sc.fks.size());
    std::vector<unsigned long long> rows_before(sc.tables.size(), 0);
    std::string err;

    auto process_row = [&](int ti, const std::vector<int>& cols, std::vector<Cell>& cells, bool copy, std::string* copy_line, bool& any_changed) {
        audit_row(ctx, ti, cols, cells, refs, before);
        for (size_t k = 0; k < cells.size(); ++k) {
            int ci = cols[k]; Column& col = sc.tables[ti].cols[ci];
            Cell origc = cells[k]; TOut to;
            if (dv_debug() && (r.cells_transformed < 5 || r.cells_transformed % 5000 == 0)) DVDBG("cell ti=%d ci=%d rule=%s raw=%.40s", ti, ci, col.rule.c_str(), origc.raw.c_str());
            transform_cell(ctx, ti, ci, origc, to);
            if (to.changed) {
                ++col.rows_changed; ++r.cells_transformed; any_changed = true;
                if (copy) {
                    if (to.is_str) { Cell nc; nc.kind = Cell::Str; nc.val = to.text; std::string esc; copy_escape(to.text, esc); nc.raw = esc; cells[k] = nc; }
                    else if (to.is_null) { Cell nc; nc.kind = Cell::Null; nc.raw = "\\N"; cells[k] = nc; }
                    else { Cell nc; nc.kind = Cell::Num; nc.val = to.text; nc.raw = to.text; cells[k] = nc; }
                } else {
                    if (to.is_str) cells[k].raw = sql_escape_string(to.text, d);
                    else if (to.is_null) cells[k].raw = "NULL";
                    else cells[k].raw = to.text;
                    cells[k].val = to.text;
                }
            }
        }
        (void)copy_line;
    };

    bool walk_ok = walk_statements(s, d, [&](const Stmt& st) -> bool {
        bool had_semi = st.end > st.text_end && st.text_end < s.size() && s[st.text_end] == ';';
        if (st.copy) {
            int ti = -1; std::string tname; std::vector<int> cidx;
            if (!parse_copy_header(s, st, d, sc, ti, tname, cidx, err)) return false;
            std::string hdr = s.substr(st.start, st.text_end - st.start); uint64_t dummy = 0; hdr = scrub_comments_in_raw(ctx, hdr, d, dummy);
            output += hdr; output += ";\n";
            size_t p = st.copy_data_start, de = st.copy_data_end;
            while (p < de) {
                size_t le = p; while (le < de && s[le] != '\n') ++le;
                size_t l2 = le; if (l2 > p && s[l2-1] == '\r') --l2;
                std::vector<Cell> cells; size_t fs = p;
                for (size_t k = p; k <= l2; ++k) {
                    if (k == l2 || s[k] == '\t') {
                        std::string raw = s.substr(fs, k - fs); Cell c;
                        if (raw == "\\N") { c.kind = Cell::Null; c.raw = raw; c.val = ""; }
                        else { c.kind = Cell::Str; c.raw = raw; copy_unescape(raw, c.val); }
                        cells.push_back(c); fs = k + 1;
                    }
                }
                if (cells.size() != cidx.size()) { err = "COPY row field count mismatch in table " + tname + " (" + std::to_string(cells.size()) + " vs " + std::to_string(cidx.size()) + ")"; return false; }
                bool any = false; process_row(ti, cidx, cells, true, nullptr, any);
                for (size_t k = 0; k < cells.size(); ++k) { if (k) output += '\t'; output += cells[k].raw; }
                output += '\n';
                ++sc.tables[ti].rows_before; ++rows_before[ti];
                p = le < de ? le + 1 : de;
            }
            sc.tables[ti].copies++;
            output += "\\.\n";
            return true;
        }
        if (st.keyword == "INSERT" || st.keyword == "REPLACE") {
            InsertView v;
            if (!parse_insert(sc, s, st.start, st.text_end, d, v, err, true)) return false;
            std::string prefix = s.substr(st.start, v.prefix_end - st.start); uint64_t dummy = 0; prefix = scrub_comments_in_raw(ctx, prefix, d, dummy);
            output += prefix;
            for (uint64_t t = 0; t < v.ntuples; ++t) {
                size_t off = v.tuple_offsets[t];
                std::vector<Cell> cells(v.cells.begin() + off, v.cells.begin() + off + v.cols.size());
                bool any = false; process_row(v.table, v.cols, cells, false, nullptr, any);
                if (t) output += ",\n";
                output += '(';
                for (size_t k = 0; k < cells.size(); ++k) { if (k) output += ','; output += cells[k].raw; }
                output += ')';
                ++sc.tables[v.table].rows_before; ++rows_before[v.table];
            }
            sc.tables[v.table].inserts++;
            std::string suffix = s.substr(v.suffix_start, st.text_end - v.suffix_start); output += suffix; if (had_semi) output += ';';
            return true;
        }
        std::string raw = s.substr(st.start, st.text_end - st.start);
        if (st.keyword == "CREATE") {
            std::string tn = create_table_name(raw, d); int ti = tn.empty() ? -1 : sc.find(tn);
            if (ti >= 0) { unsigned long long mx = 0; for (size_t c = 0; c < sc.tables[ti].cols.size(); ++c) if (sc.tables[ti].cols[c].rule == "FPE") mx = std::max(mx, ctx.cm[ctx.base[ti] + (int)c].out_max); if (mx > 0) raw = rewrite_auto_increment(raw, mx + 1); }
        } else if (st.keyword == "SELECT") {
            raw = rewrite_setval(raw, ctx);
        }
        raw = scrub_comments_in_raw(ctx, raw, d, ctx.comment_redactions);
        uint64_t em = count_emails_in_text(raw); if (em) { r.metadata_warnings += em; r.warnings.push_back("non-data SQL/metadata contains an email-like literal that was not rewritten"); }
        output += raw; if (had_semi) output += ';';
        return true;
    }, &err);
    DVDBG("rewrite pass done out=%zu", output.size());
    if (!walk_ok || !err.empty()) { r.error = err.empty() ? "statement parse error" : err; return 1; }

    // ------------------------- independent verification pass -------------------------
    FkAudit after; after.parent.resize(sc.fks.size()); after.child.resize(sc.fks.size());
    std::vector<unsigned long long> rows_after(sc.tables.size(), 0);
    uint64_t residual = 0;
    std::string verr;
    bool vok = iterate_rows(output, sc, d, [&](const DataRow& row) -> bool {
        if (row.table < 0) return true;
        ++rows_after[row.table];
        audit_row(ctx, row.table, row.cols, row.cells, refs, after);
        for (size_t k = 0; k < row.cells.size(); ++k) {
            const Cell& c = row.cells[k]; if (c.kind == Cell::Null) continue; int ci = row.cols[k]; const Column& col = sc.tables[row.table].cols[ci];
            if (col.rule == "INLINE") {
                uint64_t hits = 0; if (c.kind == Cell::Str) scrub_inline_text(ctx, c.val, hits);
                if (hits) { residual += hits; residual_values.push_back(c.kind == Cell::Str ? c.val : c.raw); }
            } else if (is_global_rule(col.rule)) {
                uint64_t fp = fp_of(ctx, col.rule, c.kind == Cell::Str ? c.val : c.raw);
                auto it = ctx.orig_fp.find(col.rule);
                if (it != ctx.orig_fp.end() && it->second.count(fp)) { ++residual; residual_values.push_back(c.kind == Cell::Str ? c.val : c.raw); }
            }
        }
        return true;
    }, verr, true);
    DVDBG("verify pass done residual=%llu", (unsigned long long)residual);
    if (!vok) { r.error = "verification parse failed: " + verr; return 1; }

    std::vector<unsigned long long> links_b, links_a;
    auto ob = compute_orphans(before, &links_b), oa = compute_orphans(after, &links_a);
    bool hard_fail = false;
    for (size_t t = 0; t < sc.tables.size(); ++t) {
        if (rows_before[t] != rows_after[t]) { r.error = "row count mismatch after rewrite in table " + sc.tables[t].name + " (" + std::to_string(rows_before[t]) + " -> " + std::to_string(rows_after[t]) + ")"; hard_fail = true; }
        sc.tables[t].rows = rows_after[t]; sc.tables[t].rows_before = rows_before[t];
    }
    for (size_t f = 0; f < sc.fks.size(); ++f) {
        FKReport fr; const FK& fk = sc.fks[f]; fr.child = fk.child; fr.parent = fk.parent; fr.child_cols = fk.child_cols; fr.parent_cols = fk.parent_cols;
        fr.orphans_before = ob[f]; fr.orphans_after = oa[f]; fr.nonnull_links = links_a[f]; fr.preserved = (oa[f] <= ob[f] && links_a[f] == links_b[f]);
        if (!fr.preserved) { r.error = "referential integrity regression in FK " + fk.child + " -> " + fk.parent; hard_fail = true; }
        r.fks.push_back(fr); r.fk_orphans_before += ob[f]; r.fk_orphans_after += oa[f]; r.fk_links_verified += links_a[f];
    }
    r.residual_leaks = residual;
    if (hard_fail) return 1;
    if (residual > 0) { r.error = "residual leak audit failed on this attempt"; return 2; }
    r.fk_relations = sc.fks.size();

    // ------------------------- report assembly -------------------------
    r.key_values_permuted = r.cells_transformed; // refined below by rule type
    uint64_t keyvals = 0; r.pii_columns = 0; r.transformed_columns = 0; r.unclassified_string_columns = 0; r.unclassified_text_columns = 0;
    for (auto& tb : sc.tables) {
        TableReport tr; tr.name = tb.name; tr.rows = tb.rows; tr.rows_before = tb.rows_before; tr.inserts = tb.inserts; tr.copies = tb.copies; tr.pk = tb.pk;
        for (size_t c = 0; c < tb.cols.size(); ++c) {
            Column& col = tb.cols[c]; ColumnReport cr; cr.name = col.name; cr.type = col.raw_type; cr.category = col.category; cr.rule = col.rule; cr.domain = col.domain; cr.rows_changed = col.rows_changed;
            cr.sensitive = col.sensitive; cr.transformed = col.transformed || col.rows_changed > 0; cr.unique_member = col.is_unique || col.is_pk || col.is_fk;
            if (col.sensitive && col.rule != "FPE" && col.rule != "TOKEN_KEY") ++r.pii_columns;
            if (col.transformed || col.rule == "FPE" || col.rule == "TOKEN_KEY") ++r.transformed_columns;
            if (col.rule == "FPE" || col.rule == "TOKEN_KEY") keyvals += col.rows_changed;
            if (col.kind == Column::Str && col.rule == "KEEP") { ++r.unclassified_string_columns; if (col.inline_text) ++r.unclassified_text_columns; }
            tr.columns.push_back(cr);
        }
        r.tables.push_back(tr); r.rows_total += tr.rows;
    }
    r.key_values_permuted = keyvals;
    r.inline_redactions = ctx.inline_redactions; r.comment_redactions = ctx.comment_redactions;
    r.unique_guards = ctx.guards; r.names_collision_avoided = ctx.names_avoided;
    for (auto& kv : ctx.dstate) { auto it = ctx.cm.end(); (void)it; (void)kv; }
    {
        std::set<std::string> dset;
        for (size_t t = 0; t < sc.tables.size(); ++t) for (size_t c = 0; c < sc.tables[t].cols.size(); ++c) { auto& m = ctx.cm[ctx.base[t] + (int)c]; if (!m.domain_short.empty() && (sc.tables[t].cols[c].rule == "FPE" || sc.tables[t].cols[c].rule == "TOKEN_KEY")) dset.insert(m.domain_short); }
        r.domains.assign(dset.begin(), dset.end());
    }
    if (r.unclassified_string_columns) r.warnings.push_back(std::to_string(r.unclassified_string_columns) + " string column(s) were not classified as PII and were kept unchanged; review them or add explicit rules (scope limitation).");
    r.input_sha256 = sha256_hex(s); r.output_sha256 = sha256_hex(output); r.input_bytes = s.size(); r.output_bytes = output.size(); r.dialect = d == Dialect::Postgres ? "postgresql" : "mysql";
    r.verify_pass = true; r.ok = true; return 0;
}

} // anonymous namespace

// ---------------------------------------------------------------------------
// Schema collection, sampling, public pipeline
// ---------------------------------------------------------------------------
static std::vector<std::string> global_rules() {
    return {"EMAIL","FIRST_NAME","LAST_NAME","FULL_NAME","PHONE","ADDRESS","CITY","POSTAL","IBAN","CARD","SSN","IP","SECRET","USERNAME"};
}
static Dialect detect_dialect(const std::string& s) {
    size_t probe = std::min<size_t>(s.size(), 65536);
    std::string head = lower(s.substr(0, probe));
    if (head.find("postgresql database dump") != std::string::npos || head.find("pg_catalog.setval") != std::string::npos ||
        head.find("pg_catalog.set_config") != std::string::npos || head.find("from stdin;") != std::string::npos ||
        head.find("owner to ") != std::string::npos) return Dialect::Postgres;
    if (head.find("mysql dump") != std::string::npos || head.find("mariadb dump") != std::string::npos || head.find("/*!40") != std::string::npos) return Dialect::MySQL;
    if (s.find("\nCOPY ") != std::string::npos) return Dialect::Postgres;
    return Dialect::MySQL;
}
// Fail-closed syntactic validation for CREATE TABLE: must name a table, open a balanced
// column list, and the list must contain at least one definition. (Real dumps always do.)
static bool validate_create_statement(const std::string& s, const Stmt& st, Dialect d, std::string& err) {
    auto ts = lex_sql(s, st.start, st.text_end, d);
    if (ts.empty() || kw(ts[0]) != "CREATE") return true;
    size_t i = 1;
    while (i < ts.size()) {
        std::string k = kw(ts[i]);
        if (k == "TABLE") break;
        if (k == "OR" || k == "REPLACE" || k == "TEMPORARY" || k == "TEMP" || k == "UNLOGGED" || k == "GLOBAL" || k == "LOCAL") ++i;
        else return true; // e.g. CREATE INDEX / CREATE FUNCTION: not a table definition
    }
    if (i >= ts.size()) return true;
    ++i;
    if (i + 1 < ts.size() && kw(ts[i]) == "IF" && kw(ts[i+1]) == "NOT") { i += 2; if (i < ts.size() && kw(ts[i]) == "EXISTS") ++i; }
    std::string tname;
    if (!parse_qualified(ts, i, ts.size(), tname) || tname.empty()) { err = "CREATE TABLE without a table name"; return false; }
    if (i < ts.size() && kw(ts[i]) == "PARTITION" && i + 1 < ts.size() && kw(ts[i+1]) == "OF") return true; // inherits columns from parent
    if (i >= ts.size() || !(ts[i].sym && ts[i].s == "(")) { err = "CREATE TABLE without a column list: " + tname; return false; }
    int depth = 0; bool closed = false, has_item = false;
    for (size_t p = i; p < ts.size(); ++p) {
        if (ts[p].sym && ts[p].s == "(") { ++depth; continue; }
        if (ts[p].sym && ts[p].s == ")") {
            --depth;
            if (depth < 0) { err = "unbalanced parentheses in CREATE TABLE " + tname; return false; }
            if (depth == 0) { closed = true; break; }
            continue;
        }
        if (depth >= 1) has_item = true;
    }
    if (!closed || depth != 0) { err = "unbalanced parentheses in CREATE TABLE " + tname; return false; }
    if (!has_item) { err = "CREATE TABLE has an empty column list: " + tname; return false; }
    return true;
}
static bool build_schema(Schema& sc, const std::string& s, Dialect d, std::string& err, int& ddl_count) {
    ddl_count = 0; sc = Schema();
    bool ok = walk_statements(s, d, [&](const Stmt& st) -> bool {
        if (st.copy) return true;
        if (st.keyword == "CREATE" || st.keyword == "ALTER") {
            // Only statements that really declare schema objects are parsed.
            if (st.keyword == "ALTER" && !contains_ci(s, st.start, st.text_end, "TABLE")) return true;
            if (st.keyword == "CREATE" && !contains_ci(s, st.start, st.text_end, "TABLE")) return true;
            if (st.keyword == "CREATE" && !validate_create_statement(s, st, d, err)) return false;
            parse_ddl(sc, s, st, d); ++ddl_count;
        }
        return true;
    }, &err);
    return ok && err.empty();
}
static bool sample_columns(Schema& sc, const std::string& s, Dialect d, std::string& err) {
    const size_t CAP = 64;
    bool ok = iterate_rows(s, sc, d, [&](const DataRow& row) -> bool {
        Table& tb = sc.tables[row.table];
        for (size_t k = 0; k < row.cols.size() && k < row.cells.size(); ++k) {
            const Cell& c = row.cells[k]; if (c.kind == Cell::Null) continue;
            Column& col = tb.cols[row.cols[k]];
            if (col.samples.size() < CAP) col.samples.push_back(c.kind == Cell::Str ? c.val : c.raw);
        }
        return true;
    }, err, true);
    return ok;
}
static std::string hex_of(const uint8_t* p, size_t n) {
    static const char* H = "0123456789abcdef"; std::string o; o.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) { o += H[p[i] >> 4]; o += H[p[i] & 15]; }
    return o;
}

bool sanitize(const std::string& input, const std::string& passphrase, int kdf_iters,
              std::string& output, Report& report, std::string& html) {
    Report r; output.clear();
    if (input.empty()) { r.error = "input is empty"; report = r; html = report_html(r); return false; }
    if (input.find('\0') != std::string::npos) { r.error = "input contains NUL bytes (binary or mis-encoded dump); refusing fail-closed"; report = r; html = report_html(r); return false; }
    if (input.size() > (size_t)1024 * 1024 * 1024) { r.error = "input exceeds the 1 GiB in-memory limit"; report = r; html = report_html(r); return false; }
    int iters = kdf_iters; if (iters < 1) iters = 1; if (iters > 4000000) iters = 4000000;
    EngineCtx ctx;
    ctx.master = pbkdf2_hmac_sha256(passphrase, "dumpveil/v1/master-key", iters, 32);
    { auto kh = ctx_hmac(ctx, "key-id"); ctx.key_id = hex_of(kh.data(), 6); }
    r.kdf_iterations = iters; r.key_id = ctx.key_id;

    Dialect d = detect_dialect(input);
    std::string err; int ddl = 0;
    if (!build_schema(ctx.sc, input, d, err, ddl)) { r.error = "SQL parse error: " + err; report = r; html = report_html(r); return false; }
    if (ctx.sc.tables.empty()) {
        Dialect d2 = (d == Dialect::MySQL) ? Dialect::Postgres : Dialect::MySQL;
        Schema sc2; int ddl2 = 0; std::string err2;
        if (build_schema(sc2, input, d2, err2, ddl2) && !sc2.tables.empty()) { ctx.sc = sc2; d = d2; ddl = ddl2; }
        else { r.error = "no CREATE TABLE statements found; refusing to pass through a schema-less dump"; r.dialect = d == Dialect::Postgres ? "postgresql" : "mysql"; report = r; html = report_html(r); return false; }
    }
    r.dialect = d == Dialect::Postgres ? "postgresql" : "mysql";
    DVDBG("schema ok tables=%zu fks=%zu", ctx.sc.tables.size(), ctx.sc.fks.size());
    if (!sample_columns(ctx.sc, input, d, err)) { r.error = "data parse error (fail-closed): " + err; report = r; html = report_html(r); return false; }
    DVDBG("samples ok");
    for (auto& tb : ctx.sc.tables) for (auto& col : tb.cols) classify_column(tb, col);
    if (!prepare_context(ctx, err)) { r.error = err; report = r; html = report_html(r); return false; }
    DVDBG("context ok cm=%zu", ctx.cm.size());

    std::string out; Report rep; std::vector<std::string> residual_values;
    int rc = 2;
    for (int attempt = 1; attempt <= 5; ++attempt) {
        DVDBG("attempt %d start", attempt);
        rc = sanitize_attempt(ctx, input, d, out, rep, residual_values);
        DVDBG("attempt %d rc=%d err=%s resid=%zu", attempt, rc, rep.error.c_str(), residual_values.size());
        rep.attempts = attempt; rep.kdf_iterations = iters; rep.key_id = ctx.key_id;
        if (rc == 0) { output.swap(out); report = rep; html = report_html(report); return true; }
        if (rc == 1) {
            if (rep.error.empty()) rep.error = "sanitization failed";
            output.clear(); report = rep; html = report_html(report); return false;
        }
        // rc == 2: residual collision with an original value; block every offending output and retry deterministically.
        auto rules = global_rules();
        for (auto& rv : residual_values) for (auto& rl : rules) ctx.blocked_fp[rl].insert(fp_of(ctx, rl, rv));
        output.clear();
    }
    report = rep; report.attempts = 5;
    if (report.error.empty()) report.error = "residual leak audit did not converge";
    html = report_html(report);
    return false;
}

bool scan_only(const std::string& input, Report& report) {
    Report r; r.ok = false;
    if (input.empty()) { r.error = "input is empty"; report = r; return false; }
    if (input.find('\0') != std::string::npos) { r.error = "input contains NUL bytes (binary or mis-encoded dump); refusing fail-closed"; report = r; return false; }
    EngineCtx ctx;
    ctx.master.assign(32, 0);
    Dialect d = detect_dialect(input); std::string err; int ddl = 0;
    if (!build_schema(ctx.sc, input, d, err, ddl)) { r.error = "SQL parse error: " + err; report = r; return false; }
    if (ctx.sc.tables.empty()) {
        Dialect d2 = (d == Dialect::MySQL) ? Dialect::Postgres : Dialect::MySQL; Schema sc2; int ddl2 = 0; std::string err2;
        if (build_schema(sc2, input, d2, err2, ddl2) && !sc2.tables.empty()) { ctx.sc = sc2; d = d2; } else { r.error = "no CREATE TABLE statements found"; report = r; return false; }
    }
    r.dialect = d == Dialect::Postgres ? "postgresql" : "mysql";
    if (!sample_columns(ctx.sc, input, d, err)) { r.error = "data parse error: " + err; report = r; return false; }
    for (auto& tb : ctx.sc.tables) for (auto& col : tb.cols) classify_column(tb, col);
    if (!prepare_context(ctx, err)) { r.error = err; report = r; return false; }
    auto counts = build_fk_refs(ctx); (void)counts;
    for (auto& tb : ctx.sc.tables) {
        TableReport tr; tr.name = tb.name; tr.pk = tb.pk;
        for (auto& col : tb.cols) {
            ColumnReport cr; cr.name = col.name; cr.type = col.raw_type; cr.category = col.category; cr.rule = col.rule; cr.domain = col.domain;
            cr.sensitive = col.sensitive; cr.transformed = col.transformed || col.rule == "FPE" || col.rule == "TOKEN_KEY"; cr.unique_member = col.is_pk || col.is_fk || col.is_unique;
            if (col.sensitive && col.rule != "FPE" && col.rule != "TOKEN_KEY") ++r.pii_columns;
            if (cr.transformed) ++r.transformed_columns;
            if (col.kind == Column::Str && col.rule == "KEEP") { ++r.unclassified_string_columns; if (col.inline_text) ++r.unclassified_text_columns; }
            tr.columns.push_back(cr);
        }
        r.tables.push_back(tr);
    }
    for (auto& fk : ctx.sc.fks) { FKReport fr; fr.child = fk.child; fr.parent = fk.parent; fr.child_cols = fk.child_cols; fr.parent_cols = fk.parent_cols; r.fks.push_back(fr); }
    r.fk_relations = r.fks.size(); r.rows_total = 0; r.input_bytes = input.size(); r.input_sha256 = sha256_hex(input);
    r.verify_pass = false; r.ok = true; report = r; return true;
}

// ---------------------------------------------------------------------------
// Evidence JSON (deterministic: no timestamps, no raw data values)
// ---------------------------------------------------------------------------
static std::string jstr(const std::string& s) {
    std::string o = "\""; o.reserve(s.size() + 2);
    for (unsigned char c : s) {
        switch (c) {
            case '"': o += "\\\""; break; case '\\': o += "\\\\"; break; case '\b': o += "\\b"; break; case '\f': o += "\\f"; break;
            case '\n': o += "\\n"; break; case '\r': o += "\\r"; break; case '\t': o += "\\t"; break;
            default: if (c < 0x20) { char b[8]; snprintf(b, sizeof(b), "\\u%04x", c); o += b; } else o += (char)c;
        }
    }
    o += "\""; return o;
}
static std::string jbool(bool b) { return b ? "true" : "false"; }
static std::string jstrs(const std::vector<std::string>& v) { std::string o = "["; for (size_t i = 0; i < v.size(); ++i) { if (i) o += ", "; o += jstr(v[i]); } o += "]"; return o; }

std::string report_json(const Report& r) {
    std::ostringstream o;
    o << "{\n";
    o << "  \"engine\": \"DumpVeil\",\n  \"engine_version\": " << jstr(r.engine_version) << ",\n";
    o << "  \"ok\": " << jbool(r.ok) << ",\n  \"error\": " << jstr(r.error) << ",\n  \"dialect\": " << jstr(r.dialect) << ",\n";
    o << "  \"input_sha256\": " << jstr(r.input_sha256) << ",\n  \"output_sha256\": " << jstr(r.output_sha256) << ",\n";
    o << "  \"input_bytes\": " << r.input_bytes << ",\n  \"output_bytes\": " << r.output_bytes << ",\n";
    o << "  \"kdf\": \"PBKDF2-HMAC-SHA256\",\n  \"kdf_iterations\": " << r.kdf_iterations << ",\n  \"key_id\": " << jstr(r.key_id) << ",\n";
    o << "  \"verify_pass\": " << jbool(r.verify_pass) << ",\n  \"attempts\": " << r.attempts << ",\n";
    o << "  \"summary\": {\n";
    o << "    \"tables\": " << r.tables.size() << ",\n    \"rows_total\": " << r.rows_total << ",\n    \"cells_transformed\": " << r.cells_transformed << ",\n";
    o << "    \"pii_columns\": " << r.pii_columns << ",\n    \"transformed_columns\": " << r.transformed_columns << ",\n";
    o << "    \"fk_relations\": " << r.fk_relations << ",\n    \"fk_links_verified\": " << r.fk_links_verified << ",\n";
    o << "    \"fk_orphans_before\": " << r.fk_orphans_before << ",\n    \"fk_orphans_after\": " << r.fk_orphans_after << ",\n";
    o << "    \"residual_leaks\": " << r.residual_leaks << ",\n    \"inline_redactions\": " << r.inline_redactions << ",\n    \"comment_redactions\": " << r.comment_redactions << ",\n";
    o << "    \"metadata_warnings\": " << r.metadata_warnings << ",\n    \"key_values_permuted\": " << r.key_values_permuted << ",\n";
    o << "    \"unique_guards\": " << r.unique_guards << ",\n    \"names_collision_avoided\": " << r.names_collision_avoided << ",\n";
    o << "    \"unclassified_string_columns\": " << r.unclassified_string_columns << ",\n    \"unclassified_text_columns\": " << r.unclassified_text_columns << "\n  },\n";
    o << "  \"domains\": " << jstrs(r.domains) << ",\n";
    o << "  \"tables\": [\n";
    for (size_t t = 0; t < r.tables.size(); ++t) {
        const TableReport& tb = r.tables[t];
        o << "    {\"name\": " << jstr(tb.name) << ", \"rows\": " << tb.rows << ", \"inserts\": " << tb.inserts << ", \"copies\": " << tb.copies << ", \"pk\": " << jstrs(tb.pk) << ", \"columns\": [\n";
        for (size_t c = 0; c < tb.columns.size(); ++c) {
            const ColumnReport& cr = tb.columns[c];
            o << "      {\"name\": " << jstr(cr.name) << ", \"type\": " << jstr(cr.type) << ", \"category\": " << jstr(cr.category) << ", \"rule\": " << jstr(cr.rule)
              << ", \"domain\": " << jstr(cr.domain) << ", \"sensitive\": " << jbool(cr.sensitive) << ", \"transformed\": " << jbool(cr.transformed)
              << ", \"unique_member\": " << jbool(cr.unique_member) << ", \"rows_changed\": " << cr.rows_changed << "}" << (c + 1 < tb.columns.size() ? "," : "") << "\n";
        }
        o << "    ]}" << (t + 1 < r.tables.size() ? "," : "") << "\n";
    }
    o << "  ],\n  \"foreign_keys\": [\n";
    for (size_t f = 0; f < r.fks.size(); ++f) {
        const FKReport& fr = r.fks[f];
        o << "    {\"child\": " << jstr(fr.child) << ", \"parent\": " << jstr(fr.parent) << ", \"child_cols\": " << jstrs(fr.child_cols) << ", \"parent_cols\": " << jstrs(fr.parent_cols)
          << ", \"nonnull_links\": " << fr.nonnull_links << ", \"orphans_before\": " << fr.orphans_before << ", \"orphans_after\": " << fr.orphans_after
          << ", \"preserved\": " << jbool(fr.preserved) << "}" << (f + 1 < r.fks.size() ? "," : "") << "\n";
    }
    o << "  ],\n  \"warnings\": " << jstrs(r.warnings) << "\n}\n";
    return o.str();
}

// ---------------------------------------------------------------------------
// Zero-network forensic certificate (inline CSS, no external assets, no raw values)
// ---------------------------------------------------------------------------
static std::string hstr(const std::string& s) {
    std::string o; o.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '&': o += "&amp;"; break; case '<': o += "&lt;"; break; case '>': o += "&gt;"; break;
            case '"': o += "&quot;"; break; case '\'': o += "&#39;"; break; default: o += c;
        }
    }
    return o;
}
std::string report_html(const Report& r) {
    std::ostringstream o;
    bool ok = r.ok && r.verify_pass;
    o << "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">";
    o << "<title>DumpVeil Forensic Certificate " << hstr(r.key_id) << "</title><style>";
    o << ":root{--bg:#0b1020;--panel:#121a31;--line:#24304f;--ink:#e9eefb;--muted:#93a0bf;--ok:#3ddc97;--bad:#ff5d73;--amber:#ffc857;--accent:#7c9cff}";
    o << "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif}";
    o << ".wrap{max-width:1080px;margin:0 auto;padding:36px 22px 60px}h1{font-size:30px;margin:0 0 4px;letter-spacing:-.02em}h2{font-size:18px;margin:34px 0 12px;letter-spacing:-.01em}";
    o << ".brand{display:flex;align-items:center;gap:12px;margin-bottom:26px}.mark{width:38px;height:38px;border-radius:10px;background:linear-gradient(135deg,#7c9cff,#3ddc97);display:grid;place-items:center;color:#0b1020;font-weight:800}";
    o << ".sub{color:var(--muted);font-size:14px}.verdict{display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin:18px 0 8px}";
    o << ".pill{display:inline-block;padding:5px 12px;border-radius:999px;font-weight:700;font-size:13px}.pill.ok{background:rgba(61,220,151,.14);color:var(--ok);border:1px solid rgba(61,220,151,.4)}.pill.bad{background:rgba(255,93,115,.14);color:var(--bad);border:1px solid rgba(255,93,115,.4)}";
    o << ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:18px 0}.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}";
    o << ".card .k{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.08em}.card .v{font-size:24px;font-weight:700;margin-top:2px;font-variant-numeric:tabular-nums}";
    o << ".mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;word-break:break-all}.hash{background:#0d1428;border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin:8px 0}";
    o << "table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow:hidden;font-size:13.5px}th,td{padding:9px 12px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}th{background:#17213c;color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.06em}";
    o << "tr:last-child td{border-bottom:0}.yes{color:var(--ok);font-weight:600}.no{color:var(--muted)}.warn{color:var(--amber)}.tbl-wrap{overflow-x:auto;margin-bottom:10px}details{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:10px 14px;margin-bottom:10px}summary{cursor:pointer;font-weight:600}";
    o << ".foot{margin-top:36px;color:var(--muted);font-size:12.5px}.err{background:rgba(255,93,115,.1);border:1px solid rgba(255,93,115,.45);color:#ffd4da;padding:12px 14px;border-radius:10px;margin:12px 0}";
    o << "@media print{body{background:#fff;color:#111}.card,table,details,.hash{background:#fff;border-color:#ccc}th{background:#eee;color:#333}.sub,.foot,.no{color:#555}}";
    o << "</style></head><body><div class=\"wrap\">";
    o << "<div class=\"brand\"><div class=\"mark\">DV</div><div><h1>DumpVeil Forensic Certificate</h1><div class=\"sub\">Local SQL de-identification evidence record &middot; engine " << hstr(r.engine_version) << " &middot; zero network &middot; zero uploaded bytes</div></div></div>";
    o << "<div class=\"verdict\"><span class=\"pill " << (ok ? "ok" : "bad") << "\">" << (ok ? "VERIFIED &middot; FORENSIC SELF-AUDIT PASSED" : "NOT VERIFIED") << "</span>";
    o << "<span class=\"sub\">Dialect: <b>" << hstr(r.dialect.empty() ? "unknown" : r.dialect) << "</b></span>";
    if (!r.error.empty()) o << "<span class=\"sub\">Reason: <b>" << hstr(r.error) << "</b></span>";
    o << "</div>";
    if (!r.error.empty()) o << "<div class=\"err\"><b>Failure reason:</b> " << hstr(r.error) << "</div>";
    o << "<h2>Provenance</h2><div class=\"hash\"><div class=\"sub\">Input SHA-256 (bytes in: " << r.input_bytes << ")</div><div class=\"mono\">" << (r.input_sha256.empty() ? "-" : hstr(r.input_sha256)) << "</div></div>";
    o << "<div class=\"hash\"><div class=\"sub\">Output SHA-256 (bytes out: " << r.output_bytes << ")</div><div class=\"mono\">" << (r.output_sha256.empty() ? "-" : hstr(r.output_sha256)) << "</div></div>";
    o << "<div class=\"grid\" style=\"margin-top:14px\">";
    o << "<div class=\"card\"><div class=\"k\">Key ID</div><div class=\"v mono\" style=\"font-size:16px;margin-top:8px\">" << hstr(r.key_id.empty() ? "-" : r.key_id) << "</div></div>";
    o << "<div class=\"card\"><div class=\"k\">KDF iterations</div><div class=\"v\">" << r.kdf_iterations << "</div></div>";
    o << "<div class=\"card\"><div class=\"k\">Attempts</div><div class=\"v\">" << r.attempts << "</div></div>";
    o << "<div class=\"card\"><div class=\"k\">Dialect</div><div class=\"v\" style=\"font-size:18px\">" << hstr(r.dialect.empty() ? "-" : r.dialect) << "</div></div></div>";
    o << "<h2>Post-clean audit</h2><div class=\"grid\">";
    o << "<div class=\"card\"><div class=\"k\">Rows preserved</div><div class=\"v\">" << r.rows_total << "</div></div>";
    o << "<div class=\"card\"><div class=\"k\">Cells transformed</div><div class=\"v\">" << r.cells_transformed << "</div></div>";
    o << "<div class=\"card\"><div class=\"k\">PII columns</div><div class=\"v\">" << r.pii_columns << "</div></div>";
    o << "<div class=\"card\"><div class=\"k\">Keys permuted</div><div class=\"v\">" << r.key_values_permuted << "</div></div>";
    o << "<div class=\"card\"><div class=\"k\">FK links verified</div><div class=\"v\">" << r.fk_links_verified << "</div></div>";
    o << "<div class=\"card\"><div class=\"k\">FK orphans before &rarr; after</div><div class=\"v\">" << r.fk_orphans_before << " &rarr; " << r.fk_orphans_after << "</div></div>";
    o << "<div class=\"card\"><div class=\"k\">Residual leaks</div><div class=\"v\">" << r.residual_leaks << "</div></div>";
    o << "<div class=\"card\"><div class=\"k\">Inline / comment redactions</div><div class=\"v\">" << r.inline_redactions << " / " << r.comment_redactions << "</div></div></div>";
    o << "<div class=\"sub\">Checks executed by the independent verification pass: row-count parity per table, foreign-key closure (no new orphans, identical non-NULL link count), residual-original fingerprint scan, inline PII pattern re-scan, and SQL re-parse of the entire output.</div>";

    if (!r.fks.empty()) {
        o << "<h2>Referential integrity (" << r.fks.size() << " relations)</h2><div class=\"tbl-wrap\"><table><thead><tr><th>Child</th><th>Parent</th><th>Links</th><th>Orphans before</th><th>Orphans after</th><th>Status</th></tr></thead><tbody>";
        for (auto& f : r.fks) {
            o << "<tr><td class=\"mono\">" << hstr(f.child) << "(" << hstr(join(f.child_cols, ", ")) << ")</td><td class=\"mono\">" << hstr(f.parent) << "(" << hstr(join(f.parent_cols, ", ")) << ")</td><td>" << f.nonnull_links << "</td><td>" << f.orphans_before << "</td><td>" << f.orphans_after << "</td><td>" << (f.preserved ? "<span class=\"yes\">preserved</span>" : "<span class=\"warn\">failed</span>") << "</td></tr>";
        }
        o << "</tbody></table></div>";
    }
    o << "<h2>Column classification (" << r.tables.size() << " tables)</h2>";
    for (auto& tb : r.tables) {
        o << "<details" << (r.tables.size() <= 6 ? " open" : "") << "><summary>" << hstr(tb.name) << " &middot; " << tb.rows << " rows";
        if (!tb.pk.empty()) o << " &middot; PK(" << hstr(join(tb.pk, ", ")) << ")";
        o << "</summary><div class=\"tbl-wrap\"><table><thead><tr><th>Column</th><th>Type</th><th>Category</th><th>Rule</th><th>Domain</th><th>Rows changed</th></tr></thead><tbody>";
        for (auto& cr : tb.columns) {
            o << "<tr><td class=\"mono\">" << hstr(cr.name) << "</td><td>" << hstr(cr.type) << "</td><td>" << hstr(cr.category) << "</td><td>" << (cr.rule == "KEEP" ? "<span class=\"no\">KEEP</span>" : "<b>" + hstr(cr.rule) + "</b>") << "</td><td class=\"mono\">" << hstr(cr.domain) << "</td><td>" << cr.rows_changed << "</td></tr>";
        }
        o << "</tbody></table></div></details>";
    }
    if (!r.domains.empty()) { o << "<h2>Unified key domains (" << r.domains.size() << ")</h2><div class=\"hash mono\">"; for (size_t i = 0; i < r.domains.size(); ++i) { if (i) o << "<br>"; o << hstr(r.domains[i]); } o << "</div>"; }
    if (!r.warnings.empty()) { o << "<h2>Scope &amp; warnings</h2><ul>"; for (auto& w : r.warnings) o << "<li>" << hstr(w) << "</li>"; o << "</ul>"; }
    o << "<div class=\"foot\"><b>Honest scope.</b> PII classification is heuristic (column names, types and value patterns): review the column list and the evidence JSON before sharing any output. Key remapping is a deterministic local format-preserving permutation, not a legal anonymisation certification (GDPR, HIPAA or any other regulation) and not a FIPS-validated cryptographic module. This certificate is a local self-audit generated by DumpVeil from the produced output file. It contains metadata and digests only: no original or transformed field values are embedded. Deterministic output: the same input, passphrase and iteration count reproduce byte-identical SQL and digests. Keep the passphrase safe; anyone holding it can reproduce the substitution mapping for keys permuted by this run, but the mapping is never stored in the output.</div>";
    o << "</div></body></html>\n";
    return o.str();
}

} // namespace dv
