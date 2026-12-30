#pragma once
/*
 * ==============================================================================
 * RUDRA-SAT-APEX v6.0 (STAGE A) — UNIFIED SOVEREIGN FORMAL VERIFICATION ENGINE
 * ==============================================================================
 * Pure C++20, zero external dependencies (-O3 -march=native -fopenmp -std=c++20).
 *
 * 6 Integrated State-of-the-Art Engines:
 *   1. Kissat-4 / CaDiCaL-2 Class CDCL Core:
 *        - Flat 32-bit Arena Clause Allocator + Inline Binary Watchers
 *        - 2-Watched Literals with Blocking Literals
 *        - 1-UIP Conflict Analysis + Recursive Clause Minimization + OTFS
 *        - Dual Focused/Stable Mode Switching (EVSIDS + VMTF, Glucose EMA + Luby)
 *        - 3-Tier LBD Clause DB (Core / Mid / Local) + Target Phases & Rephasing
 *   2. Bidirectional CDCL <-> ProbSAT/NuWLS + Higher-Order Tensor-SBM Hybrid:
 *        - Fast clause-weighted ProbSAT/WalkSAT + continuous-phase SBM scout
 *        - Feeds lowest-unsat target phases & conflict bumps into CDCL
 *        - Receives CDCL root units & learned glue clauses
 *   3. Crypto-Crusher GF(2) XOR Detection + AVX2 Bitset Gauss-Jordan Engine:
 *        - Automatic CNF -> XOR parity gate extractor (up to 6-var XORs + equivs)
 *        - AVX2 256-bit VPXOR packed-word Gauss-Jordan elimination over GF(2)
 *        - Sound GF(2) linear-algebraic UNSAT certificate (independently verified!)
 *   4. Industrial Inprocessing Pipeline (with LIFO Reconstruction Stack):
 *        - Equivalent Literal Substitution (Tarjan SCC on binary graph)
 *        - Forward/Backward Subsumption & Self-Subsuming Resolution
 *        - Bounded Variable Elimination (BVE / SatELite)
 *        - Clause Vivification & Failed Literal Probing
 *        - Structured Bounded Variable Addition (SBVA)
 *   5. Zero-Trust Proof & Verification Engine:
 *        - Live DRAT Proof Logger + Built-In Clean-Room Offline DRAT Verifier
 *        - Clean-Room GF(2) XOR UNSAT Proof Verifier
 *        - Clean-Room Original-CNF SAT Model Verifier (0 tolerance)
 *        - BAM #5 FIPS 180-4 SHA-256 Cryptographic Seal + .cnf.gz Loader
 *   6. MallobSat-Inspired OpenMP Cooperative Parallel Portfolio:
 *        - Diversified CDCL + GF(2) XOR + SBVA + SLS/SBM Scout workers
 *        - Sublinear LBD-filtered deduplicated clause-sharing ring
 * ==============================================================================
 */

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <numeric>
#include <random>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#if defined(__AVX2__) || defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#endif

#if defined(_OPENMP)
#include <omp.h>
#endif

#if defined(__unix__) || defined(__APPLE__)
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "rudra_sha256.hpp"

namespace rudra {
namespace sat_apex {

// ============================================================================
// CORE LITERAL & CNF DATA STRUCTURES
// ============================================================================
static constexpr uint32_t INVALID_LIT  = 0xFFFFFFFFu;
static constexpr uint32_t INVALID_CREF = 0xFFFFFFFFu;
static constexpr uint32_t BINARY_TAG   = 0x80000000u; // High bit marks inline binary watcher
static constexpr uint32_t REASON_NONE  = 0xFFFFFFFFu;
static constexpr uint32_t REASON_BIN   = 0x80000000u; // Low 31 bits = other literal

inline constexpr uint32_t mk_lit(uint32_t var, bool neg = false) noexcept {
    return (var << 1u) | (neg ? 1u : 0u);
}
inline constexpr uint32_t lit_var(uint32_t lit) noexcept { return lit >> 1u; }
inline constexpr bool     lit_sign(uint32_t lit) noexcept { return (lit & 1u) != 0u; }
inline constexpr uint32_t lit_neg(uint32_t lit) noexcept { return lit ^ 1u; }

inline int lit_to_dimacs(uint32_t lit) noexcept {
    int v = static_cast<int>(lit_var(lit)) + 1;
    return lit_sign(lit) ? -v : v;
}

inline bool parse_dimacs_int(const std::string& s, int& out_v) noexcept {
    if (s.empty()) return false;
    size_t i = 0;
    bool neg = false;
    if (s[0] == '-') { neg = true; i = 1; }
    else if (s[0] == '+') { i = 1; }
    if (i >= s.size()) return false;
    uint64_t val = 0;
    for (; i < s.size(); ++i) {
        char c = s[i];
        if (c < '0' || c > '9') return false;
        val = val * 10ULL + static_cast<uint64_t>(c - '0');
        if (val > 50000000ULL) return false;
    }
    int signed_v = static_cast<int>(val);
    out_v = neg ? -signed_v : signed_v;
    return true;
}

inline uint32_t dimacs_to_lit(int d) noexcept {
    uint32_t v = static_cast<uint32_t>(d > 0 ? (d - 1) : (-d - 1));
    return mk_lit(v, d < 0);
}

enum class SatStatus {
    SAT,
    UNSAT,
    UNKNOWN_TIMEOUT
};

inline const char* sat_status_str(SatStatus s) noexcept {
    switch (s) {
        case SatStatus::SAT:             return "SAT_PROVEN";
        case SatStatus::UNSAT:           return "UNSAT_PROVEN";
        case SatStatus::UNKNOWN_TIMEOUT: return "UNKNOWN_TIMEOUT";
    }
    return "UNKNOWN";
}

struct CnfFormula {
    uint32_t num_vars = 0;
    std::vector<std::vector<uint32_t>> clauses;
    std::string source_name = "inline";

    size_t num_clauses() const noexcept { return clauses.size(); }

    size_t total_literals() const noexcept {
        size_t t = 0;
        for (const auto& c : clauses) t += c.size();
        return t;
    }

    // Independent zero-trust model checker against original unmodified clauses
    bool verify_model(const std::vector<int8_t>& model, size_t& unsat_count_out) const {
        unsat_count_out = 0;
        for (const auto& c : clauses) {
            bool sat = false;
            for (uint32_t lit : c) {
                uint32_t v = lit_var(lit);
                int8_t mv = (v < model.size()) ? model[v] : 0;
                if ((lit_sign(lit) && mv < 0) || (!lit_sign(lit) && mv > 0)) {
                    sat = true;
                    break;
                }
            }
            if (!sat) unsat_count_out++;
        }
        return unsat_count_out == 0;
    }

    std::string compute_sha256() const {
        rudra::sovereign::Sha256 h;
        std::ostringstream hdr;
        hdr << "CNF|" << num_vars << "|" << clauses.size() << "|";
        std::string hs = hdr.str();
        h.update(reinterpret_cast<const uint8_t*>(hs.data()), hs.size());
        for (const auto& c : clauses) {
            for (uint32_t lit : c) {
                int d = lit_to_dimacs(lit);
                h.update(reinterpret_cast<const uint8_t*>(&d), sizeof(d));
            }
            int z = 0;
            h.update(reinterpret_cast<const uint8_t*>(&z), sizeof(z));
        }
        return h.hexdigest();
    }
};

// ============================================================================
// SAFE ZERO-DEPENDENCY DIMACS .cnf & .cnf.gz LOADER
// ============================================================================
namespace detail {

inline bool decompress_gz_safe(const std::string& path, std::string& out_data, std::string& err) {
#if defined(__unix__) || defined(__APPLE__)
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        err = "pipe() failed during .cnf.gz decompression";
        return false;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        err = "fork() failed during .cnf.gz decompression";
        return false;
    }
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[1]);
        const char* argv[] = {"gzip", "-dc", "--", path.c_str(), nullptr};
        execvp("gzip", const_cast<char* const*>(argv));
        _exit(127);
    }
    close(pipefd[1]);
    out_data.clear();
    char buf[32768];
    ssize_t n = 0;
    while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
        out_data.append(buf, static_cast<size_t>(n));
    }
    close(pipefd[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        err = "gzip decompression failed for: " + path;
        return false;
    }
    return true;
#else
    (void)path; (void)out_data;
    err = ".cnf.gz decompression requires POSIX gzip";
    return false;
#endif
}

inline bool parse_dimacs_stream(std::istream& in, CnfFormula& out, std::string& err) {
    out.num_vars = 0;
    out.clauses.clear();
    std::string line;
    std::vector<uint32_t> cur;
    bool has_header = false;
    uint32_t max_var = 0;

    auto flush_clause = [&]() {
        out.clauses.push_back(cur);
        cur.clear();
    };

    while (std::getline(in, line)) {
        size_t i = 0;
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r')) ++i;
        if (i >= line.size() || line[i] == 'c') continue;
        if (line[i] == '%') break;
        if (line[i] == 'p') {
            std::istringstream ss(line.substr(i));
            std::string p_tok, fmt;
            uint32_t nv = 0;
            size_t nc = 0;
            if (!(ss >> p_tok >> fmt >> nv >> nc) || p_tok != "p" || fmt != "cnf") {
                err = "Invalid DIMACS CNF header (expected 'p cnf <vars> <clauses>')";
                return false;
            }
            out.num_vars = nv;
            out.clauses.reserve(nc);
            has_header = true;
            continue;
        }
        // Parse integer tokens from clause line (fast manual parser)
        const char* ptr = line.c_str() + i;
        while (*ptr) {
            while (*ptr == ' ' || *ptr == '\t' || *ptr == '\r' || *ptr == '\n') ++ptr;
            if (!*ptr || *ptr == 'c' || *ptr == '%') break;
            bool neg = false;
            if (*ptr == '-') { neg = true; ++ptr; }
            else if (*ptr == '+') { ++ptr; }
            if (*ptr < '0' || *ptr > '9') {
                while (*ptr && *ptr != ' ' && *ptr != '\t') ++ptr;
                continue;
            }
            uint64_t val = 0;
            while (*ptr >= '0' && *ptr <= '9') {
                const uint64_t digit = static_cast<uint64_t>(*ptr - '0');
                if (val > (50000000u - digit) / 10u) {
                    err = "Variable index out of supported range";
                    return false;
                }
                val = val * 10u + digit;
                ++ptr;
            }
            if (val == 0) {
                flush_clause();
            } else {
                uint32_t v = static_cast<uint32_t>(val);
                if (v > max_var) max_var = v;
                cur.push_back(mk_lit(v - 1u, neg));
            }
        }
    }
    if (!cur.empty()) {
        err = "Unterminated trailing clause at EOF (missing terminating '0')";
        return false;
    }
    if (!has_header || max_var > out.num_vars) out.num_vars = std::max(out.num_vars, max_var);
    if (out.num_vars == 0 && out.clauses.empty()) {
        err = "Empty or non-DIMACS CNF input";
        return false;
    }
    return true;
}

} // namespace detail

inline bool load_dimacs_cnf_file(const std::string& path, CnfFormula& out, std::string& err) {
    out.source_name = path;
    bool is_gz = (path.size() > 3 && path.compare(path.size() - 3, 3, ".gz") == 0);
    if (is_gz) {
        std::string raw;
        if (!detail::decompress_gz_safe(path, raw, err)) return false;
        std::istringstream ss(raw);
        return detail::parse_dimacs_stream(ss, out, err);
    }
    std::ifstream fin(path);
    if (!fin.is_open()) {
        err = "Cannot open CNF file: " + path;
        return false;
    }
    return detail::parse_dimacs_stream(fin, out, err);
}

// ============================================================================
// DRAT PROOF STRUCTURES & CLEAN-ROOM INDEPENDENT OFFLINE VERIFIER
// ============================================================================
struct DratStep {
    bool is_delete = false;
    std::vector<uint32_t> lits;
};

struct LratStep {
    uint64_t id = 0;                 // 1-based LRAT clause ID
    bool is_delete = false;
    std::vector<uint32_t> lits;      // derived clause literals (empty for empty clause)
    std::vector<uint64_t> hints;     // ordered 1-based clause IDs for unit propagation (or deleted IDs if is_delete)
};

struct XorEquation {
    std::vector<uint32_t> vars; // sorted unique variable indices
    bool rhs = false;           // sum(vars) mod 2 == rhs
    std::vector<uint32_t> source_clause_indices; // indices in original CNF proving this XOR
};

struct XorUnsatCertificate {
    bool valid = false;
    std::vector<XorEquation> equations;
    std::vector<uint32_t> active_eq_indices; // subset whose XOR sum is identically 0 = 1
};

class DratProofChecker {
public:
    struct CheckReport {
        bool verified = false;
        size_t steps_checked = 0;
        size_t rup_steps = 0;
        size_t rat_steps = 0;
        size_t deletions = 0;
        std::string failure_reason;
    };

    // Completely independent clean-room RUP/RAT DRAT checker (zero shared solver state)
    static CheckReport verify(const CnfFormula& orig, const std::vector<DratStep>& proof) {
        CheckReport rep;
        uint32_t max_var = orig.num_vars;
        for (const auto& st : proof) {
            for (uint32_t l : st.lits) {
                max_var = std::max(max_var, lit_var(l) + 1u);
            }
        }

        // Maintain active clause database with simple 2-watched literals
        struct ClauseRec {
            std::vector<uint32_t> lits;
            bool alive = true;
        };
        std::vector<ClauseRec> db;
        db.reserve(orig.clauses.size() + proof.size());
        std::vector<std::vector<uint32_t>> watches(2u * max_var);
        std::vector<int8_t> assign(max_var, 0);
        std::vector<uint32_t> trail;
        trail.reserve(max_var);
        bool root_conflict = false;

        auto lit_v = [&](uint32_t lit) -> int8_t {
            int8_t v = assign[lit_var(lit)];
            return lit_sign(lit) ? static_cast<int8_t>(-v) : v;
        };

        auto enqueue = [&](uint32_t lit) -> bool {
            int8_t v = lit_v(lit);
            if (v > 0) return true;
            if (v < 0) return false;
            assign[lit_var(lit)] = lit_sign(lit) ? -1 : 1;
            trail.push_back(lit);
            return true;
        };

        auto propagate = [&](size_t& qhead) -> bool {
            while (qhead < trail.size()) {
                uint32_t false_lit = lit_neg(trail[qhead++]);
                auto& ws = watches[false_lit];
                size_t out_i = 0;
                bool conflict = false;
                for (size_t i = 0; i < ws.size(); ++i) {
                    uint32_t cid = ws[i];
                    if (!db[cid].alive) continue;
                    auto& lits = db[cid].lits;
                    if (lits[0] == false_lit) std::swap(lits[0], lits[1]);
                    if (lit_v(lits[0]) > 0) {
                        ws[out_i++] = cid;
                        continue;
                    }
                    bool found = false;
                    for (size_t k = 2; k < lits.size(); ++k) {
                        if (lit_v(lits[k]) >= 0) {
                            std::swap(lits[1], lits[k]);
                            watches[lits[1]].push_back(cid);
                            found = true;
                            break;
                        }
                    }
                    if (found) continue;
                    ws[out_i++] = cid;
                    if (lit_v(lits[0]) < 0) {
                        conflict = true;
                        for (size_t rem = i + 1; rem < ws.size(); ++rem) ws[out_i++] = ws[rem];
                        break;
                    } else {
                        if (!enqueue(lits[0])) {
                            conflict = true;
                            for (size_t rem = i + 1; rem < ws.size(); ++rem) ws[out_i++] = ws[rem];
                            break;
                        }
                    }
                }
                ws.resize(out_i);
                if (conflict) return false;
            }
            return true;
        };

        auto undo_to = [&](size_t mark) {
            while (trail.size() > mark) {
                uint32_t l = trail.back();
                trail.pop_back();
                assign[lit_var(l)] = 0;
            }
        };

        // Hash map for O(1) clause deletion lookup
        auto clause_hash = [](const std::vector<uint32_t>& lits) -> uint64_t {
            uint64_t h = 1469598103934665603ULL;
            for (uint32_t l : lits) {
                h ^= static_cast<uint64_t>(l) + 0x9e3779b97f4a7c15ULL;
                h *= 1099511628211ULL;
            }
            return h;
        };
        std::unordered_map<uint64_t, std::vector<uint32_t>> clause_table;

        auto add_clause_to_db = [&](std::vector<uint32_t> lits) -> bool {
            std::sort(lits.begin(), lits.end());
            size_t lw = 0;
            for (size_t i = 0; i < lits.size(); ++i) if (lw == 0 || lits[i] != lits[lw - 1]) lits[lw++] = lits[i];
            lits.resize(lw);
            for (size_t i = 0; i + 1 < lits.size(); ++i) {
                if (lits[i] == lit_neg(lits[i + 1])) return true; // tautology
            }
            if (lits.empty()) {
                root_conflict = true;
                return false;
            }
            if (lits.size() == 1) {
                if (!enqueue(lits[0])) {
                    root_conflict = true;
                    return false;
                }
                size_t q = 0;
                // Propagate from current trail
                q = trail.size() > 0 ? trail.size() - 1 : 0;
                if (!propagate(q)) {
                    root_conflict = true;
                    return false;
                }
                return true;
            }
            uint32_t cid = static_cast<uint32_t>(db.size());
            uint64_t ch = clause_hash(lits);
            db.push_back({lits, true});
            clause_table[ch].push_back(cid);

            // Pick 2 non-falsified watchers if possible
            size_t w0 = 0, w1 = 1;
            for (size_t i = 0; i < lits.size(); ++i) {
                if (lit_v(lits[i]) >= 0) { w0 = i; break; }
            }
            std::swap(db[cid].lits[0], db[cid].lits[w0]);
            for (size_t i = 1; i < db[cid].lits.size(); ++i) {
                if (lit_v(db[cid].lits[i]) >= 0) { w1 = i; break; }
            }
            std::swap(db[cid].lits[1], db[cid].lits[w1]);

            watches[db[cid].lits[0]].push_back(cid);
            watches[db[cid].lits[1]].push_back(cid);

            // Check if clause is already unit or falsified at root
            if (lit_v(db[cid].lits[0]) < 0) {
                root_conflict = true;
                return false;
            }
            if (lit_v(db[cid].lits[1]) < 0 && lit_v(db[cid].lits[0]) == 0) {
                size_t q = trail.size();
                if (!enqueue(db[cid].lits[0]) || !propagate(q)) {
                    root_conflict = true;
                    return false;
                }
            }
            return true;
        };

        auto is_rup = [&](const std::vector<uint32_t>& lits) -> bool {
            if (root_conflict) return true;
            size_t mark = trail.size();
            size_t qhead = mark;
            for (uint32_t l : lits) {
                if (!enqueue(lit_neg(l))) {
                    undo_to(mark);
                    return true;
                }
            }
            bool ok = propagate(qhead);
            undo_to(mark);
            return !ok;
        };

        // Load original CNF
        for (const auto& c : orig.clauses) {
            if (!add_clause_to_db(c)) break;
        }
        {
            size_t q0 = 0;
            if (!root_conflict && !propagate(q0)) root_conflict = true;
        }

        // Verify proof steps
        bool derived_empty = false;
        for (const auto& st : proof) {
            rep.steps_checked++;
            if (st.is_delete) {
                rep.deletions++;
                if (st.lits.size() >= 2) {
                    std::vector<uint32_t> sorted = st.lits;
                    std::sort(sorted.begin(), sorted.end());
                    size_t sw = 0;
                    for (size_t i = 0; i < sorted.size(); ++i) if (sw == 0 || sorted[i] != sorted[sw - 1]) sorted[sw++] = sorted[i];
                    sorted.resize(sw);
                    uint64_t ch = clause_hash(sorted);
                    auto it = clause_table.find(ch);
                    if (it != clause_table.end()) {
                        for (uint32_t cid : it->second) {
                            if (!db[cid].alive || db[cid].lits.size() != sorted.size()) continue;
                            std::vector<uint32_t> dbs = db[cid].lits;
                            std::sort(dbs.begin(), dbs.end());
                            if (dbs == sorted) {
                                db[cid].alive = false;
                                break;
                            }
                        }
                    }
                }
                continue;
            }

            if (st.lits.empty()) {
                if (root_conflict || is_rup({})) {
                    rep.rup_steps++;
                    derived_empty = true;
                    break;
                } else {
                    rep.failure_reason = "Empty clause is NOT RUP at step " + std::to_string(rep.steps_checked);
                    return rep;
                }
            }

            if (is_rup(st.lits)) {
                rep.rup_steps++;
                add_clause_to_db(st.lits);
                continue;
            }

            // RAT check on pivot st.lits[0] (supports SBVA / BVA / symmetry breaking clauses)
            uint32_t pivot = st.lits[0];
            uint32_t neg_piv = lit_neg(pivot);
            bool rat_ok = true;
            for (const auto& rec : db) {
                if (!rec.alive) continue;
                bool has_neg_piv = false;
                for (uint32_t l : rec.lits) {
                    if (l == neg_piv) { has_neg_piv = true; break; }
                }
                if (!has_neg_piv) continue;
                // Form resolvent (st.lits U (rec.lits \ {neg_piv}))
                std::vector<uint32_t> res = st.lits;
                bool taut = false;
                for (uint32_t l : rec.lits) {
                    if (l == neg_piv) continue;
                    for (uint32_t el : res) {
                        if (el == lit_neg(l)) { taut = true; break; }
                    }
                    if (taut) break;
                    res.push_back(l);
                }
                if (taut) continue;
                if (!is_rup(res)) {
                    rat_ok = false;
                    break;
                }
            }
            if (!rat_ok) {
                rep.failure_reason = "Clause failed both RUP and RAT verification at step " + std::to_string(rep.steps_checked);
                return rep;
            }
            rep.rat_steps++;
            add_clause_to_db(st.lits);
        }

        if (!derived_empty) {
            rep.failure_reason = "DRAT proof did not terminate with verified empty clause (0)";
            return rep;
        }
        rep.verified = true;
        return rep;
    }

    // Export ASCII DRAT file
    static bool export_drat_file(const std::vector<DratStep>& proof, const std::string& path) {
        std::ofstream fout(path);
        if (!fout.is_open()) return false;
        for (const auto& st : proof) {
            if (st.is_delete) fout << "d ";
            for (uint32_t l : st.lits) fout << lit_to_dimacs(l) << " ";
            fout << "0\n";
        }
        fout.flush();
        return fout.good();
    }

    // Export DIMACS CNF file (for standalone external DRAT/LRAT proof verification!)
    static bool export_dimacs_cnf(const CnfFormula& cnf, const std::string& path) {
        std::ofstream fout(path);
        if (!fout.is_open()) return false;
        fout << "p cnf " << cnf.num_vars << " " << cnf.clauses.size() << "\n";
        for (const auto& cl : cnf.clauses) {
            for (uint32_t l : cl) fout << lit_to_dimacs(l) << " ";
            fout << "0\n";
        }
        fout.flush();
        return fout.good();
    }

    // Export official ASCII LRAT file (<id> <lits...> 0 <hint_ids...> 0 | <id> d <del_ids...> 0)
    static bool export_lrat_file(const std::vector<LratStep>& proof, const std::string& path) {
        std::ofstream fout(path);
        if (!fout.is_open()) return false;
        for (const auto& st : proof) {
            fout << st.id << " ";
            if (st.is_delete) {
                fout << "d ";
                for (uint64_t did : st.hints) fout << did << " ";
                fout << "0\n";
            } else {
                for (uint32_t l : st.lits) fout << lit_to_dimacs(l) << " ";
                fout << "0 ";
                for (uint64_t hid : st.hints) fout << hid << " ";
                fout << "0\n";
            }
        }
        fout.flush();
        return fout.good();
    }

    // Clean-Room Linear-Time LRAT Verifier (zero search, zero solver trust — cake_lpr / lrat-check semantics!)
    static bool verify_lrat(const CnfFormula& orig, const std::vector<LratStep>& lrat, std::string& err) {
        uint32_t max_var = orig.num_vars;
        for (const auto& st : lrat) {
            for (uint32_t l : st.lits) max_var = std::max(max_var, lit_var(l) + 1u);
        }
        std::unordered_map<uint64_t, std::vector<uint32_t>> active;
        active.reserve(orig.clauses.size() + lrat.size() + 16);
        uint64_t next_min_id = 1;
        for (const auto& cl : orig.clauses) {
            active[next_min_id++] = cl;
        }

        std::vector<int8_t> assign(max_var, 0);
        std::vector<uint32_t> touched;
        touched.reserve(256);
        auto lit_v = [&](uint32_t l) -> int8_t {
            int8_t v = assign[lit_var(l)];
            return lit_sign(l) ? static_cast<int8_t>(-v) : v;
        };
        auto set_lit = [&](uint32_t l) {
            uint32_t v = lit_var(l);
            if (assign[v] == 0) touched.push_back(v);
            assign[v] = lit_sign(l) ? -1 : 1;
        };
        auto clear_touched = [&]() {
            for (uint32_t v : touched) assign[v] = 0;
            touched.clear();
        };

        bool derived_empty = false;
        for (const auto& st : lrat) {
            if (st.is_delete) {
                for (uint64_t did : st.hints) active.erase(did);
                continue;
            }
            if (st.id < next_min_id) {
                err = "LRAT clause IDs must be strictly increasing at ID " + std::to_string(st.id);
                return false;
            }
            next_min_id = st.id + 1;
            // Assume negation of all literals in st.lits
            bool taut = false;
            for (uint32_t l : st.lits) {
                uint32_t nl = lit_neg(l);
                int8_t v = lit_v(nl);
                if (v < 0) { taut = true; break; }
                if (v == 0) set_lit(nl);
            }
            if (!taut) {
                bool got_conflict = false;
                for (uint64_t hid : st.hints) {
                    auto it = active.find(hid);
                    if (it == active.end()) {
                        clear_touched();
                        err = "LRAT references missing/deleted clause ID " + std::to_string(hid);
                        return false;
                    }
                    uint32_t unit_lit = INVALID_LIT;
                    size_t unassigned = 0;
                    bool sat = false;
                    for (uint32_t l : it->second) {
                        int8_t lv = lit_v(l);
                        if (lv > 0) { sat = true; break; }
                        if (lv == 0) {
                            if (unassigned == 0) { unit_lit = l; unassigned = 1; }
                            else if (l != unit_lit) { ++unassigned; }
                        }
                    }
                    if (sat) {
                        clear_touched();
                        err = "LRAT hint clause " + std::to_string(hid) + " already satisfied at ID " + std::to_string(st.id);
                        return false;
                    }
                    if (unassigned == 0) {
                        got_conflict = true;
                        break;
                    }
                    if (unassigned == 1) {
                        set_lit(unit_lit);
                    } else {
                        clear_touched();
                        err = "LRAT hint clause " + std::to_string(hid) + " not unit at ID " + std::to_string(st.id);
                        return false;
                    }
                }
                if (!got_conflict) {
                    clear_touched();
                    err = "LRAT hints did not reach conflict at ID " + std::to_string(st.id);
                    return false;
                }
            }
            clear_touched();
            active[st.id] = st.lits;
            if (st.lits.empty()) {
                derived_empty = true;
                break;
            }
        }
        if (!derived_empty) {
            err = "LRAT proof did not derive empty clause";
            return false;
        }
        return true;
    }

    // Synthesize exact LRAT indexed proof from a pure-RUP DRAT proof & verify via clean-room verify_lrat!
    static bool synthesize_and_verify_lrat(
        const CnfFormula& orig,
        const std::vector<DratStep>& drat_proof,
        std::vector<LratStep>& out_lrat,
        std::string& err
    ) {
        out_lrat.clear();
        uint32_t max_var = orig.num_vars;
        for (const auto& st : drat_proof) {
            for (uint32_t l : st.lits) max_var = std::max(max_var, lit_var(l) + 1u);
        }

        struct LRec {
            uint64_t lrat_id = 0;
            std::vector<uint32_t> lits;
            bool alive = true;
        };
        std::vector<LRec> db;
        db.reserve(orig.clauses.size() + drat_proof.size() + 8);
        std::vector<uint32_t> unit_db_idx; // indices in db of alive unit clauses
        std::vector<std::vector<uint32_t>> watches(2u * max_var);
        std::unordered_map<uint64_t, std::vector<uint32_t>> ctab;

        auto chash = [](const std::vector<uint32_t>& lits) -> uint64_t {
            uint64_t h = 1469598103934665603ULL;
            for (uint32_t l : lits) {
                h ^= static_cast<uint64_t>(l) + 0x9e3779b97f4a7c15ULL;
                h *= 1099511628211ULL;
            }
            return h;
        };

        auto add_rec = [&](uint64_t lid, std::vector<uint32_t> lits) -> uint32_t {
            std::sort(lits.begin(), lits.end());
            size_t lw = 0;
            for (size_t i = 0; i < lits.size(); ++i) if (lw == 0 || lits[i] != lits[lw - 1]) lits[lw++] = lits[i];
            lits.resize(lw);
            // Skip tautological clauses so they can never cause false conflict reasons during LRAT hint tracing
            for (size_t i = 0; i + 1 < lits.size(); ++i) {
                if (lits[i] == lit_neg(lits[i + 1])) return UINT32_MAX;
            }
            uint32_t idx = static_cast<uint32_t>(db.size());
            db.push_back({lid, lits, true});
            if (lits.size() == 1) {
                unit_db_idx.push_back(idx);
            } else if (lits.size() >= 2) {
                watches[lits[0]].push_back(idx);
                watches[lits[1]].push_back(idx);
                ctab[chash(lits)].push_back(idx);
            }
            return idx;
        };

        uint64_t next_id = 1;
        uint64_t empty_orig_id = 0;
        for (const auto& cl : orig.clauses) {
            uint64_t cid = next_id++;
            if (cl.empty()) empty_orig_id = cid;
            add_rec(cid, cl);
        }

        std::vector<int8_t> assign(max_var, 0);
        std::vector<uint64_t> reason_id(max_var, 0);
        std::vector<uint32_t> trail;
        trail.reserve(max_var);
        auto lit_v = [&](uint32_t l) -> int8_t {
            int8_t v = assign[lit_var(l)];
            return lit_sign(l) ? static_cast<int8_t>(-v) : v;
        };

        // Run RUP on target clause and extract minimal chronological LRAT hint IDs!
        auto rup_hints = [&](const std::vector<uint32_t>& cl, std::vector<uint64_t>& hints) -> bool {
            hints.clear();
            if (empty_orig_id != 0) {
                hints.push_back(empty_orig_id);
                return true;
            }
            trail.clear();
            auto clear_all = [&]() {
                for (uint32_t l : trail) { assign[lit_var(l)] = 0; reason_id[lit_var(l)] = 0; }
                trail.clear();
            };

            // 1. Assume negated literals of target clause
            for (uint32_t l : cl) {
                uint32_t nl = lit_neg(l);
                int8_t lv = lit_v(nl);
                if (lv < 0) { clear_all(); return true; } // tautology
                if (lv == 0) {
                    assign[lit_var(nl)] = lit_sign(nl) ? -1 : 1;
                    reason_id[lit_var(nl)] = 0;
                    trail.push_back(nl);
                }
            }

            // 2. Seed alive unit clauses
            uint64_t conflict_id = 0;
            for (uint32_t uidx : unit_db_idx) {
                if (!db[uidx].alive) continue;
                uint32_t ul = db[uidx].lits[0];
                int8_t lv = lit_v(ul);
                if (lv < 0) { conflict_id = db[uidx].lrat_id; break; }
                if (lv == 0) {
                    assign[lit_var(ul)] = lit_sign(ul) ? -1 : 1;
                    reason_id[lit_var(ul)] = db[uidx].lrat_id;
                    trail.push_back(ul);
                }
            }

            // 3. Unit propagation tracking exact clause ID reasons
            size_t qh = 0;
            while (conflict_id == 0 && qh < trail.size()) {
                uint32_t fl = lit_neg(trail[qh++]);
                auto& ws = watches[fl];
                size_t oi = 0;
                for (size_t i = 0; i < ws.size(); ++i) {
                    uint32_t idx = ws[i];
                    if (!db[idx].alive) continue;
                    auto& lits = db[idx].lits;
                    if (lits[0] == fl) std::swap(lits[0], lits[1]);
                    if (lit_v(lits[0]) > 0) { ws[oi++] = idx; continue; }
                    bool moved = false;
                    for (size_t k = 2; k < lits.size(); ++k) {
                        if (lit_v(lits[k]) >= 0) {
                            std::swap(lits[1], lits[k]);
                            watches[lits[1]].push_back(idx);
                            moved = true;
                            break;
                        }
                    }
                    if (moved) continue;
                    ws[oi++] = idx;
                    if (lit_v(lits[0]) < 0) {
                        conflict_id = db[idx].lrat_id;
                        for (size_t rem = i + 1; rem < ws.size(); ++rem) ws[oi++] = ws[rem];
                        break;
                    } else if (lit_v(lits[0]) == 0) {
                        assign[lit_var(lits[0])] = lit_sign(lits[0]) ? -1 : 1;
                        reason_id[lit_var(lits[0])] = db[idx].lrat_id;
                        trail.push_back(lits[0]);
                    }
                }
                ws.resize(oi);
            }

            if (conflict_id == 0) { clear_all(); return false; }

            // Collect exact chronological unit-propagation reason IDs + conflict clause ID!
            for (uint32_t l : trail) {
                uint64_t rid = reason_id[lit_var(l)];
                if (rid != 0) hints.push_back(rid);
            }
            hints.push_back(conflict_id);
            clear_all();
            return true;
        };

        std::vector<uint64_t> pending_dels;
        uint64_t last_add_id = next_id - 1;
        for (const auto& st : drat_proof) {
            if (st.is_delete) {
                if (st.lits.size() >= 2) {
                    std::vector<uint32_t> s = st.lits;
                    std::sort(s.begin(), s.end());
                    size_t sw = 0;
                    for (size_t i = 0; i < s.size(); ++i) if (sw == 0 || s[i] != s[sw - 1]) s[sw++] = s[i];
                    s.resize(sw);
                    auto it = ctab.find(chash(s));
                    if (it != ctab.end()) {
                        for (uint32_t idx : it->second) {
                            if (!db[idx].alive || db[idx].lits.size() != s.size()) continue;
                            std::vector<uint32_t> ds = db[idx].lits;
                            std::sort(ds.begin(), ds.end());
                            if (ds == s) {
                                db[idx].alive = false;
                                pending_dels.push_back(db[idx].lrat_id);
                                break;
                            }
                        }
                    }
                }
                continue;
            }
            if (!pending_dels.empty()) {
                LratStep dstep;
                dstep.id = last_add_id;
                dstep.is_delete = true;
                dstep.hints = std::move(pending_dels);
                pending_dels.clear();
                out_lrat.push_back(std::move(dstep));
            }

            std::vector<uint64_t> hints;
            if (!rup_hints(st.lits, hints)) {
                err = "Non-RUP step encountered during LRAT synthesis";
                return false;
            }
            uint64_t nid = next_id++;
            last_add_id = nid;
            LratStep astep;
            astep.id = nid;
            astep.is_delete = false;
            astep.lits = st.lits;
            astep.hints = std::move(hints);
            out_lrat.push_back(std::move(astep));
            if (st.lits.empty()) break;
            add_rec(nid, st.lits);
        }

        return verify_lrat(orig, out_lrat, err);
    }

    // Load ASCII DRAT file for offline --verify-proof
    static bool load_drat_file(const std::string& path, std::vector<DratStep>& out_proof, std::string& err) {
        std::ifstream fin(path);
        if (!fin.is_open()) {
            err = "Cannot open DRAT proof file: " + path;
            return false;
        }
        out_proof.clear();
        std::string line;
        size_t line_no = 0;
        while (std::getline(fin, line)) {
            ++line_no;
            std::istringstream ss(line);
            std::string tok;
            if (!(ss >> tok)) continue;
            if (tok == "c") continue;
            DratStep st;
            if (tok == "d") {
                st.is_delete = true;
            } else {
                int v = 0;
                if (!parse_dimacs_int(tok, v)) {
                    err = "Invalid integer token '" + tok + "' in DRAT proof at line " + std::to_string(line_no);
                    return false;
                }
                if (v != 0) st.lits.push_back(dimacs_to_lit(v));
                else {
                    out_proof.push_back(std::move(st));
                    continue;
                }
            }
            std::string ntok;
            while (ss >> ntok) {
                int v = 0;
                if (!parse_dimacs_int(ntok, v)) {
                    err = "Invalid integer token '" + ntok + "' in DRAT proof at line " + std::to_string(line_no);
                    return false;
                }
                if (v == 0) break;
                st.lits.push_back(dimacs_to_lit(v));
            }
            out_proof.push_back(std::move(st));
        }
        return true;
    }

    // Clean-room independent verifier for GF(2) Linear Algebraic UNSAT Certificate
    static bool verify_xor_unsat_cert(const CnfFormula& orig, const XorUnsatCertificate& cert) {
        if (!cert.valid || cert.active_eq_indices.empty()) return false;
        std::unordered_map<uint32_t, int> var_parity;
        bool total_rhs = false;

        for (uint32_t eq_idx : cert.active_eq_indices) {
            if (eq_idx >= cert.equations.size()) return false;
            const auto& eq = cert.equations[eq_idx];
            const size_t k = eq.vars.size();
            if (k == 0 || k > 6) return false;
            const size_t expected_clauses = static_cast<size_t>(1ULL << (k - 1u));
            if (eq.source_clause_indices.size() != expected_clauses) return false;

            // Verify every source clause is in orig and covers all 2^(k-1) forbidden parities!
            std::unordered_set<uint32_t> seen_masks;
            for (uint32_t cidx : eq.source_clause_indices) {
                if (cidx >= orig.clauses.size()) return false;
                const auto& cl = orig.clauses[cidx];
                if (cl.size() != k) return false;
                uint32_t neg_mask = 0;
                uint32_t neg_cnt = 0;
                for (uint32_t l : cl) {
                    auto it = std::lower_bound(eq.vars.begin(), eq.vars.end(), lit_var(l));
                    if (it == eq.vars.end() || *it != lit_var(l)) return false;
                    size_t pos = static_cast<size_t>(it - eq.vars.begin());
                    if (lit_sign(l)) {
                        neg_mask |= (1u << pos);
                        neg_cnt++;
                    }
                }
                // Clause is falsified when all its literals are false:
                // lit_sign=false => var=0; lit_sign=true => var=1.
                // So falsifying assignment has popcount == neg_cnt.
                // Equation sum(vars) == rhs forbids assignments with parity != rhs,
                // i.e., (neg_cnt & 1) != rhs!
                if (((neg_cnt & 1u) != 0u) == eq.rhs) return false;
                seen_masks.insert(neg_mask);
            }
            if (seen_masks.size() != expected_clauses) return false;

            for (uint32_t v : eq.vars) var_parity[v] ^= 1;
            total_rhs = (total_rhs != eq.rhs);
        }

        // Every variable must cancel out mod 2, leaving 0 == 1!
        for (const auto& [v, p] : var_parity) {
            if ((p & 1) != 0) return false;
        }
        return total_rhs == true;
    }
};

// ============================================================================
// ENGINE 3: CRYPTO-CRUSHER GF(2) XOR EXTRACTOR + AVX2 GAUSS-JORDAN ENGINE
// ============================================================================
class Gf2XorEngine {
public:
    struct Gf2Result {
        bool unsat = false;
        size_t xors_extracted = 0;
        size_t units_derived = 0;
        size_t equivs_derived = 0;
        std::vector<uint32_t> derived_units;                  // literal
        std::vector<std::pair<uint32_t, uint32_t>> derived_binary; // (lit1, lit2)
        XorUnsatCertificate unsat_cert;
    };

    static inline void xor_words_avx2(uint64_t* dst, const uint64_t* src, size_t nwords) noexcept {
        size_t i = 0;
#if defined(__AVX2__)
        for (; i + 4 <= nwords; i += 4) {
            __m256i a = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + i));
            __m256i b = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i), _mm256_xor_si256(a, b));
        }
#endif
        for (; i < nwords; ++i) dst[i] ^= src[i];
    }

    // Automatically detects XOR parity constraints encoded as 2^(k-1) CNF clauses (k in 2..6)
    // and solves the GF(2) linear system via AVX2 Gauss-Jordan elimination.
    static Gf2Result extract_and_eliminate(const CnfFormula& orig, size_t max_eqs = 16384, double time_limit_sec = 0.0) {
        const auto gf2_t0 = std::chrono::steady_clock::now();
        Gf2Result res;
        if (orig.clauses.empty() || orig.num_vars == 0) return res;

        // Group clauses of size 2..6 by sorted variable tuple
        struct TupleKey {
            uint8_t k = 0;
            std::array<uint32_t, 6> vars{};
            bool operator==(const TupleKey& o) const noexcept {
                if (k != o.k) return false;
                for (uint8_t i = 0; i < k; ++i) if (vars[i] != o.vars[i]) return false;
                return true;
            }
        };
        struct TupleHash {
            size_t operator()(const TupleKey& t) const noexcept {
                uint64_t h = 1469598103934665603ULL ^ t.k;
                for (uint8_t i = 0; i < t.k; ++i) {
                    h ^= static_cast<uint64_t>(t.vars[i]) + 0x9e3779b97f4a7c15ULL;
                    h *= 1099511628211ULL;
                }
                return static_cast<size_t>(h);
            }
        };

        struct GroupInfo {
            std::array<int32_t, 64> clause_by_mask;
            uint64_t even_mask_bits = 0;
            uint64_t odd_mask_bits  = 0;
            GroupInfo() { clause_by_mask.fill(-1); }
        };

        std::unordered_map<TupleKey, GroupInfo, TupleHash> groups;
        groups.reserve(std::min<size_t>(orig.clauses.size(), 65536));

        for (uint32_t cidx = 0; cidx < orig.clauses.size(); ++cidx) {
            const auto& cl = orig.clauses[cidx];
            if (cl.size() < 2 || cl.size() > 6) continue;
            const uint8_t k = static_cast<uint8_t>(cl.size());
            TupleKey tk;
            tk.k = k;
            std::array<std::pair<uint32_t, bool>, 6> tmp{};
            for (uint8_t i = 0; i < k; ++i) {
                tmp[i] = {lit_var(cl[i]), lit_sign(cl[i])};
            }
            for (uint8_t i = 1; i < k; ++i) {
                auto key = tmp[i];
                uint8_t j = i;
                while (j > 0 && key.first < tmp[j - 1].first) {
                    tmp[j] = tmp[j - 1];
                    --j;
                }
                tmp[j] = key;
            }
            bool dup = false;
            for (uint8_t i = 0; i + 1 < k; ++i) {
                if (tmp[i].first == tmp[i + 1].first) { dup = true; break; }
            }
            if (dup) continue;
            uint32_t neg_mask = 0;
            uint32_t neg_cnt = 0;
            for (uint8_t i = 0; i < k; ++i) {
                tk.vars[i] = tmp[i].first;
                if (tmp[i].second) { neg_mask |= (1u << i); neg_cnt++; }
            }
            auto& g = groups[tk];
            if (g.clause_by_mask[neg_mask] < 0) {
                g.clause_by_mask[neg_mask] = static_cast<int32_t>(cidx);
                if (neg_cnt & 1u) g.odd_mask_bits  |= (1ULL << neg_mask);
                else              g.even_mask_bits |= (1ULL << neg_mask);
            }
        }

        // Also include unit clauses (k == 1) as 1-var XOR equations: x = 1 or x = 0!
        std::vector<XorEquation> eqs;
        eqs.reserve(std::min<size_t>(max_eqs, groups.size() + 1024));

        for (uint32_t cidx = 0; cidx < orig.clauses.size() && eqs.size() < max_eqs; ++cidx) {
            const auto& cl = orig.clauses[cidx];
            if (cl.size() == 1) {
                XorEquation eq;
                eq.vars = {lit_var(cl[0])};
                eq.rhs = !lit_sign(cl[0]); // positive unit => x=1; negative => x=0
                eq.source_clause_indices = {cidx};
                eqs.push_back(std::move(eq));
            }
        }

        for (const auto& [tk, g] : groups) {
            if (eqs.size() >= max_eqs) break;
            const uint32_t total_masks = 1u << tk.k;
            const uint32_t needed = 1u << (tk.k - 1u);
            auto check_parity = [&](bool rhs_val) {
                // rhs=false forbids odd neg_cnt; rhs=true forbids even neg_cnt
                uint32_t cnt = 0;
                std::vector<uint32_t> src;
                src.reserve(needed);
                for (uint32_t m = 0; m < total_masks; ++m) {
                    bool is_odd = (__builtin_popcount(m) & 1) != 0;
                    if (is_odd != rhs_val) {
                        if (g.clause_by_mask[m] < 0) return;
                        src.push_back(static_cast<uint32_t>(g.clause_by_mask[m]));
                        cnt++;
                    }
                }
                if (cnt == needed) {
                    XorEquation eq;
                    eq.vars.assign(tk.vars.begin(), tk.vars.begin() + tk.k);
                    eq.rhs = rhs_val;
                    eq.source_clause_indices = std::move(src);
                    eqs.push_back(std::move(eq));
                }
            };
            check_parity(false);
            check_parity(true);
        }

        res.xors_extracted = eqs.size();
        if (eqs.size() < 2) return res;

        // Compact variable indexing for XOR-participating variables
        std::unordered_map<uint32_t, uint32_t> var_to_col;
        std::vector<uint32_t> col_to_var;
        for (const auto& eq : eqs) {
            for (uint32_t v : eq.vars) {
                if (var_to_col.find(v) == var_to_col.end()) {
                    var_to_col[v] = static_cast<uint32_t>(col_to_var.size());
                    col_to_var.push_back(v);
                }
            }
        }

        const size_t nrows = eqs.size();
        const size_t ncols = col_to_var.size();
        if (ncols == 0 || ncols > 32768) return res; // Guard memory on giant non-XOR problems

        const size_t v_words = (ncols + 63u) / 64u;
        const size_t c_words = (nrows + 63u) / 64u; // tracks exact linear combination for UNSAT cert!

        std::vector<uint64_t> mat(nrows * v_words, 0ULL);
        std::vector<uint64_t> combo(nrows * c_words, 0ULL);
        std::vector<uint8_t>  rhs(nrows, 0u);

        for (size_t r = 0; r < nrows; ++r) {
            for (uint32_t v : eqs[r].vars) {
                uint32_t col = var_to_col[v];
                mat[r * v_words + (col >> 6u)] |= (1ULL << (col & 63u));
            }
            rhs[r] = eqs[r].rhs ? 1u : 0u;
            combo[r * c_words + (r >> 6u)] |= (1ULL << (r & 63u));
        }

        // Full Gauss-Jordan Elimination over GF(2) using AVX2 VPXOR!
        std::vector<int32_t> pivot_row(ncols, -1);
        size_t cur_row = 0;
        bool timed_out = false;
        for (size_t col = 0; col < ncols && cur_row < nrows; ++col) {
            if (time_limit_sec > 0.0 && (col & 31u) == 0u) {
                double el = std::chrono::duration<double>(std::chrono::steady_clock::now() - gf2_t0).count();
                if (el >= time_limit_sec) { timed_out = true; break; }
            }
            const size_t w = col >> 6u;
            const uint64_t bit = 1ULL << (col & 63u);
            size_t sel = nrows;
            for (size_t r = cur_row; r < nrows; ++r) {
                if (mat[r * v_words + w] & bit) { sel = r; break; }
            }
            if (sel == nrows) continue;
            if (sel != cur_row) {
                for (size_t k = 0; k < v_words; ++k)
                    std::swap(mat[cur_row * v_words + k], mat[sel * v_words + k]);
                for (size_t k = 0; k < c_words; ++k)
                    std::swap(combo[cur_row * c_words + k], combo[sel * c_words + k]);
                std::swap(rhs[cur_row], rhs[sel]);
            }
            pivot_row[col] = static_cast<int32_t>(cur_row);
            const uint64_t* piv_m = &mat[cur_row * v_words];
            const uint64_t* piv_c = &combo[cur_row * c_words];
            const uint8_t   piv_r = rhs[cur_row];

            for (size_t r = 0; r < nrows; ++r) {
                if (r == cur_row) continue;
                if (mat[r * v_words + w] & bit) {
                    xor_words_avx2(&mat[r * v_words], piv_m, v_words);
                    xor_words_avx2(&combo[r * c_words], piv_c, c_words);
                    rhs[r] ^= piv_r;
                }
            }
            cur_row++;
        }
        (void)timed_out; // Every row operation preserves GF(2) soundness, so partial reduction is still valid!

        // Harvest 0 == 1 conflicts, singleton units, and 2-variable equivalences!
        for (size_t r = 0; r < nrows; ++r) {
            uint32_t active_cols[3];
            uint32_t cnt = 0;
            for (size_t w = 0; w < v_words && cnt <= 2; ++w) {
                uint64_t word = mat[r * v_words + w];
                while (word && cnt <= 2) {
                    uint32_t b = static_cast<uint32_t>(__builtin_ctzll(word));
                    active_cols[cnt++] = static_cast<uint32_t>((w << 6u) + b);
                    word &= (word - 1ULL);
                }
            }
            if (cnt == 0 && rhs[r] == 1u) {
                // Mathematical contradiction: 0 == 1 over GF(2)!
                res.unsat = true;
                res.unsat_cert.valid = true;
                res.unsat_cert.equations = eqs;
                res.unsat_cert.active_eq_indices.clear();
                for (size_t cw = 0; cw < c_words; ++cw) {
                    uint64_t word = combo[r * c_words + cw];
                    while (word) {
                        uint32_t b = static_cast<uint32_t>(__builtin_ctzll(word));
                        res.unsat_cert.active_eq_indices.push_back(static_cast<uint32_t>((cw << 6u) + b));
                        word &= (word - 1ULL);
                    }
                }
                return res;
            }
            if (cnt == 1) {
                uint32_t v = col_to_var[active_cols[0]];
                res.derived_units.push_back(mk_lit(v, rhs[r] == 0u));
                res.units_derived++;
            } else if (cnt == 2) {
                uint32_t u = col_to_var[active_cols[0]];
                uint32_t v = col_to_var[active_cols[1]];
                if (rhs[r] == 0u) {
                    // u == v => (~u v v) & (u v ~v)
                    res.derived_binary.push_back({mk_lit(u, true), mk_lit(v, false)});
                    res.derived_binary.push_back({mk_lit(u, false), mk_lit(v, true)});
                } else {
                    // u != v => (u v v) & (~u v ~v)
                    res.derived_binary.push_back({mk_lit(u, false), mk_lit(v, false)});
                    res.derived_binary.push_back({mk_lit(u, true), mk_lit(v, true)});
                }
                res.equivs_derived++;
            }
        }
        return res;
    }
};

// ============================================================================
// ENGINE 2: BIDIRECTIONAL ProbSAT / NuWLS + CONTINUOUS TENSOR-SBM SCOUT
// ============================================================================
class HybridSlsSbmScout {
public:
    struct ScoutResult {
        bool solved = false;
        size_t best_unsat = std::numeric_limits<size_t>::max();
        std::vector<int8_t> best_assign;   // +1 / -1 per var
        std::vector<uint32_t> hot_vars;    // variables frequently in unsat clauses (for CDCL bump)
        uint64_t flips = 0;
    };

    // Runs fast O(1) ProbSAT + PAWS clause-weighting + optional continuous SBM kick
    static ScoutResult run_burst(
        uint32_t num_vars,
        const std::vector<std::vector<uint32_t>>& clauses,
        const std::vector<int8_t>& fixed_units, // 0=free, +1=true, -1=false
        const std::vector<int8_t>& seed_phase,  // optional warm-start from CDCL trail
        uint64_t max_flips,
        uint64_t seed,
        std::atomic<bool>* stop_flag = nullptr,
        const std::vector<std::vector<uint32_t>>* cached_pos_occ = nullptr,
        const std::vector<std::vector<uint32_t>>* cached_neg_occ = nullptr
    ) {
        ScoutResult res;
        if (num_vars == 0) { res.solved = true; res.best_unsat = 0; return res; }
        if (clauses.empty()) {
            res.solved = true; res.best_unsat = 0;
            res.best_assign.assign(num_vars, 1);
            for (uint32_t v = 0; v < num_vars && v < fixed_units.size(); ++v)
                if (fixed_units[v] != 0) res.best_assign[v] = fixed_units[v];
            return res;
        }

        std::mt19937_64 rng(seed);
        std::vector<int8_t> val(num_vars, 1);
        for (uint32_t v = 0; v < num_vars; ++v) {
            if (v < fixed_units.size() && fixed_units[v] != 0) val[v] = fixed_units[v];
            else if (v < seed_phase.size() && seed_phase[v] != 0) val[v] = seed_phase[v];
            else val[v] = (rng() & 1ULL) ? 1 : -1;
        }

        // Reuse cached literal occurrence lists when available (avoids rebuilding on every burst)
        const size_t ncl = clauses.size();
        std::vector<std::vector<uint32_t>> local_pos_occ, local_neg_occ;
        const std::vector<std::vector<uint32_t>>* pos_ptr = cached_pos_occ;
        const std::vector<std::vector<uint32_t>>* neg_ptr = cached_neg_occ;
        if (!pos_ptr || !neg_ptr || pos_ptr->size() != num_vars || neg_ptr->size() != num_vars) {
            local_pos_occ.resize(num_vars);
            local_neg_occ.resize(num_vars);
            for (uint32_t ci = 0; ci < ncl; ++ci) {
                for (uint32_t l : clauses[ci]) {
                    uint32_t v = lit_var(l);
                    if (v >= num_vars) continue;
                    if (lit_sign(l)) local_neg_occ[v].push_back(ci);
                    else local_pos_occ[v].push_back(ci);
                }
            }
            pos_ptr = &local_pos_occ;
            neg_ptr = &local_neg_occ;
        }
        const auto& pos_occ = *pos_ptr;
        const auto& neg_occ = *neg_ptr;

        // Continuous Tensor-SBM 12-step phase-space warm-kick if no seed phase provided
        if (seed_phase.empty() && ncl <= 200000 && num_vars <= 50000) {
            std::vector<double> x(num_vars, 0.0), y(num_vars, 0.0), grad(num_vars, 0.0);
            for (uint32_t v = 0; v < num_vars; ++v) {
                if (v < fixed_units.size() && fixed_units[v] != 0) x[v] = fixed_units[v];
                else x[v] = (val[v] > 0 ? 0.15 : -0.15) + 0.05 * ((static_cast<double>(rng() & 1023u) / 512.0) - 1.0);
            }
            const double dt = 0.25;
            for (int step = 0; step < 12; ++step) {
                std::fill(grad.begin(), grad.end(), 0.0);
                for (uint32_t ci = 0; ci < ncl; ++ci) {
                    const auto& cl = clauses[ci];
                    if (cl.empty() || cl.size() > 8) continue;
                    // Smooth higher-order clause violation energy: prod_j (1 - s_j * x_j) / 2
                    double prod = 1.0;
                    double term[8];
                    for (size_t j = 0; j < cl.size(); ++j) {
                        uint32_t v = lit_var(cl[j]);
                        double s = lit_sign(cl[j]) ? -1.0 : 1.0;
                        double u = 0.5 * (1.0 - s * std::clamp(x[v], -1.0, 1.0));
                        term[j] = std::max(1e-4, u);
                        prod *= term[j];
                    }
                    if (prod < 1e-6) continue;
                    for (size_t j = 0; j < cl.size(); ++j) {
                        uint32_t v = lit_var(cl[j]);
                        double s = lit_sign(cl[j]) ? -1.0 : 1.0;
                        // -dE/dx_v = +0.5 * s * (prod / term[j])
                        grad[v] += 0.5 * s * (prod / term[j]);
                    }
                }
                double a = 1.0 - static_cast<double>(step) / 12.0;
                for (uint32_t v = 0; v < num_vars; ++v) {
                    if (v < fixed_units.size() && fixed_units[v] != 0) { x[v] = fixed_units[v]; continue; }
                    y[v] = 0.85 * y[v] + dt * (-a * x[v] + grad[v]);
                    x[v] = std::clamp(x[v] + dt * y[v], -1.0, 1.0);
                }
            }
            for (uint32_t v = 0; v < num_vars; ++v) {
                if (v < fixed_units.size() && fixed_units[v] != 0) val[v] = fixed_units[v];
                else val[v] = (x[v] >= 0.0) ? 1 : -1;
            }
        }

        // O(1) ProbSAT / NuWLS state
        std::vector<uint32_t> sat_cnt(ncl, 0);
        std::vector<uint32_t> cl_weight(ncl, 1);
        std::vector<uint32_t> unsat_list;
        std::vector<int32_t>  unsat_pos(ncl, -1);
        unsat_list.reserve(ncl);

        auto add_unsat = [&](uint32_t ci) {
            if (unsat_pos[ci] < 0) {
                unsat_pos[ci] = static_cast<int32_t>(unsat_list.size());
                unsat_list.push_back(ci);
            }
        };
        auto rem_unsat = [&](uint32_t ci) {
            int32_t pos = unsat_pos[ci];
            if (pos >= 0) {
                uint32_t back = unsat_list.back();
                unsat_list[static_cast<size_t>(pos)] = back;
                unsat_pos[back] = pos;
                unsat_list.pop_back();
                unsat_pos[ci] = -1;
            }
        };

        for (uint32_t ci = 0; ci < ncl; ++ci) {
            uint32_t sc = 0;
            for (uint32_t l : clauses[ci]) {
                uint32_t v = lit_var(l);
                if ((lit_sign(l) && val[v] < 0) || (!lit_sign(l) && val[v] > 0)) sc++;
            }
            sat_cnt[ci] = sc;
            if (sc == 0) add_unsat(ci);
        }

        res.best_unsat = unsat_list.size();
        res.best_assign = val;
        if (res.best_unsat == 0) {
            res.solved = true;
            return res;
        }

        // Precompute ProbSAT lookup table: (1 + break)^(-cb), cb=2.3
        std::array<double, 64> break_prob;
        for (size_t b = 0; b < 64; ++b) break_prob[b] = std::pow(1.0 + static_cast<double>(b), -2.3);

        std::vector<uint32_t> var_unsat_hits(num_vars, 0);
        std::vector<uint32_t> cand_v_buf;
        std::vector<double> cand_w_buf;
        cand_v_buf.reserve(64);
        cand_w_buf.reserve(64);

        for (uint64_t flip = 0; flip < max_flips; ++flip) {
            if ((flip & 1023ULL) == 0 && stop_flag && stop_flag->load(std::memory_order_relaxed)) break;
            if (unsat_list.empty()) {
                res.solved = true;
                res.best_unsat = 0;
                res.best_assign = val;
                res.flips = flip;
                return res;
            }

            uint32_t ci = unsat_list[rng() % unsat_list.size()];
            const auto& cl = clauses[ci];
            if (cl.empty()) break;

            // Evaluate weighted break score for every non-fixed variable in clause (no 32-literal truncation)
            uint32_t chosen_v = INVALID_LIT;
            double total_w = 0.0;
            cand_v_buf.clear();
            cand_w_buf.clear();

            for (size_t j = 0; j < cl.size(); ++j) {
                uint32_t v = lit_var(cl[j]);
                if (v >= num_vars || (v < fixed_units.size() && fixed_units[v] != 0)) continue;
                var_unsat_hits[v]++;
                // Clauses currently satisfied by v that would become UNSAT if v flips
                const auto& cur_true = (val[v] > 0) ? pos_occ[v] : neg_occ[v];
                uint32_t brk = 0;
                for (uint32_t oci : cur_true) {
                    if (sat_cnt[oci] == 1) brk += cl_weight[oci];
                }
                double w = (brk < 64) ? break_prob[brk] : std::pow(1.0 + static_cast<double>(brk), -2.3);
                cand_v_buf.push_back(v);
                cand_w_buf.push_back(w);
                total_w += w;
            }

            if (cand_v_buf.empty()) {
                // Clause is completely fixed-false under current units — abort burst early
                res.flips = flip + 1;
                break;
            }

            // Roulette pick weighted by ProbSAT distribution
            double r = (static_cast<double>(rng() & 0xFFFFFFu) / static_cast<double>(0x1000000u)) * total_w;
            double acc = 0.0;
            chosen_v = cand_v_buf.back();
            for (size_t j = 0; j < cand_v_buf.size(); ++j) {
                acc += cand_w_buf[j];
                if (r <= acc) { chosen_v = cand_v_buf[j]; break; }
            }

            // Flip chosen_v and update sat_cnt in O(deg)
            const auto& now_false = (val[chosen_v] > 0) ? pos_occ[chosen_v] : neg_occ[chosen_v];
            const auto& now_true  = (val[chosen_v] > 0) ? neg_occ[chosen_v] : pos_occ[chosen_v];
            val[chosen_v] = static_cast<int8_t>(-val[chosen_v]);

            for (uint32_t oci : now_false) {
                if (--sat_cnt[oci] == 0) add_unsat(oci);
            }
            for (uint32_t oci : now_true) {
                if (sat_cnt[oci]++ == 0) rem_unsat(oci);
            }

            // PAWS dynamic clause weighting WITH periodic weight smoothing (prevents permanent saturation at cap)
            if ((flip & 255ULL) == 255ULL && !unsat_list.empty()) {
                if ((flip & 2047ULL) == 2047ULL) {
                    for (uint32_t& cw : cl_weight) {
                        if (cw > 1u) cw--;
                    }
                } else {
                    const size_t n_bump = std::min<size_t>(unsat_list.size(), 16u);
                    for (size_t k = 0; k < n_bump; ++k) {
                        uint32_t uci = unsat_list[rng() % unsat_list.size()];
                        if (cl_weight[uci] < 16u) cl_weight[uci]++;
                    }
                }
            }

            if (unsat_list.size() < res.best_unsat) {
                res.best_unsat = unsat_list.size();
                res.best_assign = val;
                if (res.best_unsat == 0) {
                    res.solved = true;
                    res.flips = flip + 1;
                    return res;
                }
            }
        }

        res.flips = max_flips;
        // Collect top-32 hottest variables for CDCL VSIDS bump
        std::vector<std::pair<uint32_t, uint32_t>> scored;
        scored.reserve(num_vars);
        for (uint32_t v = 0; v < num_vars; ++v) {
            if (var_unsat_hits[v] > 0) scored.push_back({var_unsat_hits[v], v});
        }
        size_t take = std::min<size_t>(32, scored.size());
        if (take > 0) {
            std::partial_sort(scored.begin(), scored.begin() + take, scored.end(),
                              [](const auto& a, const auto& b) { return a.first > b.first; });
            res.hot_vars.reserve(take);
            for (size_t i = 0; i < take; ++i) res.hot_vars.push_back(scored[i].second);
        }
        return res;
    }
};

// ============================================================================
// MALLOB-STYLE SUBLINEAR LBD-FILTERED CLAUSE SHARING RING
// ============================================================================
class SublinearClauseSharingHub {
public:
    struct SharedClause {
        std::vector<uint32_t> lits;
        uint16_t lbd = 1;
        int origin_worker = 0;
    };

    void reset(uint32_t num_vars) {
        std::lock_guard<std::mutex> lk(mu_);
        ring_.clear();
        seen_hashes_.clear();
        best_sls_phase_.assign(num_vars, 0);
        best_sls_unsat_.store(std::numeric_limits<size_t>::max(), std::memory_order_relaxed);
        exported_total_.store(0, std::memory_order_relaxed);
    }

    bool publish_clause(const std::vector<uint32_t>& lits, uint16_t lbd, int worker_id) {
        if (lits.empty() || lits.size() > 8) return false;
        if (lits.size() > 1 && lbd > 3) return false;

        // Canonical sorted literal order ensures {a,b} and {b,a} deduplicate identically
        std::vector<uint32_t> canon = lits;
        std::sort(canon.begin(), canon.end());
        uint64_t h = 1469598103934665603ULL;
        for (uint32_t l : canon) {
            h ^= static_cast<uint64_t>(l) + 0x9e3779b97f4a7c15ULL;
            h *= 1099511628211ULL;
        }

        std::lock_guard<std::mutex> lk(mu_);
        if (seen_hashes_.size() > 65536) seen_hashes_.clear();
        if (!seen_hashes_.insert(h).second) return false;

        if (ring_.size() >= 4096) {
            ring_.erase(ring_.begin(), ring_.begin() + 1024);
        }
        ring_.push_back({std::move(canon), lbd, worker_id});
        exported_total_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    // Sublinear literal-budgeted import (MallobSat SAT'25 design: <= 1500 literals/round)
    size_t fetch_clauses(int worker_id, size_t& cursor, std::vector<SharedClause>& out, size_t lit_budget = 1500) {
        out.clear();
        std::lock_guard<std::mutex> lk(mu_);
        if (cursor > ring_.size()) cursor = 0;
        size_t lits_used = 0;
        while (cursor < ring_.size() && lits_used < lit_budget) {
            const auto& sc = ring_[cursor++];
            if (sc.origin_worker == worker_id) continue;
            out.push_back(sc);
            lits_used += sc.lits.size();
        }
        return out.size();
    }

    void publish_sls_phase(const std::vector<int8_t>& assign, size_t unsat_cnt) {
        size_t cur = best_sls_unsat_.load(std::memory_order_relaxed);
        if (unsat_cnt < cur) {
            std::lock_guard<std::mutex> lk(mu_);
            if (unsat_cnt < best_sls_unsat_.load(std::memory_order_relaxed)) {
                best_sls_phase_ = assign;
                best_sls_unsat_.store(unsat_cnt, std::memory_order_relaxed);
            }
        }
    }

    bool copy_best_sls_phase(std::vector<int8_t>& out) {
        if (best_sls_unsat_.load(std::memory_order_relaxed) == std::numeric_limits<size_t>::max()) return false;
        std::lock_guard<std::mutex> lk(mu_);
        out = best_sls_phase_;
        return !out.empty();
    }

    uint64_t total_shared() const noexcept { return exported_total_.load(std::memory_order_relaxed); }

private:
    std::mutex mu_;
    std::vector<SharedClause> ring_;
    std::unordered_set<uint64_t> seen_hashes_;
    std::vector<int8_t> best_sls_phase_;
    std::atomic<size_t> best_sls_unsat_{std::numeric_limits<size_t>::max()};
    std::atomic<uint64_t> exported_total_{0};
};

// ============================================================================
// ENGINE 1 + 4: KISSAT-4 / CADICAL-2 CLASS ARENA CDCL + INPROCESSING CORE
// ============================================================================
struct WorkerProfile {
    int worker_id = 0;
    uint64_t seed = 2026;
    bool emit_drat = false;
    bool enable_inprocessing = true;
    bool enable_bve = true;
    bool enable_els = true;
    bool enable_vivify = true;
    bool enable_probing = true;
    bool enable_sbva = false;
    bool enable_sls_hybrid = true;
    bool start_focused = true;
    bool invert_initial_phase = false;
    bool use_clause_sharing = false;
};

struct WorkerStats {
    SatStatus status = SatStatus::UNKNOWN_TIMEOUT;
    std::vector<int8_t> model;
    std::vector<DratStep> drat_proof;
    uint64_t conflicts = 0;
    uint64_t decisions = 0;
    uint64_t propagations = 0;
    uint64_t restarts = 0;
    uint64_t learned_clauses = 0;
    uint64_t deleted_clauses = 0;
    uint64_t bve_eliminated = 0;
    uint64_t els_merged = 0;
    uint64_t vivified_lits = 0;
    uint64_t failed_lits = 0;
    uint64_t sbva_added_vars = 0;
    uint64_t sls_bursts = 0;
    uint64_t sls_flips = 0;
    uint64_t shared_imported = 0;
};

class CdclArenaSolver {
public:
    CdclArenaSolver(const WorkerProfile& prof, SublinearClauseSharingHub* hub = nullptr)
        : prof_(prof), hub_(hub), rng_(prof.seed) {}

    WorkerStats solve(
        const CnfFormula& orig,
        double time_limit_sec,
        std::atomic<bool>* global_stop = nullptr,
        const std::vector<uint32_t>& extra_units = {},
        const std::vector<std::pair<uint32_t, uint32_t>>& extra_binaries = {}
    ) {
        t_start_ = std::chrono::steady_clock::now();
        time_limit_sec_ = std::max(0.05, time_limit_sec);
        global_stop_ = global_stop;
        orig_nvars_ = orig.num_vars;

        init_vars(orig.num_vars);

        // Load original clauses cleanly
        for (const auto& raw_c : orig.clauses) {
            if (!add_input_clause(raw_c)) {
                return finish_unsat();
            }
        }

        // Inject sound GF(2)-derived units/equivalences if not in strict clausal DRAT mode
        if (!prof_.emit_drat) {
            for (uint32_t u : extra_units) {
                if (!enqueue(u, REASON_NONE)) return finish_unsat();
            }
            for (const auto& [a, b] : extra_binaries) {
                if (!add_input_clause({a, b})) return finish_unsat();
            }
        }

        if (!propagate_root()) return finish_unsat();

        // Root Inprocessing Pass (ELS + Failed Literal Probing + BVE + Vivification + SBVA)
        if (prof_.enable_inprocessing && !timed_out()) {
            if (!run_inprocessing_round(true)) return finish_unsat();
        }

        // Quick pre-search Hybrid SLS/SBM scout on moderate SAT-friendly problems
        if (prof_.enable_sls_hybrid && orig.clauses.size() <= 150000 && orig.num_vars <= 50000 && !timed_out()) {
            if (run_sls_kick(10000)) {
                return finish_sat();
            }
        }

        // Main CDCL Focused/Stable Alternating Loop
        uint64_t next_reduce = 2000;
        uint64_t next_inproc = 6000;
        uint64_t next_sls    = 3500;
        uint64_t next_mode_switch = 1500;
        uint64_t next_rephase = 1200;
        uint64_t mode_span = 1500;
        uint64_t luby_idx = 1;
        uint64_t luby_limit = 100;
        uint64_t conf_since_restart = 0;
        bool focused_mode = prof_.start_focused;
        double ema_fast = 0.0, ema_slow = 0.0;
        uint32_t rephase_epoch = 0;

        while (true) {
            if ((stats_.conflicts & 255ULL) == 0 && timed_out()) {
                stats_.status = SatStatus::UNKNOWN_TIMEOUT;
                return stats_;
            }

            uint32_t confl = propagate();
            if (confl != INVALID_CREF) {
                stats_.conflicts++;
                conf_since_restart++;

                if (decision_level() == 0) {
                    return finish_unsat();
                }

                // 1-UIP Conflict Analysis + Clause Minimization
                uint32_t bt_level = 0;
                uint16_t lbd = 1;
                analyze(confl, learnt_buf_, bt_level, lbd);

                // Update Glucose EMA statistics
                ema_fast += 0.03 * (static_cast<double>(lbd) - ema_fast);
                ema_slow += 0.0001 * (static_cast<double>(lbd) - ema_slow);

                // Record target phase on meaningful deepest-trail milestones (avoids O(nvars_) thrash on huge CNFs)
                if (trail_.size() > best_trail_len_) {
                    const size_t min_delta = std::max<size_t>(1u, nvars_ / 256u);
                    if (best_trail_len_ == 0 || trail_.size() >= best_trail_len_ + min_delta || trail_.size() == nvars_) {
                        best_trail_len_ = trail_.size();
                        for (uint32_t v = 0; v < nvars_; ++v) {
                            if (val_[v] != 0) target_phase_[v] = val_[v];
                        }
                    }
                }

                // Emit learned clause to DRAT proof BEFORE backtracking/learning
                if (prof_.emit_drat) {
                    stats_.drat_proof.push_back({false, learnt_buf_});
                }

                // Mallob-style cooperative export
                if (prof_.use_clause_sharing && hub_ && !prof_.emit_drat) {
                    hub_->publish_clause(learnt_buf_, lbd, prof_.worker_id);
                }

                backtrack(bt_level);
                stats_.learned_clauses++;

                if (learnt_buf_.size() == 1) {
                    if (!enqueue(learnt_buf_[0], REASON_NONE)) return finish_unsat();
                } else if (learnt_buf_.size() == 2) {
                    add_binary_watch(learnt_buf_[0], learnt_buf_[1]);
                    if (!enqueue(learnt_buf_[0], REASON_BIN | learnt_buf_[1])) return finish_unsat();
                } else {
                    uint32_t cref = alloc_clause(learnt_buf_, true, lbd);
                    attach_clause(cref);
                    if (!enqueue(learnt_buf_[0], cref)) return finish_unsat();
                }

                var_decay_activity();

                // Periodic Sublinear Clause Import from sibling portfolio threads
                if (prof_.use_clause_sharing && hub_ && !prof_.emit_drat && (stats_.conflicts & 511ULL) == 0) {
                    import_shared_clauses();
                }

            } else {
                // No conflict! Check mode switch, restarts, DB reduction, inprocessing, SLS hybrid
                if (stats_.conflicts >= next_mode_switch) {
                    focused_mode = !focused_mode;
                    mode_span = static_cast<uint64_t>(mode_span * 1.45) + 500;
                    next_mode_switch = stats_.conflicts + mode_span;
                    conf_since_restart = 0;
                    luby_idx = 1;
                    luby_limit = 100;
                }

                bool do_restart = false;
                if (focused_mode) {
                    if (conf_since_restart >= 50 && ema_fast > 1.25 * ema_slow) do_restart = true;
                } else {
                    if (conf_since_restart >= luby_limit) {
                        do_restart = true;
                        luby_idx++;
                        luby_limit = luby_seq(luby_idx) * 100ULL;
                    }
                }

                if (do_restart && decision_level() > 0) {
                    backtrack(0);
                    stats_.restarts++;
                    conf_since_restart = 0;

                    if (stats_.conflicts >= next_rephase) {
                        rephase_vars(++rephase_epoch);
                        next_rephase = stats_.conflicts + 1200 + 200 * rephase_epoch;
                    }

                    if (stats_.conflicts >= next_reduce) {
                        reduce_clause_db();
                        next_reduce = stats_.conflicts + 2500 + (stats_.learned_clauses / 4);
                    }

                    if (prof_.enable_inprocessing && stats_.conflicts >= next_inproc) {
                        if (!run_inprocessing_round(false)) return finish_unsat();
                        next_inproc = stats_.conflicts + 8000;
                    }

                    if (prof_.enable_sls_hybrid && stats_.conflicts >= next_sls && nvars_ <= 50000) {
                        if (run_sls_kick(5000)) return finish_sat();
                        next_sls = stats_.conflicts + 4500;
                    }
                }

                // Pick next branching decision variable
                uint32_t next_v = pick_branch_var(focused_mode);
                if (next_v == INVALID_LIT) {
                    // All active variables assigned with zero conflicts -> SAT!
                    return finish_sat();
                }

                stats_.decisions++;
                int8_t pol = choose_polarity(next_v, focused_mode);
                new_decision_level();
                enqueue(mk_lit(next_v, pol < 0), REASON_NONE);
            }
        }
    }

private:
    struct Watcher {
        uint32_t blocker;
        uint32_t cref; // If BINARY_TAG set, low 31 bits = other_lit; else arena offset
    };

    // Clause header layout in arena_: [size, meta, lits...]
    // meta: bits 0..15 = lbd, bit 16 = learned, bit 17 = deleted, bit 18 = used
    static constexpr uint32_t HDR_WORDS = 2u;
    static constexpr uint32_t META_LEARNED = (1u << 16u);
    static constexpr uint32_t META_DELETED = (1u << 17u);
    static constexpr uint32_t META_USED    = (1u << 18u);

    inline uint32_t  cl_size(uint32_t cref) const noexcept { return arena_[cref]; }
    inline uint32_t& cl_meta(uint32_t cref) noexcept { return arena_[cref + 1u]; }
    inline uint32_t  cl_meta(uint32_t cref) const noexcept { return arena_[cref + 1u]; }
    inline uint16_t  cl_lbd(uint32_t cref) const noexcept { return static_cast<uint16_t>(arena_[cref + 1u] & 0xFFFFu); }
    inline bool      cl_learned(uint32_t cref) const noexcept { return (arena_[cref + 1u] & META_LEARNED) != 0u; }
    inline bool      cl_deleted(uint32_t cref) const noexcept { return (arena_[cref + 1u] & META_DELETED) != 0u; }
    inline uint32_t* cl_lits(uint32_t cref) noexcept { return &arena_[cref + HDR_WORDS]; }
    inline const uint32_t* cl_lits(uint32_t cref) const noexcept { return &arena_[cref + HDR_WORDS]; }

    // Reconstruction stack for BVE & ELS so original CNF is ALWAYS 100% satisfied
    struct ReconEntry {
        uint32_t pivot_var = 0; // variable to satisfy or reconstruct
        bool is_equiv = false;  // if true: pivot_var = lit_val(equiv_lit)
        uint32_t equiv_lit = INVALID_LIT;
        std::vector<std::vector<uint32_t>> witness_clauses; // for BVE
    };

    WorkerProfile prof_;
    SublinearClauseSharingHub* hub_ = nullptr;
    std::mt19937_64 rng_;
    std::chrono::steady_clock::time_point t_start_;
    double time_limit_sec_ = 15.0;
    std::atomic<bool>* global_stop_ = nullptr;
    WorkerStats stats_;

    uint32_t nvars_ = 0;
    uint32_t orig_nvars_ = 0;
    std::vector<uint32_t> arena_;
    std::vector<uint32_t> orig_crefs_;
    std::vector<uint32_t> learnt_crefs_;
    std::vector<std::pair<uint32_t, uint32_t>> bin_clauses_;
    std::vector<std::vector<Watcher>> watches_;

    // Assignment & Trail
    std::vector<int8_t>   val_;
    std::vector<uint32_t> level_;
    std::vector<uint32_t> reason_;
    std::vector<uint8_t>  eliminated_; // 1 if removed via BVE or ELS
    std::vector<int8_t>   saved_phase_;
    std::vector<int8_t>   target_phase_;
    std::vector<uint32_t> trail_;
    std::vector<uint32_t> trail_lim_;
    size_t qhead_ = 0;
    size_t best_trail_len_ = 0;

    // EVSIDS Max-Heap
    std::vector<double>   activity_;
    double                var_inc_ = 1.0;
    std::vector<uint32_t> heap_;
    std::vector<int32_t>  heap_pos_;

    // VMTF Queue (Focused mode)
    std::vector<uint32_t> vmtf_prev_;
    std::vector<uint32_t> vmtf_next_;
    std::vector<uint64_t> vmtf_stamp_;
    uint32_t              vmtf_head_ = INVALID_LIT;
    uint32_t              vmtf_tail_ = INVALID_LIT;
    uint32_t              vmtf_search_ = INVALID_LIT;
    uint64_t              vmtf_clock_ = 1;

    // Conflict Analysis scratch
    std::vector<uint32_t> seen_;
    uint32_t              seen_stamp_ = 1;
    std::vector<uint32_t> lvl_seen_;
    uint32_t              lvl_stamp_ = 1;
    std::vector<uint32_t> learnt_buf_;
    std::vector<uint32_t> analyze_toclear_;
    std::vector<uint32_t> min_stack_;
    uint32_t probe_cursor_ = 0;
    size_t vivify_learnt_cursor_ = 0;
    size_t vivify_orig_cursor_ = 0;

    // Reconstruction stack (LIFO)
    std::vector<ReconEntry> recon_stack_;
    size_t share_cursor_ = 0;

    inline bool timed_out() const noexcept {
        if (global_stop_ && global_stop_->load(std::memory_order_relaxed)) return true;
        double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_start_).count();
        return elapsed >= time_limit_sec_;
    }

    inline int8_t lit_val(uint32_t lit) const noexcept {
        int8_t v = val_[lit_var(lit)];
        return lit_sign(lit) ? static_cast<int8_t>(-v) : v;
    }

    inline uint32_t decision_level() const noexcept { return static_cast<uint32_t>(trail_lim_.size()); }
    inline void new_decision_level() { trail_lim_.push_back(static_cast<uint32_t>(trail_.size())); }

    static uint64_t luby_seq(uint64_t i) noexcept {
        uint64_t size = 1, seq = 0;
        while (size < i + 1) { seq++; size = 2 * size + 1; }
        while (size - 1 != i) {
            size = (size - 1) >> 1;
            seq--;
            if (i >= size) i -= size;
        }
        return 1ULL << seq;
    }

    void init_vars(uint32_t n) {
        nvars_ = n;
        watches_.assign(2u * n, {});
        val_.assign(n, 0);
        level_.assign(n, 0);
        reason_.assign(n, REASON_NONE);
        eliminated_.assign(n, 0);
        int8_t def_p = prof_.invert_initial_phase ? -1 : 1;
        saved_phase_.assign(n, def_p);
        target_phase_.assign(n, def_p);
        trail_.clear();
        trail_.reserve(n);
        trail_lim_.clear();
        qhead_ = 0;

        activity_.assign(n, 0.0);
        heap_.clear();
        heap_.reserve(n);
        heap_pos_.assign(n, -1);

        vmtf_prev_.assign(n, INVALID_LIT);
        vmtf_next_.assign(n, INVALID_LIT);
        vmtf_stamp_.assign(n, 0);
        vmtf_head_ = INVALID_LIT;
        vmtf_tail_ = INVALID_LIT;
        vmtf_search_ = INVALID_LIT;
        vmtf_clock_ = 1;

        seen_.assign(n, 0);
        lvl_seen_.assign(n + 1u, 0);

        for (uint32_t v = 0; v < n; ++v) {
            heap_insert(v);
            vmtf_push_front(v);
        }
        vmtf_search_ = vmtf_head_;
    }

    uint32_t add_fresh_var() {
        uint32_t v = nvars_++;
        watches_.emplace_back();
        watches_.emplace_back();
        val_.push_back(0);
        level_.push_back(0);
        reason_.push_back(REASON_NONE);
        eliminated_.push_back(0);
        saved_phase_.push_back(1);
        target_phase_.push_back(1);
        activity_.push_back(var_inc_);
        heap_pos_.push_back(-1);
        vmtf_prev_.push_back(INVALID_LIT);
        vmtf_next_.push_back(INVALID_LIT);
        vmtf_stamp_.push_back(0);
        seen_.push_back(0);
        lvl_seen_.push_back(0);
        heap_insert(v);
        vmtf_push_front(v);
        return v;
    }

    // ---- EVSIDS Heap ----
    inline bool heap_gt(uint32_t a, uint32_t b) const noexcept { return activity_[a] > activity_[b]; }

    void heap_sift_up(size_t i) {
        uint32_t v = heap_[i];
        while (i > 0) {
            size_t p = (i - 1) >> 1;
            if (!heap_gt(v, heap_[p])) break;
            heap_[i] = heap_[p];
            heap_pos_[heap_[i]] = static_cast<int32_t>(i);
            i = p;
        }
        heap_[i] = v;
        heap_pos_[v] = static_cast<int32_t>(i);
    }

    void heap_sift_down(size_t i) {
        uint32_t v = heap_[i];
        const size_t n = heap_.size();
        while (true) {
            size_t l = (i << 1) + 1;
            if (l >= n) break;
            size_t r = l + 1;
            size_t best = (r < n && heap_gt(heap_[r], heap_[l])) ? r : l;
            if (!heap_gt(heap_[best], v)) break;
            heap_[i] = heap_[best];
            heap_pos_[heap_[i]] = static_cast<int32_t>(i);
            i = best;
        }
        heap_[i] = v;
        heap_pos_[v] = static_cast<int32_t>(i);
    }

    void heap_insert(uint32_t v) {
        if (heap_pos_[v] >= 0) return;
        size_t i = heap_.size();
        heap_.push_back(v);
        heap_pos_[v] = static_cast<int32_t>(i);
        heap_sift_up(i);
    }

    uint32_t heap_pop() {
        uint32_t top = heap_[0];
        uint32_t last = heap_.back();
        heap_.pop_back();
        heap_pos_[top] = -1;
        if (!heap_.empty()) {
            heap_[0] = last;
            heap_pos_[last] = 0;
            heap_sift_down(0);
        }
        return top;
    }

    void var_bump_activity(uint32_t v, double mult = 1.0) {
        activity_[v] += var_inc_ * mult;
        if (activity_[v] > 1e100) {
            for (double& a : activity_) a *= 1e-100;
            var_inc_ *= 1e-100;
        }
        if (heap_pos_[v] >= 0) heap_sift_up(static_cast<size_t>(heap_pos_[v]));
        vmtf_move_to_front(v);
    }

    inline void var_decay_activity() noexcept { var_inc_ *= (1.0 / 0.95); }

    // ---- VMTF Queue ----
    void vmtf_push_front(uint32_t v) {
        vmtf_prev_[v] = INVALID_LIT;
        vmtf_next_[v] = vmtf_head_;
        if (vmtf_head_ != INVALID_LIT) vmtf_prev_[vmtf_head_] = v;
        else vmtf_tail_ = v;
        vmtf_head_ = v;
        vmtf_stamp_[v] = ++vmtf_clock_;
    }

    void vmtf_move_to_front(uint32_t v) {
        if (v == vmtf_head_) {
            vmtf_stamp_[v] = ++vmtf_clock_;
            return;
        }
        uint32_t p = vmtf_prev_[v];
        uint32_t n = vmtf_next_[v];
        if (p != INVALID_LIT) vmtf_next_[p] = n;
        if (n != INVALID_LIT) vmtf_prev_[n] = p;
        if (v == vmtf_tail_) vmtf_tail_ = p;
        vmtf_prev_[v] = INVALID_LIT;
        vmtf_next_[v] = vmtf_head_;
        if (vmtf_head_ != INVALID_LIT) vmtf_prev_[vmtf_head_] = v;
        vmtf_head_ = v;
        vmtf_stamp_[v] = ++vmtf_clock_;
        if (val_[v] == 0 && !eliminated_[v]) vmtf_search_ = v;
    }

    // ---- Arena Clause Management ----
    uint32_t alloc_clause(const std::vector<uint32_t>& lits, bool learned, uint16_t lbd) {
        uint32_t cref = static_cast<uint32_t>(arena_.size());
        arena_.resize(cref + HDR_WORDS + lits.size());
        arena_[cref] = static_cast<uint32_t>(lits.size());
        arena_[cref + 1u] = static_cast<uint32_t>(lbd) | (learned ? META_LEARNED : 0u) | META_USED;
        std::memcpy(&arena_[cref + HDR_WORDS], lits.data(), lits.size() * sizeof(uint32_t));
        if (learned) learnt_crefs_.push_back(cref);
        else orig_crefs_.push_back(cref);
        return cref;
    }

    void add_binary_watch(uint32_t a, uint32_t b) {
        watches_[a].push_back({b, BINARY_TAG | b});
        watches_[b].push_back({a, BINARY_TAG | a});
        bin_clauses_.push_back({a, b});
    }

    void attach_clause(uint32_t cref) {
        const uint32_t* lits = cl_lits(cref);
        watches_[lits[0]].push_back({lits[1], cref});
        watches_[lits[1]].push_back({lits[0], cref});
    }

    bool add_input_clause(const std::vector<uint32_t>& raw) {
        std::vector<uint32_t> lits;
        lits.reserve(raw.size());
        for (uint32_t l : raw) {
            int8_t v = lit_val(l);
            if (v > 0) return true; // already satisfied at level 0
            if (v < 0) continue;    // falsified at level 0
            lits.push_back(l);
        }
        std::sort(lits.begin(), lits.end());
        size_t lw = 0;
        for (size_t i = 0; i < lits.size(); ++i) if (lw == 0 || lits[i] != lits[lw - 1]) lits[lw++] = lits[i];
        lits.resize(lw);
        for (size_t i = 0; i + 1 < lits.size(); ++i) {
            if (lits[i] == lit_neg(lits[i + 1])) return true; // tautology
        }
        if (lits.empty()) return false;
        if (lits.size() == 1) return enqueue(lits[0], REASON_NONE);
        if (lits.size() == 2) {
            add_binary_watch(lits[0], lits[1]);
            return true;
        }
        uint32_t cref = alloc_clause(lits, false, static_cast<uint16_t>(std::min<size_t>(lits.size(), 65535u)));
        attach_clause(cref);
        return true;
    }

    inline bool enqueue(uint32_t lit, uint32_t r) {
        int8_t v = lit_val(lit);
        if (v > 0) return true;
        if (v < 0) return false;
        uint32_t var = lit_var(lit);
        val_[var] = lit_sign(lit) ? -1 : 1;
        saved_phase_[var] = val_[var];
        level_[var] = decision_level();
        reason_[var] = r;
        trail_.push_back(lit);
        return true;
    }

    void backtrack(uint32_t target_lvl) {
        if (decision_level() <= target_lvl) return;
        uint32_t cut = trail_lim_[target_lvl];
        for (size_t i = trail_.size(); i > cut; --i) {
            uint32_t l = trail_[i - 1];
            uint32_t v = lit_var(l);
            val_[v] = 0;
            reason_[v] = REASON_NONE;
            if (!eliminated_[v]) {
                heap_insert(v);
                if (vmtf_search_ == INVALID_LIT || vmtf_stamp_[v] > vmtf_stamp_[vmtf_search_]) {
                    vmtf_search_ = v;
                }
            }
        }
        trail_.resize(cut);
        trail_lim_.resize(target_lvl);
        qhead_ = cut;
    }

    // ---- Ultra-Fast 2-WL Unit Propagation (with Inline Binary Watchers + Blocker) ----
    // Returns INVALID_CREF if no conflict; else cref (or synthetic binary conflict stored in bin_confl_buf_)
    uint32_t bin_confl_a_ = INVALID_LIT;
    uint32_t bin_confl_b_ = INVALID_LIT;
    uint32_t vivify_ignore_cref_ = INVALID_CREF;
    static constexpr uint32_t BINARY_CONFLICT_SENTINEL = 0xFFFFFFFEu;

    uint32_t propagate() {
        while (qhead_ < trail_.size()) {
            uint32_t p = trail_[qhead_++];
            stats_.propagations++;
            uint32_t false_lit = lit_neg(p);
            auto& ws = watches_[false_lit];
            size_t out_i = 0;
            const size_t n = ws.size();
            uint32_t confl = INVALID_CREF;

            for (size_t i = 0; i < n; ++i) {
                Watcher w = ws[i];
                if (lit_val(w.blocker) > 0) {
                    ws[out_i++] = w;
                    continue;
                }
                // Inline Binary Clause fast path (zero arena access!)
                if (w.cref & BINARY_TAG) {
                    uint32_t other = w.cref & ~BINARY_TAG;
                    ws[out_i++] = w;
                    int8_t ov = lit_val(other);
                    if (ov < 0) {
                        bin_confl_a_ = false_lit;
                        bin_confl_b_ = other;
                        confl = BINARY_CONFLICT_SENTINEL;
                        for (size_t rem = i + 1; rem < n; ++rem) ws[out_i++] = ws[rem];
                        break;
                    } else if (ov == 0) {
                        enqueue(other, REASON_BIN | false_lit);
                    }
                    continue;
                }

                // General clause (size >= 3)
#if defined(__x86_64__) || defined(_M_X64)
                if (i + 1 < n && !(ws[i + 1].cref & BINARY_TAG)) {
                    const uint32_t next_cref = ws[i + 1].cref;
                    if (next_cref + HDR_WORDS <= arena_.size()) {
                        _mm_prefetch(reinterpret_cast<const char*>(&arena_[next_cref]), _MM_HINT_T0);
                    }
                }
#endif
                uint32_t cref = w.cref;
                if (cl_deleted(cref)) continue;
                if (cref == vivify_ignore_cref_) {
                    ws[out_i++] = w;
                    continue;
                }
                uint32_t* lits = cl_lits(cref);
                const uint32_t sz = cl_size(cref);

                if (lits[0] == false_lit) {
                    lits[0] = lits[1];
                    lits[1] = false_lit;
                }
                uint32_t first = lits[0];
                int8_t fv = lit_val(first);
                if (fv > 0) {
                    ws[out_i++] = {first, cref};
                    continue;
                }

                // Search replacement watcher in lits[2..sz-1]
                bool found = false;
                for (uint32_t k = 2; k < sz; ++k) {
                    if (lit_val(lits[k]) >= 0) {
                        lits[1] = lits[k];
                        lits[k] = false_lit;
                        watches_[lits[1]].push_back({first, cref});
                        found = true;
                        break;
                    }
                }
                if (found) continue;

                // Clause is unit or conflicting!
                ws[out_i++] = {first, cref};
                if (fv < 0) {
                    confl = cref;
                    for (size_t rem = i + 1; rem < n; ++rem) ws[out_i++] = ws[rem];
                    break;
                } else {
                    enqueue(first, cref);
                }
            }
            ws.resize(out_i);
            if (confl != INVALID_CREF) {
                qhead_ = trail_.size();
                return confl;
            }
        }
        return INVALID_CREF;
    }

    bool propagate_root() {
        return propagate() == INVALID_CREF;
    }

    // ---- 1-UIP Conflict Analysis + Recursive Clause Minimization + LBD ----
    uint32_t next_seen_stamp() {
        if (++seen_stamp_ == 0) {
            std::fill(seen_.begin(), seen_.end(), 0);
            seen_stamp_ = 1;
        }
        return seen_stamp_;
    }

    uint32_t next_lvl_stamp() {
        if (++lvl_stamp_ == 0) {
            std::fill(lvl_seen_.begin(), lvl_seen_.end(), 0);
            lvl_stamp_ = 1;
        }
        return lvl_stamp_;
    }

    void analyze(uint32_t confl, std::vector<uint32_t>& out_learnt, uint32_t& out_btlevel, uint16_t& out_lbd) {
        out_learnt.clear();
        out_learnt.push_back(INVALID_LIT); // slot 0 reserved for 1-UIP asserting literal
        analyze_toclear_.clear();

        const uint32_t stamp = next_seen_stamp();
        const uint32_t cur_lvl = decision_level();
        int path_c = 0;
        uint32_t p = INVALID_LIT;
        size_t idx = trail_.size();

        auto inspect_lit = [&](uint32_t q) {
            uint32_t v = lit_var(q);
            if (seen_[v] != stamp && level_[v] > 0) {
                seen_[v] = stamp;
                analyze_toclear_.push_back(v);
                var_bump_activity(v);
                if (level_[v] >= cur_lvl) {
                    path_c++;
                } else {
                    out_learnt.push_back(q);
                }
            }
        };

        do {
            if (confl == BINARY_CONFLICT_SENTINEL) {
                inspect_lit(bin_confl_a_);
                inspect_lit(bin_confl_b_);
            } else if (confl & REASON_BIN) {
                uint32_t other = confl & ~REASON_BIN;
                inspect_lit(other);
            } else {
                const uint32_t* lits = cl_lits(confl);
                const uint32_t sz = cl_size(confl);
                if (cl_learned(confl)) {
                    cl_meta(confl) |= META_USED;
                }
                for (uint32_t j = (p == INVALID_LIT ? 0u : 1u); j < sz; ++j) {
                    inspect_lit(lits[j]);
                }
            }

            // Pick next seen literal on trail
            while (idx > 0 && seen_[lit_var(trail_[--idx])] != stamp) {}
            p = trail_[idx];
            confl = reason_[lit_var(p)];
            path_c--;
        } while (path_c > 0);

        out_learnt[0] = lit_neg(p);

        // Recursive clause minimization (Sorensson-Biere)
        uint64_t abstract_levels = 0;
        for (size_t i = 1; i < out_learnt.size(); ++i) {
            abstract_levels |= (1ULL << (level_[lit_var(out_learnt[i])] & 63u));
        }

        size_t out_j = 1;
        for (size_t i = 1; i < out_learnt.size(); ++i) {
            uint32_t l = out_learnt[i];
            if (reason_[lit_var(l)] == REASON_NONE || !lit_redundant(lit_var(l), stamp, abstract_levels)) {
                out_learnt[out_j++] = l;
            }
        }
        out_learnt.resize(out_j);

        // Compute backtrack level & place highest-level literal at out_learnt[1]
        if (out_learnt.size() == 1) {
            out_btlevel = 0;
            out_lbd = 1;
        } else {
            size_t max_i = 1;
            uint32_t max_l = level_[lit_var(out_learnt[1])];
            for (size_t i = 2; i < out_learnt.size(); ++i) {
                uint32_t lv = level_[lit_var(out_learnt[i])];
                if (lv > max_l) { max_l = lv; max_i = i; }
            }
            std::swap(out_learnt[1], out_learnt[max_i]);
            out_btlevel = max_l;

            // Compute LBD
            const uint32_t ls = next_lvl_stamp();
            uint16_t lbd = 0;
            for (uint32_t l : out_learnt) {
                uint32_t lv = level_[lit_var(l)];
                if (lvl_seen_[lv] != ls) {
                    lvl_seen_[lv] = ls;
                    lbd++;
                }
            }
            out_lbd = std::max<uint16_t>(1, lbd);
        }
    }

    bool lit_redundant(uint32_t v, uint32_t stamp, uint64_t abstract_levels) {
        min_stack_.clear();
        min_stack_.push_back(v);
        size_t top_mark = analyze_toclear_.size();
        while (!min_stack_.empty()) {
            uint32_t cur = min_stack_.back();
            min_stack_.pop_back();
            uint32_t r = reason_[cur];
            if (r == REASON_NONE) {
                while (analyze_toclear_.size() > top_mark) {
                    seen_[analyze_toclear_.back()] = 0;
                    analyze_toclear_.pop_back();
                }
                return false;
            }
            if (r & REASON_BIN) {
                uint32_t ov = lit_var(r & ~REASON_BIN);
                if (seen_[ov] != stamp && level_[ov] > 0) {
                    if (reason_[ov] != REASON_NONE && (abstract_levels & (1ULL << (level_[ov] & 63u)))) {
                        seen_[ov] = stamp;
                        analyze_toclear_.push_back(ov);
                        min_stack_.push_back(ov);
                    } else {
                        while (analyze_toclear_.size() > top_mark) {
                            seen_[analyze_toclear_.back()] = 0;
                            analyze_toclear_.pop_back();
                        }
                        return false;
                    }
                }
            } else {
                const uint32_t* lits = cl_lits(r);
                const uint32_t sz = cl_size(r);
                for (uint32_t i = 1; i < sz; ++i) {
                    uint32_t ov = lit_var(lits[i]);
                    if (seen_[ov] != stamp && level_[ov] > 0) {
                        if (reason_[ov] != REASON_NONE && (abstract_levels & (1ULL << (level_[ov] & 63u)))) {
                            seen_[ov] = stamp;
                            analyze_toclear_.push_back(ov);
                            min_stack_.push_back(ov);
                        } else {
                            while (analyze_toclear_.size() > top_mark) {
                                seen_[analyze_toclear_.back()] = 0;
                                analyze_toclear_.pop_back();
                            }
                            return false;
                        }
                    }
                }
            }
        }
        return true;
    }

    // ---- Branching Selection & Rephasing ----
    uint32_t pick_branch_var(bool focused_mode) {
        if (focused_mode) {
            uint32_t v = vmtf_search_;
            while (v != INVALID_LIT && (val_[v] != 0 || eliminated_[v])) {
                v = vmtf_next_[v];
            }
            vmtf_search_ = v;
            if (v != INVALID_LIT) return v;
        }
        while (!heap_.empty()) {
            uint32_t v = heap_pop();
            if (val_[v] == 0 && !eliminated_[v]) return v;
        }
        // Final scan fallback
        for (uint32_t v = 0; v < nvars_; ++v) {
            if (val_[v] == 0 && !eliminated_[v]) return v;
        }
        return INVALID_LIT;
    }

    inline int8_t choose_polarity(uint32_t v, bool focused_mode) noexcept {
        if (!focused_mode && target_phase_[v] != 0) return target_phase_[v];
        return saved_phase_[v] != 0 ? saved_phase_[v] : 1;
    }

    void rephase_vars(uint32_t epoch) {
        std::vector<int8_t> sls_p;
        bool has_sls = (hub_ && hub_->copy_best_sls_phase(sls_p));
        uint32_t mode = epoch % 5u;
        for (uint32_t v = 0; v < nvars_; ++v) {
            if (mode == 0) saved_phase_[v] = target_phase_[v];
            else if (mode == 1) saved_phase_[v] = 1;
            else if (mode == 2) saved_phase_[v] = -1;
            else if (mode == 3 && has_sls && v < sls_p.size() && sls_p[v] != 0) saved_phase_[v] = sls_p[v];
            else saved_phase_[v] = static_cast<int8_t>(-saved_phase_[v]);
        }
    }

    // ---- 3-Tier LBD Clause DB Reduction ----
    void reduce_clause_db() {
        // Never delete clauses currently locked as reasons (we are at level 0 here so none are locked!)
        std::vector<uint32_t> local_tier;
        local_tier.reserve(learnt_crefs_.size());
        size_t keep_out = 0;
        for (size_t i = 0; i < learnt_crefs_.size(); ++i) {
            uint32_t cref = learnt_crefs_[i];
            if (cl_deleted(cref)) continue;
            uint16_t lbd = cl_lbd(cref);
            if (lbd <= 2) {
                learnt_crefs_[keep_out++] = cref; // Tier 1 Core: permanent
            } else if (lbd <= 6 && (cl_meta(cref) & META_USED)) {
                cl_meta(cref) &= ~META_USED;      // Tier 2 Mid: second chance
                learnt_crefs_[keep_out++] = cref;
            } else {
                local_tier.push_back(cref);
            }
        }
        learnt_crefs_.resize(keep_out);

        std::sort(local_tier.begin(), local_tier.end(), [&](uint32_t a, uint32_t b) {
            if (cl_lbd(a) != cl_lbd(b)) return cl_lbd(a) < cl_lbd(b);
            return cl_size(a) < cl_size(b);
        });

        size_t half = local_tier.size() / 2;
        for (size_t i = 0; i < half; ++i) {
            learnt_crefs_.push_back(local_tier[i]);
        }
        for (size_t i = half; i < local_tier.size(); ++i) {
            uint32_t cref = local_tier[i];
            cl_meta(cref) |= META_DELETED;
            stats_.deleted_clauses++;
            if (prof_.emit_drat) {
                const uint32_t* lits = cl_lits(cref);
                stats_.drat_proof.push_back({true, std::vector<uint32_t>(lits, lits + cl_size(cref))});
            }
        }
    }

    // ---- Sublinear Cooperative Clause Import ----
    void import_shared_clauses() {
        if (!hub_ || decision_level() > 0) return;
        std::vector<SublinearClauseSharingHub::SharedClause> incoming;
        hub_->fetch_clauses(prof_.worker_id, share_cursor_, incoming, 1500);
        for (const auto& sc : incoming) {
            bool valid = true;
            std::vector<uint32_t> clean;
            clean.reserve(sc.lits.size());
            for (uint32_t l : sc.lits) {
                uint32_t v = lit_var(l);
                if (v >= orig_nvars_ || eliminated_[v]) { valid = false; break; }
                int8_t lv = lit_val(l);
                if (lv > 0) { valid = false; break; }
                if (lv == 0) clean.push_back(l);
            }
            if (!valid || clean.empty()) continue;
            stats_.shared_imported++;
            if (clean.size() == 1) {
                enqueue(clean[0], REASON_NONE);
            } else if (clean.size() == 2) {
                add_binary_watch(clean[0], clean[1]);
            } else {
                uint32_t cref = alloc_clause(clean, true, sc.lbd);
                attach_clause(cref);
            }
        }
    }

    // ---- Bidirectional SLS / SBM Hybrid Kick ----
    bool run_sls_kick(uint64_t max_flips) {
        // Extract active unsatisfied clauses at level 0
        std::vector<std::vector<uint32_t>> active_cls;
        active_cls.reserve(orig_crefs_.size() + bin_clauses_.size());
        for (const auto& [a, b] : bin_clauses_) {
            if (eliminated_[lit_var(a)] || eliminated_[lit_var(b)]) continue;
            if (lit_val(a) > 0 || lit_val(b) > 0) continue;
            active_cls.push_back({a, b});
        }
        for (uint32_t cref : orig_crefs_) {
            if (cl_deleted(cref)) continue;
            const uint32_t* lits = cl_lits(cref);
            uint32_t sz = cl_size(cref);
            bool sat = false;
            std::vector<uint32_t> c;
            c.reserve(sz);
            for (uint32_t i = 0; i < sz; ++i) {
                if (lit_val(lits[i]) > 0) { sat = true; break; }
                if (lit_val(lits[i]) == 0) c.push_back(lits[i]);
            }
            if (!sat && !c.empty()) active_cls.push_back(std::move(c));
        }
        // Inject top core glue clauses from CDCL into SLS (Reverse Feed!)
        size_t glue_added = 0;
        for (uint32_t cref : learnt_crefs_) {
            if (glue_added >= 256) break;
            if (cl_deleted(cref) || cl_lbd(cref) > 2 || cl_size(cref) > 4) continue;
            const uint32_t* lits = cl_lits(cref);
            uint32_t sz = cl_size(cref);
            bool sat = false;
            std::vector<uint32_t> c;
            for (uint32_t i = 0; i < sz; ++i) {
                if (lit_val(lits[i]) > 0) { sat = true; break; }
                if (lit_val(lits[i]) == 0) c.push_back(lits[i]);
            }
            if (!sat && !c.empty()) { active_cls.push_back(std::move(c)); glue_added++; }
        }

        if (active_cls.empty()) return false;

        std::vector<int8_t> fixed(nvars_, 0);
        for (uint32_t v = 0; v < nvars_; ++v) {
            if (val_[v] != 0) fixed[v] = val_[v];
        }

        auto sr = HybridSlsSbmScout::run_burst(
            nvars_, active_cls, fixed,
            (stats_.sls_bursts == 0 ? std::vector<int8_t>{} : target_phase_),
            max_flips, rng_(), global_stop_
        );
        stats_.sls_bursts++;
        stats_.sls_flips += sr.flips;

        // Forward Feed: inject best assignment into target_phase_ & bump hot variables!
        for (uint32_t v = 0; v < nvars_ && v < sr.best_assign.size(); ++v) {
            if (sr.best_assign[v] != 0) target_phase_[v] = sr.best_assign[v];
        }
        for (uint32_t hv : sr.hot_vars) {
            if (hv < nvars_ && !eliminated_[hv]) var_bump_activity(hv, 2.0);
        }
        if (hub_) hub_->publish_sls_phase(sr.best_assign, sr.best_unsat);

        if (sr.solved) {
            // Double-check against all active clauses before accepting
            for (uint32_t v = 0; v < nvars_; ++v) {
                if (val_[v] == 0 && !eliminated_[v]) val_[v] = sr.best_assign[v];
            }
            // Verify zero violations on all non-deleted clauses
            for (const auto& [a, b] : bin_clauses_) {
                if (eliminated_[lit_var(a)] || eliminated_[lit_var(b)]) continue;
                if (lit_val(a) <= 0 && lit_val(b) <= 0) {
                    // Revert non-root vars and continue CDCL
                    for (uint32_t v = 0; v < nvars_; ++v) if (fixed[v] == 0) val_[v] = 0;
                    return false;
                }
            }
            for (uint32_t cref : orig_crefs_) {
                if (cl_deleted(cref)) continue;
                bool ok = false;
                const uint32_t* lits = cl_lits(cref);
                for (uint32_t i = 0; i < cl_size(cref); ++i) {
                    if (lit_val(lits[i]) > 0) { ok = true; break; }
                }
                if (!ok) {
                    for (uint32_t v = 0; v < nvars_; ++v) if (fixed[v] == 0) val_[v] = 0;
                    return false;
                }
            }
            return true;
        }
        return false;
    }

    // ========================================================================
    // ENGINE 4: INDUSTRIAL INPROCESSING (Probing + Vivify + ELS + BVE + SBVA)
    // ========================================================================
    bool run_inprocessing_round(bool is_root) {
        if (decision_level() != 0) backtrack(0);
        if (!propagate_root()) return false;

        // 1. Failed Literal Probing (100% RUP-sound for DRAT!)
        if (prof_.enable_probing && !timed_out()) {
            if (!run_failed_literal_probing(is_root ? 400u : 150u)) return false;
        }

        // 2. Clause Vivification (100% RUP-sound for DRAT!)
        if (prof_.enable_vivify && !timed_out()) {
            if (!run_vivification(is_root ? 500u : 250u)) return false;
        }

        // 3. Equivalent Literal Substitution (Tarjan SCC on binary graph)
        // Note: Disabled only when strict DRAT proof logging is active to preserve pure RUP simplicity
        if (is_root && prof_.enable_els && !prof_.emit_drat && !timed_out()) {
            if (!run_els_scc()) return false;
        }

        // 4. Bounded Variable Elimination (SatELite BVE with exact LIFO witness stack)
        if (is_root && prof_.enable_bve && !prof_.emit_drat && !timed_out()) {
            if (!run_bve(1200u)) return false;
        }

        // 5. Structured Bounded Variable Addition (SBVA)
        if (is_root && prof_.enable_sbva && !prof_.emit_drat && !timed_out()) {
            run_sbva(64u);
        }

        return propagate_root();
    }

    // ---- 4A. Failed Literal Probing (rotating cursor covers all vars across rounds) ----
    bool run_failed_literal_probing(uint32_t budget) {
        if (nvars_ == 0) return true;
        uint32_t probed = 0;
        uint32_t visited = 0;
        uint32_t v = probe_cursor_ % nvars_;
        while (visited < nvars_ && probed < budget && !timed_out()) {
            visited++;
            uint32_t cur_v = v;
            v = (v + 1u) % nvars_;
            if (val_[cur_v] != 0 || eliminated_[cur_v]) continue;
            if (watches_[mk_lit(cur_v, false)].empty() && watches_[mk_lit(cur_v, true)].empty()) continue;
            probed++;
            for (int s = 0; s < 2; ++s) {
                if (val_[cur_v] != 0) break;
                uint32_t probe_lit = mk_lit(cur_v, s == 1);
                new_decision_level();
                enqueue(probe_lit, REASON_NONE);
                uint32_t confl = propagate();
                backtrack(0);
                if (confl != INVALID_CREF) {
                    uint32_t forced = lit_neg(probe_lit);
                    stats_.failed_lits++;
                    if (prof_.emit_drat) stats_.drat_proof.push_back({false, {forced}});
                    if (!enqueue(forced, REASON_NONE) || !propagate_root()) return false;
                }
            }
        }
        probe_cursor_ = v;
        return true;
    }

    // ---- 4B. Clause Vivification (rotating cursor across rounds) ----
    bool run_vivification(uint32_t max_clauses) {
        uint32_t checked = 0;
        auto vivify_list = [&](std::vector<uint32_t>& crefs, size_t& cursor) -> bool {
            const size_t initial_n = crefs.size();
            if (initial_n == 0) return true;
            size_t idx = cursor % initial_n;
            for (size_t visited = 0; visited < initial_n; ++visited) {
                if (checked >= max_clauses || timed_out()) break;
                uint32_t cref = crefs[idx];
                idx = (idx + 1u) % initial_n;
                if (cl_deleted(cref)) continue;
                uint32_t sz = cl_size(cref);
                if (sz < 3 || sz > 24) continue;
                checked++;

                // Copy clause literals & skip ONLY this clause in propagate() without stripping watchers!
                std::vector<uint32_t> lits(cl_lits(cref), cl_lits(cref) + sz);
                vivify_ignore_cref_ = cref;

                std::vector<uint32_t> kept;
                kept.reserve(sz);
                bool strengthened = false;

                for (size_t i = 0; i < lits.size(); ++i) {
                    uint32_t l = lits[i];
                    int8_t lv = lit_val(l);
                    if (lv > 0) {
                        // Clause is implied by earlier negated assumptions! Keep l and drop the rest!
                        kept.push_back(l);
                        if (kept.size() < lits.size()) strengthened = true;
                        break;
                    }
                    if (lv < 0) {
                        // Literal is redundant (falsified by earlier negated assumptions)!
                        strengthened = true;
                        continue;
                    }
                    kept.push_back(l);
                    new_decision_level();
                    enqueue(lit_neg(l), REASON_NONE);
                    uint32_t confl = propagate();
                    if (confl != INVALID_CREF) {
                        if (kept.size() < lits.size()) strengthened = true;
                        break;
                    }
                }
                backtrack(0);
                vivify_ignore_cref_ = INVALID_CREF;

                if (!strengthened) continue;

                cl_meta(cref) |= META_DELETED;
                stats_.vivified_lits += (sz - kept.size());
                if (prof_.emit_drat) {
                    stats_.drat_proof.push_back({false, kept});
                    stats_.drat_proof.push_back({true, lits});
                }
                if (kept.empty()) return false;
                if (kept.size() == 1) {
                    if (!enqueue(kept[0], REASON_NONE) || !propagate_root()) return false;
                } else if (kept.size() == 2) {
                    add_binary_watch(kept[0], kept[1]);
                } else {
                    uint32_t ncref = alloc_clause(kept, cl_learned(cref), std::min<uint16_t>(cl_lbd(cref), static_cast<uint16_t>(kept.size())));
                    attach_clause(ncref);
                }
            }
            cursor = idx;
            return true;
        };

        if (!vivify_list(learnt_crefs_, vivify_learnt_cursor_)) return false;
        if (!vivify_list(orig_crefs_, vivify_orig_cursor_)) return false;
        return true;
    }

    // ---- 4C. Equivalent Literal Substitution (Tarjan SCC on Binary Implication Graph) ----
    bool run_els_scc() {
        if (bin_clauses_.empty() || nvars_ > 200000) return true;
        const uint32_t nlits = 2u * nvars_;
        std::vector<std::vector<uint32_t>> adj(nlits);
        for (const auto& [a, b] : bin_clauses_) {
            if (eliminated_[lit_var(a)] || eliminated_[lit_var(b)]) continue;
            if (lit_val(a) != 0 || lit_val(b) != 0) continue;
            adj[lit_neg(a)].push_back(b);
            adj[lit_neg(b)].push_back(a);
        }

        // Iterative Tarjan SCC
        std::vector<int32_t> index(nlits, -1), low(nlits, 0), comp(nlits, -1);
        std::vector<uint8_t> on_stack(nlits, 0);
        std::vector<uint32_t> tarjan_st;
        int32_t cur_idx = 0, cur_comp = 0;

        struct Frame { uint32_t u; size_t ei; };
        std::vector<Frame> call_st;

        for (uint32_t start = 0; start < nlits; ++start) {
            if (index[start] != -1 || adj[start].empty()) continue;
            call_st.push_back({start, 0});
            index[start] = low[start] = cur_idx++;
            tarjan_st.push_back(start);
            on_stack[start] = 1;

            while (!call_st.empty()) {
                auto& f = call_st.back();
                if (f.ei < adj[f.u].size()) {
                    uint32_t w = adj[f.u][f.ei++];
                    if (index[w] == -1) {
                        index[w] = low[w] = cur_idx++;
                        tarjan_st.push_back(w);
                        on_stack[w] = 1;
                        call_st.push_back({w, 0});
                    } else if (on_stack[w]) {
                        low[f.u] = std::min(low[f.u], index[w]);
                    }
                } else {
                    uint32_t u = f.u;
                    call_st.pop_back();
                    if (!call_st.empty()) {
                        low[call_st.back().u] = std::min(low[call_st.back().u], low[u]);
                    }
                    if (low[u] == index[u]) {
                        while (true) {
                            uint32_t w = tarjan_st.back();
                            tarjan_st.pop_back();
                            on_stack[w] = 0;
                            comp[w] = cur_comp;
                            if (w == u) break;
                        }
                        cur_comp++;
                    }
                }
            }
        }

        // Check for contradiction x == ~x and pick canonical representative per SCC
        std::vector<uint32_t> repr(nlits);
        for (uint32_t l = 0; l < nlits; ++l) repr[l] = l;
        std::vector<uint32_t> comp_rep(static_cast<size_t>(cur_comp), INVALID_LIT);

        bool any_merged = false;
        for (uint32_t v = 0; v < nvars_; ++v) {
            if (eliminated_[v] || val_[v] != 0) continue;
            uint32_t p = mk_lit(v, false), q = mk_lit(v, true);
            if (comp[p] != -1 && comp[p] == comp[q]) return false; // x <-> ~x => UNSAT!
            if (comp[p] == -1 && comp[q] == -1) continue;

            // Check BOTH positive and negative literal SCCs so negated equivalences (x <-> ~y) also merge!
            uint32_t target_cr = INVALID_LIT;
            if (comp[p] != -1 && comp_rep[static_cast<size_t>(comp[p])] != INVALID_LIT) {
                target_cr = comp_rep[static_cast<size_t>(comp[p])];
            } else if (comp[q] != -1 && comp_rep[static_cast<size_t>(comp[q])] != INVALID_LIT) {
                target_cr = lit_neg(comp_rep[static_cast<size_t>(comp[q])]);
            }

            if (target_cr == INVALID_LIT) {
                if (comp[p] != -1) comp_rep[static_cast<size_t>(comp[p])] = p;
                if (comp[q] != -1) comp_rep[static_cast<size_t>(comp[q])] = q;
            } else if (lit_var(target_cr) != v) {
                repr[p] = target_cr;
                repr[q] = lit_neg(target_cr);
                eliminated_[v] = 1;
                stats_.els_merged++;
                any_merged = true;
                ReconEntry re;
                re.pivot_var = v;
                re.is_equiv = true;
                re.equiv_lit = target_cr;
                recon_stack_.push_back(std::move(re));
            }
        }

        if (!any_merged) return true;

        // Rebuild clauses cleanly with substituted representatives
        std::vector<std::vector<uint32_t>> rebuilt;
        rebuilt.reserve(orig_crefs_.size() + bin_clauses_.size());
        for (const auto& [a, b] : bin_clauses_) {
            rebuilt.push_back({repr[a], repr[b]});
        }
        for (uint32_t cref : orig_crefs_) {
            if (cl_deleted(cref)) continue;
            const uint32_t* lits = cl_lits(cref);
            std::vector<uint32_t> nc(cl_size(cref));
            for (uint32_t i = 0; i < cl_size(cref); ++i) nc[i] = repr[lits[i]];
            rebuilt.push_back(std::move(nc));
        }

        return rebuild_clauses_from(rebuilt);
    }

    // ---- 4D. Bounded Variable Elimination (SatELite BVE with Exact Reconstruction Stack) ----
    bool run_bve(uint32_t max_elims) {
        if (nvars_ > 200000) return true;

        // Collect all active clauses into compact vector for clean occurrence indexing
        std::vector<std::vector<uint32_t>> cls;
        cls.reserve(orig_crefs_.size() + bin_clauses_.size());
        for (const auto& [a, b] : bin_clauses_) {
            if (lit_val(a) > 0 || lit_val(b) > 0) continue;
            std::vector<uint32_t> c;
            if (lit_val(a) == 0) c.push_back(a);
            if (lit_val(b) == 0) c.push_back(b);
            if (c.empty()) return false;
            cls.push_back(std::move(c));
        }
        for (uint32_t cref : orig_crefs_) {
            if (cl_deleted(cref)) continue;
            const uint32_t* lits = cl_lits(cref);
            std::vector<uint32_t> c;
            bool sat = false;
            for (uint32_t i = 0; i < cl_size(cref); ++i) {
                if (lit_val(lits[i]) > 0) { sat = true; break; }
                if (lit_val(lits[i]) == 0) c.push_back(lits[i]);
            }
            if (sat) continue;
            if (c.empty()) return false;
            cls.push_back(std::move(c));
        }

        std::vector<uint8_t> alive(cls.size(), 1);
        std::vector<std::vector<uint32_t>> occ(2u * nvars_);
        for (uint32_t ci = 0; ci < cls.size(); ++ci) {
            for (uint32_t l : cls[ci]) occ[l].push_back(ci);
        }

        uint32_t eliminated_now = 0;
        for (uint32_t v = 0; v < nvars_ && eliminated_now < max_elims; ++v) {
            if (val_[v] != 0 || eliminated_[v]) continue;
            uint32_t p = mk_lit(v, false), q = mk_lit(v, true);
            std::vector<uint32_t> pos, neg;
            for (uint32_t ci : occ[p]) if (alive[ci]) pos.push_back(ci);
            for (uint32_t ci : occ[q]) if (alive[ci]) neg.push_back(ci);

            if (pos.empty() && neg.empty()) continue;
            if (pos.size() > 10 || neg.size() > 10) continue;

            // Pure literal elimination (0 occurrences on one polarity!)
            if (pos.empty() || neg.empty()) {
                uint32_t forced = pos.empty() ? q : p;
                if (!enqueue(forced, REASON_NONE)) return false;
                for (uint32_t ci : (pos.empty() ? neg : pos)) alive[ci] = 0;
                eliminated_[v] = 1;
                stats_.bve_eliminated++;
                eliminated_now++;
                continue;
            }

            // Compute all non-tautological resolvents on v
            std::vector<std::vector<uint32_t>> resolvents;
            bool too_big = false;
            const size_t max_allowed = pos.size() + neg.size();
            for (uint32_t pi : pos) {
                for (uint32_t ni : neg) {
                    std::vector<uint32_t> res;
                    res.reserve(cls[pi].size() + cls[ni].size() - 2);
                    bool taut = false;
                    for (uint32_t l : cls[pi]) if (l != p) res.push_back(l);
                    for (uint32_t l : cls[ni]) {
                        if (l == q) continue;
                        bool dup = false;
                        for (uint32_t el : res) {
                            if (el == lit_neg(l)) { taut = true; break; }
                            if (el == l) { dup = true; break; }
                        }
                        if (taut) break;
                        if (!dup) res.push_back(l);
                    }
                    if (taut) continue;
                    if (res.size() > 16) { too_big = true; break; }
                    resolvents.push_back(std::move(res));
                    if (resolvents.size() > max_allowed) { too_big = true; break; }
                }
                if (too_big) break;
            }
            if (too_big) continue;

            // Push witness clauses onto LIFO reconstruction stack (put pivot literal at [0]!)
            ReconEntry re;
            re.pivot_var = v;
            re.is_equiv = false;
            for (uint32_t ci : pos) {
                std::vector<uint32_t> wc = cls[ci];
                auto it = std::find(wc.begin(), wc.end(), p);
                if (it != wc.end()) std::swap(wc[0], *it);
                re.witness_clauses.push_back(std::move(wc));
                alive[ci] = 0;
            }
            for (uint32_t ci : neg) {
                std::vector<uint32_t> wc = cls[ci];
                auto it = std::find(wc.begin(), wc.end(), q);
                if (it != wc.end()) std::swap(wc[0], *it);
                re.witness_clauses.push_back(std::move(wc));
                alive[ci] = 0;
            }
            recon_stack_.push_back(std::move(re));
            eliminated_[v] = 1;
            stats_.bve_eliminated++;
            eliminated_now++;

            for (auto& r : resolvents) {
                if (r.empty()) return false;
                uint32_t nci = static_cast<uint32_t>(cls.size());
                for (uint32_t l : r) occ[l].push_back(nci);
                cls.push_back(std::move(r));
                alive.push_back(1);
            }
        }

        if (eliminated_now == 0) return true;
        std::vector<std::vector<uint32_t>> final_cls;
        final_cls.reserve(cls.size());
        for (size_t i = 0; i < cls.size(); ++i) {
            if (alive[i]) final_cls.push_back(std::move(cls[i]));
        }
        return rebuild_clauses_from(final_cls);
    }

    // ---- 4E. Structured Bounded Variable Addition (SBVA) ----
    // Compresses clause bicliques (|M_lits| * |M_cls| > |M_lits| + |M_cls|) via helper var z
    void run_sbva(uint32_t max_additions) {
        if (orig_crefs_.size() < 20 || nvars_ > 100000) return;

        // Build literal -> clause occurrences on orig_crefs_ (length 3..8)
        const uint32_t orig_lits = 2u * nvars_;
        std::vector<std::vector<uint32_t>> occ(orig_lits);
        for (uint32_t cref : orig_crefs_) {
            if (cl_deleted(cref)) continue;
            uint32_t sz = cl_size(cref);
            if (sz < 3 || sz > 8) continue;
            const uint32_t* lits = cl_lits(cref);
            for (uint32_t i = 0; i < sz; ++i) {
                if (lits[i] < occ.size()) occ[lits[i]].push_back(cref);
            }
        }

        // Look for literal pairs (l1, l2) sharing >= 3 identical clause remainders (2*m > 2+m for m>=3)
        uint32_t added = 0;
        std::vector<uint32_t> rem_buf;
        rem_buf.reserve(8);
        auto hash_remainder = [](const std::vector<uint32_t>& rem) noexcept -> uint64_t {
            uint64_t h = 1469598103934665603ULL;
            for (uint32_t lit : rem) {
                h ^= static_cast<uint64_t>(lit) + 0x9e3779b97f4a7c15ULL;
                h *= 1099511628211ULL;
            }
            return h;
        };
        auto fill_sorted_rem = [&](uint32_t cref, uint32_t exclude_lit, std::vector<uint32_t>& out) {
            out.clear();
            const uint32_t* lits = cl_lits(cref);
            const uint32_t sz = cl_size(cref);
            for (uint32_t i = 0; i < sz; ++i) {
                if (lits[i] != exclude_lit) out.push_back(lits[i]);
            }
            std::sort(out.begin(), out.end());
        };

        for (uint32_t l1 = 0; l1 < orig_lits && added < max_additions; ++l1) {
            if (l1 >= occ.size() || occ[l1].size() < 3 || occ[l1].size() > 64) continue;
            if (val_[lit_var(l1)] != 0 || eliminated_[lit_var(l1)]) continue;

            // Hash sorted clause remainders C \ {l1} into bounded collision buckets
            std::unordered_map<uint64_t, std::vector<uint32_t>> rem_map;
            rem_map.reserve(occ[l1].size() * 2u);
            std::vector<uint32_t> cand_l2;
            std::unordered_set<uint32_t> seen_l2;
            cand_l2.reserve(32);

            for (uint32_t cref : occ[l1]) {
                if (cl_deleted(cref)) continue;
                fill_sorted_rem(cref, l1, rem_buf);
                if (rem_buf.size() < 2) continue;
                uint64_t h = hash_remainder(rem_buf);
                auto& bucket = rem_map[h];
                if (bucket.size() < 8u) bucket.push_back(cref);

                // Discover partner literals l2 co-occurring with the smallest literal of the remainder
                const uint32_t pivot = rem_buf[0];
                if (pivot < occ.size() && occ[pivot].size() <= 64 && cand_l2.size() < 64) {
                    for (uint32_t pcref : occ[pivot]) {
                        if (cl_deleted(pcref) || cl_size(pcref) != rem_buf.size() + 1u) continue;
                        const uint32_t* plits = cl_lits(pcref);
                        const uint32_t psz = cl_size(pcref);
                        for (uint32_t pi = 0; pi < psz; ++pi) {
                            const uint32_t cand = plits[pi];
                            if (cand <= l1 || cand == lit_neg(l1) || cand >= orig_lits || cand >= occ.size()) continue;
                            if (occ[cand].size() < 3 || occ[cand].size() > 64) continue;
                            if (val_[lit_var(cand)] != 0 || eliminated_[lit_var(cand)]) continue;
                            if (seen_l2.insert(cand).second) {
                                cand_l2.push_back(cand);
                                if (cand_l2.size() >= 64) break;
                            }
                        }
                        if (cand_l2.size() >= 64) break;
                    }
                }
            }
            if (rem_map.size() < 3 || cand_l2.empty()) continue;

            // Find partner literal l2 matching >= 3 remainders
            uint32_t best_l2 = INVALID_LIT;
            std::vector<std::pair<uint32_t, uint32_t>> best_pairs;
            std::vector<uint32_t> r1, r2;
            r1.reserve(8);
            r2.reserve(8);

            for (uint32_t l2 : cand_l2) {
                if (l2 >= occ.size()) continue;
                std::vector<std::pair<uint32_t, uint32_t>> pairs;
                for (uint32_t cref2 : occ[l2]) {
                    if (cl_deleted(cref2)) continue;
                    const uint32_t sz2 = cl_size(cref2);
                    fill_sorted_rem(cref2, l2, r2);
                    if (r2.size() + 1u != sz2) continue;
                    uint64_t h = hash_remainder(r2);
                    auto it = rem_map.find(h);
                    if (it != rem_map.end()) {
                        for (uint32_t cref1 : it->second) {
                            if (cl_deleted(cref1) || cl_size(cref1) != sz2) continue;
                            fill_sorted_rem(cref1, l1, r1);
                            if (r1 == r2) {
                                pairs.push_back({cref1, cref2});
                                break;
                            }
                        }
                    }
                }
                if (pairs.size() >= 3 && pairs.size() > best_pairs.size()) {
                    best_pairs = std::move(pairs);
                    best_l2 = l2;
                }
            }

            if (best_l2 != INVALID_LIT && best_pairs.size() >= 3) {
                // Introduce fresh SBVA helper variable z:
                // (~z v l1), (~z v l2), and for each matched remainder R: (z v R)
                // Replacing 2*m clauses with (2 + m) clauses (strictly smaller for m >= 3)!
                uint32_t z = add_fresh_var();
                occ.resize(2u * nvars_);
                uint32_t zp = mk_lit(z, false), zn = mk_lit(z, true);
                add_binary_watch(zn, l1);
                add_binary_watch(zn, best_l2);
                for (const auto& [c1, c2] : best_pairs) {
                    if (cl_deleted(c1) || cl_deleted(c2)) continue;
                    std::vector<uint32_t> new_c;
                    new_c.push_back(zp);
                    for (uint32_t i = 0; i < cl_size(c1); ++i) {
                        if (cl_lits(c1)[i] != l1) new_c.push_back(cl_lits(c1)[i]);
                    }
                    cl_meta(c1) |= META_DELETED;
                    cl_meta(c2) |= META_DELETED;
                    uint32_t ncref = alloc_clause(new_c, false, static_cast<uint16_t>(new_c.size()));
                    attach_clause(ncref);
                }
                stats_.sbva_added_vars++;
                added++;
            }
        }
    }

    bool rebuild_clauses_from(const std::vector<std::vector<uint32_t>>& cls) {
        arena_.clear();
        orig_crefs_.clear();
        learnt_crefs_.clear();
        bin_clauses_.clear();
        for (auto& w : watches_) w.clear();
        for (const auto& c : cls) {
            if (!add_input_clause(c)) return false;
        }
        return propagate_root();
    }

    // ---- Finalizers ----
    WorkerStats finish_unsat() {
        stats_.status = SatStatus::UNSAT;
        if (prof_.emit_drat) {
            stats_.drat_proof.push_back({false, {}}); // Terminal empty clause 0
        }
        return stats_;
    }

    WorkerStats finish_sat() {
        // Fill any unassigned active variables
        std::vector<int8_t> full_val = val_;
        for (uint32_t v = 0; v < nvars_; ++v) {
            if (full_val[v] == 0) full_val[v] = (saved_phase_[v] != 0 ? saved_phase_[v] : 1);
        }

        // Exact LIFO reconstruction of BVE & ELS variables!
        for (size_t i = recon_stack_.size(); i > 0; --i) {
            const auto& re = recon_stack_[i - 1];
            if (re.is_equiv) {
                uint32_t ev = lit_var(re.equiv_lit);
                int8_t v_val = (ev < full_val.size() && full_val[ev] != 0) ? full_val[ev] : 1;
                full_val[re.pivot_var] = lit_sign(re.equiv_lit) ? static_cast<int8_t>(-v_val) : v_val;
            } else {
                // Start with positive polarity; if any witness clause is falsified, flip pivot_var to satisfy it
                full_val[re.pivot_var] = 1;
                auto check_all = [&]() -> bool {
                    for (const auto& wc : re.witness_clauses) {
                        bool sat = false;
                        for (uint32_t l : wc) {
                            uint32_t v = lit_var(l);
                            int8_t mv = full_val[v];
                            if ((lit_sign(l) && mv < 0) || (!lit_sign(l) && mv > 0)) { sat = true; break; }
                        }
                        if (!sat) return false;
                    }
                    return true;
                };
                if (!check_all()) full_val[re.pivot_var] = -1;
            }
        }

        full_val.resize(orig_nvars_);
        stats_.model = std::move(full_val);
        stats_.status = SatStatus::SAT;
        return stats_;
    }
};

// ============================================================================
// MASTER ORCHESTRATOR: RUDRA-SAT-APEX (6-ENGINE PARALLEL + CERTIFIED SOLVER)
// ============================================================================
struct SatApexConfig {
    double time_limit_sec = 15.0;
    int    num_threads = 4;
    bool   enable_gf2_xor = true;
    bool   enable_sls_hybrid = true;
    bool   enable_inprocessing = true;
    bool   enable_sbva = true;
    bool   emit_and_verify_drat = true;
    bool   emit_and_verify_lrat = true;
    std::string export_drat_path = "sat_proof.drat";
    std::string export_lrat_path = ""; // auto-derived from export_drat_path (.lrat) if empty
};

struct SatApexReport {
    SatStatus status = SatStatus::UNKNOWN_TIMEOUT;
    std::string winning_engine = "None";
    uint32_t num_vars = 0;
    size_t   num_clauses = 0;
    size_t   satisfied_clauses = 0;
    size_t   unsatisfied_clauses = 0;
    std::vector<int8_t> model; // +1 / -1 per variable (if SAT)

    // Mathematical Proof Certification
    bool model_verified = false;
    bool drat_proof_generated = false;
    bool drat_proof_verified = false;
    size_t drat_steps = 0;
    bool lrat_proof_verified = false;
    size_t lrat_steps = 0;
    std::string lrat_path;
    bool xor_cert_verified = false;
    size_t xors_extracted = 0;
    size_t xor_units_derived = 0;
    size_t xor_equivs_derived = 0;
    bool proof_required_unverified = false;
    std::string proof_type = "NONE";

    // Telemetry
    double elapsed_ms = 0.0;
    uint64_t conflicts = 0;
    uint64_t decisions = 0;
    uint64_t propagations = 0;
    uint64_t restarts = 0;
    uint64_t bve_eliminated = 0;
    uint64_t els_merged = 0;
    uint64_t vivified_lits = 0;
    uint64_t failed_lits = 0;
    uint64_t sbva_added_vars = 0;
    uint64_t sls_flips = 0;
    uint64_t shared_clauses = 0;
    std::string cnf_sha256;
    std::string sha256_merkle_seal;
};

inline const char* sat_report_status_str(const SatApexReport& rep) noexcept {
    if (rep.status == SatStatus::UNSAT && rep.proof_required_unverified) {
        return "UNSAT_UNVERIFIED";
    }
    return sat_status_str(rep.status);
}

class RudraSatApexEngine {
public:
    static SatApexReport solve(const CnfFormula& orig, const SatApexConfig& cfg = SatApexConfig{}) {
        const auto t0 = std::chrono::steady_clock::now();
        SatApexReport rep;
        rep.num_vars = orig.num_vars;
        rep.num_clauses = orig.num_clauses();
        rep.cnf_sha256 = orig.compute_sha256();

        auto resolve_lrat_path = [&]() -> std::string {
            if (!cfg.export_lrat_path.empty()) return cfg.export_lrat_path;
            if (cfg.export_drat_path.empty()) return "";
            std::string p = cfg.export_drat_path;
            if (p.size() >= 5 && p.substr(p.size() - 5) == ".drat") {
                return p.substr(0, p.size() - 5) + ".lrat";
            }
            return p + ".lrat";
        };

        auto finalize_drat_and_lrat = [&](const std::vector<DratStep>& proof_steps, const std::string& ok_tag) {
            if (proof_steps.empty()) return;
            rep.drat_proof_generated = true;
            rep.drat_steps = proof_steps.size();
            auto chk = DratProofChecker::verify(orig, proof_steps);
            rep.drat_proof_verified = chk.verified;
            if (chk.verified && !cfg.export_drat_path.empty()) {
                if (!DratProofChecker::export_drat_file(proof_steps, cfg.export_drat_path)) {
                    rep.drat_proof_verified = false;
                }
            }
            if (rep.drat_proof_verified && cfg.emit_and_verify_lrat) {
                std::vector<LratStep> lrat;
                std::string lerr;
                if (DratProofChecker::synthesize_and_verify_lrat(orig, proof_steps, lrat, lerr)) {
                    rep.lrat_proof_verified = true;
                    rep.lrat_steps = lrat.size();
                    std::string lp = resolve_lrat_path();
                    if (!lp.empty()) {
                        if (DratProofChecker::export_lrat_file(lrat, lp)) {
                            rep.lrat_path = lp;
                        } else {
                            rep.lrat_proof_verified = false;
                        }
                    }
                }
            }
            if (rep.drat_proof_verified) {
                rep.proof_type = rep.lrat_proof_verified ? (ok_tag + "+LRAT_VERIFIED") : ok_tag;
            } else if (rep.proof_type == "NONE") {
                rep.proof_type = chk.verified
                    ? "DRAT_EXPORT_FAIL"
                    : ("DRAT_CHECK_FAIL:" + chk.failure_reason);
            }
        };

        // Trivial empty formula check
        if (orig.clauses.empty()) {
            rep.status = SatStatus::SAT;
            rep.winning_engine = "Trivial_Empty_CNF";
            rep.model.assign(orig.num_vars, 1);
            rep.model_verified = true;
            rep.proof_type = "SAT_MODEL_VERIFIED";
            finalize_seal(rep, t0);
            return rep;
        }

        // Phase 1: Crypto-Crusher AVX2 GF(2) XOR Detection & Gauss-Jordan Elimination (time-budgeted)
        Gf2XorEngine::Gf2Result gf2;
        if (cfg.enable_gf2_xor) {
            const double gf2_budget = std::min(2.0, std::max(0.1, cfg.time_limit_sec * 0.25));
            gf2 = Gf2XorEngine::extract_and_eliminate(orig, 16384, gf2_budget);
            rep.xors_extracted = gf2.xors_extracted;
            rep.xor_units_derived = gf2.units_derived;
            rep.xor_equivs_derived = gf2.equivs_derived;
            if (gf2.unsat) {
                bool cert_ok = DratProofChecker::verify_xor_unsat_cert(orig, gf2.unsat_cert);
                if (cert_ok) {
                    rep.status = SatStatus::UNSAT;
                    rep.winning_engine = "GF2_AVX2_GaussJordan_XOR";
                    rep.xor_cert_verified = true;
                    rep.proof_type = "GF2_LINEAR_ALGEBRA_CERT_VERIFIED";
                    // Unified XOR-to-DRAT/LRAT Bridge: synthesize standard pure-RUP DRAT + LRAT from minimal active XOR core!
                    if (cfg.emit_and_verify_drat && !gf2.unsat_cert.active_eq_indices.empty()) {
                        CnfFormula core_cnf;
                        core_cnf.num_vars = orig.num_vars;
                        std::unordered_set<uint32_t> seen_ci;
                        for (uint32_t eqi : gf2.unsat_cert.active_eq_indices) {
                            if (eqi >= gf2.unsat_cert.equations.size()) continue;
                            for (uint32_t ci : gf2.unsat_cert.equations[eqi].source_clause_indices) {
                                if (ci < orig.clauses.size() && seen_ci.insert(ci).second) {
                                    core_cnf.clauses.push_back(orig.clauses[ci]);
                                }
                            }
                        }
                        if (!core_cnf.clauses.empty() && core_cnf.clauses.size() <= 4096) {
                            WorkerProfile xp;
                            xp.worker_id = 0;
                            xp.emit_drat = true;
                            xp.enable_inprocessing = false;
                            xp.enable_bve = false;
                            xp.enable_els = false;
                            xp.enable_vivify = false;
                            xp.enable_probing = false;
                            xp.enable_sbva = false;
                            xp.use_clause_sharing = false;
                            CdclArenaSolver xsolver(xp, nullptr);
                            auto xws = xsolver.solve(core_cnf, std::min(1.5, cfg.time_limit_sec * 0.25), nullptr);
                            if (xws.status == SatStatus::UNSAT && !xws.drat_proof.empty()) {
                                finalize_drat_and_lrat(xws.drat_proof, "GF2_XOR+DRAT_RUP_VERIFIED");
                            }
                        }
                    }
                    finalize_seal(rep, t0);
                    return rep;
                }
            }
        }

        // Phase 2: MallobSat-Inspired OpenMP Diversified Cooperative Portfolio
        int avail_threads = 1;
#if defined(_OPENMP)
        avail_threads = omp_get_max_threads();
#endif
        int nworkers = std::max(1, std::min({cfg.num_threads, avail_threads, 64}));
        // For tiny formulas (< 400 clauses), single certified CDCL+DRAT worker avoids OpenMP launch overhead
        if (orig.clauses.size() < 400 && !cfg.enable_sls_hybrid) nworkers = 1;
        if (orig.clauses.size() < 200) nworkers = 1;

        SublinearClauseSharingHub hub;
        hub.reset(orig.num_vars);
        std::atomic<bool> global_stop{false};
        std::atomic<int> winner_idx{-1};
        std::vector<WorkerStats> wstats(static_cast<size_t>(nworkers));
        std::vector<std::string> wnames(static_cast<size_t>(nworkers));

        auto build_profile = [&](int tid) -> WorkerProfile {
            WorkerProfile p;
            p.worker_id = tid;
            p.seed = 2026ULL + static_cast<uint64_t>(tid) * 104729ULL;
            if (tid == 0) {
                // Worker 0: Certified Kissat-4 CDCL + DRAT Prover (100% self-contained RUP/RAT proof!)
                wnames[0] = "CDCL_Kissat4_Certified_DRAT";
                p.emit_drat = cfg.emit_and_verify_drat;
                p.enable_inprocessing = cfg.enable_inprocessing;
                p.enable_bve = !cfg.emit_and_verify_drat;
                p.enable_els = !cfg.emit_and_verify_drat;
                p.enable_vivify = true;
                p.enable_probing = true;
                p.enable_sbva = false;
                p.enable_sls_hybrid = cfg.enable_sls_hybrid;
                p.start_focused = true;
                p.use_clause_sharing = !cfg.emit_and_verify_drat;
            } else if (tid == 1) {
                // Worker 1: Full Inprocessing (ELS + BVE + GF2 + Cooperative Clause Sharing)
                wnames[1] = "CDCL_BVE_ELS_GF2_Cooperative";
                p.emit_drat = false;
                p.enable_inprocessing = cfg.enable_inprocessing;
                p.enable_bve = true;
                p.enable_els = true;
                p.enable_vivify = true;
                p.enable_probing = true;
                p.enable_sbva = false;
                p.enable_sls_hybrid = false;
                p.start_focused = false;
                p.use_clause_sharing = true;
            } else if (tid == 2) {
                // Worker 2: CaDiCaL + SBVA + Inverted Rephasing + Cooperative Clause Sharing
                wnames[2] = "CDCL_SBVA_CaDiCaL_Explorer";
                p.emit_drat = false;
                p.enable_inprocessing = cfg.enable_inprocessing;
                p.enable_bve = true;
                p.enable_els = true;
                p.enable_vivify = true;
                p.enable_probing = false;
                p.enable_sbva = cfg.enable_sbva;
                p.enable_sls_hybrid = false;
                p.start_focused = true;
                p.invert_initial_phase = true;
                p.use_clause_sharing = true;
            } else if (tid == 3) {
                // Worker 3: Dedicated ProbSAT/NuWLS + Continuous Tensor-SBM Scout
                wnames[3] = "Hybrid_TensorSBM_ProbSAT_Scout";
                p.emit_drat = false;
            } else {
                // Workers 4+: Diversified cooperative CDCL portfolio (scaling cleanly across 6C/12T+ CPUs)
                wnames[tid] = "CDCL_Portfolio_W" + std::to_string(tid);
                p.emit_drat = false;
                p.enable_inprocessing = cfg.enable_inprocessing;
                p.enable_bve = (tid % 2 == 0);
                p.enable_els = (tid % 3 != 0);
                p.enable_vivify = (tid % 4 != 2);
                p.enable_probing = (tid % 2 == 1);
                p.enable_sbva = (cfg.enable_sbva && (tid % 4 == 0));
                p.enable_sls_hybrid = false;
                p.start_focused = ((tid & 1) == 0);
                p.invert_initial_phase = ((tid & 2) != 0);
                p.use_clause_sharing = true;
            }
            return p;
        };

#if defined(_OPENMP)
        #pragma omp parallel num_threads(nworkers)
        {
            int tid = omp_get_thread_num();
#else
        for (int tid = 0; tid < nworkers; ++tid) {
#endif
            WorkerProfile wp = build_profile(tid);
            if (tid == 3 && cfg.enable_sls_hybrid) {
                // Dedicated continuous local-search / SBM scout feeding best phases to CDCL siblings
                // Cache occurrence lists ONCE and seed sound GF(2) derived units!
                std::vector<std::vector<uint32_t>> pos_occ(orig.num_vars), neg_occ(orig.num_vars);
                for (uint32_t ci = 0; ci < orig.clauses.size(); ++ci) {
                    for (uint32_t l : orig.clauses[ci]) {
                        uint32_t v = lit_var(l);
                        if (v >= orig.num_vars) continue;
                        if (lit_sign(l)) neg_occ[v].push_back(ci);
                        else pos_occ[v].push_back(ci);
                    }
                }
                std::vector<int8_t> sls_fixed(orig.num_vars, 0);
                bool unit_conflict = false;
                for (uint32_t ul : gf2.derived_units) {
                    uint32_t v = lit_var(ul);
                    if (v >= orig.num_vars) continue;
                    int8_t sgn = lit_sign(ul) ? -1 : 1;
                    if (sls_fixed[v] != 0 && sls_fixed[v] != sgn) { unit_conflict = true; break; }
                    sls_fixed[v] = sgn;
                }
                if (unit_conflict) sls_fixed.assign(orig.num_vars, 0);

                uint64_t iter = 0;
                while (!global_stop.load(std::memory_order_relaxed)) {
                    double el = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                    if (el >= cfg.time_limit_sec) break;
                    auto sr = HybridSlsSbmScout::run_burst(
                        orig.num_vars, orig.clauses, sls_fixed, {},
                        25000ULL, wp.seed + iter * 7919ULL, &global_stop,
                        &pos_occ, &neg_occ
                    );
                    wstats[tid].sls_flips += sr.flips;
                    wstats[tid].sls_bursts++;
                    hub.publish_sls_phase(sr.best_assign, sr.best_unsat);
                    if (sr.solved) {
                        size_t unsat_chk = 0;
                        if (orig.verify_model(sr.best_assign, unsat_chk)) {
                            wstats[tid].status = SatStatus::SAT;
                            wstats[tid].model = std::move(sr.best_assign);
                            int expected = -1;
                            if (winner_idx.compare_exchange_strong(expected, tid)) {
                                global_stop.store(true, std::memory_order_relaxed);
                            }
                            break;
                        }
                    }
                    iter++;
                }
            } else {
                CdclArenaSolver solver(wp, &hub);
                WorkerStats ws = solver.solve(
                    orig, cfg.time_limit_sec, &global_stop,
                    gf2.derived_units, gf2.derived_binary
                );
                if (ws.status == SatStatus::SAT) {
                    size_t unsat_chk = 0;
                    if (!orig.verify_model(ws.model, unsat_chk)) {
                        ws.status = SatStatus::UNKNOWN_TIMEOUT; // Never accept an unverified SAT!
                    }
                }
                wstats[tid] = std::move(ws);
                if (wstats[tid].status == SatStatus::SAT || wstats[tid].status == SatStatus::UNSAT) {
                    int expected = -1;
                    if (winner_idx.compare_exchange_strong(expected, tid)) {
                        global_stop.store(true, std::memory_order_relaxed);
                    }
                }
            }
        }

        // Aggregate telemetry across workers
        for (const auto& ws : wstats) {
            rep.conflicts       += ws.conflicts;
            rep.decisions       += ws.decisions;
            rep.propagations    += ws.propagations;
            rep.restarts        += ws.restarts;
            rep.bve_eliminated  += ws.bve_eliminated;
            rep.els_merged      += ws.els_merged;
            rep.vivified_lits   += ws.vivified_lits;
            rep.failed_lits     += ws.failed_lits;
            rep.sbva_added_vars += ws.sbva_added_vars;
            rep.sls_flips       += ws.sls_flips;
        }
        rep.shared_clauses = hub.total_shared();

        int win = winner_idx.load();
        // Prefer Worker 0 if both Worker 0 and another worker proved UNSAT and Worker 0 has a DRAT proof!
        if (win > 0 && wstats[0].status == SatStatus::UNSAT && !wstats[0].drat_proof.empty()) {
            win = 0;
        }

        if (win >= 0) {
            const auto& ws = wstats[static_cast<size_t>(win)];
            rep.status = ws.status;
            rep.winning_engine = wnames[static_cast<size_t>(win)];

            if (ws.status == SatStatus::SAT) {
                rep.model = ws.model;
                size_t unsat_c = 0;
                rep.model_verified = orig.verify_model(rep.model, unsat_c);
                rep.unsatisfied_clauses = unsat_c;
                rep.satisfied_clauses = orig.num_clauses() - unsat_c;
                rep.proof_type = rep.model_verified ? "SAT_MODEL_ZERO_TRUST_VERIFIED" : "SAT_VERIFY_FAILED";
            } else if (ws.status == SatStatus::UNSAT) {
                // If winning worker didn't record DRAT (e.g., Worker 1/2 beat Worker 0) and DRAT requested,
                // run fast certified Worker 0 check if budget allows (< 20% left) or report CDCL_UNSAT
                std::vector<DratStep> proof_to_check = ws.drat_proof;
                if (proof_to_check.empty() && cfg.emit_and_verify_drat && orig.clauses.size() <= 50000) {
                    WorkerProfile p0 = build_profile(0);
                    CdclArenaSolver cert_solver(p0, nullptr);
                    double remain = std::max(0.5, cfg.time_limit_sec - std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
                    const double cert_cap = std::max(3.0, std::min(15.0, cfg.time_limit_sec * 0.25));
                    auto ws0 = cert_solver.solve(orig, std::min(remain, cert_cap), nullptr);
                    if (ws0.status == SatStatus::UNSAT && !ws0.drat_proof.empty()) {
                        proof_to_check = std::move(ws0.drat_proof);
                    }
                }
                if (!proof_to_check.empty()) {
                    finalize_drat_and_lrat(proof_to_check, "DRAT_RUP_RAT_OFFLINE_VERIFIED");
                } else {
                    rep.proof_type = "CDCL_INPROCESSING_UNSAT";
                }
                if (cfg.emit_and_verify_drat && !rep.drat_proof_verified && !rep.xor_cert_verified) {
                    rep.proof_required_unverified = true;
                }
            }
        } else {
            // Timeout: return best partial assignment from SLS hub if available
            std::vector<int8_t> partial;
            if (hub.copy_best_sls_phase(partial)) {
                rep.model = std::move(partial);
                size_t unsat_c = 0;
                orig.verify_model(rep.model, unsat_c);
                rep.unsatisfied_clauses = unsat_c;
                rep.satisfied_clauses = orig.num_clauses() - unsat_c;
            }
            rep.status = SatStatus::UNKNOWN_TIMEOUT;
            rep.winning_engine = "Portfolio_TimeBudget_Reached";
            rep.proof_type = "PARTIAL_TIMEOUT";
        }

        finalize_seal(rep, t0);
        return rep;
    }

private:
    static void finalize_seal(SatApexReport& rep, const std::chrono::steady_clock::time_point& t0) {
        rep.elapsed_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        rudra::sovereign::Sha256 h;
        std::ostringstream ss;
        ss << "RUDRA_SAT_APEX_V2026_10|" << rep.cnf_sha256 << "|" << sat_report_status_str(rep)
           << "|" << rep.proof_type << "|" << rep.num_vars << "|" << rep.num_clauses;
        std::string hs = ss.str();
        h.update(reinterpret_cast<const uint8_t*>(hs.data()), hs.size());
        if (!rep.model.empty()) {
            h.update(reinterpret_cast<const uint8_t*>(rep.model.data()), rep.model.size());
        }
        rep.sha256_merkle_seal = h.hexdigest();
    }
};

} // namespace sat_apex
} // namespace rudra
