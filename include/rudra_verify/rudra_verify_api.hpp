#pragma once

/**
 * ============================================================================
 * RUDRA-SAT/VERIFY-APEX — Standalone Embeddable C++20 Verification API
 * Version: v2026.10.0
 *
 * Self-contained wrapper around:
 *   - rudra::sat_apex::RudraSatApexEngine (CDCL + GF(2) XOR + SBVA + DRAT/LRAT)
 *   - rudra::verify_apex::{Rc2MaxSatEngine, AigerBmcInductionEngine, QfBvSmtEngine}
 *
 * Zero interactive stdin/menus, zero unrelated solver bloat.
 * Preserves Batch 1-3 fixes: F-01, F-02, F-07, F-16, F-18, F-21.
 * ============================================================================
 */

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <iomanip>
#include <istream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "rudra_sat_apex_engine.hpp"
#include "rudra_verify_stage_b.hpp"

namespace rudra::verify_api {

inline constexpr const char* kEngineVersion = "v2026.10.0";

inline std::string json_escape(std::string_view raw) {
    std::string out;
    out.reserve(raw.size() + 8);
    for (unsigned char c : raw) {
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else if (c == '\b') out += "\\b";
        else if (c == '\f') out += "\\f";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20) {
            char buf[8];
            std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
            out += buf;
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

inline std::string format_json_number(double v, int precision = 6) {
    if (!std::isfinite(v)) return "null";
    if (v == 0.0) return "0.0"; // normalize +0.0/-0.0 cleanly for RFC 8259 JSON
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(precision) << v;
    std::string s = oss.str();
    if (s.rfind("-0", 0) == 0 && s.find_first_not_of("-0.") == std::string::npos) return "0.0";
    return s;
}

struct VerifyOptions {
    double time_limit_sec = 15.0;
    int    num_threads = 4;
    bool   enable_gf2_xor = true;
    bool   enable_sls_hybrid = true;
    bool   enable_inprocessing = true;
    bool   enable_sbva = true;
    bool   emit_and_verify_drat = true;
    bool   emit_and_verify_lrat = true;
    std::string export_drat_path;
    std::string export_lrat_path;
};

struct VerifyResult {
    bool parse_ok = true;
    std::string error;
    std::string status_str = "UNKNOWN_TIMEOUT";
    std::string drat_path;
    rudra::sat_apex::SatApexReport report;

    bool is_sat_proven() const noexcept {
        return parse_ok &&
               report.status == rudra::sat_apex::SatStatus::SAT &&
               report.model_verified;
    }

    bool is_unsat_proven() const noexcept {
        return parse_ok &&
               report.status == rudra::sat_apex::SatStatus::UNSAT &&
               !report.proof_required_unverified;
    }

    // Strict RFC 8259 JSON summary (no unquoted units, finite/-0.0 guarded, full escaping)
    std::string to_json(bool include_model = false) const {
        std::ostringstream out;
        out << "{\n";
        out << "  \"engine\": \"RUDRA-SAT/VERIFY-APEX\",\n";
        out << "  \"version\": \"" << kEngineVersion << "\",\n";
        out << "  \"parse_ok\": " << (parse_ok ? "true" : "false") << ",\n";
        out << "  \"error\": \"" << json_escape(error) << "\",\n";
        out << "  \"status\": \"" << json_escape(status_str) << "\",\n";
        out << "  \"winning_engine\": \"" << json_escape(report.winning_engine) << "\",\n";
        out << "  \"num_vars\": " << report.num_vars << ",\n";
        out << "  \"num_clauses\": " << report.num_clauses << ",\n";
        out << "  \"model_verified\": " << (report.model_verified ? "true" : "false") << ",\n";
        out << "  \"drat_proof_generated\": " << (report.drat_proof_generated ? "true" : "false") << ",\n";
        out << "  \"drat_proof_verified\": " << (report.drat_proof_verified ? "true" : "false") << ",\n";
        out << "  \"drat_steps\": " << report.drat_steps << ",\n";
        out << "  \"lrat_proof_verified\": " << (report.lrat_proof_verified ? "true" : "false") << ",\n";
        out << "  \"lrat_steps\": " << report.lrat_steps << ",\n";
        out << "  \"xor_cert_verified\": " << (report.xor_cert_verified ? "true" : "false") << ",\n";
        out << "  \"proof_required_unverified\": " << (report.proof_required_unverified ? "true" : "false") << ",\n";
        out << "  \"proof_type\": \"" << json_escape(report.proof_type) << "\",\n";
        if (report.drat_proof_generated && !drat_path.empty()) {
            out << "  \"drat_path\": \"" << json_escape(drat_path) << "\",\n";
        }
        if (!report.lrat_path.empty()) {
            out << "  \"lrat_path\": \"" << json_escape(report.lrat_path) << "\",\n";
        }
        out << "  \"sbva_added_vars\": " << report.sbva_added_vars << ",\n";
        out << "  \"conflicts\": " << report.conflicts << ",\n";
        out << "  \"decisions\": " << report.decisions << ",\n";
        out << "  \"propagations\": " << report.propagations << ",\n";
        out << "  \"elapsed_ms\": " << format_json_number(report.elapsed_ms, 3) << ",\n";
        out << "  \"cnf_sha256\": \"" << json_escape(report.cnf_sha256) << "\",\n";
        out << "  \"sha256_merkle_seal\": \"" << json_escape(report.sha256_merkle_seal) << "\"";
        if (include_model && is_sat_proven()) {
            out << ",\n  \"model\": [";
            for (size_t i = 0; i < report.model.size(); ++i) {
                if (i > 0) out << ",";
                out << static_cast<int>(report.model[i]);
            }
            out << "]";
        }
        out << "\n}";
        return out.str();
    }
};

inline rudra::sat_apex::SatApexConfig to_sat_config(const VerifyOptions& opts) {
    rudra::sat_apex::SatApexConfig cfg;
    cfg.time_limit_sec = opts.time_limit_sec;
    cfg.num_threads = opts.num_threads;
    cfg.enable_gf2_xor = opts.enable_gf2_xor;
    cfg.enable_sls_hybrid = opts.enable_sls_hybrid;
    cfg.enable_inprocessing = opts.enable_inprocessing;
    cfg.enable_sbva = opts.enable_sbva;
    cfg.emit_and_verify_drat = opts.emit_and_verify_drat;
    cfg.emit_and_verify_lrat = opts.emit_and_verify_lrat;
    cfg.export_drat_path = opts.export_drat_path;
    cfg.export_lrat_path = opts.export_lrat_path;
    return cfg;
}

inline VerifyResult solve_formula(
    const rudra::sat_apex::CnfFormula& formula,
    const VerifyOptions& opts = VerifyOptions{}
) {
    VerifyResult out;
    out.drat_path = opts.export_drat_path;
    out.report = rudra::sat_apex::RudraSatApexEngine::solve(formula, to_sat_config(opts));
    out.status_str = rudra::sat_apex::sat_report_status_str(out.report);
    return out;
}

// Signed DIMACS literals: +v for positive variable v (1-based), -v for negated.
inline VerifyResult solve_clauses(
    uint32_t num_vars,
    const std::vector<std::vector<int32_t>>& signed_clauses,
    const VerifyOptions& opts = VerifyOptions{}
) {
    VerifyResult out;
    rudra::sat_apex::CnfFormula f;
    f.num_vars = num_vars;
    f.clauses.reserve(signed_clauses.size());
    for (size_t ci = 0; ci < signed_clauses.size(); ++ci) {
        std::vector<uint32_t> cl;
        cl.reserve(signed_clauses[ci].size());
        for (int32_t lit : signed_clauses[ci]) {
            if (lit == 0) {
                out.parse_ok = false;
                out.error = "Clause " + std::to_string(ci) + " contains literal 0";
                out.status_str = "PARSE_ERROR";
                return out;
            }
            if (lit == INT32_MIN) {
                out.parse_ok = false;
                out.error = "Clause " + std::to_string(ci) + " contains INT32_MIN literal";
                out.status_str = "PARSE_ERROR";
                return out;
            }
            const uint32_t v1 = static_cast<uint32_t>(lit < 0 ? -lit : lit);
            if (v1 > num_vars) {
                out.parse_ok = false;
                out.error = "Literal variable " + std::to_string(v1) + " exceeds num_vars=" + std::to_string(num_vars);
                out.status_str = "PARSE_ERROR";
                return out;
            }
            cl.push_back(rudra::sat_apex::mk_lit(v1 - 1u, lit < 0));
        }
        f.clauses.push_back(std::move(cl));
    }
    return solve_formula(f, opts);
}

inline VerifyResult solve_cnf_stream(
    std::istream& in,
    const VerifyOptions& opts = VerifyOptions{}
) {
    rudra::sat_apex::CnfFormula f;
    std::string err;
    if (!rudra::sat_apex::detail::parse_dimacs_stream(in, f, err)) {
        VerifyResult out;
        out.parse_ok = false;
        out.error = err;
        out.status_str = "PARSE_ERROR";
        return out;
    }
    return solve_formula(f, opts);
}

inline VerifyResult solve_cnf_file(
    const std::string& path,
    const VerifyOptions& opts = VerifyOptions{}
) {
    rudra::sat_apex::CnfFormula f;
    std::string err;
    if (!rudra::sat_apex::load_dimacs_cnf_file(path, f, err)) {
        VerifyResult out;
        out.parse_ok = false;
        out.error = err;
        out.status_str = "PARSE_ERROR";
        return out;
    }
    return solve_formula(f, opts);
}

// Optional Stage B helpers (MaxSAT RC2/OLL, AIGER BMC/k-induction, QF_BV SMT2)
inline bool solve_wcnf_file(
    const std::string& path,
    rudra::verify_apex::MaxSatReport& out_rep,
    std::string& err,
    double time_limit_sec = 15.0
) {
    rudra::verify_apex::WcnfFormula wf;
    if (!rudra::verify_apex::load_wcnf_file(path, wf, err)) return false;
    out_rep = rudra::verify_apex::Rc2MaxSatEngine::solve(wf, time_limit_sec);
    return true;
}

inline bool verify_aiger_file(
    const std::string& path,
    rudra::verify_apex::AigerVerifyReport& out_rep,
    std::string& err,
    int max_depth_k = 12,
    double time_limit_sec = 15.0,
    const std::string& proof_prefix = "aiger_kinduction"
) {
    rudra::verify_apex::AigerCircuit aig;
    if (!rudra::verify_apex::load_aiger_file(path, aig, err)) return false;
    out_rep = rudra::verify_apex::AigerBmcInductionEngine::verify(
        aig, max_depth_k, time_limit_sec, proof_prefix
    );
    return true;
}

inline rudra::verify_apex::SmtBvReport solve_smt2_file(
    const std::string& path,
    double time_limit_sec = 15.0
) {
    return rudra::verify_apex::QfBvSmtEngine::solve_file(path, time_limit_sec);
}

// Exported static-library anchor symbol (implemented in src/rudra_verify_lib.cpp)
const char* rudra_verify_library_version() noexcept;

} // namespace rudra::verify_api
