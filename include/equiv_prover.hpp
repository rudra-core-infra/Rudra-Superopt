#ifndef RUDRA_EQUIV_PROVER_HPP
#define RUDRA_EQUIV_PROVER_HPP

#include "ir.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace rudra {

// Stage 5 — Formal Equivalence Verification & dudect Statistical Timing Check.
// Pure C++20 built-in DPLL/CDCL-style SAT bit-blaster + Tseitin miter + exhaustive
// verification for bit_width <= 16.
//
// Honest Verdicts ONLY:
//   PROVEN_EQUIV_EXHAUSTIVE — all 2^k inputs checked
//   PROVEN_EQUIV_SAT_UNSAT  — SAT miter (exists x: Ref(x) != Synth(x)) returned UNSAT
//   COUNTEREXAMPLE_FOUND    — exact witness input returned
//   UNVERIFIED_BOUNDED      — never claim PROVEN unless mathematically verified

enum class EquivVerdict : uint8_t {
    PROVEN_EQUIV_EXHAUSTIVE = 0,
    PROVEN_EQUIV_SAT_UNSAT = 1,
    COUNTEREXAMPLE_FOUND = 2,
    UNVERIFIED_BOUNDED = 3
};

const char* equiv_verdict_name(EquivVerdict v) noexcept;

struct ProofResult {
    EquivVerdict verdict = EquivVerdict::UNVERIFIED_BOUNDED;
    std::string method;
    std::string cert_status = "UNVERIFIED"; // "UNSAT_PROVEN", "SAT_PROVEN", "EXHAUSTIVE", or "UNSAT_UNVERIFIED"
    uint64_t states_or_clauses = 0;
    uint64_t sat_decisions = 0;
    uint64_t sat_conflicts = 0;
    uint64_t sat_vars = 0;
    // v0.4 Certified DRAT / LRAT proof artifacts (rudra_verify_api.hpp)
    bool drat_proof_generated = false;
    bool drat_proof_verified = false;
    bool lrat_proof_verified = false;
    uint64_t drat_steps = 0;
    uint64_t lrat_steps = 0;
    std::string cnf_path;
    std::string drat_path;
    std::string lrat_path;
    std::string cnf_sha256;
    std::string drat_sha256;
    std::string lrat_sha256;
    std::string merkle_seal;
    std::vector<uint64_t> counterexample_inputs;
    std::vector<uint64_t> ref_outputs;
    std::vector<uint64_t> synth_outputs;
    double elapsed_ms = 0.0;
    std::string note;
};

struct DudectResult {
    uint64_t samples_per_class = 0;
    double mean_class_a_cycles = 0.0;
    double mean_class_b_cycles = 0.0;
    double t_statistic = 0.0;
    double final_abs_t = 0.0;
    double max_abs_t = 0.0;
    double threshold = 4.5;
    bool outlier_cropping_applied = false;
    bool pass_no_leak = false;
    bool used_rdtscp = false;
    std::string verdict;
};

// Prove equivalence of ref and synth programs with exact honest verdict.
// When proof_label and proof_dir are non-empty, emits and verifies DRAT+LRAT proof files.
ProofResult prove_equivalence(
    const Program& ref,
    const Program& synth,
    uint64_t sat_decision_budget = 200000,
    uint64_t bounded_samples = 4096,
    const std::string& proof_label = "",
    const std::string& proof_dir = "");

// Standalone pure-C++20 CNF formula builder for miter testing.
struct CnfFormula {
    int32_t num_vars = 0;
    std::vector<std::vector<int32_t>> clauses; // 1-indexed literals (+/-v)

    int32_t new_var() { return ++num_vars; }
    void add_clause(std::vector<int32_t> c) { clauses.push_back(std::move(c)); }
    void add_unit(int32_t lit) { clauses.push_back({lit}); }
    void add_not(int32_t y, int32_t a);
    void add_and(int32_t y, int32_t a, int32_t b);
    void add_or(int32_t y, int32_t a, int32_t b);
    void add_xor(int32_t y, int32_t a, int32_t b);
};

enum class SatStatus : uint8_t {
    SAT = 0,
    UNSAT = 1,
    UNKNOWN = 2
};

struct SatSolveResult {
    SatStatus status = SatStatus::UNKNOWN;
    std::vector<int8_t> model; // 1-indexed: 0=false, 1=true
    uint64_t decisions = 0;
    uint64_t conflicts = 0;
    bool drat_proof_generated = false;
    bool drat_proof_verified = false;
    bool lrat_proof_verified = false;
    uint64_t drat_steps = 0;
    uint64_t lrat_steps = 0;
    std::string cnf_sha256;
    std::string drat_sha256;
    std::string lrat_sha256;
    std::string merkle_seal;
    std::string cert_status = "UNVERIFIED";
};

// Write standard DIMACS CNF (p cnf <vars> <clauses>, 1-indexed literals, 0-terminated).
bool write_dimacs_cnf_file(const CnfFormula& cnf, const std::string& path);

// Certified CDCL solver backed by rudra_verify_api.hpp (CDCL + DRAT + LRAT proof verification).
SatSolveResult solve_cnf_certified(
    const CnfFormula& cnf,
    double time_limit_sec = 10.0,
    const std::string& export_drat_path = "",
    const std::string& export_lrat_path = "",
    const std::string& export_cnf_path = "");

// Backward-compatible wrapper routing through certified CDCL solver.
SatSolveResult solve_cnf_dpll(const CnfFormula& cnf, uint64_t decision_budget = 200000);

// SHA-256 helpers backed by rudra_sha256.hpp.
std::string sha256_string_hex(const std::string& data);
std::string sha256_file_hex(const std::string& path);

// Standalone dudect-style Welch's t-test timing leak detector comparing fixed vs random inputs.
DudectResult run_dudect_check(
    const Program& p,
    uint64_t samples_per_class = 4096,
    uint64_t seed = 0xD0DEC7ULL,
    bool use_rdtscp = true);

} // namespace rudra

#endif // RUDRA_EQUIV_PROVER_HPP
