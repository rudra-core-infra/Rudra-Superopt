#ifndef RUDRA_TERNLOG_SYNTH_HPP
#define RUDRA_TERNLOG_SYNTH_HPP

#include "equiv_prover.hpp"
#include "ir.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace rudra {

// Rudra-Superopt v0.3 (SCEP-Vector Titan)
// Automated AVX-512 VPTERNLOGQ 3-input Boolean truth-table synthesizer.
//
// Given any 3-variable straight-line bitwise sub-DAG composed of
// {XOR, AND, OR, ANDNOT, NOT, MUX, CONST}, this module:
//   1. Extracts its frontier of up to 3 input variables (a, b, c).
//   2. Evaluates all 8 Boolean triples to derive the exact 8-bit imm8 (0x00..0xFF)
//      matching Intel/AMD VPTERNLOGQ(a, b, c, imm8): bit (4*a + 2*b + c).
//   3. Independently verifies all 8 truth-table rows AND proves equivalence via
//      the built-in pure C++20 DPLL/Tseitin SAT miter (PROVEN_EQUIV_SAT_UNSAT).

struct TernlogMatch {
    uint32_t root_node_id = 0;
    uint32_t output_index = 0;
    std::array<uint32_t, 3> arg_nodes{0, 0, 0}; // node IDs for (a, b, c)
    uint8_t num_args = 0;                       // 1..3 distinct frontier nodes
    uint8_t imm8 = 0;                           // exact VPTERNLOGQ immediate (never hard-coded)
    uint32_t ops_collapsed = 0;                 // count of bitwise ops absorbed into 1 vpternlogq
    bool truth_table_verified = false;          // all 8 Boolean triples checked
    bool sat_verified = false;                  // Certified CDCL SAT miter returned UNSAT
    bool drat_proof_verified = false;
    bool lrat_proof_verified = false;
    uint64_t drat_steps = 0;
    uint64_t lrat_steps = 0;
    std::string cert_status = "UNVERIFIED";
    std::string cnf_path;
    std::string drat_path;
    std::string lrat_path;
    std::string cnf_sha256;
    std::string drat_sha256;
    std::string lrat_sha256;
    std::string merkle_seal;
    EquivVerdict proof_verdict = EquivVerdict::UNVERIFIED_BOUNDED;
    uint64_t sat_clauses = 0;
    uint64_t sat_decisions = 0;
    std::string expression_desc;
};

// Portable branchless 64-bit semantics of VPTERNLOGQ(a, b, c, imm8).
uint64_t ternlog_eval_u64(uint64_t a, uint64_t b, uint64_t c, uint8_t imm8) noexcept;

// Attempt to synthesize and formally prove a VPTERNLOGQ rewrite for the cone rooted at root_id.
// Returns true and fills `out` if the cone has 1..3 distinct frontier variables and passes both
// exhaustive 8-triple verification and the certified DRAT/LRAT CDCL SAT miter.
bool synthesize_ternlog_from_subdag(
    const Program& p,
    uint32_t root_id,
    uint32_t output_index,
    TernlogMatch& out,
    uint32_t min_ops_to_collapse = 2,
    const std::string& export_drat_path = "",
    const std::string& export_lrat_path = "",
    const std::string& export_cnf_path = "");

// Scan every output of Program `p` and discover all provably equivalent VPTERNLOGQ collapses.
std::vector<TernlogMatch> discover_all_ternlogs(
    const Program& p,
    uint32_t min_ops_to_collapse = 2);

// Convenience: verify a candidate (program root, arg_nodes, imm8) using certified DRAT/LRAT CDCL SAT miter.
ProofResult verify_ternlog_sat_miter(
    const Program& p,
    uint32_t root_id,
    const std::array<uint32_t, 3>& arg_nodes,
    uint8_t imm8,
    const std::string& export_drat_path = "",
    const std::string& export_lrat_path = "",
    const std::string& export_cnf_path = "");

// Helper that constructs the textbook 3-input XOR IR DAG (a ^ b ^ c) and discovers its imm8.
bool synthesize_xor3_ternlog_auto(
    TernlogMatch& out,
    const std::string& export_drat_path = "",
    const std::string& export_lrat_path = "",
    const std::string& export_cnf_path = "");

// Helper that constructs the single-row Keccak chi IR DAG (a ^ ((~b) & c)) and discovers its imm8.
bool synthesize_keccak_chi_ternlog_auto(
    TernlogMatch& out,
    const std::string& export_drat_path = "",
    const std::string& export_lrat_path = "",
    const std::string& export_cnf_path = "");

// Format imm8 as "0xNN" uppercase hex string.
std::string format_imm8_hex(uint8_t imm8);

} // namespace rudra

#endif // RUDRA_TERNLOG_SYNTH_HPP
