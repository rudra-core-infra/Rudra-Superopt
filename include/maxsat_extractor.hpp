#ifndef RUDRA_MAXSAT_EXTRACTOR_HPP
#define RUDRA_MAXSAT_EXTRACTOR_HPP

#include "ir.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace rudra {

// Rudra-Superopt v0.4 — Exact Weighted Partial MaxSAT E-Graph Extractor.
// Powered by Option [2] Rc2MaxSatEngine (rudra_verify_stage_b.hpp).
//
// Models E-Graph extraction (including GPR<->XMM crossing penalty on scalar 1-lane
// kernels vs wide SIMD ZMM bonuses for VPTERNLOGQ / VGF2P8AFFINEQB) as a Weighted
// Partial MaxSAT formula:
//   - Hard clauses: root e-class selected, acyclic valid e-node selection (selected
//     e-node implies all child e-classes select at least one e-node, strict topological
//     ordering for acyclicity).
//   - Soft clauses: negative weight = exact Zen-4 latency/port/crossing cost of each
//     selected e-node.
//
// Reports exact greedy_cost vs maxsat_exact_cost and optimal_proven status honestly.

struct MaxSatExtractResult {
    bool maxsat_optimal = false;
    bool hard_infeasible = false;
    bool cost_verified = false;
    uint64_t greedy_cost = 0;
    uint64_t maxsat_exact_cost = 0;
    uint64_t hard_clauses = 0;
    uint64_t soft_clauses = 0;
    uint64_t cores_found = 0;
    uint32_t eclasses_considered = 0;
    uint32_t enodes_considered = 0;
    uint32_t gpr_xmm_crossings_avoided = 0;
    bool prefer_scalar_gpr_over_xmm = false;
    double elapsed_ms = 0.0;
    std::string note;
};

// Extract exact minimum-cost realization of a saturated program via RC2 MaxSAT.
// When `is_wide_simd` is false (scalar 64-bit kernels), applies Zen-4 GPR<->XMM
// crossing penalty (+6 cycles) to XMM-only lowerings such as 1-lane VPTERNLOGQ,
// keeping pure GPR `andn`+`xor` strictly cheaper while preserving SIMD lowering
// for wide 512-bit ZMM kernels (`is_wide_simd == true`).
MaxSatExtractResult extract_program_maxsat_report(
    const Program& baseline,
    bool is_wide_simd,
    uint32_t egraph_iters = 6U,
    double time_limit_sec = 5.0);

struct LoweringOption {
    uint32_t class_id = 0;
    uint32_t cost = 1;
    bool is_xmm_crossing = false;
    bool is_simd_win = false;
    std::vector<uint32_t> child_classes;
};

MaxSatExtractResult solve_lowering_graph_maxsat(
    const std::vector<LoweringOption>& options,
    uint32_t num_classes,
    uint32_t root_class,
    uint64_t greedy_cost_baseline,
    double time_limit_sec = 5.0);

// Standalone exact weighted-choice extraction test helper (used by sanitizer tests).
MaxSatExtractResult solve_maxsat_choice_graph_demo();

} // namespace rudra

#endif // RUDRA_MAXSAT_EXTRACTOR_HPP
