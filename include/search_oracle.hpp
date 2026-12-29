#ifndef RUDRA_SEARCH_ORACLE_HPP
#define RUDRA_SEARCH_ORACLE_HPP

#include "cpu_features.hpp"
#include "ct_gate.hpp"
#include "egraph.hpp"
#include "ir.hpp"
#include "program_vec_index.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace rudra {

// Stage 4 — CryptOpt + SLOTHY Hybrid Search & Live RDTSC Oracle.
// - Neighbor-guided MCMC mutations (swap, op rewrite, DCE, algebraic substitution,
//   neighbor sub-DAG splicing).
// - Basic-block list scheduling prioritizing critical-path latency & Zen-4 port balance.
// - Real hardware timing (rdtscp+lfence / steady_clock fallback), mandatory warmup,
//   optional CPU pinning, median-of-N cycles & ops-per-cycle estimate.
// - Strict Zero-Ego Regression Rule: never accept a slower candidate.
// - Deterministic multi-threading: 1T == 2T == 8T bit-exact for fixed seed.

struct SearchConfig {
    uint32_t iterations = 400;
    uint32_t threads = 1;
    uint64_t seed = 0xC0FFEE2026ULL;
    int pin_core = -1;
    uint32_t warmup_reps = 256;
    uint32_t sample_rounds = 15;
    uint32_t calls_per_sample = 256;
    uint32_t knn_k = 4;
    bool use_rdtscp = true;
};

struct TimingMeasurement {
    double median_cycles_per_call = 0.0;
    double min_cycles_per_call = 0.0;
    double p95_cycles_per_call = 0.0;
    double ops_per_cycle_est = 0.0;
    bool used_rdtscp = false;
    uint32_t sample_rounds = 0;
    uint32_t calls_per_sample = 0;
};

struct SearchResult {
    Program baseline;
    Program best;
    TimingMeasurement baseline_timing;
    TimingMeasurement best_timing;
    EGraphStats egraph_stats;
    CtGateReport ct_report;
    std::string popcnt_backend;
    uint32_t total_candidates = 0;
    uint32_t ct_rejected = 0;
    uint32_t equiv_rejected = 0;
    uint32_t accepted_improvements = 0;
    uint32_t neighbor_splices = 0;
    uint32_t archive_size = 0;
    uint64_t deterministic_signature = 0;
    bool regression_prevented = false;
    double speedup = 1.0;
};

// SLOTHY-style basic-block list scheduler minimizing stalls on critical path & port conflicts.
Program schedule_basic_block(const Program& p);

// Real hardware timing harness for an IR program with unmeasured warmup and median-of-N.
TimingMeasurement benchmark_program(
    const Program& p,
    const ProbeSuite& probes,
    const SearchConfig& cfg);

// Run the full SCEP-Vector Stage 1-4 loop (deterministic across threads).
SearchResult run_scep_vector_search(
    const Program& baseline_kernel,
    const SearchConfig& cfg,
    const CpuCapabilities& caps);

} // namespace rudra

#endif // RUDRA_SEARCH_ORACLE_HPP
