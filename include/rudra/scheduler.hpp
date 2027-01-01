#ifndef RUDRA_SCHEDULER_HPP
#define RUDRA_SCHEDULER_HPP

#include "ir.hpp"
#include "rudra/host_profile.hpp"

#include <cstdint>

namespace rudra {

// Rudra-Superopt v2.0.0 — SLOTHY-Inspired Constant-Time Critical-Path List Scheduler.
// Deterministically reorders straight-line IR DAG nodes to minimize critical-path
// pressure and peak live register count while preserving exact topological validity
// and bit-for-bit functional equivalence.
struct ScheduleStats {
    uint32_t input_nodes = 0U;
    uint32_t output_nodes = 0U;
    uint32_t peak_live_before = 0U;
    uint32_t peak_live_after = 0U;
    uint32_t critical_path_before = 0U;
    uint32_t critical_path_after = 0U;
    uint32_t nodes_reordered = 0U;
    bool topologically_valid = true;
    bool used_calibrated_profile = false;
};

struct ScheduleResult {
    Program program;
    ScheduleStats stats;
};

// Deterministically schedule `p` using critical-path height (descending),
// freed-register delta (descending), and original node ID (ascending) tie-break.
// Uses calibrated host profile latencies when `profile != nullptr`.
// Never emits a malformed DAG; falls back to `p` unchanged if input is invalid.
ScheduleResult schedule_program_critical_path(
    const Program& p,
    const HostProfile* profile = nullptr);

} // namespace rudra

#endif // RUDRA_SCHEDULER_HPP
