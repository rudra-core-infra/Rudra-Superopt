#ifndef RUDRA_CT_GATE_HPP
#define RUDRA_CT_GATE_HPP

#include "ir.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace rudra {

// Stage 3 — Octal-Style Constant-Time & AMD Zen 4 Microcode Trap Gate.
// Immediately rejects candidates with:
//   - Secret-dependent branches or memory indexing
//   - Variable-latency instructions (div, idiv, non-CT ops)
//   - AMD Zen 4 trap instructions: direct-to-memory vpcompressw / vpcompressd
//     (_mm_mask_compressstoreu_epi16 / _mm_mask_compressstoreu_epi32)

enum class CtViolationKind : uint8_t {
    NONE = 0,
    SECRET_BRANCH = 1,
    SECRET_MEM_INDEX = 2,
    VARIABLE_LATENCY_OP = 3,
    ZEN4_VPCOMPRESS_MEM_TRAP = 4,
    INVALID_NODE_REF = 5
};

const char* ct_violation_name(CtViolationKind kind) noexcept;

struct CtViolation {
    CtViolationKind kind = CtViolationKind::NONE;
    uint32_t node_index = 0;
    std::string detail;
};

struct CtGateReport {
    bool passed = true;
    uint32_t nodes_checked = 0;
    std::vector<CtViolation> violations;
};

class CtGate {
public:
    // Verify straight-line DAG IR satisfies CT and Zen-4 trap rules.
    static CtGateReport verify_ir(const Program& p);

    // Static text audit for generated C++20 or x86-64 assembly snippets.
    static CtGateReport verify_emitted_source(std::string_view code);
};

} // namespace rudra

#endif // RUDRA_CT_GATE_HPP
