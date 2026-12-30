#include "ct_gate.hpp"

#include <array>
#include <string>

namespace rudra {

const char* ct_violation_name(CtViolationKind kind) noexcept {
    switch (kind) {
        case CtViolationKind::NONE: return "NONE";
        case CtViolationKind::SECRET_BRANCH: return "SECRET_BRANCH";
        case CtViolationKind::SECRET_MEM_INDEX: return "SECRET_MEM_INDEX";
        case CtViolationKind::VARIABLE_LATENCY_OP: return "VARIABLE_LATENCY_OP";
        case CtViolationKind::ZEN4_VPCOMPRESS_MEM_TRAP: return "ZEN4_VPCOMPRESS_MEM_TRAP";
        case CtViolationKind::INVALID_NODE_REF: return "INVALID_NODE_REF";
    }
    return "UNKNOWN";
}

CtGateReport CtGate::verify_ir(const Program& p) {
    CtGateReport rep;
    rep.nodes_checked = static_cast<uint32_t>(p.nodes.size());

    for (uint32_t i = 0; i < static_cast<uint32_t>(p.nodes.size()); ++i) {
        const Node& nd = p.nodes[i];
        const uint8_t ar = op_arity(nd.op);
        if ((ar >= 1U && nd.a >= i) ||
            (ar >= 2U && nd.b >= i) ||
            (ar >= 3U && nd.c >= i)) {
            rep.passed = false;
            rep.violations.push_back({
                CtViolationKind::INVALID_NODE_REF,
                i,
                "Non-DAG or out-of-bounds operand reference"
            });
            continue;
        }

        if (nd.op == Op::INPUT && nd.aux >= p.num_inputs) {
            rep.passed = false;
            rep.violations.push_back({
                CtViolationKind::INVALID_NODE_REF,
                i,
                "INPUT index out of bounds"
            });
            continue;
        }

        switch (nd.op) {
            case Op::SECRET_BRANCH:
                rep.passed = false;
                rep.violations.push_back({
                    CtViolationKind::SECRET_BRANCH,
                    i,
                    "Secret-dependent conditional branch forbidden"
                });
                break;
            case Op::SECRET_LOAD:
                rep.passed = false;
                rep.violations.push_back({
                    CtViolationKind::SECRET_MEM_INDEX,
                    i,
                    "Secret-dependent table/memory lookup forbidden"
                });
                break;
            case Op::DIV_VAR:
                rep.passed = false;
                rep.violations.push_back({
                    CtViolationKind::VARIABLE_LATENCY_OP,
                    i,
                    "Variable-latency div/idiv forbidden in CT kernel"
                });
                break;
            case Op::VPCOMPRESS_MEM_TRAP:
                rep.passed = false;
                rep.violations.push_back({
                    CtViolationKind::ZEN4_VPCOMPRESS_MEM_TRAP,
                    i,
                    "Zen 4 trap: direct-to-memory vpcompressw/vpcompressd forbidden"
                });
                break;
            default:
                break;
        }
    }

    for (uint32_t o : p.outputs) {
        if (o >= static_cast<uint32_t>(p.nodes.size())) {
            rep.passed = false;
            rep.violations.push_back({
                CtViolationKind::INVALID_NODE_REF,
                o,
                "Output index out of bounds"
            });
        }
    }

    return rep;
}

CtGateReport CtGate::verify_emitted_source(std::string_view code) {
    CtGateReport rep;
    rep.nodes_checked = 1U;

    struct Pattern {
        std::string_view token;
        CtViolationKind kind;
        std::string_view reason;
    };

    // Note: Check tokens using non-comment lines only so safety comments don't self-trigger.
    static constexpr std::array<Pattern, 7> forbidden{{
        {"_mm_mask_compressstoreu_epi16", CtViolationKind::ZEN4_VPCOMPRESS_MEM_TRAP,
         "Zen 4 microcode trap intrinsic (_mm_mask_compressstoreu_epi16)"},
        {"_mm_mask_compressstoreu_epi32", CtViolationKind::ZEN4_VPCOMPRESS_MEM_TRAP,
         "Zen 4 microcode trap intrinsic (_mm_mask_compressstoreu_epi32)"},
        {"_mm256_mask_compressstoreu_epi16", CtViolationKind::ZEN4_VPCOMPRESS_MEM_TRAP,
         "Zen 4 microcode trap intrinsic (_mm256_mask_compressstoreu_epi16)"},
        {"_mm256_mask_compressstoreu_epi32", CtViolationKind::ZEN4_VPCOMPRESS_MEM_TRAP,
         "Zen 4 microcode trap intrinsic (_mm256_mask_compressstoreu_epi32)"},
        {"_mm512_mask_compressstoreu_epi16", CtViolationKind::ZEN4_VPCOMPRESS_MEM_TRAP,
         "Zen 4 microcode trap intrinsic (_mm512_mask_compressstoreu_epi16)"},
        {"_mm512_mask_compressstoreu_epi32", CtViolationKind::ZEN4_VPCOMPRESS_MEM_TRAP,
         "Zen 4 microcode trap intrinsic (_mm512_mask_compressstoreu_epi32)"},
        {"vpcompressw", CtViolationKind::ZEN4_VPCOMPRESS_MEM_TRAP,
         "Raw Zen 4 vpcompressw instruction detected in emitted code"},
    }};

    std::size_t line_start = 0;
    uint32_t line_no = 0;
    bool in_block_comment = false;
    while (line_start <= code.size()) {
        const std::size_t nl = code.find('\n', line_start);
        const std::size_t len = (nl == std::string_view::npos) ? (code.size() - line_start) : (nl - line_start);
        std::string_view raw_line = code.substr(line_start, len);
        ++line_no;

        // Strip single-line (//...) and block (/*...*/) comments before scanning.
        std::string clean_line;
        clean_line.reserve(raw_line.size());
        for (std::size_t i = 0; i < raw_line.size(); ++i) {
            if (in_block_comment) {
                if (raw_line[i] == '*' && i + 1 < raw_line.size() && raw_line[i + 1] == '/') {
                    in_block_comment = false;
                    ++i;
                    clean_line.push_back(' ');
                }
                continue;
            }
            if (raw_line[i] == '/' && i + 1 < raw_line.size()) {
                if (raw_line[i + 1] == '/') {
                    break;
                }
                if (raw_line[i + 1] == '*') {
                    in_block_comment = true;
                    ++i;
                    clean_line.push_back(' ');
                    continue;
                }
            }
            clean_line.push_back(raw_line[i]);
        }

        const std::string_view line(clean_line);
        for (const auto& pat : forbidden) {
            if (line.find(pat.token) != std::string_view::npos) {
                rep.passed = false;
                rep.violations.push_back({pat.kind, line_no, std::string(pat.reason)});
            }
        }
        if (line.find("vpcompressd") != std::string_view::npos) {
            rep.passed = false;
            rep.violations.push_back({
                CtViolationKind::ZEN4_VPCOMPRESS_MEM_TRAP,
                line_no,
                "Raw Zen 4 vpcompressd instruction detected in emitted code"
            });
        }

        if (nl == std::string_view::npos) {
            break;
        }
        line_start = nl + 1;
    }

    return rep;
}

} // namespace rudra
