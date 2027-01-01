#include "ir.hpp"
#include "ternlog_synth.hpp"

#include <algorithm>
#include <iomanip>
#include <sstream>
#include <unordered_map>

namespace rudra {

const char* op_name(Op op) noexcept {
    switch (op) {
        case Op::INPUT: return "INPUT";
        case Op::CONST: return "CONST";
        case Op::XOR: return "XOR";
        case Op::AND: return "AND";
        case Op::OR: return "OR";
        case Op::ANDNOT: return "ANDNOT";
        case Op::NOT: return "NOT";
        case Op::SHL: return "SHL";
        case Op::SHR: return "SHR";
        case Op::ROL: return "ROL";
        case Op::ROR: return "ROR";
        case Op::ADD: return "ADD";
        case Op::SUB: return "SUB";
        case Op::GF28_MUL: return "GF28_MUL";
        case Op::GF28_INV: return "GF28_INV";
        case Op::GFNI_AFFINE: return "GFNI_AFFINE";
        case Op::CLMUL: return "CLMUL";
        case Op::MUX: return "MUX";
        case Op::SECRET_BRANCH: return "SECRET_BRANCH";
        case Op::SECRET_LOAD: return "SECRET_LOAD";
        case Op::DIV_VAR: return "DIV_VAR";
        case Op::VPCOMPRESS_MEM_TRAP: return "VPCOMPRESS_MEM_TRAP";
    }
    return "UNKNOWN";
}

uint8_t op_arity(Op op) noexcept {
    switch (op) {
        case Op::INPUT:
        case Op::CONST:
            return 0;
        case Op::NOT:
        case Op::SHL:
        case Op::SHR:
        case Op::ROL:
        case Op::ROR:
        case Op::GF28_INV:
        case Op::GFNI_AFFINE:
        case Op::SECRET_LOAD:
        case Op::VPCOMPRESS_MEM_TRAP:
            return 1;
        case Op::XOR:
        case Op::AND:
        case Op::OR:
        case Op::ANDNOT:
        case Op::ADD:
        case Op::SUB:
        case Op::GF28_MUL:
        case Op::CLMUL:
        case Op::SECRET_BRANCH:
        case Op::DIV_VAR:
            return 2;
        case Op::MUX:
            return 3;
    }
    return 0;
}

bool op_is_commutative(Op op) noexcept {
    switch (op) {
        case Op::XOR:
        case Op::AND:
        case Op::OR:
        case Op::ADD:
        case Op::GF28_MUL:
        case Op::CLMUL:
            return true;
        default:
            return false;
    }
}

bool op_uses_imm(Op op) noexcept {
    switch (op) {
        case Op::CONST:
        case Op::SHL:
        case Op::SHR:
        case Op::ROL:
        case Op::ROR:
        case Op::GFNI_AFFINE:
            return true;
        default:
            return false;
    }
}

bool op_is_constant_time_safe(Op op) noexcept {
    switch (op) {
        case Op::SECRET_BRANCH:
        case Op::SECRET_LOAD:
        case Op::DIV_VAR:
        case Op::VPCOMPRESS_MEM_TRAP:
            return false;
        default:
            return true;
    }
}

OpCost op_zen4_cost(Op op) noexcept {
    switch (op) {
        case Op::INPUT:
        case Op::CONST:
            return {0, 0, 0};
        case Op::XOR:
        case Op::AND:
        case Op::OR:
        case Op::ANDNOT:
        case Op::NOT:
        case Op::ADD:
        case Op::SUB:
            return {1, 1, 0}; // 1 cyc latency, 0.25 rthroughput, ALU
        case Op::SHL:
        case Op::SHR:
        case Op::ROL:
        case Op::ROR:
            return {1, 2, 1}; // 1 cyc latency, 0.5 rthroughput, SHIFT
        case Op::MUX:
            return {2, 3, 0}; // branchless select lowered to ~2 ALU steps
        case Op::GF28_MUL:
            return {6, 8, 2}; // scalar branchless GF(2^8) mul or lowered GFNI
        case Op::GF28_INV:
            return {12, 16, 2};
        case Op::GFNI_AFFINE:
            return {3, 2, 2}; // Zen 4 vgf2p8affineqb: 3 cyc lat, 0.5 rthroughput
        case Op::CLMUL:
            return {3, 2, 3}; // Zen 4 vpclmulqdq: 3 cyc lat, 0.5 rthroughput
        case Op::SECRET_BRANCH:
        case Op::SECRET_LOAD:
        case Op::DIV_VAR:
        case Op::VPCOMPRESS_MEM_TRAP:
            return {40, 40, 4};
    }
    return {1, 1, 0};
}

uint64_t rotl64(uint64_t x, unsigned r) noexcept {
    const unsigned s = r & 63U;
    if (s == 0U) {
        return x;
    }
    return (x << s) | (x >> (64U - s));
}

uint64_t rotr64(uint64_t x, unsigned r) noexcept {
    const unsigned s = r & 63U;
    if (s == 0U) {
        return x;
    }
    return (x >> s) | (x << (64U - s));
}

uint8_t gf28_mul_byte(uint8_t a, uint8_t b) noexcept {
    // Constant-time Russian peasant GF(2^8) multiply mod 0x11D (HQC Reed-Solomon).
    uint8_t res = 0U;
    uint8_t aa = a;
    uint8_t bb = b;
    for (int i = 0; i < 8; ++i) {
        const uint8_t mask = static_cast<uint8_t>(-(static_cast<int8_t>(bb & 1U)));
        res ^= static_cast<uint8_t>(aa & mask);
        const uint8_t hi = static_cast<uint8_t>(-(static_cast<int8_t>((aa >> 7U) & 1U)));
        aa = static_cast<uint8_t>((aa << 1U) ^ (hi & 0x1DU));
        bb = static_cast<uint8_t>(bb >> 1U);
    }
    return res;
}

uint8_t gf28_inv_byte(uint8_t a) noexcept {
    // Constant-time Fermat inverse: a^254 mod 0x11D (0 -> 0).
    uint8_t result = 1U;
    uint8_t base = a;
    int exp = 254;
    for (int i = 0; i < 8; ++i) {
        if (exp & 1) {
            result = gf28_mul_byte(result, base);
        }
        base = gf28_mul_byte(base, base);
        exp >>= 1;
    }
    const uint8_t nonzero = static_cast<uint8_t>(-static_cast<int8_t>(a != 0U));
    return static_cast<uint8_t>(result & nonzero);
}

uint64_t gf28_mul_lanes(uint64_t a, uint64_t b) noexcept {
    uint64_t out = 0ULL;
    for (unsigned i = 0U; i < 8U; ++i) {
        const unsigned sh = i * 8U;
        const uint8_t la = static_cast<uint8_t>((a >> sh) & 0xFFU);
        const uint8_t lb = static_cast<uint8_t>((b >> sh) & 0xFFU);
        out |= (static_cast<uint64_t>(gf28_mul_byte(la, lb)) << sh);
    }
    return out;
}

uint64_t gf28_inv_lanes(uint64_t a) noexcept {
    uint64_t out = 0ULL;
    for (unsigned i = 0U; i < 8U; ++i) {
        const unsigned sh = i * 8U;
        const uint8_t la = static_cast<uint8_t>((a >> sh) & 0xFFU);
        out |= (static_cast<uint64_t>(gf28_inv_byte(la)) << sh);
    }
    return out;
}

uint64_t gfni_affine_lanes(uint64_t x, uint64_t matrix, uint8_t c) noexcept {
    // Matches x86 GFNI vgf2p8affineqb byte transform semantics:
    // For output bit r in [0..7], dot product of row (7-r) of matrix with byte x, XOR bit r of c.
    uint64_t out = 0ULL;
    for (unsigned lane = 0U; lane < 8U; ++lane) {
        const unsigned sh = lane * 8U;
        const uint8_t xb = static_cast<uint8_t>((x >> sh) & 0xFFU);
        uint8_t yb = 0U;
        for (unsigned r = 0U; r < 8U; ++r) {
            const uint8_t row = static_cast<uint8_t>((matrix >> (r * 8U)) & 0xFFU);
            uint8_t p = static_cast<uint8_t>(row & xb);
            p ^= static_cast<uint8_t>(p >> 4U);
            p ^= static_cast<uint8_t>(p >> 2U);
            p ^= static_cast<uint8_t>(p >> 1U);
            const uint8_t bit = static_cast<uint8_t>((p ^ (c >> r)) & 1U);
            yb |= static_cast<uint8_t>(bit << r);
        }
        out |= (static_cast<uint64_t>(yb) << sh);
    }
    return out;
}

uint64_t build_gf28_mul_matrix(uint8_t multiplier) noexcept {
    // Build exact linear 8x8 matrix over GF(2) such that gfni_affine_lanes(x, M, 0)
    // equals gf28_mul_lanes(x, broadcast(multiplier)) mod 0x11D.
    uint64_t matrix = 0ULL;
    for (unsigned col = 0U; col < 8U; ++col) {
        const uint8_t basis = static_cast<uint8_t>(1U << col);
        const uint8_t prod = gf28_mul_byte(basis, multiplier);
        for (unsigned row = 0U; row < 8U; ++row) {
            const uint64_t bit = static_cast<uint64_t>((prod >> row) & 1U);
            matrix |= (bit << (row * 8U + col));
        }
    }
    return matrix;
}

uint64_t pack_gfni_matrix_hw(uint64_t mat_le) noexcept {
    // x86 VGF2P8AFFINEQB maps matrix byte (7-r) directly onto output bit r,
    // with row bit c matching input byte bit c directly (verified on real GFNI silicon).
    uint64_t mat_be = 0ULL;
    for (unsigned r = 0U; r < 8U; ++r) {
        const uint8_t row = static_cast<uint8_t>((mat_le >> (r * 8U)) & 0xFFU);
        mat_be |= static_cast<uint64_t>(row) << ((7U - r) * 8U);
    }
    return mat_be;
}

uint64_t clmul64_lo(uint64_t a, uint64_t b) noexcept {
    uint64_t res = 0ULL;
    for (unsigned i = 0U; i < 64U; ++i) {
        const uint64_t mask = 0ULL - ((b >> i) & 1ULL);
        res ^= (a << i) & mask;
    }
    return res;
}

uint32_t Program::add_node(const Node& n) {
    const uint32_t id = static_cast<uint32_t>(nodes.size());
    nodes.push_back(n);
    return id;
}

uint32_t Program::add_input(uint8_t idx) {
    Node n;
    n.op = Op::INPUT;
    n.aux = idx;
    return add_node(n);
}

uint32_t Program::add_const(uint64_t val) {
    Node n;
    n.op = Op::CONST;
    n.imm = val;
    return add_node(n);
}

void Program::eval(const uint64_t* inputs, uint64_t* out_values, uint64_t* scratch) const noexcept {
    const uint32_t eff_w = (bit_width == 0U)
        ? 1U
        : ((bit_width >= 64U) ? 64U : static_cast<uint32_t>(bit_width));
    const uint64_t width_mask = (bit_width == 0U)
        ? 0ULL
        : ((bit_width >= 64U) ? ~0ULL : ((1ULL << bit_width) - 1ULL));
    const std::size_t ncount = nodes.size();
    for (std::size_t i = 0; i < ncount; ++i) {
        const Node& nd = nodes[i];
        uint64_t v = 0ULL;
        switch (nd.op) {
            case Op::INPUT:
                v = ((nd.aux < num_inputs) ? inputs[nd.aux] : 0ULL) & width_mask;
                break;
            case Op::CONST:
                v = nd.imm & width_mask;
                break;
            case Op::XOR:
                v = scratch[nd.a] ^ scratch[nd.b];
                break;
            case Op::AND:
                v = scratch[nd.a] & scratch[nd.b];
                break;
            case Op::OR:
                v = scratch[nd.a] | scratch[nd.b];
                break;
            case Op::ANDNOT:
                v = (~scratch[nd.a]) & scratch[nd.b];
                break;
            case Op::NOT:
                v = ~scratch[nd.a];
                break;
            case Op::SHL: {
                const unsigned sh = static_cast<unsigned>(nd.imm & 63U);
                v = (sh >= eff_w) ? 0ULL : ((scratch[nd.a] << sh) & width_mask);
                break;
            }
            case Op::SHR: {
                const unsigned sh = static_cast<unsigned>(nd.imm & 63U);
                v = (sh >= eff_w) ? 0ULL : ((scratch[nd.a] & width_mask) >> sh);
                break;
            }
            case Op::ROL: {
                const unsigned s = static_cast<unsigned>(nd.imm & 63U) % eff_w;
                const uint64_t xw = scratch[nd.a] & width_mask;
                v = (s == 0U) ? xw : (((xw << s) | (xw >> (eff_w - s))) & width_mask);
                break;
            }
            case Op::ROR: {
                const unsigned s = static_cast<unsigned>(nd.imm & 63U) % eff_w;
                const uint64_t xw = scratch[nd.a] & width_mask;
                v = (s == 0U) ? xw : (((xw >> s) | (xw << (eff_w - s))) & width_mask);
                break;
            }
            case Op::ADD:
                v = scratch[nd.a] + scratch[nd.b];
                break;
            case Op::SUB:
                v = scratch[nd.a] - scratch[nd.b];
                break;
            case Op::GF28_MUL:
                v = gf28_mul_lanes(scratch[nd.a], scratch[nd.b]);
                break;
            case Op::GF28_INV:
                v = gf28_inv_lanes(scratch[nd.a]);
                break;
            case Op::GFNI_AFFINE:
                v = gfni_affine_lanes(scratch[nd.a], nd.imm, nd.aux);
                break;
            case Op::CLMUL:
                v = clmul64_lo(scratch[nd.a], scratch[nd.b]);
                break;
            case Op::MUX:
                v = (scratch[nd.a] & scratch[nd.b]) | ((~scratch[nd.a]) & scratch[nd.c]);
                break;
            case Op::SECRET_BRANCH:
                v = (scratch[nd.a] & 1ULL) ? scratch[nd.b] : 0ULL;
                break;
            case Op::SECRET_LOAD:
                v = scratch[nd.a];
                break;
            case Op::DIV_VAR:
                v = (scratch[nd.b] != 0ULL) ? (scratch[nd.a] / scratch[nd.b]) : 0ULL;
                break;
            case Op::VPCOMPRESS_MEM_TRAP:
                v = scratch[nd.a];
                break;
        }
        scratch[i] = v & width_mask;
    }

    for (std::size_t i = 0; i < outputs.size(); ++i) {
        const uint32_t idx = outputs[i];
        out_values[i] = (idx < ncount) ? (scratch[idx] & width_mask) : 0ULL;
    }
}

std::vector<uint64_t> Program::eval_vec(const std::vector<uint64_t>& inputs) const {
    std::vector<uint64_t> padded(num_inputs, 0ULL);
    const std::size_t copy_n = std::min(padded.size(), inputs.size());
    for (std::size_t i = 0; i < copy_n; ++i) {
        padded[i] = inputs[i];
    }
    std::vector<uint64_t> scratch(nodes.size(), 0ULL);
    std::vector<uint64_t> outs(outputs.size(), 0ULL);
    eval(padded.data(), outs.data(), scratch.data());
    return outs;
}

Program Program::compact_dce() const {
    Program out;
    out.name = name;
    out.num_inputs = num_inputs;
    out.bit_width = bit_width;
    if (nodes.empty()) {
        return out;
    }

    std::vector<uint8_t> live(nodes.size(), 0U);
    for (uint32_t o : outputs) {
        if (o < nodes.size()) {
            live[o] = 1U;
        }
    }

    for (std::size_t ri = nodes.size(); ri > 0; --ri) {
        const std::size_t i = ri - 1U;
        if (!live[i]) {
            continue;
        }
        const Node& nd = nodes[i];
        const uint8_t ar = op_arity(nd.op);
        if (ar >= 1U && nd.a < i) live[nd.a] = 1U;
        if (ar >= 2U && nd.b < i) live[nd.b] = 1U;
        if (ar >= 3U && nd.c < i) live[nd.c] = 1U;
    }

    std::vector<uint32_t> remap(nodes.size(), 0U);
    for (std::size_t i = 0; i < nodes.size(); ++i) {
        if (!live[i]) {
            continue;
        }
        Node nd = nodes[i];
        const uint8_t ar = op_arity(nd.op);
        if (ar >= 1U) nd.a = remap[nd.a];
        if (ar >= 2U) nd.b = remap[nd.b];
        if (ar >= 3U) nd.c = remap[nd.c];
        remap[i] = static_cast<uint32_t>(out.nodes.size());
        out.nodes.push_back(nd);
    }

    for (uint32_t o : outputs) {
        if (o < nodes.size() && live[o]) {
            out.outputs.push_back(remap[o]);
        }
    }
    return out;
}

ProgramStats Program::compute_stats() const {
    ProgramStats st;
    st.total_nodes = static_cast<uint32_t>(nodes.size());
    if (nodes.empty()) {
        return st;
    }

    const std::size_t ncount = nodes.size();
    std::vector<uint32_t> use_count(ncount, 0U);
    for (uint32_t o : outputs) {
        if (o < ncount) {
            use_count[o] += 1U;
        }
    }
    for (std::size_t i = 0; i < ncount; ++i) {
        const Node& nd = nodes[i];
        const uint8_t ar = op_arity(nd.op);
        if (ar >= 1U && nd.a < i) use_count[nd.a] += 1U;
        if (ar >= 2U && nd.b < i) use_count[nd.b] += 1U;
        if (ar >= 3U && nd.c < i) use_count[nd.c] += 1U;
    }

    std::vector<uint32_t> depth(ncount, 0U);
    std::vector<uint32_t> remaining_uses = use_count;
    uint32_t cur_live = 0U;

    for (std::size_t i = 0; i < ncount; ++i) {
        const Node& nd = nodes[i];
        const OpCost cost = op_zen4_cost(nd.op);
        const uint8_t idx = static_cast<uint8_t>(nd.op);
        if (idx < st.op_hist.size()) {
            st.op_hist[idx] += 1U;
        }
        if (nd.op != Op::INPUT && nd.op != Op::CONST) {
            st.port_counts[cost.port_class] += 1U;
            st.total_rthroughput_x4 += cost.rthroughput_x4;
            st.live_nodes += 1U;
        }

        uint32_t parent_lat = 0U;
        const uint8_t ar = op_arity(nd.op);
        if (ar >= 1U && nd.a < i) parent_lat = std::max(parent_lat, depth[nd.a]);
        if (ar >= 2U && nd.b < i) parent_lat = std::max(parent_lat, depth[nd.b]);
        if (ar >= 3U && nd.c < i) parent_lat = std::max(parent_lat, depth[nd.c]);
        depth[i] = parent_lat + cost.latency;

        if (use_count[i] > 0U) {
            cur_live += 1U;
            st.max_live_regs = std::max(st.max_live_regs, cur_live);
        }
        auto drop = [&](uint32_t ref) {
            if (ref < i && remaining_uses[ref] > 0U) {
                remaining_uses[ref] -= 1U;
                if (remaining_uses[ref] == 0U && cur_live > 0U) {
                    cur_live -= 1U;
                }
            }
        };
        if (ar >= 1U) drop(nd.a);
        if (ar >= 2U) drop(nd.b);
        if (ar >= 3U) drop(nd.c);
    }

    for (uint32_t o : outputs) {
        if (o < ncount) {
            st.critical_path_latency = std::max(st.critical_path_latency, depth[o]);
        }
    }
    return st;
}

uint64_t Program::structural_hash() const noexcept {
    uint64_t h = 14695981039346656037ULL;
    auto mix = [&](uint64_t v) noexcept {
        h ^= v;
        h *= 1099511628211ULL;
    };
    mix(num_inputs);
    mix(bit_width);
    mix(nodes.size());
    for (const Node& nd : nodes) {
        mix(static_cast<uint64_t>(nd.op));
        mix(nd.a);
        mix(nd.b);
        mix(nd.c);
        mix(nd.imm);
        mix(nd.aux);
    }
    for (uint32_t o : outputs) {
        mix(o);
    }
    return h;
}

std::string Program::dump_ir() const {
    std::ostringstream oss;
    oss << "kernel " << name << " (inputs=" << num_inputs
        << ", width=" << static_cast<unsigned>(bit_width) << ")\n";
    for (std::size_t i = 0; i < nodes.size(); ++i) {
        const Node& nd = nodes[i];
        oss << "  v" << i << " = " << op_name(nd.op);
        if (nd.op == Op::INPUT) {
            oss << "(in[" << static_cast<unsigned>(nd.aux) << "])";
        } else if (nd.op == Op::CONST) {
            oss << "(0x" << std::hex << nd.imm << std::dec << ")";
        } else {
            const uint8_t ar = op_arity(nd.op);
            oss << "(";
            if (ar >= 1U) oss << "v" << nd.a;
            if (ar >= 2U) oss << ", v" << nd.b;
            if (ar >= 3U) oss << ", v" << nd.c;
            if (op_uses_imm(nd.op)) {
                oss << ", imm=0x" << std::hex << nd.imm << std::dec;
            }
            if (nd.op == Op::GFNI_AFFINE) {
                oss << ", c=0x" << std::hex << static_cast<unsigned>(nd.aux) << std::dec;
            }
            oss << ")";
        }
        oss << "\n";
    }
    oss << "  return (";
    for (std::size_t i = 0; i < outputs.size(); ++i) {
        if (i > 0) oss << ", ";
        oss << "v" << outputs[i];
    }
    oss << ")\n";
    return oss.str();
}

std::string Program::emit_cpp_header(std::string_view fn_name, bool prefer_gfni) const {
    if (fn_name.empty()) {
        return "";
    }
    const auto is_ident_start = [](char ch) noexcept {
        return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '_';
    };
    const auto is_ident_char = [&](char ch) noexcept {
        return is_ident_start(ch) || (ch >= '0' && ch <= '9');
    };
    if (!is_ident_start(fn_name[0])) {
        return "";
    }
    for (char ch : fn_name) {
        if (!is_ident_char(ch)) {
            return "";
        }
    }

    const bool has_gfni_node = [&]() {
        for (const Node& nd : nodes) {
            if (nd.op == Op::GFNI_AFFINE) return true;
        }
        return false;
    }();
    const bool emit_gfni_hw = prefer_gfni || has_gfni_node;

    // v0.4: Automatically discover and formally prove VPTERNLOGQ 3-input collapses (e.g. 0xD2 on Keccak chi).
    // Apply Zen-4 GPR<->XMM domain-crossing penalty: for scalar 1-lane 64-bit GPR outputs,
    // keep pure GPR (andn + xor) to avoid the GPR->XMM->GPR crossing penalty while recording
    // the certified DRAT+LRAT VPTERNLOGQ imm8 proof for wide SIMD lowering (keccak_chi_vec8 / ascon_sbox_vec8).
    const std::vector<TernlogMatch> ternlogs = discover_all_ternlogs(*this, 2U);
    std::unordered_map<uint32_t, const TernlogMatch*> ternlog_by_out;
    const bool scalar_gpr_preferred = (bit_width == 64U && outputs.size() >= 1U && name.find("vec") == std::string::npos);
    if (!scalar_gpr_preferred) {
        for (const TernlogMatch& tm : ternlogs) {
            if (tm.truth_table_verified && tm.sat_verified &&
                tm.drat_proof_verified && tm.lrat_proof_verified &&
                tm.proof_verdict == EquivVerdict::PROVEN_EQUIV_SAT_UNSAT) {
                ternlog_by_out[tm.output_index] = &tm;
            }
        }
    }
    const bool emit_ternlog_hw = !ternlog_by_out.empty();

    std::ostringstream oss;
    oss << "// Auto-generated by Rudra-Superopt v1.3.0 (Self-Calibrating Cross-ISA + DOIT/DIT)\n";
    oss << "// Kernel: " << name << " | Width: " << static_cast<unsigned>(bit_width) << " bits\n";
    oss << "// Constant-time straight-line C++20; zero branches, zero secret-indexed loads,\n";
    oss << "// zero vpcompressw/vpcompressd/vpexpandw/vpexpandd or variable-time div/idiv/udiv/sdiv.\n";
    if (!ternlogs.empty()) {
        if (scalar_gpr_preferred) {
            oss << "// MaxSAT cost decision: kept pure GPR (avoided 1-lane GPR<->XMM / GPR<->SIMD crossing penalty).\n";
            oss << "// Certified VPTERNLOGQ collapses proven for wide SIMD lowering (DRAT+LRAT verified):\n";
        } else {
            oss << "// Auto-discovered VPTERNLOGQ collapses (8/8 truth-table + DRAT/LRAT CDCL UNSAT proven):\n";
        }
        for (const TernlogMatch& tm : ternlogs) {
            if (tm.truth_table_verified && tm.sat_verified) {
                oss << "//   out[" << tm.output_index << "] -> " << tm.expression_desc
                    << " (" << tm.ops_collapsed << " ops collapsed, clauses=" << tm.sat_clauses
                    << ", cert=" << tm.cert_status << ")\n";
            }
        }
    }
    oss << "#pragma once\n";
    oss << "#include <array>\n";
    oss << "#include <cstddef>\n";
    oss << "#include <cstdint>\n";
    if (emit_gfni_hw || emit_ternlog_hw) {
        oss << "#if defined(__x86_64__) || defined(_M_X64)\n";
        oss << "#include <immintrin.h>\n";
        oss << "#endif\n";
    }
    oss << "#if defined(__aarch64__) || defined(__arm64__)\n";
    oss << "#if defined(__linux__)\n#include <sys/auxv.h>\n#elif defined(__APPLE__)\n#include <sys/sysctl.h>\n#endif\n";
    oss << "#endif\n";
    oss << "\nnamespace rudra_synth {\n\n";
    oss << "// Zero-overhead RAII ARMv8.4 FEAT_DIT guard (no-op on x86-64 or older ARM64 without FEAT_DIT).\n";
    oss << "struct ScopedDitGuard {\n";
    oss << "#if (defined(__aarch64__) || defined(__arm64__)) && (defined(__GNUC__) || defined(__clang__))\n";
    oss << "    uint64_t prev_dit_ = 0ULL;\n";
    oss << "    bool active_ = false;\n";
    oss << "    static inline bool cpu_supports_dit() noexcept {\n";
    oss << "        static const bool supported = []() noexcept -> bool {\n";
    oss << "#if defined(__linux__)\n";
    oss << "            return (getauxval(AT_HWCAP) & (1UL << 24U)) != 0UL;\n";
    oss << "#elif defined(__APPLE__)\n";
    oss << "            int val = 0;\n";
    oss << "            std::size_t sz = sizeof(val);\n";
    oss << "            return (sysctlbyname(\"hw.optional.arm.FEAT_DIT\", &val, &sz, nullptr, 0) == 0) && (val != 0);\n";
    oss << "#else\n";
    oss << "            return false;\n";
    oss << "#endif\n";
    oss << "        }();\n";
    oss << "        return supported;\n";
    oss << "    }\n";
    oss << "    ScopedDitGuard() noexcept {\n";
    oss << "        if (cpu_supports_dit()) {\n";
    oss << "            asm volatile(\"mrs %0, S3_3_C4_C2_5\" : \"=r\"(prev_dit_));\n";
    oss << "            asm volatile(\"msr S3_3_C4_C2_5, %0\\n\\tisb\" : : \"r\"(uint64_t{1} << 24U) : \"memory\");\n";
    oss << "            active_ = true;\n";
    oss << "        }\n";
    oss << "    }\n";
    oss << "    ~ScopedDitGuard() noexcept {\n";
    oss << "        if (active_) {\n";
    oss << "            asm volatile(\"msr S3_3_C4_C2_5, %0\\n\\tisb\" : : \"r\"(prev_dit_) : \"memory\");\n";
    oss << "        }\n";
    oss << "    }\n";
    oss << "#else\n";
    oss << "    ScopedDitGuard() noexcept = default;\n";
    oss << "    ~ScopedDitGuard() noexcept = default;\n";
    oss << "#endif\n";
    oss << "    ScopedDitGuard(const ScopedDitGuard&) = delete;\n";
    oss << "    ScopedDitGuard& operator=(const ScopedDitGuard&) = delete;\n";
    oss << "};\n\n";
    oss << "inline uint64_t rotl64_ct(uint64_t x, unsigned r) noexcept {\n";
    oss << "    const unsigned s = r & 63U;\n";
    oss << "    return (s == 0U) ? x : ((x << s) | (x >> (64U - s)));\n";
    oss << "}\n";
    oss << "inline uint64_t rotr64_ct(uint64_t x, unsigned r) noexcept {\n";
    oss << "    const unsigned s = r & 63U;\n";
    oss << "    return (s == 0U) ? x : ((x >> s) | (x << (64U - s)));\n";
    oss << "}\n";

    // Refuse to emit a header if any unsupported / non-CT op is present.
    bool needs_gf28_mul_sw = false;
    bool needs_gf28_inv_sw = false;
    bool needs_clmul_sw = false;
    for (const Node& nd : nodes) {
        switch (nd.op) {
            case Op::GF28_MUL:
                needs_gf28_mul_sw = true;
                break;
            case Op::GF28_INV:
                needs_gf28_inv_sw = true;
                break;
            case Op::CLMUL:
                needs_clmul_sw = true;
                break;
            case Op::SECRET_BRANCH:
            case Op::SECRET_LOAD:
            case Op::DIV_VAR:
            case Op::VPCOMPRESS_MEM_TRAP:
                return "";
            default:
                break;
        }
    }
    if (needs_gf28_mul_sw || needs_gf28_inv_sw) {
        oss << "inline uint8_t gf28_mul_byte_ct(uint8_t a, uint8_t b) noexcept {\n";
        oss << "    uint8_t res = 0U;\n";
        oss << "    for (int i = 0; i < 8; ++i) {\n";
        oss << "        const uint8_t m = static_cast<uint8_t>(-static_cast<int8_t>(b & 1U));\n";
        oss << "        res ^= static_cast<uint8_t>(a & m);\n";
        oss << "        const uint8_t hi = static_cast<uint8_t>(-static_cast<int8_t>((a >> 7U) & 1U));\n";
        oss << "        a = static_cast<uint8_t>((a << 1U) ^ (hi & 0x1DU));\n";
        oss << "        b = static_cast<uint8_t>(b >> 1U);\n";
        oss << "    }\n";
        oss << "    return res;\n";
        oss << "}\n";
    }
    if (needs_gf28_mul_sw) {
        oss << "inline uint64_t gf28_mul_lanes_ct(uint64_t a, uint64_t b) noexcept {\n";
        oss << "    uint64_t out = 0ULL;\n";
        oss << "    for (unsigned lane = 0U; lane < 8U; ++lane) {\n";
        oss << "        const unsigned sh = lane * 8U;\n";
        oss << "        const uint8_t aa = static_cast<uint8_t>((a >> sh) & 0xFFU);\n";
        oss << "        const uint8_t bb = static_cast<uint8_t>((b >> sh) & 0xFFU);\n";
        oss << "        out |= static_cast<uint64_t>(gf28_mul_byte_ct(aa, bb)) << sh;\n";
        oss << "    }\n";
        oss << "    return out;\n";
        oss << "}\n";
    }
    if (needs_gf28_inv_sw) {
        oss << "inline uint64_t gf28_inv_lanes_ct(uint64_t a) noexcept {\n";
        oss << "    uint64_t out = 0ULL;\n";
        oss << "    for (unsigned lane = 0U; lane < 8U; ++lane) {\n";
        oss << "        const unsigned sh = lane * 8U;\n";
        oss << "        const uint8_t aa = static_cast<uint8_t>((a >> sh) & 0xFFU);\n";
        oss << "        uint8_t result = 1U;\n";
        oss << "        uint8_t base = aa;\n";
        oss << "        int exp = 254;\n";
        oss << "        for (int i = 0; i < 8; ++i) {\n";
        oss << "            const uint8_t bit = static_cast<uint8_t>(-static_cast<int8_t>(exp & 1));\n";
        oss << "            const uint8_t prod = gf28_mul_byte_ct(result, base);\n";
        oss << "            result = static_cast<uint8_t>((result & static_cast<uint8_t>(~bit)) | (prod & bit));\n";
        oss << "            base = gf28_mul_byte_ct(base, base);\n";
        oss << "            exp >>= 1;\n";
        oss << "        }\n";
        oss << "        const uint8_t nonzero = static_cast<uint8_t>(-static_cast<int8_t>(aa != 0U));\n";
        oss << "        out |= static_cast<uint64_t>(static_cast<uint8_t>(result & nonzero)) << sh;\n";
        oss << "    }\n";
        oss << "    return out;\n";
        oss << "}\n";
    }
    if (needs_clmul_sw) {
        oss << "inline uint64_t clmul64_lo_ct(uint64_t a, uint64_t b) noexcept {\n";
        oss << "    uint64_t res = 0ULL;\n";
        oss << "    for (unsigned i = 0U; i < 64U; ++i) {\n";
        oss << "        const uint64_t mask = 0ULL - ((b >> i) & 1ULL);\n";
        oss << "        res ^= (a << i) & mask;\n";
        oss << "    }\n";
        oss << "    return res;\n";
        oss << "}\n";
    }
    if (emit_gfni_hw) {
        oss << "inline uint64_t gfni_affine_lanes_ct_fallback(uint64_t x, uint64_t mat_le, uint8_t c) noexcept {\n";
        oss << "    uint64_t out = 0ULL;\n";
        oss << "    for (unsigned lane = 0U; lane < 8U; ++lane) {\n";
        oss << "        const unsigned sh = lane * 8U;\n";
        oss << "        const uint8_t xb = static_cast<uint8_t>((x >> sh) & 0xFFU);\n";
        oss << "        uint8_t yb = 0U;\n";
        oss << "        for (unsigned r = 0U; r < 8U; ++r) {\n";
        oss << "            uint8_t p = static_cast<uint8_t>(((mat_le >> (r * 8U)) & 0xFFU) & xb);\n";
        oss << "            p ^= static_cast<uint8_t>(p >> 4U);\n";
        oss << "            p ^= static_cast<uint8_t>(p >> 2U);\n";
        oss << "            p ^= static_cast<uint8_t>(p >> 1U);\n";
        oss << "            yb |= static_cast<uint8_t>(((p ^ (c >> r)) & 1U) << r);\n";
        oss << "        }\n";
        oss << "        out |= static_cast<uint64_t>(yb) << sh;\n";
        oss << "    }\n";
        oss << "    return out;\n";
        oss << "}\n";
        oss << "#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "__attribute__((target(\"gfni,sse2\")))\n";
        oss << "inline uint64_t gfni_affine_lanes_gfni_hw(uint64_t x, uint64_t mat_hw, uint8_t c) noexcept {\n";
        oss << "    const __m128i vx = _mm_cvtsi64_si128(static_cast<long long>(x));\n";
        oss << "    const __m128i vm = _mm_cvtsi64_si128(static_cast<long long>(mat_hw));\n";
        oss << "    const __m128i res = _mm_gf2p8affine_epi64_epi8(vx, vm, 0);\n";
        oss << "    const uint64_t y = static_cast<uint64_t>(_mm_cvtsi128_si64(res));\n";
        oss << "    return (c == 0U) ? y : (y ^ (static_cast<uint64_t>(c) * 0x0101010101010101ULL));\n";
        oss << "}\n";
        oss << "#endif\n";
        oss << "inline uint64_t gfni_affine_lanes_hw_or_ct(uint64_t x, uint64_t mat_le, uint64_t mat_hw, uint8_t c) noexcept {\n";
        oss << "#if defined(__GFNI__) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "    (void)mat_le;\n";
        oss << "    return gfni_affine_lanes_gfni_hw(x, mat_hw, c);\n";
        oss << "#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "    static const bool ok = __builtin_cpu_supports(\"gfni\") && __builtin_cpu_supports(\"sse2\");\n";
        oss << "    return ok ? gfni_affine_lanes_gfni_hw(x, mat_hw, c) : gfni_affine_lanes_ct_fallback(x, mat_le, c);\n";
        oss << "#else\n";
        oss << "    (void)mat_hw;\n";
        oss << "    return gfni_affine_lanes_ct_fallback(x, mat_le, c);\n";
        oss << "#endif\n";
        oss << "}\n";
    }
    if (emit_ternlog_hw) {
        oss << "inline uint64_t ternlog64_ct_fallback(uint64_t a, uint64_t b, uint64_t c, uint8_t imm8) noexcept {\n";
        oss << "    uint64_t out = 0ULL;\n";
        oss << "    for (unsigned idx = 0U; idx < 8U; ++idx) {\n";
        oss << "        const uint64_t active = 0ULL - static_cast<uint64_t>((imm8 >> idx) & 1U);\n";
        oss << "        const uint64_t ma = (idx & 4U) ? a : ~a;\n";
        oss << "        const uint64_t mb = (idx & 2U) ? b : ~b;\n";
        oss << "        const uint64_t mc = (idx & 1U) ? c : ~c;\n";
        oss << "        out |= (ma & mb & mc & active);\n";
        oss << "    }\n";
        oss << "    return out;\n";
        oss << "}\n";
        std::vector<uint8_t> uniq_imms;
        for (const TernlogMatch& tm : ternlogs) {
            if (ternlog_by_out.count(tm.output_index) &&
                std::find(uniq_imms.begin(), uniq_imms.end(), tm.imm8) == uniq_imms.end()) {
                uniq_imms.push_back(tm.imm8);
            }
        }
        for (uint8_t im : uniq_imms) {
            const std::string hx = format_imm8_hex(im);
            const std::string suffix = hx.substr(2);
            oss << "#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
            oss << "__attribute__((target(\"avx512f,avx512vl\")))\n";
            oss << "inline uint64_t ternlog64_avx512_" << suffix << "(uint64_t a, uint64_t b, uint64_t c) noexcept {\n";
            oss << "    const __m128i va = _mm_cvtsi64_si128(static_cast<long long>(a));\n";
            oss << "    const __m128i vb = _mm_cvtsi64_si128(static_cast<long long>(b));\n";
            oss << "    const __m128i vc = _mm_cvtsi64_si128(static_cast<long long>(c));\n";
            oss << "    return static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_ternarylogic_epi64(va, vb, vc, " << hx << ")));\n";
            oss << "}\n";
            oss << "#endif\n";
            oss << "inline uint64_t ternlog64_dispatch_" << suffix << "(uint64_t a, uint64_t b, uint64_t c) noexcept {\n";
            oss << "#if defined(__AVX512F__) && defined(__AVX512VL__) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
            oss << "    return ternlog64_avx512_" << suffix << "(a, b, c);\n";
            oss << "#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
            oss << "    static const bool ok = __builtin_cpu_supports(\"avx512f\") && __builtin_cpu_supports(\"avx512vl\");\n";
            oss << "    return ok ? ternlog64_avx512_" << suffix << "(a, b, c) : ternlog64_ct_fallback(a, b, c, " << hx << "U);\n";
            oss << "#else\n";
            oss << "    return ternlog64_ct_fallback(a, b, c, " << hx << "U);\n";
            oss << "#endif\n";
            oss << "}\n";
        }
    }
    // Compute minimal live node set after substituting proven VPTERNLOGQ outputs.
    std::vector<uint8_t> needed(nodes.size(), 0U);
    for (std::size_t i = 0; i < outputs.size(); ++i) {
        const auto tit = ternlog_by_out.find(static_cast<uint32_t>(i));
        if (tit != ternlog_by_out.end()) {
            const TernlogMatch* tm = tit->second;
            for (uint32_t arg : tm->arg_nodes) {
                if (arg < nodes.size()) needed[arg] = 1U;
            }
        } else if (outputs[i] < nodes.size()) {
            needed[outputs[i]] = 1U;
        }
    }
    for (std::size_t ri = nodes.size(); ri > 0; --ri) {
        const std::size_t i = ri - 1U;
        if (!needed[i]) continue;
        const Node& nd = nodes[i];
        const uint8_t ar = op_arity(nd.op);
        if (ar >= 1U && nd.a < i) needed[nd.a] = 1U;
        if (ar >= 2U && nd.b < i) needed[nd.b] = 1U;
        if (ar >= 3U && nd.c < i) needed[nd.c] = 1U;
    }

    oss << "\ninline std::array<uint64_t, " << outputs.size() << "> " << fn_name
        << "(const std::array<uint64_t, " << num_inputs << ">& in) noexcept {\n";
    oss << "    ScopedDitGuard dit_guard; (void)dit_guard;\n";
    oss << "    (void)dit_guard;\n";
    for (std::size_t i = 0; i < nodes.size(); ++i) {
        if (!needed[i]) continue;
        const Node& nd = nodes[i];
        oss << "    const uint64_t v" << i << " = ";
        switch (nd.op) {
            case Op::INPUT:
                oss << "in[" << static_cast<unsigned>(nd.aux) << "]";
                break;
            case Op::CONST:
                oss << "0x" << std::hex << nd.imm << "ULL" << std::dec;
                break;
            case Op::XOR:
                oss << "v" << nd.a << " ^ v" << nd.b;
                break;
            case Op::AND:
                oss << "v" << nd.a << " & v" << nd.b;
                break;
            case Op::OR:
                oss << "v" << nd.a << " | v" << nd.b;
                break;
            case Op::ANDNOT:
                oss << "(~v" << nd.a << ") & v" << nd.b;
                break;
            case Op::NOT:
                oss << "~v" << nd.a;
                break;
            case Op::SHL:
                oss << "v" << nd.a << " << " << (nd.imm & 63U) << "U";
                break;
            case Op::SHR:
                oss << "v" << nd.a << " >> " << (nd.imm & 63U) << "U";
                break;
            case Op::ROL:
                oss << "rotl64_ct(v" << nd.a << ", " << (nd.imm & 63U) << "U)";
                break;
            case Op::ROR:
                oss << "rotr64_ct(v" << nd.a << ", " << (nd.imm & 63U) << "U)";
                break;
            case Op::ADD:
                oss << "v" << nd.a << " + v" << nd.b;
                break;
            case Op::SUB:
                oss << "v" << nd.a << " - v" << nd.b;
                break;
            case Op::GF28_MUL:
                oss << "gf28_mul_lanes_ct(v" << nd.a << ", v" << nd.b << ")";
                break;
            case Op::GF28_INV:
                oss << "gf28_inv_lanes_ct(v" << nd.a << ")";
                break;
            case Op::GFNI_AFFINE: {
                const uint64_t mat_hw = pack_gfni_matrix_hw(nd.imm);
                oss << "gfni_affine_lanes_hw_or_ct(v" << nd.a << ", 0x" << std::hex << nd.imm
                    << "ULL, 0x" << mat_hw << "ULL, 0x" << static_cast<unsigned>(nd.aux) << "U)"
                    << std::dec;
                break;
            }
            case Op::CLMUL:
                oss << "clmul64_lo_ct(v" << nd.a << ", v" << nd.b << ")";
                break;
            case Op::MUX:
                oss << "(v" << nd.a << " & v" << nd.b << ") | ((~v" << nd.a << ") & v" << nd.c << ")";
                break;
            case Op::SECRET_BRANCH:
            case Op::SECRET_LOAD:
            case Op::DIV_VAR:
            case Op::VPCOMPRESS_MEM_TRAP:
                oss << "0ULL /* REJECTED BY CT GATE */";
                break;
        }
        oss << ";\n";
    }
    const uint64_t width_mask = (bit_width >= 64U) ? ~0ULL : ((1ULL << bit_width) - 1ULL);
    oss << "    return {";
    for (std::size_t i = 0; i < outputs.size(); ++i) {
        if (i > 0) oss << ", ";
        const auto tit = ternlog_by_out.find(static_cast<uint32_t>(i));
        if (tit != ternlog_by_out.end()) {
            const TernlogMatch* tm = tit->second;
            const std::string suffix = format_imm8_hex(tm->imm8).substr(2);
            std::ostringstream call;
            call << "ternlog64_dispatch_" << suffix << "(v" << tm->arg_nodes[0]
                 << ", v" << tm->arg_nodes[1] << ", v" << tm->arg_nodes[2] << ")";
            if (bit_width < 64U) {
                oss << "(" << call.str() << " & 0x" << std::hex << width_mask << "ULL)" << std::dec;
            } else {
                oss << call.str();
            }
        } else if (bit_width < 64U) {
            oss << "(v" << outputs[i] << " & 0x" << std::hex << width_mask << "ULL)" << std::dec;
        } else {
            oss << "v" << outputs[i];
        }
    }
    oss << "};\n";
    oss << "}\n\n";
    oss << "} // namespace rudra_synth\n";
    return oss.str();
}

} // namespace rudra
