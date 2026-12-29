#ifndef RUDRA_IR_HPP
#define RUDRA_IR_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace rudra {

// Supported straight-line DAG IR opcodes (64-bit scalar & SIMD-lane semantics).
enum class Op : uint8_t {
    INPUT = 0,
    CONST = 1,
    XOR = 2,
    AND = 3,
    OR = 4,
    ANDNOT = 5,     // (~a) & b
    NOT = 6,
    SHL = 7,        // a << (imm & 63)
    SHR = 8,        // a >> (imm & 63)
    ROL = 9,        // rotl64(a, imm & 63)
    ROR = 10,       // rotr64(a, imm & 63)
    ADD = 11,       // wrapping 64-bit add
    SUB = 12,       // wrapping 64-bit sub
    GF28_MUL = 13,  // per-byte GF(2^8) multiply mod 0x11D (HQC poly x^8+x^4+x^3+x^2+1)
    GF28_INV = 14,  // per-byte GF(2^8) inverse mod 0x11D (0 -> 0)
    GFNI_AFFINE = 15, // per-byte GF(2) affine transform: matrix=imm (64b), b_const=aux (8b)
    CLMUL = 16,     // carryless multiply (lo 64 bits of a (*) b)
    MUX = 17,       // branchless bitwise select: (a & b) | ((~a) & c)  (sel=a, t=b, f=c)
    // Intentionally flagged ops for CT gate rejection testing:
    SECRET_BRANCH = 18,
    SECRET_LOAD = 19,
    DIV_VAR = 20,
    VPCOMPRESS_MEM_TRAP = 21
};

const char* op_name(Op op) noexcept;
uint8_t op_arity(Op op) noexcept;
bool op_is_commutative(Op op) noexcept;
bool op_uses_imm(Op op) noexcept;
bool op_is_constant_time_safe(Op op) noexcept;

// Zen-4 microarchitectural cost model estimates (latency, reciprocal throughput, port class).
struct OpCost {
    uint8_t latency = 1;
    uint8_t rthroughput_x4 = 1; // in quarter-cycles (e.g. 1 = 0.25 cyc, 4 = 1.0 cyc)
    uint8_t port_class = 0;     // 0=ALU, 1=SHIFT, 2=GFNI/VEC, 3=CLMUL, 4=MEM/TRAP
};
OpCost op_zen4_cost(Op op) noexcept;

struct Node {
    Op op = Op::CONST;
    uint32_t a = 0;
    uint32_t b = 0;
    uint32_t c = 0;
    uint64_t imm = 0; // constant value, shift amount, or GFNI 8x8 bit matrix
    uint8_t aux = 0;  // GFNI affine constant byte or input index

    bool operator==(const Node& o) const noexcept {
        return op == o.op && a == o.a && b == o.b && c == o.c && imm == o.imm && aux == o.aux;
    }
};

struct ProgramStats {
    uint32_t total_nodes = 0;
    uint32_t live_nodes = 0;
    uint32_t max_live_regs = 0;
    uint32_t critical_path_latency = 0;
    uint32_t total_rthroughput_x4 = 0;
    std::array<uint16_t, 5> port_counts{}; // ALU, SHIFT, GFNI/VEC, CLMUL, MEM/TRAP
    std::array<uint16_t, 22> op_hist{};
};

struct Program {
    std::string name;
    uint32_t num_inputs = 1;
    uint8_t bit_width = 64; // active logical width (e.g. 8 for GF(2^8), 64 for lane kernels)
    std::vector<Node> nodes;
    std::vector<uint32_t> outputs;

    uint32_t add_node(const Node& n);
    uint32_t add_input(uint8_t idx);
    uint32_t add_const(uint64_t val);

    // Evaluate all outputs into user-supplied buffer (zero heap allocation in hot loop).
    void eval(const uint64_t* inputs, uint64_t* out_values, uint64_t* scratch) const noexcept;

    // Convenience vector wrapper (non-hot path).
    std::vector<uint64_t> eval_vec(const std::vector<uint64_t>& inputs) const;

    // Dead code elimination + topological compaction.
    Program compact_dce() const;

    // Compute live register pressure, critical path depth, port histogram.
    ProgramStats compute_stats() const;

    // Canonical structural hash (FNV-1a 64-bit).
    uint64_t structural_hash() const noexcept;

    // Emit clean, compilable C++20 header snippet for the kernel.
    std::string emit_cpp_header(std::string_view fn_name, bool prefer_gfni = false) const;
    std::string dump_ir() const;
};

// Exact GF(2^8) helpers for HQC Reed-Solomon polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
constexpr uint16_t HQC_GF28_POLY = 0x11DU;

uint8_t gf28_mul_byte(uint8_t a, uint8_t b) noexcept;
uint8_t gf28_inv_byte(uint8_t a) noexcept;
uint64_t gf28_mul_lanes(uint64_t a, uint64_t b) noexcept;
uint64_t gf28_inv_lanes(uint64_t a) noexcept;
uint64_t gfni_affine_lanes(uint64_t x, uint64_t matrix, uint8_t c) noexcept;
uint64_t clmul64_lo(uint64_t a, uint64_t b) noexcept;
uint64_t rotl64(uint64_t x, unsigned r) noexcept;
uint64_t rotr64(uint64_t x, unsigned r) noexcept;

// Construct the exact GFNI 8x8 matrix (packed row-major in uint64_t) for multiplying by constant c in GF(2^8) mod 0x11D.
uint64_t build_gf28_mul_matrix(uint8_t multiplier) noexcept;

// Repack row-major LSB matrix into x86 VGF2P8AFFINEQB byte order (rows reversed 7-r, columns preserved).
uint64_t pack_gfni_matrix_hw(uint64_t mat_le) noexcept;

} // namespace rudra

#endif // RUDRA_IR_HPP
