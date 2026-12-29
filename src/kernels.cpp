#include "kernels.hpp"

#include <stdexcept>
#include <string>

#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__)) && !defined(PORTABLE)
#include <immintrin.h>
#define RUDRA_HAVE_GFNI_INTRIN 1
#else
#define RUDRA_HAVE_GFNI_INTRIN 0
#endif

namespace rudra {

std::vector<std::string> list_builtin_kernels() {
    return {
        "hqc_gf28_mul_const",
        "keccak_chi_row64",
        "bit_permute_butterfly"
    };
}

uint64_t ref_hqc_gf28_mul_const(uint64_t x, uint8_t c) noexcept {
    const uint64_t broadcast = static_cast<uint64_t>(c) * 0x0101010101010101ULL;
    return gf28_mul_lanes(x, broadcast);
}

#if RUDRA_HAVE_GFNI_INTRIN
__attribute__((target("gfni,sse2")))
static uint64_t gf28_mul_const_gfni_impl(uint64_t x, uint64_t mat_le) noexcept {
    const uint64_t mat_be = pack_gfni_matrix_hw(mat_le);
    const __m128i vx = _mm_cvtsi64_si128(static_cast<long long>(x));
    const __m128i vm = _mm_cvtsi64_si128(static_cast<long long>(mat_be));
    const __m128i res = _mm_gf2p8affine_epi64_epi8(vx, vm, 0);
    return static_cast<uint64_t>(_mm_cvtsi128_si64(res));
}
#endif

uint64_t ref_hqc_gf28_mul_const_dispatch(uint64_t x, uint8_t c, const CpuCapabilities& caps) noexcept {
#if RUDRA_HAVE_GFNI_INTRIN
    if (caps.has_gfni) {
        const uint64_t mat = build_gf28_mul_matrix(c);
        return gf28_mul_const_gfni_impl(x, mat);
    }
#else
    (void)caps;
#endif
    return ref_hqc_gf28_mul_const(x, c);
}

void ref_keccak_chi_row64(const uint64_t in[5], uint64_t out[5]) noexcept {
    for (int i = 0; i < 5; ++i) {
        const uint64_t a0 = in[i];
        const uint64_t a1 = in[(i + 1) % 5];
        const uint64_t a2 = in[(i + 2) % 5];
        out[i] = a0 ^ ((~a1) & a2);
    }
}

uint64_t ref_bit_permute_butterfly(uint64_t x) noexcept {
    // 3-stage branchless constant-time butterfly permutation + parity fold.
    const uint64_t m1 = 0x00FF00FF00FF00FFULL;
    const uint64_t m2 = 0x0F0F0F0F0F0F0F0FULL;
    const uint64_t m3 = 0x3333333333333333ULL;
    uint64_t t = ((x ^ (x >> 8U)) & m1);
    x ^= t ^ (t << 8U);
    t = ((x ^ (x >> 4U)) & m2);
    x ^= t ^ (t << 4U);
    t = ((x ^ (x >> 2U)) & m3);
    x ^= t ^ (t << 2U);
    // Parity fold across lanes.
    x ^= (x >> 32U);
    x ^= (x >> 16U);
    return x;
}

KernelSpec make_kernel(std::string_view name) {
    if (name == "hqc_gf28_mul_const") {
        KernelSpec spec;
        spec.id = "hqc_gf28_mul_const";
        spec.description = "Constant-time GF(2^8) multiplication by 0x53 mod 0x11D (HQC Reed-Solomon)";
        spec.domain = "Post-Quantum Cryptography (HQC)";
        spec.num_inputs = 1U;
        spec.bit_width = 8U;
        spec.gf28_const_multiplier = 0x53U;
        spec.supports_gfni = true;

        Program p;
        p.name = spec.id;
        p.num_inputs = 1U;
        p.bit_width = 8U;
        const uint32_t x = p.add_input(0U);
        const uint32_t zero = p.add_const(0ULL);
        const uint32_t c_mult = p.add_const(static_cast<uint64_t>(spec.gf28_const_multiplier) * 0x0101010101010101ULL);
        // Include an identity XOR x^0 that E-Graph saturation cleanly eliminates.
        Node x0;
        x0.op = Op::XOR;
        x0.a = x;
        x0.b = zero;
        const uint32_t x_clean = p.add_node(x0);
        // GF28_MUL by broadcast constant lowers to sound GFNI_AFFINE matrix in Stage 1.
        Node mul;
        mul.op = Op::GF28_MUL;
        mul.a = x_clean;
        mul.b = c_mult;
        const uint32_t prod = p.add_node(mul);
        p.outputs = {prod};
        spec.ir = std::move(p);
        return spec;
    }

    if (name == "keccak_chi_row64") {
        KernelSpec spec;
        spec.id = "keccak_chi_row64";
        spec.description = "64-bit SHA-3/Keccak chi non-linear step across 5-word state row";
        spec.domain = "Symmetric Cryptography / SHA-3";
        spec.num_inputs = 5U;
        spec.bit_width = 64U;
        spec.supports_gfni = false;

        Program p;
        p.name = spec.id;
        p.num_inputs = 5U;
        p.bit_width = 64U;
        uint32_t in_id[5];
        for (uint8_t i = 0; i < 5U; ++i) {
            in_id[i] = p.add_input(i);
        }
        const uint32_t zero = p.add_const(0ULL);
        for (int i = 0; i < 5; ++i) {
            // Deliberately emit un-fused NOT + AND + redundant double-NOT + XOR 0
            // so Stage 1 E-Graph fuses into BMI1/Zen-4 ANDNOT + XOR!
            Node n_a;
            n_a.op = Op::NOT;
            n_a.a = in_id[(i + 1) % 5];
            const uint32_t na1 = p.add_node(n_a);

            Node n_b;
            n_b.op = Op::NOT;
            n_b.a = in_id[(i + 2) % 5];
            const uint32_t nb1 = p.add_node(n_b);
            Node n_c;
            n_c.op = Op::NOT;
            n_c.a = nb1;
            const uint32_t nb2 = p.add_node(n_c); // ~~a[i+2]

            Node and_n;
            and_n.op = Op::AND;
            and_n.a = na1;
            and_n.b = nb2;
            const uint32_t and_id = p.add_node(and_n);

            Node z_n;
            z_n.op = Op::XOR;
            z_n.a = and_id;
            z_n.b = zero;
            const uint32_t and_clean = p.add_node(z_n);

            Node xor_n;
            xor_n.op = Op::XOR;
            xor_n.a = in_id[i];
            xor_n.b = and_clean;
            const uint32_t out_i = p.add_node(xor_n);
            p.outputs.push_back(out_i);
        }
        spec.ir = std::move(p);
        return spec;
    }

    if (name == "bit_permute_butterfly") {
        KernelSpec spec;
        spec.id = "bit_permute_butterfly";
        spec.description = "64-bit branchless butterfly bit-permutation and parity fold (qLDPC / PQC)";
        spec.domain = "Coding Theory / qLDPC Syndrome Packing";
        spec.num_inputs = 1U;
        spec.bit_width = 64U;
        spec.supports_gfni = false;

        Program p;
        p.name = spec.id;
        p.num_inputs = 1U;
        p.bit_width = 64U;
        const uint32_t x0 = p.add_input(0U);
        // Add redundant ROL/ROR pair that Stage 1 E-Graph cancels identically.
        Node rl;
        rl.op = Op::ROL;
        rl.a = x0;
        rl.imm = 13ULL;
        const uint32_t r1 = p.add_node(rl);
        Node rr;
        rr.op = Op::ROR;
        rr.a = r1;
        rr.imm = 13ULL;
        uint32_t x = p.add_node(rr);

        const uint64_t masks[3] = {
            0x00FF00FF00FF00FFULL,
            0x0F0F0F0F0F0F0F0FULL,
            0x3333333333333333ULL
        };
        const uint64_t shifts[3] = {8ULL, 4ULL, 2ULL};
        for (int s = 0; s < 3; ++s) {
            const uint32_t m_id = p.add_const(masks[s]);
            Node sh_r;
            sh_r.op = Op::SHR;
            sh_r.a = x;
            sh_r.imm = shifts[s];
            const uint32_t sr = p.add_node(sh_r);
            Node tx;
            tx.op = Op::XOR;
            tx.a = x;
            tx.b = sr;
            const uint32_t x_xor = p.add_node(tx);
            Node t_and;
            t_and.op = Op::AND;
            t_and.a = x_xor;
            t_and.b = m_id;
            const uint32_t t = p.add_node(t_and);
            Node t_shl;
            t_shl.op = Op::SHL;
            t_shl.a = t;
            t_shl.imm = shifts[s];
            const uint32_t tl = p.add_node(t_shl);
            Node comb;
            comb.op = Op::XOR;
            comb.a = t;
            comb.b = tl;
            const uint32_t cx = p.add_node(comb);
            Node nx;
            nx.op = Op::XOR;
            nx.a = x;
            nx.b = cx;
            x = p.add_node(nx);
        }

        // Parity fold: x ^= x >> 32; x ^= x >> 16;
        Node s32;
        s32.op = Op::SHR;
        s32.a = x;
        s32.imm = 32ULL;
        const uint32_t x32 = p.add_node(s32);
        Node f32;
        f32.op = Op::XOR;
        f32.a = x;
        f32.b = x32;
        const uint32_t y1 = p.add_node(f32);

        Node s16;
        s16.op = Op::SHR;
        s16.a = y1;
        s16.imm = 16ULL;
        const uint32_t y16 = p.add_node(s16);
        Node f16;
        f16.op = Op::XOR;
        f16.a = y1;
        f16.b = y16;
        const uint32_t y2 = p.add_node(f16);

        p.outputs = {y2};
        spec.ir = std::move(p);
        return spec;
    }

    throw std::invalid_argument("Unknown kernel: " + std::string(name));
}

} // namespace rudra
