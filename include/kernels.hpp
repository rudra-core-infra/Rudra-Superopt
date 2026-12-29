#ifndef RUDRA_KERNELS_HPP
#define RUDRA_KERNELS_HPP

#include "cpu_features.hpp"
#include "ir.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace rudra {

// Built-in real target kernels (MVP v0.1):
//   1. hqc_gf28_mul_const  — Constant-time GF(2^8) mul mod 0x11D (HQC Reed-Solomon)
//   2. keccak_chi_row64    — 64-bit SHA3/Keccak chi step across 5-word state row
//   3. bit_permute_butterfly — 64-bit branchless constant-time bit-permutation / parity fold

struct KernelSpec {
    std::string id;
    std::string description;
    std::string domain;
    uint32_t num_inputs = 1;
    uint8_t bit_width = 64;
    uint8_t gf28_const_multiplier = 0x53U;
    bool supports_gfni = false;
    Program ir;
};

std::vector<std::string> list_builtin_kernels();
KernelSpec make_kernel(std::string_view name);

// Native C++20 reference implementations for cross-checking IR semantics & real hardware timing.
uint64_t ref_hqc_gf28_mul_const(uint64_t x, uint8_t c = 0x53U) noexcept;
uint64_t ref_hqc_gf28_mul_const_dispatch(uint64_t x, uint8_t c, const CpuCapabilities& caps) noexcept;
void ref_keccak_chi_row64(const uint64_t in[5], uint64_t out[5]) noexcept;
uint64_t ref_bit_permute_butterfly(uint64_t x) noexcept;

} // namespace rudra

#endif // RUDRA_KERNELS_HPP
