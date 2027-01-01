#ifndef RUDRA_FULL_NIST_BENCH_HPP
#define RUDRA_FULL_NIST_BENCH_HPP

#include "cpu_features.hpp"

#include <array>
#include <cstdint>
#include <string>

namespace rudra {

// Rudra-Superopt v2.0.0 — Full Production NIST Primitives Suite.
//   1. Full 12-round ASCON-p12 (NIST SP 800-232, Table 12 Ascon-Hash256 KAT)
//   2. Full 24-round Keccak-f[1600] (FIPS 202 all-zero 25-word KAT + SHA3-256(""))
//
// Benchmarks scalar textbook C++20 reference vs batched constant-time SIMD
// (8-way AVX-512 VPTERNLOGQ, 2-way ARM64 NEON/FEAT_SHA3, or scalar fallback)
// compiled with g++/clang++ -O3 -march=native, including DOIT/DIT disassembly
// audit, stack spill estimation, and live un-cropped dudect Welch's t-test.

struct FullNistKatResult {
    bool ascon_p12_nist_kat_ok = false;
    bool ascon_p12_lane_parity_ok = false;
    bool keccak_f1600_fips202_kat_ok = false;
    bool keccak_f1600_lane_parity_ok = false;
    bool sha3_256_empty_kat_ok = false;
    std::array<uint64_t, 5> ascon_p12_state{};
    std::string sha3_256_empty_hex;
    std::string note;
};

struct FullNistPrimitiveReport {
    std::string kernel_name;
    std::string standard_ref;
    std::string backend_used;
    uint32_t rounds = 0U;
    uint32_t lanes_batched = 8U;
    uint32_t rate_bytes = 0U;
    bool compiled = false;
    bool verified_kat_and_parity = false;
    double ref_cyc_per_perm = 0.0;
    double synth_cyc_per_perm = 0.0;
    double speedup = 0.0;
    double ref_cpb = 0.0;
    double synth_cpb = 0.0;
    std::string doit_dit_status = "UNCHECKED";
    bool doit_dit_pass = false;
    int64_t stack_spills_est = -1;
    std::string trap_audit;
    uint64_t dudect_samples_per_class = 0ULL;
    double dudect_final_abs_t = 0.0;
    double dudect_max_abs_t = 0.0;
    bool dudect_pass = false;
    std::string dudect_verdict = "NOT_RUN";
    std::string emitted_header_path;
    std::string compiler_flags;
    std::string error_message;
};

struct FullNistBenchReport {
    FullNistKatResult kat;
    FullNistPrimitiveReport ascon_p12;
    FullNistPrimitiveReport keccak_f1600;
    bool all_passed = false;
};

// Direct in-process reference & batched kernels (used by tests & KAT checks).
void ascon_p12_ref(uint64_t state[5]) noexcept;
void ascon_p12_vec8(uint64_t state[5][8], bool allow_avx512, bool allow_neon_sha3) noexcept;

void keccak_f1600_ref(uint64_t state[25]) noexcept;
void keccak_f1600_vec8(uint64_t state[25][8], bool allow_avx512, bool allow_neon_sha3) noexcept;

std::string sha3_256_empty_digest_hex();

// Run all official NIST SP 800-232 & FIPS 202 KAT checks + 8-lane parity checks.
FullNistKatResult verify_full_nist_kats(const CpuCapabilities& caps);

// Standalone C++20 header emitters (include ARM64 ScopedDitGuard + runtime dispatch).
std::string emit_ascon_p12_header();
std::string emit_keccak_f1600_header();

// Compile and benchmark both full primitives with -O3 -march=native, run DOIT/DIT
// + stack-spill audit and live un-cropped dudect. Writes headers when `write_headers` is true.
FullNistBenchReport run_full_nist_suite(
    const CpuCapabilities& caps,
    int pin_core = -1,
    bool write_headers = true,
    const std::string& header_dir = "results");

// Write standalone results/full_nist_report.json (strict RFC 8259 JSON).
bool write_full_nist_report_json(
    const FullNistBenchReport& report,
    const std::string& path,
    std::string& err_out);

} // namespace rudra

#endif // RUDRA_FULL_NIST_BENCH_HPP
