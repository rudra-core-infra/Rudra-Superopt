#ifndef RUDRA_NATIVE_BENCH_HPP
#define RUDRA_NATIVE_BENCH_HPP

#include "cpu_features.hpp"
#include "equiv_prover.hpp"
#include "ir.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace rudra {

// v0.4 (Certified DRAT/LRAT + MaxSAT + SCEP-Vector Titan) Real Native Code Generation
// & Head-to-Head Microbenchmark Harness (9 benchmarks incl. ascon_sbox_vec8).
struct NativeBenchReport {
    std::string kernel;
    std::string domain;
    std::string description;
    bool compiled = false;
    bool executed = false;
    bool equivalence_verified = false;
    std::string proof_method;
    std::string proof_scope = "full_kernel";
    bool drat_proof_verified = false;
    bool lrat_proof_verified = false;
    uint64_t drat_steps = 0;
    uint64_t lrat_steps = 0;
    std::string cert_status = "DIFFERENTIAL";
    std::string drat_path;
    std::string lrat_path;
    std::string cnf_sha256;
    std::string header_sha256;
    bool used_rdtscp = false;
    bool objdump_available = false;
    bool objdump_zen4_trap_clean = true;
    std::string disasm_tool = "none";
    std::string doit_dit_subset_clean = "UNAVAILABLE"; // "PASS" | "FAIL" | "UNAVAILABLE"
    std::vector<std::string> flagged_insns;
    std::string compiler_cmd;
    std::string active_isa_path;
    std::string key_simd_opcode;
    std::string synthesized_imm8; // populated for vpternlogq kernels (auto-discovered!)
    double native_ref_median_cycles = 0.0;
    double native_ref_min_cycles = 0.0;
    double native_synth_median_cycles = 0.0;
    double native_synth_min_cycles = 0.0;
    double native_speedup_ratio = 1.0;
    std::string zero_ego_native_winner = "ref"; // "synth" or "ref"
    int64_t ref_insn_count = -1;
    int64_t synth_insn_count = -1;
    int64_t stack_spills_est = -1;
    std::string ref_baseline_desc;
    DudectResult dudect;
    std::string emitted_header_path;
    std::string error_note;
};

struct DisasmAuditResult {
    bool available = false;
    std::string tool_name = "none"; // "objdump" | "llvm-objdump" | "otool" | "none"
    int64_t ref_insns = -1;
    int64_t synth_insns = -1;
    int64_t stack_spills_est = -1;
    std::string key_simd_opcode;
    bool zen4_trap_clean = true;
    std::string doit_dit_subset_clean = "UNAVAILABLE"; // "PASS" | "FAIL" | "UNAVAILABLE"
    std::vector<std::string> flagged_insns;
};

// Parse disassembly output (objdump / llvm-objdump / otool -tV) and verify
// TCHES-2025 DOIT (x86-64) / DIT (ARM64) safe instruction-subset compliance.
// Scope: emitted kernel instruction subset only (does not claim MSR control from userland).
DisasmAuditResult audit_disassembly_text(
    const std::string& disasm_text,
    const std::string& tool_name,
    bool is_arm64 = false);

// Compile and run real native head-to-head benchmark for any of the 9 built-in kernels/benchmarks.
NativeBenchReport run_native_benchmark(
    std::string_view kernel_id,
    const std::string& synth_header_path,
    const CpuCapabilities& caps,
    int pin_core = -1);

// Emit self-contained runtime-dispatched C++20 header (results/best_<kernel>.hpp) for the
// 6 vectorized / GFNI / VPTERNLOGQ / VPOPCNTDQ benchmarks and run native head-to-head bench.
std::string emit_vector_kernel_header(
    std::string_view kernel_id,
    uint8_t chi_imm8_auto,
    uint8_t xor3_imm8_auto);

NativeBenchReport run_vector_benchmark_with_header(
    std::string_view kernel_id,
    const CpuCapabilities& caps,
    uint8_t chi_imm8_auto,
    uint8_t xor3_imm8_auto,
    int pin_core = -1);

// Build IR DAG for the NIST LWC Ascon 5-bit S-box (textbook vs VPTERNLOGQ-lowered equivalent)
// and verify via certified DRAT+LRAT CDCL miter.
ProofResult prove_ascon_sbox_certified(
    uint8_t chi_imm8_auto,
    const std::string& proof_dir = "");

std::vector<std::string> list_vector_benchmarks();

} // namespace rudra

#endif // RUDRA_NATIVE_BENCH_HPP
