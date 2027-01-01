#ifndef RUDRA_HOST_PROFILE_HPP
#define RUDRA_HOST_PROFILE_HPP

#include "cpu_features.hpp"

#include <cstdint>
#include <string>

namespace rudra {

// Rudra-Superopt v1.3.0 — Self-Calibrating Cross-ISA Host Profile.
// Captures runtime arch/OS/ISA features plus quantized positive integer cycle-cost
// weights measured via warmed odd-trial micro-probes with anti-DCE barriers.
struct HostProfile {
    uint32_t schema_version = 1U;
    std::string arch = "generic";
    std::string os = "other";
    std::string cpu_vendor = "Unknown";
    std::string cpu_brand = "Unknown CPU";
    bool calibrated = false;
    std::string profile_source = "canonical_fixed"; // "live_microprobe" | "canonical_fixed" | "loaded_file"

    // Runtime ISA flags (strictly OSXSAVE/XGETBV-gated on x86-64; getauxval/sysctl on ARM64).
    bool has_avx2 = false;
    bool has_avx512f = false;
    bool has_avx512vl = false;
    bool has_avx512bw = false;
    bool has_gfni = false;
    bool has_vpclmulqdq = false;
    bool has_vpopcntdq = false;
    bool has_neon = false;
    bool has_sha3 = false;
    bool has_pmull = false;
    bool has_dit = false;

    // Raw median cycle/tick measurements from live probes (0.0 when canonical/unprobed).
    double raw_scalar_alu_ticks = 0.0;
    double raw_simd_bitwise_ticks = 0.0;
    double raw_gpr_simd_cross_ticks = 0.0;
    double raw_gfni_or_gf28_ticks = 0.0;
    double raw_popcnt_simd_ticks = 0.0;
    double raw_vpcompressw_ratio = 0.0;

    // Quantized positive integer cost weights (strictly bounded in [1, 1024]).
    uint32_t scalar_alu_cost = 2U;
    uint32_t simd_bitwise_cost = 1U;
    uint32_t gpr_simd_cross_penalty = 6U;
    uint32_t gfni_or_gf28_cost = 3U;
    uint32_t popcnt_simd_cost = 2U;
    bool trap_vpcompressw_detected = false;
};

constexpr uint32_t kHostProfileMinWeight = 1U;
constexpr uint32_t kHostProfileMaxWeight = 1024U;

// Deterministic canonical profile used by --audit when no explicit --profile is provided.
HostProfile canonical_host_profile(const CpuCapabilities& caps);

// Run real warmed odd-trial micro-probes on the current host and return quantized weights.
HostProfile calibrate_host_profile(const CpuCapabilities& caps, uint32_t trials = 11U);

// Strictly validate schema version, non-empty strings, and positive weight bounds.
bool validate_host_profile(const HostProfile& profile, std::string& err_out);

// Serialize profile as strict RFC 8259 JSON.
bool write_host_profile_json(const HostProfile& profile, const std::string& path, std::string& err_out);

// Load and strictly validate a saved profile JSON file (rejects malformed/corrupted/OOB inputs).
bool load_host_profile_json(const std::string& path, HostProfile& out, std::string& err_out);

// Human-readable multi-line calibration summary for CLI output.
std::string format_host_profile_summary(const HostProfile& profile);

} // namespace rudra

#endif // RUDRA_HOST_PROFILE_HPP
