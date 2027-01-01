#include "rudra/host_profile.hpp"
#include "ir.hpp"
#include "json_writer.hpp"

#include <algorithm>
#include <bit>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>
#include <unordered_set>
#include <vector>

#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__)) && !defined(PORTABLE)
#include <immintrin.h>
#define RUDRA_PROFILE_X86_SIMD 1
#else
#define RUDRA_PROFILE_X86_SIMD 0
#endif

#if (defined(__aarch64__) || defined(__arm64__)) && defined(__ARM_NEON) && !defined(PORTABLE)
#include <arm_neon.h>
#define RUDRA_PROFILE_ARM_NEON 1
#else
#define RUDRA_PROFILE_ARM_NEON 0
#endif

namespace rudra {

namespace {

constexpr uint32_t kProbeInnerIters = 1024U;

double median_value(std::vector<double>& v) {
    if (v.empty()) return 0.0;
    std::sort(v.begin(), v.end());
    const std::size_t mid = v.size() / 2U;
    if ((v.size() & 1U) == 1U) return v[mid];
    return 0.5 * (v[mid - 1U] + v[mid]);
}

uint32_t clamp_weight(double raw) noexcept {
    if (!std::isfinite(raw) || raw < static_cast<double>(kHostProfileMinWeight)) {
        return kHostProfileMinWeight;
    }
    if (raw > static_cast<double>(kHostProfileMaxWeight)) {
        return kHostProfileMaxWeight;
    }
    return static_cast<uint32_t>(std::llround(raw));
}

template <typename Fn>
double run_odd_trials_median(uint32_t trials, bool use_hw_timer, Fn&& fn) {
    uint32_t eff_trials = std::max<uint32_t>(5U, trials);
    if ((eff_trials & 1U) == 0U) ++eff_trials;
    // Unmeasured warmup rounds to stabilize caches/frequency.
    for (uint32_t w = 0U; w < 3U; ++w) {
        fn();
    }
    std::vector<double> samples;
    samples.reserve(eff_trials);
    for (uint32_t t = 0U; t < eff_trials; ++t) {
        const uint64_t t0 = read_tsc_serialized(use_hw_timer);
        fn();
        const uint64_t t1 = read_tsc_serialized(use_hw_timer);
        const uint64_t dt = (t1 >= t0) ? (t1 - t0) : 0ULL;
        samples.push_back(static_cast<double>(dt));
    }
    return median_value(samples);
}

inline uint64_t clobber_u64(uint64_t v) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    asm volatile("" : "+r"(v) : : "memory");
    return v;
#else
    volatile uint64_t sink = v;
    return sink;
#endif
}

// Baseline scalar ALU dependent chain (4 ops per iteration).
double probe_scalar_alu(uint32_t trials, bool use_hw_timer) {
    const double total = run_odd_trials_median(trials, use_hw_timer, []() noexcept {
        uint64_t a = 0x9E3779B97F4A7C15ULL;
        uint64_t b = 0xBF58476D1CE4E5B9ULL;
        uint64_t c = 0x94D049BB133111EBULL;
        for (uint32_t i = 0U; i < kProbeInnerIters; ++i) {
            a = clobber_u64(a ^ ((~b) & c));
            b = clobber_u64(b ^ ((~c) & a));
            c = clobber_u64(c ^ ((~a) & b));
            a = clobber_u64(a + 1ULL);
        }
        do_not_optimize_u64(a ^ b ^ c);
    });
    return std::max(1.0, total / static_cast<double>(kProbeInnerIters));
}

#if RUDRA_PROFILE_X86_SIMD
static double run_odd_trials_median_fn(uint32_t trials, bool use_hw_timer, void (*fn)(void*) noexcept, void* ctx) {
    uint32_t eff_trials = std::max<uint32_t>(5U, trials);
    if ((eff_trials & 1U) == 0U) ++eff_trials;
    for (uint32_t w = 0U; w < 3U; ++w) {
        fn(ctx);
    }
    std::vector<double> samples;
    samples.reserve(eff_trials);
    for (uint32_t t = 0U; t < eff_trials; ++t) {
        const uint64_t t0 = read_tsc_serialized(use_hw_timer);
        fn(ctx);
        const uint64_t t1 = read_tsc_serialized(use_hw_timer);
        const uint64_t dt = (t1 >= t0) ? (t1 - t0) : 0ULL;
        samples.push_back(static_cast<double>(dt));
    }
    return median_value(samples);
}

__attribute__((target("avx512f"), noinline))
static void probe_simd_bitwise_avx512_body(void*) noexcept {
    __m512i a = _mm512_set1_epi64(0x123456789ABCDEF0LL);
    __m512i b = _mm512_set1_epi64(static_cast<long long>(0xFEDCBA9876543210ULL));
    __m512i c = _mm512_set1_epi64(0x55AA55AA55AA55AALL);
    for (uint32_t i = 0U; i < kProbeInnerIters; ++i) {
        a = _mm512_ternarylogic_epi64(a, b, c, 0xD2);
        b = _mm512_ternarylogic_epi64(b, c, a, 0xD2);
        c = _mm512_ternarylogic_epi64(c, a, b, 0x96);
        asm volatile("" : "+v"(a), "+v"(b), "+v"(c) : : "memory");
    }
    alignas(64) uint64_t sink[8]{};
    _mm512_store_si512(reinterpret_cast<void*>(sink), _mm512_xor_si512(a, b));
    do_not_optimize_u64(sink[0]);
}

__attribute__((target("avx512f"), noinline))
double probe_simd_bitwise_avx512(uint32_t trials, bool use_hw_timer) {
    const double total = run_odd_trials_median_fn(trials, use_hw_timer, probe_simd_bitwise_avx512_body, nullptr);
    return std::max(1.0, total / static_cast<double>(kProbeInnerIters));
}

__attribute__((target("avx2"), noinline))
static void probe_simd_bitwise_avx2_body(void*) noexcept {
    __m256i a = _mm256_set1_epi64x(0x123456789ABCDEF0LL);
    __m256i b = _mm256_set1_epi64x(static_cast<long long>(0xFEDCBA9876543210ULL));
    __m256i c = _mm256_set1_epi64x(0x55AA55AA55AA55AALL);
    for (uint32_t i = 0U; i < kProbeInnerIters; ++i) {
        a = _mm256_xor_si256(a, _mm256_andnot_si256(b, c));
        b = _mm256_xor_si256(b, _mm256_andnot_si256(c, a));
        c = _mm256_xor_si256(c, _mm256_xor_si256(a, b));
        asm volatile("" : "+x"(a), "+x"(b), "+x"(c) : : "memory");
    }
    alignas(32) uint64_t sink[4]{};
    _mm256_store_si256(reinterpret_cast<__m256i*>(sink), _mm256_xor_si256(a, b));
    do_not_optimize_u64(sink[0]);
}

__attribute__((target("avx2"), noinline))
double probe_simd_bitwise_avx2(uint32_t trials, bool use_hw_timer) {
    const double total = run_odd_trials_median_fn(trials, use_hw_timer, probe_simd_bitwise_avx2_body, nullptr);
    return std::max(1.0, total / static_cast<double>(kProbeInnerIters));
}

__attribute__((target("sse2"), noinline))
static void probe_gpr_xmm_cross_sse2_body(void*) noexcept {
    uint64_t x = 0x5A5A5A5A5A5A5A5AULL;
    const __m128i mask = _mm_set1_epi64x(static_cast<long long>(0xA5A5A5A5A5A5A5A5ULL));
    for (uint32_t i = 0U; i < kProbeInnerIters; ++i) {
        __m128i v = _mm_cvtsi64_si128(static_cast<long long>(x));
        v = _mm_xor_si128(v, mask);
        x = static_cast<uint64_t>(_mm_cvtsi128_si64(v));
        x = clobber_u64(x + 1ULL);
    }
    do_not_optimize_u64(x);
}

__attribute__((target("sse2"), noinline))
double probe_gpr_xmm_cross_sse2(uint32_t trials, bool use_hw_timer) {
    const double total = run_odd_trials_median_fn(trials, use_hw_timer, probe_gpr_xmm_cross_sse2_body, nullptr);
    return std::max(1.0, total / static_cast<double>(kProbeInnerIters));
}

__attribute__((target("gfni,sse2"), noinline))
static void probe_gfni_sse2_body(void* ctx) noexcept {
    const uint64_t mat_hw = *static_cast<const uint64_t*>(ctx);
    __m128i x = _mm_set1_epi64x(0x0102030405060708LL);
    const __m128i m = _mm_set1_epi64x(static_cast<long long>(mat_hw));
    for (uint32_t i = 0U; i < kProbeInnerIters; ++i) {
        x = _mm_gf2p8affine_epi64_epi8(x, m, 0x00);
        asm volatile("" : "+x"(x) : : "memory");
    }
    do_not_optimize_u64(static_cast<uint64_t>(_mm_cvtsi128_si64(x)));
}

__attribute__((target("gfni,sse2"), noinline))
double probe_gfni_sse2(uint32_t trials, bool use_hw_timer) {
    uint64_t mat_hw = pack_gfni_matrix_hw(build_gf28_mul_matrix(0x53U));
    const double total = run_odd_trials_median_fn(trials, use_hw_timer, probe_gfni_sse2_body, &mat_hw);
    return std::max(1.0, total / static_cast<double>(kProbeInnerIters));
}

__attribute__((target("avx512f,avx512vpopcntdq"), noinline))
static void probe_popcnt_avx512_body(void*) noexcept {
    __m512i x = _mm512_set1_epi64(static_cast<long long>(0xDEADBEEFCAFEBABEULL));
    const __m512i k = _mm512_set1_epi64(0x13579BDF2468ACE0LL);
    for (uint32_t i = 0U; i < kProbeInnerIters; ++i) {
        x = _mm512_popcnt_epi64(_mm512_xor_si512(x, k));
        asm volatile("" : "+v"(x) : : "memory");
    }
    alignas(64) uint64_t sink[8]{};
    _mm512_store_si512(reinterpret_cast<void*>(sink), x);
    do_not_optimize_u64(sink[0]);
}

__attribute__((target("avx512f,avx512vpopcntdq"), noinline))
double probe_popcnt_avx512(uint32_t trials, bool use_hw_timer) {
    const double total = run_odd_trials_median_fn(trials, use_hw_timer, probe_popcnt_avx512_body, nullptr);
    return std::max(1.0, total / static_cast<double>(kProbeInnerIters));
}

struct VpcompressProbeCtx {
    alignas(64) uint16_t buf[32]{};
    static constexpr uint32_t kStoreIters = 512U;
};

__attribute__((target("avx512f,avx512bw,avx512vbmi2"), noinline))
static void probe_vpcompressw_base_body(void* ctx) noexcept {
    auto* c = static_cast<VpcompressProbeCtx*>(ctx);
    const __m512i src = _mm512_set1_epi16(0x1234);
    for (uint32_t i = 0U; i < VpcompressProbeCtx::kStoreIters; ++i) {
        _mm512_store_si512(reinterpret_cast<void*>(c->buf), src);
        asm volatile("" : : "m"(c->buf) : "memory");
    }
}

__attribute__((target("avx512f,avx512bw,avx512vbmi2"), noinline))
static void probe_vpcompressw_comp_body(void* ctx) noexcept {
    auto* c = static_cast<VpcompressProbeCtx*>(ctx);
    const __m512i src = _mm512_set1_epi16(0x1234);
    const __mmask32 mask = 0x55555555U;
    for (uint32_t i = 0U; i < VpcompressProbeCtx::kStoreIters; ++i) {
        _mm512_mask_compressstoreu_epi16(reinterpret_cast<void*>(c->buf), mask, src);
        asm volatile("" : : "m"(c->buf) : "memory");
    }
}

__attribute__((target("avx512f,avx512bw,avx512vbmi2"), noinline))
double probe_vpcompressw_stall_ratio(uint32_t trials, bool use_hw_timer) {
    VpcompressProbeCtx ctx;
    const double base_ticks = run_odd_trials_median_fn(trials, use_hw_timer, probe_vpcompressw_base_body, &ctx);
    const double comp_ticks = run_odd_trials_median_fn(trials, use_hw_timer, probe_vpcompressw_comp_body, &ctx);
    do_not_optimize_u64(static_cast<uint64_t>(ctx.buf[0]));
    if (base_ticks <= 0.0) return 0.0;
    return comp_ticks / base_ticks;
}
#endif // RUDRA_PROFILE_X86_SIMD

#if RUDRA_PROFILE_ARM_NEON
__attribute__((noinline))
double probe_simd_bitwise_neon(uint32_t trials, bool use_hw_timer) {
    const double total = run_odd_trials_median(trials, use_hw_timer, []() noexcept {
        uint64x2_t a = vdupq_n_u64(0x123456789ABCDEF0ULL);
        uint64x2_t b = vdupq_n_u64(0xFEDCBA9876543210ULL);
        uint64x2_t c = vdupq_n_u64(0x55AA55AA55AA55AAULL);
        for (uint32_t i = 0U; i < kProbeInnerIters; ++i) {
#if defined(__ARM_FEATURE_SHA3)
            a = vbcaxq_u64(a, c, b);
            b = vbcaxq_u64(b, a, c);
            c = veor3q_u64(c, a, b);
#else
            a = veorq_u64(a, vbicq_u64(c, b));
            b = veorq_u64(b, vbicq_u64(a, c));
            c = veorq_u64(c, veorq_u64(a, b));
#endif
            asm volatile("" : "+w"(a), "+w"(b), "+w"(c) : : "memory");
        }
        do_not_optimize_u64(vgetq_lane_u64(veorq_u64(a, b), 0));
    });
    return std::max(1.0, total / static_cast<double>(kProbeInnerIters));
}

__attribute__((noinline))
double probe_gpr_neon_cross(uint32_t trials, bool use_hw_timer) {
    const double total = run_odd_trials_median(trials, use_hw_timer, []() noexcept {
        uint64_t x = 0x5A5A5A5A5A5A5A5AULL;
        const uint64x2_t mask = vdupq_n_u64(0xA5A5A5A5A5A5A5A5ULL);
        for (uint32_t i = 0U; i < kProbeInnerIters; ++i) {
            uint64x2_t v = vdupq_n_u64(x);
            v = veorq_u64(v, mask);
            x = vgetq_lane_u64(v, 0);
            x = clobber_u64(x + 1ULL);
        }
        do_not_optimize_u64(x);
    });
    return std::max(1.0, total / static_cast<double>(kProbeInnerIters));
}

__attribute__((noinline))
double probe_popcnt_neon(uint32_t trials, bool use_hw_timer) {
    const double total = run_odd_trials_median(trials, use_hw_timer, []() noexcept {
        uint64x2_t x = vdupq_n_u64(0xDEADBEEFCAFEBABEULL);
        const uint64x2_t k = vdupq_n_u64(0x13579BDF2468ACE0ULL);
        for (uint32_t i = 0U; i < kProbeInnerIters; ++i) {
            const uint8x16_t cnt = vcntq_u8(vreinterpretq_u8_u64(veorq_u64(x, k)));
            x = vpaddlq_u32(vpaddlq_u16(vpaddlq_u8(cnt)));
            asm volatile("" : "+w"(x) : : "memory");
        }
        do_not_optimize_u64(vgetq_lane_u64(x, 0));
    });
    return std::max(1.0, total / static_cast<double>(kProbeInnerIters));
}
#endif // RUDRA_PROFILE_ARM_NEON

double probe_gf28_scalar(uint32_t trials, bool use_hw_timer) {
    const double total = run_odd_trials_median(trials, use_hw_timer, []() noexcept {
        uint64_t x = 0x0102030405060708ULL;
        const uint64_t m = 0x5353535353535353ULL;
        for (uint32_t i = 0U; i < kProbeInnerIters / 4U; ++i) {
            x = clobber_u64(gf28_mul_lanes(x, m));
        }
        do_not_optimize_u64(x);
    });
    return std::max(1.0, total / static_cast<double>(kProbeInnerIters / 4U));
}

double probe_popcnt_scalar(uint32_t trials, bool use_hw_timer) {
    const double total = run_odd_trials_median(trials, use_hw_timer, []() noexcept {
        uint64_t x = 0xDEADBEEFCAFEBABEULL;
        const uint64_t k = 0x13579BDF2468ACE0ULL;
        for (uint32_t i = 0U; i < kProbeInnerIters; ++i) {
            x = clobber_u64(static_cast<uint64_t>(std::popcount(x ^ k)));
        }
        do_not_optimize_u64(x);
    });
    return std::max(1.0, total / static_cast<double>(kProbeInnerIters));
}

// Strict zero-dependency RFC 8259 JSON parser for HostProfile validation.
class StrictJsonParser {
public:
    explicit StrictJsonParser(const std::string& src) : s_(src) {}

    void skip_ws() noexcept {
        while (pos_ < s_.size()) {
            const char ch = s_[pos_];
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool consume(char expected) noexcept {
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == expected) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool parse_string(std::string& out) {
        skip_ws();
        if (pos_ >= s_.size() || s_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            const char ch = s_[pos_++];
            if (ch == '"') return true;
            if (static_cast<unsigned char>(ch) < 0x20U) return false;
            if (ch == '\\') {
                if (pos_ >= s_.size()) return false;
                const char esc = s_[pos_++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        if (pos_ + 4U > s_.size()) return false;
                        uint32_t cp = 0U;
                        for (int i = 0; i < 4; ++i) {
                            const char h = s_[pos_++];
                            cp <<= 4U;
                            if (h >= '0' && h <= '9') cp |= static_cast<uint32_t>(h - '0');
                            else if (h >= 'a' && h <= 'f') cp |= static_cast<uint32_t>(h - 'a' + 10);
                            else if (h >= 'A' && h <= 'F') cp |= static_cast<uint32_t>(h - 'A' + 10);
                            else return false;
                        }
                        if (cp < 0x80U) out.push_back(static_cast<char>(cp));
                        else out.push_back('?');
                        break;
                    }
                    default: return false;
                }
            } else {
                out.push_back(ch);
            }
        }
        return false;
    }

    bool parse_bool(bool& out) noexcept {
        skip_ws();
        if (s_.compare(pos_, 4U, "true") == 0) {
            pos_ += 4U;
            out = true;
            return true;
        }
        if (s_.compare(pos_, 5U, "false") == 0) {
            pos_ += 5U;
            out = false;
            return true;
        }
        return false;
    }

    bool parse_strict_uint32(uint32_t& out) noexcept {
        skip_ws();
        if (pos_ >= s_.size()) return false;
        // Strictly reject negative numbers, leading '+', floats, and leading zeros (except single 0).
        if (s_[pos_] < '0' || s_[pos_] > '9') return false;
        const std::size_t start = pos_;
        uint64_t val = 0ULL;
        while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
            val = val * 10ULL + static_cast<uint64_t>(s_[pos_] - '0');
            if (val > static_cast<uint64_t>(std::numeric_limits<uint32_t>::max())) return false;
            ++pos_;
        }
        if (pos_ - start > 1U && s_[start] == '0') return false;
        if (pos_ < s_.size() && (s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E')) return false;
        out = static_cast<uint32_t>(val);
        return true;
    }

    bool parse_double(double& out) {
        skip_ws();
        if (pos_ >= s_.size()) return false;
        const std::size_t start = pos_;
        if (s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') return false;
        while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        if (pos_ < s_.size() && s_[pos_] == '.') {
            ++pos_;
            if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') return false;
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') return false;
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        }
        try {
            const std::string num_str = s_.substr(start, pos_ - start);
            std::size_t idx = 0U;
            const double v = std::stod(num_str, &idx);
            if (idx != num_str.size() || !std::isfinite(v)) return false;
            out = v;
            return true;
        } catch (...) {
            return false;
        }
    }

    bool at_end() noexcept {
        skip_ws();
        return pos_ == s_.size();
    }

    bool peek_is(char ch) noexcept {
        skip_ws();
        return pos_ < s_.size() && s_[pos_] == ch;
    }

private:
    const std::string& s_;
    std::size_t pos_ = 0U;
};

} // namespace

HostProfile canonical_host_profile(const CpuCapabilities& caps) {
    HostProfile p;
    p.schema_version = 1U;
    p.arch = caps.arch.empty() ? "generic" : caps.arch;
    p.os = caps.os.empty() ? "other" : caps.os;
    p.cpu_vendor = caps.vendor.empty() ? "Unknown" : caps.vendor;
    p.cpu_brand = caps.brand.empty() ? "Unknown CPU" : caps.brand;
    p.calibrated = false;
    p.profile_source = "canonical_fixed";
    p.has_avx2 = caps.has_avx2;
    p.has_avx512f = caps.has_avx512f;
    p.has_avx512vl = caps.has_avx512vl;
    p.has_avx512bw = caps.has_avx512bw;
    p.has_gfni = caps.has_gfni;
    p.has_vpclmulqdq = caps.has_vpclmulqdq;
    p.has_vpopcntdq = caps.has_vpopcntdq;
    p.has_neon = caps.has_neon;
    p.has_sha3 = caps.has_sha3;
    p.has_pmull = caps.has_pmull;
    p.has_dit = caps.has_dit;
    p.scalar_alu_cost = 2U;
    p.simd_bitwise_cost = 1U;
    p.gpr_simd_cross_penalty = 6U;
    p.gfni_or_gf28_cost = caps.has_gfni ? 3U : 18U;
    p.popcnt_simd_cost = (caps.has_vpopcntdq || caps.has_neon) ? 2U : 6U;
    p.trap_vpcompressw_detected = false;
    return p;
}

HostProfile calibrate_host_profile(const CpuCapabilities& caps, uint32_t trials) {
    HostProfile p = canonical_host_profile(caps);
    p.calibrated = true;
    p.profile_source = "live_microprobe";

    const bool use_hw_timer = caps.has_rdtscp;
    const double scalar_raw = probe_scalar_alu(trials, use_hw_timer);
    p.raw_scalar_alu_ticks = scalar_raw;
    p.scalar_alu_cost = 2U;

    // Normalize per-op probe ticks relative to scalar ALU op cost (=2 units).
    const double unit = std::max(0.25, scalar_raw / 4.0); // 4 dependent scalar ALU ops/iter

    double simd_raw = scalar_raw * 0.75;
    double cross_raw = scalar_raw * 1.5;
    double gf_raw = 0.0;
    double pop_raw = 0.0;

#if RUDRA_PROFILE_X86_SIMD
    if (caps.has_avx512f) {
        simd_raw = probe_simd_bitwise_avx512(trials, use_hw_timer) / 3.0;
    } else if (caps.has_avx2) {
        simd_raw = probe_simd_bitwise_avx2(trials, use_hw_timer) / 3.0;
    } else {
        simd_raw = scalar_raw / 4.0;
    }
    cross_raw = probe_gpr_xmm_cross_sse2(trials, use_hw_timer);
    if (caps.has_gfni) {
        gf_raw = probe_gfni_sse2(trials, use_hw_timer);
    } else {
        gf_raw = probe_gf28_scalar(trials, use_hw_timer);
    }
    if (caps.has_avx512f && caps.has_vpopcntdq) {
        pop_raw = probe_popcnt_avx512(trials, use_hw_timer);
    } else {
        pop_raw = probe_popcnt_scalar(trials, use_hw_timer);
    }
    if (caps.has_avx512f && caps.has_avx512bw) {
        p.raw_vpcompressw_ratio = probe_vpcompressw_stall_ratio(trials, use_hw_timer);
        p.trap_vpcompressw_detected = (p.raw_vpcompressw_ratio > 4.0);
    }
#elif RUDRA_PROFILE_ARM_NEON
    if (caps.has_neon) {
        simd_raw = probe_simd_bitwise_neon(trials, use_hw_timer) / 3.0;
        cross_raw = probe_gpr_neon_cross(trials, use_hw_timer);
        pop_raw = probe_popcnt_neon(trials, use_hw_timer);
    } else {
        simd_raw = scalar_raw / 4.0;
        cross_raw = scalar_raw;
        pop_raw = probe_popcnt_scalar(trials, use_hw_timer);
    }
    gf_raw = probe_gf28_scalar(trials, use_hw_timer);
#else
    simd_raw = scalar_raw / 4.0;
    cross_raw = scalar_raw;
    gf_raw = probe_gf28_scalar(trials, use_hw_timer);
    pop_raw = probe_popcnt_scalar(trials, use_hw_timer);
#endif

    p.raw_simd_bitwise_ticks = simd_raw;
    p.raw_gpr_simd_cross_ticks = cross_raw;
    p.raw_gfni_or_gf28_ticks = gf_raw;
    p.raw_popcnt_simd_ticks = pop_raw;

    p.simd_bitwise_cost = clamp_weight(std::min(64.0, 2.0 * (simd_raw / unit)));
    const double cross_delta = std::max(unit * 0.5, cross_raw - unit);
    p.gpr_simd_cross_penalty = clamp_weight(std::min(64.0, 2.0 * (cross_delta / unit)));
    p.gfni_or_gf28_cost = clamp_weight(std::min(128.0, 2.0 * (gf_raw / unit)));
    p.popcnt_simd_cost = clamp_weight(std::min(64.0, 2.0 * (pop_raw / unit)));
    return p;
}

bool validate_host_profile(const HostProfile& profile, std::string& err_out) {
    if (profile.schema_version != 1U) {
        err_out = "Unsupported schema_version (expected 1).";
        return false;
    }
    if (profile.arch != "x86_64" && profile.arch != "arm64" && profile.arch != "generic") {
        err_out = "Invalid arch (expected x86_64, arm64, or generic).";
        return false;
    }
    if (profile.os != "linux" && profile.os != "macos" && profile.os != "other") {
        err_out = "Invalid os (expected linux, macos, or other).";
        return false;
    }
    if (profile.cpu_vendor.empty() || profile.cpu_brand.empty()) {
        err_out = "cpu_vendor and cpu_brand must be non-empty strings.";
        return false;
    }
    auto chk_w = [&](uint32_t w, const char* name) -> bool {
        if (w < kHostProfileMinWeight || w > kHostProfileMaxWeight) {
            err_out = std::string("Weight '") + name + "' out of valid range [1, 1024].";
            return false;
        }
        return true;
    };
    if (!chk_w(profile.scalar_alu_cost, "scalar_alu_cost") ||
        !chk_w(profile.simd_bitwise_cost, "simd_bitwise_cost") ||
        !chk_w(profile.gpr_simd_cross_penalty, "gpr_simd_cross_penalty") ||
        !chk_w(profile.gfni_or_gf28_cost, "gfni_or_gf28_cost") ||
        !chk_w(profile.popcnt_simd_cost, "popcnt_simd_cost")) {
        return false;
    }
    if (!std::isfinite(profile.raw_scalar_alu_ticks) || profile.raw_scalar_alu_ticks < 0.0 ||
        !std::isfinite(profile.raw_simd_bitwise_ticks) || profile.raw_simd_bitwise_ticks < 0.0 ||
        !std::isfinite(profile.raw_gpr_simd_cross_ticks) || profile.raw_gpr_simd_cross_ticks < 0.0 ||
        !std::isfinite(profile.raw_gfni_or_gf28_ticks) || profile.raw_gfni_or_gf28_ticks < 0.0 ||
        !std::isfinite(profile.raw_popcnt_simd_ticks) || profile.raw_popcnt_simd_ticks < 0.0 ||
        !std::isfinite(profile.raw_vpcompressw_ratio) || profile.raw_vpcompressw_ratio < 0.0) {
        err_out = "Raw probe metrics must be finite and non-negative.";
        return false;
    }
    err_out.clear();
    return true;
}

bool write_host_profile_json(const HostProfile& profile, const std::string& path, std::string& err_out) {
    if (!validate_host_profile(profile, err_out)) {
        return false;
    }
    const std::filesystem::path fp(path);
    if (fp.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(fp.parent_path(), ec);
    }
    JsonWriter jw(true);
    jw.begin_object();
    jw.kv_uint("schema_version", profile.schema_version);
    jw.kv_string("arch", profile.arch);
    jw.kv_string("os", profile.os);
    jw.kv_string("cpu_vendor", profile.cpu_vendor);
    jw.kv_string("cpu_brand", profile.cpu_brand);
    jw.kv_bool("calibrated", profile.calibrated);
    jw.kv_string("profile_source", profile.profile_source);

    jw.key("isa");
    jw.begin_object();
    jw.kv_bool("avx2", profile.has_avx2);
    jw.kv_bool("avx512f", profile.has_avx512f);
    jw.kv_bool("avx512vl", profile.has_avx512vl);
    jw.kv_bool("avx512bw", profile.has_avx512bw);
    jw.kv_bool("gfni", profile.has_gfni);
    jw.kv_bool("vpclmulqdq", profile.has_vpclmulqdq);
    jw.kv_bool("vpopcntdq", profile.has_vpopcntdq);
    jw.kv_bool("neon", profile.has_neon);
    jw.kv_bool("sha3", profile.has_sha3);
    jw.kv_bool("pmull", profile.has_pmull);
    jw.kv_bool("dit", profile.has_dit);
    jw.end_object();

    jw.key("raw_ticks");
    jw.begin_object();
    jw.kv_double("scalar_alu", profile.raw_scalar_alu_ticks, 4);
    jw.kv_double("simd_bitwise", profile.raw_simd_bitwise_ticks, 4);
    jw.kv_double("gpr_simd_cross", profile.raw_gpr_simd_cross_ticks, 4);
    jw.kv_double("gfni_or_gf28", profile.raw_gfni_or_gf28_ticks, 4);
    jw.kv_double("popcnt_simd", profile.raw_popcnt_simd_ticks, 4);
    jw.kv_double("vpcompressw_ratio", profile.raw_vpcompressw_ratio, 4);
    jw.end_object();

    jw.key("weights");
    jw.begin_object();
    jw.kv_uint("scalar_alu_cost", profile.scalar_alu_cost);
    jw.kv_uint("simd_bitwise_cost", profile.simd_bitwise_cost);
    jw.kv_uint("gpr_simd_cross_penalty", profile.gpr_simd_cross_penalty);
    jw.kv_uint("gfni_or_gf28_cost", profile.gfni_or_gf28_cost);
    jw.kv_uint("popcnt_simd_cost", profile.popcnt_simd_cost);
    jw.kv_bool("trap_vpcompressw_detected", profile.trap_vpcompressw_detected);
    jw.end_object();

    jw.end_object();
    if (!jw.write_to_file(path)) {
        err_out = "Failed to write host profile JSON to: " + path;
        return false;
    }
    err_out.clear();
    return true;
}

bool load_host_profile_json(const std::string& path, HostProfile& out, std::string& err_out) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) {
        err_out = "Cannot open host profile file: " + path;
        return false;
    }
    const std::streamsize sz = ifs.tellg();
    if (sz <= 0 || sz > 1024 * 1024) {
        err_out = "Host profile file is empty or unexpectedly large.";
        return false;
    }
    ifs.seekg(0, std::ios::beg);
    std::string content(static_cast<std::size_t>(sz), '\0');
    ifs.read(content.data(), sz);
    if (!ifs.good() || ifs.gcount() != sz) {
        err_out = "Short read while loading host profile file.";
        return false;
    }

    StrictJsonParser jp(content);
    HostProfile p;
    std::unordered_set<std::string> seen_top;
    std::unordered_set<std::string> seen_weights;

    if (!jp.consume('{')) {
        err_out = "Malformed JSON: expected '{'.";
        return false;
    }
    bool first_top = true;
    while (!jp.peek_is('}')) {
        if (!first_top && !jp.consume(',')) {
            err_out = "Malformed JSON: expected ',' between top-level fields.";
            return false;
        }
        first_top = false;
        std::string key;
        if (!jp.parse_string(key) || !jp.consume(':')) {
            err_out = "Malformed JSON: expected string key and ':'.";
            return false;
        }
        if (!seen_top.insert(key).second) {
            err_out = "Malformed JSON: duplicate key '" + key + "'.";
            return false;
        }
        if (key == "schema_version") {
            if (!jp.parse_strict_uint32(p.schema_version)) { err_out = "Invalid schema_version."; return false; }
        } else if (key == "arch") {
            if (!jp.parse_string(p.arch)) { err_out = "Invalid arch."; return false; }
        } else if (key == "os") {
            if (!jp.parse_string(p.os)) { err_out = "Invalid os."; return false; }
        } else if (key == "cpu_vendor") {
            if (!jp.parse_string(p.cpu_vendor)) { err_out = "Invalid cpu_vendor."; return false; }
        } else if (key == "cpu_brand") {
            if (!jp.parse_string(p.cpu_brand)) { err_out = "Invalid cpu_brand."; return false; }
        } else if (key == "calibrated") {
            if (!jp.parse_bool(p.calibrated)) { err_out = "Invalid calibrated bool."; return false; }
        } else if (key == "profile_source") {
            if (!jp.parse_string(p.profile_source)) { err_out = "Invalid profile_source."; return false; }
        } else if (key == "isa") {
            if (!jp.consume('{')) { err_out = "Invalid isa object."; return false; }
            std::unordered_set<std::string> seen_isa;
            bool first_isa = true;
            while (!jp.peek_is('}')) {
                if (!first_isa && !jp.consume(',')) { err_out = "Malformed isa object."; return false; }
                first_isa = false;
                std::string ik;
                bool iv = false;
                if (!jp.parse_string(ik) || !jp.consume(':') || !jp.parse_bool(iv)) {
                    err_out = "Invalid entry in isa object.";
                    return false;
                }
                if (!seen_isa.insert(ik).second) { err_out = "Duplicate key in isa object."; return false; }
                if (ik == "avx2") p.has_avx2 = iv;
                else if (ik == "avx512f") p.has_avx512f = iv;
                else if (ik == "avx512vl") p.has_avx512vl = iv;
                else if (ik == "avx512bw") p.has_avx512bw = iv;
                else if (ik == "gfni") p.has_gfni = iv;
                else if (ik == "vpclmulqdq") p.has_vpclmulqdq = iv;
                else if (ik == "vpopcntdq") p.has_vpopcntdq = iv;
                else if (ik == "neon") p.has_neon = iv;
                else if (ik == "sha3") p.has_sha3 = iv;
                else if (ik == "pmull") p.has_pmull = iv;
                else if (ik == "dit") p.has_dit = iv;
                else { err_out = "Unknown isa key: " + ik; return false; }
            }
            if (!jp.consume('}')) { err_out = "Unterminated isa object."; return false; }
        } else if (key == "raw_ticks") {
            if (!jp.consume('{')) { err_out = "Invalid raw_ticks object."; return false; }
            std::unordered_set<std::string> seen_raw;
            bool first_raw = true;
            while (!jp.peek_is('}')) {
                if (!first_raw && !jp.consume(',')) { err_out = "Malformed raw_ticks object."; return false; }
                first_raw = false;
                std::string rk;
                double rv = 0.0;
                if (!jp.parse_string(rk) || !jp.consume(':') || !jp.parse_double(rv)) {
                    err_out = "Invalid entry in raw_ticks object.";
                    return false;
                }
                if (!seen_raw.insert(rk).second) { err_out = "Duplicate key in raw_ticks object."; return false; }
                if (rk == "scalar_alu") p.raw_scalar_alu_ticks = rv;
                else if (rk == "simd_bitwise") p.raw_simd_bitwise_ticks = rv;
                else if (rk == "gpr_simd_cross") p.raw_gpr_simd_cross_ticks = rv;
                else if (rk == "gfni_or_gf28") p.raw_gfni_or_gf28_ticks = rv;
                else if (rk == "popcnt_simd") p.raw_popcnt_simd_ticks = rv;
                else if (rk == "vpcompressw_ratio") p.raw_vpcompressw_ratio = rv;
                else { err_out = "Unknown raw_ticks key: " + rk; return false; }
            }
            if (!jp.consume('}')) { err_out = "Unterminated raw_ticks object."; return false; }
        } else if (key == "weights") {
            if (!jp.consume('{')) { err_out = "Invalid weights object."; return false; }
            bool first_w = true;
            while (!jp.peek_is('}')) {
                if (!first_w && !jp.consume(',')) { err_out = "Malformed weights object."; return false; }
                first_w = false;
                std::string wk;
                if (!jp.parse_string(wk) || !jp.consume(':')) {
                    err_out = "Invalid key in weights object.";
                    return false;
                }
                if (!seen_weights.insert(wk).second) {
                    err_out = "Duplicate key in weights object: " + wk;
                    return false;
                }
                if (wk == "trap_vpcompressw_detected") {
                    if (!jp.parse_bool(p.trap_vpcompressw_detected)) {
                        err_out = "Invalid trap_vpcompressw_detected bool.";
                        return false;
                    }
                } else {
                    uint32_t wv = 0U;
                    if (!jp.parse_strict_uint32(wv)) {
                        err_out = "Weight '" + wk + "' must be a positive integer.";
                        return false;
                    }
                    if (wk == "scalar_alu_cost") p.scalar_alu_cost = wv;
                    else if (wk == "simd_bitwise_cost") p.simd_bitwise_cost = wv;
                    else if (wk == "gpr_simd_cross_penalty") p.gpr_simd_cross_penalty = wv;
                    else if (wk == "gfni_or_gf28_cost") p.gfni_or_gf28_cost = wv;
                    else if (wk == "popcnt_simd_cost") p.popcnt_simd_cost = wv;
                    else { err_out = "Unknown weight key: " + wk; return false; }
                }
            }
            if (!jp.consume('}')) { err_out = "Unterminated weights object."; return false; }
        } else {
            err_out = "Unknown top-level field: " + key;
            return false;
        }
    }
    if (!jp.consume('}') || !jp.at_end()) {
        err_out = "Malformed JSON: trailing tokens or unterminated root object.";
        return false;
    }

    // Require mandatory schema fields so truncated/minimal profiles are rejected.
    static const char* kReqTop[] = {
        "schema_version", "arch", "os", "cpu_vendor", "cpu_brand", "calibrated", "weights"
    };
    for (const char* rk : kReqTop) {
        if (!seen_top.count(rk)) {
            err_out = std::string("Missing required top-level field: ") + rk;
            return false;
        }
    }
    static const char* kReqWeights[] = {
        "scalar_alu_cost", "simd_bitwise_cost", "gpr_simd_cross_penalty",
        "gfni_or_gf28_cost", "popcnt_simd_cost", "trap_vpcompressw_detected"
    };
    for (const char* rk : kReqWeights) {
        if (!seen_weights.count(rk)) {
            err_out = std::string("Missing required weight field: ") + rk;
            return false;
        }
    }

    p.profile_source = "loaded_file";
    if (!validate_host_profile(p, err_out)) {
        return false;
    }
    out = std::move(p);
    return true;
}

std::string format_host_profile_summary(const HostProfile& p) {
    std::ostringstream oss;
    oss << "=== Rudra-Superopt v2.0.0 Host Calibration Profile ===\n";
    oss << "  Source                  : " << p.profile_source << (p.calibrated ? " (live-probed)" : " (canonical)") << "\n";
    oss << "  Arch / OS               : " << p.arch << " / " << p.os << "\n";
    oss << "  CPU Vendor / Model      : " << p.cpu_vendor << " / " << p.cpu_brand << "\n";
    oss << "  scalar_alu_cost         : " << p.scalar_alu_cost << "\n";
    oss << "  simd_bitwise_cost       : " << p.simd_bitwise_cost << "\n";
    oss << "  gpr_simd_cross_penalty  : " << p.gpr_simd_cross_penalty << "\n";
    oss << "  gfni_or_gf28_cost       : " << p.gfni_or_gf28_cost << "\n";
    oss << "  popcnt_simd_cost        : " << p.popcnt_simd_cost << "\n";
    oss << std::fixed << std::setprecision(2);
    oss << "  trap_vpcompressw_detect : " << (p.trap_vpcompressw_detected ? "YES" : "NO");
    if (p.raw_vpcompressw_ratio > 0.0) {
        oss << " (ratio=" << p.raw_vpcompressw_ratio << "x)";
    }
    oss << "\n";
    return oss.str();
}

} // namespace rudra
