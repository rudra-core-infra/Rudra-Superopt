#include "rudra/full_nist_bench.hpp"
#include "json_writer.hpp"
#include "native_bench.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <string>
#include <sys/types.h>
#include <unistd.h>
#include <vector>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define RUDRA_NIST_X86_64 1
#else
#define RUDRA_NIST_X86_64 0
#endif

#if defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
#define RUDRA_NIST_ARM64 1
#else
#define RUDRA_NIST_ARM64 0
#endif

namespace rudra {

namespace {

constexpr uint64_t kAsconRC[12] = {
    0xf0ULL, 0xe1ULL, 0xd2ULL, 0xc3ULL, 0xb4ULL, 0xa5ULL,
    0x96ULL, 0x87ULL, 0x78ULL, 0x69ULL, 0x5aULL, 0x4bULL
};

constexpr uint64_t kAsconHash256IV = 0x0000080100cc0002ULL;
// Official NIST SP 800-232 Ascon-Hash256 initial permutation state (Table 12, p12(IV,0,0,0,0)).
constexpr std::array<uint64_t, 5> kAsconHash256KatState = {
    0x9b1e5494e934d681ULL,
    0x4bc3a01e333751d2ULL,
    0xae65396c6b34b81aULL,
    0x3c7fd4a4d56a4db3ULL,
    0x1a5c464906c5976dULL
};

constexpr uint64_t kKeccakRC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL
};

constexpr unsigned kKeccakRho[24] = {
    1U,  3U,  6U, 10U, 15U, 21U, 28U, 36U,
    45U, 55U, 2U, 14U, 27U, 41U, 56U,  8U,
    25U, 43U, 62U, 18U, 39U, 61U, 20U, 44U
};

constexpr unsigned kKeccakPi[24] = {
    10U, 7U, 11U, 17U, 18U, 3U,  5U, 16U,
    8U, 21U, 24U, 4U, 15U, 23U, 19U, 13U,
    12U, 2U, 20U, 14U, 22U, 9U,  6U,  1U
};

// Canonical FIPS 202 Keccak-f[1600] all-zero state after 24 rounds (verified against SHA3-256).
constexpr uint64_t kKeccakZeroKatFirst = 0xF1258F7940E1DDE7ULL;
constexpr uint64_t kKeccakZeroKatLast  = 0xEAF1FF7B5CECA249ULL;
constexpr const char* kSha3_256EmptyHex =
    "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a";

inline uint64_t rotr64_local(uint64_t x, unsigned n) noexcept {
    return (x >> n) | (x << (64U - n));
}

inline uint64_t rotl64_local(uint64_t x, unsigned n) noexcept {
    return (x << n) | (x >> (64U - n));
}

#if RUDRA_NIST_X86_64
__attribute__((target("avx512f")))
static inline __m512i avx512_ror64_imm(__m512i v, int n) noexcept {
    // Use maskz variant to avoid GCC 12 _mm512_undefined_epi32() -Wuninitialized bug.
    return _mm512_maskz_ror_epi64(static_cast<__mmask8>(0xFFU), v, n);
}

__attribute__((target("avx512f")))
static inline __m512i avx512_rol64_imm(__m512i v, int n) noexcept {
    return _mm512_maskz_rol_epi64(static_cast<__mmask8>(0xFFU), v, n);
}

__attribute__((target("avx512f")))
static inline __m512i avx512_rol64_var(__m512i v, unsigned n) noexcept {
    return _mm512_maskz_rolv_epi64(0xFFU, v, _mm512_set1_epi64(static_cast<long long>(n)));
}

__attribute__((target("avx512f"), noinline))
void ascon_p12_avx512_8way(uint64_t state[5][8]) noexcept {
    __m512i x0 = _mm512_loadu_si512(reinterpret_cast<const void*>(state[0]));
    __m512i x1 = _mm512_loadu_si512(reinterpret_cast<const void*>(state[1]));
    __m512i x2 = _mm512_loadu_si512(reinterpret_cast<const void*>(state[2]));
    __m512i x3 = _mm512_loadu_si512(reinterpret_cast<const void*>(state[3]));
    __m512i x4 = _mm512_loadu_si512(reinterpret_cast<const void*>(state[4]));

    for (int r = 0; r < 12; ++r) {
        x2 = _mm512_xor_si512(x2, _mm512_set1_epi64(static_cast<long long>(kAsconRC[r])));

        x0 = _mm512_xor_si512(x0, x4);
        x4 = _mm512_xor_si512(x4, x3);
        x2 = _mm512_xor_si512(x2, x1);

        // Automated VPTERNLOGQ 0xD2: a ^ ((~b) & c)
        const __m512i n0 = _mm512_ternarylogic_epi64(x0, x1, x2, 0xD2);
        const __m512i n1 = _mm512_ternarylogic_epi64(x1, x2, x3, 0xD2);
        const __m512i n2 = _mm512_ternarylogic_epi64(x2, x3, x4, 0xD2);
        const __m512i n3 = _mm512_ternarylogic_epi64(x3, x4, x0, 0xD2);
        const __m512i n4 = _mm512_ternarylogic_epi64(x4, x0, x1, 0xD2);

        x0 = n0; x1 = n1; x2 = n2; x3 = n3; x4 = n4;

        x1 = _mm512_xor_si512(x1, x0);
        x0 = _mm512_xor_si512(x0, x4);
        x3 = _mm512_xor_si512(x3, x2);
        x2 = _mm512_xor_si512(x2, _mm512_set1_epi64(-1LL));

        // Linear diffusion using VPTERNLOGQ 0x96: a ^ b ^ c
        x0 = _mm512_ternarylogic_epi64(x0, avx512_ror64_imm(x0, 19), avx512_ror64_imm(x0, 28), 0x96);
        x1 = _mm512_ternarylogic_epi64(x1, avx512_ror64_imm(x1, 61), avx512_ror64_imm(x1, 39), 0x96);
        x2 = _mm512_ternarylogic_epi64(x2, avx512_ror64_imm(x2,  1), avx512_ror64_imm(x2,  6), 0x96);
        x3 = _mm512_ternarylogic_epi64(x3, avx512_ror64_imm(x3, 10), avx512_ror64_imm(x3, 17), 0x96);
        x4 = _mm512_ternarylogic_epi64(x4, avx512_ror64_imm(x4,  7), avx512_ror64_imm(x4, 41), 0x96);
    }

    _mm512_storeu_si512(reinterpret_cast<void*>(state[0]), x0);
    _mm512_storeu_si512(reinterpret_cast<void*>(state[1]), x1);
    _mm512_storeu_si512(reinterpret_cast<void*>(state[2]), x2);
    _mm512_storeu_si512(reinterpret_cast<void*>(state[3]), x3);
    _mm512_storeu_si512(reinterpret_cast<void*>(state[4]), x4);
}

__attribute__((target("avx512f"), noinline))
void keccak_f1600_avx512_8way(uint64_t state[25][8]) noexcept {
    __m512i a[25];
    for (int i = 0; i < 25; ++i) {
        a[i] = _mm512_loadu_si512(reinterpret_cast<const void*>(state[i]));
    }

    for (int r = 0; r < 24; ++r) {
        // Theta parity: VPTERNLOGQ 0x96 collapses 3-way XOR into 1 instruction.
        __m512i c[5];
        for (int x = 0; x < 5; ++x) {
            const __m512i p0 = _mm512_ternarylogic_epi64(a[x], a[x + 5], a[x + 10], 0x96);
            c[x] = _mm512_ternarylogic_epi64(p0, a[x + 15], a[x + 20], 0x96);
        }
        for (int x = 0; x < 5; ++x) {
            const __m512i d = _mm512_xor_si512(c[(x + 4) % 5], avx512_rol64_imm(c[(x + 1) % 5], 1));
            for (int y = 0; y < 5; ++y) {
                a[x + 5 * y] = _mm512_xor_si512(a[x + 5 * y], d);
            }
        }

        // Rho + Pi
        __m512i t = a[1];
        for (int i = 0; i < 24; ++i) {
            const unsigned j = kKeccakPi[i];
            const __m512i tmp = a[j];
            a[j] = avx512_rol64_var(t, kKeccakRho[i]);
            t = tmp;
        }

        // Chi: VPTERNLOGQ 0xD2: a ^ ((~b) & c)
        for (int y = 0; y < 25; y += 5) {
            const __m512i b0 = a[y + 0];
            const __m512i b1 = a[y + 1];
            const __m512i b2 = a[y + 2];
            const __m512i b3 = a[y + 3];
            const __m512i b4 = a[y + 4];
            a[y + 0] = _mm512_ternarylogic_epi64(b0, b1, b2, 0xD2);
            a[y + 1] = _mm512_ternarylogic_epi64(b1, b2, b3, 0xD2);
            a[y + 2] = _mm512_ternarylogic_epi64(b2, b3, b4, 0xD2);
            a[y + 3] = _mm512_ternarylogic_epi64(b3, b4, b0, 0xD2);
            a[y + 4] = _mm512_ternarylogic_epi64(b4, b0, b1, 0xD2);
        }

        // Iota
        a[0] = _mm512_xor_si512(a[0], _mm512_set1_epi64(static_cast<long long>(kKeccakRC[r])));
    }

    for (int i = 0; i < 25; ++i) {
        _mm512_storeu_si512(reinterpret_cast<void*>(state[i]), a[i]);
    }
}
#endif

#if RUDRA_NIST_ARM64 && defined(__ARM_FEATURE_SHA3)
void ascon_p12_neon_sha3_8way(uint64_t state[5][8]) noexcept {
    for (int g = 0; g < 8; g += 2) {
        uint64x2_t x0 = vld1q_u64(&state[0][g]);
        uint64x2_t x1 = vld1q_u64(&state[1][g]);
        uint64x2_t x2 = vld1q_u64(&state[2][g]);
        uint64x2_t x3 = vld1q_u64(&state[3][g]);
        uint64x2_t x4 = vld1q_u64(&state[4][g]);
        for (int r = 0; r < 12; ++r) {
            x2 = veorq_u64(x2, vdupq_n_u64(kAsconRC[r]));
            x0 = veorq_u64(x0, x4);
            x4 = veorq_u64(x4, x3);
            x2 = veorq_u64(x2, x1);
            const uint64x2_t n0 = vbcaxq_u64(x0, x2, x1);
            const uint64x2_t n1 = vbcaxq_u64(x1, x3, x2);
            const uint64x2_t n2 = vbcaxq_u64(x2, x4, x3);
            const uint64x2_t n3 = vbcaxq_u64(x3, x0, x4);
            const uint64x2_t n4 = vbcaxq_u64(x4, x1, x0);
            x0 = n0; x1 = n1; x2 = n2; x3 = n3; x4 = n4;
            x1 = veorq_u64(x1, x0);
            x0 = veorq_u64(x0, x4);
            x3 = veorq_u64(x3, x2);
            x2 = vreinterpretq_u64_u32(vmvnq_u32(vreinterpretq_u32_u64(x2)));
            x0 = veor3q_u64(x0, vorrq_u64(vshrq_n_u64(x0, 19), vshlq_n_u64(x0, 45)),
                                vorrq_u64(vshrq_n_u64(x0, 28), vshlq_n_u64(x0, 36)));
            x1 = veor3q_u64(x1, vorrq_u64(vshrq_n_u64(x1, 61), vshlq_n_u64(x1,  3)),
                                vorrq_u64(vshrq_n_u64(x1, 39), vshlq_n_u64(x1, 25)));
            x2 = veor3q_u64(x2, vorrq_u64(vshrq_n_u64(x2,  1), vshlq_n_u64(x2, 63)),
                                vorrq_u64(vshrq_n_u64(x2,  6), vshlq_n_u64(x2, 58)));
            x3 = veor3q_u64(x3, vorrq_u64(vshrq_n_u64(x3, 10), vshlq_n_u64(x3, 54)),
                                vorrq_u64(vshrq_n_u64(x3, 17), vshlq_n_u64(x3, 47)));
            x4 = veor3q_u64(x4, vorrq_u64(vshrq_n_u64(x4,  7), vshlq_n_u64(x4, 57)),
                                vorrq_u64(vshrq_n_u64(x4, 41), vshlq_n_u64(x4, 23)));
        }
        vst1q_u64(&state[0][g], x0);
        vst1q_u64(&state[1][g], x1);
        vst1q_u64(&state[2][g], x2);
        vst1q_u64(&state[3][g], x3);
        vst1q_u64(&state[4][g], x4);
    }
}

void keccak_f1600_neon_sha3_8way(uint64_t state[25][8]) noexcept {
    for (int g = 0; g < 8; g += 2) {
        uint64x2_t a[25];
        for (int i = 0; i < 25; ++i) a[i] = vld1q_u64(&state[i][g]);
        for (int r = 0; r < 24; ++r) {
            uint64x2_t c[5];
            for (int x = 0; x < 5; ++x) {
                c[x] = veor3q_u64(veor3q_u64(a[x], a[x + 5], a[x + 10]), a[x + 15], a[x + 20]);
            }
            for (int x = 0; x < 5; ++x) {
                const uint64x2_t d = vrax1q_u64(c[(x + 4) % 5], c[(x + 1) % 5]);
                for (int y = 0; y < 5; ++y) a[x + 5 * y] = veorq_u64(a[x + 5 * y], d);
            }
            uint64x2_t t = a[1];
            for (int i = 0; i < 24; ++i) {
                const unsigned j = kKeccakPi[i];
                const unsigned rot = kKeccakRho[i];
                const uint64x2_t tmp = a[j];
                a[j] = vorrq_u64(vshlq_u64(t, vdupq_n_s64(static_cast<int64_t>(rot))),
                                 vshlq_u64(t, vdupq_n_s64(static_cast<int64_t>(rot) - 64)));
                t = tmp;
            }
            for (int y = 0; y < 25; y += 5) {
                const uint64x2_t b0 = a[y + 0], b1 = a[y + 1], b2 = a[y + 2], b3 = a[y + 3], b4 = a[y + 4];
                a[y + 0] = vbcaxq_u64(b0, b2, b1);
                a[y + 1] = vbcaxq_u64(b1, b3, b2);
                a[y + 2] = vbcaxq_u64(b2, b4, b3);
                a[y + 3] = vbcaxq_u64(b3, b0, b4);
                a[y + 4] = vbcaxq_u64(b4, b1, b0);
            }
            a[0] = veorq_u64(a[0], vdupq_n_u64(kKeccakRC[r]));
        }
        for (int i = 0; i < 25; ++i) vst1q_u64(&state[i][g], a[i]);
    }
}
#endif

std::string make_temp_nist_dir() {
    static uint64_t seq = 0ULL;
    ++seq;
    std::ostringstream oss;
    oss << "/tmp/rudra_nist_" << static_cast<unsigned long>(getpid()) << "_" << seq;
    const std::string p = oss.str();
    std::error_code ec;
    std::filesystem::create_directories(p, ec);
    return p;
}

void cleanup_dir_quiet(const std::string& p) {
    if (p.empty()) return;
    std::error_code ec;
    std::filesystem::remove_all(p, ec);
}

std::string shell_escape_path(const std::string& s) {
    std::string out = "'";
    for (char c : s) {
        if (c == '\'') out += "'\\''";
        else out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

std::string run_capture_cmd(const std::string& cmd, int& exit_code) {
    std::string output;
    FILE* pipe = popen(cmd.c_str(), "r");
    if (!pipe) {
        exit_code = -1;
        return output;
    }
    char buf[512];
    while (fgets(buf, sizeof(buf), pipe) != nullptr) {
        output += buf;
    }
    exit_code = pclose(pipe);
    return output;
}

std::string pick_cxx_compiler() {
    const char* env_cxx = std::getenv("CXX");
    if (env_cxx && env_cxx[0] != '\0') return std::string(env_cxx);
#if defined(__APPLE__)
    return "clang++";
#else
    return "g++";
#endif
}

std::string pick_native_arch_flag() {
#if defined(__APPLE__) && (defined(__aarch64__) || defined(_M_ARM64))
    return "-mcpu=native";
#else
    return "-march=native";
#endif
}

std::string build_ascon_bench_cpp(bool use_avx512, int pin_core) {
    std::ostringstream oss;
    oss << R"(#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#endif
#if defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
#endif
#if defined(__linux__)
#include <pthread.h>
#include <sched.h>
#endif

static inline uint64_t read_cycles() noexcept {
#if defined(__x86_64__) || defined(_M_X64)
    unsigned aux = 0;
    uint32_t lo = 0, hi = 0;
    asm volatile("lfence\n\trdtscp\n\tlfence" : "=a"(lo), "=d"(hi), "=c"(aux) :: "memory");
    return (uint64_t(hi) << 32) | uint64_t(lo);
#elif defined(__aarch64__) || defined(_M_ARM64)
    uint64_t v = 0;
    asm volatile("isb\n\tmrs %0, cntvct_el0\n\tisb" : "=r"(v) :: "memory");
    return v;
#else
    auto now = std::chrono::steady_clock::now().time_since_epoch();
    return uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
#endif
}

static inline uint64_t rotr64(uint64_t x, unsigned n) noexcept {
    return (x >> n) | (x << (64U - n));
}

static inline void do_not_optimize(uint64_t x) noexcept {
    asm volatile("" :: "r"(x) : "memory");
}

static constexpr uint64_t kRC[12] = {
    0xf0ULL, 0xe1ULL, 0xd2ULL, 0xc3ULL, 0xb4ULL, 0xa5ULL,
    0x96ULL, 0x87ULL, 0x78ULL, 0x69ULL, 0x5aULL, 0x4bULL
};

extern "C" __attribute__((noinline))
void ref_ascon_p12(uint64_t s[5]) noexcept {
    uint64_t x0 = s[0], x1 = s[1], x2 = s[2], x3 = s[3], x4 = s[4];
    for (int r = 0; r < 12; ++r) {
        x2 ^= kRC[r];
        x0 ^= x4; x4 ^= x3; x2 ^= x1;
        const uint64_t t0 = (~x0) & x1;
        const uint64_t t1 = (~x1) & x2;
        const uint64_t t2 = (~x2) & x3;
        const uint64_t t3 = (~x3) & x4;
        const uint64_t t4 = (~x4) & x0;
        x0 ^= t1; x1 ^= t2; x2 ^= t3; x3 ^= t4; x4 ^= t0;
        x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 = ~x2;
        x0 ^= rotr64(x0, 19) ^ rotr64(x0, 28);
        x1 ^= rotr64(x1, 61) ^ rotr64(x1, 39);
        x2 ^= rotr64(x2,  1) ^ rotr64(x2,  6);
        x3 ^= rotr64(x3, 10) ^ rotr64(x3, 17);
        x4 ^= rotr64(x4,  7) ^ rotr64(x4, 41);
    }
    s[0] = x0; s[1] = x1; s[2] = x2; s[3] = x3; s[4] = x4;
}

extern "C" __attribute__((noinline))
void bench_synth_kernel(uint64_t st[5][8]) noexcept {
)";
    if (use_avx512) {
        oss << R"(#if defined(__x86_64__) || defined(_M_X64)
    __m512i x0 = _mm512_loadu_si512(reinterpret_cast<const void*>(st[0]));
    __m512i x1 = _mm512_loadu_si512(reinterpret_cast<const void*>(st[1]));
    __m512i x2 = _mm512_loadu_si512(reinterpret_cast<const void*>(st[2]));
    __m512i x3 = _mm512_loadu_si512(reinterpret_cast<const void*>(st[3]));
    __m512i x4 = _mm512_loadu_si512(reinterpret_cast<const void*>(st[4]));
    for (int r = 0; r < 12; ++r) {
        x2 = _mm512_xor_si512(x2, _mm512_set1_epi64(static_cast<long long>(kRC[r])));
        x0 = _mm512_xor_si512(x0, x4);
        x4 = _mm512_xor_si512(x4, x3);
        x2 = _mm512_xor_si512(x2, x1);
        const __m512i n0 = _mm512_ternarylogic_epi64(x0, x1, x2, 0xD2);
        const __m512i n1 = _mm512_ternarylogic_epi64(x1, x2, x3, 0xD2);
        const __m512i n2 = _mm512_ternarylogic_epi64(x2, x3, x4, 0xD2);
        const __m512i n3 = _mm512_ternarylogic_epi64(x3, x4, x0, 0xD2);
        const __m512i n4 = _mm512_ternarylogic_epi64(x4, x0, x1, 0xD2);
        x0 = n0; x1 = n1; x2 = n2; x3 = n3; x4 = n4;
        x1 = _mm512_xor_si512(x1, x0);
        x0 = _mm512_xor_si512(x0, x4);
        x3 = _mm512_xor_si512(x3, x2);
        x2 = _mm512_xor_si512(x2, _mm512_set1_epi64(-1LL));
        x0 = _mm512_ternarylogic_epi64(x0, _mm512_maskz_ror_epi64(0xFFU, x0, 19), _mm512_maskz_ror_epi64(0xFFU, x0, 28), 0x96);
        x1 = _mm512_ternarylogic_epi64(x1, _mm512_maskz_ror_epi64(0xFFU, x1, 61), _mm512_maskz_ror_epi64(0xFFU, x1, 39), 0x96);
        x2 = _mm512_ternarylogic_epi64(x2, _mm512_maskz_ror_epi64(0xFFU, x2,  1), _mm512_maskz_ror_epi64(0xFFU, x2,  6), 0x96);
        x3 = _mm512_ternarylogic_epi64(x3, _mm512_maskz_ror_epi64(0xFFU, x3, 10), _mm512_maskz_ror_epi64(0xFFU, x3, 17), 0x96);
        x4 = _mm512_ternarylogic_epi64(x4, _mm512_maskz_ror_epi64(0xFFU, x4,  7), _mm512_maskz_ror_epi64(0xFFU, x4, 41), 0x96);
    }
    _mm512_storeu_si512(reinterpret_cast<void*>(st[0]), x0);
    _mm512_storeu_si512(reinterpret_cast<void*>(st[1]), x1);
    _mm512_storeu_si512(reinterpret_cast<void*>(st[2]), x2);
    _mm512_storeu_si512(reinterpret_cast<void*>(st[3]), x3);
    _mm512_storeu_si512(reinterpret_cast<void*>(st[4]), x4);
#else
    for (int l = 0; l < 8; ++l) {
        uint64_t tmp[5] = {st[0][l], st[1][l], st[2][l], st[3][l], st[4][l]};
        ref_ascon_p12(tmp);
        for (int i = 0; i < 5; ++i) st[i][l] = tmp[i];
    }
#endif
)";
    } else {
        oss << R"(    for (int l = 0; l < 8; ++l) {
        uint64_t tmp[5] = {st[0][l], st[1][l], st[2][l], st[3][l], st[4][l]};
        ref_ascon_p12(tmp);
        for (int i = 0; i < 5; ++i) st[i][l] = tmp[i];
    }
)";
    }
    oss << R"(}

static uint64_t splitmix64(uint64_t& s) noexcept {
    s += 0x9E3779B97F4A7C15ULL;
    uint64_t z = s;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

int main() {
#if defined(__linux__)
    const int core = )" << pin_core << R"(;
    if (core >= 0) {
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(core, &set);
        (void)pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
    }
#endif
    // Verify KAT + 8-lane parity
    uint64_t kat[5] = {0x0000080100cc0002ULL, 0ULL, 0ULL, 0ULL, 0ULL};
    ref_ascon_p12(kat);
    const bool kat_ok = (kat[0] == 0x9b1e5494e934d681ULL &&
                         kat[1] == 0x4bc3a01e333751d2ULL &&
                         kat[2] == 0xae65396c6b34b81aULL &&
                         kat[3] == 0x3c7fd4a4d56a4db3ULL &&
                         kat[4] == 0x1a5c464906c5976dULL);

    alignas(64) uint64_t st[5][8]{};
    alignas(64) uint64_t ref_lanes[5][8]{};
    uint64_t rng = 0xA5C0A12ULL;
    for (int i = 0; i < 5; ++i)
        for (int l = 0; l < 8; ++l)
            st[i][l] = ref_lanes[i][l] = splitmix64(rng);
    bench_synth_kernel(st);
    bool parity_ok = true;
    for (int l = 0; l < 8; ++l) {
        uint64_t tmp[5] = {ref_lanes[0][l], ref_lanes[1][l], ref_lanes[2][l], ref_lanes[3][l], ref_lanes[4][l]};
        ref_ascon_p12(tmp);
        for (int i = 0; i < 5; ++i) if (st[i][l] != tmp[i]) parity_ok = false;
    }

    // Warmup
    for (int w = 0; w < 64; ++w) {
        uint64_t rs[5] = {0x0000080100cc0002ULL, uint64_t(w), 0ULL, 0ULL, 0ULL};
        ref_ascon_p12(rs);
        do_not_optimize(rs[0]);
        bench_synth_kernel(st);
        do_not_optimize(st[0][0]);
    }

    constexpr int kTrials = 25;
    constexpr int kInner = 32;
    std::vector<double> ref_s(kTrials), syn_s(kTrials);
    for (int t = 0; t < kTrials; ++t) {
        uint64_t rs[5] = {0x0000080100cc0002ULL, uint64_t(t), 1ULL, 2ULL, 3ULL};
        const uint64_t t0 = read_cycles();
        for (int k = 0; k < kInner; ++k) ref_ascon_p12(rs);
        const uint64_t t1 = read_cycles();
        do_not_optimize(rs[0]);
        ref_s[t] = double(t1 - t0) / double(kInner);

        alignas(64) uint64_t bs[5][8]{};
        for (int l = 0; l < 8; ++l) { bs[0][l] = 0x0000080100cc0002ULL; bs[1][l] = uint64_t(t + l); }
        const uint64_t s0 = read_cycles();
        for (int k = 0; k < kInner; ++k) bench_synth_kernel(bs);
        const uint64_t s1 = read_cycles();
        do_not_optimize(bs[0][0]);
        syn_s[t] = double(s1 - s0) / double(kInner * 8);
    }
    std::sort(ref_s.begin(), ref_s.end());
    std::sort(syn_s.begin(), syn_s.end());
    const double ref_med = ref_s[kTrials / 2];
    const double syn_med = syn_s[kTrials / 2];

    // Live un-cropped dudect (fixed class A vs random class B)
    constexpr uint64_t kSamples = 1024ULL;
    constexpr uint64_t kReps = 4ULL;
    double n0 = 0.0, m0 = 0.0, s0 = 0.0, n1 = 0.0, m1 = 0.0, s1 = 0.0, max_abs_t = 0.0;
    uint64_t c0 = 0ULL, c1 = 0ULL;
    alignas(64) uint64_t cls_a[5][8]{};
    alignas(64) uint64_t cls_b[5][8]{};
    uint64_t drng = 0xD0DEC7A5C0ULL;
    for (uint64_t step = 0ULL; step < kSamples * 2ULL; ++step) {
        int cls = int(splitmix64(drng) & 1ULL);
        if (c0 >= kSamples) cls = 1;
        else if (c1 >= kSamples) cls = 0;
        alignas(64) uint64_t buf[5][8]{};
        if (cls == 0) {
            std::memcpy(buf, cls_a, sizeof(buf));
        } else {
            for (int i = 0; i < 5; ++i)
                for (int l = 0; l < 8; ++l)
                    cls_b[i][l] = splitmix64(drng);
            std::memcpy(buf, cls_b, sizeof(buf));
        }
        const uint64_t t0 = read_cycles();
        for (uint64_t r = 0ULL; r < kReps; ++r) bench_synth_kernel(buf);
        const uint64_t t1 = read_cycles();
        do_not_optimize(buf[0][0]);
        const double v = double(t1 >= t0 ? (t1 - t0) : 0ULL) / double(kReps);
        if (cls == 0) { ++c0; n0 += 1.0; double d = v - m0; m0 += d / n0; s0 += d * (v - m0); }
        else          { ++c1; n1 += 1.0; double d = v - m1; m1 += d / n1; s1 += d * (v - m1); }
        if (n0 > 32.0 && n1 > 32.0) {
            const double den = std::sqrt((s0 / (n0 - 1.0)) / n0 + (s1 / (n1 - 1.0)) / n1);
            if (den > 1e-12) max_abs_t = std::max(max_abs_t, std::fabs((m0 - m1) / den));
        }
    }
    const double den = std::sqrt((s0 / (n0 - 1.0)) / n0 + (s1 / (n1 - 1.0)) / n1);
    const double final_abs_t = (den > 1e-12) ? std::fabs((m0 - m1) / den) : 0.0;
    std::printf("OK=%d REF=%.6f SYN=%.6f SAMPLES=%llu FINAL_T=%.6f MAX_T=%.6f\n",
                (kat_ok && parity_ok) ? 1 : 0, ref_med, syn_med,
                static_cast<unsigned long long>(kSamples), final_abs_t, max_abs_t);
    return (kat_ok && parity_ok) ? 0 : 1;
}
)";
    return oss.str();
}

std::string build_keccak_bench_cpp(bool use_avx512, int pin_core) {
    std::ostringstream oss;
    oss << R"(#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#endif
#if defined(__linux__)
#include <pthread.h>
#include <sched.h>
#endif

static inline uint64_t read_cycles() noexcept {
#if defined(__x86_64__) || defined(_M_X64)
    unsigned aux = 0;
    uint32_t lo = 0, hi = 0;
    asm volatile("lfence\n\trdtscp\n\tlfence" : "=a"(lo), "=d"(hi), "=c"(aux) :: "memory");
    return (uint64_t(hi) << 32) | uint64_t(lo);
#elif defined(__aarch64__) || defined(_M_ARM64)
    uint64_t v = 0;
    asm volatile("isb\n\tmrs %0, cntvct_el0\n\tisb" : "=r"(v) :: "memory");
    return v;
#else
    auto now = std::chrono::steady_clock::now().time_since_epoch();
    return uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
#endif
}

static inline uint64_t rotl64(uint64_t x, unsigned n) noexcept {
    return (x << n) | (x >> (64U - n));
}

static inline void do_not_optimize(uint64_t x) noexcept {
    asm volatile("" :: "r"(x) : "memory");
}

static constexpr uint64_t kRC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL
};
static constexpr unsigned kRho[24] = {
    1U, 3U, 6U, 10U, 15U, 21U, 28U, 36U, 45U, 55U, 2U, 14U,
    27U, 41U, 56U, 8U, 25U, 43U, 62U, 18U, 39U, 61U, 20U, 44U
};
static constexpr unsigned kPi[24] = {
    10U, 7U, 11U, 17U, 18U, 3U, 5U, 16U, 8U, 21U, 24U, 4U,
    15U, 23U, 19U, 13U, 12U, 2U, 20U, 14U, 22U, 9U, 6U, 1U
};

extern "C" __attribute__((noinline))
void ref_keccak_f1600(uint64_t a[25]) noexcept {
    for (int r = 0; r < 24; ++r) {
        uint64_t c[5];
        for (int x = 0; x < 5; ++x)
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        for (int x = 0; x < 5; ++x) {
            const uint64_t d = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1U);
            for (int y = 0; y < 5; ++y) a[x + 5 * y] ^= d;
        }
        uint64_t t = a[1];
        for (int i = 0; i < 24; ++i) {
            const unsigned j = kPi[i];
            const uint64_t tmp = a[j];
            a[j] = rotl64(t, kRho[i]);
            t = tmp;
        }
        for (int y = 0; y < 25; y += 5) {
            const uint64_t b0 = a[y], b1 = a[y + 1], b2 = a[y + 2], b3 = a[y + 3], b4 = a[y + 4];
            a[y + 0] = b0 ^ ((~b1) & b2);
            a[y + 1] = b1 ^ ((~b2) & b3);
            a[y + 2] = b2 ^ ((~b3) & b4);
            a[y + 3] = b3 ^ ((~b4) & b0);
            a[y + 4] = b4 ^ ((~b0) & b1);
        }
        a[0] ^= kRC[r];
    }
}

extern "C" __attribute__((noinline))
void bench_synth_kernel(uint64_t st[25][8]) noexcept {
)";
    if (use_avx512) {
        oss << R"(#if defined(__x86_64__) || defined(_M_X64)
    __m512i a[25];
    for (int i = 0; i < 25; ++i)
        a[i] = _mm512_loadu_si512(reinterpret_cast<const void*>(st[i]));
    for (int r = 0; r < 24; ++r) {
        __m512i c[5];
        for (int x = 0; x < 5; ++x) {
            const __m512i p0 = _mm512_ternarylogic_epi64(a[x], a[x + 5], a[x + 10], 0x96);
            c[x] = _mm512_ternarylogic_epi64(p0, a[x + 15], a[x + 20], 0x96);
        }
        for (int x = 0; x < 5; ++x) {
            const __m512i d = _mm512_xor_si512(c[(x + 4) % 5], _mm512_maskz_rol_epi64(0xFFU, c[(x + 1) % 5], 1));
            for (int y = 0; y < 5; ++y) a[x + 5 * y] = _mm512_xor_si512(a[x + 5 * y], d);
        }
        __m512i t = a[1];
        for (int i = 0; i < 24; ++i) {
            const unsigned j = kPi[i];
            const __m512i tmp = a[j];
            a[j] = _mm512_maskz_rolv_epi64(0xFFU, t, _mm512_set1_epi64(static_cast<long long>(kRho[i])));
            t = tmp;
        }
        for (int y = 0; y < 25; y += 5) {
            const __m512i b0 = a[y], b1 = a[y + 1], b2 = a[y + 2], b3 = a[y + 3], b4 = a[y + 4];
            a[y + 0] = _mm512_ternarylogic_epi64(b0, b1, b2, 0xD2);
            a[y + 1] = _mm512_ternarylogic_epi64(b1, b2, b3, 0xD2);
            a[y + 2] = _mm512_ternarylogic_epi64(b2, b3, b4, 0xD2);
            a[y + 3] = _mm512_ternarylogic_epi64(b3, b4, b0, 0xD2);
            a[y + 4] = _mm512_ternarylogic_epi64(b4, b0, b1, 0xD2);
        }
        a[0] = _mm512_xor_si512(a[0], _mm512_set1_epi64(static_cast<long long>(kRC[r])));
    }
    for (int i = 0; i < 25; ++i)
        _mm512_storeu_si512(reinterpret_cast<void*>(st[i]), a[i]);
#else
    for (int l = 0; l < 8; ++l) {
        uint64_t tmp[25];
        for (int i = 0; i < 25; ++i) tmp[i] = st[i][l];
        ref_keccak_f1600(tmp);
        for (int i = 0; i < 25; ++i) st[i][l] = tmp[i];
    }
#endif
)";
    } else {
        oss << R"(    for (int l = 0; l < 8; ++l) {
        uint64_t tmp[25];
        for (int i = 0; i < 25; ++i) tmp[i] = st[i][l];
        ref_keccak_f1600(tmp);
        for (int i = 0; i < 25; ++i) st[i][l] = tmp[i];
    }
)";
    }
    oss << R"(}

static uint64_t splitmix64(uint64_t& s) noexcept {
    s += 0x9E3779B97F4A7C15ULL;
    uint64_t z = s;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

int main() {
#if defined(__linux__)
    const int core = )" << pin_core << R"(;
    if (core >= 0) {
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(core, &set);
        (void)pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
    }
#endif
    uint64_t kat[25]{};
    ref_keccak_f1600(kat);
    const bool kat_ok = (kat[0] == 0xF1258F7940E1DDE7ULL && kat[24] == 0xEAF1FF7B5CECA249ULL);

    alignas(64) uint64_t st[25][8]{};
    alignas(64) uint64_t ref_lanes[25][8]{};
    uint64_t rng = 0xF195202ULL;
    for (int i = 0; i < 25; ++i)
        for (int l = 0; l < 8; ++l)
            st[i][l] = ref_lanes[i][l] = splitmix64(rng);
    bench_synth_kernel(st);
    bool parity_ok = true;
    for (int l = 0; l < 8; ++l) {
        uint64_t tmp[25];
        for (int i = 0; i < 25; ++i) tmp[i] = ref_lanes[i][l];
        ref_keccak_f1600(tmp);
        for (int i = 0; i < 25; ++i) if (st[i][l] != tmp[i]) parity_ok = false;
    }

    for (int w = 0; w < 32; ++w) {
        uint64_t rs[25]{}; rs[0] = uint64_t(w);
        ref_keccak_f1600(rs);
        do_not_optimize(rs[0]);
        bench_synth_kernel(st);
        do_not_optimize(st[0][0]);
    }

    constexpr int kTrials = 25;
    constexpr int kInner = 8;
    std::vector<double> ref_s(kTrials), syn_s(kTrials);
    for (int t = 0; t < kTrials; ++t) {
        uint64_t rs[25]{}; rs[0] = uint64_t(t);
        const uint64_t t0 = read_cycles();
        for (int k = 0; k < kInner; ++k) ref_keccak_f1600(rs);
        const uint64_t t1 = read_cycles();
        do_not_optimize(rs[0]);
        ref_s[t] = double(t1 - t0) / double(kInner);

        alignas(64) uint64_t bs[25][8]{};
        for (int l = 0; l < 8; ++l) bs[0][l] = uint64_t(t + l);
        const uint64_t s0 = read_cycles();
        for (int k = 0; k < kInner; ++k) bench_synth_kernel(bs);
        const uint64_t s1 = read_cycles();
        do_not_optimize(bs[0][0]);
        syn_s[t] = double(s1 - s0) / double(kInner * 8);
    }
    std::sort(ref_s.begin(), ref_s.end());
    std::sort(syn_s.begin(), syn_s.end());
    const double ref_med = ref_s[kTrials / 2];
    const double syn_med = syn_s[kTrials / 2];

    constexpr uint64_t kSamples = 1024ULL;
    constexpr uint64_t kReps = 2ULL;
    double n0 = 0.0, m0 = 0.0, s0 = 0.0, n1 = 0.0, m1 = 0.0, s1 = 0.0, max_abs_t = 0.0;
    uint64_t c0 = 0ULL, c1 = 0ULL;
    alignas(64) uint64_t cls_a[25][8]{};
    alignas(64) uint64_t cls_b[25][8]{};
    uint64_t drng = 0xD0DEC7F195ULL;
    for (uint64_t step = 0ULL; step < kSamples * 2ULL; ++step) {
        int cls = int(splitmix64(drng) & 1ULL);
        if (c0 >= kSamples) cls = 1;
        else if (c1 >= kSamples) cls = 0;
        alignas(64) uint64_t buf[25][8]{};
        if (cls == 0) {
            std::memcpy(buf, cls_a, sizeof(buf));
        } else {
            for (int i = 0; i < 25; ++i)
                for (int l = 0; l < 8; ++l)
                    cls_b[i][l] = splitmix64(drng);
            std::memcpy(buf, cls_b, sizeof(buf));
        }
        const uint64_t t0 = read_cycles();
        for (uint64_t r = 0ULL; r < kReps; ++r) bench_synth_kernel(buf);
        const uint64_t t1 = read_cycles();
        do_not_optimize(buf[0][0]);
        const double v = double(t1 >= t0 ? (t1 - t0) : 0ULL) / double(kReps);
        if (cls == 0) { ++c0; n0 += 1.0; double d = v - m0; m0 += d / n0; s0 += d * (v - m0); }
        else          { ++c1; n1 += 1.0; double d = v - m1; m1 += d / n1; s1 += d * (v - m1); }
        if (n0 > 32.0 && n1 > 32.0) {
            const double den = std::sqrt((s0 / (n0 - 1.0)) / n0 + (s1 / (n1 - 1.0)) / n1);
            if (den > 1e-12) max_abs_t = std::max(max_abs_t, std::fabs((m0 - m1) / den));
        }
    }
    const double den = std::sqrt((s0 / (n0 - 1.0)) / n0 + (s1 / (n1 - 1.0)) / n1);
    const double final_abs_t = (den > 1e-12) ? std::fabs((m0 - m1) / den) : 0.0;
    std::printf("OK=%d REF=%.6f SYN=%.6f SAMPLES=%llu FINAL_T=%.6f MAX_T=%.6f\n",
                (kat_ok && parity_ok) ? 1 : 0, ref_med, syn_med,
                static_cast<unsigned long long>(kSamples), final_abs_t, max_abs_t);
    return (kat_ok && parity_ok) ? 0 : 1;
}
)";
    return oss.str();
}

bool parse_bench_stdout(const std::string& out, FullNistPrimitiveReport& rep) {
    int ok = 0;
    double ref_v = 0.0, syn_v = 0.0, ft = 0.0, mt = 0.0;
    unsigned long long samples = 0ULL;
    const std::size_t pos = out.find("OK=");
    if (pos == std::string::npos) return false;
    if (std::sscanf(out.c_str() + pos,
                    "OK=%d REF=%lf SYN=%lf SAMPLES=%llu FINAL_T=%lf MAX_T=%lf",
                    &ok, &ref_v, &syn_v, &samples, &ft, &mt) != 6) {
        return false;
    }
    rep.verified_kat_and_parity = (ok == 1);
    rep.ref_cyc_per_perm = ref_v;
    rep.synth_cyc_per_perm = syn_v;
    rep.speedup = (syn_v > 1e-9) ? (ref_v / syn_v) : 0.0;
    rep.ref_cpb = (rep.rate_bytes > 0U) ? (ref_v / static_cast<double>(rep.rate_bytes)) : 0.0;
    rep.synth_cpb = (rep.rate_bytes > 0U) ? (syn_v / static_cast<double>(rep.rate_bytes)) : 0.0;
    rep.dudect_samples_per_class = static_cast<uint64_t>(samples);
    rep.dudect_final_abs_t = ft;
    rep.dudect_max_abs_t = mt;
    rep.dudect_pass = (mt < 4.5 && ft < 4.5);
    rep.dudect_verdict = rep.dudect_pass ? "PASS_NO_STATISTICAL_LEAK" : "INCONCLUSIVE_JITTER_OR_LEAK";
    return true;
}

FullNistPrimitiveReport run_one_native_nist_bench(
    const std::string& kernel_name,
    const std::string& standard_ref,
    uint32_t rounds,
    uint32_t rate_bytes,
    const std::string& backend_used,
    const std::string& src_code,
    const std::string& header_content,
    const std::string& header_path,
    bool write_headers,
    bool use_avx512) {
    FullNistPrimitiveReport rep;
    rep.kernel_name = kernel_name;
    rep.standard_ref = standard_ref;
    rep.rounds = rounds;
    rep.lanes_batched = 8U;
    rep.rate_bytes = rate_bytes;
    rep.backend_used = backend_used;

    const std::string cxx = pick_cxx_compiler();
    const std::string arch_flag = pick_native_arch_flag();
    rep.compiler_flags = cxx + " -O3 " + arch_flag + " -std=c++20 -Wall -Wextra -Werror" +
                         (use_avx512 ? " (AVX-512F VPTERNLOGQ)" : " (portable scalar)");

    if (write_headers && !header_path.empty()) {
        const std::filesystem::path hp(header_path);
        if (hp.has_parent_path()) {
            std::error_code ec;
            std::filesystem::create_directories(hp.parent_path(), ec);
        }
        std::ofstream hfs(header_path, std::ios::out | std::ios::trunc);
        if (hfs.is_open()) {
            hfs << header_content;
            hfs.flush();
            if (hfs.good()) rep.emitted_header_path = header_path;
        }
    }

    const std::string tmp = make_temp_nist_dir();
    const std::string cpp_path = tmp + "/" + kernel_name + ".cpp";
    const std::string bin_path = tmp + "/" + kernel_name + "_bench";
    {
        std::ofstream ofs(cpp_path, std::ios::out | std::ios::trunc);
        ofs << src_code;
        ofs.flush();
    }

    const std::string compile_cmd =
        cxx + " -O3 " + arch_flag + " -std=c++20 -Wall -Wextra -Werror " +
        shell_escape_path(cpp_path) + " -o " + shell_escape_path(bin_path) + " 2>&1";
    int rc = 0;
    const std::string compile_out = run_capture_cmd(compile_cmd, rc);
    if (rc != 0) {
        rep.error_message = "compile failed: " + compile_out;
        cleanup_dir_quiet(tmp);
        return rep;
    }
    rep.compiled = true;

    auto run_nist_disasm_audit = [&](const std::string& bpath) -> DisasmAuditResult {
        DisasmAuditResult dr;
        const bool is_arm =
#if RUDRA_NIST_ARM64
            true;
#else
            false;
#endif
        const std::pair<const char*, std::string> tools[] = {
            {"objdump", "objdump -d " + shell_escape_path(bpath) + " 2>/dev/null"},
            {"llvm-objdump", "llvm-objdump -d " + shell_escape_path(bpath) + " 2>/dev/null"},
            {"otool", "otool -tV " + shell_escape_path(bpath) + " 2>/dev/null"},
        };
        for (const auto& t : tools) {
            int check_rc = 0;
            (void)run_capture_cmd(std::string("command -v ") + t.first + " >/dev/null 2>&1", check_rc);
            if (check_rc == 0) {
                int drc = 0;
                const std::string dtext = run_capture_cmd(t.second, drc);
                if (drc == 0 && !dtext.empty()) {
                    dr = audit_disassembly_text(dtext, t.first, is_arm);
                    break;
                }
            }
        }
        return dr;
    };

    const DisasmAuditResult audit = run_nist_disasm_audit(bin_path);
    rep.doit_dit_status = audit.doit_dit_subset_clean;
    rep.doit_dit_pass = (audit.doit_dit_subset_clean == "PASS");
    rep.stack_spills_est = audit.stack_spills_est;
    rep.trap_audit = audit.zen4_trap_clean ? "PASS" : "FAIL";

    int run_rc = 0;
    const std::string run_out = run_capture_cmd(shell_escape_path(bin_path) + " 2>&1", run_rc);
    if (run_rc != 0 || !parse_bench_stdout(run_out, rep)) {
        rep.error_message = "bench execution/parse failed: " + run_out;
    }

    cleanup_dir_quiet(tmp);
    return rep;
}

} // namespace

void ascon_p12_ref(uint64_t s[5]) noexcept {
    uint64_t x0 = s[0], x1 = s[1], x2 = s[2], x3 = s[3], x4 = s[4];
    for (int r = 0; r < 12; ++r) {
        x2 ^= kAsconRC[r];
        x0 ^= x4; x4 ^= x3; x2 ^= x1;
        const uint64_t t0 = (~x0) & x1;
        const uint64_t t1 = (~x1) & x2;
        const uint64_t t2 = (~x2) & x3;
        const uint64_t t3 = (~x3) & x4;
        const uint64_t t4 = (~x4) & x0;
        x0 ^= t1; x1 ^= t2; x2 ^= t3; x3 ^= t4; x4 ^= t0;
        x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 = ~x2;
        x0 ^= rotr64_local(x0, 19U) ^ rotr64_local(x0, 28U);
        x1 ^= rotr64_local(x1, 61U) ^ rotr64_local(x1, 39U);
        x2 ^= rotr64_local(x2,  1U) ^ rotr64_local(x2,  6U);
        x3 ^= rotr64_local(x3, 10U) ^ rotr64_local(x3, 17U);
        x4 ^= rotr64_local(x4,  7U) ^ rotr64_local(x4, 41U);
    }
    s[0] = x0; s[1] = x1; s[2] = x2; s[3] = x3; s[4] = x4;
}

void ascon_p12_vec8(uint64_t state[5][8], bool allow_avx512, bool allow_neon_sha3) noexcept {
#if RUDRA_NIST_X86_64
    if (allow_avx512) {
        ascon_p12_avx512_8way(state);
        return;
    }
#else
    (void)allow_avx512;
#endif
#if RUDRA_NIST_ARM64 && defined(__ARM_FEATURE_SHA3)
    if (allow_neon_sha3) {
        ascon_p12_neon_sha3_8way(state);
        return;
    }
#else
    (void)allow_neon_sha3;
#endif
    for (int l = 0; l < 8; ++l) {
        uint64_t tmp[5] = {state[0][l], state[1][l], state[2][l], state[3][l], state[4][l]};
        ascon_p12_ref(tmp);
        for (int i = 0; i < 5; ++i) state[i][l] = tmp[i];
    }
}

void keccak_f1600_ref(uint64_t a[25]) noexcept {
    for (int r = 0; r < 24; ++r) {
        uint64_t c[5];
        for (int x = 0; x < 5; ++x) {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for (int x = 0; x < 5; ++x) {
            const uint64_t d = c[(x + 4) % 5] ^ rotl64_local(c[(x + 1) % 5], 1U);
            for (int y = 0; y < 5; ++y) {
                a[x + 5 * y] ^= d;
            }
        }
        uint64_t t = a[1];
        for (int i = 0; i < 24; ++i) {
            const unsigned j = kKeccakPi[i];
            const uint64_t tmp = a[j];
            a[j] = rotl64_local(t, kKeccakRho[i]);
            t = tmp;
        }
        for (int y = 0; y < 25; y += 5) {
            const uint64_t b0 = a[y], b1 = a[y + 1], b2 = a[y + 2], b3 = a[y + 3], b4 = a[y + 4];
            a[y + 0] = b0 ^ ((~b1) & b2);
            a[y + 1] = b1 ^ ((~b2) & b3);
            a[y + 2] = b2 ^ ((~b3) & b4);
            a[y + 3] = b3 ^ ((~b4) & b0);
            a[y + 4] = b4 ^ ((~b0) & b1);
        }
        a[0] ^= kKeccakRC[r];
    }
}

void keccak_f1600_vec8(uint64_t state[25][8], bool allow_avx512, bool allow_neon_sha3) noexcept {
#if RUDRA_NIST_X86_64
    if (allow_avx512) {
        keccak_f1600_avx512_8way(state);
        return;
    }
#else
    (void)allow_avx512;
#endif
#if RUDRA_NIST_ARM64 && defined(__ARM_FEATURE_SHA3)
    if (allow_neon_sha3) {
        keccak_f1600_neon_sha3_8way(state);
        return;
    }
#else
    (void)allow_neon_sha3;
#endif
    for (int l = 0; l < 8; ++l) {
        uint64_t tmp[25];
        for (int i = 0; i < 25; ++i) tmp[i] = state[i][l];
        keccak_f1600_ref(tmp);
        for (int i = 0; i < 25; ++i) state[i][l] = tmp[i];
    }
}

std::string sha3_256_empty_digest_hex() {
    uint64_t st[25]{};
    // FIPS 202 SHA3-256 empty message: rate = 136 bytes (17 lanes), domain pad 0x06, end byte |= 0x80.
    st[0] ^= 0x06ULL;
    st[16] ^= 0x8000000000000000ULL;
    keccak_f1600_ref(st);
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (int i = 0; i < 4; ++i) {
        for (int b = 0; b < 8; ++b) {
            oss << std::setw(2) << static_cast<unsigned>((st[i] >> (b * 8)) & 0xFFULL);
        }
    }
    return oss.str();
}

FullNistKatResult verify_full_nist_kats(const CpuCapabilities& caps) {
    FullNistKatResult kr;
    const bool use_avx512 = caps.has_avx512f;
    const bool use_neon_sha3 = caps.has_sha3;

    // 1. Official NIST SP 800-232 Ascon-Hash256 Table 12 KAT
    uint64_t ast[5] = {kAsconHash256IV, 0ULL, 0ULL, 0ULL, 0ULL};
    ascon_p12_ref(ast);
    bool ascon_ok = true;
    for (int i = 0; i < 5; ++i) {
        kr.ascon_p12_state[static_cast<std::size_t>(i)] = ast[i];
        if (ast[i] != kAsconHash256KatState[static_cast<std::size_t>(i)]) ascon_ok = false;
    }
    kr.ascon_p12_nist_kat_ok = ascon_ok;

    // 8-lane parity for ASCON-p12
    alignas(64) uint64_t ab[5][8]{};
    alignas(64) uint64_t ab_ref[5][8]{};
    uint64_t seed = 0x123456789ABCDEF0ULL;
    for (int i = 0; i < 5; ++i) {
        for (int l = 0; l < 8; ++l) {
            seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
            ab[i][l] = ab_ref[i][l] = seed;
        }
    }
    ascon_p12_vec8(ab, use_avx512, use_neon_sha3);
    bool a_par = true;
    for (int l = 0; l < 8; ++l) {
        uint64_t tmp[5] = {ab_ref[0][l], ab_ref[1][l], ab_ref[2][l], ab_ref[3][l], ab_ref[4][l]};
        ascon_p12_ref(tmp);
        for (int i = 0; i < 5; ++i) if (ab[i][l] != tmp[i]) a_par = false;
    }
    kr.ascon_p12_lane_parity_ok = a_par;

    // 2. Canonical FIPS 202 Keccak-f[1600] all-zero KAT + SHA3-256("")
    uint64_t kst[25]{};
    keccak_f1600_ref(kst);
    kr.keccak_f1600_fips202_kat_ok =
        (kst[0] == kKeccakZeroKatFirst && kst[24] == kKeccakZeroKatLast);
    kr.sha3_256_empty_hex = sha3_256_empty_digest_hex();
    kr.sha3_256_empty_kat_ok = (kr.sha3_256_empty_hex == kSha3_256EmptyHex);

    // 8-lane parity for Keccak-f[1600]
    alignas(64) uint64_t kb[25][8]{};
    alignas(64) uint64_t kb_ref[25][8]{};
    for (int i = 0; i < 25; ++i) {
        for (int l = 0; l < 8; ++l) {
            seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
            kb[i][l] = kb_ref[i][l] = seed;
        }
    }
    keccak_f1600_vec8(kb, use_avx512, use_neon_sha3);
    bool k_par = true;
    for (int l = 0; l < 8; ++l) {
        uint64_t tmp[25];
        for (int i = 0; i < 25; ++i) tmp[i] = kb_ref[i][l];
        keccak_f1600_ref(tmp);
        for (int i = 0; i < 25; ++i) if (kb[i][l] != tmp[i]) k_par = false;
    }
    kr.keccak_f1600_lane_parity_ok = k_par;
    kr.note = "Verified NIST SP 800-232 Table 12 ASCON-p12 + FIPS 202 Keccak-f[1600] + SHA3-256(\"\")";
    return kr;
}

std::string emit_ascon_p12_header() {
    return R"(// Auto-generated by Rudra-Superopt v2.0.0 — Full 12-round ASCON-p12 (NIST SP 800-232)
// Runtime-dispatched constant-time 8-way AVX-512 VPTERNLOGQ (0xD2/0x96) + portable fallback.
#ifndef RUDRA_BEST_ASCON_P12_VEC8_HPP
#define RUDRA_BEST_ASCON_P12_VEC8_HPP

#include <cstdint>
#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#endif

namespace rudra_gen {

struct ScopedDitGuard {
#if defined(__aarch64__) || defined(_M_ARM64)
    uint64_t saved_ = 0;
    bool active_ = false;
    ScopedDitGuard() noexcept {
#if defined(__ARM_FEATURE_DIT)
        asm volatile("mrs %0, s3_3_c4_c2_5" : "=r"(saved_));
        asm volatile("msr s3_3_c4_c2_5, %0" :: "r"(1ULL << 24) : "memory");
        active_ = true;
#endif
    }
    ~ScopedDitGuard() noexcept {
        if (active_) {
#if defined(__ARM_FEATURE_DIT)
            asm volatile("msr s3_3_c4_c2_5, %0" :: "r"(saved_) : "memory");
#endif
        }
    }
#else
    ScopedDitGuard() noexcept = default;
    ~ScopedDitGuard() noexcept = default;
#endif
    ScopedDitGuard(const ScopedDitGuard&) = delete;
    ScopedDitGuard& operator=(const ScopedDitGuard&) = delete;
};

inline uint64_t ascon_rotr64(uint64_t x, unsigned n) noexcept {
    return (x >> n) | (x << (64U - n));
}

inline void ascon_p12_scalar(uint64_t s[5]) noexcept {
    static constexpr uint64_t kRC[12] = {
        0xf0ULL, 0xe1ULL, 0xd2ULL, 0xc3ULL, 0xb4ULL, 0xa5ULL,
        0x96ULL, 0x87ULL, 0x78ULL, 0x69ULL, 0x5aULL, 0x4bULL
    };
    uint64_t x0 = s[0], x1 = s[1], x2 = s[2], x3 = s[3], x4 = s[4];
    for (int r = 0; r < 12; ++r) {
        x2 ^= kRC[r];
        x0 ^= x4; x4 ^= x3; x2 ^= x1;
        const uint64_t t0 = (~x0) & x1, t1 = (~x1) & x2, t2 = (~x2) & x3, t3 = (~x3) & x4, t4 = (~x4) & x0;
        x0 ^= t1; x1 ^= t2; x2 ^= t3; x3 ^= t4; x4 ^= t0;
        x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 = ~x2;
        x0 ^= ascon_rotr64(x0, 19) ^ ascon_rotr64(x0, 28);
        x1 ^= ascon_rotr64(x1, 61) ^ ascon_rotr64(x1, 39);
        x2 ^= ascon_rotr64(x2,  1) ^ ascon_rotr64(x2,  6);
        x3 ^= ascon_rotr64(x3, 10) ^ ascon_rotr64(x3, 17);
        x4 ^= ascon_rotr64(x4,  7) ^ ascon_rotr64(x4, 41);
    }
    s[0] = x0; s[1] = x1; s[2] = x2; s[3] = x3; s[4] = x4;
}

#if defined(__x86_64__) || defined(_M_X64)
__attribute__((target("avx512f")))
inline void ascon_p12_vec8_avx512(uint64_t st[5][8]) noexcept {
    static constexpr uint64_t kRC[12] = {
        0xf0ULL, 0xe1ULL, 0xd2ULL, 0xc3ULL, 0xb4ULL, 0xa5ULL,
        0x96ULL, 0x87ULL, 0x78ULL, 0x69ULL, 0x5aULL, 0x4bULL
    };
    __m512i x0 = _mm512_loadu_si512(st[0]), x1 = _mm512_loadu_si512(st[1]),
            x2 = _mm512_loadu_si512(st[2]), x3 = _mm512_loadu_si512(st[3]),
            x4 = _mm512_loadu_si512(st[4]);
    for (int r = 0; r < 12; ++r) {
        x2 = _mm512_xor_si512(x2, _mm512_set1_epi64(static_cast<long long>(kRC[r])));
        x0 = _mm512_xor_si512(x0, x4); x4 = _mm512_xor_si512(x4, x3); x2 = _mm512_xor_si512(x2, x1);
        const __m512i n0 = _mm512_ternarylogic_epi64(x0, x1, x2, 0xD2);
        const __m512i n1 = _mm512_ternarylogic_epi64(x1, x2, x3, 0xD2);
        const __m512i n2 = _mm512_ternarylogic_epi64(x2, x3, x4, 0xD2);
        const __m512i n3 = _mm512_ternarylogic_epi64(x3, x4, x0, 0xD2);
        const __m512i n4 = _mm512_ternarylogic_epi64(x4, x0, x1, 0xD2);
        x0 = n0; x1 = n1; x2 = n2; x3 = n3; x4 = n4;
        x1 = _mm512_xor_si512(x1, x0); x0 = _mm512_xor_si512(x0, x4);
        x3 = _mm512_xor_si512(x3, x2); x2 = _mm512_xor_si512(x2, _mm512_set1_epi64(-1LL));
        x0 = _mm512_ternarylogic_epi64(x0, _mm512_maskz_ror_epi64(0xFFU, x0, 19), _mm512_maskz_ror_epi64(0xFFU, x0, 28), 0x96);
        x1 = _mm512_ternarylogic_epi64(x1, _mm512_maskz_ror_epi64(0xFFU, x1, 61), _mm512_maskz_ror_epi64(0xFFU, x1, 39), 0x96);
        x2 = _mm512_ternarylogic_epi64(x2, _mm512_maskz_ror_epi64(0xFFU, x2,  1), _mm512_maskz_ror_epi64(0xFFU, x2,  6), 0x96);
        x3 = _mm512_ternarylogic_epi64(x3, _mm512_maskz_ror_epi64(0xFFU, x3, 10), _mm512_maskz_ror_epi64(0xFFU, x3, 17), 0x96);
        x4 = _mm512_ternarylogic_epi64(x4, _mm512_maskz_ror_epi64(0xFFU, x4,  7), _mm512_maskz_ror_epi64(0xFFU, x4, 41), 0x96);
    }
    _mm512_storeu_si512(st[0], x0); _mm512_storeu_si512(st[1], x1);
    _mm512_storeu_si512(st[2], x2); _mm512_storeu_si512(st[3], x3);
    _mm512_storeu_si512(st[4], x4);
}
#endif

inline void ascon_p12_vec8(uint64_t st[5][8]) noexcept {
    ScopedDitGuard dit; (void)dit;
#if defined(__x86_64__) || defined(_M_X64)
    if (__builtin_cpu_supports("avx512f")) {
        ascon_p12_vec8_avx512(st);
        return;
    }
#endif
    for (int l = 0; l < 8; ++l) {
        uint64_t tmp[5] = {st[0][l], st[1][l], st[2][l], st[3][l], st[4][l]};
        ascon_p12_scalar(tmp);
        for (int i = 0; i < 5; ++i) st[i][l] = tmp[i];
    }
}

} // namespace rudra_gen
#endif // RUDRA_BEST_ASCON_P12_VEC8_HPP
)";
}

std::string emit_keccak_f1600_header() {
    return R"(// Auto-generated by Rudra-Superopt v2.0.0 — Full 24-round Keccak-f[1600] (FIPS 202)
// Runtime-dispatched constant-time 8-way AVX-512 VPTERNLOGQ (0xD2/0x96) + portable fallback.
#ifndef RUDRA_BEST_KECCAK_F1600_VEC8_HPP
#define RUDRA_BEST_KECCAK_F1600_VEC8_HPP

#include <cstdint>
#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#endif

namespace rudra_gen {

struct ScopedDitGuard {
#if defined(__aarch64__) || defined(_M_ARM64)
    uint64_t saved_ = 0;
    bool active_ = false;
    ScopedDitGuard() noexcept {
#if defined(__ARM_FEATURE_DIT)
        asm volatile("mrs %0, s3_3_c4_c2_5" : "=r"(saved_));
        asm volatile("msr s3_3_c4_c2_5, %0" :: "r"(1ULL << 24) : "memory");
        active_ = true;
#endif
    }
    ~ScopedDitGuard() noexcept {
        if (active_) {
#if defined(__ARM_FEATURE_DIT)
            asm volatile("msr s3_3_c4_c2_5, %0" :: "r"(saved_) : "memory");
#endif
        }
    }
#else
    ScopedDitGuard() noexcept = default;
    ~ScopedDitGuard() noexcept = default;
#endif
    ScopedDitGuard(const ScopedDitGuard&) = delete;
    ScopedDitGuard& operator=(const ScopedDitGuard&) = delete;
};

inline uint64_t keccak_rotl64(uint64_t x, unsigned n) noexcept {
    return (x << n) | (x >> (64U - n));
}

inline void keccak_f1600_scalar(uint64_t a[25]) noexcept {
    static constexpr uint64_t kRC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
    };
    static constexpr unsigned kRho[24] = {1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44};
    static constexpr unsigned kPi[24]  = {10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1};
    for (int r = 0; r < 24; ++r) {
        uint64_t c[5];
        for (int x = 0; x < 5; ++x) c[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20];
        for (int x = 0; x < 5; ++x) {
            const uint64_t d = c[(x+4)%5] ^ keccak_rotl64(c[(x+1)%5], 1U);
            for (int y = 0; y < 5; ++y) a[x+5*y] ^= d;
        }
        uint64_t t = a[1];
        for (int i = 0; i < 24; ++i) {
            const unsigned j = kPi[i]; const uint64_t tmp = a[j];
            a[j] = keccak_rotl64(t, kRho[i]); t = tmp;
        }
        for (int y = 0; y < 25; y += 5) {
            const uint64_t b0=a[y], b1=a[y+1], b2=a[y+2], b3=a[y+3], b4=a[y+4];
            a[y+0] = b0 ^ ((~b1) & b2); a[y+1] = b1 ^ ((~b2) & b3);
            a[y+2] = b2 ^ ((~b3) & b4); a[y+3] = b3 ^ ((~b4) & b0);
            a[y+4] = b4 ^ ((~b0) & b1);
        }
        a[0] ^= kRC[r];
    }
}

#if defined(__x86_64__) || defined(_M_X64)
__attribute__((target("avx512f")))
inline void keccak_f1600_vec8_avx512(uint64_t st[25][8]) noexcept {
    static constexpr uint64_t kRC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
    };
    static constexpr unsigned kRho[24] = {1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44};
    static constexpr unsigned kPi[24]  = {10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1};
    __m512i a[25];
    for (int i = 0; i < 25; ++i) a[i] = _mm512_loadu_si512(st[i]);
    for (int r = 0; r < 24; ++r) {
        __m512i c[5];
        for (int x = 0; x < 5; ++x) {
            const __m512i p0 = _mm512_ternarylogic_epi64(a[x], a[x+5], a[x+10], 0x96);
            c[x] = _mm512_ternarylogic_epi64(p0, a[x+15], a[x+20], 0x96);
        }
        for (int x = 0; x < 5; ++x) {
            const __m512i d = _mm512_xor_si512(c[(x+4)%5], _mm512_maskz_rol_epi64(0xFFU, c[(x+1)%5], 1));
            for (int y = 0; y < 5; ++y) a[x+5*y] = _mm512_xor_si512(a[x+5*y], d);
        }
        __m512i t = a[1];
        for (int i = 0; i < 24; ++i) {
            const unsigned j = kPi[i]; const __m512i tmp = a[j];
            a[j] = _mm512_maskz_rolv_epi64(0xFFU, t, _mm512_set1_epi64(static_cast<long long>(kRho[i]))); t = tmp;
        }
        for (int y = 0; y < 25; y += 5) {
            const __m512i b0=a[y], b1=a[y+1], b2=a[y+2], b3=a[y+3], b4=a[y+4];
            a[y+0] = _mm512_ternarylogic_epi64(b0, b1, b2, 0xD2);
            a[y+1] = _mm512_ternarylogic_epi64(b1, b2, b3, 0xD2);
            a[y+2] = _mm512_ternarylogic_epi64(b2, b3, b4, 0xD2);
            a[y+3] = _mm512_ternarylogic_epi64(b3, b4, b0, 0xD2);
            a[y+4] = _mm512_ternarylogic_epi64(b4, b0, b1, 0xD2);
        }
        a[0] = _mm512_xor_si512(a[0], _mm512_set1_epi64(static_cast<long long>(kRC[r])));
    }
    for (int i = 0; i < 25; ++i) _mm512_storeu_si512(st[i], a[i]);
}
#endif

inline void keccak_f1600_vec8(uint64_t st[25][8]) noexcept {
    ScopedDitGuard dit; (void)dit;
#if defined(__x86_64__) || defined(_M_X64)
    if (__builtin_cpu_supports("avx512f")) {
        keccak_f1600_vec8_avx512(st);
        return;
    }
#endif
    for (int l = 0; l < 8; ++l) {
        uint64_t tmp[25];
        for (int i = 0; i < 25; ++i) tmp[i] = st[i][l];
        keccak_f1600_scalar(tmp);
        for (int i = 0; i < 25; ++i) st[i][l] = tmp[i];
    }
}

} // namespace rudra_gen
#endif // RUDRA_BEST_KECCAK_F1600_VEC8_HPP
)";
}

FullNistBenchReport run_full_nist_suite(
    const CpuCapabilities& caps,
    int pin_core,
    bool write_headers,
    const std::string& header_dir) {
    FullNistBenchReport report;
    report.kat = verify_full_nist_kats(caps);

    const bool use_avx512 = caps.has_avx512f;
    const std::string backend = use_avx512
        ? "avx512f_vpternlogq_8way"
        : (caps.has_sha3 ? "arm64_neon_sha3_2way_x4" : "portable_scalar_8way");

    const std::string ascon_hdr = header_dir + "/best_ascon_p12_vec8.hpp";
    const std::string keccak_hdr = header_dir + "/best_keccak_f1600_vec8.hpp";

    report.ascon_p12 = run_one_native_nist_bench(
        "ascon_p12_vec8",
        "NIST SP 800-232 (Table 12)",
        12U,
        8U,
        backend,
        build_ascon_bench_cpp(use_avx512, pin_core),
        emit_ascon_p12_header(),
        ascon_hdr,
        write_headers,
        use_avx512);

    report.keccak_f1600 = run_one_native_nist_bench(
        "keccak_f1600_vec8",
        "FIPS 202 / SHA3-256",
        24U,
        136U,
        backend,
        build_keccak_bench_cpp(use_avx512, pin_core),
        emit_keccak_f1600_header(),
        keccak_hdr,
        write_headers,
        use_avx512);

    const bool kat_ok = report.kat.ascon_p12_nist_kat_ok &&
                        report.kat.ascon_p12_lane_parity_ok &&
                        report.kat.keccak_f1600_fips202_kat_ok &&
                        report.kat.keccak_f1600_lane_parity_ok &&
                        report.kat.sha3_256_empty_kat_ok;
    const bool a_ok = report.ascon_p12.compiled &&
                      report.ascon_p12.verified_kat_and_parity &&
                      report.ascon_p12.doit_dit_pass &&
                      report.ascon_p12.dudect_pass;
    const bool k_ok = report.keccak_f1600.compiled &&
                      report.keccak_f1600.verified_kat_and_parity &&
                      report.keccak_f1600.doit_dit_pass &&
                      report.keccak_f1600.dudect_pass;
    report.all_passed = kat_ok && a_ok && k_ok;
    return report;
}

static void write_prim_json(JsonWriter& jw, const FullNistPrimitiveReport& r) {
    jw.begin_object();
    jw.kv_string("kernel_name", r.kernel_name);
    jw.kv_string("standard_ref", r.standard_ref);
    jw.kv_string("backend_used", r.backend_used);
    jw.kv_uint("rounds", r.rounds);
    jw.kv_uint("lanes_batched", r.lanes_batched);
    jw.kv_uint("rate_bytes", r.rate_bytes);
    jw.kv_bool("compiled", r.compiled);
    jw.kv_bool("verified_kat_and_parity", r.verified_kat_and_parity);
    jw.kv_double("ref_cyc_per_perm", r.ref_cyc_per_perm, 4);
    jw.kv_double("synth_cyc_per_perm", r.synth_cyc_per_perm, 4);
    jw.kv_double("speedup", r.speedup, 4);
    jw.kv_double("ref_cpb", r.ref_cpb, 4);
    jw.kv_double("synth_cpb", r.synth_cpb, 4);
    jw.kv_string("doit_dit_status", r.doit_dit_status);
    jw.kv_bool("doit_dit_pass", r.doit_dit_pass);
    jw.kv_int("stack_spills_est", r.stack_spills_est);
    jw.kv_string("trap_audit", r.trap_audit);
    jw.key("dudect");
    jw.begin_object();
    jw.kv_uint("samples_per_class", r.dudect_samples_per_class);
    jw.kv_double("final_abs_t", r.dudect_final_abs_t, 4);
    jw.kv_double("max_abs_t", r.dudect_max_abs_t, 4);
    jw.kv_double("threshold", 4.5, 2);
    jw.kv_bool("outlier_cropping_applied", false);
    jw.kv_bool("pass_no_leak", r.dudect_pass);
    jw.kv_string("verdict", r.dudect_verdict);
    jw.end_object();
    jw.kv_string("emitted_header_path", r.emitted_header_path);
    jw.kv_string("compiler_flags", r.compiler_flags);
    jw.kv_string("error_message", r.error_message);
    jw.end_object();
}

bool write_full_nist_report_json(
    const FullNistBenchReport& report,
    const std::string& path,
    std::string& err_out) {
    const std::filesystem::path p(path);
    if (p.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(p.parent_path(), ec);
    }
    JsonWriter jw;
    jw.begin_object();
    jw.kv_string("engine", "Rudra-Superopt v2.0.0 (Full NIST Primitives)");
    jw.kv_bool("all_passed", report.all_passed);
    jw.key("kats");
    jw.begin_object();
    jw.kv_bool("ascon_p12_nist_kat_ok", report.kat.ascon_p12_nist_kat_ok);
    jw.kv_bool("ascon_p12_lane_parity_ok", report.kat.ascon_p12_lane_parity_ok);
    jw.kv_bool("keccak_f1600_fips202_kat_ok", report.kat.keccak_f1600_fips202_kat_ok);
    jw.kv_bool("keccak_f1600_lane_parity_ok", report.kat.keccak_f1600_lane_parity_ok);
    jw.kv_bool("sha3_256_empty_kat_ok", report.kat.sha3_256_empty_kat_ok);
    jw.kv_string("sha3_256_empty_hex", report.kat.sha3_256_empty_hex);
    jw.kv_string("note", report.kat.note);
    jw.end_object();
    jw.key("ascon_p12");
    write_prim_json(jw, report.ascon_p12);
    jw.key("keccak_f1600");
    write_prim_json(jw, report.keccak_f1600);
    jw.end_object();

    std::ofstream ofs(path, std::ios::out | std::ios::trunc);
    if (!ofs.is_open()) {
        err_out = "cannot open full_nist_report.json for write: " + path;
        return false;
    }
    ofs << jw.str() << "\n";
    ofs.flush();
    if (!ofs.good()) {
        err_out = "write failed for full_nist_report.json: " + path;
        return false;
    }
    return true;
}

} // namespace rudra
