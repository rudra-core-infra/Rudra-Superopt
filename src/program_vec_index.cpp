#include "program_vec_index.hpp"

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstring>
#include <fstream>
#include <limits>
#include <sstream>
#include <stdexcept>

#if defined(_OPENMP)
#include <omp.h>
#endif

#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__)) && !defined(PORTABLE)
#include <immintrin.h>
#define RUDRA_HAVE_RUNTIME_SIMD 1
#else
#define RUDRA_HAVE_RUNTIME_SIMD 0
#endif

#if (defined(__aarch64__) || defined(__arm64__)) && defined(__ARM_NEON) && !defined(PORTABLE)
#include <arm_neon.h>
#define RUDRA_HAVE_ARM64_NEON 1
#else
#define RUDRA_HAVE_ARM64_NEON 0
#endif

#if defined(__APPLE__)
#include <mach/mach.h>
#endif

namespace rudra {

bool runtime_supports_avx512_vpopcntdq() noexcept {
#if RUDRA_HAVE_RUNTIME_SIMD
    return __builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512vpopcntdq");
#else
    return false;
#endif
}

bool runtime_supports_avx2() noexcept {
#if RUDRA_HAVE_RUNTIME_SIMD
    return __builtin_cpu_supports("avx2");
#else
    return false;
#endif
}

PopcntBackend select_popcnt_backend(const CpuCapabilities& caps) noexcept {
#if RUDRA_HAVE_RUNTIME_SIMD
    if (caps.has_avx512f && caps.has_vpopcntdq && runtime_supports_avx512_vpopcntdq()) {
        return PopcntBackend::AVX512_VPOPCNTDQ;
    }
    if (caps.has_avx2 && runtime_supports_avx2()) {
        return PopcntBackend::AVX2;
    }
#elif RUDRA_HAVE_ARM64_NEON
    if (caps.has_neon) {
        return PopcntBackend::ARM64_NEON_VCNT;
    }
#else
    (void)caps;
#endif
    return PopcntBackend::SCALAR_FALLBACK;
}

const char* popcnt_backend_name(PopcntBackend b) noexcept {
    switch (b) {
        case PopcntBackend::SCALAR_FALLBACK: return "portable-std-popcount";
        case PopcntBackend::AVX2: return "avx2-nibble-lut";
        case PopcntBackend::AVX512_VPOPCNTDQ: return "avx512-vpopcntdq";
        case PopcntBackend::ARM64_NEON_VCNT: return "arm64-neon-vcnt";
    }
    return "unknown";
}

uint32_t hamming512_portable(const Fingerprint512& a, const Fingerprint512& b) noexcept {
    uint32_t dist = 0U;
    for (std::size_t i = 0U; i < 8U; ++i) {
        dist += static_cast<uint32_t>(std::popcount(a.words[i] ^ b.words[i]));
    }
    return dist;
}

#if RUDRA_HAVE_RUNTIME_SIMD
__attribute__((target("avx2")))
static uint32_t hamming512_avx2_impl(const uint64_t* a, const uint64_t* b) noexcept {
    const __m256i lookup = _mm256_setr_epi8(
        0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4,
        0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4);
    const __m256i low_mask = _mm256_set1_epi8(0x0F);

    auto popcnt256 = [&](__m256i v) noexcept -> __m256i {
        const __m256i lo = _mm256_and_si256(v, low_mask);
        const __m256i hi = _mm256_and_si256(_mm256_srli_epi16(v, 4), low_mask);
        const __m256i pop_lo = _mm256_shuffle_epi8(lookup, lo);
        const __m256i pop_hi = _mm256_shuffle_epi8(lookup, hi);
        return _mm256_sad_epu8(_mm256_add_epi8(pop_lo, pop_hi), _mm256_setzero_si256());
    };

    const __m256i va0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(a));
    const __m256i vb0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(b));
    const __m256i va1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(a + 4));
    const __m256i vb1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(b + 4));

    const __m256i s0 = popcnt256(_mm256_xor_si256(va0, vb0));
    const __m256i s1 = popcnt256(_mm256_xor_si256(va1, vb1));
    const __m256i sum = _mm256_add_epi64(s0, s1);

    alignas(32) uint64_t lanes[4] = {0, 0, 0, 0};
    _mm256_store_si256(reinterpret_cast<__m256i*>(lanes), sum);
    return static_cast<uint32_t>(lanes[0] + lanes[1] + lanes[2] + lanes[3]);
}

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#pragma GCC diagnostic ignored "-Wuninitialized"
#endif

__attribute__((target("avx512f,avx512vpopcntdq")))
static inline uint32_t hsum_epi64_avx512(__m512i v) noexcept {
    // Pure in-register horizontal reduction (zero stack store-forwarding stall).
    // 0x4E swaps 256-bit halves; 0xB1 swaps 128-bit quarters within each half.
    const __m512i s1 = _mm512_add_epi64(v, _mm512_shuffle_i64x2(v, v, 0x4E));
    const __m512i s2 = _mm512_add_epi64(s1, _mm512_shuffle_i64x2(s1, s1, 0xB1));
    const __m128i lo = _mm512_castsi512_si128(s2);
    const uint64_t a = static_cast<uint64_t>(_mm_cvtsi128_si64(lo));
    const uint64_t b = static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(lo, 8)));
    return static_cast<uint32_t>(a + b);
}

__attribute__((target("avx512f,avx512vpopcntdq"), noinline))
static uint32_t hamming512_avx512_impl(const uint64_t* a, const uint64_t* b) noexcept {
    const __m512i va = _mm512_loadu_si512(reinterpret_cast<const void*>(a));
    const __m512i vb = _mm512_loadu_si512(reinterpret_cast<const void*>(b));
    const __m512i xr = _mm512_xor_si512(va, vb);
    const __m512i pc = _mm512_popcnt_epi64(xr);
    return hsum_epi64_avx512(pc);
}

// BitStrata-style 4-way unrolled register-blocked AVX-512 VPOPCNTDQ scan
// with sequential _mm_prefetch (+3 cache lines ahead) and zero heap allocations.
__attribute__((target("avx512f,avx512vpopcntdq"), noinline))
static void scan_topk_avx512_impl(
    const Fingerprint512* db,
    std::size_t n,
    const Fingerprint512& query,
    TopKScratch& scratch) noexcept {
    const __m512i q = _mm512_load_si512(reinterpret_cast<const void*>(query.words.data()));
    std::size_t i = 0U;

    // Main 4-way unrolled loop (4 x 64B cache lines per iteration).
    for (; i + 4U <= n; i += 4U) {
        if (i + 7U < n) {
            _mm_prefetch(reinterpret_cast<const char*>(db + i + 3U), _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(db + i + 6U), _MM_HINT_T0);
        }

        const __m512i v0 = _mm512_load_si512(reinterpret_cast<const void*>(db[i + 0U].words.data()));
        const __m512i v1 = _mm512_load_si512(reinterpret_cast<const void*>(db[i + 1U].words.data()));
        const __m512i v2 = _mm512_load_si512(reinterpret_cast<const void*>(db[i + 2U].words.data()));
        const __m512i v3 = _mm512_load_si512(reinterpret_cast<const void*>(db[i + 3U].words.data()));

        const __m512i p0 = _mm512_popcnt_epi64(_mm512_xor_si512(q, v0));
        const __m512i p1 = _mm512_popcnt_epi64(_mm512_xor_si512(q, v1));
        const __m512i p2 = _mm512_popcnt_epi64(_mm512_xor_si512(q, v2));
        const __m512i p3 = _mm512_popcnt_epi64(_mm512_xor_si512(q, v3));

        const uint32_t d0 = hsum_epi64_avx512(p0);
        const uint32_t d1 = hsum_epi64_avx512(p1);
        const uint32_t d2 = hsum_epi64_avx512(p2);
        const uint32_t d3 = hsum_epi64_avx512(p3);

        scratch.push(d0, static_cast<uint32_t>(i + 0U));
        scratch.push(d1, static_cast<uint32_t>(i + 1U));
        scratch.push(d2, static_cast<uint32_t>(i + 2U));
        scratch.push(d3, static_cast<uint32_t>(i + 3U));
    }

    for (; i < n; ++i) {
        const __m512i v = _mm512_load_si512(reinterpret_cast<const void*>(db[i].words.data()));
        const __m512i p = _mm512_popcnt_epi64(_mm512_xor_si512(q, v));
        const uint32_t d = hsum_epi64_avx512(p);
        scratch.push(d, static_cast<uint32_t>(i));
    }
}

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif

__attribute__((target("avx2")))
static void scan_topk_avx2_impl(
    const Fingerprint512* db,
    std::size_t n,
    const Fingerprint512& query,
    TopKScratch& scratch) noexcept {
    const __m256i lookup = _mm256_setr_epi8(
        0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4,
        0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4);
    const __m256i low_mask = _mm256_set1_epi8(0x0F);
    const __m256i zero = _mm256_setzero_si256();
    const __m256i q0 = _mm256_load_si256(reinterpret_cast<const __m256i*>(query.words.data()));
    const __m256i q1 = _mm256_load_si256(reinterpret_cast<const __m256i*>(query.words.data() + 4));

    auto popcnt256 = [&](__m256i v) noexcept -> __m256i {
        const __m256i lo = _mm256_and_si256(v, low_mask);
        const __m256i hi = _mm256_and_si256(_mm256_srli_epi16(v, 4), low_mask);
        return _mm256_sad_epu8(
            _mm256_add_epi8(_mm256_shuffle_epi8(lookup, lo), _mm256_shuffle_epi8(lookup, hi)),
            zero);
    };

    for (std::size_t i = 0U; i < n; ++i) {
        if (i + 3U < n) {
            _mm_prefetch(reinterpret_cast<const char*>(db + i + 3U), _MM_HINT_T0);
        }
        const __m256i v0 = _mm256_load_si256(reinterpret_cast<const __m256i*>(db[i].words.data()));
        const __m256i v1 = _mm256_load_si256(reinterpret_cast<const __m256i*>(db[i].words.data() + 4));
        const __m256i sum = _mm256_add_epi64(
            popcnt256(_mm256_xor_si256(q0, v0)),
            popcnt256(_mm256_xor_si256(q1, v1)));
        alignas(32) uint64_t lanes[4] = {0, 0, 0, 0};
        _mm256_store_si256(reinterpret_cast<__m256i*>(lanes), sum);
        const uint32_t d = static_cast<uint32_t>(lanes[0] + lanes[1] + lanes[2] + lanes[3]);
        scratch.push(d, static_cast<uint32_t>(i));
    }
}
#endif

static void scan_topk_portable_impl(
    const Fingerprint512* db,
    std::size_t n,
    const Fingerprint512& query,
    TopKScratch& scratch) noexcept {
    for (std::size_t i = 0U; i < n; ++i) {
        const uint32_t d = hamming512_portable(query, db[i]);
        scratch.push(d, static_cast<uint32_t>(i));
    }
}

#if RUDRA_HAVE_ARM64_NEON
static inline uint32_t hamming512_neon_impl(const uint64_t* a, const uint64_t* b) noexcept {
    const uint8x16_t x0 = vreinterpretq_u8_u64(veorq_u64(vld1q_u64(a + 0), vld1q_u64(b + 0)));
    const uint8x16_t x1 = vreinterpretq_u8_u64(veorq_u64(vld1q_u64(a + 2), vld1q_u64(b + 2)));
    const uint8x16_t x2 = vreinterpretq_u8_u64(veorq_u64(vld1q_u64(a + 4), vld1q_u64(b + 4)));
    const uint8x16_t x3 = vreinterpretq_u8_u64(veorq_u64(vld1q_u64(a + 6), vld1q_u64(b + 6)));
    const uint16x8_t s01 = vaddq_u16(vpaddlq_u8(vcntq_u8(x0)), vpaddlq_u8(vcntq_u8(x1)));
    const uint16x8_t s23 = vaddq_u16(vpaddlq_u8(vcntq_u8(x2)), vpaddlq_u8(vcntq_u8(x3)));
    const uint64x2_t sum = vpaddlq_u32(vpaddlq_u16(vaddq_u16(s01, s23)));
    return static_cast<uint32_t>(vgetq_lane_u64(sum, 0) + vgetq_lane_u64(sum, 1));
}

static void scan_topk_neon_impl(
    const Fingerprint512* db,
    std::size_t n,
    const Fingerprint512& query,
    TopKScratch& scratch) noexcept {
    const uint64x2_t q0 = vld1q_u64(query.words.data() + 0);
    const uint64x2_t q1 = vld1q_u64(query.words.data() + 2);
    const uint64x2_t q2 = vld1q_u64(query.words.data() + 4);
    const uint64x2_t q3 = vld1q_u64(query.words.data() + 6);
    for (std::size_t i = 0U; i < n; ++i) {
        const uint64_t* r = db[i].words.data();
        const uint8x16_t x0 = vreinterpretq_u8_u64(veorq_u64(q0, vld1q_u64(r + 0)));
        const uint8x16_t x1 = vreinterpretq_u8_u64(veorq_u64(q1, vld1q_u64(r + 2)));
        const uint8x16_t x2 = vreinterpretq_u8_u64(veorq_u64(q2, vld1q_u64(r + 4)));
        const uint8x16_t x3 = vreinterpretq_u8_u64(veorq_u64(q3, vld1q_u64(r + 6)));
        const uint16x8_t s01 = vaddq_u16(vpaddlq_u8(vcntq_u8(x0)), vpaddlq_u8(vcntq_u8(x1)));
        const uint16x8_t s23 = vaddq_u16(vpaddlq_u8(vcntq_u8(x2)), vpaddlq_u8(vcntq_u8(x3)));
        const uint64x2_t sum = vpaddlq_u32(vpaddlq_u16(vaddq_u16(s01, s23)));
        const uint32_t d = static_cast<uint32_t>(vgetq_lane_u64(sum, 0) + vgetq_lane_u64(sum, 1));
        scratch.push(d, static_cast<uint32_t>(i));
    }
}
#endif

uint32_t hamming512_avx2(const Fingerprint512& a, const Fingerprint512& b) noexcept {
#if RUDRA_HAVE_RUNTIME_SIMD
    if (runtime_supports_avx2()) {
        return hamming512_avx2_impl(a.words.data(), b.words.data());
    }
#endif
    return hamming512_portable(a, b);
}

uint32_t hamming512_avx512(const Fingerprint512& a, const Fingerprint512& b) noexcept {
#if RUDRA_HAVE_RUNTIME_SIMD
    if (runtime_supports_avx512_vpopcntdq()) {
        return hamming512_avx512_impl(a.words.data(), b.words.data());
    }
#endif
    return hamming512_portable(a, b);
}

uint32_t hamming512_neon(const Fingerprint512& a, const Fingerprint512& b) noexcept {
#if RUDRA_HAVE_ARM64_NEON
    return hamming512_neon_impl(a.words.data(), b.words.data());
#else
    return hamming512_portable(a, b);
#endif
}

uint32_t hamming512_dispatch(const Fingerprint512& a, const Fingerprint512& b, PopcntBackend backend) noexcept {
    switch (backend) {
        case PopcntBackend::AVX512_VPOPCNTDQ:
            return hamming512_avx512(a, b);
        case PopcntBackend::AVX2:
            return hamming512_avx2(a, b);
        case PopcntBackend::ARM64_NEON_VCNT:
            return hamming512_neon(a, b);
        case PopcntBackend::SCALAR_FALLBACK:
            return hamming512_portable(a, b);
    }
    return hamming512_portable(a, b);
}

FlatHammingAnnIndex::FlatHammingAnnIndex(std::size_t reserve_count) {
    if (reserve_count > 0U) {
        fps_.reserve(reserve_count);
    }
}

void FlatHammingAnnIndex::query_top_k(
    const Fingerprint512& query,
    std::size_t k,
    PopcntBackend backend,
    TopKScratch& scratch) const noexcept {
    scratch.reset(k);
    const std::size_t n = fps_.size();
    if (n == 0U || k == 0U || n > static_cast<std::size_t>(std::numeric_limits<uint32_t>::max())) return;

    const Fingerprint512* db = fps_.data();
#if RUDRA_HAVE_RUNTIME_SIMD
    if (backend == PopcntBackend::AVX512_VPOPCNTDQ && runtime_supports_avx512_vpopcntdq()) {
        scan_topk_avx512_impl(db, n, query, scratch);
    } else if (backend == PopcntBackend::AVX2 && runtime_supports_avx2()) {
        scan_topk_avx2_impl(db, n, query, scratch);
    } else {
        scan_topk_portable_impl(db, n, query, scratch);
    }
#elif RUDRA_HAVE_ARM64_NEON
    if (backend == PopcntBackend::ARM64_NEON_VCNT) {
        scan_topk_neon_impl(db, n, query, scratch);
    } else {
        scan_topk_portable_impl(db, n, query, scratch);
    }
#else
    (void)backend;
    scan_topk_portable_impl(db, n, query, scratch);
#endif
    scratch.sort_ascending();
}

void FlatHammingAnnIndex::query_batch_parallel(
    const Fingerprint512* queries,
    std::size_t num_queries,
    std::size_t k,
    PopcntBackend backend,
    uint32_t threads,
    std::vector<AnnMatch>& out_matches) const {
    const std::size_t eff_k = std::min<std::size_t>(k, std::min<std::size_t>(TopKScratch::kMaxStackK, fps_.size()));
    if (eff_k > 0U && num_queries > std::numeric_limits<std::size_t>::max() / eff_k) {
        throw std::overflow_error("FlatHammingAnnIndex::query_batch_parallel size overflow");
    }
    out_matches.assign(num_queries * eff_k, AnnMatch{});
    if (num_queries == 0U || eff_k == 0U) return;

    const uint32_t num_threads = std::max<uint32_t>(1U, threads);
    // One alignas(128) TopKScratch per thread -> zero heap allocation & zero false sharing in hot loop.
    std::vector<TopKScratch, AlignedAllocator<TopKScratch, 128U>> thread_scratch(num_threads);

#if defined(_OPENMP)
    if (num_threads > 1U) {
        #pragma omp parallel num_threads(static_cast<int>(num_threads))
        {
            const std::size_t tid = static_cast<std::size_t>(omp_get_thread_num());
            TopKScratch& local = thread_scratch[tid];
            #pragma omp for schedule(static)
            for (std::ptrdiff_t qi = 0; qi < static_cast<std::ptrdiff_t>(num_queries); ++qi) {
                const std::size_t q = static_cast<std::size_t>(qi);
                query_top_k(queries[q], eff_k, backend, local);
                AnnMatch* dst = out_matches.data() + q * eff_k;
                for (std::size_t r = 0U; r < local.size; ++r) {
                    dst[r] = local.heap[r];
                }
            }
        }
        return;
    }
#endif

    TopKScratch& local = thread_scratch[0];
    for (std::size_t q = 0U; q < num_queries; ++q) {
        query_top_k(queries[q], eff_k, backend, local);
        AnnMatch* dst = out_matches.data() + q * eff_k;
        for (std::size_t r = 0U; r < local.size; ++r) {
            dst[r] = local.heap[r];
        }
    }
}

ProcMemInfo read_proc_self_mem() noexcept {
    ProcMemInfo info;
#if defined(__linux__)
    std::ifstream ifs("/proc/self/status");
    if (!ifs.is_open()) return info;
    std::string line;
    bool got_rss = false;
    bool got_hwm = false;
    while (std::getline(ifs, line)) {
        if (line.rfind("VmRSS:", 0U) == 0U) {
            std::istringstream iss(line.substr(6U));
            double kb = 0.0;
            if (iss >> kb) {
                info.vm_rss_mib = kb / 1024.0;
                got_rss = true;
            }
        } else if (line.rfind("VmHWM:", 0U) == 0U) {
            std::istringstream iss(line.substr(6U));
            double kb = 0.0;
            if (iss >> kb) {
                info.vm_hwm_mib = kb / 1024.0;
                got_hwm = true;
            }
        }
        if (got_rss && got_hwm) break;
    }
    info.available = got_rss || got_hwm;
#elif defined(__APPLE__)
    mach_task_basic_info_data_t task_info_data{};
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
                  reinterpret_cast<task_info_t>(&task_info_data), &count) == KERN_SUCCESS) {
        info.vm_rss_mib = static_cast<double>(task_info_data.resident_size) / (1024.0 * 1024.0);
        info.vm_hwm_mib = static_cast<double>(task_info_data.resident_size_max) / (1024.0 * 1024.0);
        info.available = true;
    }
#endif
    return info;
}

AnnBenchReport run_ann_50k_benchmark(
    const CpuCapabilities& caps,
    uint32_t threads,
    uint64_t seed,
    std::size_t archive_states,
    std::size_t num_queries,
    std::size_t top_k) {
    AnnBenchReport rep;
    rep.archive_states = archive_states;
    rep.num_queries = num_queries;
    rep.top_k = std::min<std::size_t>(top_k, TopKScratch::kMaxStackK);
    rep.omp_threads = std::max<uint32_t>(1U, threads);
    rep.seed = seed;

    const PopcntBackend simd_backend = select_popcnt_backend(caps);
    rep.simd_backend = popcnt_backend_name(simd_backend);

    FlatHammingAnnIndex index(archive_states);
    index.resize(archive_states);
    rep.table_bytes = index.bytes();
    rep.aligned_64_ok = index.is_aligned_64();

    // Deterministic 50,000-state 512-bit fingerprint archive.
    SplitMix64 rng(seed ^ 0xB17572A7A512ULL);
    for (std::size_t i = 0U; i < archive_states; ++i) {
        Fingerprint512& fp = index.data()[i];
        for (std::size_t w = 0U; w < 8U; ++w) {
            fp.words[w] = rng.next();
        }
    }

    // Build deterministic queries: half exact-neighbor perturbations (1..20 bit flips)
    // and half uniform random 512-bit fingerprints, ensuring non-trivial ties and distances.
    AlignedFp512Vec queries;
    queries.resize(num_queries);
    for (std::size_t q = 0U; q < num_queries; ++q) {
        if ((q & 1U) == 0U && archive_states > 0U) {
            const std::size_t base_idx = static_cast<std::size_t>(rng.next() % archive_states);
            queries[q] = index[base_idx];
            const std::size_t flips = 1U + static_cast<std::size_t>(rng.next() % 20U);
            for (std::size_t f = 0U; f < flips; ++f) {
                const std::size_t bit = static_cast<std::size_t>(rng.next() % 512U);
                queries[q].words[bit >> 6U] ^= (1ULL << (bit & 63U));
            }
        } else {
            for (std::size_t w = 0U; w < 8U; ++w) {
                queries[q].words[w] = rng.next();
            }
        }
    }

    std::vector<AnnMatch> ref_out;
    std::vector<AnnMatch> simd_out;
    std::vector<AnnMatch> omp_out;

    // Unmeasured warmup pass to fault pages into RAM/L3.
    {
        TopKScratch warmup_scratch;
        for (std::size_t q = 0U; q < std::min<std::size_t>(16U, num_queries); ++q) {
            index.query_top_k(queries[q], rep.top_k, PopcntBackend::SCALAR_FALLBACK, warmup_scratch);
            index.query_top_k(queries[q], rep.top_k, simd_backend, warmup_scratch);
        }
    }

    using Clock = std::chrono::steady_clock;

    // 1. Single-thread portable scalar baseline.
    const auto t_sc_0 = Clock::now();
    index.query_batch_parallel(queries.data(), num_queries, rep.top_k, PopcntBackend::SCALAR_FALLBACK, 1U, ref_out);
    const auto t_sc_1 = Clock::now();
    const double sc_sec = std::max(1e-9, std::chrono::duration<double>(t_sc_1 - t_sc_0).count());
    rep.scalar_qps = static_cast<double>(num_queries) / sc_sec;
    rep.scalar_avg_query_us = (sc_sec * 1e6) / static_cast<double>(std::max<std::size_t>(1U, num_queries));

    // 2. Single-thread SIMD path (AVX-512 VPOPCNTDQ or AVX2 fallback).
    const auto t_sm_0 = Clock::now();
    index.query_batch_parallel(queries.data(), num_queries, rep.top_k, simd_backend, 1U, simd_out);
    const auto t_sm_1 = Clock::now();
    const double sm_sec = std::max(1e-9, std::chrono::duration<double>(t_sm_1 - t_sm_0).count());
    rep.simd_qps = static_cast<double>(num_queries) / sm_sec;
    rep.avg_query_us = (sm_sec * 1e6) / static_cast<double>(std::max<std::size_t>(1U, num_queries));
    rep.simd_speedup = rep.simd_qps / std::max(1e-9, rep.scalar_qps);

    // 3. Multi-thread OpenMP SIMD path.
    const auto t_omp_0 = Clock::now();
    index.query_batch_parallel(queries.data(), num_queries, rep.top_k, simd_backend, rep.omp_threads, omp_out);
    const auto t_omp_1 = Clock::now();
    const double omp_sec = std::max(1e-9, std::chrono::duration<double>(t_omp_1 - t_omp_0).count());
    rep.omp_simd_qps = static_cast<double>(num_queries) / omp_sec;
    rep.omp_avg_query_us = (omp_sec * 1e6) / static_cast<double>(std::max<std::size_t>(1U, num_queries));
    rep.omp_speedup_vs_scalar = rep.omp_simd_qps / std::max(1e-9, rep.scalar_qps);

    // 4. Exact top-K bit-for-bit verification (distance + program_id tie-breaking).
    std::size_t total_slots = num_queries * rep.top_k;
    std::size_t simd_hits = 0U;
    std::size_t omp_hits = 0U;
    if (ref_out.size() == total_slots && simd_out.size() == total_slots && omp_out.size() == total_slots) {
        for (std::size_t idx = 0U; idx < total_slots; ++idx) {
            if (simd_out[idx] == ref_out[idx]) ++simd_hits;
            if (omp_out[idx] == ref_out[idx]) ++omp_hits;
        }
    }
    rep.exact_match_simd_vs_scalar = (total_slots > 0U && simd_hits == total_slots);
    rep.exact_match_omp_vs_scalar = (total_slots > 0U && omp_hits == total_slots);
    rep.recall_at_10 = (total_slots > 0U)
        ? (static_cast<double>(simd_hits) / static_cast<double>(total_slots))
        : 0.0;

    // 5. Honest Linux /proc/self/status memory footprint.
    const ProcMemInfo mem = read_proc_self_mem();
    rep.mem_info_available = mem.available;
    rep.vm_rss_mib = mem.vm_rss_mib;
    rep.vm_hwm_mib = mem.vm_hwm_mib;
    return rep;
}

ProbeSuite ProbeSuite::generate(uint32_t num_inputs, uint8_t bit_width, uint64_t seed, uint32_t num_probes) {
    ProbeSuite ps;
    ps.num_inputs = num_inputs;
    ps.bit_width = bit_width;
    ps.num_probes = num_probes;
    ps.flat_inputs.resize(static_cast<std::size_t>(num_probes) * num_inputs, 0ULL);
    const uint64_t mask = (bit_width >= 64U) ? ~0ULL : ((1ULL << bit_width) - 1ULL);
    SplitMix64 rng(seed ^ 0x517CC1B727220A95ULL);
    for (uint32_t i = 0U; i < num_probes; ++i) {
        for (uint32_t j = 0U; j < num_inputs; ++j) {
            uint64_t v = rng.next();
            if (i == 0U) v = 0ULL;
            else if (i == 1U) v = ~0ULL;
            else if (i == 2U) v = 0xAAAAAAAAAAAAAAAAULL;
            else if (i == 3U) v = 0x5555555555555555ULL;
            ps.flat_inputs[static_cast<std::size_t>(i) * num_inputs + j] = v & mask;
        }
    }
    return ps;
}

Fingerprint512 compute_fingerprint512(
    const Program& p,
    const ProbeSuite& probes,
    uint64_t* eval_scratch,
    uint64_t* out_scratch) noexcept {
    Fingerprint512 fp;
    // Words 0..5 (384 bits): deterministic behavioral sketch across probes.
    const std::size_t n_out = p.outputs.size();
    const uint32_t np = std::min<uint32_t>(probes.num_probes, 64U);
    for (uint32_t pr = 0U; pr < np; ++pr) {
        const uint64_t* inp = probes.flat_inputs.data() + static_cast<std::size_t>(pr) * probes.num_inputs;
        p.eval(inp, out_scratch, eval_scratch);
        uint64_t mix = 0x9E3779B97F4A7C15ULL ^ static_cast<uint64_t>(pr);
        for (std::size_t o = 0U; o < n_out; ++o) {
            mix ^= out_scratch[o] + 0x9E3779B97F4A7C15ULL + (mix << 6U) + (mix >> 2U);
        }
        uint64_t z = mix;
        z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
        z = z ^ (z >> 31U);
        for (std::size_t w = 0U; w < 6U; ++w) {
            const uint64_t bit = (z >> (w * 9U)) & 1ULL;
            fp.words[w] |= (bit << pr);
        }
    }

    // Words 6..7 (128 bits): structural descriptor.
    const ProgramStats st = p.compute_stats();
    fp.words[6] = (static_cast<uint64_t>(st.live_nodes & 0xFFFFU))
                | (static_cast<uint64_t>(st.max_live_regs & 0xFFFFU) << 16U)
                | (static_cast<uint64_t>(st.critical_path_latency & 0xFFFFU) << 32U)
                | (static_cast<uint64_t>(st.total_rthroughput_x4 & 0xFFFFU) << 48U);

    const uint64_t alu = std::min<uint64_t>(st.port_counts[0], 0xFFFU);
    const uint64_t shf = std::min<uint64_t>(st.port_counts[1], 0xFFFU);
    const uint64_t vec = std::min<uint64_t>(st.port_counts[2], 0xFFFU);
    const uint64_t clm = std::min<uint64_t>(st.port_counts[3], 0xFFFU);
    uint64_t op_sig = 0ULL;
    for (std::size_t k = 0U; k < 16U; ++k) {
        const uint32_t c = st.op_hist[k + 2U]; // skip INPUT/CONST
        if (c > 0U) {
            op_sig |= (1ULL << k);
        }
    }
    fp.words[7] = alu | (shf << 12U) | (vec << 24U) | (clm << 36U) | (op_sig << 48U);
    return fp;
}

ProgramVecIndex::ProgramVecIndex(PopcntBackend backend, std::size_t reserve_count)
    : backend_(backend) {
    fps_.reserve(reserve_count);
    programs_.reserve(reserve_count);
    scores_.reserve(reserve_count);
}

void ProgramVecIndex::clear() noexcept {
    fps_.clear();
    programs_.clear();
    scores_.clear();
}

std::size_t ProgramVecIndex::insert(const Fingerprint512& fp, const Program& prog, double score_cycles) {
    for (std::size_t i = 0U; i < fps_.size(); ++i) {
        if (fps_[i] == fp) {
            if (score_cycles < scores_[i]) {
                programs_[i] = prog;
                scores_[i] = score_cycles;
            }
            return i;
        }
    }
    const std::size_t idx = fps_.size();
    fps_.push_back(fp);
    programs_.push_back(prog);
    scores_.push_back(score_cycles);
    return idx;
}

std::vector<NeighborMatch> ProgramVecIndex::query_knn(const Fingerprint512& query, std::size_t k) const {
    if (fps_.empty() || k == 0U) {
        return {};
    }
    std::vector<NeighborMatch> matches;
    matches.reserve(fps_.size());
    for (std::size_t i = 0U; i < fps_.size(); ++i) {
        const uint32_t d = hamming512_dispatch(query, fps_[i], backend_);
        matches.push_back({i, d, scores_[i]});
    }
    const std::size_t keep = std::min(k, matches.size());
    std::partial_sort(matches.begin(), matches.begin() + static_cast<std::ptrdiff_t>(keep), matches.end(),
        [](const NeighborMatch& lhs, const NeighborMatch& rhs) {
            if (lhs.hamming_distance != rhs.hamming_distance) {
                return lhs.hamming_distance < rhs.hamming_distance;
            }
            if (lhs.score_cycles != rhs.score_cycles) {
                return lhs.score_cycles < rhs.score_cycles;
            }
            return lhs.index < rhs.index;
        });
    matches.resize(keep);
    return matches;
}

} // namespace rudra
