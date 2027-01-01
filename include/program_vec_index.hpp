#ifndef RUDRA_PROGRAM_VEC_INDEX_HPP
#define RUDRA_PROGRAM_VEC_INDEX_HPP

#include "cpu_features.hpp"
#include "ir.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <new>
#include <string>
#include <vector>

namespace rudra {

// Stage 2 — BitStrata-Style 512-bit Binary Hamming ANN + Behavioral Fingerprint Archive.
// - Words 0..5 (384 bits): deterministic behavioral sketch evaluated on fixed-seed test inputs.
// - Words 6..7 (128 bits): structural descriptor (op-class histogram, live-reg pressure,
//                          critical-path depth, estimated Zen-4 port utilization).
// Every fingerprint is exactly 64 bytes (1 Zen-4 cache line), aligned to 64-byte boundaries.

struct alignas(64) Fingerprint512 {
    std::array<uint64_t, 8> words{};

    bool operator==(const Fingerprint512& o) const noexcept {
        return words == o.words;
    }
};

static_assert(sizeof(Fingerprint512) == 64U, "Fingerprint512 must be exactly 64 bytes (1 cache line)");
static_assert(alignof(Fingerprint512) == 64U, "Fingerprint512 must be 64-byte aligned");

// Minimal C++20 over-aligned allocator guaranteeing 64-byte base pointer alignment across ABIs.
template <typename T, std::size_t Alignment = 64U>
class AlignedAllocator {
public:
    using value_type = T;
    template <typename U>
    struct rebind {
        using other = AlignedAllocator<U, Alignment>;
    };
    static_assert(Alignment >= alignof(T), "Alignment must be >= alignof(T)");
    static_assert((Alignment & (Alignment - 1U)) == 0U, "Alignment must be a power of two");

    AlignedAllocator() noexcept = default;
    template <typename U>
    constexpr AlignedAllocator(const AlignedAllocator<U, Alignment>&) noexcept {}

    [[nodiscard]] T* allocate(std::size_t n) {
        if (n == 0U) return nullptr;
        if (n > std::numeric_limits<std::size_t>::max() / sizeof(T)) {
            throw std::bad_alloc();
        }
        void* p = ::operator new(n * sizeof(T), std::align_val_t{Alignment});
        return static_cast<T*>(p);
    }

    void deallocate(T* p, std::size_t) noexcept {
        if (p != nullptr) {
            ::operator delete(p, std::align_val_t{Alignment});
        }
    }

    template <typename U>
    bool operator==(const AlignedAllocator<U, Alignment>&) const noexcept { return true; }
    template <typename U>
    bool operator!=(const AlignedAllocator<U, Alignment>&) const noexcept { return false; }
};

using AlignedFp512Vec = std::vector<Fingerprint512, AlignedAllocator<Fingerprint512, 64U>>;

struct NeighborMatch {
    std::size_t index = 0;
    uint32_t hamming_distance = 0;
    double score_cycles = 0.0;
};

// Lightweight exact ANN match with deterministic tie-breaking on (hamming_dist, program_id).
struct AnnMatch {
    uint32_t hamming_dist = std::numeric_limits<uint32_t>::max();
    uint32_t program_id = std::numeric_limits<uint32_t>::max();

    bool operator<(const AnnMatch& o) const noexcept {
        if (hamming_dist != o.hamming_dist) return hamming_dist < o.hamming_dist;
        return program_id < o.program_id;
    }
    bool operator==(const AnnMatch& o) const noexcept {
        return hamming_dist == o.hamming_dist && program_id == o.program_id;
    }
};

// Dual-cacheline alignas(128) zero-allocation scratch heap per thread (prevents Zen-4 false sharing).
struct alignas(128) TopKScratch {
    static constexpr std::size_t kMaxStackK = 64U;
    std::array<AnnMatch, kMaxStackK> heap{};
    std::size_t size = 0U;
    std::size_t cap = 0U;

    void reset(std::size_t k) noexcept {
        size = 0U;
        cap = (k > kMaxStackK) ? kMaxStackK : k;
    }

    // Maintain a binary max-heap ordered by (hamming_dist, program_id) so worst item is heap[0].
    inline void push(uint32_t dist, uint32_t pid) noexcept {
        if (cap == 0U) return;
        const AnnMatch cand{dist, pid};
        if (size < cap) {
            std::size_t i = size++;
            heap[i] = cand;
            while (i > 0U) {
                const std::size_t parent = (i - 1U) >> 1U;
                if (heap[parent] < heap[i]) {
                    const AnnMatch tmp = heap[parent];
                    heap[parent] = heap[i];
                    heap[i] = tmp;
                    i = parent;
                } else {
                    break;
                }
            }
            return;
        }
        // Only insert if strictly better than the worst element at root.
        if (!(cand < heap[0])) return;
        heap[0] = cand;
        std::size_t i = 0U;
        while (true) {
            const std::size_t left = (i << 1U) + 1U;
            const std::size_t right = left + 1U;
            std::size_t largest = i;
            if (left < size && heap[largest] < heap[left]) largest = left;
            if (right < size && heap[largest] < heap[right]) largest = right;
            if (largest == i) break;
            const AnnMatch tmp = heap[i];
            heap[i] = heap[largest];
            heap[largest] = tmp;
            i = largest;
        }
    }

    // Sort in-place ascending by (hamming_dist, program_id) using insertion sort (K <= 64).
    void sort_ascending() noexcept {
        for (std::size_t i = 1U; i < size; ++i) {
            const AnnMatch key = heap[i];
            std::size_t j = i;
            while (j > 0U && key < heap[j - 1U]) {
                heap[j] = heap[j - 1U];
                --j;
            }
            heap[j] = key;
        }
    }
};

static_assert(alignof(TopKScratch) == 128U, "TopKScratch must be dual-cacheline 128-byte aligned");

enum class PopcntBackend : uint8_t {
    SCALAR_FALLBACK = 0,
    AVX2 = 1,
    AVX512_VPOPCNTDQ = 2,
    ARM64_NEON_VCNT = 3
};

PopcntBackend select_popcnt_backend(const CpuCapabilities& caps) noexcept;
const char* popcnt_backend_name(PopcntBackend b) noexcept;

// Runtime SIMD probes (zero SIGILL risk on older CPUs or portable builds).
bool runtime_supports_avx512_vpopcntdq() noexcept;
bool runtime_supports_avx2() noexcept;

// Compute exact Hamming distance between two 512-bit fingerprints using selected backend.
uint32_t hamming512_portable(const Fingerprint512& a, const Fingerprint512& b) noexcept;
uint32_t hamming512_avx2(const Fingerprint512& a, const Fingerprint512& b) noexcept;
uint32_t hamming512_avx512(const Fingerprint512& a, const Fingerprint512& b) noexcept;
uint32_t hamming512_neon(const Fingerprint512& a, const Fingerprint512& b) noexcept;
uint32_t hamming512_dispatch(const Fingerprint512& a, const Fingerprint512& b, PopcntBackend backend) noexcept;

// BitStrata-style flat, alignas(64)-aligned 512-bit binary Hamming ANN index.
// Zero per-query heap allocations via caller-provided TopKScratch.
class FlatHammingAnnIndex {
public:
    explicit FlatHammingAnnIndex(std::size_t reserve_count = 0U);

    void clear() noexcept { fps_.clear(); }
    void reserve(std::size_t n) { fps_.reserve(n); }
    void push_back(const Fingerprint512& fp) { fps_.push_back(fp); }
    void resize(std::size_t n) { fps_.resize(n); }

    std::size_t size() const noexcept { return fps_.size(); }
    std::size_t bytes() const noexcept { return fps_.size() * sizeof(Fingerprint512); }
    bool is_aligned_64() const noexcept {
        return fps_.empty() || ((reinterpret_cast<std::uintptr_t>(fps_.data()) & 63U) == 0U);
    }
    const Fingerprint512* data() const noexcept { return fps_.data(); }
    Fingerprint512* data() noexcept { return fps_.data(); }
    const Fingerprint512& operator[](std::size_t idx) const noexcept { return fps_[idx]; }

    // Zero-allocation exact top-K scan using caller-owned alignas(128) scratch heap.
    void query_top_k(
        const Fingerprint512& query,
        std::size_t k,
        PopcntBackend backend,
        TopKScratch& scratch) const noexcept;

    // Deterministic parallel batch query (OpenMP across queries; per-thread alignas(128) scratch).
    // Results are stored in out_matches[q * k + rank], bit-exact across 1T/2T/8T.
    void query_batch_parallel(
        const Fingerprint512* queries,
        std::size_t num_queries,
        std::size_t k,
        PopcntBackend backend,
        uint32_t threads,
        std::vector<AnnMatch>& out_matches) const;

private:
    AlignedFp512Vec fps_;
};

// Linux /proc/self/status memory footprint helper (returns false if unavailable).
struct ProcMemInfo {
    bool available = false;
    double vm_rss_mib = -1.0;
    double vm_hwm_mib = -1.0;
};

ProcMemInfo read_proc_self_mem() noexcept;

struct AnnBenchReport {
    std::size_t archive_states = 50000U;
    std::size_t table_bytes = 0U;
    std::size_t num_queries = 256U;
    std::size_t top_k = 10U;
    uint32_t omp_threads = 1U;
    uint64_t seed = 0x5CE92026ULL;
    bool aligned_64_ok = false;
    std::string simd_backend;
    std::string scalar_backend = "portable-std-popcount";
    double recall_at_10 = 0.0;
    bool exact_match_simd_vs_scalar = false;
    bool exact_match_omp_vs_scalar = false;
    double scalar_qps = 0.0;
    double simd_qps = 0.0;
    double simd_speedup = 1.0;
    double avg_query_us = 0.0;
    double scalar_avg_query_us = 0.0;
    double omp_simd_qps = 0.0;
    double omp_avg_query_us = 0.0;
    double omp_speedup_vs_scalar = 1.0;
    bool mem_info_available = false;
    double vm_rss_mib = -1.0;
    double vm_hwm_mib = -1.0;
};

// Run honest 50,000-state 512-bit Hamming ANN top-10 benchmark with exact recall@10 proof.
AnnBenchReport run_ann_50k_benchmark(
    const CpuCapabilities& caps,
    uint32_t threads = 4U,
    uint64_t seed = 0x5CE92026ULL,
    std::size_t archive_states = 50000U,
    std::size_t num_queries = 256U,
    std::size_t top_k = 10U);

// Fixed-seed behavioral test probe set for fingerprinting.
struct ProbeSuite {
    uint32_t num_inputs = 1;
    uint8_t bit_width = 64;
    std::vector<uint64_t> flat_inputs; // num_probes * num_inputs
    uint32_t num_probes = 64;

    static ProbeSuite generate(uint32_t num_inputs, uint8_t bit_width, uint64_t seed, uint32_t num_probes = 64);
};

// Encode a candidate program into a 512-bit fingerprint (zero heap alloc with workspace).
Fingerprint512 compute_fingerprint512(
    const Program& p,
    const ProbeSuite& probes,
    uint64_t* eval_scratch,
    uint64_t* out_scratch) noexcept;

// Cache-friendly archive storing 64-byte-aligned 512-bit fingerprints and program snapshots.
class ProgramVecIndex {
public:
    explicit ProgramVecIndex(PopcntBackend backend = PopcntBackend::SCALAR_FALLBACK, std::size_t reserve_count = 256);

    void clear() noexcept;
    std::size_t size() const noexcept { return fps_.size(); }
    bool is_aligned_64() const noexcept {
        return fps_.empty() || ((reinterpret_cast<std::uintptr_t>(fps_.data()) & 63U) == 0U);
    }
    PopcntBackend backend() const noexcept { return backend_; }

    // Insert or update if exact fingerprint isn't already present (or has better cost).
    std::size_t insert(const Fingerprint512& fp, const Program& prog, double score_cycles);

    // Retrieve top-K nearest neighbors by 512-bit Hamming distance (zero-alloc scan fast path).
    std::vector<NeighborMatch> query_knn(const Fingerprint512& query, std::size_t k) const;

    const Program& program_at(std::size_t idx) const { return programs_[idx]; }
    const Fingerprint512& fingerprint_at(std::size_t idx) const { return fps_[idx]; }
    double score_at(std::size_t idx) const { return scores_[idx]; }

private:
    PopcntBackend backend_ = PopcntBackend::SCALAR_FALLBACK;
    AlignedFp512Vec fps_;
    std::vector<Program> programs_;
    std::vector<double> scores_;
};

} // namespace rudra

#endif // RUDRA_PROGRAM_VEC_INDEX_HPP
