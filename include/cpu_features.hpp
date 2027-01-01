#ifndef RUDRA_CPU_FEATURES_HPP
#define RUDRA_CPU_FEATURES_HPP

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace rudra {

struct CpuCapabilities {
    std::string arch;
    std::string os;
    std::string vendor;
    std::string brand;
    bool has_sse42 = false;
    bool has_popcnt = false;
    bool has_pclmulqdq = false;
    bool has_avx2 = false;
    bool has_avx512f = false;
    bool has_avx512bw = false;
    bool has_avx512vl = false;
    bool has_gfni = false;
    bool has_vpclmulqdq = false;
    bool has_vpopcntdq = false;
    bool has_rdtscp = false;
    bool is_zen4_like = false;
    // ARM64 / Apple Silicon capabilities
    bool has_neon = false;
    bool has_sha3 = false;
    bool has_pmull = false;
    bool has_dit = false;
    std::string active_popcnt_backend;
};

CpuCapabilities detect_cpu_capabilities();
std::string format_cpu_report(const CpuCapabilities& caps);

// Safe hardware cycle timer with rdtscp + lfence serialization and steady_clock fallback.
struct TimerReading {
    uint64_t ticks = 0;
    bool used_rdtscp = false;
};

uint64_t read_tsc_serialized(bool allow_rdtscp) noexcept;
uint64_t read_monotonic_ns() noexcept;

// Optional CPU affinity pinning on Linux (returns true if pinned).
bool pin_current_thread(int core_id);

// Compiler optimization barrier preventing dead-code elimination in benchmarks.
inline void do_not_optimize_u64(uint64_t value) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    asm volatile("" : : "r,m"(value) : "memory");
#else
    volatile uint64_t sink = value;
    (void)sink;
#endif
}

// Deterministic SplitMix64 generator for reproducible seeding across platforms/threads.
struct SplitMix64 {
    uint64_t state;
    explicit constexpr SplitMix64(uint64_t seed) noexcept : state(seed) {}

    constexpr uint64_t next() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31U);
    }

    constexpr uint64_t bounded(uint64_t bound) noexcept {
        if (bound <= 1ULL) {
            return 0ULL;
        }
        return next() % bound;
    }
};

// Pre-allocated 64-byte aligned bump arena for zero hot-loop heap allocations.
class alignas(64) AlignedArena {
public:
    explicit AlignedArena(std::size_t capacity_bytes);
    ~AlignedArena();

    AlignedArena(const AlignedArena&) = delete;
    AlignedArena& operator=(const AlignedArena&) = delete;
    AlignedArena(AlignedArena&& other) noexcept;
    AlignedArena& operator=(AlignedArena&& other) noexcept;

    void reset() noexcept { offset_ = 0; }
    void* allocate(std::size_t bytes, std::size_t alignment = 64) noexcept;

    template <typename T>
    T* alloc_array(std::size_t count) noexcept {
        void* p = allocate(sizeof(T) * count, alignof(T) > 64 ? alignof(T) : 64);
        return static_cast<T*>(p);
    }

    std::size_t capacity() const noexcept { return capacity_; }
    std::size_t used() const noexcept { return offset_; }

private:
    unsigned char* buffer_ = nullptr;
    std::size_t capacity_ = 0;
    std::size_t offset_ = 0;
};

// Portable safe absolute value for int64_t guarding INT64_MIN UB.
uint64_t safe_abs_i64(int64_t v) noexcept;

// Portable exact 64x64->128 widening multiply (wraps __int128 in __extension__ where used).
struct Uint128Parts {
    uint64_t lo = 0;
    uint64_t hi = 0;
};
Uint128Parts mul_u64_wide(uint64_t a, uint64_t b) noexcept;

} // namespace rudra

#endif // RUDRA_CPU_FEATURES_HPP
