#include "cpu_features.hpp"

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <new>
#include <sstream>

#if defined(__linux__)
#include <pthread.h>
#include <sched.h>
#if defined(__aarch64__) || defined(__arm64__)
#include <sys/auxv.h>
#if __has_include(<asm/hwcap.h>)
#include <asm/hwcap.h>
#endif
#endif
#endif

#if defined(__APPLE__)
#include <sys/sysctl.h>
#endif

#if defined(__x86_64__) || defined(_M_X64)
#include <cpuid.h>
#endif

namespace rudra {

namespace {

std::string read_cpuinfo_field(const char* key) {
    std::ifstream ifs("/proc/cpuinfo");
    if (!ifs.is_open()) {
        return {};
    }
    std::string line;
    const std::string prefix(key);
    while (std::getline(ifs, line)) {
        if (line.rfind(prefix, 0) == 0) {
            const auto pos = line.find(':');
            if (pos != std::string::npos) {
                std::string val = line.substr(pos + 1);
                const auto first = val.find_first_not_of(" \t");
                if (first != std::string::npos) {
                    return val.substr(first);
                }
            }
        }
    }
    return {};
}

#if defined(__APPLE__)
std::string read_sysctl_string(const char* name) {
    std::size_t len = 0;
    if (sysctlbyname(name, nullptr, &len, nullptr, 0) != 0 || len == 0) {
        return {};
    }
    std::string buf(len, '\0');
    if (sysctlbyname(name, buf.data(), &len, nullptr, 0) != 0) {
        return {};
    }
    while (!buf.empty() && (buf.back() == '\0' || buf.back() == '\n' || buf.back() == '\r')) {
        buf.pop_back();
    }
    return buf;
}

bool read_sysctl_bool(const char* name) noexcept {
    int val = 0;
    std::size_t len = sizeof(val);
    if (sysctlbyname(name, &val, &len, nullptr, 0) != 0) {
        return false;
    }
    return val != 0;
}
#endif

#if defined(PORTABLE) && (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
uint64_t read_xcr0_u64() noexcept {
    uint32_t eax = 0U;
    uint32_t edx = 0U;
    // xgetbv with ECX=0 (XCR0)
    asm volatile(".byte 0x0f, 0x01, 0xd0" : "=a"(eax), "=d"(edx) : "c"(0U));
    return (static_cast<uint64_t>(edx) << 32U) | static_cast<uint64_t>(eax);
}

bool os_supports_avx_state(bool require_zmm) noexcept {
    unsigned int eax = 0U;
    unsigned int ebx = 0U;
    unsigned int ecx = 0U;
    unsigned int edx = 0U;
    if (!__get_cpuid(1U, &eax, &ebx, &ecx, &edx)) {
        return false;
    }
    const bool osxsave = ((ecx & (1U << 27U)) != 0U);
    if (!osxsave) {
        return false;
    }
    const uint64_t xcr0 = read_xcr0_u64();
    const uint64_t mask = require_zmm ? 0xE6ULL : 0x6ULL;
    return (xcr0 & mask) == mask;
}
#endif

#if defined(PORTABLE) && (defined(__x86_64__) || defined(_M_X64))
bool cpuinfo_has_flag(const char* flag) {
    std::ifstream ifs("/proc/cpuinfo");
    if (!ifs.is_open()) {
        return false;
    }
    std::string line;
    while (std::getline(ifs, line)) {
        if (line.rfind("flags", 0) == 0) {
            const auto pos = line.find(':');
            if (pos == std::string::npos) {
                continue;
            }
            std::istringstream iss(line.substr(pos + 1));
            std::string tok;
            while (iss >> tok) {
                if (tok == flag) {
                    return true;
                }
            }
            break;
        }
    }
    return false;
}
#endif

} // namespace

CpuCapabilities detect_cpu_capabilities() {
    CpuCapabilities caps;

#if defined(__x86_64__) || defined(_M_X64)
    caps.arch = "x86_64";
#elif defined(__aarch64__) || defined(__arm64__)
    caps.arch = "arm64";
#else
    caps.arch = "generic";
#endif

#if defined(__linux__)
    caps.os = "linux";
#elif defined(__APPLE__)
    caps.os = "macos";
#else
    caps.os = "other";
#endif

    caps.vendor = read_cpuinfo_field("vendor_id");
    caps.brand = read_cpuinfo_field("model name");

#if defined(__APPLE__)
    if (caps.brand.empty()) {
        caps.brand = read_sysctl_string("machdep.cpu.brand_string");
    }
    if (caps.vendor.empty() && caps.arch == "arm64") {
        caps.vendor = "Apple";
    }
#endif

#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
    unsigned int eax = 0;
    unsigned int ebx = 0;
    unsigned int ecx = 0;
    unsigned int edx = 0;

    if (__get_cpuid(0, &eax, &ebx, &ecx, &edx)) {
        char vbuf[13];
        std::memcpy(vbuf, &ebx, 4);
        std::memcpy(vbuf + 4, &edx, 4);
        std::memcpy(vbuf + 8, &ecx, 4);
        vbuf[12] = '\0';
        caps.vendor = vbuf;
    }

    if (caps.brand.empty()) {
        unsigned int max_ext = 0;
        if (__get_cpuid(0x80000000U, &max_ext, &ebx, &ecx, &edx) && max_ext >= 0x80000004U) {
            char bbuf[49];
            std::memset(bbuf, 0, sizeof(bbuf));
            unsigned int regs[4] = {0, 0, 0, 0};
            for (unsigned int i = 0; i < 3; ++i) {
                __get_cpuid(0x80000002U + i, &regs[0], &regs[1], &regs[2], &regs[3]);
                std::memcpy(bbuf + i * 16, regs, 16);
            }
            std::string s(bbuf);
            const auto first = s.find_first_not_of(' ');
            const auto last = s.find_last_not_of(" \t\r\n");
            if (first != std::string::npos && last != std::string::npos) {
                caps.brand = s.substr(first, last - first + 1);
            }
        }
    }

    // Safe runtime CPU feature dispatch via __builtin_cpu_supports (guarded for PORTABLE).
#if !defined(PORTABLE)
    __builtin_cpu_init();
    caps.has_sse42 = (__builtin_cpu_supports("sse4.2") != 0);
    caps.has_popcnt = (__builtin_cpu_supports("popcnt") != 0);
    caps.has_pclmulqdq = (__builtin_cpu_supports("pclmul") != 0);
    caps.has_avx2 = (__builtin_cpu_supports("avx2") != 0);
    caps.has_avx512f = (__builtin_cpu_supports("avx512f") != 0);
    caps.has_avx512bw = (__builtin_cpu_supports("avx512bw") != 0);
    caps.has_avx512vl = (__builtin_cpu_supports("avx512vl") != 0);
    caps.has_gfni = (__builtin_cpu_supports("gfni") != 0);
    caps.has_vpclmulqdq = (__builtin_cpu_supports("vpclmulqdq") != 0);
    caps.has_vpopcntdq = (__builtin_cpu_supports("avx512vpopcntdq") != 0);
#else
    const bool os_ymm_ok = os_supports_avx_state(false);
    const bool os_zmm_ok = os_supports_avx_state(true);
    caps.has_sse42 = cpuinfo_has_flag("sse4_2");
    caps.has_popcnt = cpuinfo_has_flag("popcnt");
    caps.has_pclmulqdq = cpuinfo_has_flag("pclmulqdq");
    caps.has_avx2 = os_ymm_ok && cpuinfo_has_flag("avx2");
    caps.has_avx512f = os_zmm_ok && cpuinfo_has_flag("avx512f");
    caps.has_avx512bw = os_zmm_ok && cpuinfo_has_flag("avx512bw");
    caps.has_avx512vl = os_zmm_ok && cpuinfo_has_flag("avx512vl");
    caps.has_gfni = os_ymm_ok && cpuinfo_has_flag("gfni");
    caps.has_vpclmulqdq = os_ymm_ok && cpuinfo_has_flag("vpclmulqdq");
    caps.has_vpopcntdq = os_zmm_ok && cpuinfo_has_flag("avx512_vpopcntdq");
#endif

    // Check RDTSCP support via extended CPUID leaf 0x80000001 EDX bit 27.
    unsigned int ext_eax = 0;
    unsigned int ext_ebx = 0;
    unsigned int ext_ecx = 0;
    unsigned int ext_edx = 0;
    if (__get_cpuid(0x80000001U, &ext_eax, &ext_ebx, &ext_ecx, &ext_edx)) {
        caps.has_rdtscp = ((ext_edx & (1U << 27U)) != 0U);
    }
#elif defined(__aarch64__) || defined(__arm64__)
#if defined(__linux__)
    const unsigned long hwcap = getauxval(AT_HWCAP);
#ifdef HWCAP_ASIMD
    caps.has_neon = (hwcap & HWCAP_ASIMD) != 0UL;
#else
    caps.has_neon = (hwcap & (1UL << 1U)) != 0UL;
#endif
#ifdef HWCAP_PMULL
    caps.has_pmull = (hwcap & HWCAP_PMULL) != 0UL;
#else
    caps.has_pmull = (hwcap & (1UL << 4U)) != 0UL;
#endif
#ifdef HWCAP_SHA3
    caps.has_sha3 = (hwcap & HWCAP_SHA3) != 0UL;
#else
    caps.has_sha3 = (hwcap & (1UL << 17U)) != 0UL;
#endif
#ifdef HWCAP_DIT
    caps.has_dit = (hwcap & HWCAP_DIT) != 0UL;
#else
    caps.has_dit = (hwcap & (1UL << 24U)) != 0UL;
#endif
    if (caps.vendor.empty()) {
        caps.vendor = read_cpuinfo_field("CPU implementer");
    }
    if (caps.brand.empty()) {
        caps.brand = read_cpuinfo_field("Hardware");
    }
#elif defined(__APPLE__)
    caps.has_neon = read_sysctl_bool("hw.optional.neon") || true;
    caps.has_sha3 = read_sysctl_bool("hw.optional.arm.FEAT_SHA3");
    caps.has_pmull = read_sysctl_bool("hw.optional.arm.FEAT_PMULL");
    caps.has_dit = read_sysctl_bool("hw.optional.arm.FEAT_DIT");
#endif
    caps.has_rdtscp = true; // ARMv8 CNTVCT_EL0 architectural counter
#endif

    if (caps.vendor.empty()) {
        caps.vendor = "Unknown";
    }
    if (caps.brand.empty()) {
        caps.brand = "Unknown " + caps.arch + " CPU";
    }

    caps.is_zen4_like = (caps.vendor == "AuthenticAMD") && caps.has_avx512f && caps.has_gfni;

#if defined(PORTABLE)
    caps.active_popcnt_backend = "portable-std-popcount (PORTABLE=1 build)";
#elif defined(__aarch64__) || defined(__arm64__)
    if (caps.has_neon) {
        caps.active_popcnt_backend = "arm64-neon-vcnt";
    } else {
        caps.active_popcnt_backend = "portable-std-popcount";
    }
#else
    if (caps.has_avx512f && caps.has_vpopcntdq) {
        caps.active_popcnt_backend = "avx512-vpopcntdq";
    } else if (caps.has_avx2) {
        caps.active_popcnt_backend = "avx2-pext-lut";
    } else {
        caps.active_popcnt_backend = "portable-std-popcount";
    }
#endif
    return caps;
}

std::string format_cpu_report(const CpuCapabilities& caps) {
    std::ostringstream oss;
    oss << "=== Rudra-Superopt CPU SIMD Capabilities ===\n";
    oss << "  Arch / OS       : " << caps.arch << " / " << caps.os << "\n";
    oss << "  Vendor          : " << caps.vendor << "\n";
    oss << "  Model           : " << caps.brand << "\n";
    if (caps.arch == "arm64") {
        oss << "  NEON (ASIMD)    : " << (caps.has_neon ? "YES" : "NO") << "\n";
        oss << "  FEAT_SHA3       : " << (caps.has_sha3 ? "YES" : "NO") << "\n";
        oss << "  FEAT_PMULL      : " << (caps.has_pmull ? "YES" : "NO") << "\n";
        oss << "  FEAT_DIT        : " << (caps.has_dit ? "YES" : "NO") << "\n";
        oss << "  CNTVCT_EL0      : " << (caps.has_rdtscp ? "YES" : "NO") << "\n";
    } else {
        oss << "  AVX2            : " << (caps.has_avx2 ? "YES" : "NO") << "\n";
        oss << "  AVX-512F        : " << (caps.has_avx512f ? "YES" : "NO") << "\n";
        oss << "  AVX-512BW/VL    : " << ((caps.has_avx512bw && caps.has_avx512vl) ? "YES" : "NO") << "\n";
        oss << "  GFNI            : " << (caps.has_gfni ? "YES" : "NO") << "\n";
        oss << "  VPCLMULQDQ      : " << (caps.has_vpclmulqdq ? "YES" : "NO") << "\n";
        oss << "  VPOPCNTDQ       : " << (caps.has_vpopcntdq ? "YES" : "NO") << "\n";
        oss << "  RDTSCP          : " << (caps.has_rdtscp ? "YES" : "NO") << "\n";
        oss << "  Zen-4 Class     : " << (caps.is_zen4_like ? "YES (AuthenticAMD+AVX512+GFNI)" : "NO (non-Zen4 host)") << "\n";
    }
    oss << "  Popcnt Backend  : " << caps.active_popcnt_backend << "\n";
    return oss.str();
}

uint64_t read_monotonic_ns() noexcept {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
}

uint64_t read_tsc_serialized(bool allow_rdtscp) noexcept {
#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
    if (allow_rdtscp) {
        unsigned int lo = 0;
        unsigned int hi = 0;
        unsigned int aux = 0;
        asm volatile("lfence\n\t"
                     "rdtscp\n\t"
                     "lfence"
                     : "=a"(lo), "=d"(hi), "=c"(aux)
                     :
                     : "memory");
        return (static_cast<uint64_t>(hi) << 32U) | static_cast<uint64_t>(lo);
    }
#elif (defined(__aarch64__) || defined(__arm64__)) && (defined(__GNUC__) || defined(__clang__))
    if (allow_rdtscp) {
        uint64_t cnt = 0ULL;
        asm volatile("isb\n\t"
                     "mrs %0, cntvct_el0\n\t"
                     "isb"
                     : "=r"(cnt)
                     :
                     : "memory");
        return cnt;
    }
#else
    (void)allow_rdtscp;
#endif
    return read_monotonic_ns();
}

bool pin_current_thread(int core_id) {
#if defined(__linux__)
    if (core_id < 0 || core_id >= CPU_SETSIZE) {
        return false;
    }
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(core_id, &set);
    return pthread_setaffinity_np(pthread_self(), sizeof(set), &set) == 0;
#else
    (void)core_id;
    return false;
#endif
}

AlignedArena::AlignedArena(std::size_t capacity_bytes) {
    if (capacity_bytes > std::numeric_limits<std::size_t>::max() - 63U) {
        throw std::bad_alloc();
    }
    const std::size_t aligned_cap = (capacity_bytes + 63U) & ~static_cast<std::size_t>(63U);
    if (aligned_cap == 0U) {
        return;
    }
    void* mem = nullptr;
#if defined(_POSIX_VERSION) || defined(__linux__)
    if (posix_memalign(&mem, 64U, aligned_cap) != 0) {
        mem = nullptr;
    }
#else
    mem = std::aligned_alloc(64U, aligned_cap);
#endif
    if (!mem) {
        throw std::bad_alloc();
    }
    buffer_ = static_cast<unsigned char*>(mem);
    capacity_ = aligned_cap;
    offset_ = 0U;
}

AlignedArena::~AlignedArena() {
    std::free(buffer_);
    buffer_ = nullptr;
    capacity_ = 0U;
    offset_ = 0U;
}

AlignedArena::AlignedArena(AlignedArena&& other) noexcept
    : buffer_(other.buffer_), capacity_(other.capacity_), offset_(other.offset_) {
    other.buffer_ = nullptr;
    other.capacity_ = 0U;
    other.offset_ = 0U;
}

AlignedArena& AlignedArena::operator=(AlignedArena&& other) noexcept {
    if (this != &other) {
        std::free(buffer_);
        buffer_ = other.buffer_;
        capacity_ = other.capacity_;
        offset_ = other.offset_;
        other.buffer_ = nullptr;
        other.capacity_ = 0U;
        other.offset_ = 0U;
    }
    return *this;
}

void* AlignedArena::allocate(std::size_t bytes, std::size_t alignment) noexcept {
    if (alignment == 0U || (alignment & (alignment - 1U)) != 0U) {
        alignment = 64U;
    }
    const std::size_t mask = alignment - 1U;
    const std::size_t aligned_off = (offset_ + mask) & ~mask;
    if (aligned_off > capacity_ || bytes > (capacity_ - aligned_off)) {
        return nullptr;
    }
    void* ptr = buffer_ + aligned_off;
    offset_ = aligned_off + bytes;
    return ptr;
}

uint64_t safe_abs_i64(int64_t v) noexcept {
    if (v >= 0) {
        return static_cast<uint64_t>(v);
    }
    if (v == std::numeric_limits<int64_t>::min()) {
        return static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1ULL;
    }
    return static_cast<uint64_t>(-v);
}

Uint128Parts mul_u64_wide(uint64_t a, uint64_t b) noexcept {
    Uint128Parts res;
#if defined(__SIZEOF_INT128__) && (defined(__GNUC__) || defined(__clang__))
    __extension__ typedef unsigned __int128 u128_t;
    const u128_t prod = static_cast<u128_t>(a) * static_cast<u128_t>(b);
    res.lo = static_cast<uint64_t>(prod);
    res.hi = static_cast<uint64_t>(prod >> 64U);
#else
    const uint64_t a0 = a & 0xFFFFFFFFULL;
    const uint64_t a1 = a >> 32U;
    const uint64_t b0 = b & 0xFFFFFFFFULL;
    const uint64_t b1 = b >> 32U;
    const uint64_t p0 = a0 * b0;
    const uint64_t p1 = a0 * b1;
    const uint64_t p2 = a1 * b0;
    const uint64_t p3 = a1 * b1;
    const uint64_t mid = (p0 >> 32U) + (p1 & 0xFFFFFFFFULL) + (p2 & 0xFFFFFFFFULL);
    res.lo = (p0 & 0xFFFFFFFFULL) | (mid << 32U);
    res.hi = p3 + (p1 >> 32U) + (p2 >> 32U) + (mid >> 32U);
#endif
    return res;
}

} // namespace rudra
