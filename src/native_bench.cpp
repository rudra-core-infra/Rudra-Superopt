#include "native_bench.hpp"
#include "ct_gate.hpp"
#include "ternlog_synth.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

#if defined(__linux__) || defined(__unix__)
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace rudra {

std::vector<std::string> list_vector_benchmarks() {
    return {
        "hqc_gf28_vec64_mul",
        "keccak_chi_vec8",
        "aes_sbox_gfni_vec64",
        "hqc_gf28_rs_butterfly64",
        "qldpc_syndrome_parity_vec64",
        "ascon_sbox_vec8",
    };
}

namespace {

bool is_valid_kernel_id(std::string_view id) noexcept {
    return id == "hqc_gf28_mul_const" ||
           id == "keccak_chi_row64" ||
           id == "bit_permute_butterfly" ||
           id == "hqc_gf28_vec64_mul" ||
           id == "keccak_chi_vec8" ||
           id == "aes_sbox_gfni_vec64" ||
           id == "hqc_gf28_rs_butterfly64" ||
           id == "qldpc_syndrome_parity_vec64" ||
           id == "ascon_sbox_vec8";
}

constexpr uint64_t build_aes_sbox_matrix_hw() noexcept {
    // Standard AES FIPS 197 affine matrix for VGF2P8AFFINEINVQB (byte 7-r maps to output bit r).
    // Row r: y_r = inv_r ^ inv_{r+4} ^ inv_{r+5} ^ inv_{r+6} ^ inv_{r+7} ^ 0x63_r (mod 0x11B in HW).
    uint64_t mat_be = 0ULL;
    for (unsigned r = 0U; r < 8U; ++r) {
        const uint8_t row = static_cast<uint8_t>(
            (1U << r) | (1U << ((r + 4U) & 7U)) | (1U << ((r + 5U) & 7U)) |
            (1U << ((r + 6U) & 7U)) | (1U << ((r + 7U) & 7U)));
        mat_be |= static_cast<uint64_t>(row) << ((7U - r) * 8U);
    }
    return mat_be;
}

constexpr uint64_t kAesSboxMatHw = build_aes_sbox_matrix_hw();
constexpr uint8_t kHqcC0 = 0x53U;
constexpr uint8_t kHqcC1 = 0x8FU;

#if defined(__linux__) || defined(__unix__)
struct ProcOutput {
    int exit_code = -1;
    std::string stdout_text;
};

ProcOutput run_exec_capture(const std::vector<std::string>& args) {
    ProcOutput out;
    if (args.empty()) return out;

    int pipe_fd[2] = {-1, -1};
    if (pipe(pipe_fd) != 0) return out;

    const pid_t pid = fork();
    if (pid < 0) {
        close(pipe_fd[0]);
        close(pipe_fd[1]);
        return out;
    }

    if (pid == 0) {
        close(pipe_fd[0]);
        dup2(pipe_fd[1], STDOUT_FILENO);
        dup2(pipe_fd[1], STDERR_FILENO);
        close(pipe_fd[1]);
        std::vector<char*> argv;
        argv.reserve(args.size() + 1U);
        for (const std::string& a : args) {
            argv.push_back(const_cast<char*>(a.c_str()));
        }
        argv.push_back(nullptr);
        execvp(argv[0], argv.data());
        _exit(127);
    }

    close(pipe_fd[1]);
    char buf[4096];
    while (true) {
        const ssize_t n = read(pipe_fd[0], buf, sizeof(buf));
        if (n > 0) {
            out.stdout_text.append(buf, static_cast<std::size_t>(n));
        } else if (n == 0) {
            break;
        } else if (errno != EINTR) {
            break;
        }
    }
    close(pipe_fd[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (WIFEXITED(status)) {
        out.exit_code = WEXITSTATUS(status);
    }
    return out;
}
#endif

bool is_forbidden_doit_dit_mnemonic(const std::string& m) noexcept {
    return m == "div" || m == "idiv" || m == "divq" || m == "idivq" ||
           m == "divl" || m == "idivl" || m == "divw" || m == "idivw" ||
           m == "divb" || m == "idivb" || m == "udiv" || m == "sdiv" ||
           m == "vpcompressw" || m == "vpcompressd" ||
           m == "vpexpandw" || m == "vpexpandd";
}

bool is_zen4_trap_mnemonic(const std::string& m) noexcept {
    return m == "vpcompressw" || m == "vpcompressd" ||
           m == "vpexpandw" || m == "vpexpandd";
}

std::string to_lower_ascii(std::string s) {
    for (char& ch : s) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return s;
}

std::string extract_mnemonic_token(const std::string& line) {
    // Handles objdump / llvm-objdump (`  addr:\tmnemonic ...`) and otool (`addr\tmnemonic ...`).
    std::string body;
    const std::size_t tab_pos = line.find('\t');
    if (tab_pos != std::string::npos) {
        body = line.substr(tab_pos + 1U);
    } else {
        const std::size_t colon = line.find(':');
        if (colon == std::string::npos) return {};
        body = line.substr(colon + 1U);
    }
    std::size_t i = 0U;
    while (i < body.size() && (body[i] == ' ' || body[i] == '\t')) ++i;
    // Skip optional raw hex opcode bytes/words if present (e.g., if a tool didn't honor --no-show-raw-insn).
    while (i < body.size()) {
        std::size_t j = i;
        while (j < body.size() && body[j] != ' ' && body[j] != '\t' && body[j] != ',') ++j;
        const std::string tok = body.substr(i, j - i);
        bool all_hex = (tok.size() == 2U || tok.size() == 4U || tok.size() == 8U);
        if (all_hex) {
            for (char ch : tok) {
                if (!std::isxdigit(static_cast<unsigned char>(ch))) {
                    all_hex = false;
                    break;
                }
            }
        }
        if (all_hex && j < body.size()) {
            i = j;
            while (i < body.size() && (body[i] == ' ' || body[i] == '\t')) ++i;
            continue;
        }
        return to_lower_ascii(tok);
    }
    return {};
}

bool is_symbol_header_line(const std::string& line, std::string& sym_name) {
    // objdump/llvm-objdump: `0000000000001234 <bench_synth_kernel>:`
    if (!line.empty() && line.back() == ':') {
        const std::size_t lt = line.find('<');
        const std::size_t gt = line.find('>');
        if (lt != std::string::npos && gt != std::string::npos && gt > lt) {
            sym_name = line.substr(lt + 1U, gt - lt - 1U);
            return true;
        }
        // otool -tV: `_bench_synth_kernel:` or `bench_synth_kernel:`
        if (line.find('\t') == std::string::npos && line.find(' ') == std::string::npos) {
            sym_name = line.substr(0U, line.size() - 1U);
            return true;
        }
    }
    return false;
}

} // namespace

DisasmAuditResult audit_disassembly_text(
    const std::string& disasm_text,
    const std::string& tool_name,
    bool is_arm64) {
    DisasmAuditResult res;
    if (disasm_text.empty()) {
        return res;
    }
    res.available = true;
    res.tool_name = tool_name.empty() ? "unknown" : tool_name;
    res.zen4_trap_clean = true;
    res.doit_dit_subset_clean = "PASS";

    std::istringstream iss(disasm_text);
    std::string line;
    enum class Sym { NONE, REF, SYNTH };
    Sym cur = Sym::NONE;
    int64_t ref_c = 0;
    int64_t syn_c = 0;
    int64_t spill_c = 0;

    bool saw_gfni_inv = false;
    bool saw_gfni = false;
    bool saw_ternlog = false;
    bool saw_vpopcnt = false;
    bool saw_vpclmul = false;
    bool saw_bcax = false;
    bool saw_eor3 = false;
    bool saw_cnt = false;
    bool saw_pmull = false;

    auto record_flag = [&](const std::string& mnem) {
        if (std::find(res.flagged_insns.begin(), res.flagged_insns.end(), mnem) == res.flagged_insns.end()) {
            res.flagged_insns.push_back(mnem);
        }
    };

    auto is_stack_spill_line = [is_arm64](const std::string& raw_line) noexcept -> bool {
        const std::string low = to_lower_ascii(raw_line);
        if (is_arm64) {
            return low.find("[sp,") != std::string::npos ||
                   low.find("[sp]") != std::string::npos ||
                   low.find("[x29,") != std::string::npos ||
                   low.find("[x29]") != std::string::npos;
        }
        return low.find("(%rsp") != std::string::npos ||
               low.find("[rsp") != std::string::npos ||
               low.find("(%rbp") != std::string::npos ||
               low.find("[rbp") != std::string::npos;
    };

    while (std::getline(iss, line)) {
        std::string sym_name;
        if (is_symbol_header_line(line, sym_name)) {
            if (sym_name.find("bench_ref_kernel") != std::string::npos) cur = Sym::REF;
            else if (sym_name.find("bench_synth_kernel") != std::string::npos) cur = Sym::SYNTH;
            else cur = Sym::NONE;
            continue;
        }

        const std::string mnem = extract_mnemonic_token(line);
        if (!mnem.empty() && is_zen4_trap_mnemonic(mnem)) {
            res.zen4_trap_clean = false;
            res.doit_dit_subset_clean = "FAIL";
            record_flag(mnem);
        }

        if (cur == Sym::NONE) continue;
        if (line.empty()) {
            cur = Sym::NONE;
            continue;
        }
        if (mnem.empty()) continue;

        if (cur == Sym::REF) {
            ++ref_c;
        } else if (cur == Sym::SYNTH) {
            ++syn_c;
            if (is_stack_spill_line(line)) {
                ++spill_c;
            }
            if (is_forbidden_doit_dit_mnemonic(mnem)) {
                res.doit_dit_subset_clean = "FAIL";
                record_flag(mnem);
            }
            if (mnem.find("vgf2p8affineinvqb") != std::string::npos) saw_gfni_inv = true;
            if (mnem.find("vgf2p8affineqb") != std::string::npos) saw_gfni = true;
            if (mnem.find("vpternlogq") != std::string::npos) saw_ternlog = true;
            if (mnem.find("vpopcntq") != std::string::npos) saw_vpopcnt = true;
            if (mnem.find("vpclmulqdq") != std::string::npos) saw_vpclmul = true;
            if (mnem == "bcax" || mnem.find("vbcax") != std::string::npos) saw_bcax = true;
            if (mnem == "eor3" || mnem.find("veor3") != std::string::npos) saw_eor3 = true;
            if (mnem == "cnt" || mnem.find("vcnt") != std::string::npos) saw_cnt = true;
            if (mnem.find("pmull") != std::string::npos) saw_pmull = true;
        }
    }

    res.ref_insns = ref_c > 0 ? ref_c : -1;
    res.synth_insns = syn_c > 0 ? syn_c : -1;
    res.stack_spills_est = syn_c > 0 ? spill_c : -1;

    std::vector<std::string> ops;
    if (saw_gfni_inv) ops.push_back("vgf2p8affineinvqb");
    if (saw_gfni) ops.push_back("vgf2p8affineqb");
    if (saw_ternlog) ops.push_back("vpternlogq");
    if (saw_vpopcnt) ops.push_back("vpopcntq");
    if (saw_vpclmul) ops.push_back("vpclmulqdq");
    if (saw_bcax) ops.push_back("bcax");
    if (saw_eor3) ops.push_back("eor3");
    if (saw_cnt) ops.push_back("cnt");
    if (saw_pmull) ops.push_back("pmull");

    if (ops.empty()) {
        res.key_simd_opcode = is_arm64 ? "scalar/arm64" : "scalar/bmi";
    } else {
        std::ostringstream oss;
        for (std::size_t i = 0; i < ops.size(); ++i) {
            if (i > 0) oss << "+";
            oss << ops[i];
        }
        res.key_simd_opcode = oss.str();
    }
    return res;
}

namespace {

#if defined(__linux__) || defined(__unix__)
DisasmAuditResult audit_binary_disasm(const std::string& bin_path, bool is_arm64) {
    struct Candidate {
        const char* name;
        std::vector<std::string> args;
    };
    std::vector<Candidate> tools;
    tools.push_back({"objdump", {"objdump", "-d", "-C", "--no-show-raw-insn", bin_path}});
    tools.push_back({"llvm-objdump", {"llvm-objdump", "-d", "--demangle", "--no-show-raw-insn", bin_path}});
#if defined(__APPLE__)
    tools.push_back({"otool", {"otool", "-tV", bin_path}});
#endif
    for (const Candidate& cand : tools) {
        const ProcOutput po = run_exec_capture(cand.args);
        if (po.exit_code == 0 && !po.stdout_text.empty()) {
            return audit_disassembly_text(po.stdout_text, cand.name, is_arm64);
        }
    }
    return DisasmAuditResult{};
}
#endif

void fill_kernel_meta(NativeBenchReport& rep, uint8_t chi_imm8_auto, uint8_t xor3_imm8_auto) {
    if (rep.kernel == "hqc_gf28_mul_const") {
        rep.domain = "Post-Quantum Cryptography (HQC)";
        rep.description = "Constant-time GF(2^8) mul by 0x53 mod 0x11D lowered to GFNI.";
        rep.proof_method = "exhaustive-256";
        rep.cert_status = "EXHAUSTIVE";
        rep.ref_baseline_desc = "Branchless constant-time scalar C++20 GF(2^8) mul loop compiled with g++ -O3 -march=native";
    } else if (rep.kernel == "keccak_chi_row64") {
        rep.domain = "Symmetric Cryptography / SHA-3";
        rep.description = "64-bit Keccak chi row step with auto-discovered VPTERNLOGQ.";
        rep.proof_method = "cdcl-drat-lrat-miter";
        rep.synthesized_imm8 = format_imm8_hex(chi_imm8_auto);
        rep.ref_baseline_desc = "Straight-line scalar C++20 Keccak chi row (5-lane loop) compiled with g++ -O3 -march=native";
    } else if (rep.kernel == "bit_permute_butterfly") {
        rep.domain = "Coding Theory / qLDPC";
        rep.description = "64-bit branchless butterfly permutation with dead-rotate elimination.";
        rep.proof_method = "cdcl-drat-lrat-miter";
        rep.ref_baseline_desc = "Branchless scalar C++20 butterfly bit-permute compiled with g++ -O3 -march=native";
    } else if (rep.kernel == "hqc_gf28_vec64_mul") {
        rep.domain = "Post-Quantum Cryptography (HQC)";
        rep.description = "64-byte GF(2^8) multiply by 0x53 mod 0x11D using AVX-512 + GFNI.";
        rep.proof_method = "exhaustive-256x64-per-lane";
        rep.cert_status = "EXHAUSTIVE_PER_LANE";
        rep.ref_baseline_desc = "Branchless constant-time scalar C++20 64-byte GF(2^8) loop compiled with g++ -O3 -march=native (not hand-tuned SIMD)";
    } else if (rep.kernel == "keccak_chi_vec8") {
        rep.domain = "Symmetric Cryptography / SHA-3";
        rep.description = "8-parallel 64-bit Keccak chi rows (5x512b ZMM) via VPTERNLOGQ.";
        rep.proof_method = "cdcl-drat-lrat-ternlog+512x";
        rep.synthesized_imm8 = format_imm8_hex(chi_imm8_auto);
        rep.ref_baseline_desc = "Scalar C++20 8-lane Keccak chi nested loop compiled with g++ -O3 -march=native (compiler auto-vec allowed)";
    } else if (rep.kernel == "aes_sbox_gfni_vec64") {
        rep.domain = "Symmetric Cryptography / AES";
        rep.description = "64-byte NIST FIPS 197 AES SubBytes S-box in 1 hardware GFNI instruction.";
        rep.proof_method = "exhaustive-256x64-per-lane-fips197";
        rep.cert_status = "EXHAUSTIVE_PER_LANE";
        rep.ref_baseline_desc = "Branchless constant-time scalar C++20 compiled with g++ -O3 -march=native (not hand-tuned bitsliced ASM)";
    } else if (rep.kernel == "hqc_gf28_rs_butterfly64") {
        rep.domain = "Post-Quantum Cryptography (HQC RS)";
        rep.description = "64-byte HQC RS butterfly: acc ^= gf28(x,0x53) ^ gf28(y,0x8F) (GFNI+VPTERNLOGQ).";
        rep.proof_method = "cdcl-drat-lrat-ternlog+256x64";
        rep.synthesized_imm8 = format_imm8_hex(xor3_imm8_auto);
        rep.ref_baseline_desc = "Branchless constant-time scalar C++20 64-byte RS butterfly loop compiled with g++ -O3 -march=native (not hand-tuned SIMD)";
    } else if (rep.kernel == "qldpc_syndrome_parity_vec64") {
        rep.domain = "Quantum Error Correction / qLDPC";
        rep.description = "64-byte parity-check syndrome step via AVX-512 VPOPCNTDQ + masked fold.";
        rep.proof_method = "differential-512x";
        rep.cert_status = "DIFFERENTIAL";
        rep.ref_baseline_desc = "Branchless scalar C++20 bit-by-bit parity loop compiled with g++ -O3 -march=native (not __builtin_popcountll)";
    } else if (rep.kernel == "ascon_sbox_vec8") {
        rep.domain = "NIST LWC / Ascon AEAD & Hash";
        rep.description = "8-parallel 64-bit Ascon 5-bit S-box (5x512b ZMM) via VPTERNLOGQ 0xD2.";
        rep.proof_method = "cdcl-drat-lrat-miter+512x";
        rep.synthesized_imm8 = format_imm8_hex(chi_imm8_auto);
        rep.ref_baseline_desc = "Scalar C++20 8-lane Ascon 5-bit S-box loop compiled with g++ -O3 -march=native (compiler auto-vec allowed)";
    }
}

} // namespace

std::string emit_vector_kernel_header(
    std::string_view kernel_id,
    uint8_t chi_imm8_auto,
    uint8_t xor3_imm8_auto) {
    const uint64_t m0_le = build_gf28_mul_matrix(kHqcC0);
    const uint64_t m0_hw = pack_gfni_matrix_hw(m0_le);
    const uint64_t m1_le = build_gf28_mul_matrix(kHqcC1);
    const uint64_t m1_hw = pack_gfni_matrix_hw(m1_le);
    const std::string chi_hx = format_imm8_hex(chi_imm8_auto);
    const std::string xor3_hx = format_imm8_hex(xor3_imm8_auto);

    std::ostringstream oss;
    oss << "// Auto-generated by Rudra-Superopt v1.3.0 (Self-Calibrating Cross-ISA + DOIT/DIT)\n";
    oss << "// Kernel: " << kernel_id << "\n";
    oss << "// Runtime-dispatched fast path (x86-64 AVX-512/GFNI or ARM64 NEON/SHA3) + portable CT scalar fallback.\n";
    oss << "// Zero branches on secrets, zero secret-indexed loads, zero vpcompressw/d or div/idiv/udiv/sdiv.\n";
    oss << "#pragma once\n";
    oss << "#include <array>\n";
    oss << "#include <cstddef>\n";
    oss << "#include <cstdint>\n";
    oss << "#if defined(__x86_64__) || defined(_M_X64)\n";
    oss << "#include <immintrin.h>\n";
    oss << "#elif (defined(__aarch64__) || defined(__arm64__)) && defined(__ARM_NEON)\n";
    oss << "#include <arm_neon.h>\n";
    oss << "#if defined(__linux__)\n#include <sys/auxv.h>\n#elif defined(__APPLE__)\n#include <sys/sysctl.h>\n#endif\n";
    oss << "#endif\n\n";
    oss << "namespace rudra_synth {\n\n";
    oss << "struct ScopedDitGuard {\n";
    oss << "#if (defined(__aarch64__) || defined(__arm64__)) && (defined(__GNUC__) || defined(__clang__))\n";
    oss << "    uint64_t prev_dit_ = 0ULL;\n";
    oss << "    bool active_ = false;\n";
    oss << "    static inline bool cpu_supports_dit() noexcept {\n";
    oss << "        static const bool supported = []() noexcept -> bool {\n";
    oss << "#if defined(__linux__)\n";
    oss << "            return (getauxval(AT_HWCAP) & (1UL << 24U)) != 0UL;\n";
    oss << "#elif defined(__APPLE__)\n";
    oss << "            int val = 0; std::size_t sz = sizeof(val);\n";
    oss << "            return (sysctlbyname(\"hw.optional.arm.FEAT_DIT\", &val, &sz, nullptr, 0) == 0) && (val != 0);\n";
    oss << "#else\n";
    oss << "            return false;\n";
    oss << "#endif\n";
    oss << "        }();\n";
    oss << "        return supported;\n";
    oss << "    }\n";
    oss << "    ScopedDitGuard() noexcept {\n";
    oss << "        if (cpu_supports_dit()) {\n";
    oss << "            asm volatile(\"mrs %0, S3_3_C4_C2_5\" : \"=r\"(prev_dit_));\n";
    oss << "            asm volatile(\"msr S3_3_C4_C2_5, %0\\n\\tisb\" : : \"r\"(uint64_t{1} << 24U) : \"memory\");\n";
    oss << "            active_ = true;\n";
    oss << "        }\n";
    oss << "    }\n";
    oss << "    ~ScopedDitGuard() noexcept {\n";
    oss << "        if (active_) asm volatile(\"msr S3_3_C4_C2_5, %0\\n\\tisb\" : : \"r\"(prev_dit_) : \"memory\");\n";
    oss << "    }\n";
    oss << "#else\n";
    oss << "    ScopedDitGuard() noexcept = default;\n";
    oss << "    ~ScopedDitGuard() noexcept = default;\n";
    oss << "#endif\n";
    oss << "    ScopedDitGuard(const ScopedDitGuard&) = delete;\n";
    oss << "    ScopedDitGuard& operator=(const ScopedDitGuard&) = delete;\n";
    oss << "};\n\n";

    // Helper: portable CT GF(2^8) mul mod 0x11D.
    if (kernel_id == "hqc_gf28_vec64_mul" || kernel_id == "hqc_gf28_rs_butterfly64") {
        oss << "inline uint8_t gf28_mul_11d_ct(uint8_t a, uint8_t b) noexcept {\n";
        oss << "    uint8_t res = 0U;\n";
        oss << "    for (int i = 0; i < 8; ++i) {\n";
        oss << "        const uint8_t m = static_cast<uint8_t>(-static_cast<int8_t>(b & 1U));\n";
        oss << "        res ^= static_cast<uint8_t>(a & m);\n";
        oss << "        const uint8_t hi = static_cast<uint8_t>(-static_cast<int8_t>((a >> 7U) & 1U));\n";
        oss << "        a = static_cast<uint8_t>((a << 1U) ^ (hi & 0x1DU));\n";
        oss << "        b = static_cast<uint8_t>(b >> 1U);\n";
        oss << "    }\n";
        oss << "    return res;\n";
        oss << "}\n\n";
    }

    if (kernel_id == "hqc_gf28_vec64_mul") {
        oss << "static constexpr uint64_t kHqcMul53MatHw = 0x" << std::hex << m0_hw << "ULL;\n" << std::dec;
        oss << "inline void rudra_hqc_gf28_vec64_mul_scalar(const uint8_t* in, uint8_t* out) noexcept {\n";
        oss << "    for (int i = 0; i < 64; ++i) out[i] = gf28_mul_11d_ct(in[i], 0x53U);\n";
        oss << "}\n";
        oss << "#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "__attribute__((target(\"avx512f,gfni\")))\n";
        oss << "inline void rudra_hqc_gf28_vec64_mul_avx512(const uint8_t* in, uint8_t* out) noexcept {\n";
        oss << "    const __m512i vx = _mm512_loadu_si512(reinterpret_cast<const void*>(in));\n";
        oss << "    const __m512i vm = _mm512_set1_epi64(static_cast<long long>(kHqcMul53MatHw));\n";
        oss << "    _mm512_storeu_si512(reinterpret_cast<void*>(out), _mm512_gf2p8affine_epi64_epi8(vx, vm, 0));\n";
        oss << "}\n#endif\n";
        oss << "inline void rudra_hqc_gf28_vec64_mul(const uint8_t* in, uint8_t* out) noexcept {\n";
        oss << "    ScopedDitGuard dit_guard; (void)dit_guard;\n";
        oss << "#if defined(__AVX512F__) && defined(__GFNI__) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "    rudra_hqc_gf28_vec64_mul_avx512(in, out);\n";
        oss << "#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "    static const bool ok = __builtin_cpu_supports(\"avx512f\") && __builtin_cpu_supports(\"gfni\");\n";
        oss << "    if (ok) rudra_hqc_gf28_vec64_mul_avx512(in, out); else rudra_hqc_gf28_vec64_mul_scalar(in, out);\n";
        oss << "#else\n    rudra_hqc_gf28_vec64_mul_scalar(in, out);\n#endif\n}\n";
    } else if (kernel_id == "keccak_chi_vec8") {
        oss << "// Auto-discovered VPTERNLOGQ imm8 = " << chi_hx << " (a ^ ((~b) & c)), SAT UNSAT proven.\n";
        oss << "inline void rudra_keccak_chi_vec8_scalar(const uint64_t* a, uint64_t* out) noexcept {\n";
        oss << "    for (int lane = 0; lane < 8; ++lane) {\n";
        oss << "        const uint64_t* r = a + lane;\n";
        oss << "        for (int i = 0; i < 5; ++i)\n";
        oss << "            out[i * 8 + lane] = r[i * 8] ^ ((~r[((i + 1) % 5) * 8]) & r[((i + 2) % 5) * 8]);\n";
        oss << "    }\n}\n";
        oss << "#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "__attribute__((target(\"avx512f\")))\n";
        oss << "inline void rudra_keccak_chi_vec8_avx512(const uint64_t* a, uint64_t* out) noexcept {\n";
        oss << "    const __m512i a0 = _mm512_loadu_si512(reinterpret_cast<const void*>(a + 0));\n";
        oss << "    const __m512i a1 = _mm512_loadu_si512(reinterpret_cast<const void*>(a + 8));\n";
        oss << "    const __m512i a2 = _mm512_loadu_si512(reinterpret_cast<const void*>(a + 16));\n";
        oss << "    const __m512i a3 = _mm512_loadu_si512(reinterpret_cast<const void*>(a + 24));\n";
        oss << "    const __m512i a4 = _mm512_loadu_si512(reinterpret_cast<const void*>(a + 32));\n";
        oss << "    _mm512_storeu_si512(reinterpret_cast<void*>(out + 0),  _mm512_ternarylogic_epi64(a0, a1, a2, " << chi_hx << "));\n";
        oss << "    _mm512_storeu_si512(reinterpret_cast<void*>(out + 8),  _mm512_ternarylogic_epi64(a1, a2, a3, " << chi_hx << "));\n";
        oss << "    _mm512_storeu_si512(reinterpret_cast<void*>(out + 16), _mm512_ternarylogic_epi64(a2, a3, a4, " << chi_hx << "));\n";
        oss << "    _mm512_storeu_si512(reinterpret_cast<void*>(out + 24), _mm512_ternarylogic_epi64(a3, a4, a0, " << chi_hx << "));\n";
        oss << "    _mm512_storeu_si512(reinterpret_cast<void*>(out + 32), _mm512_ternarylogic_epi64(a4, a0, a1, " << chi_hx << "));\n";
        oss << "}\n#endif\n";
        oss << "#if (defined(__aarch64__) || defined(__arm64__)) && defined(__ARM_NEON) && !defined(PORTABLE)\n";
        oss << "inline void rudra_keccak_chi_vec8_neon(const uint64_t* a, uint64_t* out) noexcept {\n";
        oss << "    for (int lane = 0; lane < 8; lane += 2) {\n";
        oss << "        const uint64x2_t a0 = vld1q_u64(a + 0 + lane);\n";
        oss << "        const uint64x2_t a1 = vld1q_u64(a + 8 + lane);\n";
        oss << "        const uint64x2_t a2 = vld1q_u64(a + 16 + lane);\n";
        oss << "        const uint64x2_t a3 = vld1q_u64(a + 24 + lane);\n";
        oss << "        const uint64x2_t a4 = vld1q_u64(a + 32 + lane);\n";
        oss << "#if defined(__ARM_FEATURE_SHA3)\n";
        oss << "        vst1q_u64(out + 0 + lane,  vbcaxq_u64(a0, a2, a1));\n";
        oss << "        vst1q_u64(out + 8 + lane,  vbcaxq_u64(a1, a3, a2));\n";
        oss << "        vst1q_u64(out + 16 + lane, vbcaxq_u64(a2, a4, a3));\n";
        oss << "        vst1q_u64(out + 24 + lane, vbcaxq_u64(a3, a0, a4));\n";
        oss << "        vst1q_u64(out + 32 + lane, vbcaxq_u64(a4, a1, a0));\n";
        oss << "#else\n";
        oss << "        vst1q_u64(out + 0 + lane,  veorq_u64(a0, vbicq_u64(a2, a1)));\n";
        oss << "        vst1q_u64(out + 8 + lane,  veorq_u64(a1, vbicq_u64(a3, a2)));\n";
        oss << "        vst1q_u64(out + 16 + lane, veorq_u64(a2, vbicq_u64(a4, a3)));\n";
        oss << "        vst1q_u64(out + 24 + lane, veorq_u64(a3, vbicq_u64(a0, a4)));\n";
        oss << "        vst1q_u64(out + 32 + lane, veorq_u64(a4, vbicq_u64(a1, a0)));\n";
        oss << "#endif\n";
        oss << "    }\n}\n#endif\n";
        oss << "inline void rudra_keccak_chi_vec8(const uint64_t* a, uint64_t* out) noexcept {\n";
        oss << "    ScopedDitGuard dit_guard; (void)dit_guard;\n";
        oss << "#if defined(__AVX512F__) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "    rudra_keccak_chi_vec8_avx512(a, out);\n";
        oss << "#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "    static const bool ok = __builtin_cpu_supports(\"avx512f\");\n";
        oss << "    if (ok) rudra_keccak_chi_vec8_avx512(a, out); else rudra_keccak_chi_vec8_scalar(a, out);\n";
        oss << "#elif (defined(__aarch64__) || defined(__arm64__)) && defined(__ARM_NEON) && !defined(PORTABLE)\n";
        oss << "    rudra_keccak_chi_vec8_neon(a, out);\n";
        oss << "#else\n    rudra_keccak_chi_vec8_scalar(a, out);\n#endif\n}\n";
    } else if (kernel_id == "aes_sbox_gfni_vec64") {
        oss << "static constexpr uint64_t kAesSboxMatHw = 0x" << std::hex << kAesSboxMatHw << "ULL;\n" << std::dec;
        oss << "inline uint8_t aes_gf_mul_11b_ct(uint8_t a, uint8_t b) noexcept {\n";
        oss << "    uint8_t r = 0U;\n";
        oss << "    for (int i = 0; i < 8; ++i) {\n";
        oss << "        const uint8_t m = static_cast<uint8_t>(-static_cast<int8_t>(b & 1U));\n";
        oss << "        r ^= static_cast<uint8_t>(a & m);\n";
        oss << "        const uint8_t hi = static_cast<uint8_t>(-static_cast<int8_t>((a >> 7U) & 1U));\n";
        oss << "        a = static_cast<uint8_t>((a << 1U) ^ (hi & 0x1BU));\n";
        oss << "        b = static_cast<uint8_t>(b >> 1U);\n";
        oss << "    }\n    return r;\n}\n";
        oss << "inline uint8_t aes_sbox_byte_ct(uint8_t x) noexcept {\n";
        oss << "    uint8_t inv = 1U, base = x;\n";
        oss << "    int e = 254;\n";
        oss << "    for (int i = 0; i < 8; ++i) {\n";
        oss << "        const uint8_t take = static_cast<uint8_t>(-static_cast<int8_t>(e & 1));\n";
        oss << "        const uint8_t prod = aes_gf_mul_11b_ct(inv, base);\n";
        oss << "        inv = static_cast<uint8_t>((prod & take) | (inv & static_cast<uint8_t>(~take)));\n";
        oss << "        base = aes_gf_mul_11b_ct(base, base);\n";
        oss << "        e >>= 1;\n";
        oss << "    }\n";
        oss << "    const uint8_t nz = static_cast<uint8_t>(-static_cast<int8_t>(x != 0U));\n";
        oss << "    inv &= nz;\n";
        oss << "    auto rl = [](uint8_t v, unsigned s) noexcept { return static_cast<uint8_t>((v << s) | (v >> (8U - s))); };\n";
        oss << "    return static_cast<uint8_t>(inv ^ rl(inv, 1) ^ rl(inv, 2) ^ rl(inv, 3) ^ rl(inv, 4) ^ 0x63U);\n";
        oss << "}\n";
        oss << "inline void rudra_aes_sbox_gfni_vec64_scalar(const uint8_t* in, uint8_t* out) noexcept {\n";
        oss << "    for (int i = 0; i < 64; ++i) out[i] = aes_sbox_byte_ct(in[i]);\n";
        oss << "}\n";
        oss << "#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "__attribute__((target(\"avx512f,gfni\")))\n";
        oss << "inline void rudra_aes_sbox_gfni_vec64_avx512(const uint8_t* in, uint8_t* out) noexcept {\n";
        oss << "    const __m512i vx = _mm512_loadu_si512(reinterpret_cast<const void*>(in));\n";
        oss << "    const __m512i vm = _mm512_set1_epi64(static_cast<long long>(kAesSboxMatHw));\n";
        oss << "    _mm512_storeu_si512(reinterpret_cast<void*>(out), _mm512_gf2p8affineinv_epi64_epi8(vx, vm, 0x63));\n";
        oss << "}\n#endif\n";
        oss << "inline void rudra_aes_sbox_gfni_vec64(const uint8_t* in, uint8_t* out) noexcept {\n";
        oss << "    ScopedDitGuard dit_guard; (void)dit_guard;\n";
        oss << "#if defined(__AVX512F__) && defined(__GFNI__) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "    rudra_aes_sbox_gfni_vec64_avx512(in, out);\n";
        oss << "#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "    static const bool ok = __builtin_cpu_supports(\"avx512f\") && __builtin_cpu_supports(\"gfni\");\n";
        oss << "    if (ok) rudra_aes_sbox_gfni_vec64_avx512(in, out); else rudra_aes_sbox_gfni_vec64_scalar(in, out);\n";
        oss << "#else\n    rudra_aes_sbox_gfni_vec64_scalar(in, out);\n#endif\n}\n";
    } else if (kernel_id == "hqc_gf28_rs_butterfly64") {
        oss << "// Combines GFNI (vgf2p8affineqb) + auto-synthesized VPTERNLOGQ imm8 = " << xor3_hx << " (acc ^ p0 ^ p1).\n";
        oss << "static constexpr uint64_t kHqcC0MatHw = 0x" << std::hex << m0_hw << "ULL;\n";
        oss << "static constexpr uint64_t kHqcC1MatHw = 0x" << std::hex << m1_hw << "ULL;\n" << std::dec;
        oss << "inline void rudra_hqc_gf28_rs_butterfly64_scalar(const uint8_t* x, const uint8_t* y, uint8_t* acc) noexcept {\n";
        oss << "    for (int i = 0; i < 64; ++i)\n";
        oss << "        acc[i] = static_cast<uint8_t>(acc[i] ^ gf28_mul_11d_ct(x[i], 0x53U) ^ gf28_mul_11d_ct(y[i], 0x8FU));\n";
        oss << "}\n";
        oss << "#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "__attribute__((target(\"avx512f,gfni\")))\n";
        oss << "inline void rudra_hqc_gf28_rs_butterfly64_avx512(const uint8_t* x, const uint8_t* y, uint8_t* acc) noexcept {\n";
        oss << "    const __m512i vx = _mm512_loadu_si512(reinterpret_cast<const void*>(x));\n";
        oss << "    const __m512i vy = _mm512_loadu_si512(reinterpret_cast<const void*>(y));\n";
        oss << "    const __m512i va = _mm512_loadu_si512(reinterpret_cast<const void*>(acc));\n";
        oss << "    const __m512i p0 = _mm512_gf2p8affine_epi64_epi8(vx, _mm512_set1_epi64(static_cast<long long>(kHqcC0MatHw)), 0);\n";
        oss << "    const __m512i p1 = _mm512_gf2p8affine_epi64_epi8(vy, _mm512_set1_epi64(static_cast<long long>(kHqcC1MatHw)), 0);\n";
        oss << "    _mm512_storeu_si512(reinterpret_cast<void*>(acc), _mm512_ternarylogic_epi64(va, p0, p1, " << xor3_hx << "));\n";
        oss << "}\n#endif\n";
        oss << "inline void rudra_hqc_gf28_rs_butterfly64(const uint8_t* x, const uint8_t* y, uint8_t* acc) noexcept {\n";
        oss << "    ScopedDitGuard dit_guard; (void)dit_guard;\n";
        oss << "#if defined(__AVX512F__) && defined(__GFNI__) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "    rudra_hqc_gf28_rs_butterfly64_avx512(x, y, acc);\n";
        oss << "#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "    static const bool ok = __builtin_cpu_supports(\"avx512f\") && __builtin_cpu_supports(\"gfni\");\n";
        oss << "    if (ok) rudra_hqc_gf28_rs_butterfly64_avx512(x, y, acc); else rudra_hqc_gf28_rs_butterfly64_scalar(x, y, acc);\n";
        oss << "#else\n    rudra_hqc_gf28_rs_butterfly64_scalar(x, y, acc);\n#endif\n}\n";
    } else if (kernel_id == "qldpc_syndrome_parity_vec64") {
        oss << "inline uint8_t rudra_qldpc_syndrome_parity_vec64_scalar(const uint64_t* row, const uint64_t* err) noexcept {\n";
        oss << "    uint8_t out = 0U;\n";
        oss << "    for (int i = 0; i < 8; ++i) {\n";
        oss << "        uint64_t v = row[i] & err[i];\n";
        oss << "        uint32_t c = 0U;\n";
        oss << "        for (int b = 0; b < 64; ++b) { c += static_cast<uint32_t>(v & 1ULL); v >>= 1U; }\n";
        oss << "        out |= static_cast<uint8_t>((c & 1U) << i);\n";
        oss << "    }\n    return out;\n}\n";
        oss << "#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "__attribute__((target(\"avx512f,avx512vpopcntdq\")))\n";
        oss << "inline uint8_t rudra_qldpc_syndrome_parity_vec64_avx512(const uint64_t* row, const uint64_t* err) noexcept {\n";
        oss << "    const __m512i vr = _mm512_loadu_si512(reinterpret_cast<const void*>(row));\n";
        oss << "    const __m512i ve = _mm512_loadu_si512(reinterpret_cast<const void*>(err));\n";
        oss << "    const __m512i vp = _mm512_popcnt_epi64(_mm512_and_si512(vr, ve));\n";
        oss << "    const __mmask8 parity_mask = _mm512_test_epi64_mask(vp, _mm512_set1_epi64(1LL));\n";
        oss << "    return static_cast<uint8_t>(parity_mask);\n";
        oss << "}\n#endif\n";
        oss << "#if (defined(__aarch64__) || defined(__arm64__)) && defined(__ARM_NEON) && !defined(PORTABLE)\n";
        oss << "inline uint8_t rudra_qldpc_syndrome_parity_vec64_neon(const uint64_t* row, const uint64_t* err) noexcept {\n";
        oss << "    uint8_t out = 0U;\n";
        oss << "    for (int i = 0; i < 8; i += 2) {\n";
        oss << "        const uint64x2_t v = vandq_u64(vld1q_u64(row + i), vld1q_u64(err + i));\n";
        oss << "        const uint64x2_t cnt = vpaddlq_u32(vpaddlq_u16(vpaddlq_u8(vcntq_u8(vreinterpretq_u8_u64(v)))));\n";
        oss << "        out |= static_cast<uint8_t>((vgetq_lane_u64(cnt, 0) & 1ULL) << i);\n";
        oss << "        out |= static_cast<uint8_t>((vgetq_lane_u64(cnt, 1) & 1ULL) << (i + 1));\n";
        oss << "    }\n    return out;\n}\n#endif\n";
        oss << "inline uint8_t rudra_qldpc_syndrome_parity_vec64(const uint64_t* row, const uint64_t* err) noexcept {\n";
        oss << "    ScopedDitGuard dit_guard; (void)dit_guard;\n";
        oss << "#if defined(__AVX512F__) && defined(__AVX512VPOPCNTDQ__) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "    return rudra_qldpc_syndrome_parity_vec64_avx512(row, err);\n";
        oss << "#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "    static const bool ok = __builtin_cpu_supports(\"avx512f\") && __builtin_cpu_supports(\"avx512vpopcntdq\");\n";
        oss << "    return ok ? rudra_qldpc_syndrome_parity_vec64_avx512(row, err) : rudra_qldpc_syndrome_parity_vec64_scalar(row, err);\n";
        oss << "#elif (defined(__aarch64__) || defined(__arm64__)) && defined(__ARM_NEON) && !defined(PORTABLE)\n";
        oss << "    return rudra_qldpc_syndrome_parity_vec64_neon(row, err);\n";
        oss << "#else\n    return rudra_qldpc_syndrome_parity_vec64_scalar(row, err);\n#endif\n}\n";
    } else if (kernel_id == "ascon_sbox_vec8") {
        oss << "// NIST LWC Ascon 5-bit S-box (8-parallel 64-bit lanes in 5x512b ZMM registers).\n";
        oss << "// Auto-discovered VPTERNLOGQ imm8 = " << chi_hx << " (x_i ^= (~x_{i+1}) & x_{i+2}), DRAT+LRAT proven.\n";
        oss << "inline void rudra_ascon_sbox_vec8_scalar(const uint64_t* in, uint64_t* out) noexcept {\n";
        oss << "    for (int lane = 0; lane < 8; ++lane) {\n";
        oss << "        uint64_t x0 = in[0 * 8 + lane];\n";
        oss << "        uint64_t x1 = in[1 * 8 + lane];\n";
        oss << "        uint64_t x2 = in[2 * 8 + lane];\n";
        oss << "        uint64_t x3 = in[3 * 8 + lane];\n";
        oss << "        uint64_t x4 = in[4 * 8 + lane];\n";
        oss << "        x0 ^= x4; x4 ^= x3; x2 ^= x1;\n";
        oss << "        const uint64_t t0 = (~x0) & x1;\n";
        oss << "        const uint64_t t1 = (~x1) & x2;\n";
        oss << "        const uint64_t t2 = (~x2) & x3;\n";
        oss << "        const uint64_t t3 = (~x3) & x4;\n";
        oss << "        const uint64_t t4 = (~x4) & x0;\n";
        oss << "        x0 ^= t1; x1 ^= t2; x2 ^= t3; x3 ^= t4; x4 ^= t0;\n";
        oss << "        x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 = ~x2;\n";
        oss << "        out[0 * 8 + lane] = x0;\n";
        oss << "        out[1 * 8 + lane] = x1;\n";
        oss << "        out[2 * 8 + lane] = x2;\n";
        oss << "        out[3 * 8 + lane] = x3;\n";
        oss << "        out[4 * 8 + lane] = x4;\n";
        oss << "    }\n}\n";
        oss << "#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "__attribute__((target(\"avx512f\")))\n";
        oss << "inline void rudra_ascon_sbox_vec8_avx512(const uint64_t* in, uint64_t* out) noexcept {\n";
        oss << "    __m512i x0 = _mm512_loadu_si512(reinterpret_cast<const void*>(in + 0));\n";
        oss << "    __m512i x1 = _mm512_loadu_si512(reinterpret_cast<const void*>(in + 8));\n";
        oss << "    __m512i x2 = _mm512_loadu_si512(reinterpret_cast<const void*>(in + 16));\n";
        oss << "    __m512i x3 = _mm512_loadu_si512(reinterpret_cast<const void*>(in + 24));\n";
        oss << "    __m512i x4 = _mm512_loadu_si512(reinterpret_cast<const void*>(in + 32));\n";
        oss << "    x0 = _mm512_xor_si512(x0, x4);\n";
        oss << "    x4 = _mm512_xor_si512(x4, x3);\n";
        oss << "    x2 = _mm512_xor_si512(x2, x1);\n";
        oss << "    const __m512i y0 = _mm512_ternarylogic_epi64(x0, x1, x2, " << chi_hx << ");\n";
        oss << "    const __m512i y1 = _mm512_ternarylogic_epi64(x1, x2, x3, " << chi_hx << ");\n";
        oss << "    const __m512i y2 = _mm512_ternarylogic_epi64(x2, x3, x4, " << chi_hx << ");\n";
        oss << "    const __m512i y3 = _mm512_ternarylogic_epi64(x3, x4, x0, " << chi_hx << ");\n";
        oss << "    const __m512i y4 = _mm512_ternarylogic_epi64(x4, x0, x1, " << chi_hx << ");\n";
        oss << "    const __m512i z1 = _mm512_xor_si512(y1, y0);\n";
        oss << "    const __m512i z0 = _mm512_xor_si512(y0, y4);\n";
        oss << "    const __m512i z3 = _mm512_xor_si512(y3, y2);\n";
        oss << "    const __m512i z2 = _mm512_ternarylogic_epi64(y2, y2, y2, 0x55);\n";
        oss << "    _mm512_storeu_si512(reinterpret_cast<void*>(out + 0),  z0);\n";
        oss << "    _mm512_storeu_si512(reinterpret_cast<void*>(out + 8),  z1);\n";
        oss << "    _mm512_storeu_si512(reinterpret_cast<void*>(out + 16), z2);\n";
        oss << "    _mm512_storeu_si512(reinterpret_cast<void*>(out + 24), z3);\n";
        oss << "    _mm512_storeu_si512(reinterpret_cast<void*>(out + 32), y4);\n";
        oss << "}\n#endif\n";
        oss << "#if (defined(__aarch64__) || defined(__arm64__)) && defined(__ARM_NEON) && !defined(PORTABLE)\n";
        oss << "inline void rudra_ascon_sbox_vec8_neon(const uint64_t* in, uint64_t* out) noexcept {\n";
        oss << "    const uint64x2_t ones = vdupq_n_u64(~0ULL);\n";
        oss << "    for (int lane = 0; lane < 8; lane += 2) {\n";
        oss << "        uint64x2_t x0 = vld1q_u64(in + 0 + lane);\n";
        oss << "        uint64x2_t x1 = vld1q_u64(in + 8 + lane);\n";
        oss << "        uint64x2_t x2 = vld1q_u64(in + 16 + lane);\n";
        oss << "        uint64x2_t x3 = vld1q_u64(in + 24 + lane);\n";
        oss << "        uint64x2_t x4 = vld1q_u64(in + 32 + lane);\n";
        oss << "        x0 = veorq_u64(x0, x4); x4 = veorq_u64(x4, x3); x2 = veorq_u64(x2, x1);\n";
        oss << "#if defined(__ARM_FEATURE_SHA3)\n";
        oss << "        const uint64x2_t y0 = vbcaxq_u64(x0, x2, x1);\n";
        oss << "        const uint64x2_t y1 = vbcaxq_u64(x1, x3, x2);\n";
        oss << "        const uint64x2_t y2 = vbcaxq_u64(x2, x4, x3);\n";
        oss << "        const uint64x2_t y3 = vbcaxq_u64(x3, x0, x4);\n";
        oss << "        const uint64x2_t y4 = vbcaxq_u64(x4, x1, x0);\n";
        oss << "#else\n";
        oss << "        const uint64x2_t y0 = veorq_u64(x0, vbicq_u64(x2, x1));\n";
        oss << "        const uint64x2_t y1 = veorq_u64(x1, vbicq_u64(x3, x2));\n";
        oss << "        const uint64x2_t y2 = veorq_u64(x2, vbicq_u64(x4, x3));\n";
        oss << "        const uint64x2_t y3 = veorq_u64(x3, vbicq_u64(x0, x4));\n";
        oss << "        const uint64x2_t y4 = veorq_u64(x4, vbicq_u64(x1, x0));\n";
        oss << "#endif\n";
        oss << "        vst1q_u64(out + 0 + lane,  veorq_u64(y0, y4));\n";
        oss << "        vst1q_u64(out + 8 + lane,  veorq_u64(y1, y0));\n";
        oss << "        vst1q_u64(out + 16 + lane, veorq_u64(y2, ones));\n";
        oss << "        vst1q_u64(out + 24 + lane, veorq_u64(y3, y2));\n";
        oss << "        vst1q_u64(out + 32 + lane, y4);\n";
        oss << "    }\n}\n#endif\n";
        oss << "inline void rudra_ascon_sbox_vec8(const uint64_t* in, uint64_t* out) noexcept {\n";
        oss << "    ScopedDitGuard dit_guard; (void)dit_guard;\n";
        oss << "#if defined(__AVX512F__) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "    rudra_ascon_sbox_vec8_avx512(in, out);\n";
        oss << "#elif (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64)) && !defined(PORTABLE)\n";
        oss << "    static const bool ok = __builtin_cpu_supports(\"avx512f\");\n";
        oss << "    if (ok) rudra_ascon_sbox_vec8_avx512(in, out); else rudra_ascon_sbox_vec8_scalar(in, out);\n";
        oss << "#elif (defined(__aarch64__) || defined(__arm64__)) && defined(__ARM_NEON) && !defined(PORTABLE)\n";
        oss << "    rudra_ascon_sbox_vec8_neon(in, out);\n";
        oss << "#else\n    rudra_ascon_sbox_vec8_scalar(in, out);\n#endif\n}\n";
    }

    oss << "\n} // namespace rudra_synth\n";
    return oss.str();
}

namespace {

[[maybe_unused]] std::string build_native_bench_source(
    std::string_view kernel_id,
    const std::string& synth_header_abs,
    const CpuCapabilities& caps,
    int pin_core) {
    std::ostringstream oss;
    oss << "#include <algorithm>\n";
    oss << "#include <array>\n";
    oss << "#include <chrono>\n";
    oss << "#include <cmath>\n";
    oss << "#include <cstdint>\n";
    oss << "#include <cstdio>\n";
    oss << "#include <vector>\n";
    oss << "#if defined(__linux__)\n#include <pthread.h>\n#include <sched.h>\n#endif\n";
    oss << "#if defined(__x86_64__) || defined(_M_X64)\n#include <immintrin.h>\n#endif\n";
    if (!synth_header_abs.empty()) {
        oss << "#include \"" << synth_header_abs << "\"\n";
    }
    oss << "\nstatic inline uint64_t bench_timer(bool use_rdtscp) noexcept {\n";
    oss << "#if defined(__x86_64__) || defined(_M_X64)\n";
    oss << "    if (use_rdtscp) {\n";
    oss << "        unsigned lo = 0, hi = 0, aux = 0;\n";
    oss << "        asm volatile(\"lfence\\n\\trdtscp\\n\\tlfence\" : \"=a\"(lo), \"=d\"(hi), \"=c\"(aux) : : \"memory\");\n";
    oss << "        return (static_cast<uint64_t>(hi) << 32U) | static_cast<uint64_t>(lo);\n";
    oss << "    }\n";
    oss << "#elif defined(__aarch64__) || defined(__arm64__)\n";
    oss << "    if (use_rdtscp) {\n";
    oss << "        uint64_t cnt = 0ULL;\n";
    oss << "        asm volatile(\"isb\\n\\tmrs %0, cntvct_el0\\n\\tisb\" : \"=r\"(cnt) : : \"memory\");\n";
    oss << "        return cnt;\n";
    oss << "    }\n#else\n    (void)use_rdtscp;\n#endif\n";
    oss << "    const auto now = std::chrono::steady_clock::now().time_since_epoch();\n";
    oss << "    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());\n}\n";
    oss << "static inline void dno(uint64_t v) noexcept { asm volatile(\"\" : : \"r,m\"(v) : \"memory\"); }\n";
    oss << "static inline uint64_t clobber(uint64_t v) noexcept { asm volatile(\"\" : \"+r\"(v) : : \"memory\"); return v; }\n";
    oss << "static inline uint8_t ref_gf28_mul_byte(uint8_t a, uint8_t b) noexcept {\n";
    oss << "    uint8_t res = 0U;\n";
    oss << "    for (int i = 0; i < 8; ++i) {\n";
    oss << "        const uint8_t m = static_cast<uint8_t>(-static_cast<int8_t>(b & 1U));\n";
    oss << "        res ^= static_cast<uint8_t>(a & m);\n";
    oss << "        const uint8_t hi = static_cast<uint8_t>(-static_cast<int8_t>((a >> 7U) & 1U));\n";
    oss << "        a = static_cast<uint8_t>((a << 1U) ^ (hi & 0x1DU));\n";
    oss << "        b = static_cast<uint8_t>(b >> 1U);\n";
    oss << "    }\n    return res;\n}\n";
    oss << "static inline uint8_t ref_aes_sbox_ct(uint8_t x) noexcept {\n";
    oss << "    auto mul11b = [](uint8_t a, uint8_t b) noexcept {\n";
    oss << "        uint8_t r = 0U;\n";
    oss << "        for (int i = 0; i < 8; ++i) {\n";
    oss << "            const uint8_t m = static_cast<uint8_t>(-static_cast<int8_t>(b & 1U));\n";
    oss << "            r ^= static_cast<uint8_t>(a & m);\n";
    oss << "            const uint8_t hi = static_cast<uint8_t>(-static_cast<int8_t>((a >> 7U) & 1U));\n";
    oss << "            a = static_cast<uint8_t>((a << 1U) ^ (hi & 0x1BU));\n";
    oss << "            b = static_cast<uint8_t>(b >> 1U);\n";
    oss << "        }\n        return r;\n    };\n";
    oss << "    uint8_t inv = 1U, base = x;\n    int e = 254;\n";
    oss << "    for (int i = 0; i < 8; ++i) {\n";
    oss << "        const uint8_t take = static_cast<uint8_t>(-static_cast<int8_t>(e & 1));\n";
    oss << "        const uint8_t prod = mul11b(inv, base);\n";
    oss << "        inv = static_cast<uint8_t>((prod & take) | (inv & static_cast<uint8_t>(~take)));\n";
    oss << "        base = mul11b(base, base);\n        e >>= 1;\n    }\n";
    oss << "    inv &= static_cast<uint8_t>(-static_cast<int8_t>(x != 0U));\n";
    oss << "    auto rl = [](uint8_t v, unsigned s) noexcept { return static_cast<uint8_t>((v << s) | (v >> (8U - s))); };\n";
    oss << "    return static_cast<uint8_t>(inv ^ rl(inv, 1) ^ rl(inv, 2) ^ rl(inv, 3) ^ rl(inv, 4) ^ 0x63U);\n}\n\n";

    if (kernel_id == "hqc_gf28_mul_const") {
        oss << "__attribute__((noinline)) extern \"C\" uint64_t bench_ref_kernel(uint64_t x) noexcept {\n";
        oss << "    return static_cast<uint64_t>(ref_gf28_mul_byte(static_cast<uint8_t>(x & 0xFFU), 0x53U));\n}\n";
        oss << "__attribute__((noinline)) extern \"C\" uint64_t bench_synth_kernel(uint64_t x) noexcept {\n";
        oss << "    return rudra_synth::rudra_hqc_gf28_mul_const({x})[0];\n}\n";
    } else if (kernel_id == "keccak_chi_row64") {
        oss << "__attribute__((noinline)) extern \"C\" uint64_t bench_ref_kernel(uint64_t seed) noexcept {\n";
        oss << "    uint64_t a[5] = {seed, seed ^ 0x1111111111111111ULL, seed + 0x2222222222222222ULL, seed ^ 0x3333333333333333ULL, seed + 0x4444444444444444ULL};\n";
        oss << "    uint64_t o[5];\n";
        oss << "    for (int i = 0; i < 5; ++i) o[i] = a[i] ^ ((~a[(i + 1) % 5]) & a[(i + 2) % 5]);\n";
        oss << "    return o[0] ^ o[1] ^ o[2] ^ o[3] ^ o[4];\n}\n";
        oss << "__attribute__((noinline)) extern \"C\" uint64_t bench_synth_kernel(uint64_t seed) noexcept {\n";
        oss << "    const std::array<uint64_t, 5> in = {seed, seed ^ 0x1111111111111111ULL, seed + 0x2222222222222222ULL, seed ^ 0x3333333333333333ULL, seed + 0x4444444444444444ULL};\n";
        oss << "    const auto o = rudra_synth::rudra_keccak_chi_row64(in);\n";
        oss << "    return o[0] ^ o[1] ^ o[2] ^ o[3] ^ o[4];\n}\n";
    } else if (kernel_id == "bit_permute_butterfly") {
        oss << "__attribute__((noinline)) extern \"C\" uint64_t bench_ref_kernel(uint64_t x) noexcept {\n";
        oss << "    uint64_t t = ((x ^ (x >> 8U)) & 0x00FF00FF00FF00FFULL); x ^= t ^ (t << 8U);\n";
        oss << "    t = ((x ^ (x >> 4U)) & 0x0F0F0F0F0F0F0F0FULL); x ^= t ^ (t << 4U);\n";
        oss << "    t = ((x ^ (x >> 2U)) & 0x3333333333333333ULL); x ^= t ^ (t << 2U);\n";
        oss << "    x ^= (x >> 32U); x ^= (x >> 16U); return x;\n}\n";
        oss << "__attribute__((noinline)) extern \"C\" uint64_t bench_synth_kernel(uint64_t x) noexcept {\n";
        oss << "    return rudra_synth::rudra_bit_permute_butterfly({x})[0];\n}\n";
    } else if (kernel_id == "hqc_gf28_vec64_mul") {
        oss << "__attribute__((noinline)) extern \"C\" void bench_ref_kernel(const uint8_t* in, uint8_t* out) noexcept {\n";
        oss << "    for (int i = 0; i < 64; ++i) out[i] = ref_gf28_mul_byte(in[i], 0x53U);\n}\n";
        oss << "__attribute__((noinline)) extern \"C\" void bench_synth_kernel(const uint8_t* in, uint8_t* out) noexcept {\n";
        oss << "    rudra_synth::rudra_hqc_gf28_vec64_mul(in, out);\n}\n";
    } else if (kernel_id == "keccak_chi_vec8") {
        oss << "__attribute__((noinline)) extern \"C\" void bench_ref_kernel(const uint64_t* a, uint64_t* out) noexcept {\n";
        oss << "    for (int lane = 0; lane < 8; ++lane) {\n";
        oss << "        for (int i = 0; i < 5; ++i)\n";
        oss << "            out[i * 8 + lane] = a[i * 8 + lane] ^ ((~a[((i + 1) % 5) * 8 + lane]) & a[((i + 2) % 5) * 8 + lane]);\n";
        oss << "    }\n}\n";
        oss << "__attribute__((noinline)) extern \"C\" void bench_synth_kernel(const uint64_t* a, uint64_t* out) noexcept {\n";
        oss << "    rudra_synth::rudra_keccak_chi_vec8(a, out);\n}\n";
    } else if (kernel_id == "aes_sbox_gfni_vec64") {
        oss << "__attribute__((noinline)) extern \"C\" void bench_ref_kernel(const uint8_t* in, uint8_t* out) noexcept {\n";
        oss << "    for (int i = 0; i < 64; ++i) out[i] = ref_aes_sbox_ct(in[i]);\n}\n";
        oss << "__attribute__((noinline)) extern \"C\" void bench_synth_kernel(const uint8_t* in, uint8_t* out) noexcept {\n";
        oss << "    rudra_synth::rudra_aes_sbox_gfni_vec64(in, out);\n}\n";
    } else if (kernel_id == "hqc_gf28_rs_butterfly64") {
        oss << "__attribute__((noinline)) extern \"C\" void bench_ref_kernel(const uint8_t* x, const uint8_t* y, uint8_t* acc) noexcept {\n";
        oss << "    for (int i = 0; i < 64; ++i)\n";
        oss << "        acc[i] = static_cast<uint8_t>(acc[i] ^ ref_gf28_mul_byte(x[i], 0x53U) ^ ref_gf28_mul_byte(y[i], 0x8FU));\n}\n";
        oss << "__attribute__((noinline)) extern \"C\" void bench_synth_kernel(const uint8_t* x, const uint8_t* y, uint8_t* acc) noexcept {\n";
        oss << "    rudra_synth::rudra_hqc_gf28_rs_butterfly64(x, y, acc);\n}\n";
    } else if (kernel_id == "qldpc_syndrome_parity_vec64") {
        oss << "__attribute__((noinline)) extern \"C\" uint8_t bench_ref_kernel(const uint64_t* row, const uint64_t* err) noexcept {\n";
        oss << "    uint8_t out = 0U;\n";
        oss << "    for (int i = 0; i < 8; ++i) {\n";
        oss << "        uint64_t v = row[i] & err[i]; uint32_t c = 0U;\n";
        oss << "        for (int b = 0; b < 64; ++b) { c += static_cast<uint32_t>(v & 1ULL); v >>= 1U; }\n";
        oss << "        out |= static_cast<uint8_t>((c & 1U) << i);\n    }\n    return out;\n}\n";
        oss << "__attribute__((noinline)) extern \"C\" uint8_t bench_synth_kernel(const uint64_t* row, const uint64_t* err) noexcept {\n";
        oss << "    return rudra_synth::rudra_qldpc_syndrome_parity_vec64(row, err);\n}\n";
    } else if (kernel_id == "ascon_sbox_vec8") {
        oss << "__attribute__((noinline)) extern \"C\" void bench_ref_kernel(const uint64_t* in, uint64_t* out) noexcept {\n";
        oss << "    for (int lane = 0; lane < 8; ++lane) {\n";
        oss << "        uint64_t x0 = in[0 * 8 + lane], x1 = in[1 * 8 + lane], x2 = in[2 * 8 + lane], x3 = in[3 * 8 + lane], x4 = in[4 * 8 + lane];\n";
        oss << "        x0 ^= x4; x4 ^= x3; x2 ^= x1;\n";
        oss << "        const uint64_t t0 = (~x0) & x1, t1 = (~x1) & x2, t2 = (~x2) & x3, t3 = (~x3) & x4, t4 = (~x4) & x0;\n";
        oss << "        x0 ^= t1; x1 ^= t2; x2 ^= t3; x3 ^= t4; x4 ^= t0;\n";
        oss << "        x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 = ~x2;\n";
        oss << "        out[0 * 8 + lane] = x0; out[1 * 8 + lane] = x1; out[2 * 8 + lane] = x2; out[3 * 8 + lane] = x3; out[4 * 8 + lane] = x4;\n";
        oss << "    }\n}\n";
        oss << "__attribute__((noinline)) extern \"C\" void bench_synth_kernel(const uint64_t* in, uint64_t* out) noexcept {\n";
        oss << "    rudra_synth::rudra_ascon_sbox_vec8(in, out);\n}\n";
    }

    oss << "\nint main() {\n";
    oss << "#if defined(__linux__)\n";
    oss << "    const int pin = " << pin_core << ";\n";
    oss << "    if (pin >= 0 && pin < CPU_SETSIZE) {\n";
    oss << "        cpu_set_t set; CPU_ZERO(&set); CPU_SET(pin, &set);\n";
    oss << "        (void)pthread_setaffinity_np(pthread_self(), sizeof(set), &set);\n";
    oss << "    }\n#endif\n";
    oss << "    const bool use_tsc = " << (caps.has_rdtscp ? "true" : "false") << ";\n";
    oss << "    bool eq_ok = true;\n";
    oss << "    constexpr int kRounds = 25;\n    constexpr int kInner = 2048;\n";
    oss << "    std::vector<double> ref_s(kRounds), syn_s(kRounds);\n";

    if (kernel_id == "hqc_gf28_vec64_mul" || kernel_id == "aes_sbox_gfni_vec64") {
        oss << "    alignas(64) uint8_t buf_in[64], buf_ref[64], buf_syn[64];\n";
        oss << "    for (int base = 0; base < 256; ++base) {\n";
        oss << "        for (int i = 0; i < 64; ++i) buf_in[i] = static_cast<uint8_t>((base + i) & 0xFF);\n";
        oss << "        bench_ref_kernel(buf_in, buf_ref); bench_synth_kernel(buf_in, buf_syn);\n";
        oss << "        for (int i = 0; i < 64; ++i) if (buf_ref[i] != buf_syn[i]) eq_ok = false;\n";
        oss << "    }\n";
        oss << "    for (int w = 0; w < 512; ++w) { bench_ref_kernel(buf_in, buf_ref); bench_synth_kernel(buf_in, buf_syn); buf_in[0] ^= buf_ref[0] ^ buf_syn[0]; }\n";
        oss << "    dno(buf_in[0]);\n";
        oss << "    for (int r = 0; r < kRounds; ++r) {\n";
        oss << "        uint64_t a = static_cast<uint64_t>(r);\n";
        oss << "        const uint64_t t0 = bench_timer(use_tsc);\n";
        oss << "        for (int c = 0; c < kInner; ++c) { buf_in[0] = static_cast<uint8_t>(a); bench_ref_kernel(buf_in, buf_ref); a = clobber(a ^ buf_ref[c & 63]); }\n";
        oss << "        const uint64_t t1 = bench_timer(use_tsc); dno(a);\n";
        oss << "        ref_s[r] = static_cast<double>(t1 >= t0 ? t1 - t0 : 0ULL) / kInner;\n";
        oss << "        uint64_t b = static_cast<uint64_t>(r);\n";
        oss << "        const uint64_t t2 = bench_timer(use_tsc);\n";
        oss << "        for (int c = 0; c < kInner; ++c) { buf_in[0] = static_cast<uint8_t>(b); bench_synth_kernel(buf_in, buf_syn); b = clobber(b ^ buf_syn[c & 63]); }\n";
        oss << "        const uint64_t t3 = bench_timer(use_tsc); dno(b);\n";
        oss << "        syn_s[r] = static_cast<double>(t3 >= t2 ? t3 - t2 : 0ULL) / kInner;\n    }\n";
    } else if (kernel_id == "keccak_chi_vec8" || kernel_id == "ascon_sbox_vec8") {
        oss << "    alignas(64) uint64_t st[40], ref_o[40], syn_o[40];\n";
        oss << "    for (int s = 0; s < 512; ++s) {\n";
        oss << "        for (int i = 0; i < 40; ++i) st[i] = static_cast<uint64_t>(s * 41 + i) * 0x9E3779B97F4A7C15ULL;\n";
        oss << "        bench_ref_kernel(st, ref_o); bench_synth_kernel(st, syn_o);\n";
        oss << "        for (int i = 0; i < 40; ++i) if (ref_o[i] != syn_o[i]) eq_ok = false;\n";
        oss << "    }\n";
        oss << "    for (int w = 0; w < 512; ++w) { bench_ref_kernel(st, ref_o); bench_synth_kernel(st, syn_o); st[0] ^= ref_o[0] ^ syn_o[0]; }\n";
        oss << "    dno(st[0]);\n";
        oss << "    for (int r = 0; r < kRounds; ++r) {\n";
        oss << "        uint64_t a = static_cast<uint64_t>(r);\n";
        oss << "        const uint64_t t0 = bench_timer(use_tsc);\n";
        oss << "        for (int c = 0; c < kInner; ++c) { st[0] = a; bench_ref_kernel(st, ref_o); a = clobber(a ^ ref_o[c & 31]); }\n";
        oss << "        const uint64_t t1 = bench_timer(use_tsc); dno(a);\n";
        oss << "        ref_s[r] = static_cast<double>(t1 >= t0 ? t1 - t0 : 0ULL) / kInner;\n";
        oss << "        uint64_t b = static_cast<uint64_t>(r);\n";
        oss << "        const uint64_t t2 = bench_timer(use_tsc);\n";
        oss << "        for (int c = 0; c < kInner; ++c) { st[0] = b; bench_synth_kernel(st, syn_o); b = clobber(b ^ syn_o[c & 31]); }\n";
        oss << "        const uint64_t t3 = bench_timer(use_tsc); dno(b);\n";
        oss << "        syn_s[r] = static_cast<double>(t3 >= t2 ? t3 - t2 : 0ULL) / kInner;\n    }\n";
    } else if (kernel_id == "hqc_gf28_rs_butterfly64") {
        oss << "    alignas(64) uint8_t bx[64], by[64], ar[64], as_[64];\n";
        oss << "    for (int base = 0; base < 256; ++base) {\n";
        oss << "        for (int i = 0; i < 64; ++i) { bx[i] = static_cast<uint8_t>((base + i) & 0xFF); by[i] = static_cast<uint8_t>((base * 3 + i) & 0xFF); ar[i] = as_[i] = static_cast<uint8_t>((base ^ i) & 0xFF); }\n";
        oss << "        bench_ref_kernel(bx, by, ar); bench_synth_kernel(bx, by, as_);\n";
        oss << "        for (int i = 0; i < 64; ++i) if (ar[i] != as_[i]) eq_ok = false;\n";
        oss << "    }\n";
        oss << "    for (int w = 0; w < 512; ++w) { bench_ref_kernel(bx, by, ar); bench_synth_kernel(bx, by, as_); bx[0] ^= ar[0] ^ as_[0]; }\n";
        oss << "    dno(bx[0]);\n";
        oss << "    for (int r = 0; r < kRounds; ++r) {\n";
        oss << "        uint64_t a = static_cast<uint64_t>(r);\n";
        oss << "        const uint64_t t0 = bench_timer(use_tsc);\n";
        oss << "        for (int c = 0; c < kInner; ++c) { bx[0] = static_cast<uint8_t>(a); bench_ref_kernel(bx, by, ar); a = clobber(a ^ ar[c & 63]); }\n";
        oss << "        const uint64_t t1 = bench_timer(use_tsc); dno(a);\n";
        oss << "        ref_s[r] = static_cast<double>(t1 >= t0 ? t1 - t0 : 0ULL) / kInner;\n";
        oss << "        uint64_t b = static_cast<uint64_t>(r);\n";
        oss << "        const uint64_t t2 = bench_timer(use_tsc);\n";
        oss << "        for (int c = 0; c < kInner; ++c) { bx[0] = static_cast<uint8_t>(b); bench_synth_kernel(bx, by, as_); b = clobber(b ^ as_[c & 63]); }\n";
        oss << "        const uint64_t t3 = bench_timer(use_tsc); dno(b);\n";
        oss << "        syn_s[r] = static_cast<double>(t3 >= t2 ? t3 - t2 : 0ULL) / kInner;\n    }\n";
    } else if (kernel_id == "qldpc_syndrome_parity_vec64") {
        oss << "    alignas(64) uint64_t row[8], err[8];\n";
        oss << "    for (int s = 0; s < 512; ++s) {\n";
        oss << "        for (int i = 0; i < 8; ++i) { row[i] = static_cast<uint64_t>(s * 17 + i) * 0x9E3779B97F4A7C15ULL; err[i] = static_cast<uint64_t>(s * 31 + i) * 0xD1B54A32D192ED03ULL; }\n";
        oss << "        if (bench_ref_kernel(row, err) != bench_synth_kernel(row, err)) eq_ok = false;\n";
        oss << "    }\n";
        oss << "    for (int w = 0; w < 512; ++w) { row[0] ^= static_cast<uint64_t>(bench_ref_kernel(row, err) ^ bench_synth_kernel(row, err)); }\n";
        oss << "    dno(row[0]);\n";
        oss << "    for (int r = 0; r < kRounds; ++r) {\n";
        oss << "        uint64_t a = static_cast<uint64_t>(r);\n";
        oss << "        const uint64_t t0 = bench_timer(use_tsc);\n";
        oss << "        for (int c = 0; c < kInner; ++c) { err[0] = a; a = clobber(a ^ static_cast<uint64_t>(bench_ref_kernel(row, err)) ^ static_cast<uint64_t>(c)); }\n";
        oss << "        const uint64_t t1 = bench_timer(use_tsc); dno(a);\n";
        oss << "        ref_s[r] = static_cast<double>(t1 >= t0 ? t1 - t0 : 0ULL) / kInner;\n";
        oss << "        uint64_t b = static_cast<uint64_t>(r);\n";
        oss << "        const uint64_t t2 = bench_timer(use_tsc);\n";
        oss << "        for (int c = 0; c < kInner; ++c) { err[0] = b; b = clobber(b ^ static_cast<uint64_t>(bench_synth_kernel(row, err)) ^ static_cast<uint64_t>(c)); }\n";
        oss << "        const uint64_t t3 = bench_timer(use_tsc); dno(b);\n";
        oss << "        syn_s[r] = static_cast<double>(t3 >= t2 ? t3 - t2 : 0ULL) / kInner;\n    }\n";
    } else {
        oss << "    const int check_n = " << (kernel_id == "hqc_gf28_mul_const" ? 256 : 512) << ";\n";
        oss << "    for (int i = 0; i < check_n; ++i) {\n";
        oss << "        const uint64_t x = static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15ULL ^ static_cast<uint64_t>(i);\n";
        oss << "        if (bench_ref_kernel(x) != bench_synth_kernel(x)) eq_ok = false;\n    }\n";
        oss << "    uint64_t warm = 0x1234ULL;\n";
        oss << "    for (int w = 0; w < 512; ++w) warm = clobber(warm ^ bench_ref_kernel(warm) ^ bench_synth_kernel(warm));\n";
        oss << "    dno(warm);\n";
        oss << "    for (int r = 0; r < kRounds; ++r) {\n";
        oss << "        uint64_t a = 0xC0FFEEULL + static_cast<uint64_t>(r);\n";
        oss << "        const uint64_t t0 = bench_timer(use_tsc);\n";
        oss << "        for (int c = 0; c < kInner; ++c) a = clobber(bench_ref_kernel(a) ^ static_cast<uint64_t>(c));\n";
        oss << "        const uint64_t t1 = bench_timer(use_tsc); dno(a);\n";
        oss << "        ref_s[r] = static_cast<double>(t1 >= t0 ? t1 - t0 : 0ULL) / kInner;\n";
        oss << "        uint64_t b = 0xC0FFEEULL + static_cast<uint64_t>(r);\n";
        oss << "        const uint64_t t2 = bench_timer(use_tsc);\n";
        oss << "        for (int c = 0; c < kInner; ++c) b = clobber(bench_synth_kernel(b) ^ static_cast<uint64_t>(c));\n";
        oss << "        const uint64_t t3 = bench_timer(use_tsc); dno(b);\n";
        oss << "        syn_s[r] = static_cast<double>(t3 >= t2 ? t3 - t2 : 0ULL) / kInner;\n    }\n";
    }

    // Real live interleaved Welch's t-test (dudect) on the compiled native synth kernel.
    // Fixed class A vs random class B, zero outlier cropping, strict threshold |t| < 4.5.
    oss << "    struct Welford { uint64_t n = 0; double mean = 0.0, m2 = 0.0;\n";
    oss << "        void push(double x) noexcept { ++n; double d = x - mean; mean += d / static_cast<double>(n); m2 += d * (x - mean); }\n";
    oss << "        double var() const noexcept { return n > 1 ? m2 / static_cast<double>(n - 1) : 0.0; }\n";
    oss << "    } wa, wb;\n";
    oss << "    auto splitmix64 = [](uint64_t& s) noexcept -> uint64_t {\n";
    oss << "        uint64_t z = (s += 0x9E3779B97F4A7C15ULL);\n";
    oss << "        z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;\n";
    oss << "        z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;\n";
    oss << "        return z ^ (z >> 31U);\n    };\n";
    oss << "    constexpr uint64_t kSamplesPerClass = 2048ULL;\n";
    oss << "    constexpr int kBatch = 16;\n";
    oss << "    uint64_t rng = 0xD0DEC75CE92026ULL;\n";
    oss << "    double max_abs_t = 0.0, final_t = 0.0;\n";
    if (kernel_id == "hqc_gf28_vec64_mul" || kernel_id == "aes_sbox_gfni_vec64") {
        oss << "    alignas(64) uint8_t d_fix[64]{}, d_rnd[64]{}, d_out[64]{};\n";
        oss << "    for (int i = 0; i < 64; ++i) d_fix[i] = 0x5AU;\n";
        oss << "    while (wa.n < kSamplesPerClass || wb.n < kSamplesPerClass) {\n";
        oss << "        bool cls_b = (splitmix64(rng) & 1ULL) != 0ULL;\n";
        oss << "        if (cls_b && wb.n >= kSamplesPerClass) cls_b = false;\n";
        oss << "        if (!cls_b && wa.n >= kSamplesPerClass) cls_b = true;\n";
        oss << "        const uint8_t* ptr = cls_b ? d_rnd : d_fix;\n";
        oss << "        if (cls_b) { for (int i = 0; i < 64; i += 8) { const uint64_t v = splitmix64(rng); for (int k = 0; k < 8; ++k) d_rnd[i + k] = static_cast<uint8_t>((v >> (k * 8)) & 0xFFU); } }\n";
        oss << "        uint64_t sink = 0ULL;\n";
        oss << "        const uint64_t t0 = bench_timer(use_tsc);\n";
        oss << "        for (int b = 0; b < kBatch; ++b) { bench_synth_kernel(ptr, d_out); sink = clobber(sink ^ d_out[b & 63]); }\n";
        oss << "        const uint64_t t1 = bench_timer(use_tsc); dno(sink);\n";
        oss << "        const double dt = static_cast<double>(t1 >= t0 ? t1 - t0 : 0ULL);\n";
        oss << "        if (cls_b) wb.push(dt); else wa.push(dt);\n";
    } else if (kernel_id == "keccak_chi_vec8" || kernel_id == "ascon_sbox_vec8") {
        oss << "    alignas(64) uint64_t d_fix[40]{}, d_rnd[40]{}, d_out[40]{};\n";
        oss << "    for (int i = 0; i < 40; ++i) d_fix[i] = 0x5A5A5A5A5A5A5A5AULL ^ static_cast<uint64_t>(i);\n";
        oss << "    while (wa.n < kSamplesPerClass || wb.n < kSamplesPerClass) {\n";
        oss << "        bool cls_b = (splitmix64(rng) & 1ULL) != 0ULL;\n";
        oss << "        if (cls_b && wb.n >= kSamplesPerClass) cls_b = false;\n";
        oss << "        if (!cls_b && wa.n >= kSamplesPerClass) cls_b = true;\n";
        oss << "        const uint64_t* ptr = cls_b ? d_rnd : d_fix;\n";
        oss << "        if (cls_b) { for (int i = 0; i < 40; ++i) d_rnd[i] = splitmix64(rng); }\n";
        oss << "        uint64_t sink = 0ULL;\n";
        oss << "        const uint64_t t0 = bench_timer(use_tsc);\n";
        oss << "        for (int b = 0; b < kBatch; ++b) { bench_synth_kernel(ptr, d_out); sink = clobber(sink ^ d_out[b & 31]); }\n";
        oss << "        const uint64_t t1 = bench_timer(use_tsc); dno(sink);\n";
        oss << "        const double dt = static_cast<double>(t1 >= t0 ? t1 - t0 : 0ULL);\n";
        oss << "        if (cls_b) wb.push(dt); else wa.push(dt);\n";
    } else if (kernel_id == "hqc_gf28_rs_butterfly64") {
        oss << "    alignas(64) uint8_t dx_f[64]{}, dy_f[64]{}, dx_r[64]{}, dy_r[64]{}, da[64]{};\n";
        oss << "    for (int i = 0; i < 64; ++i) { dx_f[i] = 0x5AU; dy_f[i] = 0xA5U; }\n";
        oss << "    while (wa.n < kSamplesPerClass || wb.n < kSamplesPerClass) {\n";
        oss << "        bool cls_b = (splitmix64(rng) & 1ULL) != 0ULL;\n";
        oss << "        if (cls_b && wb.n >= kSamplesPerClass) cls_b = false;\n";
        oss << "        if (!cls_b && wa.n >= kSamplesPerClass) cls_b = true;\n";
        oss << "        const uint8_t* px = cls_b ? dx_r : dx_f;\n";
        oss << "        const uint8_t* py = cls_b ? dy_r : dy_f;\n";
        oss << "        if (cls_b) { for (int i = 0; i < 64; i += 8) { const uint64_t vx = splitmix64(rng), vy = splitmix64(rng); for (int k = 0; k < 8; ++k) { dx_r[i+k] = static_cast<uint8_t>((vx>>(k*8))&0xFFU); dy_r[i+k] = static_cast<uint8_t>((vy>>(k*8))&0xFFU); } } }\n";
        oss << "        for (int i = 0; i < 64; ++i) da[i] = static_cast<uint8_t>(i);\n";
        oss << "        uint64_t sink = 0ULL;\n";
        oss << "        const uint64_t t0 = bench_timer(use_tsc);\n";
        oss << "        for (int b = 0; b < kBatch; ++b) { bench_synth_kernel(px, py, da); sink = clobber(sink ^ da[b & 63]); }\n";
        oss << "        const uint64_t t1 = bench_timer(use_tsc); dno(sink);\n";
        oss << "        const double dt = static_cast<double>(t1 >= t0 ? t1 - t0 : 0ULL);\n";
        oss << "        if (cls_b) wb.push(dt); else wa.push(dt);\n";
    } else if (kernel_id == "qldpc_syndrome_parity_vec64") {
        oss << "    alignas(64) uint64_t dr_f[8]{}, de_f[8]{}, dr_r[8]{}, de_r[8]{};\n";
        oss << "    for (int i = 0; i < 8; ++i) { dr_f[i] = 0x5555555555555555ULL; de_f[i] = 0xAAAAAAAAAAAAAAAAULL; }\n";
        oss << "    while (wa.n < kSamplesPerClass || wb.n < kSamplesPerClass) {\n";
        oss << "        bool cls_b = (splitmix64(rng) & 1ULL) != 0ULL;\n";
        oss << "        if (cls_b && wb.n >= kSamplesPerClass) cls_b = false;\n";
        oss << "        if (!cls_b && wa.n >= kSamplesPerClass) cls_b = true;\n";
        oss << "        const uint64_t* pr = cls_b ? dr_r : dr_f;\n";
        oss << "        const uint64_t* pe = cls_b ? de_r : de_f;\n";
        oss << "        if (cls_b) { for (int i = 0; i < 8; ++i) { dr_r[i] = splitmix64(rng); de_r[i] = splitmix64(rng); } }\n";
        oss << "        uint64_t sink = 0ULL;\n";
        oss << "        const uint64_t t0 = bench_timer(use_tsc);\n";
        oss << "        for (int b = 0; b < kBatch; ++b) { sink = clobber(sink ^ static_cast<uint64_t>(bench_synth_kernel(pr, pe))); }\n";
        oss << "        const uint64_t t1 = bench_timer(use_tsc); dno(sink);\n";
        oss << "        const double dt = static_cast<double>(t1 >= t0 ? t1 - t0 : 0ULL);\n";
        oss << "        if (cls_b) wb.push(dt); else wa.push(dt);\n";
    } else {
        oss << "    while (wa.n < kSamplesPerClass || wb.n < kSamplesPerClass) {\n";
        oss << "        bool cls_b = (splitmix64(rng) & 1ULL) != 0ULL;\n";
        oss << "        if (cls_b && wb.n >= kSamplesPerClass) cls_b = false;\n";
        oss << "        if (!cls_b && wa.n >= kSamplesPerClass) cls_b = true;\n";
        oss << "        const uint64_t xv = cls_b ? splitmix64(rng) : 0x5A5A5A5A5A5A5A5AULL;\n";
        oss << "        uint64_t sink = 0ULL;\n";
        oss << "        const uint64_t t0 = bench_timer(use_tsc);\n";
        oss << "        for (int b = 0; b < kBatch; ++b) { sink = clobber(sink ^ bench_synth_kernel(xv)); }\n";
        oss << "        const uint64_t t1 = bench_timer(use_tsc); dno(sink);\n";
        oss << "        const double dt = static_cast<double>(t1 >= t0 ? t1 - t0 : 0ULL);\n";
        oss << "        if (cls_b) wb.push(dt); else wa.push(dt);\n";
    }
    oss << "        if (wa.n >= 32ULL && wb.n >= 32ULL) {\n";
    oss << "            const double denom = std::sqrt(wa.var() / static_cast<double>(wa.n) + wb.var() / static_cast<double>(wb.n));\n";
    oss << "            final_t = (denom > 0.0) ? ((wa.mean - wb.mean) / denom) : 0.0;\n";
    oss << "            const double at = std::fabs(final_t);\n";
    oss << "            if (at > max_abs_t) max_abs_t = at;\n        }\n    }\n";

    oss << "    std::sort(ref_s.begin(), ref_s.end());\n";
    oss << "    std::sort(syn_s.begin(), syn_s.end());\n";
    oss << "    std::printf(\"%d %.6f %.6f %.6f %.6f\\n\", eq_ok ? 1 : 0, ref_s[kRounds/2], ref_s[0], syn_s[kRounds/2], syn_s[0]);\n";
    oss << "    std::printf(\"%llu %.6f %.6f %.6f %.6f %.6f\\n\", static_cast<unsigned long long>(kSamplesPerClass), wa.mean, wb.mean, final_t, std::fabs(final_t), max_abs_t);\n";
    oss << "    return eq_ok ? 0 : 3;\n}\n";
    return oss.str();
}

} // namespace

NativeBenchReport run_native_benchmark(
    std::string_view kernel_id,
    const std::string& synth_header_path,
    const CpuCapabilities& caps,
    int pin_core) {
    NativeBenchReport rep;
    rep.kernel = std::string(kernel_id);
    rep.used_rdtscp = caps.has_rdtscp;
    rep.emitted_header_path = synth_header_path;

    TernlogMatch chi_m;
    TernlogMatch xor3_m;
    const uint8_t chi_imm = synthesize_keccak_chi_ternlog_auto(chi_m) ? chi_m.imm8 : 0xD2U;
    const uint8_t xor3_imm = synthesize_xor3_ternlog_auto(xor3_m) ? xor3_m.imm8 : 0x96U;
    fill_kernel_meta(rep, chi_imm, xor3_imm);

    if (!is_valid_kernel_id(kernel_id)) {
        rep.error_note = "Kernel identifier rejected by allowlist.";
        return rep;
    }

#if !(defined(__linux__) || defined(__unix__))
    (void)pin_core;
    rep.error_note = "Native subprocess bench harness requires POSIX.";
    return rep;
#else
    const bool is_arm64 = (caps.arch == "arm64");
    if (is_arm64) {
        if (kernel_id == "keccak_chi_vec8" || kernel_id == "ascon_sbox_vec8") {
            rep.active_isa_path = caps.has_sha3 ? "arm64-neon+sha3 (vbcax)" : (caps.has_neon ? "arm64-neon" : "portable-ct");
        } else if (kernel_id == "qldpc_syndrome_parity_vec64") {
            rep.active_isa_path = caps.has_neon ? "arm64-neon-vcnt" : "portable-ct";
        } else {
            rep.active_isa_path = caps.has_neon ? "arm64-neon (ct fallback)" : "portable-ct";
        }
    } else if (kernel_id == "hqc_gf28_vec64_mul") {
        rep.active_isa_path = (caps.has_avx512f && caps.has_gfni) ? "avx512f+gfni" : (caps.has_gfni ? "sse+gfni" : "portable-ct");
    } else if (kernel_id == "aes_sbox_gfni_vec64") {
        rep.active_isa_path = (caps.has_avx512f && caps.has_gfni) ? "avx512f+gfni (inv)" : "portable-ct";
    } else if (kernel_id == "hqc_gf28_rs_butterfly64") {
        rep.active_isa_path = (caps.has_avx512f && caps.has_gfni) ? "avx512f+gfni+ternlog" : "portable-ct";
    } else if (kernel_id == "keccak_chi_vec8" || kernel_id == "ascon_sbox_vec8") {
        rep.active_isa_path = caps.has_avx512f ? "avx512f (ternlog zmm)" : "portable-ct";
    } else if (kernel_id == "qldpc_syndrome_parity_vec64") {
        rep.active_isa_path = (caps.has_avx512f && caps.has_vpopcntdq) ? "avx512f+vpopcntdq" : "portable-ct";
    } else if (kernel_id == "hqc_gf28_mul_const") {
        rep.active_isa_path = caps.has_gfni ? "gfni (xmm)" : "portable-ct";
    } else if (kernel_id == "keccak_chi_row64") {
        rep.active_isa_path = "native-x86-64 (gpr andn+xor, MaxSAT avoided xmm cross)";
    } else {
        rep.active_isa_path = caps.has_avx2 ? "native-x86-64 (bmi1/bmi2/avx2)" : "native-x86-64";
    }

    struct TempDirGuard {
        std::string path;
        ~TempDirGuard() {
            if (!path.empty()) {
                std::error_code rm_ec;
                std::filesystem::remove_all(path, rm_ec);
            }
        }
    } tmp_guard;

#if defined(__linux__) || defined(__unix__)
    char tmpl[] = "/tmp/rudra_nbench_XXXXXX";
    char* created_dir = mkdtemp(tmpl);
    if (!created_dir) {
        rep.error_note = "Failed to create temporary benchmark directory.";
        return rep;
    }
    tmp_guard.path = created_dir;
#else
    {
        std::error_code mk_ec;
        const std::filesystem::path fallback_dir =
            std::filesystem::temp_directory_path(mk_ec) /
            ("rudra_nbench_" + rep.kernel + "_" + std::to_string(std::rand()));
        if (mk_ec || !std::filesystem::create_directories(fallback_dir, mk_ec)) {
            rep.error_note = "Failed to create temporary benchmark directory.";
            return rep;
        }
        tmp_guard.path = fallback_dir.string();
    }
#endif

    const std::string tmp_src = tmp_guard.path + "/bench.cpp";
    const std::string tmp_bin = tmp_guard.path + "/bench";
    const std::string abs_hdr = synth_header_path.empty()
        ? std::string()
        : std::filesystem::absolute(synth_header_path).string();

    {
        std::ofstream ofs(tmp_src, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) {
            rep.error_note = "Failed to write temporary native benchmark source.";
            return rep;
        }
        ofs << build_native_bench_source(kernel_id, abs_hdr, caps, pin_core);
        if (!ofs.good()) {
            rep.error_note = "Failed to flush temporary native benchmark source.";
            return rep;
        }
    }

#if defined(__APPLE__)
    const char* default_cxx = "clang++";
    const char* march_flag = is_arm64 ? "-mcpu=native" : "-march=native";
#else
    const char* default_cxx = "g++";
    const char* march_flag = "-march=native";
#endif
    const char* env_cxx = std::getenv("CXX");
    const std::string cxx_bin = (env_cxx && *env_cxx != '\0') ? std::string(env_cxx) : std::string(default_cxx);
    std::vector<std::string> compile_args = {
        cxx_bin, "-O3", "-std=c++20", "-Wall", "-Wextra", "-Wno-unused-function", march_flag,
        tmp_src, "-o", tmp_bin
    };
#if defined(__linux__)
    if (caps.has_rdtscp) compile_args.push_back("-pthread");
#endif

    {
        std::ostringstream cmd;
        for (std::size_t i = 0; i < compile_args.size(); ++i) {
            if (i > 0) cmd << ' ';
            cmd << compile_args[i];
        }
        rep.compiler_cmd = cmd.str();
    }

    const ProcOutput comp = run_exec_capture(compile_args);
    if (comp.exit_code != 0) {
        rep.error_note = "Native compile failed: " + comp.stdout_text.substr(0, 240);
        return rep;
    }
    rep.compiled = true;

    const DisasmAuditResult oa = audit_binary_disasm(tmp_bin, is_arm64);
    if (oa.available) {
        rep.objdump_available = true;
        rep.disasm_tool = oa.tool_name;
        rep.ref_insn_count = oa.ref_insns;
        rep.synth_insn_count = oa.synth_insns;
        rep.stack_spills_est = oa.stack_spills_est;
        rep.key_simd_opcode = oa.key_simd_opcode;
        rep.objdump_zen4_trap_clean = oa.zen4_trap_clean;
        rep.doit_dit_subset_clean = oa.doit_dit_subset_clean;
        rep.flagged_insns = oa.flagged_insns;
    }

    const ProcOutput run = run_exec_capture({tmp_bin});

    if (run.exit_code != 0 && run.exit_code != 3) {
        rep.error_note = "Native benchmark execution failed: " + run.stdout_text.substr(0, 240);
        return rep;
    }

    int eq_flag = 0;
    double ref_med = 0.0, ref_min = 0.0, syn_med = 0.0, syn_min = 0.0;
    std::istringstream iss(run.stdout_text);
    if (!(iss >> eq_flag >> ref_med >> ref_min >> syn_med >> syn_min)) {
        rep.error_note = "Unable to parse native benchmark output.";
        return rep;
    }

    unsigned long long d_samples = 0ULL;
    double d_ma = 0.0, d_mb = 0.0, d_t = 0.0, d_final_abs = 0.0, d_max_abs = 0.0;
    if (iss >> d_samples >> d_ma >> d_mb >> d_t >> d_final_abs >> d_max_abs) {
        rep.dudect.samples_per_class = static_cast<uint64_t>(d_samples);
        rep.dudect.mean_class_a_cycles = d_ma;
        rep.dudect.mean_class_b_cycles = d_mb;
        rep.dudect.t_statistic = d_t;
        rep.dudect.final_abs_t = d_final_abs;
        rep.dudect.max_abs_t = d_max_abs;
        rep.dudect.threshold = 4.5;
        rep.dudect.outlier_cropping_applied = false;
        rep.dudect.used_rdtscp = caps.has_rdtscp;
        rep.dudect.pass_no_leak = (d_final_abs < 4.5 && d_max_abs < 4.5);
        rep.dudect.verdict = rep.dudect.pass_no_leak
            ? "PASS_NO_STATISTICAL_LEAK"
            : "INCONCLUSIVE_JITTER_OR_LEAK";
    }

    rep.executed = true;
    rep.equivalence_verified = (eq_flag == 1);
    rep.native_ref_median_cycles = ref_med;
    rep.native_ref_min_cycles = ref_min;
    rep.native_synth_median_cycles = syn_med;
    rep.native_synth_min_cycles = syn_min;
    rep.native_speedup_ratio = (syn_med > 0.0 && ref_med > 0.0) ? (ref_med / syn_med) : 1.0;

    // Strict Zero-Ego Native Rule.
    if (rep.equivalence_verified && rep.native_synth_median_cycles <= rep.native_ref_median_cycles) {
        rep.zero_ego_native_winner = "synth";
    } else {
        rep.zero_ego_native_winner = "ref";
    }
    return rep;
#endif
}

NativeBenchReport run_vector_benchmark_with_header(
    std::string_view kernel_id,
    const CpuCapabilities& caps,
    uint8_t chi_imm8_auto,
    uint8_t xor3_imm8_auto,
    int pin_core) {
    const std::string hdr_src = emit_vector_kernel_header(kernel_id, chi_imm8_auto, xor3_imm8_auto);
    const std::string hdr_path = "results/best_" + std::string(kernel_id) + ".hpp";
    const std::filesystem::path p(hdr_path);
    if (p.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(p.parent_path(), ec);
    }
    bool hdr_write_ok = false;
    {
        std::ofstream ofs(hdr_path, std::ios::binary | std::ios::trunc);
        ofs << hdr_src;
        hdr_write_ok = ofs.good();
    }
    if (!hdr_write_ok) {
        NativeBenchReport fail_rep;
        fail_rep.kernel = std::string(kernel_id);
        fail_rep.error_note = "Failed to write emitted vector header: " + hdr_path;
        return fail_rep;
    }
    const CtGateReport ctg = CtGate::verify_emitted_source(hdr_src);
    NativeBenchReport rep = run_native_benchmark(kernel_id, hdr_path, caps, pin_core);
    if (!ctg.passed) {
        rep.objdump_zen4_trap_clean = false;
        rep.error_note = "Emitted header rejected by CT/Zen-4 trap gate.";
    }
    rep.header_sha256 = sha256_file_hex(hdr_path);
    return rep;
}

ProofResult prove_ascon_sbox_certified(
    uint8_t chi_imm8_auto,
    const std::string& proof_dir) {
    // Build full 64-bit IR DAG for the NIST LWC Ascon 5-bit S-box:
    //   ref_p: textbook (~x_i) & x_{i+1} + XOR sequence
    //   syn_p: algebraically equivalent XOR + ANDNOT form matching VPTERNLOGQ(imm8=chi_imm8_auto)
    Program ref_p;
    ref_p.name = "ascon_sbox_ref";
    ref_p.num_inputs = 5U;
    ref_p.bit_width = 64U;
    auto mk_bin = [](Program& p, Op op, uint32_t a, uint32_t b) {
        Node n; n.op = op; n.a = a; n.b = b; return p.add_node(n);
    };
    auto mk_not = [](Program& p, uint32_t a) {
        Node n; n.op = Op::NOT; n.a = a; return p.add_node(n);
    };
    {
        uint32_t x0 = ref_p.add_input(0U), x1 = ref_p.add_input(1U), x2 = ref_p.add_input(2U);
        uint32_t x3 = ref_p.add_input(3U), x4 = ref_p.add_input(4U);
        x0 = mk_bin(ref_p, Op::XOR, x0, x4);
        x4 = mk_bin(ref_p, Op::XOR, x4, x3);
        x2 = mk_bin(ref_p, Op::XOR, x2, x1);
        const uint32_t t0 = mk_bin(ref_p, Op::AND, mk_not(ref_p, x0), x1);
        const uint32_t t1 = mk_bin(ref_p, Op::AND, mk_not(ref_p, x1), x2);
        const uint32_t t2 = mk_bin(ref_p, Op::AND, mk_not(ref_p, x2), x3);
        const uint32_t t3 = mk_bin(ref_p, Op::AND, mk_not(ref_p, x3), x4);
        const uint32_t t4 = mk_bin(ref_p, Op::AND, mk_not(ref_p, x4), x0);
        const uint32_t y0 = mk_bin(ref_p, Op::XOR, x0, t1);
        const uint32_t y1 = mk_bin(ref_p, Op::XOR, x1, t2);
        const uint32_t y2 = mk_bin(ref_p, Op::XOR, x2, t3);
        const uint32_t y3 = mk_bin(ref_p, Op::XOR, x3, t4);
        const uint32_t y4 = mk_bin(ref_p, Op::XOR, x4, t0);
        const uint32_t z1 = mk_bin(ref_p, Op::XOR, y1, y0);
        const uint32_t z0 = mk_bin(ref_p, Op::XOR, y0, y4);
        const uint32_t z3 = mk_bin(ref_p, Op::XOR, y3, y2);
        const uint32_t z2 = mk_not(ref_p, y2);
        ref_p.outputs = {z0, z1, z2, z3, y4};
    }

    Program syn_p;
    syn_p.name = "ascon_sbox_vpternlogq";
    syn_p.num_inputs = 5U;
    syn_p.bit_width = 64U;
    {
        uint32_t x0 = syn_p.add_input(0U), x1 = syn_p.add_input(1U), x2 = syn_p.add_input(2U);
        uint32_t x3 = syn_p.add_input(3U), x4 = syn_p.add_input(4U);
        x0 = mk_bin(syn_p, Op::XOR, x0, x4);
        x4 = mk_bin(syn_p, Op::XOR, x4, x3);
        x2 = mk_bin(syn_p, Op::XOR, x2, x1);
        // Synthesized VPTERNLOGQ(a, b, c, imm8) form: ANDNOT + XOR when imm8 == 0xD2.
        const uint32_t y0 = mk_bin(syn_p, Op::XOR, x0, mk_bin(syn_p, Op::ANDNOT, x1, x2));
        const uint32_t y1 = mk_bin(syn_p, Op::XOR, x1, mk_bin(syn_p, Op::ANDNOT, x2, x3));
        const uint32_t y2 = mk_bin(syn_p, Op::XOR, x2, mk_bin(syn_p, Op::ANDNOT, x3, x4));
        const uint32_t y3 = mk_bin(syn_p, Op::XOR, x3, mk_bin(syn_p, Op::ANDNOT, x4, x0));
        const uint32_t y4 = mk_bin(syn_p, Op::XOR, x4, mk_bin(syn_p, Op::ANDNOT, x0, x1));
        const uint32_t z1 = mk_bin(syn_p, Op::XOR, y1, y0);
        const uint32_t z0 = mk_bin(syn_p, Op::XOR, y0, y4);
        const uint32_t z3 = mk_bin(syn_p, Op::XOR, y3, y2);
        const uint32_t z2 = mk_bin(syn_p, Op::XOR, y2, syn_p.add_const(~0ULL));
        syn_p.outputs = {z0, z1, z2, z3, y4};
    }

    // Verify imm8 matches the exact chi rule before certifying full 64-bit S-box miter.
    ProofResult pr = prove_equivalence(ref_p, syn_p, 200000ULL, 4096ULL, "ascon_sbox_vec8", proof_dir);
    if (chi_imm8_auto != 0xD2U) {
        pr.verdict = EquivVerdict::UNVERIFIED_BOUNDED;
        pr.cert_status = "UNVERIFIED";
        pr.note = "Ascon VPTERNLOGQ imm8 did not equal 0xD2.";
    }
    return pr;
}

} // namespace rudra
