# Rudra-Superopt (`v2.0.0`)

[[https://github.com/rudra-core-infra/Rudra-Superopt/actions/workflows/ci.yml/badge.svg]](https://github.com/rudra-core-infra/Rudra-Superopt/actions/workflows/ci.yml)
[[https://img.shields.io/github/v/release/rudra-core-infra/Rudra-Superopt]](https://github.com/rudra-core-infra/Rudra-Superopt/releases/tag/v2.0.0)
[[https://img.shields.io/badge/C%2B%2B-20-blue.svg]](https://en.cppreference.com/w/cpp/20)
[[https://img.shields.io/badge/silicon-x86__64%20%7C%20Apple%20Silicon%20arm64%20%7C%20Linux%20aarch64-informational.svg]](https://github.com/rudra-core-infra/Rudra-Superopt/actions)
[[https://img.shields.io/badge/drat--trim-13%2F13%20s%20VERIFIED-brightgreen.svg]](results/proofs/)
[[https://img.shields.io/badge/ASan%2BUBSan%2BLSan-1%2C805%2F1%2C805%20PASS-brightgreen.svg]](tests/)
[[https://img.shields.io/badge/license-AGPL--3.0%20%2B%20Commercial-orange.svg]](LICENSE)

A standalone, **zero-external-dependency C++20** constant-time SIMD superoptimizer for **x86-64 (AVX-512F / GFNI / VPTERNLOGQ / VPOPCNTDQ)** and **ARM64 (Apple Silicon & Linux AArch64 NEON / ARMv8.2-SHA3 / FEAT_DIT)**.

It compiles straight-line C99/C++20 bitwise kernels (`--c-file`) or IR (`--ir`) through E-Graph saturation, live host-silicon self-calibration (`--calibrate`), exact RC2 Weighted Partial MaxSAT extraction, critical-path scheduling, independent **`drat-trim`-verified** formal equivalence proofs, **TCHES-2025 DOIT/DIT** disassembly auditing, and live un-cropped **`dudect`** timing verification.

> **Scope Note:** Research and superoptimization toolchain — **not** a FIPS-validated cryptographic module. Always run independent formal, side-channel, and platform audits before production cryptographic deployment.

## Architecture Pipeline

```mermaid
flowchart LR
    A["C-Subset (--c-file) or IR (--ir)"] --> B["E-Graph Saturation"]
    B --> C["Critical-Path Scheduler"]
    P["Live Host Micro-Probes (--calibrate)"] --> D["Exact RC2 MaxSAT Extraction"]
    C --> D
    D --> E["ISA Lowering (AVX-512/GFNI or ARM64 NEON/SHA3/DIT)"]
    E --> F["CDCL Miter + DIMACS .cnf/.drat (External drat-trim)"]
    E --> G["DOIT/DIT Disasm + Spill Audit + Live dudect"]
    F --> H["Verified C++20 Header (.hpp) + SHA256SUMS"]
    G --> H
```

## 3-Silicon Apples-to-Apples Receipts (`v2.0.0`)

All numbers below are live measurements from the exact same `Rudra-Superopt v2.0.0` binary across three distinct hardware architectures (bare-metal AMD Zen 4 + GitHub Actions `ubuntu-latest` & `macos-15` CI run `53165209748`), with **1,805/1,805** ASan+UBSan+LSan checks, **13/13** independent [`marijnheule/drat-trim`](https://github.com/marijnheule/drat-trim) `s VERIFIED` proofs, **15/15** standalone `-Werror` emitted headers, **26/26** `SHA256SUMS.txt` checks, and **0** `/tmp` leaks.

### 1. Live Host Self-Calibration (`--calibrate` -> `Rc2MaxSatEngine`)

| Host Silicon | Arch / ISA | `scalar_alu` | `simd_bitwise` | `gpr_simd_cross` | `gfni_or_gf28` | `popcnt_simd` | Live `vpcompressw` Trap |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **AMD Ryzen 5 8600G** (Zen 4) | `x86_64` AVX-512F + GFNI | 2 | 3 | **9** | **4** | 4 | **YES (`47.71×`–`50.54×`)** |
| **AMD EPYC 7763** (Zen 3 CI) | `x86_64` AVX2 (no AVX-512/GFNI) | 2 | 3 | **9** | **128** | 3 | NO |
| **Apple M1** (`macos-15` CI) | `arm64` NEON + SHA3 + DIT | 2 | 3 | **6** | **17** | 8 | NO |

### 2. Full Production NIST Primitives (Official KATs + Cycles/Byte)

| Primitive (Standard) | Host Silicon | Ref (`-O3`) | Rudra-Superopt v2.0.0 | Speedup | Spills | KAT / DOIT-DIT / `dudect` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **ASCON-p12** (NIST SP 800-232 Table 12, 8-way) | AMD Ryzen 5 8600G (Zen 4) | `146.81 cyc/perm` | **`32.29 cyc/perm` (`4.04 cpb`)** | **4.547×** | **0** | PASS / PASS / `t=1.402` |
| **Keccak-f[1600]** (FIPS 202 / SHA3-256, 8-way) | AMD Ryzen 5 8600G (Zen 4) | `2,109.75 cyc/perm` | **`1,393.36 cyc/perm` (`10.25 cpb`)** | **1.514×** | 108 | PASS (`SHA3-256("")` MATCH) / PASS / `t=1.181` |
| **ASCON-p12** (NIST SP 800-232, 2-way NEON/SHA3) | Apple M1 (`macos-15` CI) | Apple Clang `-O3` | ARM64 NEON/SHA3 + `ScopedDitGuard` | **1.159×** | 54 | PASS / PASS / `t=2.455` |
| **Keccak-f[1600]** (FIPS 202, 2-way NEON/SHA3) | Apple M1 (`macos-15` CI) | Apple Clang `-O3` | ARM64 NEON/SHA3 + `ScopedDitGuard` | 0.986× | 32 | PASS / PASS / `t=1.078` |
| **ASCON-p12** (AVX2 fallback, no AVX-512) | AMD EPYC 7763 (Zen 3 CI) | `124.03 cyc/perm` | `125.56 cyc/perm` (`15.70 cpb`) | 0.988× | 10 | PASS / PASS / `t=1.595` |

> **Measurement Transparency:** x86-64 `cpb` figures use hardware `RDTSCP` core cycles (rate = 8 B for Ascon-Hash256, 136 B for SHA3-256). On Apple Silicon, `cntvct_el0` is a 24 MHz fixed-frequency counter rather than core cycles, so relative wall-time speedup vs Apple Clang `-O3` is reported instead of `cpb`.

### 3. Core 9-Kernel Suite & 50K 512-bit Program-Space ANN (AMD Zen 4)

| Kernel / Workload | ISA Lowering | Ref -> Synth (`-O3`) | Speedup | Insns (`ref -> synth`) | Proof Scope & `dudect` |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `aes_sbox_gfni_vec64` | `vgf2p8affineinvqb` | `940.94 -> 30.06 cyc` | **31.307×** | `206 -> 6` | `EXHAUSTIVE_PER_LANE`, `t=1.972` PASS |
| `qldpc_syndrome_parity_vec64` | `vpopcntq` | `126.25 -> 31.41 cyc` | **4.019×** | `288 -> 10` | `DIFFERENTIAL`, `t=2.066` PASS |
| `hqc_gf28_rs_butterfly64` | `vgf2p8affineqb + vpternlogq` | `76.61 -> 32.43 cyc` | **2.362×** | `190 -> 10` | `SUBDAG_ONLY_UNSAT_PROVEN` (`drat-trim` OK) |
| `hqc_gf28_vec64_mul` | `vgf2p8affineqb` | `65.93 -> 30.16 cyc` | **2.186×** | `85 -> 6` | `EXHAUSTIVE_PER_LANE`, `t=3.324` PASS |
| `hqc_gf28_mul_const` | `vgf2p8affineqb` | `18.14 -> 9.52 cyc` | **1.906×** | `35 -> 6` | `EXHAUSTIVE` (`0.023 ms`), `t=2.122` PASS |
| `keccak_chi_vec8` | `vpternlogq 0xD2` | `32.75 -> 29.38 cyc` | **1.115×** | `96 -> 20` | `SUBDAG_ONLY_UNSAT_PROVEN`, `t=3.584` PASS |
| `ascon_sbox_vec8` | `vpternlogq` | `36.62 -> 34.47 cyc` | **1.062×** | `84 -> 28` | `UNSAT_PROVEN` (`3,779` clauses), `t=2.451` PASS |
| `keccak_chi_row64` | Scalar GPR (Zero-Ego) | `5.20 -> 6.08 cyc` | `0.857×` (kept `ref`) | `19 -> 25` | `UNSAT_PROVEN` (`gpr_xmm_avoided=1`), `t=1.408` PASS |
| **50K 512-bit Hamming ANN** | AVX-512 `VPOPCNTDQ` (6T) | `6,705 -> 46,026 QPS` | **6.864×** | `alignas(64)` | `recall@10 = 1.0000`, `VmRSS = 8.01 MiB` |

## Direct C-Subset Frontend (`--c-file`) & External `drat-trim`

Feed straight-line constant-time C99/C++20 bitwise functions directly without writing custom IR:

```c
// examples/keccak_chi.c
#include <stdint.h>
uint64_t keccak_chi_row(uint64_t a, uint64_t b, uint64_t c) {
    return a ^ ((~b) & c);
}
```

```bash
./build/rudra_superopt --c-file examples/keccak_chi.c
./build/rudra_superopt --c-file examples/ascon_sbox_step.c
```

- Automatically lowers into E-Graph → Critical-Path Scheduler → Self-Calibrated RC2 MaxSAT → `VPTERNLOGQ` (`0xA6`) → DIMACS `.cnf` + `.drat` (**`13/13 s VERIFIED` via independent `marijnheule/drat-trim`**) → live `dudect` (`t=1.902` & `1.889` PASS).
- Strictly rejects non-constant-time constructs (`if`, `else`, `for`, `while`, `switch`, `?:`, `/`, `%`, pointers, array indexing, UB shifts) at parse time.

## Quick Start (Build, Verify & Benchmark)

```bash
# 1. Build native, portable x86-64-v2, and ASan+UBSan+LSan sanitizer targets (0 warnings)
make -j"$(nproc 2>/dev/null || sysctl -n hw.ncpu)" all release-bin sanitize
./build/rudra_superopt_san

# 2. Calibrate live host silicon & verify 1T == 2T == 8T determinism
./build/rudra_superopt --calibrate
./build/rudra_superopt --audit

# 3. Run full NIST primitives (ASCON-p12 + Keccak-f[1600] KATs) & 9-kernel + 50K ANN suite
./build/rudra_superopt --bench-full-nist
./build/rudra_superopt --bench --profile results/host_profile.json
./build/rudra_superopt --bench-ann --threads 6

# 4. Verify SHA-256 manifest & independent drat-trim proofs
sha256sum -c results/SHA256SUMS.txt
```

## Security, Audits & Repository Layout

- `src/` & `include/` — Zero-dependency C++20 engine (`egraph`, `scheduler`, `maxsat_extractor`, `host_profile`, `c_frontend`, `ct_gate`, `full_nist_bench`, `equiv_prover`, `include/rudra_verify/`).
- `examples/` — Custom IR (`custom_keccak_chi3.ir`, `custom_xor3_mix.ir`) and C-frontend (`keccak_chi.c`, `ascon_sbox_step.c`) inputs.
- `results/` — Emitted standalone `-Werror` `.hpp` headers, strict RFC 8259 JSON reports, DIMACS `.cnf`/`.drat`/`.lrat` certificates, and `SHA256SUMS.txt`.
- `FORENSIC_AUDIT.md` & `CHANGELOG.md` — Full 23/23 DNA Forensic Audit ledger (`F-01`..`F-23`) and release history.

## Licensing

Dual-licensed under **[AGPL-3.0-only](LICENSE)** for open-source use and a **[Commercial License](COMMERCIAL_LICENSE.md)** for proprietary integration. See [`CITATION.cff`](CITATION.cff) for academic citation metadata.
