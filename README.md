# Rudra-Superopt v2.0.0 (`Hostile-PhD-Proof Full-Primitive + C-Frontend + External drat-trim`)

> **Research / Superoptimizer Engine — NOT FIPS-validated cryptographic software.** Do not deploy synthesized or reference kernels as certified cryptographic modules without independent formal, side-channel, and platform audits.

A standalone, zero-external-dependency **C++20** constant-time x86-64 (AMD Zen 4) & ARM64 (Apple Silicon / Linux AArch64) kernel superoptimizer fusing:
- **Stage 1 — Algebraic E-Graph Saturation & Critical-Path Scheduling** (`include/egraph.hpp`, `src/egraph.cpp`, `include/rudra/scheduler.hpp`, `src/scheduler.cpp`)
- **Stage 2 — BitStrata-Style 512-bit Binary Hamming ANN + Exact RC2 Weighted Partial MaxSAT Extraction** (`include/program_vec_index.hpp`, `src/program_vec_index.cpp`, `include/maxsat_extractor.hpp`, `src/maxsat_extractor.cpp`)
  - Contiguous `alignas(64)` 64-byte-per-state fingerprint table (1 exact cache line per program state)
  - Runtime-guarded 4-way unrolled AVX-512 `VPOPCNTDQ` + `_mm_prefetch`, AVX2 nibble-LUT, ARM64 NEON `vcntq_u8` (`arm64-neon-vcnt`), and portable `std::popcount` fallback
  - Zero-allocation top-K queries via `alignas(128)` per-thread scratch heaps and deterministic `(hamming_dist, program_id)` tie-breaking
- **Stage 3 — Constant-Time & DOIT/DIT Hardware-Contract Gate + Spill Audit** (`include/ct_gate.hpp`, `src/ct_gate.cpp`, `src/native_bench.cpp`) — rejects secret branches, secret-indexed LUTs, integer division, and `vpcompressw`/`vpcompressd`/`vpexpandw`/`vpexpandd` traps; audits disassembly via `objdump` / `llvm-objdump` / `otool -tV` with `stack_spills_est` and emits ARM64 `ScopedDitGuard`
- **Stage 4 — Full Production NIST Primitives (`--bench-full-nist`) + Live Host Self-Calibration (`--calibrate` / `--profile`) + Native `-O3` Harness** (`include/rudra/full_nist_bench.hpp`, `include/rudra/host_profile.hpp`, `include/native_bench.hpp`)
- **Stage 5 — Certified CDCL + DIMACS `.cnf` / `.drat` / `.lrat` Proofs + Independent CI `drat-trim` + Strict `dudect` (`|t| < 4.5`)** (`include/equiv_prover.hpp`, `include/rudra_verify/`)
- **Direct C-Subset Frontend (`--c-file`)** (`include/rudra/c_frontend.hpp`, `src/c_frontend.cpp`) — parses straight-line CT C99/C++20 bitwise functions (`examples/keccak_chi.c`, `examples/ascon_sbox_step.c`) straight into the full optimization and formal verification pipeline.

## Build, Verify & Benchmark
```bash
make -j4 all release-bin sanitize
./build/rudra_superopt_san
./build/rudra_superopt --calibrate --json results/host_profile.json
./build/rudra_superopt --audit --iters 150 --seed 0x5CE92026 --json results/audit_report.json
./build/rudra_superopt --bench-full-nist --json results/full_nist_report.json
./build/rudra_superopt --bench-ann --threads 4 --seed 0x5CE92026 --json results/ann_50k_report.json
./build/rudra_superopt --bench --iters 400 --threads 4 --seed 0x5CE92026 --json results/full_report.json --export-bench-md results/BENCHMARKS.md
./build/rudra_superopt_portable --ir examples/custom_keccak_chi3.ir
./build/rudra_superopt_portable --ir examples/custom_xor3_mix.ir
./build/rudra_superopt_portable --c-file examples/keccak_chi.c
./build/rudra_superopt_portable --c-file examples/ascon_sbox_step.c
sha256sum -c results/SHA256SUMS.txt
```

## Custom External Kernel IR (`--ir <file.ir>`)
Feed any straight-line bitwise/finite-field kernel using `kernel <name> <bit_width> <num_inputs>`, `v0 = in 0`, `v1 = xor a b`, `v2 = andnot b c`, and `out v2`:
- `examples/custom_keccak_chi3.ir` — lowers `not`+`and` to `andnot`, auto-discovers `VPTERNLOGQ 0xD2`, and emits certified DRAT/LRAT proofs.
- `examples/custom_xor3_mix.ir` — cancels redundant `xor a a` and `xor ... 0`, auto-discovers `VPTERNLOGQ 0x96`, and emits certified DRAT/LRAT proofs.
- Rejects malformed syntax, cyclic references, undefined/duplicate registers, out-of-range inputs, invalid bit widths, and unsafe kernel names cleanly with non-zero exit codes.

## 9-Kernel Suite + 50K Program-Space ANN
- **3 Superoptimized Scalar/Bitwise Kernels:** `hqc_gf28_mul_const`, `keccak_chi_row64`, `bit_permute_butterfly`
- **6 Runtime-Dispatched AVX-512 / GFNI / VPTERNLOGQ / VPOPCNTDQ Vector Kernels:** `hqc_gf28_vec64_mul`, `keccak_chi_vec8`, `aes_sbox_gfni_vec64`, `hqc_gf28_rs_butterfly64`, `qldpc_syndrome_parity_vec64`, `ascon_sbox_vec8`
- **1 Vector Search Benchmark:** `ann_50k_bench` (50,000 × 512-bit fingerprints, 3.2 MB flat `alignas(64)` table, exact `recall@10 = 1.0000`)

## Licensing
Dual-licensed under **GNU AGPL-3.0-only** ([`LICENSE`](LICENSE)) or a **Commercial License** ([`COMMERCIAL_LICENSE.md`](COMMERCIAL_LICENSE.md)). Author: **Roshan Singh (`rudra-core-infra`)**. See [`CITATION.cff`](CITATION.cff), [`CHANGELOG.md`](CHANGELOG.md), [`results/BENCHMARKS.md`](results/BENCHMARKS.md), and [`FORENSIC_AUDIT.md`](FORENSIC_AUDIT.md).

## v2.0.0 Apples-to-Apples 3-Silicon Receipts

All numbers below come from live runs of the exact same `Rudra-Superopt v2.0.0` binary across three distinct hardware architectures (bare-metal AMD Zen 4 + GitHub Actions `ubuntu-latest` & `macos-15` CI run `53165209748`), with **1,805/1,805** ASan+UBSan+LSan checks, **13/13** DIMACS `.cnf`/`.drat` proofs independently verified (`s VERIFIED`) by [`marijnheule/drat-trim`](https://github.com/marijnheule/drat-trim), **15/15** standalone `-Werror` emitted headers, and **0** `/tmp` leaks.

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

> **Measurement Transparency:** x86-64 `cpb` figures use hardware `RDTSCP` core cycles (rate = 8 B for Ascon-Hash256, 136 B for SHA3-256). On Apple Silicon, `cntvct_el0` is a 24 MHz fixed-frequency counter rather than core cycles, so relative wall-time speedup vs Apple Clang `-O3` is reported instead of `cpb`. Zero-Ego policy: when scalar `-O3` beats SIMD (e.g., single-row `keccak_chi_row64` at `0.857×`), Rudra honestly keeps `ref`.

### 3. Direct C-Subset Frontend (`--c-file`) & External `drat-trim`

- `examples/keccak_chi.c` & `examples/ascon_sbox_step.c` lower directly through E-Graph → Critical-Path Scheduler → Self-Calibrated RC2 MaxSAT → `VPTERNLOGQ` (`0xA6`) → DIMACS `.cnf`/`.drat` (**`13/13 s VERIFIED` via independent `marijnheule/drat-trim`**) → live `dudect` (`t=1.902` & `1.889` PASS).
- Unsafe non-constant-time C (`if`, `while`, `for`, `switch`, `?:`, `/`, `%`, pointer dereference, array indexing, UB shifts) is strictly rejected at parse time (verified across 100× ASan+UBSan+LSan fuzzing with 0 crashes).
