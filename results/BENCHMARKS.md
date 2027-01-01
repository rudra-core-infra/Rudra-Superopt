# BENCHMARKS.md — Rudra-Superopt v2.0.0 (`Hostile-PhD-Proof Full-Primitive + C-Frontend + drat-trim`)

> Research / Superoptimizer Engine — NOT FIPS-validated cryptographic software.

## Environment
- **Arch / OS:** `x86_64` / `linux`
- **CPU Vendor / Model:** `GenuineIntel` / `unknown`
- **Active Popcnt Backend:** `avx512-vpopcntdq`
- **ISA Flags:** AVX2=YES, AVX-512F=YES, BW=YES, VL=YES, GFNI=YES, VPCLMULQDQ=YES, VPOPCNTDQ=YES, NEON=NO, SHA3=NO, PMULL=NO, DIT=NO, RDTSCP=YES, Zen4-Class=NO
- **Compiler:** `g++ 12.2.0 -O3 -std=c++20 -march=native -pthread -fopenmp`
- **Run Config:** seed `0x5ce92026`, iters `400`, threads `4`

## Host Calibration Profile (`live_microprobe`)
| Scalar ALU | SIMD Bitwise | GPR<->SIMD Cross | GFNI/GF28 | Popcnt SIMD | `vpcompressw` Trap | Raw Ratio |
| ---: | ---: | ---: | ---: | ---: | --- | ---: |
| 2 | 1 | 7 | 4 | 5 | DETECTED | 4.12x |

## Automated `VPTERNLOGQ` Truth-Table Synthesis (Certified DRAT/LRAT)
| Target Sub-DAG | Discovered `imm8` | 8/8 TT | Cert Status | DRAT Steps | LRAT Steps | Clauses |
| --- | --- | --- | --- | ---: | ---: | ---: |
| Keccak `chi` (`a ^ ((~b) & c)`) | `0xD2` | PASS | `UNSAT_PROVEN` | 9 | 9 | 46 |
| 3-input XOR (`a ^ b ^ c`) | `0x96` | PASS | `UNSAT_PROVEN` | 13 | 13 | 47 |
| Ascon 5-bit S-box (full 64b miter) | `0xD2` | PASS | `UNSAT_PROVEN` | 1 | 1 | 3779 |

## Full Head-to-Head Native Benchmark Suite (`-O3`, 9/9 Kernels with `dudect` & DOIT/DIT Audit)

| Kernel | Ref Cyc | Synth Cyc | Speedup | Winner | Insns (ref->syn) | Key Opcode | MaxSAT (g->opt) | Cert / Proof | Scope | DRAT/LRAT | dudect | Disasm Tool | DOIT/DIT | Trap |
| --- | ---: | ---: | ---: | --- | --- | --- | --- | --- | --- | --- | ---: | --- | --- | --- |
| `hqc_gf28_mul_const` | 16.002 | 7.618 | **2.100x** | `synth` | 34 -> 5 | `vgf2p8affineqb` | 20->4* | `EXHAUSTIVE` | `full_kernel` | exh | 1.783 (PASS) | `objdump` | PASS | PASS |
| `keccak_chi_row64` | 8.288 | 7.086 | **1.170x** | `synth` | 28 -> 28 | `scalar/bmi` | 60->20* | `UNSAT_PROVEN` | `full_kernel` | 1/1 | 1.036 (PASS) | `objdump` | PASS | PASS |
| `bit_permute_butterfly` | 17.357 | 17.357 | **1.000x** | `synth` | 33 -> 32 | `scalar/bmi` | 2619->52* | `UNSAT_PROVEN` | `full_kernel` | 1/1 | 1.485 (PASS) | `objdump` | PASS | PASS |
| `hqc_gf28_vec64_mul` | 52.694 | 29.938 | **1.760x** | `synth` | 92 -> 5 | `vgf2p8affineqb` | - | `EXHAUSTIVE_PER_LANE` | `full_kernel` | exh-lane | 1.180 (PASS) | `objdump` | PASS | PASS |
| `keccak_chi_vec8` | 27.757 | 27.597 | **1.006x** | `synth` | 93 -> 19 | `vpternlogq` | - | `SUBDAG_ONLY_UNSAT_PROVEN` | `subdag_only_chi_row` | subdag | 1.482 (PASS) | `objdump` | PASS | PASS |
| `aes_sbox_gfni_vec64` | 529.076 | 29.939 | **17.672x** | `synth` | 186 -> 5 | `vgf2p8affineinvqb` | - | `EXHAUSTIVE_PER_LANE` | `full_kernel` | exh-lane | 2.806 (PASS) | `objdump` | PASS | PASS |
| `hqc_gf28_rs_butterfly64` | 54.323 | 32.916 | **1.650x** | `synth` | 208 -> 9 | `vgf2p8affineqb+vpternlogq` | - | `SUBDAG_ONLY_UNSAT_PROVEN` | `subdag_only_xor3` | subdag | 1.645 (PASS) | `objdump` | PASS | PASS |
| `qldpc_syndrome_parity_vec64` | 843.123 | 26.803 | **31.457x** | `synth` | 25 -> 9 | `vpopcntq` | - | `DIFFERENTIAL` | `full_kernel` | diff | 1.527 (PASS) | `objdump` | PASS | PASS |
| `ascon_sbox_vec8` | 32.305 | 30.614 | **1.055x** | `synth` | 102 -> 25 | `vpternlogq` | - | `UNSAT_PROVEN` | `full_kernel` | 1/1 | 1.844 (PASS) | `objdump` | PASS | PASS |

## Baseline Transparency (`ref_baseline_desc`)

| Kernel | Reference Baseline Compared Against |
| --- | --- |
| `hqc_gf28_mul_const` | Branchless constant-time scalar C++20 GF(2^8) mul loop compiled with g++ -O3 -march=native |
| `keccak_chi_row64` | Straight-line scalar C++20 Keccak chi row (5-lane loop) compiled with g++ -O3 -march=native |
| `bit_permute_butterfly` | Branchless scalar C++20 butterfly bit-permute compiled with g++ -O3 -march=native |
| `hqc_gf28_vec64_mul` | Branchless constant-time scalar C++20 64-byte GF(2^8) loop compiled with g++ -O3 -march=native (not hand-tuned SIMD) |
| `keccak_chi_vec8` | Scalar C++20 8-lane Keccak chi nested loop compiled with g++ -O3 -march=native (compiler auto-vec allowed) |
| `aes_sbox_gfni_vec64` | Branchless constant-time scalar C++20 compiled with g++ -O3 -march=native (not hand-tuned bitsliced ASM) |
| `hqc_gf28_rs_butterfly64` | Branchless constant-time scalar C++20 64-byte RS butterfly loop compiled with g++ -O3 -march=native (not hand-tuned SIMD) |
| `qldpc_syndrome_parity_vec64` | Branchless scalar C++20 bit-by-bit parity loop compiled with g++ -O3 -march=native (not __builtin_popcountll) |
| `ascon_sbox_vec8` | Scalar C++20 8-lane Ascon 5-bit S-box loop compiled with g++ -O3 -march=native (compiler auto-vec allowed) |

## 50,000-State Program-Space 512-bit Hamming ANN Benchmark (BitStrata-Style)

| Archive States | Table Size | align64 | Backend | recall@10 | Scalar 1T QPS | SIMD 1T QPS | SIMD Speedup | Avg Query (us) | OpenMP QPS (4T) | OMP Speedup | VmRSS / VmHWM (MiB) |
| ---: | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 50000 | 3.05 MiB | PASS | `avx512-vpopcntdq` | **1.0000** | 4739.81 | 7198.35 | **1.519x** | 138.92 | 19984.77 | **4.216x** | 13.28 / 13.80 |

## Full Production NIST Primitives (Official KATs + Cycles/Byte)

| Primitive | Standard | Backend | Ref Cyc/Perm | Synth Cyc/Perm | Speedup | Synth `cpb` | DOIT/DIT | Spills | dudect | KAT |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- |
| `ascon_p12_vec8` | NIST SP 800-232 (Table 12) | `avx512f_vpternlogq_8way` | 147.25 | 22.00 | **6.693x** | **2.75** | PASS | 0 | 2.122 (PASS) | PASS |
| `keccak_f1600_vec8` | FIPS 202 / SHA3-256 | `avx512f_vpternlogq_8way` | 1829.75 | 327.06 | **5.594x** | **2.40** | PASS | 122 | 2.450 (PASS) | PASS |

## Honest Notes & Integrity
- `*` denotes `maxsat_optimal: true` proven by Option [2] `Rc2MaxSatEngine`.
- Honest proof labels: `UNSAT_PROVEN` is emitted **only** when both `drat_proof_verified` and `lrat_proof_verified` are true; `EXHAUSTIVE_PER_LANE` denotes exhaustive `256 x 64` independent byte-lane verification; `DIFFERENTIAL` denotes bounded sampled verification.
- **Independent `drat-trim` Verification:** Matching standard DIMACS `.cnf` files are exported alongside every `.drat` proof in `results/proofs/` and verified by CI using Marijn Heule's independent `drat-trim` checker (`s VERIFIED`).
- **DOIT/DIT Scope:** The disassembly auditor (`objdump` / `llvm-objdump` / `otool -tV`) audits the emitted kernel's instruction subset against the TCHES-2025 DOIT/DIT contract (flagging variable-latency integer division and Zen-4 direct-to-memory compress/expand traps) and reports `stack_spills_est`.
- All native kernels run live interleaved Welch's t-test `dudect` (fixed class A vs random class B, zero outlier cropping, strict threshold `|t| < 4.5`) directly on the compiled native binary (`PASS_NO_STATISTICAL_LEAK` vs `INCONCLUSIVE_JITTER_OR_LEAK`).
- Custom external kernels can be analyzed end-to-end with `--ir examples/custom_keccak_chi3.ir` OR directly from straight-line C99/C++20 with `--c-file examples/keccak_chi.c`.
- SHA-256 digests for every emitted header (`results/best_*.hpp`) and proof artifact (`results/proofs/*.cnf`, `*.drat`, `*.lrat`) are recorded in `results/SHA256SUMS.txt`.
- Zen-4 `alignas(128)` dual-cacheline padding is enabled on per-thread search accumulators (`1T == 2T == 8T` bit-exact).
- Disassembly audit confirms **0** `vpcompressw` / `vpcompressd` instructions across all compiled benchmark binaries.
