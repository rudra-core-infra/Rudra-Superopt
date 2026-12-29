# BENCHMARKS.md — Rudra-Superopt v1.1.0 (`HN/Crypto Red-Team Hardened`)

> Research / Superoptimizer Engine — NOT FIPS-validated cryptographic software.

## Environment
- **CPU Vendor / Model:** `AuthenticAMD` / `AMD Ryzen 5 8600G w/ Radeon 760M Graphics`
- **Active Popcnt Backend:** `avx512-vpopcntdq`
- **ISA Flags:** AVX2=YES, AVX-512F=YES, BW=YES, VL=YES, GFNI=YES, VPCLMULQDQ=YES, VPOPCNTDQ=YES, RDTSCP=YES, Zen4-Class=YES
- **Compiler:** `g++ 15.2.0 -O3 -std=c++20 -march=native -pthread -fopenmp`
- **Run Config:** seed `0x2a`, iters `2000`, threads `6`

## Automated `VPTERNLOGQ` Truth-Table Synthesis (Certified DRAT/LRAT)
| Target Sub-DAG | Discovered `imm8` | 8/8 TT | Cert Status | DRAT Steps | LRAT Steps | Clauses |
| --- | --- | --- | --- | ---: | ---: | ---: |
| Keccak `chi` (`a ^ ((~b) & c)`) | `0xD2` | PASS | `UNSAT_PROVEN` | 9 | 9 | 46 |
| 3-input XOR (`a ^ b ^ c`) | `0x96` | PASS | `UNSAT_PROVEN` | 13 | 13 | 47 |
| Ascon 5-bit S-box (full 64b miter) | `0xD2` | PASS | `UNSAT_PROVEN` | 1 | 1 | 3779 |

## Full Head-to-Head Native Benchmark Suite (`g++ -O3 -march=native`, 9/9 Kernels with `dudect`)

| Kernel | Ref Cyc | Synth Cyc | Speedup | Winner | Insns (ref->syn) | Key Opcode | MaxSAT (g->opt) | Cert / Proof | DRAT/LRAT | dudect | Trap |
| --- | ---: | ---: | ---: | --- | --- | --- | --- | --- | --- | ---: | --- |
| `hqc_gf28_mul_const` | 18.224 | 9.558 | **1.907x** | `synth` | 35 -> 6 | `vgf2p8affineqb` | 20->3* | `EXHAUSTIVE` | exh | 1.225 (PASS) | PASS |
| `keccak_chi_row64` | 5.204 | 6.075 | **0.857x** | `ref` | 19 -> 25 | `scalar/bmi` | 60->20* | `UNSAT_PROVEN` | 1/1 | 2.353 (PASS) | PASS |
| `bit_permute_butterfly` | 18.691 | 18.691 | **1.000x** | `synth` | 34 -> 33 | `scalar/bmi` | 2619->52* | `UNSAT_PROVEN` | 1/1 | 1.585 (PASS) | PASS |
| `hqc_gf28_vec64_mul` | 69.243 | 31.287 | **2.213x** | `synth` | 85 -> 6 | `vgf2p8affineqb` | - | `EXHAUSTIVE_PER_LANE` | exh-lane | 1.052 (PASS) | PASS |
| `keccak_chi_vec8` | 34.282 | 30.353 | **1.129x** | `synth` | 96 -> 20 | `vpternlogq` | - | `UNSAT_PROVEN` | 9/9 | 4.200 (PASS) | PASS |
| `aes_sbox_gfni_vec64` | 959.209 | 30.119 | **31.848x** | `synth` | 206 -> 6 | `vgf2p8affineinvqb` | - | `EXHAUSTIVE_PER_LANE` | exh-lane | 1.891 (PASS) | PASS |
| `hqc_gf28_rs_butterfly64` | 81.201 | 34.664 | **2.343x** | `synth` | 190 -> 10 | `vgf2p8affineqb+vpternlogq` | - | `UNSAT_PROVEN` | 13/13 | 1.578 (PASS) | PASS |
| `qldpc_syndrome_parity_vec64` | 133.070 | 33.050 | **4.026x** | `synth` | 288 -> 10 | `vpopcntq` | - | `DIFFERENTIAL` | diff | 1.382 (PASS) | PASS |
| `ascon_sbox_vec8` | 36.576 | 34.239 | **1.068x** | `synth` | 84 -> 28 | `vpternlogq` | - | `UNSAT_PROVEN` | 1/1 | 4.380 (PASS) | PASS |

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

| Archive States | Table Size | align64 | Backend | recall@10 | Scalar 1T QPS | SIMD 1T QPS | SIMD Speedup | Avg Query (us) | OpenMP QPS (6T) | OMP Speedup | VmRSS / VmHWM (MiB) |
| ---: | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 50000 | 3.05 MiB | PASS | `avx512-vpopcntdq` | **1.0000** | 6699.50 | 16797.25 | **2.507x** | 59.53 | 49267.65 | **7.354x** | 11.08 / 11.08 |

## Honest Notes & Integrity
- `*` denotes `maxsat_optimal: true` proven by Option [2] `Rc2MaxSatEngine`.
- Honest proof labels: `UNSAT_PROVEN` is emitted **only** when both `drat_proof_verified` and `lrat_proof_verified` are true; `EXHAUSTIVE_PER_LANE` denotes exhaustive `256 x 64` independent byte-lane verification; `DIFFERENTIAL` denotes bounded sampled verification.
- All 9/9 native kernels run live interleaved Welch's t-test `dudect` (fixed class A vs random class B, zero outlier cropping, strict threshold `|t| < 4.5`) directly on the compiled native binary (`PASS_NO_STATISTICAL_LEAK` vs `INCONCLUSIVE_JITTER_OR_LEAK`).
- Custom external kernels can be analyzed end-to-end with `--ir examples/custom_keccak_chi3.ir` (E-Graph -> RC2 MaxSAT -> `VPTERNLOGQ` -> Octal CT/Zen-4 gate -> certified DRAT/LRAT miter).
- SHA-256 digests for every emitted header (`results/best_*.hpp`) and proof certificate (`results/proofs/*.drat`, `*.lrat`) are recorded in `results/SHA256SUMS.txt`.
- Zen-4 `alignas(128)` dual-cacheline padding is enabled on per-thread search accumulators (`1T == 2T == 8T` bit-exact).
- `objdump` Zen-4 audit confirms **0** `vpcompressw` / `vpcompressd` instructions across all compiled benchmark binaries.
