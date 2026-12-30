# BENCHMARKS.md — Rudra-Superopt v1.2.0 (`HN/Crypto Red-Team Hardened`)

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

| Kernel | Ref Cyc | Synth Cyc | Speedup | Winner | Insns (ref->syn) | Key Opcode | MaxSAT (g->opt) | Cert / Proof | Scope | DRAT/LRAT | dudect | Trap |
| --- | ---: | ---: | ---: | --- | --- | --- | --- | --- | --- | --- | ---: | --- |
| `hqc_gf28_mul_const` | 18.670 | 9.792 | **1.907x** | `synth` | 35 -> 6 | `vgf2p8affineqb` | 20->3* | `EXHAUSTIVE` | `full_kernel` | exh | 1.395 (PASS) | PASS |
| `keccak_chi_row64` | 5.353 | 6.224 | **0.860x** | `ref` | 19 -> 25 | `scalar/bmi` | 60->20* | `UNSAT_PROVEN` | `full_kernel` | 1/1 | 1.326 (PASS) | PASS |
| `bit_permute_butterfly` | 18.776 | 18.776 | **1.000x** | `synth` | 34 -> 33 | `scalar/bmi` | 2619->52* | `UNSAT_PROVEN` | `full_kernel` | 1/1 | 1.340 (PASS) | PASS |
| `hqc_gf28_vec64_mul` | 65.972 | 30.926 | **2.133x** | `synth` | 85 -> 6 | `vgf2p8affineqb` | - | `EXHAUSTIVE_PER_LANE` | `full_kernel` | exh-lane | 1.548 (PASS) | PASS |
| `keccak_chi_vec8` | 33.645 | 32.688 | **1.029x** | `synth` | 96 -> 20 | `vpternlogq` | - | `SUBDAG_ONLY_UNSAT_PROVEN` | `subdag_only_chi_row` | subdag | 2.438 (PASS) | PASS |
| `aes_sbox_gfni_vec64` | 934.379 | 30.098 | **31.045x** | `synth` | 206 -> 6 | `vgf2p8affineinvqb` | - | `EXHAUSTIVE_PER_LANE` | `full_kernel` | exh-lane | 1.977 (PASS) | PASS |
| `hqc_gf28_rs_butterfly64` | 78.419 | 33.071 | **2.371x** | `synth` | 190 -> 10 | `vgf2p8affineqb+vpternlogq` | - | `SUBDAG_ONLY_UNSAT_PROVEN` | `subdag_only_xor3` | subdag | 1.779 (PASS) | PASS |
| `qldpc_syndrome_parity_vec64` | 129.969 | 32.370 | **4.015x** | `synth` | 288 -> 10 | `vpopcntq` | - | `DIFFERENTIAL` | `full_kernel` | diff | 1.478 (PASS) | PASS |
| `ascon_sbox_vec8` | 37.510 | 35.493 | **1.057x** | `synth` | 84 -> 28 | `vpternlogq` | - | `UNSAT_PROVEN` | `full_kernel` | 1/1 | 4.285 (PASS) | PASS |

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
| 50000 | 3.05 MiB | PASS | `avx512-vpopcntdq` | **1.0000** | 6668.78 | 16583.04 | **2.487x** | 60.30 | 16430.75 | **2.464x** | 11.15 / 11.15 |

## Honest Notes & Integrity
- `*` denotes `maxsat_optimal: true` proven by Option [2] `Rc2MaxSatEngine`.
- Honest proof labels: `UNSAT_PROVEN` is emitted **only** when both `drat_proof_verified` and `lrat_proof_verified` are true; `EXHAUSTIVE_PER_LANE` denotes exhaustive `256 x 64` independent byte-lane verification; `DIFFERENTIAL` denotes bounded sampled verification.
- All 9/9 native kernels run live interleaved Welch's t-test `dudect` (fixed class A vs random class B, zero outlier cropping, strict threshold `|t| < 4.5`) directly on the compiled native binary (`PASS_NO_STATISTICAL_LEAK` vs `INCONCLUSIVE_JITTER_OR_LEAK`).
- Custom external kernels can be analyzed end-to-end with `--ir examples/custom_keccak_chi3.ir` (E-Graph -> RC2 MaxSAT -> `VPTERNLOGQ` -> Octal CT/Zen-4 gate -> certified DRAT/LRAT miter).
- SHA-256 digests for every emitted header (`results/best_*.hpp`) and proof certificate (`results/proofs/*.drat`, `*.lrat`) are recorded in `results/SHA256SUMS.txt`.
- Zen-4 `alignas(128)` dual-cacheline padding is enabled on per-thread search accumulators (`1T == 2T == 8T` bit-exact).
- `objdump` Zen-4 audit confirms **0** `vpcompressw` / `vpcompressd` instructions across all compiled benchmark binaries.
