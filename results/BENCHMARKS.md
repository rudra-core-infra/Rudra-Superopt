# BENCHMARKS.md — Rudra-Superopt v0.5 (`SCEP-Vector x Rudra DRAT/LRAT/MaxSAT x BitStrata-512b-ANN`)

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

## Full Head-to-Head Native Benchmark Suite (`g++ -O3 -march=native`, 9 Kernels)

| Kernel | Ref Cyc | Synth Cyc | Speedup | Winner | Insns (ref->syn) | Key Opcode | MaxSAT (g->opt) | Cert / Proof | DRAT/LRAT | dudect | Trap |
| --- | ---: | ---: | ---: | --- | --- | --- | --- | --- | --- | ---: | --- |
| `hqc_gf28_mul_const` | 18.139 | 9.516 | **1.906x** | `synth` | 35 -> 6 | `vgf2p8affineqb` | 20->3* | `EXHAUSTIVE` | exh | 1.082 (PASS) | PASS |
| `keccak_chi_row64` | 13.169 | 19.668 | **0.670x** | `ref` | 19 -> 25 | `scalar/bmi` | 60->20* | `UNSAT_PROVEN` | 1/1 | 2.202 (PASS) | PASS |
| `bit_permute_butterfly` | 18.139 | 18.139 | **1.000x** | `synth` | 34 -> 33 | `scalar/bmi` | 2619->52* | `UNSAT_PROVEN` | 1/1 | 1.194 (PASS) | PASS |
| `hqc_gf28_vec64_mul` | 64.655 | 30.161 | **2.144x** | `synth` | 85 -> 6 | `vgf2p8affineqb` | n/a | `DIFFERENTIAL` | diff | n/a | PASS |
| `keccak_chi_vec8` | 32.922 | 29.779 | **1.106x** | `synth` | 96 -> 20 | `vpternlogq` | n/a | `UNSAT_PROVEN` | 9/9 | n/a | PASS |
| `aes_sbox_gfni_vec64` | 977.072 | 30.671 | **31.857x** | `synth` | 206 -> 6 | `vgf2p8affineinvqb` | n/a | `DIFFERENTIAL` | diff | n/a | PASS |
| `hqc_gf28_rs_butterfly64` | 134.132 | 57.773 | **2.322x** | `synth` | 190 -> 10 | `vgf2p8affineqb+vpternlogq` | n/a | `UNSAT_PROVEN` | 13/13 | n/a | PASS |
| `qldpc_syndrome_parity_vec64` | 130.458 | 32.540 | **4.009x** | `synth` | 288 -> 10 | `vpopcntq` | n/a | `DIFFERENTIAL` | diff | n/a | PASS |
| `ascon_sbox_vec8` | 36.385 | 33.666 | **1.081x** | `synth` | 84 -> 28 | `vpternlogq` | n/a | `UNSAT_PROVEN` | 1/1 | n/a | PASS |

## 50,000-State Program-Space 512-bit Hamming ANN Benchmark (BitStrata-Style)

| Archive States | Table Size | align64 | Backend | recall@10 | Scalar 1T QPS | SIMD 1T QPS | SIMD Speedup | Avg Query (us) | OpenMP QPS (6T) | OMP Speedup | VmRSS / VmHWM (MiB) |
| ---: | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 50000 | 3.05 MiB | PASS | `avx512-vpopcntdq` | **1.0000** | 6895.18 | 17019.77 | **2.468x** | 58.76 | 50062.85 | **7.261x** | 11.02 / 11.02 |

## Honest Notes & Integrity
- `*` denotes `maxsat_optimal: true` proven by Option [2] `Rc2MaxSatEngine`.
- Honest certification rule: `UNSAT_PROVEN` is emitted **only** when both `drat_proof_verified` and `lrat_proof_verified` are true.
- BitStrata-style 512-bit ANN table (`50,000 × 64B = 3.2 MB`) uses 4-way unrolled AVX-512 `VPOPCNTDQ` + `_mm_prefetch` (+3 lines ahead) and `alignas(128)` per-thread scratch heaps; `recall_at_10` verifies exact `(hamming_dist, program_id)` bit-for-bit equality against portable scalar.
- SHA-256 digests for every emitted header (`results/best_*.hpp`) and proof certificate (`results/proofs/*.drat`, `*.lrat`) are recorded in `results/SHA256SUMS.txt`.
- Zen-4 `alignas(128)` dual-cacheline padding is enabled on per-thread search accumulators (`1T == 2T == 8T` bit-exact).
- `dudect` threshold is strictly `|t| < 4.5` with zero outlier cropping applied.
- `objdump` Zen-4 audit confirms **0** `vpcompressw` / `vpcompressd` instructions across all compiled benchmark binaries.
