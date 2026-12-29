# Changelog

All notable changes to **Rudra-Superopt** are documented in this file.

## [0.5.0] — 2026-12-29 (`Final Boss: SCEP-Vector × Rudra DRAT/LRAT/MaxSAT × BitStrata-512b-ANN`)
- **Ported 512-bit binary Hamming ANN kernel** in `include/program_vec_index.hpp` and `src/program_vec_index.cpp`:
  - `Fingerprint512` guaranteed 64-byte aligned (`alignas(64)`, `sizeof == 64`, `AlignedAllocator<T, 64>`).
  - Runtime `__builtin_cpu_supports`-guarded AVX-512 `VPOPCNTDQ` 4-way unrolled register-blocked scan with `_mm_prefetch` (+3 cache lines ahead), AVX2 nibble-LUT fallback, and portable `std::popcount` fallback.
  - Zero-allocation hot-loop top-K queries via `alignas(128)` per-thread `TopKScratch` heaps and deterministic `(hamming_dist, program_id)` tie-breaking.
- **Added 50,000-state Program-Space Vector Search benchmark (`--bench-ann` and embedded in `--bench`)**:
  - Measures exact top-10 Hamming search over 50,000 deterministic 512-bit fingerprints (3.2 MB flat table), reports `recall_at_10`, `scalar_qps`, `simd_qps`, `simd_speedup`, `avg_query_us`, OpenMP scaling, and Linux `/proc/self/status` `VmRSS`/`VmHWM`.
  - Verifies bit-exact `recall_at_10 = 1.0000` (`simd == scalar` and `omp == scalar`).
- **Release-ready open-source packaging:** added `LICENSE` (`AGPL-3.0-only`), `COMMERCIAL_LICENSE.md`, `CITATION.cff`, `.gitignore`, and `CHANGELOG.md`.

## [0.4.0] — 2026-12-29 (`Certified DRAT/LRAT + MaxSAT + SCEP-Vector Titan`)
- Integrated `rudra_option2_verify_pack` headers under `include/rudra_verify/` with zero modifications.
- Upgraded Stage 5 equivalence prover to certified CDCL + DRAT + LRAT proof verification (`UNSAT_PROVEN` emitted only when both DRAT and LRAT pass) with FIPS 180-4 SHA-256 `results/SHA256SUMS.txt`.
- Added exact weighted partial MaxSAT E-Graph extraction (`include/maxsat_extractor.hpp`, `src/maxsat_extractor.cpp`) modeling Zen-4 GPR↔XMM crossing penalties — lifted `keccak_chi_row64` from `0.743x` (v0.3) to `1.167x` (`synth` winner).
- Added `alignas(128)` dual-cacheline padding on parallel search accumulators (`src/search_oracle.cpp`) preserving `1T == 2T == 8T` bit-exact determinism.
- Added 9th benchmark kernel `ascon_sbox_vec8` (NIST LWC Ascon 5-bit S-box on 5×512b ZMM via auto-discovered `VPTERNLOGQ 0xD2`, DRAT/LRAT certified).

## [0.3.0] — `SCEP-Vector Titan`
- Added automated 3-input Boolean `VPTERNLOGQ` truth-table synthesizer (`src/ternlog_synth.hpp/.cpp`) discovering `0xD2` (Keccak `chi`) and `0x96` (`xor3`) without hard-coding.
- Added 4 vectorized AVX-512/GFNI/VPOPCNTDQ kernels: `keccak_chi_vec8`, `aes_sbox_gfni_vec64`, `hqc_gf28_rs_butterfly64`, `qldpc_syndrome_parity_vec64`.

## [0.2.0] — Forensic Audit Closure
- Added real head-to-head `g++ -O3 -march=native` benchmark harness (`src/native_bench.hpp/.cpp`) with pinned `rdtscp`/`lfence`, `objdump` instruction counts, and Zero-Ego Winner Rule.
- Replaced software GF(2^8) loop emission on GFNI-capable CPUs with real `_mm_gf2p8affine_epi64_epi8` hardware intrinsic.
- Tightened `dudect` gate to strict `|t| < 4.5` with zero outlier cropping.

## [0.1.0] — Initial Release
- Standalone C++20 5-stage `SCEP-Vector` superoptimizer with algebraic E-Graph saturation, 512-bit behavioral fingerprints, constant-time/Zen-4 trap gate, DPLL SAT miter, and deterministic multi-threaded search.
