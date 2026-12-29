# Changelog

All notable changes to **Rudra-Superopt** are documented in this file.

## [1.1.0] — 2026-12-29 (`HN/Crypto Red-Team Hardened`)
- **Live `dudect` on ALL 9/9 Kernels (Zero `n/a`):** Extended un-cropped interleaved Welch's t-test (`|t| < 4.5`, fixed class A vs random class B, 2,048 samples/class) directly into the compiled native benchmark binaries for all 6 vectorized AVX-512/GFNI/VPOPCNTDQ kernels in addition to the 3 scalar kernels. All 9/9 kernels report real `final_abs_t`, `max_abs_t`, and honest verdicts (`PASS_NO_STATISTICAL_LEAK` on 9/9).
- **Custom External Kernel IR Input (`--ir <file.ir>`):** Added zero-dependency parser (`include/ir_parser.hpp`, `src/ir_parser.cpp`) with strict syntax/arity/range checks, safe kernel name validation, and 3-color DFS cycle detection. Runs the full pipeline (E-Graph -> RC2 MaxSAT -> `VPTERNLOGQ` discovery -> Octal CT/Zen-4 gate -> certified CDCL DRAT/LRAT miter) and emits `results/best_<name>.hpp`, `results/<name>_report.json`, and `results/proofs/<name>*.{drat,lrat}`. Added `examples/custom_keccak_chi3.ir` (`0xD2`) and `examples/custom_xor3_mix.ir` (`0x96`).
- **Honest Proof Labels & Anti-Strawman Baseline Transparency:** Relabeled per-lane byte proofs to `EXHAUSTIVE_PER_LANE` (`hqc_gf28_vec64_mul`, `aes_sbox_gfni_vec64`), kept `UNSAT_PROVEN` strictly for DRAT+LRAT verified SAT miters, `DIFFERENTIAL` for sampled checks (`qldpc_syndrome_parity_vec64`), and added explicit `ref_baseline_desc` to every kernel report and `BENCHMARKS.md`.
- **Zero-Annotation CI & Release Binary Target:** Added `make release-bin` target (`build/rudra_superopt_portable`) and `.github/workflows/ci.yml` using `actions/checkout@v5` with automated custom-IR JSON + DRAT/LRAT proof checks.
- **Sanitizer Suite Expanded:** Grew from `319` to **`355 / 355`** ASan+UBSan+LSan checks covering valid custom IR pipelines, topological forward-ref sorting, and 22 malformed/fuzz rejection cases (0 errors, 0 UB, 0 leaks).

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
