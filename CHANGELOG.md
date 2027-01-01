# Changelog

All notable changes to **Rudra-Superopt** are documented in this file.

## [2.0.0] — 2027-01-01 (`Hostile-PhD-Proof Full-Primitive + C-Frontend + External drat-trim Edition`)
- **Pillar 1 — Full Production NIST Primitives + Official KAT Verification + Cycles/Byte (`--bench-full-nist`):**
  - Added `include/rudra/full_nist_bench.hpp` and `src/full_nist_bench.cpp` benchmarking full **12-round ASCON-p12 (NIST SP 800-232 Table 12)** and full **24-round Keccak-f[1600] (FIPS 202 / SHA3-256)** — scalar C++20 reference vs batched 8-way AVX-512 `VPTERNLOGQ` (`0xD2`/`0x96`) / ARM64 `FEAT_SHA3` (`vbcaxq_u64`/`veor3q_u64`) / portable fallback.
  - Verifies official NIST SP 800-232 Table 12 state, canonical FIPS 202 Keccak-f[1600] all-zero KAT, `SHA3-256("")` digest, and 8-lane parity. Emits standalone `results/best_ascon_p12_vec8.hpp` and `results/best_keccak_f1600_vec8.hpp` (including `ScopedDitGuard`), exports `results/full_nist_report.json` and Markdown table with `cpb`, `doit_dit`, `stack_spills_est`, and live un-cropped `dudect`.
- **Pillar 2 — Zero-Trust Independent `drat-trim` Proof Export & CI Verification:**
  - Exports standard DIMACS `.cnf` files alongside every `.drat` proof in `results/proofs/` and records all `.cnf` digests in `results/SHA256SUMS.txt`.
  - Updated `.github/workflows/ci.yml` (`linux-x86_64`) to build Marijn Heule's `drat-trim` and independently verify every `.cnf`/`.drat` pair (`s VERIFIED`).
- **Pillar 3 — Direct C-Subset Function Frontend (`--c-file <path.c>`):**
  - Added `include/rudra/c_frontend.hpp` and `src/c_frontend.cpp` recursive-descent parser for straight-line CT C99/C++20 bitwise functions (full operator precedence, `rotl64`/`rotr64`, comments, strict rejection of control flow, division/mod/mul, indexing, ternaries, and undefined variables).
  - Added `examples/keccak_chi.c` and `examples/ascon_sbox_step.c` wired into CI.
- **Pillar 4 — `SLOTHY`-Inspired Constant-Time Critical-Path Scheduler + Disassembly Spill Audit:**
  - Added `include/rudra/scheduler.hpp` and `src/scheduler.cpp` deterministic critical-path list scheduler using host-calibrated latencies while guaranteeing topological validity and exact functional equivalence.
  - Added `stack_spills_est` reporting to the disassembly auditor (`objdump` / `llvm-objdump` / `otool -tV`) across CLI, JSON, and `BENCHMARKS.md`.
- Preserved both cross-platform CI fixes (`[[maybe_unused]]` on `build_native_bench_source` and outlined plain `static void ..._body` SIMD micro-probes with explicit `target(...)` attributes). Kept `include/rudra_verify/` 100% untouched.

## [1.3.0] — 2026-12-31 (`Self-Calibrating Cross-ISA + DOIT/DIT Hardware-Contract Edition`)
- **Pillar 1 — Live Host Self-Calibration (`--calibrate` & `--profile <path>`):**
  - Added `include/rudra/host_profile.hpp` and `src/host_profile.cpp` with warmed odd-trial micro-probes measuring scalar ALU, SIMD bitwise, GPR↔SIMD crossing penalty, GFNI/GF28, popcnt, and AVX-512BW `vpcompressw`-to-memory stall ratio (strictly guarded to calibration probes; zero trap instructions in emitted kernels).
  - Strict RFC 8259 JSON parser/validator rejecting malformed, missing-field, zero, negative, out-of-range (`> 1024`), and bad-schema profile files.
  - Wired `HostProfile` into `EGraph::optimize`, `extract_program_maxsat_report`, `full_report.json`, and `BENCHMARKS.md`. `--bench` auto-calibrates when no `--profile` is supplied; `--audit` uses the canonical deterministic profile unless `--profile` is explicitly passed.
- **Pillar 2 — TCHES-2025 DOIT/DIT Hardware-Contract Auditor & ARM64 `ScopedDitGuard`:**
  - Extended disassembly auditor (`objdump` / `llvm-objdump` / `otool -tV`) to flag variable-latency integer division (`div`, `idiv`, `divq`/`idivq`/`divl`/`idivl`/`divw`/`idivw`/`divb`/`idivb`, `udiv`, `sdiv`) and Zen-4 direct-to-memory compress/expand traps (`vpcompressw`, `vpcompressd`, `vpexpandw`, `vpexpandd`).
  - Records `disasm_tool`, `doit_dit_subset_clean` (`PASS`/`FAIL`/`UNAVAILABLE`), and `flagged_insns` in CLI, JSON, and `BENCHMARKS.md` with honest scope documentation (instruction subset only; never claims x86 `IA32_UARCH_MISC_CTL` MSR control from userland).
  - Emits header-only ARM64 `ScopedDitGuard` RAII helper (`MRS`/`MSR S3_3_C4_C2_5` + `ISB`) gated by runtime `FEAT_DIT` detection.
- **Pillar 3 — First-Class ARM64 / Apple Silicon Backend & 3-Silicon CI Matrix:**
  - Added Linux ARM64 `getauxval(AT_HWCAP)` and macOS `sysctlbyname` detection (`arch`, `os`, `has_neon`, `has_sha3`, `has_pmull`, `has_dit`), ARM64 `cntvct_el0` + `isb` cycle timer, macOS `mach_task_basic_info` RSS reporting, and ARM64 NEON `vcntq_u8` Hamming ANN backend (`arm64-neon-vcnt`).
  - Updated `Makefile` for cross-platform Linux/macOS x86-64/ARM64 builds and `.github/workflows/ci.yml` to a 3-platform matrix (`ubuntu-latest`, `macos-15`, `ubuntu-24.04-arm`).
- Kept `include/rudra_verify/` 100% untouched and preserved all 23 Forensic DNA Audit fixes (`F-01`..`F-23`).

## [1.2.0] — 2026-12-29 (`23/23 Forensic DNA Audit Closed`)
- **Batch 1 (`F-01`..`F-10`, 2 P0 + 8 P1):**
  - Constant-time `gf28_inv_lanes_ct` and `clmul64_lo_ct` emission matching `Program::eval` bit-for-bit; refuse header emission on unsupported ops or `COUNTEREXAMPLE_FOUND` (`F-01`).
  - Eliminated iterator invalidation in `EGraph::rebuild` and `EGraph::apply_rules_pass` (`F-02`).
  - Dynamic `AlignedArena` sizing for DAGs >512 nodes in `run_scep_vector_search` (`F-03`).
  - Strict `bit_width` mismatch / zero check in `prove_equivalence` (`F-04`) and width-aware masking/shifts/rotates in `Program::eval` (`F-05`).
  - Honest `proof_scope` labels (`subdag_only_chi_row`, `subdag_only_xor3`, `full_kernel`) in JSON reports and `BENCHMARKS.md` (`F-06`).
  - Removed fake DRAT/LRAT flags on trivial empty clause (`TRIVIAL_EMPTY_CLAUSE`, `F-07`).
  - Multi-output MaxSAT extraction now includes unmatched outputs (`F-08`).
  - Private `mkdtemp` benchmark directories with unconditional RAII cleanup (`F-09`).
  - Explicit `extract_failed` fallback to `orig_meta.compact_dce()` in `EGraph::extract` (`F-10`).
- **Batch 2 (`F-11`..`F-23`, 8 P2 + 5 P3):**
  - Strict `ifs.good()`/`gcount()` verification in `parse_ir_file` (`F-11`).
  - Iterative post-order DFS in `ternlog_synth` supporting 4,096-node chains without stack overflow (`F-12`).
  - Strict `parse_u64` rejecting negative, signed, whitespace-prefixed, and overflowing CLI integers (`F-13`).
  - Empty child-class and self-loop rejection in `solve_lowering_graph_maxsat` (`F-14`).
  - `OSXSAVE` + `XGETBV(0)` XMM/YMM/ZMM gating for `-DPORTABLE=1` CPU detection (`F-15`).
  - Runtime `__builtin_cpu_supports("gfni")`-guarded `target("gfni,sse2")` dispatch with scalar CT fallback (`F-16`).
  - Checked flush/write return values across DIMACS/DRAT/LRAT exporters and header/report writers (`F-17`).
  - `Op::INPUT` bounds validation and `/* ... */` block-comment stripping in `CtGate` (`F-18`).
  - Per-sample Welch's `max_abs_t` update in `run_dudect_check` (`F-19`), integer overflow guards in `AlignedArena`/`FlatHammingAnnIndex` (`F-20`), `fn_name` identifier validation (`F-21`), `BINARY_TAG` arena overflow guard (`F-22`), and `bitblast_program` width/operand bounds checks (`F-23`).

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
