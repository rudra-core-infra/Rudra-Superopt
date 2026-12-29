# FORENSIC_AUDIT.md — Rudra-Superopt v0.5 (`Final Boss: SCEP-Vector × Rudra DRAT/LRAT/MaxSAT × BitStrata-512b-ANN`)

> Research / Superoptimizer Engine — NOT FIPS-validated cryptographic software.

## 1. BitStrata-Style 512-bit Hamming ANN Port (`include/program_vec_index.hpp`, `src/program_vec_index.cpp`)
- **Strict Anti-Bloat Scope:** No Python bindings, `.bstr` disk serialization, float/int8/quantization modules, or unrelated CLI tools were imported. Only the cache-line-aligned 512-bit (`8×uint64_t`) AVX-512 `VPOPCNTDQ` Hamming distance & top-K scan pattern was ported. *(No external BitStrata archive was present in the workspace; the pattern was implemented cleanly from the v0.5 specification.)*
- **Cache-Line Layout & Zero-Allocation Scan:**
  - `Fingerprint512`: `sizeof == 64`, `alignof == 64` (`static_assert` enforced), backed by `AlignedAllocator<Fingerprint512, 64>` guaranteeing 64-byte base pointer alignment across libstdc++ ABIs.
  - `TopKScratch`: `alignof == 128` dual-cacheline aligned per-thread inline max-heap (`cap <= 64`) with zero heap allocations in the hot scan loop and zero Zen-4 false sharing.
  - Deterministic tie-breaking on `(hamming_dist, program_id)` guarantees bit-exact `1T == 2T == 8T` top-K results.
- **Runtime Dispatch Safety:** Guarded by `__builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512vpopcntdq")` and `__builtin_cpu_supports("avx2")` with portable `std::popcount` fallback (zero `SIGILL` risk).
- **Measured Horizontal-Sum Optimization:** Initial stack-based `_mm512_store_si512` reduction hit a store-to-load forwarding stall (`5253.12 QPS`, `1.024x`). Switching to pure in-register `_mm512_shuffle_i64x2` + `_mm512_add_epi64` + `_mm512_castsi512_si128` (with GCC 12 `avx512fintrin.h` PR105593 diagnostic guard strictly scoped) improved measured 50K throughput to:
  - **Integrated `--bench` run:** Scalar 1T `5221.13 QPS` (`191.53 us/q`), SIMD 1T `7136.72 QPS` (`140.12 us/q`, **1.367x**), OpenMP 4T `15442.74 QPS` (`64.76 us/q`, **2.958x**), `VmRSS=12.31 MiB / VmHWM=12.31 MiB`, `recall@10 = 1.0000`.
  - **Standalone `--bench-ann` run:** Scalar 1T `4703.47 QPS` (`212.61 us/q`), SIMD 1T `7032.23 QPS` (`142.20 us/q`, **1.495x**), OpenMP 4T `26933.86 QPS` (`37.13 us/q`, **5.726x**), `VmRSS=15.19 MiB / VmHWM=15.19 MiB`, `recall@10 = 1.0000`.
  - `objdump` confirms **16** emitted `vpopcntq` instructions and **0** `vpcompressw` / `vpcompressd` instructions.

## 2. Preserved v0.4 Option [2] Verify Pack & Certified DRAT/LRAT Proofs
All 4 headers under `include/rudra_verify/` remain **unmodified**:
- `rudra_sat_apex_engine.hpp`, `rudra_verify_stage_b.hpp`, `rudra_verify_api.hpp`, `rudra_sha256.hpp`.
- Honest rule enforced: `UNSAT_PROVEN` emitted **only** when both `drat_proof_verified` and `lrat_proof_verified` are true.
- Live proof certificates in `results/proofs/`: `ternlog_0xD2.{drat,lrat}` (9/9 steps, 46 clauses), `ternlog_0x96.{drat,lrat}` (13/13 steps, 47 clauses), `ascon_sbox_vec8.{drat,lrat}` (1/1 step, 3779 clauses), `keccak_chi_row64.{drat,lrat}` (1/1 step), `bit_permute_butterfly.{drat,lrat}` (1/1 step).
- `sha256sum -c results/SHA256SUMS.txt`: **19 / 19 OK**.

## 3. Preserved MaxSAT, Zen-4 Cache Padding & 9-Kernel Native Results (`--bench`)
- `hqc_gf28_mul_const`: `16.583 -> 7.890` cyc (**2.102x**, `synth`), `34 -> 5` insns, `vgf2p8affineqb`, MaxSAT `20->3` (opt), `EXHAUSTIVE`, `dudect max=1.174 (PASS)`.
- `keccak_chi_row64`: `9.534 -> 8.188` cyc (**1.164x**, `synth`), `28 -> 28` insns, GPR `andn+xor` (`gpr_xmm_avoided=1`), MaxSAT `60->20` (opt), `UNSAT_PROVEN`, `dudect max=1.206 (PASS)`.
- `bit_permute_butterfly`: `18.018 -> 18.186` cyc (**0.991x**, `ref` Zero-Ego), `33 -> 32` insns, MaxSAT `2619->52` (opt), `UNSAT_PROVEN`, `dudect max=1.413 (PASS)`.
- `hqc_gf28_vec64_mul`: `47.401 -> 26.983` cyc (**1.757x**, `synth`), `92 -> 5` insns, `vgf2p8affineqb`.
- `keccak_chi_vec8`: `27.671 -> 27.746` cyc (**0.997x**, `ref` Zero-Ego), `93 -> 19` insns, `vpternlogq 0xD2`, `UNSAT_PROVEN`.
- `aes_sbox_gfni_vec64`: `546.196 -> 30.171` cyc (**18.103x**, `synth`), `186 -> 5` insns, `vgf2p8affineinvqb`.
- `hqc_gf28_rs_butterfly64`: `48.550 -> 29.084` cyc (**1.669x**, `synth`), `208 -> 9` insns, `vgf2p8affineqb+vpternlogq 0x96`, `UNSAT_PROVEN`.
- `qldpc_syndrome_parity_vec64`: `771.679 -> 24.488` cyc (**31.512x**, `synth`), `25 -> 9` insns, `vpopcntq`.
- `ascon_sbox_vec8`: `30.182 -> 28.567` cyc (**1.057x**, `synth`), `102 -> 25` insns, `vpternlogq 0xD2`, `UNSAT_PROVEN`.

## 4. Verification Gates Summary (All Passed)
- Compilers: `native (-O3 -march=native)`, `portable (-DPORTABLE=1)`, `sanitize (ASan+UBSan+LSan)` — **0 warnings** under `-Wall -Wextra -Wpedantic -Wshadow -Werror -pthread -fopenmp`.
- Sanitizer harness: **319 / 319** checks passed (0 errors, 0 UB, 0 leaks), including `alignas(64)` / `alignas(128)`, deterministic tie-breaking, non-multiple-of-4 tail handling (`N=259`), and `1T == 2T == 8T` `recall@10 == 1.0`.
- Determinism audit (`--audit`): `1T == 2T == 8T` bit-exact across all 3 search kernels (`0xf117d8d19833f2ce`, `0xed159201ad8fd76c`, `0xe36e1151c0f5ef6b`).
- Strict RFC 8259 JSON: **12 / 12** reports valid, `all_gates_passed: true`.
- Release packaging files: `LICENSE` (verbatim GNU AGPL-3.0-only, 34,523 bytes), `COMMERCIAL_LICENSE.md`, `CITATION.cff`, `.gitignore`, `CHANGELOG.md`, `README.md`.
- Binary trap scan: `objdump` reports **0** `vpcompressw`/`vpcompressd` instructions.
