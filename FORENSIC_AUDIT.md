# FORENSIC_AUDIT.md — Rudra-Superopt v1.1.0 (`HN/Crypto Red-Team Hardened`)

> Research / Superoptimizer Engine — NOT FIPS-validated cryptographic software.

## 1. Red-Team Closure Summary (v0.5 -> v1.1.0)
1. **9/9 Live `dudect` Timing Verification (Zero `n/a`):**
   - Extended un-cropped interleaved Welch's t-test (`|t| < 4.5`, fixed class A vs random class B, 2,048 samples/class, 16-call batch) directly inside every compiled native benchmark binary (`src/native_bench.cpp`).
   - All 9/9 kernels emit real `final_abs_t`, `max_abs_t`, and honest verdict (`PASS_NO_STATISTICAL_LEAK` on 9/9 in the measured run).
2. **Custom External Kernel IR Input (`--ir <file.ir>`):**
   - Added zero-dependency `include/ir_parser.hpp` & `src/ir_parser.cpp` with safe kernel ID check (`[A-Za-z0-9_]{1,64}`), bit-width `{8,16,32,64}`, bounded inputs `1..64`, duplicate/undefined register rejection, strict opcode/arity checks, and iterative 3-color DFS cycle detection + topological sorting.
   - `examples/custom_keccak_chi3.ir`: E-Graph `1 rewrite`, live ops `3 -> 2` (`cost 15 -> 10`), MaxSAT `6 -> 4` (optimal), auto-discovers `VPTERNLOGQ 0xD2` (`UNSAT_PROVEN`, DRAT=9/LRAT=9), formal miter `UNSAT_PROVEN` (DRAT=1/LRAT=1), `dudect max=1.733 (PASS_NO_STATISTICAL_LEAK)`.
   - `examples/custom_xor3_mix.ir`: E-Graph `3 rewrites`, live ops `5 -> 2` (`cost 21 -> 10`), MaxSAT `10 -> 4` (optimal), auto-discovers `VPTERNLOGQ 0x96` (`UNSAT_PROVEN`, DRAT=13/LRAT=13), formal miter `UNSAT_PROVEN` (DRAT=1/LRAT=1), `dudect max=1.539 (PASS_NO_STATISTICAL_LEAK)`.
3. **Honest Proof Labels & Baseline Transparency (`ref_baseline_desc`):**
   - `hqc_gf28_vec64_mul` & `aes_sbox_gfni_vec64`: explicitly labeled `EXHAUSTIVE_PER_LANE` (all `256 x 64` independent byte lanes verified).
   - `UNSAT_PROVEN` strictly reserved for DRAT+LRAT verified SAT miters (`keccak_chi_row64`, `bit_permute_butterfly`, `keccak_chi_vec8`, `hqc_gf28_rs_butterfly64`, `ascon_sbox_vec8`, and custom IR proofs).
   - `qldpc_syndrome_parity_vec64`: explicitly labeled `DIFFERENTIAL` (512 sampled checks).
   - Every kernel report JSON and `results/BENCHMARKS.md` publishes explicit `ref_baseline_desc` describing the exact baseline compiled with `g++ -O3 -march=native` (e.g., `"Branchless constant-time scalar C++20 compiled with g++ -O3 -march=native (not hand-tuned bitsliced ASM)"` for `aes_sbox_gfni_vec64`).
4. **Zero-Annotation CI & Release Target:**
   - Added `release-bin: $(PORTABLE_BIN)` to `Makefile`.
   - Added `.github/workflows/ci.yml` pinned to `actions/checkout@v5` running `make all release-bin sanitize`, ASan/UBSan/LSan harness, `--audit`, `--bench-ann`, and `--ir` proof validation.

## 2. Measured v1.1.0 Results (`--bench --iters 400 --threads 4 --seed 0x5CE92026`)
| Kernel | Ref Cyc | Synth Cyc | Speedup | Winner | Insns | Opcode | Cert | dudect max \|t\| |
| --- | ---: | ---: | ---: | --- | --- | --- | --- | ---: |
| `hqc_gf28_mul_const` | 16.008 | 7.617 | **2.102x** | `synth` | `34->5` | `vgf2p8affineqb` | `EXHAUSTIVE` | `1.758` (PASS) |
| `keccak_chi_row64` | 9.219 | 7.871 | **1.171x** | `synth` | `28->28` | `scalar/bmi` | `UNSAT_PROVEN` | `1.722` (PASS) |
| `bit_permute_butterfly` | 17.999 | 18.002 | **1.000x** | `ref` | `33->32` | `scalar/bmi` | `UNSAT_PROVEN` | `1.210` (PASS) |
| `hqc_gf28_vec64_mul` | 48.545 | 27.991 | **1.734x** | `synth` | `92->5` | `vgf2p8affineqb` | `EXHAUSTIVE_PER_LANE` | `1.724` (PASS) |
| `keccak_chi_vec8` | 27.803 | 27.853 | **0.998x** | `ref` | `93->19` | `vpternlogq` | `UNSAT_PROVEN` | `1.058` (PASS) |
| `aes_sbox_gfni_vec64` | 545.789 | 29.992 | **18.198x** | `synth` | `186->5` | `vgf2p8affineinvqb` | `EXHAUSTIVE_PER_LANE` | `3.403` (PASS) |
| `hqc_gf28_rs_butterfly64` | 50.494 | 30.295 | **1.667x** | `synth` | `208->9` | `vgf2p8affineqb+vpternlogq` | `UNSAT_PROVEN` | `1.119` (PASS) |
| `qldpc_syndrome_parity_vec64` | 802.943 | 26.783 | **29.979x** | `synth` | `25->9` | `vpopcntq` | `DIFFERENTIAL` | `2.274` (PASS) |
| `ascon_sbox_vec8` | 29.137 | 27.841 | **1.047x** | `synth` | `102->25` | `vpternlogq` | `UNSAT_PROVEN` | `0.988` (PASS) |

- **50K 512-bit Hamming ANN (in `--bench`):** `recall@10 = 1.0000`, `align64 = PASS`, Scalar 1T `5591.33 QPS` (`178.85 us/q`), SIMD 1T `8120.42 QPS` (`123.15 us/q`, **1.452x**), OpenMP 4T `22975.88 QPS` (`43.52 us/q`, **4.109x**), `VmRSS = 11.46 MiB`, `VmHWM = 14.27 MiB`.

## 3. Verification Gates (All Passed)
- Compilers: `native (-O3 -march=native)`, `release-bin / portable (-DPORTABLE=1)`, `sanitize (ASan+UBSan+LSan)` — **0 warnings** under `-std=c++20 -Wall -Wextra -Wpedantic -Wshadow -Werror -pthread -fopenmp`.
- `rudra_superopt_san`: **355 / 355** checks passed (0 errors, 0 UB, 0 leaks).
- Determinism (`--audit`): `1T == 2T == 8T` bit-exact (`0xf117d8d19833f2ce`, `0xed159201ad8fd76c`, `0xe36e1151c0f5ef6b`).
- `sha256sum -c results/SHA256SUMS.txt`: **19 / 19 OK**.
- Strict RFC 8259 JSON: **14 / 14** reports valid, `all_gates_passed: true`, zero `n/a` entries in `BENCHMARKS.md` `dudect` column.
- `objdump` Zen-4 trap audit: **0** `vpcompressw`/`vpcompressd` instructions, **16** `vpopcntq` instructions.
- `include/rudra_verify/` remains **100% unmodified**.
- *(Note: No external BitStrata archive was present in the workspace; the cache-aligned 512-bit AVX-512 `VPOPCNTDQ` ANN pattern was implemented cleanly from specification.)*
