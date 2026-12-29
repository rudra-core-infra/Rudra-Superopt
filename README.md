# Rudra-Superopt v0.5 (`SCEP-Vector × Rudra DRAT/LRAT/MaxSAT × BitStrata-512b-ANN`)

> **Research / Superoptimizer Engine — NOT FIPS-validated cryptographic software.** Do not deploy synthesized or reference kernels as certified cryptographic modules without independent formal, side-channel, and platform audits.

A standalone, zero-external-dependency **C++20** constant-time x86-64 / AMD Zen 4 kernel superoptimizer fusing:
- **Stage 1 — Algebraic E-Graph Saturation** (`include/egraph.hpp`, `src/egraph.cpp`)
- **Stage 2 — BitStrata-Style 512-bit Binary Hamming ANN + Exact RC2 Weighted Partial MaxSAT Extraction** (`include/program_vec_index.hpp`, `src/program_vec_index.cpp`, `include/maxsat_extractor.hpp`, `src/maxsat_extractor.cpp`)
  - Contiguous `alignas(64)` 64-byte-per-state fingerprint table (1 exact Zen-4 cache line per program state)
  - Runtime `__builtin_cpu_supports`-guarded 4-way unrolled AVX-512 `VPOPCNTDQ` + `_mm_prefetch` (+3 cache lines ahead), AVX2 nibble-LUT, and portable `std::popcount` fallback
  - Zero-allocation top-K queries via `alignas(128)` per-thread scratch heaps and deterministic `(hamming_dist, program_id)` tie-breaking
- **Stage 3 — Constant-Time & Zen-4 Trap Gate** (`include/ct_gate.hpp`, `src/ct_gate.cpp`) — rejects secret branches, secret-indexed LUTs, and `vpcompressw`/`vpcompressd` direct-to-memory stores
- **Stage 4 — Live Serialized `rdtscp`/`lfence` Timing Oracle + Native `g++ -O3 -march=native` Head-to-Head Harness + `objdump` Audit + Zero-Ego Winner Rule** (`include/native_bench.hpp`, `src/native_bench.cpp`)
- **Stage 5 — Certified CDCL + DRAT + LRAT Equivalence Prover + SHA-256 Artifact Sealing + Strict `dudect` (`|t| < 4.5`)** (`include/equiv_prover.hpp`, `include/rudra_verify/`)

## Build, Verify & Benchmark
```bash
make -j4 all portable sanitize
./build/rudra_superopt_san
./build/rudra_superopt --audit --iters 150 --seed 0x5CE92026 --json results/audit_report.json
./build/rudra_superopt --bench-ann --threads 4 --seed 0x5CE92026 --json results/ann_50k_report.json
./build/rudra_superopt --bench --iters 400 --threads 4 --seed 0x5CE92026 --json results/full_report.json --export-bench-md results/BENCHMARKS.md
sha256sum -c results/SHA256SUMS.txt
```

## 9-Kernel Suite + 50K Program-Space ANN
- **3 Superoptimized Scalar/Bitwise Kernels:** `hqc_gf28_mul_const`, `keccak_chi_row64`, `bit_permute_butterfly`
- **6 Runtime-Dispatched AVX-512 / GFNI / VPTERNLOGQ / VPOPCNTDQ Vector Kernels:** `hqc_gf28_vec64_mul`, `keccak_chi_vec8`, `aes_sbox_gfni_vec64`, `hqc_gf28_rs_butterfly64`, `qldpc_syndrome_parity_vec64`, `ascon_sbox_vec8`
- **1 Vector Search Benchmark:** `ann_50k_bench` (50,000 × 512-bit fingerprints, 3.2 MB flat `alignas(64)` table, exact `recall@10 = 1.0000`)

## Licensing
Dual-licensed under **GNU AGPL-3.0-only** ([`LICENSE`](LICENSE)) or a **Commercial License** ([`COMMERCIAL_LICENSE.md`](COMMERCIAL_LICENSE.md)). Author: **Roshan Singh (`rudra-core-infra`)**. See [`CITATION.cff`](CITATION.cff), [`CHANGELOG.md`](CHANGELOG.md), [`results/BENCHMARKS.md`](results/BENCHMARKS.md), and [`FORENSIC_AUDIT.md`](FORENSIC_AUDIT.md).
