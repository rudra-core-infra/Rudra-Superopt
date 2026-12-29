# Rudra-Superopt (`SCEP-Vector`)

[[https://img.shields.io/github/v/release/rudra-core-infra/Rudra-Superopt?style=flat-square]](https://github.com/rudra-core-infra/Rudra-Superopt/releases/latest)
[[https://img.shields.io/github/actions/workflow/status/rudra-core-infra/Rudra-Superopt/ci.yml?branch=main&style=flat-square]](https://github.com/rudra-core-infra/Rudra-Superopt/actions/workflows/ci.yml)
[[https://img.shields.io/badge/C%2B%2B-20%20Zero--Dep-blue?style=flat-square]](#reproduce-in-30-seconds)
[[https://img.shields.io/badge/License-AGPL--3.0%20%7C%20Commercial-orange?style=flat-square]](LICENSE)

**Zero-dependency C++20 constant-time x86-64 / AMD Zen 4 (`AVX-512F/BW/VL`, `GFNI`, `VPCLMULQDQ`, `VPOPCNTDQ`) kernel superoptimizer** with **Exact RC2 MaxSAT E-Graph extraction**, **machine-checkable DRAT + LRAT equivalence proofs**, **custom `--ir` kernel synthesis**, **50,000-state 512-bit Hamming ANN program search**, and a **strict Zero-Ego live `rdtscp` oracle**.

> **Honest Scope:** Research & Superoptimization Engine — **NOT FIPS-validated cryptographic software**. All 9/9 native kernels run live un-cropped `dudect` Welch's t-tests (`|t| < 4.5`), publish explicit `ref_baseline_desc` baselines (see [`BENCHMARKS.md`](BENCHMARKS.md)), and keep `ref` whenever synthesized code is slower.

## Verified Silicon Receipts (`AMD Ryzen 5 8600G` Zen 4, `g++ 15.2.0 -O3 -march=native`)

| Kernel | Domain | Ref Cyc | Synth Cyc | Speedup | Winner | Insns (`ref→syn`) | Key SIMD Opcode | Proof / DRAT-LRAT | `dudect` `max\|t\|` |
| --- | --- | ---: | ---: | ---: | --- | --- | --- | --- | ---: |
| `aes_sbox_gfni_vec64` | FIPS 197 AES-SBox | 959.209 | 30.119 | **31.848×** | `synth` | `206 → 6` | `vgf2p8affineinvqb` | `EXHAUSTIVE_PER_LANE` | `1.891` (PASS) |
| `qldpc_syndrome_parity_vec64` | qLDPC Syndrome | 133.070 | 33.050 | **4.026×** | `synth` | `288 → 10` | `vpopcntq` | `DIFFERENTIAL` | `1.382` (PASS) |
| `hqc_gf28_rs_butterfly64` | HQC PQC RS Butterfly | 81.201 | 34.664 | **2.343×** | `synth` | `190 → 10` | `vgf2p8affineqb` + `vpternlogq` | `UNSAT_PROVEN` (`13/13`) | `1.578` (PASS) |
| `hqc_gf28_vec64_mul` | HQC PQC 64B GF(2⁸) | 69.243 | 31.287 | **2.213×** | `synth` | `85 → 6` | `vgf2p8affineqb` | `EXHAUSTIVE_PER_LANE` | `1.052` (PASS) |
| `hqc_gf28_mul_const` | HQC PQC Scalar GF(2⁸) | 18.224 | 9.558 | **1.907×** | `synth` | `35 → 6` | `vgf2p8affineqb` | `EXHAUSTIVE` (`0.024 ms`) | `1.225` (PASS) |
| `keccak_chi_vec8` | SHA-3 8-wide `chi` | 34.282 | 30.353 | **1.129×** | `synth` | `96 → 20` | `vpternlogq` (`0xD2`) | `UNSAT_PROVEN` (`9/9`) | `4.200` (PASS) |
| `ascon_sbox_vec8` | NIST Ascon 5-bit S-Box | 36.576 | 34.239 | **1.068×** | `synth` | `84 → 28` | `vpternlogq` | `UNSAT_PROVEN` (`1/1`, 3,779 cl.) | `4.380` (PASS) |
| `bit_permute_butterfly` | qLDPC / PQC Bit-Perm | 18.691 | 18.691 | **1.000×** | `synth` | `34 → 33` | `scalar/bmi` | `UNSAT_PROVEN` (`1/1`) | `1.585` (PASS) |
| `keccak_chi_row64` | SHA-3 1-wide `chi` | 5.204 | 6.075 | `0.857×` | **`ref`** *(Zero-Ego)* | `19 → 25` | `scalar/bmi` | `UNSAT_PROVEN` (`1/1`) | `2.353` (PASS) |

### 50,000-State Program-Space 512-bit Hamming ANN (BitStrata-Style)

| Archive States | Footprint (`alignas(64)`) | Exact `recall@10` | Scalar 1T | AVX-512 `VPOPCNTDQ` 1T | OpenMP 6T (`Zen 4`) | Process `VmRSS / VmHWM` |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `50,000` | `3.05 MiB` | **`1.0000`** (`simd==scalar`) | `6,699.50 QPS` | **`16,797.25 QPS`** (`2.507×`) | **`49,267.65 QPS`** (`7.354×`, `20.30 µs/q`) | `11.08 / 11.08 MiB` |

## Optimize Your Own Kernel (`--ir <file.ir>`)

Feed any straight-line bitwise kernel through the full E-Graph → RC2 MaxSAT → `VPTERNLOGQ` → Octal CT/Zen-4 → Certified DRAT/LRAT pipeline:

```bash
./build/rudra_superopt --ir examples/custom_keccak_chi3.ir
./build/rudra_superopt --ir examples/custom_xor3_mix.ir
```

## Architecture (`SCEP-Vector` 5-Stage Closed Loop)

```mermaid
flowchart LR
    A["Reference or Custom --ir Kernel"] --> B["Stage 1: E-Graph Saturation"]
    B --> C["Stage 2: RC2 MaxSAT Exact Extraction"]
    C --> D["Stage 3: Octal CT & Zen-4 Trap Gate"]
    D --> E["Stage 4: 512-bit VPOPCNTDQ ANN + Live rdtscp Oracle"]
    E --> F["Stage 5: Certified CDCL DRAT/LRAT Prover + dudect"]
    F --> G["Runtime-Dispatched C++20 Header + SHA256SUMS.txt"]
```

## Reproduce in 30 Seconds

```bash
make clean && make && make test
./build/rudra_superopt --bench --iters 2000 --threads 6 --seed 42 --export-bench-md results/BENCHMARKS.md
./build/rudra_superopt --bench-ann --threads 6
sha256sum -c results/SHA256SUMS.txt
```

## Hard Verification Guarantees & Documentation
- **Zero-Trust Integrity:** `19/19 OK` on [`results/SHA256SUMS.txt`](results/SHA256SUMS.txt), `355/355` ASan/UBSan/LSan checks passing, `1T == 2T == 8T` bit-exact determinism, `9/9` live un-cropped `dudect` (`|t| < 4.5`), `0` Zen-4 `vpcompressw`/`vpcompressd` direct-to-memory traps in `objdump`, and `0` compiler warnings under `-Wall -Wextra -Wpedantic -Wshadow -Werror`.
- Full hardware report & explicit baseline transparency (`ref_baseline_desc`): [`BENCHMARKS.md`](BENCHMARKS.md)
- Forensic audit ledger: [`FORENSIC_AUDIT.md`](FORENSIC_AUDIT.md)
- Zen-4 L1/L2/L3 cache & CT-safety blueprint: [`docs/CACHE_AND_SPEED_BLUEPRINT.md`](docs/CACHE_AND_SPEED_BLUEPRINT.md)
- Dual-licensed under **GNU AGPL-3.0-only** ([`LICENSE`](LICENSE)) and **Commercial License** ([`COMMERCIAL_LICENSE.md`](COMMERCIAL_LICENSE.md)).
