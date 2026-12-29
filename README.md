# Rudra-Superopt (`SCEP-Vector`)

[[https://img.shields.io/github/v/release/rudra-core-infra/Rudra-Superopt?style=flat-square]](https://github.com/rudra-core-infra/Rudra-Superopt/releases/tag/v1.0.0)
[[https://github.com/rudra-core-infra/Rudra-Superopt/actions/workflows/ci.yml/badge.svg]](https://github.com/rudra-core-infra/Rudra-Superopt/actions/workflows/ci.yml)
[[https://img.shields.io/badge/C%2B%2B-20%20Zero--Dep-blue?style=flat-square]](#reproduce-in-30-seconds)
[[https://img.shields.io/badge/License-AGPL--3.0%20%7C%20Commercial-orange?style=flat-square]](LICENSE)

**Zero-dependency C++20 constant-time x86-64 / AMD Zen 4 (`AVX-512F/BW/VL`, `GFNI`, `VPCLMULQDQ`, `VPOPCNTDQ`) kernel superoptimizer** with **Exact RC2 MaxSAT E-Graph extraction**, **machine-checkable DRAT + LRAT equivalence proofs**, **50,000-state 512-bit Hamming ANN program search**, and a **strict Zero-Ego live `rdtscp` oracle**.

> **Honest Scope:** Research & Superoptimization Engine — **NOT FIPS-validated cryptographic software**. Every benchmark below was measured head-to-head against `g++ 15.2.0 -O3 -march=native` on real silicon, and whenever synthesized code is slower, the Zero-Ego gate explicitly keeps `ref`.

## Verified Silicon Receipts (`AMD Ryzen 5 8600G` Zen 4, `g++ 15.2.0 -O3 -march=native`)

| Kernel | Domain | Ref Cyc | Synth Cyc | Speedup | Winner | Insns (`ref→syn`) | Key SIMD Opcode | Proof / DRAT-LRAT | `dudect` `max\|t\|` |
| --- | --- | ---: | ---: | ---: | --- | --- | --- | --- | ---: |
| `aes_sbox_gfni_vec64` | FIPS 197 AES-SBox | 977.072 | 30.671 | **31.857×** | `synth` | `206 → 6` | `vgf2p8affineinvqb` | `exhaustive-256×64` | n/a |
| `qldpc_syndrome_parity_vec64` | qLDPC Syndrome | 130.458 | 32.540 | **4.009×** | `synth` | `288 → 10` | `vpopcntq` | `differential-512×` | n/a |
| `hqc_gf28_rs_butterfly64` | HQC PQC RS Butterfly | 134.132 | 57.773 | **2.322×** | `synth` | `190 → 10` | `vgf2p8affineqb` + `vpternlogq` | `UNSAT_PROVEN` (`13/13`) | n/a |
| `hqc_gf28_vec64_mul` | HQC PQC 64B GF(2⁸) | 64.655 | 30.161 | **2.144×** | `synth` | `85 → 6` | `vgf2p8affineqb` | `exhaustive-256×64` | n/a |
| `hqc_gf28_mul_const` | HQC PQC Scalar GF(2⁸) | 18.139 | 9.516 | **1.906×** | `synth` | `35 → 6` | `vgf2p8affineqb` | `EXHAUSTIVE` (`0.023 ms`) | `1.082` (PASS) |
| `keccak_chi_vec8` | SHA-3 8-wide `chi` | 32.922 | 29.779 | **1.106×** | `synth` | `96 → 20` | `vpternlogq` (`0xD2`) | `UNSAT_PROVEN` (`9/9`) | n/a |
| `ascon_sbox_vec8` | NIST Ascon 5-bit S-Box | 36.385 | 33.666 | **1.081×** | `synth` | `84 → 28` | `vpternlogq` | `UNSAT_PROVEN` (`1/1`, 3,779 cl.) | n/a |
| `bit_permute_butterfly` | qLDPC / PQC Bit-Perm | 18.139 | 18.139 | **1.000×** | `synth` | `34 → 33` | `scalar/bmi` | `UNSAT_PROVEN` (`1/1`) | `1.194` (PASS) |
| `keccak_chi_row64` | SHA-3 1-wide `chi` | 13.169 | 19.668 | `0.670×` | **`ref`** *(Zero-Ego)* | `19 → 25` | `scalar/bmi` | `UNSAT_PROVEN` (`1/1`) | `2.202` (PASS) |

### 50,000-State Program-Space 512-bit Hamming ANN (BitStrata-Style)

| Archive States | Footprint (`alignas(64)`) | Exact `recall@10` | Scalar 1T | AVX-512 `VPOPCNTDQ` 1T | OpenMP 6T (`Zen 4`) | Process `VmRSS / VmHWM` |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `50,000` | `3.05 MiB` | **`1.0000`** (`simd==scalar`) | `6,895.18 QPS` | **`17,019.77 QPS`** (`2.468×`) | **`50,062.85 QPS`** (`7.261×`, `19.97 µs/q`) | `7.88–11.03 MiB` |

### Hard Verification Guarantees
- **Automated `VPTERNLOGQ` Synthesis:** Discovers exact `imm8` truth tables (`0xD2` for Keccak `chi`, `0x96` for 3-input XOR) and proves them via certified **CDCL + DRAT + LRAT** (`results/proofs/*.drat`, `*.lrat`).
- **Zen-4 Microarchitecture Audit:** `objdump` gate confirms **0** `vpcompressw` / `vpcompressd` direct-to-memory store traps (which run ~40× slower via microcode on AMD Zen 4), and RC2 MaxSAT penalizes scalar GPR↔XMM crossings.
- **Zero-Trust Integrity:** `19/19 OK` on `sha256sum -c results/SHA256SUMS.txt`, `319/319` ASan/UBSan/LSan checks passing, `1T == 2T == 8T` bit-exact determinism, strict `dudect` `|t| < 4.5` (zero outlier cropping), and `0` warnings under `-Wall -Wextra -Wpedantic -Wshadow -Werror`.

## Architecture (`SCEP-Vector` 5-Stage Closed Loop)

```mermaid
flowchart LR
    A["Reference Kernel IR"] --> B["Stage 1: E-Graph Saturation"]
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

Portable build (no `-march=native`, safe runtime CPUID dispatch):
```bash
make portable
```

## Documentation & Audit Trail
- Full hardware report: [`BENCHMARKS.md`](BENCHMARKS.md)
- Forensic P0–P3 audit closure ledger: [`FORENSIC_AUDIT.md`](FORENSIC_AUDIT.md)
- Zen-4 L1/L2/L3 cache & CT-safety blueprint: [`docs/CACHE_AND_SPEED_BLUEPRINT.md`](docs/CACHE_AND_SPEED_BLUEPRINT.md)
- Machine-checkable proofs & digests: `results/proofs/*.drat`, `results/proofs/*.lrat`, [`results/SHA256SUMS.txt`](results/SHA256SUMS.txt)

## Licensing
Dual-licensed under **GNU AGPL-3.0-only** ([`LICENSE`](LICENSE)) for open-source/research use and a **Commercial License** ([`COMMERCIAL_LICENSE.md`](COMMERCIAL_LICENSE.md)) for proprietary integration.
