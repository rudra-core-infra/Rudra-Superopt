# Rudra Engine — L1 / L2 / L3 Cache, Memory & Speed Architecture Blueprint

**Target Microarchitecture:** AMD Zen 4 (Ryzen 5 8600G — L1D 32 KiB / core, L2 1 MiB / core, L3 16 MiB shared, 64 B cache line, AVX-512F / BW / VNNI / GFNI-capable).
**Baseline:** Post Batch 1–3 Forensic Audit (`bin/rudra`, `v2026.10.0`).
**Grounding Rule:** Every claim below cites exact `file:line`. Features **not** present in the codebase (e.g., GFNI, `__builtin_prefetch`) are explicitly flagged.

---

## 1. L1 / L2 / L3 Residency & Data Layouts

### 1.1 Zen 4 Hardware Constants & Alignment
| Constant / Struct | Size / Alignment | Exact Source | Residency / Rationale |
|---|---|---|---|
| `ZenKernelConfig::L1D_CACHE_LINE_BYTES` | `64 B` | `include/amd_zen/rudra_amd_zen_vnni.hpp:17` | Matches Zen 4 L1D/L2/L3 line size |
| `ZenKernelConfig::L1D_SIZE_BYTES` | `32 KiB` | `include/amd_zen/rudra_amd_zen_vnni.hpp:18` | Private L1D per core (4-cycle hit target) |
| `ZenKernelConfig::L2_SIZE_BYTES` | `1 MiB` | `include/amd_zen/rudra_amd_zen_vnni.hpp:19` | Private L2 per core (14-cycle hit target) |
| `AMD_PREFETCHER_ALIGNMENT` | `128 B` | `include/amd_zen/rudra_zen_ccd_arena.hpp:43` | Dual-cacheline padding against Zen L1D adjacent-line stream prefetcher false sharing |
| `RADIX3_BYTE_TABLE` | `256 × 8 B = 2048 B`, `alignas(64)` | `include/amd_zen/rudra_radix3_unpack_zen.hpp:23, 35` | 6.25% of L1D; decodes 5 ternary trits/byte with zero runtime division |
| `SpscRingBuffer<T,N>` | `head_`, `tail_`, `buf_` each `alignas(64)` | `include/rudra_hft_apex_stage_a.hpp:772-774` | Isolates producer/consumer counters on separate cache lines |
| `RingBufferControl` | `alignas(128)` on struct, `write_head`, `read_tail` | `include/amd_zen/rudra_zen_ccd_arena.hpp:101-105` | Dual-line isolation across cores |
| `L2OrderBook` / `CfmmPool` / `WireTickEvent` | `alignas(64)` | `include/rudra_hft_apex_stage_a.hpp:92, 401, 812` | Line-aligned hot structs |
| `PriceLevel` / `VenueEdge` | `alignas(16)` / `alignas(32)` | `include/rudra_hft_apex_stage_a.hpp:84, 753` | Exact sub-line power-of-two packing (4 or 2 entries per cache line) |
| `spfa_*` scratch arrays | SoA, each `alignas(64)` | `include/rudra_hft_apex_stage_a.hpp:950-955` | Contiguous SoA vectors avoid touching unused fields during relaxation |
| `b_rx, b_ry, b_gam, b_dx, b_out` | `64 × 8 B = 512 B` each (`2.5 KiB` total), `alignas(64)` | `include/rudra_hft_apex_stage_a.hpp:1649` | Stays hot in L1D for 8-wide AVX-512 AMM batch loops |
| `g_pe_grid`, `g_isolated_col_acc` | `alignas(64)` | `src/rudra_soft_npu.cpp:18, 21` | Prevents cross-column accumulator ping-pong |
| `RingDesc` / `head` / `tail` | `alignas(64)` | `src/rudra_ebpf_adaptive_buffer.cpp:54`, `src/rudra_xdp_bridge.cpp:87-88` | Lock-free RX/TX ring isolation |
| `J, w_edge, h_ising, x, y, field, eff_rate` | `alignas(64)` | `src/rudra_hft_arbitrage_kernel.cpp:41-47` | Cacheline-aligned SIMD base addresses |

### 1.2 Flat CSR Packing, Arena Clauses & Bit-Packing
- **Sparse Ising CSR (`rudra_sparse_ising_model_t`):** Flat contiguous `row_ptr[N+1]`, `col_idx[2E]`, `weights[2E]`, `h_vector[N]` (`include/rudra_ising_kernel.h:50-56`). Eliminates pointer-chasing adjacency lists; sequential scans of `weights[e]` and `col_idx[e]` stream cleanly through L1D/L2.
- **CDCL Clause Arena (`CdclArenaSolver`):**
  - `Watcher` is 8 bytes (`uint32_t blocker`, `uint32_t cref`) (`include/rudra_sat_apex_engine.hpp:1970-1973`). Binary clauses encode the implied literal directly inside `cref` via `BINARY_TAG`, avoiding **any** arena dereference during binary BCP.
  - Non-binary clauses live in a single flat `std::vector<uint32_t> arena_` with a 2-word header `[size, meta, lits...]` (`HDR_WORDS = 2u`, `meta` packs 16-bit LBD + `META_LEARNED`/`META_DELETED`/`META_USED` flags) (`include/rudra_sat_apex_engine.hpp:1975-1988`). Fits 8 watchers per 64 B cache line and eliminates per-clause heap allocations.
- **GF(2) Bit-Matrix Packing:** `extract_and_eliminate` packs `ncols` variables into `v_words = (ncols + 63u) / 64u` 64-bit words and tracks proof-combination rows in `c_words = (nrows + 63u) / 64u` (`include/rudra_sat_apex_engine.hpp:1260-1280`). A 64-variable row fits in 8 bytes; a 256-variable row fits in one 32 B AVX2 register (`YMM`).
- **Bit-Sliced Ternary Weights:** `rudra_bitslice_pack_weights` packs ternary `{-1, 0, +1}` into dual `uint64_t` bitplanes `plane_pos` / `plane_neg` (2 bits/weight = 32× smaller than FP64) (`src/rudra_bitslice_simd.cpp:17-53`).
- **8-Replica SoA Layout (`SBM-Quantum-Apex`):** `X_eff.data + j * W` and `Field.data + i * W` (`W = 8` doubles = `64 B` = exactly one `ZMM` register / one cache line) (`include/rudra_sbm_quantum_apex.hpp:59, 1176-1191`). Every weight load `Jij` is broadcast once and reused across 8 independent replicas.

### 1.3 Working-Set Residency Estimates (Zen 4: 32 KiB L1D / 1 MiB L2 / 16 MiB L3)
- **L1D-resident (≤ 32 KiB):** `RADIX3_BYTE_TABLE` (`2 KiB`), HFT AMM 64-pool batch (`2.5 KiB`), `x_gather[8]` / `lanes[16]` / `w_buf[64]` stack buffers (`64 B`), active CDCL clause headers + watcher window.
- **L2-resident (≤ 1 MiB):** Sparse SBM state vector `x_d[N]` stays in L2 up to `N = 131,072` doubles (`1 MiB`); 8-replica `X_eff[N×8]` stays in L2 up to `N = 16,384` (`1 MiB`).
- **L3-resident (≤ 16 MiB):** Dense FP64 matrix `J[N×N]` fits in 16 MiB L3 up to `N ≈ 1,448`; larger sparse CSR graphs stream `weights`/`col_idx` sequentially while keeping `x_d` L2-resident.

---

## 2. Hardware Prefetching & Memory Bandwidth

**Honest Audit Note:** There are **zero** `__builtin_prefetch` calls anywhere in `include/` or `src/`. All explicit software prefetching uses x86 `_mm_prefetch`.

| Location | Call & Distance | Hint | Loop Structure & Purpose |
|---|---|---|---|
| `include/amd_zen/rudra_amd_zen_vnni.hpp:66` | `weights + k + 192` (+3 lines) | `_MM_HINT_T0` | Prefetches **weights only** into L1D inside 512 B/iter VNNI GEMV; keeps activation vector pinned |
| `include/amd_zen/rudra_amd_zen_vnni.hpp:70` | `weights + k + 768` (+12 lines) | `_MM_HINT_T1` | Pulls streaming weights into 1 MiB private L2 ahead of L1D demand |
| `include/rudra_simulated_bifurcation.hpp:619-621` | `w_arr + e + 8`, `c_idx + e + 8`, `x_ptr + c_idx[e + 8]` | `_MM_HINT_T0` | Single-agent CSR SpMV: hides both sequential CSR miss and indirect `x_ptr[c_idx[...]]` gather latency 8 edges ahead (guarded by `e + 16 <= end`) |
| `include/rudra_simulated_bifurcation.hpp:1391-1393` | Same 3 prefetches (`e + 8`) | `_MM_HINT_T0` | Multi-agent CSR SpMV variant |
| `include/rudra_sat_apex_engine.hpp:2366` | `&arena_[next_cref]` | `_MM_HINT_T0` | CDCL BCP watcher loop: prefetches next non-binary clause header while processing current clause (guarded by `next_cref + HDR_WORDS <= arena_.size()`) |
| `src/rudra_ternary_simd.cpp:169-170` | `activations + i + PREFETCH_DIST`, `packed_weights + (i + PREFETCH_DIST) / 4` | `_MM_HINT_T0` / `_MM_HINT_NTA` | AVX2 ternary dot product: retains reused activations in L1D (`T0`), streams one-shot weights non-temporally (`NTA`) |
| `src/rudra_ternary_simd.cpp:255-256` | `activations + i + 512`, `packed_weights + (i + 512) / 4` | `_MM_HINT_T0` / `_MM_HINT_NTA` | AVX-512 ternary dot product with fixed 512-activation / 128-byte weight lookahead |
| `src/rudra_cache_stash.cpp:93` | `ptr + i * 64` (per cache line) | `_MM_HINT_NTA` | Bulk streaming prefetch (AArch64 fallback `prfm pldl1keep`) |

---

## 3. HugePages, Arena Allocators & Zero-Alloc Hot Loops

1. **HugePage Arena (`src/rudra_hugepage_arena.cpp`):**
   - `rudra_arena_create` (`src/rudra_hugepage_arena.cpp:21-110`) rounds capacities up via overflow-safe `round_up_pow2` (Batch 1 `F-14`) to exact `2 MiB` (`MAP_HUGETLB | MAP_HUGE_2MB`) or `1 GiB` (`MAP_HUGETLB | MAP_HUGE_1GB`) multiples before calling `mmap`.
   - On systems without pre-reserved `hugetlbfs` pages, falls back cleanly to anonymous `mmap` + `MADV_HUGEPAGE` + `MADV_WILLNEED`, then `mlock()` (`src/rudra_hugepage_arena.cpp:69-88`), and finally `posix_memalign(..., 64, ...)` (`src/rudra_hugepage_arena.cpp:96, 107`).
   - Reduces dTLB misses from 1 entry / 4 KiB to 1 entry / 2 MiB (512× coverage) or 1 GiB (262,144× coverage) for large graphs and LP/SAT pools.
   - `rudra_arena_alloc` performs power-of-two rounded bump allocation (zero `malloc`/syscall overhead); `rudra_arena_reset` resets offset in O(1).
2. **Thread-Safe Silicon Bump Arena (`src/arena_allocator.cpp`):**
   - Uses C++20 `std::atomic_ref<size_t>` CAS loop on `arena->current_offset` (Batch 1 `F-03`, zero `reinterpret_cast` UB) with power-of-two alignment enforcement and unsigned-overflow bounds checks (`src/arena_allocator.cpp:183-198`).
   - Symbols disambiguated in Batch 3 to `rudra_silicon_arena_reset` / `rudra_silicon_arena_destroy` (`include/rudra_silicon_kernel.h:110-111`, `src/arena_allocator.cpp:262, 269`) so both headers coexist in one TU.
3. **Zen CCD HugeTLB Arena (`include/amd_zen/rudra_zen_ccd_arena.hpp:41-68`):**
   - Uses `MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE | MAP_HUGETLB` (2 MiB or 1 GiB shift) with `MADV_HUGEPAGE` fallback.
4. **Hot-Loop Zero-Alloc Pattern:**
   - Pre-allocated `arena_` (`uint32_t` offsets instead of heap pointers) inside `CdclArenaSolver` (`include/rudra_sat_apex_engine.hpp:2009`).
   - Scratch vectors reused across conflicts/iterations (`learnt_buf_`, `analyze_toclear_`, `min_stack_`, `rem_buf`, `r1`, `r2` — e.g. `include/rudra_sat_apex_engine.hpp:2047-2049, 3200, 3265`).

---

## 4. SIMD & Compute Kernels

**Honest Audit Note:** **NO GFNI instructions (`_mm512_gf2p8*` / `_mm256_gf2p8*`) exist anywhere in the Rudra Engine codebase.** GF(2) elimination currently uses AVX2 `_mm256_xor_si256`.

| Kernel | ISA & Key Intrinsics | Technique | Source |
|---|---|---|---|
| Ternary GEMV | AVX-512F + VNNI: `_mm512_loadu_si512`, `_mm512_dpbusd_epi32`, `_mm512_add_epi32`, `_mm512_store_si512` | **8-accumulator register blocking** (`acc0..acc7`, ZMM0–ZMM7, 512 B/iter) breaks loop-carried dependency latency; tree reduction into `alignas(64) int32_t lanes[16]`. Unaligned loads carry zero penalty on Zen 4. | `include/amd_zen/rudra_amd_zen_vnni.hpp:39-130` |
| Sparse CSR SpMV (SBM) | AVX-512F: `_mm512_loadu_pd`, `_mm512_load_pd`, `_mm512_fmadd_pd` | Software gather into `alignas(64) double x_gather[8]` avoids hardware `vgatherdpd` microcode stalls on Zen 4. | `include/rudra_simulated_bifurcation.hpp:622-630, 1394-1402` |
| Horizontal FP64 Reduction | AVX-512F/AVX2/SSE2: `_mm512_castpd512_pd256`, `_mm512_extractf64x4_pd`, `_mm256_extractf128_pd`, `_mm_unpackhi_pd`, `_mm_add_sd` | Pure in-register pairwise tree `((l0+l1)+(l2+l3))+((l4+l5)+(l6+l7))` — eliminates store-to-load forwarding stalls and preserves deterministic summation order. | `include/rudra_simulated_bifurcation.hpp:32-47` |
| 8-Replica Dense SBM | AVX-512F: `_mm512_set1_pd`, `_mm512_load_pd`, `_mm512_fmadd_pd`, `_mm512_fnmadd_pd`, `_mm512_store_pd` | Broadcasts sparse-checked `Jij` once into 8 lanes; skips zero entries (`if (Jij != 0.0)`); diagonal subtraction via `fnmadd`. | `include/rudra_sbm_quantum_apex.hpp:1176-1191` |
| CFMM AMM Batch | AVX-512F: `_mm512_loadu_pd`, `_mm512_mul_pd`, `_mm512_add_pd`, `_mm512_div_pd`, `_mm512_storeu_pd` | 8 pools per instruction cycle over SoA batch arrays. | `include/rudra_hft_apex_stage_a.hpp:713-721` |
| GF(2) Row XOR | AVX2: `_mm256_loadu_si256`, `_mm256_xor_si256`, `_mm256_storeu_si256` | 256-bit `VPXOR` over 64-bit word bit-matrices (4 words/iter + scalar tail). Note: upgradeable to 512-bit `_mm512_xor_si512` on Zen 4. | `include/rudra_sat_apex_engine.hpp:1123-1133` |
| Bit-Sliced Ternary Dot | Scalar / POPCNT: `&`, `|`, `_mm_popcnt_u64` / `__builtin_popcountll` | Branchless bit-masking `(ap & wp) | (an & wn)` minus `(ap & wn) | (an & wp)`; tail mask clears unused high bits with zero branches. | `src/rudra_bitslice_simd.cpp:136-158` |
| Ternary Unpack (2-bit) | Scalar unpack + AVX2/AVX-512 | Decodes packed 2-bit weights via `(b & 1) - ((b >> 1) & 1)` branchlessly into `alignas(32/64) w_buf`. *(Caveat: still byte-loop scalar unpack before vector MAC; `RADIX3_BYTE_TABLE` avoids this for base-3.)* | `src/rudra_ternary_simd.cpp:174-182, 261-269` |

---

## 5. OpenMP Thread Locality & Zero False Sharing

- **Per-Thread Solver Ownership (Option [2] SAT Portfolio):** `#pragma omp parallel num_threads(nworkers)` (`include/rudra_sat_apex_engine.hpp:3646`). Each thread owns an independent `CdclArenaSolver` (private `arena_`, `watches_`, `val_`, `heap_`, `vmtf_*`, `rng_`). Cross-thread communication happens solely through `SublinearClauseSharingHub` (`include/rudra_sat_apex_engine.hpp:1665-1735`):
  - Mutex-guarded bounded ring (`ring_` capped at `4096`, hash dedup `seen_hashes_` capped at `65536`).
  - **Sublinear literal-budgeted import** (`lit_budget = 1500` literals/round) bounds sync overhead.
  - Lock-free relaxed-atomic fast paths on `best_sls_unsat_` and `exported_total_` avoid taking `mu_` when no improvement exists.
- **Replica-Local Watchdog & Post-Barrier Merge (Batch 2 `F-12`):** Inside `run_gsb_ensemble()` (`include/rudra_apex_qubo_engine.hpp:1187-1400`), threads accumulate into separate `rep_divergences[r]`, `rep_rollbacks[r]`, `rep_kicks[r]` slots and call `rudra_watchdog_record_batch_stats(total_div, total_rb)` **once** after the parallel loop exits — eliminating atomic/mutex contention across replicas. *(Note: `rep_rollbacks[r]` is 8 bytes; padding or thread-local stack scalars avoid adjacent-line sharing on small replica counts.)*
- **OpenMP Scheduling Rules Observed:**
  - `schedule(static)` for balanced vector/matrix loops (`include/rudra_sbm_quantum_apex.hpp:1169`, `include/rudra_simulated_bifurcation.hpp:597`, `include/rudra_apex_qubo_engine.hpp:1462`).
  - `schedule(dynamic, 128)` for skewed CSR row degrees (`include/rudra_simulated_bifurcation.hpp:607, 1379`).
  - `schedule(dynamic, 1)` for irregular B&B node batches (`include/rudra_milp_apex_engine.hpp:7090`, `include/rudra_exact_biq_engine.hpp:5395`).
  - `schedule(static, 1)` for multi-island VRP (`include/rudra_vrp_apex_stage_a.hpp:2280`).
  - `schedule(runtime)` in `run_gsb_ensemble()` (`include/rudra_apex_qubo_engine.hpp:1194`) — intentionally preserved (`F-22` deferred).

---

## 6. Translation Matrix for `Rudra-Superopt` (`SCEP-Vector`)

**Critical Security Distinction:** `Rudra-Superopt` synthesizes / verifies **constant-time (CT)** cryptographic kernels. Data-dependent branches, secret-indexed table lookups, and variable-latency cache/gather traffic are **unsafe** for CT code generation/evaluation even though they are fast in combinatorial solvers.

| Rudra Pattern | Port to `SCEP-Vector`? | Security / CT Rationale |
|---|---|---|
| Flat SoA layouts + `alignas(64)` / `alignas(128)` (`rudra_zen_ccd_arena.hpp:43`, `rudra_hft_apex_stage_a.hpp:772-774`) | **YES (Port)** | Purely static geometry; eliminates false sharing & split-line penalties with zero data-dependent timing. |
| HugePage Arena (`MAP_HUGETLB` 2 MiB/1 GiB + `mlock`) + `std::atomic_ref` bump allocator (`rudra_hugepage_arena.cpp`, `arena_allocator.cpp:188`) | **YES (Port)** | Zero-jitter scratch allocation for candidate instruction/circuit evaluation and SAT miter memory pools; `mlock` prevents swap timing spikes. |
| 8-accumulator register blocking (`acc0..acc7`, ZMM0–ZMM7) (`rudra_amd_zen_vnni.hpp:50-104`) | **YES (Port)** | Hides FPU/ALU latency on fixed-length straight-line vector bodies with fixed instruction count. |
| Register-only pairwise horizontal reduction (`rudra_avx512_reduce_add_pd`, `rudra_simulated_bifurcation.hpp:32-47`) | **YES (Port)** | Zero branches, zero store-forwarding stalls, deterministic cycle count. |
| Branchless bit-masking & tail masks (`src/rudra_bitslice_simd.cpp:136-158`) | **YES (Port)** | Constant-time bitwise logic; safe for both CT kernels and bit-vector equivalence checking. |
| Fixed-distance sequential `_mm_prefetch` (`+192` / `+768` on public streams) (`rudra_amd_zen_vnni.hpp:66, 70`) | **YES (Public data only)** | Safe when prefetch address depends only on loop index `k`, **never** on secret data. |
| AVX2/AVX-512 GF(2) word XOR (`xor_words_avx2`, upgraded to `_mm512_xor_si512` / Zen 4 **GFNI** `_mm512_gf2p8affine_epi64_epi8`) | **YES + UPGRADE** | Rudra lacks GFNI today; `SCEP-Vector` can combine Rudra's word-packed GF(2) matrix layout with native Zen 4 GFNI affine/multiply instructions for constant-time S-box/bitslice evaluation. |
| Replica-local OpenMP accumulators + single post-barrier merge (`F-12`, `rudra_apex_qubo_engine.hpp:1187-1400`) | **YES (Port)** | Ideal for parallel superopt search threads (zero lock contention on hot evaluation loops). |
| **Indirect gather prefetch** `_mm_prefetch(x_ptr + c_idx[e + 8])` (`rudra_simulated_bifurcation.hpp:621`) | **NO (for CT target)** | Safe in public-topology solvers/miters, **unsafe** in synthesized CT kernels if `c_idx` depends on secrets (cache-timing channel). |
| **Data-indexed LUT** `RADIX3_BYTE_TABLE[b]` (`rudra_radix3_unpack_zen.hpp:23`) | **NO (for secret `b`)** | Secret-indexed table lookup leaks cache-set access pattern; use in-register `vpshufb` / GFNI affine transforms for CT code instead. |
| **Zero-skipping branch** `if (Jij != 0.0)` (`rudra_sbm_quantum_apex.hpp:1179`) | **NO (for secret `Jij`)** | Introduces value-dependent branch/throughput leakage; use masked or unconditional FMA/XOR when operands are secret. |
| **Dynamic `schedule(dynamic, ...)`** on secret-dependent work | **NO (for CT target)** | Fine for public SAT miter / search scheduling, not for CT kernel execution itself. |
| **CDCL BCP / watcher arena / DRAT-LRAT** (`rudra_sat_apex_engine.hpp`) | **YES (Verifier side)** | Runs offline at compile/synthesis time to formally prove equivalence miters (`UNSAT_PROVEN` + DRAT/LRAT) — never runs on secret runtime inputs. |
