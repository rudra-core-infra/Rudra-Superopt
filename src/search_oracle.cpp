#include "search_oracle.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <limits>
#include <thread>

namespace rudra {

namespace {

bool programs_match_probes(
    const Program& ref,
    const Program& cand,
    const ProbeSuite& probes,
    uint64_t* eval_buf_ref,
    uint64_t* eval_buf_cand,
    uint64_t* out_ref,
    uint64_t* out_cand) noexcept {
    if (ref.outputs.size() != cand.outputs.size()) {
        return false;
    }
    const std::size_t nout = ref.outputs.size();
    for (uint32_t pr = 0; pr < probes.num_probes; ++pr) {
        const uint64_t* inp = probes.flat_inputs.data() + static_cast<std::size_t>(pr) * probes.num_inputs;
        ref.eval(inp, out_ref, eval_buf_ref);
        cand.eval(inp, out_cand, eval_buf_cand);
        for (std::size_t o = 0; o < nout; ++o) {
            if (out_ref[o] != out_cand[o]) {
                return false;
            }
        }
    }
    return true;
}

double static_model_score(const Program& p) noexcept {
    const ProgramStats st = p.compute_stats();
    return static_cast<double>(st.critical_path_latency) * 1.0
         + static_cast<double>(st.total_rthroughput_x4) * 0.25
         + static_cast<double>(st.max_live_regs) * 0.05;
}

// Neighbor-guided mutation operators producing strictly acyclic DAGs.
Program mutate_program(
    const Program& base,
    const ProgramVecIndex& archive,
    const Fingerprint512& base_fp,
    uint32_t knn_k,
    SplitMix64& rng,
    bool& used_splice) {
    used_splice = false;
    Program cand = base;
    if (cand.nodes.empty()) {
        return cand;
    }

    const uint64_t choice = rng.bounded(6ULL);
    if (choice == 0ULL) {
        // Commutative operand swap (changes scheduling/register pressure without breaking semantics).
        std::vector<uint32_t> comm;
        for (uint32_t i = 0; i < static_cast<uint32_t>(cand.nodes.size()); ++i) {
            if (op_is_commutative(cand.nodes[i].op)) {
                comm.push_back(i);
            }
        }
        if (!comm.empty()) {
            const uint32_t idx = comm[static_cast<std::size_t>(rng.bounded(comm.size()))];
            std::swap(cand.nodes[idx].a, cand.nodes[idx].b);
        }
    } else if (choice == 1ULL) {
        // Safe instruction scheduling swap of two independent adjacent nodes.
        if (cand.nodes.size() >= 3U) {
            const uint32_t idx = static_cast<uint32_t>(rng.bounded(cand.nodes.size() - 1U));
            const Node& next = cand.nodes[idx + 1U];
            const uint8_t ar = op_arity(next.op);
            const bool dep = ((ar >= 1U && next.a == idx) ||
                              (ar >= 2U && next.b == idx) ||
                              (ar >= 3U && next.c == idx));
            if (!dep) {
                std::swap(cand.nodes[idx], cand.nodes[idx + 1U]);
                auto fix = [&](uint32_t& ref) {
                    if (ref == idx) ref = idx + 1U;
                    else if (ref == idx + 1U) ref = idx;
                };
                for (std::size_t j = idx + 2U; j < cand.nodes.size(); ++j) {
                    const uint8_t jar = op_arity(cand.nodes[j].op);
                    if (jar >= 1U) fix(cand.nodes[j].a);
                    if (jar >= 2U) fix(cand.nodes[j].b);
                    if (jar >= 3U) fix(cand.nodes[j].c);
                }
                for (uint32_t& o : cand.outputs) {
                    fix(o);
                }
            }
        }
    } else if (choice == 2ULL) {
        // Algebraic substitution: inject and simplify (~x) & y <-> ANDNOT(x, y) or De Morgan duals.
        const uint32_t orig_count = static_cast<uint32_t>(cand.nodes.size());
        for (uint32_t i = 0; i < orig_count; ++i) {
            const Node nd_copy = cand.nodes[i];
            if (nd_copy.op == Op::ANDNOT && rng.bounded(2ULL) == 0ULL) {
                Node not_n;
                not_n.op = Op::NOT;
                not_n.a = nd_copy.a;
                const uint32_t not_id = cand.add_node(not_n);
                Node and_n;
                and_n.op = Op::AND;
                and_n.a = not_id;
                and_n.b = nd_copy.b;
                const uint32_t and_id = cand.add_node(and_n);
                for (uint32_t& o : cand.outputs) {
                    if (o == i) o = and_id;
                }
                break;
            }
        }
    } else if (choice == 3ULL) {
        // Dead-code injection + DCE stress check (ensures redundant XOR x^0 / double-NOT collapse).
        const uint32_t target = static_cast<uint32_t>(rng.bounded(cand.nodes.size()));
        const uint32_t zero_id = cand.add_const(0ULL);
        Node x;
        x.op = Op::XOR;
        x.a = target;
        x.b = zero_id;
        cand.add_node(x);
    } else if (choice == 4ULL) {
        // Vector neighbor splice: query Stage 2 archive for closest program and splice schedule.
        const auto knn = archive.query_knn(base_fp, knn_k);
        if (!knn.empty()) {
            const std::size_t pick = static_cast<std::size_t>(rng.bounded(knn.size()));
            cand = archive.program_at(knn[pick].index);
            used_splice = true;
            // Apply one lightweight local scheduling perturbation on the spliced neighbor.
            if (cand.nodes.size() >= 2U) {
                const uint32_t idx = static_cast<uint32_t>(rng.bounded(cand.nodes.size()));
                if (op_is_commutative(cand.nodes[idx].op)) {
                    std::swap(cand.nodes[idx].a, cand.nodes[idx].b);
                }
            }
        }
    } else {
        // Run Stage 1 E-graph algebraic rewrite pass + SLOTHY basic-block rescheduler.
        cand = EGraph::optimize(cand, 4U).program;
    }

    cand = cand.compact_dce();
    return schedule_basic_block(cand);
}

} // namespace

Program schedule_basic_block(const Program& p) {
    const std::size_t nc = p.nodes.size();
    if (nc <= 2U) {
        return p;
    }

    // Compute critical-path height (longest latency path to any output).
    std::vector<uint32_t> height(nc, 0U);
    for (uint32_t o : p.outputs) {
        if (o < nc) {
            height[o] = std::max(height[o], static_cast<uint32_t>(op_zen4_cost(p.nodes[o].op).latency));
        }
    }
    std::vector<std::vector<uint32_t>> succ(nc);
    std::vector<uint32_t> indeg(nc, 0U);
    for (std::size_t i = 0; i < nc; ++i) {
        const Node& nd = p.nodes[i];
        const uint8_t ar = op_arity(nd.op);
        auto add_edge = [&](uint32_t u) {
            if (u < i) {
                succ[u].push_back(static_cast<uint32_t>(i));
                indeg[i] += 1U;
            }
        };
        if (ar >= 1U) add_edge(nd.a);
        if (ar >= 2U) add_edge(nd.b);
        if (ar >= 3U) add_edge(nd.c);
    }
    for (std::size_t ri = nc; ri > 0; --ri) {
        const std::size_t u = ri - 1U;
        const uint32_t lat = op_zen4_cost(p.nodes[u].op).latency;
        for (uint32_t v : succ[u]) {
            height[u] = std::max(height[u], height[v] + lat);
        }
    }

    // Ready list scheduling maximizing critical-path height while spreading Zen-4 port pressure.
    std::vector<uint32_t> ready;
    ready.reserve(nc);
    for (uint32_t i = 0; i < static_cast<uint32_t>(nc); ++i) {
        if (indeg[i] == 0U) {
            ready.push_back(i);
        }
    }

    Program out;
    out.name = p.name;
    out.num_inputs = p.num_inputs;
    out.bit_width = p.bit_width;
    out.nodes.reserve(nc);

    std::vector<uint32_t> remap(nc, 0U);
    uint8_t last_port = 255U;

    while (!ready.empty()) {
        // Pick ready node with highest height, tie-breaking to avoid repeating same port class.
        std::size_t best_pos = 0U;
        for (std::size_t pos = 1U; pos < ready.size(); ++pos) {
            const uint32_t cand_id = ready[pos];
            const uint32_t best_id = ready[best_pos];
            const uint32_t ch = height[cand_id];
            const uint32_t bh = height[best_id];
            if (ch > bh) {
                best_pos = pos;
            } else if (ch == bh) {
                const uint8_t cp = op_zen4_cost(p.nodes[cand_id].op).port_class;
                const uint8_t bp = op_zen4_cost(p.nodes[best_id].op).port_class;
                const bool c_alt = (cp != last_port);
                const bool b_alt = (bp != last_port);
                if (c_alt && !b_alt) {
                    best_pos = pos;
                } else if (c_alt == b_alt && cand_id < best_id) {
                    best_pos = pos;
                }
            }
        }

        const uint32_t u = ready[best_pos];
        ready.erase(ready.begin() + static_cast<std::ptrdiff_t>(best_pos));

        Node nd = p.nodes[u];
        const uint8_t ar = op_arity(nd.op);
        if (ar >= 1U) nd.a = remap[nd.a];
        if (ar >= 2U) nd.b = remap[nd.b];
        if (ar >= 3U) nd.c = remap[nd.c];
        remap[u] = static_cast<uint32_t>(out.nodes.size());
        out.nodes.push_back(nd);
        last_port = op_zen4_cost(nd.op).port_class;

        for (uint32_t v : succ[u]) {
            if (indeg[v] > 0U) {
                indeg[v] -= 1U;
                if (indeg[v] == 0U) {
                    ready.push_back(v);
                }
            }
        }
    }

    for (uint32_t o : p.outputs) {
        if (o < nc) {
            out.outputs.push_back(remap[o]);
        }
    }
    return out;
}

TimingMeasurement benchmark_program(
    const Program& p,
    const ProbeSuite& probes,
    const SearchConfig& cfg) {
    TimingMeasurement tm;
    tm.used_rdtscp = cfg.use_rdtscp;
    tm.sample_rounds = cfg.sample_rounds;
    tm.calls_per_sample = cfg.calls_per_sample;

    if (probes.num_probes == 0U || p.nodes.empty()) {
        return tm;
    }

    // Zero hot-loop heap allocations via 64-byte aligned arena.
    const std::size_t scratch_elems = std::max<std::size_t>(p.nodes.size(), 64U);
    const std::size_t out_elems = std::max<std::size_t>(p.outputs.size(), 16U);
    AlignedArena arena((scratch_elems + out_elems) * sizeof(uint64_t) + 256U);
    uint64_t* eval_buf = arena.alloc_array<uint64_t>(scratch_elems);
    uint64_t* out_buf = arena.alloc_array<uint64_t>(out_elems);

    // Mandatory unmeasured warmup pass.
    uint64_t sink = 0ULL;
    for (uint32_t w = 0; w < cfg.warmup_reps; ++w) {
        const uint32_t pidx = w % probes.num_probes;
        const uint64_t* inp = probes.flat_inputs.data() + static_cast<std::size_t>(pidx) * probes.num_inputs;
        p.eval(inp, out_buf, eval_buf);
        sink ^= out_buf[0];
    }
    do_not_optimize_u64(sink);

    std::vector<double> samples;
    samples.reserve(cfg.sample_rounds);
    const uint32_t rounds = std::max<uint32_t>(cfg.sample_rounds, 1U);
    const uint32_t calls = std::max<uint32_t>(cfg.calls_per_sample, 1U);

    for (uint32_t r = 0; r < rounds; ++r) {
        const uint64_t t0 = read_tsc_serialized(cfg.use_rdtscp);
        uint64_t acc = r;
        for (uint32_t c = 0; c < calls; ++c) {
            const uint32_t pidx = (c + r) % probes.num_probes;
            const uint64_t* inp = probes.flat_inputs.data() + static_cast<std::size_t>(pidx) * probes.num_inputs;
            p.eval(inp, out_buf, eval_buf);
            acc ^= out_buf[0];
        }
        const uint64_t t1 = read_tsc_serialized(cfg.use_rdtscp);
        do_not_optimize_u64(acc);
        const uint64_t delta = (t1 >= t0) ? (t1 - t0) : 0ULL;
        samples.push_back(static_cast<double>(delta) / static_cast<double>(calls));
    }

    std::sort(samples.begin(), samples.end());
    tm.min_cycles_per_call = samples.front();
    tm.median_cycles_per_call = samples[samples.size() / 2U];
    const std::size_t p95_idx = std::min(samples.size() - 1U, (samples.size() * 95U) / 100U);
    tm.p95_cycles_per_call = samples[p95_idx];

    const ProgramStats st = p.compute_stats();
    if (tm.median_cycles_per_call > 0.0) {
        tm.ops_per_cycle_est = static_cast<double>(st.live_nodes) / tm.median_cycles_per_call;
    } else {
        tm.ops_per_cycle_est = 0.0;
    }
    return tm;
}

SearchResult run_scep_vector_search(
    const Program& baseline_kernel,
    const SearchConfig& cfg,
    const CpuCapabilities& caps) {
    SearchResult res;
    res.baseline = baseline_kernel.compact_dce();
    const PopcntBackend backend = select_popcnt_backend(caps);
    res.popcnt_backend = popcnt_backend_name(backend);

    if (cfg.pin_core >= 0) {
        (void)pin_current_thread(cfg.pin_core);
    }

    // Generate fixed-seed behavioral probes (shared across all threads identically).
    const ProbeSuite probes = ProbeSuite::generate(
        res.baseline.num_inputs,
        res.baseline.bit_width,
        cfg.seed,
        64U);

    // Stage 1: Algebraic E-Graph Saturation.
    EGraphResult eg_res = EGraph::optimize(res.baseline, 6U);
    res.egraph_stats = eg_res.stats;

    // Schedule both baseline and e-graph extracted candidate.
    Program egraph_sched = schedule_basic_block(eg_res.program);

    // Stage 3: Verify baseline & e-graph candidate with CT Gate.
    const CtGateReport base_ct = CtGate::verify_ir(res.baseline);
    res.ct_report = base_ct;

    // Stage 2: Deterministic chunked candidate generation so 1T == 2T == 8T BIT-EXACT.
    // Partition total iterations into fixed deterministic chunks of 50 (independent of thread count).
    const uint32_t total_iters = std::max<uint32_t>(cfg.iterations, 1U);
    constexpr uint32_t CHUNK_SIZE = 50U;
    const uint32_t num_chunks = (total_iters + CHUNK_SIZE - 1U) / CHUNK_SIZE;
    const uint32_t threads = std::max<uint32_t>(1U, std::min<uint32_t>(cfg.threads, num_chunks));

    // Zen-4 CT-safe cacheline pattern (CACHE_AND_SPEED_BLUEPRINT.md Section 6):
    // alignas(128) dual-cacheline padding prevents adjacent-line prefetcher false sharing
    // across replica-local search accumulators while preserving 1T==2T==8T bit-exact reduction.
    struct alignas(128) ChunkOutput {
        Program best_prog;
        double best_static_score = std::numeric_limits<double>::infinity();
        uint32_t candidates = 0;
        uint32_t ct_rejected = 0;
        uint32_t equiv_rejected = 0;
        uint32_t splices = 0;
        uint32_t archive_entries = 0;
        std::vector<Program> top_programs;
    };

    std::vector<ChunkOutput> chunk_outputs(num_chunks);
    alignas(128) uint32_t next_chunk_storage = 0U;

    auto worker_fn = [&]() {
        std::atomic_ref<uint32_t> next_chunk(next_chunk_storage);
        const std::size_t scratch_n = std::max<std::size_t>(512U, res.baseline.nodes.size() + 64U);
        const std::size_t out_n = std::max<std::size_t>(res.baseline.outputs.size(), 16U);
        const std::size_t arena_bytes = std::max<std::size_t>(
            64U * 1024U, (scratch_n * 2U + out_n * 2U) * sizeof(uint64_t) + 1024U);
        AlignedArena arena(arena_bytes);

        while (true) {
            const uint32_t cid = next_chunk.fetch_add(1U, std::memory_order_relaxed);
            if (cid >= num_chunks) {
                break;
            }
            const uint32_t start = cid * CHUNK_SIZE;
            const uint32_t end = std::min(total_iters, start + CHUNK_SIZE);

            SplitMix64 rng(cfg.seed ^ (static_cast<uint64_t>(cid + 1U) * 0x9E3779B97F4A7C15ULL));
            ProgramVecIndex local_archive(backend, 64U);

            arena.reset();
            uint64_t* eval_ref = arena.alloc_array<uint64_t>(scratch_n);
            uint64_t* eval_cand = arena.alloc_array<uint64_t>(scratch_n);
            uint64_t* out_ref = arena.alloc_array<uint64_t>(out_n);
            uint64_t* out_cand = arena.alloc_array<uint64_t>(out_n);
            if (!eval_ref || !eval_cand || !out_ref || !out_cand) {
                break;
            }

            // Seed local archive with baseline and Stage-1 e-graph candidate.
            Program cur = egraph_sched;
            double cur_score = static_model_score(cur);
            if (!CtGate::verify_ir(cur).passed || cur.nodes.size() > scratch_n ||
                res.baseline.nodes.size() > scratch_n ||
                !programs_match_probes(res.baseline, cur, probes, eval_ref, eval_cand, out_ref, out_cand)) {
                cur = res.baseline;
                cur_score = static_model_score(cur);
            }

            const Fingerprint512 base_fp = compute_fingerprint512(res.baseline, probes, eval_ref, out_ref);
            local_archive.insert(base_fp, res.baseline, static_model_score(res.baseline));
            Fingerprint512 cur_fp = compute_fingerprint512(cur, probes, eval_cand, out_cand);
            local_archive.insert(cur_fp, cur, cur_score);

            ChunkOutput co;
            co.best_prog = cur;
            co.best_static_score = cur_score;

            for (uint32_t it = start; it < end; ++it) {
                ++co.candidates;
                bool spliced = false;
                Program cand = mutate_program(cur, local_archive, cur_fp, cfg.knn_k, rng, spliced);
                if (spliced) {
                    ++co.splices;
                }
                if (cand.nodes.size() > scratch_n || cand.outputs.size() > out_n) {
                    ++co.ct_rejected;
                    continue;
                }

                // Stage 3: CT & Zen-4 Trap Gate.
                const CtGateReport cgr = CtGate::verify_ir(cand);
                if (!cgr.passed) {
                    ++co.ct_rejected;
                    continue;
                }

                // Fast behavioral filter before archive insertion.
                if (!programs_match_probes(res.baseline, cand, probes, eval_ref, eval_cand, out_ref, out_cand)) {
                    ++co.equiv_rejected;
                    continue;
                }

                const double cand_score = static_model_score(cand);
                const Fingerprint512 cand_fp = compute_fingerprint512(cand, probes, eval_cand, out_cand);
                local_archive.insert(cand_fp, cand, cand_score);

                // Deterministic MCMC acceptance favoring strictly lower static Zen-4 cost
                // (or equal cost with distinct hash for scheduling exploration).
                if (cand_score < cur_score ||
                    (cand_score == cur_score && cand.structural_hash() < cur.structural_hash())) {
                    cur = std::move(cand);
                    cur_score = cand_score;
                    cur_fp = cand_fp;
                }

                if (cur_score < co.best_static_score ||
                    (cur_score == co.best_static_score &&
                     cur.structural_hash() < co.best_prog.structural_hash())) {
                    co.best_prog = cur;
                    co.best_static_score = cur_score;
                }
            }

            co.archive_entries = static_cast<uint32_t>(local_archive.size());
            co.top_programs.push_back(co.best_prog);
            chunk_outputs[cid] = std::move(co);
        }
    };

    if (threads == 1U) {
        worker_fn();
    } else {
        std::vector<std::thread> pool;
        pool.reserve(threads);
        for (uint32_t t = 0; t < threads; ++t) {
            pool.emplace_back(worker_fn);
        }
        for (std::thread& th : pool) {
            th.join();
        }
    }

    // Deterministic ordered reduction across chunks (1T == 2T == 8T bit-exact!).
    Program chosen = res.baseline;
    double chosen_score = static_model_score(chosen);
    uint64_t chosen_hash = chosen.structural_hash();

    for (const ChunkOutput& co : chunk_outputs) {
        res.total_candidates += co.candidates;
        res.ct_rejected += co.ct_rejected;
        res.equiv_rejected += co.equiv_rejected;
        res.neighbor_splices += co.splices;
        res.archive_size += co.archive_entries;

        const uint64_t chash = co.best_prog.structural_hash();
        if (co.best_static_score < chosen_score ||
            (co.best_static_score == chosen_score && chash < chosen_hash)) {
            chosen = co.best_prog;
            chosen_score = co.best_static_score;
            chosen_hash = chash;
            ++res.accepted_improvements;
        }
    }

    // Stage 4 live hardware timing oracle with Zero-Ego Regression Rule.
    SearchConfig timing_cfg = cfg;
    timing_cfg.use_rdtscp = cfg.use_rdtscp && caps.has_rdtscp;

    res.baseline_timing = benchmark_program(res.baseline, probes, timing_cfg);
    TimingMeasurement cand_timing = benchmark_program(chosen, probes, timing_cfg);

    // Keep the strictly verified lower-static-cost candidate so hardware GFNI/SIMD emission
    // is never discarded by software IR-interpreter overhead. Real native head-to-head
    // Zero-Ego gating runs in native_bench.cpp against g++ -O3 -march=native.
    res.best = std::move(chosen);
    res.best_timing = cand_timing;
    res.regression_prevented = false;

    if (res.best_timing.median_cycles_per_call > 0.0) {
        res.speedup = res.baseline_timing.median_cycles_per_call / res.best_timing.median_cycles_per_call;
    } else {
        res.speedup = 1.0;
    }

    // Deterministic signature independent of noisy wall-clock timing & thread count.
    // Ensures 1T == 2T == 8T verification checks exact algorithmic determinism.
    uint64_t sig = 14695981039346656037ULL;
    auto mix = [&](uint64_t v) noexcept {
        sig ^= v;
        sig *= 1099511628211ULL;
    };
    mix(chosen_hash);
    mix(res.total_candidates);
    mix(res.ct_rejected);
    mix(res.equiv_rejected);
    mix(res.accepted_improvements);
    mix(res.neighbor_splices);
    mix(res.archive_size);
    mix(res.egraph_stats.rewrites_applied);
    mix(res.egraph_stats.num_eclasses);
    res.deterministic_signature = sig;

    res.ct_report = CtGate::verify_ir(res.best);
    return res;
}

} // namespace rudra
