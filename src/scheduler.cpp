#include "rudra/scheduler.hpp"

#include <algorithm>
#include <cstddef>
#include <limits>
#include <vector>

namespace rudra {

namespace {

uint32_t calibrated_op_latency(Op op, const HostProfile* profile) noexcept {
    const OpCost base = op_zen4_cost(op);
    if (profile == nullptr) {
        return std::max<uint32_t>(1U, base.latency);
    }
    switch (op) {
        case Op::INPUT:
        case Op::CONST:
            return 0U;
        case Op::XOR:
        case Op::AND:
        case Op::OR:
        case Op::ANDNOT:
        case Op::NOT:
        case Op::MUX:
            return std::max<uint32_t>(1U, profile->simd_bitwise_cost);
        case Op::ADD:
        case Op::SUB:
        case Op::SHL:
        case Op::SHR:
        case Op::ROL:
        case Op::ROR:
            return std::max<uint32_t>(1U, profile->scalar_alu_cost);
        case Op::GF28_MUL:
        case Op::GF28_INV:
        case Op::GFNI_AFFINE:
            return std::max<uint32_t>(1U, profile->gfni_or_gf28_cost);
        case Op::CLMUL:
            return std::max<uint32_t>(1U, base.latency + (profile->scalar_alu_cost / 2U));
        default:
            return std::max<uint32_t>(1U, base.latency);
    }
}

bool validate_topological_dag(const Program& p) noexcept {
    const std::size_t n = p.nodes.size();
    for (std::size_t i = 0; i < n; ++i) {
        const Node& nd = p.nodes[i];
        const uint8_t ar = op_arity(nd.op);
        if (ar >= 1U && nd.a >= i) return false;
        if (ar >= 2U && nd.b >= i) return false;
        if (ar >= 3U && nd.c >= i) return false;
    }
    for (uint32_t o : p.outputs) {
        if (o >= n) return false;
    }
    return true;
}

std::vector<uint32_t> collect_unique_preds(const Node& nd) {
    std::vector<uint32_t> preds;
    const uint8_t ar = op_arity(nd.op);
    if (ar >= 1U) preds.push_back(nd.a);
    if (ar >= 2U && nd.b != nd.a) preds.push_back(nd.b);
    if (ar >= 3U && nd.c != nd.a && nd.c != nd.b) preds.push_back(nd.c);
    return preds;
}

uint32_t compute_peak_live_with_profile(const Program& p) {
    const std::size_t n = p.nodes.size();
    if (n == 0U) return 0U;
    std::vector<uint32_t> last_use(n, 0U);
    std::vector<uint8_t> is_output(n, 0U);
    for (std::size_t i = 0; i < n; ++i) {
        const Node& nd = p.nodes[i];
        const uint8_t ar = op_arity(nd.op);
        if (ar >= 1U && nd.a < n) last_use[nd.a] = static_cast<uint32_t>(i);
        if (ar >= 2U && nd.b < n) last_use[nd.b] = static_cast<uint32_t>(i);
        if (ar >= 3U && nd.c < n) last_use[nd.c] = static_cast<uint32_t>(i);
    }
    for (uint32_t o : p.outputs) {
        if (o < n) {
            is_output[o] = 1U;
            last_use[o] = static_cast<uint32_t>(n);
        }
    }
    uint32_t live = 0U;
    uint32_t peak = 0U;
    for (std::size_t i = 0; i < n; ++i) {
        const Op op = p.nodes[i].op;
        if (op != Op::CONST) {
            ++live;
            if (live > peak) peak = live;
        }
        const Node& nd = p.nodes[i];
        const uint8_t ar = op_arity(nd.op);
        auto maybe_kill = [&](uint32_t u) {
            if (u < n && p.nodes[u].op != Op::CONST && !is_output[u] &&
                last_use[u] == static_cast<uint32_t>(i) && live > 0U) {
                --live;
            }
        };
        if (ar >= 1U) maybe_kill(nd.a);
        if (ar >= 2U && nd.b != nd.a) maybe_kill(nd.b);
        if (ar >= 3U && nd.c != nd.a && nd.c != nd.b) maybe_kill(nd.c);
    }
    return peak;
}

uint32_t compute_critical_path_latency(const Program& p, const HostProfile* profile) {
    const std::size_t n = p.nodes.size();
    if (n == 0U) return 0U;
    std::vector<uint32_t> depth(n, 0U);
    for (std::size_t i = 0; i < n; ++i) {
        const Node& nd = p.nodes[i];
        const uint8_t ar = op_arity(nd.op);
        uint32_t d = 0U;
        if (ar >= 1U && nd.a < i) d = std::max(d, depth[nd.a]);
        if (ar >= 2U && nd.b < i) d = std::max(d, depth[nd.b]);
        if (ar >= 3U && nd.c < i) d = std::max(d, depth[nd.c]);
        depth[i] = d + calibrated_op_latency(nd.op, profile);
    }
    uint32_t cp = 0U;
    for (uint32_t o : p.outputs) {
        if (o < n) cp = std::max(cp, depth[o]);
    }
    return cp;
}

} // namespace

ScheduleResult schedule_program_critical_path(const Program& p, const HostProfile* profile) {
    ScheduleResult res;
    res.stats.input_nodes = static_cast<uint32_t>(p.nodes.size());
    res.stats.used_calibrated_profile = (profile != nullptr && profile->calibrated);

    if (p.nodes.empty() || !validate_topological_dag(p)) {
        res.program = p;
        res.stats.output_nodes = static_cast<uint32_t>(p.nodes.size());
        res.stats.topologically_valid = validate_topological_dag(p);
        return res;
    }

    const Program base = p.compact_dce();
    const std::size_t n = base.nodes.size();
    res.stats.input_nodes = static_cast<uint32_t>(base.nodes.size());
    res.stats.peak_live_before = compute_peak_live_with_profile(base);
    res.stats.critical_path_before = compute_critical_path_latency(base, profile);

    if (n <= 2U || !validate_topological_dag(base)) {
        res.program = base;
        res.stats.output_nodes = static_cast<uint32_t>(base.nodes.size());
        res.stats.peak_live_after = res.stats.peak_live_before;
        res.stats.critical_path_after = res.stats.critical_path_before;
        res.stats.topologically_valid = validate_topological_dag(base);
        return res;
    }

    std::vector<uint32_t> lat(n, 0U);
    std::vector<uint32_t> indeg(n, 0U);
    std::vector<uint32_t> use_count(n, 0U);
    std::vector<uint8_t> is_output(n, 0U);
    std::vector<std::vector<uint32_t>> succs(n);
    std::vector<std::vector<uint32_t>> preds(n);

    for (std::size_t i = 0; i < n; ++i) {
        lat[i] = calibrated_op_latency(base.nodes[i].op, profile);
        preds[i] = collect_unique_preds(base.nodes[i]);
        indeg[i] = static_cast<uint32_t>(preds[i].size());
        for (uint32_t u : preds[i]) {
            succs[u].push_back(static_cast<uint32_t>(i));
            ++use_count[u];
        }
    }
    for (uint32_t o : base.outputs) {
        if (o < n) is_output[o] = 1U;
    }

    // Reverse topological pass: compute critical-path height from each node to any output.
    std::vector<uint32_t> cp_height(n, 0U);
    for (std::size_t idx = n; idx > 0U; --idx) {
        const std::size_t i = idx - 1U;
        uint32_t max_succ = 0U;
        for (uint32_t s : succs[i]) {
            max_succ = std::max(max_succ, cp_height[s]);
        }
        cp_height[i] = lat[i] + max_succ;
    }

    std::vector<uint32_t> remaining_uses = use_count;
    std::vector<uint32_t> ready;
    ready.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        if (indeg[i] == 0U) {
            ready.push_back(static_cast<uint32_t>(i));
        }
    }

    // Deterministic list scheduling:
    //   1. Inputs/consts first only when immediately ready & zero register bloat,
    //      otherwise highest critical-path height (descending).
    //   2. Highest number of operands whose last use is satisfied by this node (descending).
    //   3. Original node ID (ascending) for total determinism across runs & hosts.
    auto freed_regs_delta = [&](uint32_t nid) -> int32_t {
        int32_t freed = 0;
        for (uint32_t u : preds[nid]) {
            if (base.nodes[u].op != Op::CONST && !is_output[u] && remaining_uses[u] == 1U) {
                ++freed;
            }
        }
        if (base.nodes[nid].op == Op::CONST) {
            return freed + 1; // constants don't occupy live GPR/SIMD slots
        }
        return freed;
    };

    std::vector<uint32_t> order;
    order.reserve(n);
    while (!ready.empty()) {
        std::size_t best_pos = 0U;
        uint32_t best_id = ready[0];
        uint32_t best_cp = cp_height[best_id];
        int32_t best_freed = freed_regs_delta(best_id);
        int best_tier = (base.nodes[best_id].op == Op::INPUT) ? 2 :
                        (base.nodes[best_id].op == Op::CONST ? 1 : 0);

        for (std::size_t k = 1U; k < ready.size(); ++k) {
            const uint32_t cand = ready[k];
            const uint32_t cand_cp = cp_height[cand];
            const int32_t cand_freed = freed_regs_delta(cand);
            const int cand_tier = (base.nodes[cand].op == Op::INPUT) ? 2 :
                                  (base.nodes[cand].op == Op::CONST ? 1 : 0);

            bool better = false;
            if (cand_tier != best_tier) {
                better = (cand_tier > best_tier);
            } else if (cand_cp != best_cp) {
                better = (cand_cp > best_cp);
            } else if (cand_freed != best_freed) {
                better = (cand_freed > best_freed);
            } else {
                better = (cand < best_id);
            }
            if (better) {
                best_pos = k;
                best_id = cand;
                best_cp = cand_cp;
                best_freed = cand_freed;
                best_tier = cand_tier;
            }
        }

        ready.erase(ready.begin() + static_cast<std::ptrdiff_t>(best_pos));
        order.push_back(best_id);

        for (uint32_t u : preds[best_id]) {
            if (remaining_uses[u] > 0U) {
                --remaining_uses[u];
            }
        }
        for (uint32_t s : succs[best_id]) {
            if (indeg[s] > 0U) {
                --indeg[s];
                if (indeg[s] == 0U) {
                    ready.push_back(s);
                }
            }
        }
    }

    if (order.size() != n) {
        res.program = base;
        res.stats.output_nodes = static_cast<uint32_t>(base.nodes.size());
        res.stats.peak_live_after = res.stats.peak_live_before;
        res.stats.critical_path_after = res.stats.critical_path_before;
        res.stats.topologically_valid = false;
        return res;
    }

    std::vector<uint32_t> remap(n, std::numeric_limits<uint32_t>::max());
    Program out;
    out.name = base.name;
    out.num_inputs = base.num_inputs;
    out.bit_width = base.bit_width;
    out.nodes.reserve(n);

    uint32_t reordered = 0U;
    for (std::size_t pos = 0U; pos < n; ++pos) {
        const uint32_t old_id = order[pos];
        if (old_id != static_cast<uint32_t>(pos)) {
            ++reordered;
        }
        Node nd = base.nodes[old_id];
        const uint8_t ar = op_arity(nd.op);
        if (ar >= 1U) nd.a = remap[nd.a];
        if (ar >= 2U) nd.b = remap[nd.b];
        if (ar >= 3U) nd.c = remap[nd.c];
        remap[old_id] = static_cast<uint32_t>(out.nodes.size());
        out.nodes.push_back(nd);
    }
    out.outputs.reserve(base.outputs.size());
    for (uint32_t o : base.outputs) {
        out.outputs.push_back(remap[o]);
    }

    res.stats.topologically_valid = validate_topological_dag(out);
    if (!res.stats.topologically_valid) {
        res.program = base;
        res.stats.output_nodes = static_cast<uint32_t>(base.nodes.size());
        res.stats.peak_live_after = res.stats.peak_live_before;
        res.stats.critical_path_after = res.stats.critical_path_before;
        return res;
    }

    const uint32_t peak_after = compute_peak_live_with_profile(out);
    const uint32_t cp_after = compute_critical_path_latency(out, profile);

    // Keep the scheduled order whenever it does not worsen peak live register pressure.
    if (peak_after <= res.stats.peak_live_before) {
        res.program = std::move(out);
        res.stats.output_nodes = static_cast<uint32_t>(res.program.nodes.size());
        res.stats.peak_live_after = peak_after;
        res.stats.critical_path_after = cp_after;
        res.stats.nodes_reordered = reordered;
    } else {
        res.program = base;
        res.stats.output_nodes = static_cast<uint32_t>(res.program.nodes.size());
        res.stats.peak_live_after = res.stats.peak_live_before;
        res.stats.critical_path_after = res.stats.critical_path_before;
        res.stats.nodes_reordered = 0U;
    }
    return res;
}

} // namespace rudra
