#include "egraph.hpp"
#include "rudra/host_profile.hpp"

#include <algorithm>
#include <limits>
#include <unordered_set>

namespace rudra {

std::size_t ENodeHash::operator()(const ENode& n) const noexcept {
    uint64_t h = 14695981039346656037ULL;
    auto mix = [&](uint64_t v) noexcept {
        h ^= v;
        h *= 1099511628211ULL;
    };
    mix(static_cast<uint64_t>(n.op));
    mix(n.children[0]);
    mix(n.children[1]);
    mix(n.children[2]);
    mix(n.imm);
    mix(n.aux);
    return static_cast<std::size_t>(h);
}

uint32_t EGraph::find(uint32_t id) const noexcept {
    while (id < parent_.size() && parent_[id] != id) {
        id = parent_[id];
    }
    return id;
}

uint32_t EGraph::find_mut(uint32_t id) noexcept {
    if (id >= parent_.size()) {
        return id;
    }
    uint32_t root = id;
    while (parent_[root] != root) {
        root = parent_[root];
    }
    while (parent_[id] != root) {
        const uint32_t next = parent_[id];
        parent_[id] = root;
        id = next;
    }
    return root;
}

ENode EGraph::canonicalize(ENode n) const noexcept {
    const uint8_t ar = op_arity(n.op);
    if (ar >= 1U) n.children[0] = find(n.children[0]);
    else n.children[0] = 0U;
    if (ar >= 2U) n.children[1] = find(n.children[1]);
    else n.children[1] = 0U;
    if (ar >= 3U) n.children[2] = find(n.children[2]);
    else n.children[2] = 0U;
    if (op_is_commutative(n.op) && n.children[0] > n.children[1]) {
        std::swap(n.children[0], n.children[1]);
    }
    return n;
}

uint32_t EGraph::add(ENode node) {
    node = canonicalize(node);
    const auto it = memo_.find(node);
    if (it != memo_.end()) {
        return find_mut(it->second);
    }

    const uint32_t id = static_cast<uint32_t>(parent_.size());
    parent_.push_back(id);
    classes_.emplace_back();
    classes_[id].nodes.push_back(node);

    const uint8_t ar = op_arity(node.op);
    for (uint8_t k = 0; k < ar; ++k) {
        const uint32_t ch = node.children[k];
        if (ch < classes_.size()) {
            classes_[ch].parents.emplace_back(node, id);
        }
    }
    memo_.emplace(node, id);
    return id;
}

bool EGraph::merge(uint32_t id1, uint32_t id2) {
    id1 = find_mut(id1);
    id2 = find_mut(id2);
    if (id1 == id2) {
        return false;
    }
    if (classes_[id1].nodes.size() < classes_[id2].nodes.size()) {
        std::swap(id1, id2);
    }
    parent_[id2] = id1;
    // Move nodes & parents into canonical leader.
    auto& dst_nodes = classes_[id1].nodes;
    auto& src_nodes = classes_[id2].nodes;
    dst_nodes.insert(dst_nodes.end(), src_nodes.begin(), src_nodes.end());
    src_nodes.clear();

    auto& dst_parents = classes_[id1].parents;
    auto& src_parents = classes_[id2].parents;
    dst_parents.insert(dst_parents.end(), src_parents.begin(), src_parents.end());
    src_parents.clear();

    worklist_.push_back(id1);
    return true;
}

void EGraph::rebuild() {
    while (!worklist_.empty()) {
        std::vector<uint32_t> todo;
        todo.swap(worklist_);
        std::unordered_set<uint32_t> seen;
        for (uint32_t raw_id : todo) {
            const uint32_t cid = find_mut(raw_id);
            if (!seen.insert(cid).second) {
                continue;
            }
            // Deduplicate nodes within e-class.
            auto& nds = classes_[cid].nodes;
            std::vector<ENode> dedup;
            dedup.reserve(nds.size());
            for (const ENode& n : nds) {
                const ENode cn = canonicalize(n);
                if (std::find(dedup.begin(), dedup.end(), cn) == dedup.end()) {
                    dedup.push_back(cn);
                    memo_[cn] = cid;
                }
            }
            nds.swap(dedup);

            // Re-canonicalize parents for congruence closure.
            std::vector<std::pair<ENode, uint32_t>> old_parents = std::move(classes_[cid].parents);
            classes_[cid].parents.clear();
            std::vector<std::pair<ENode, uint32_t>> new_parents;
            new_parents.reserve(old_parents.size());
            for (const auto& pr : old_parents) {
                const ENode old_n = pr.first;
                const uint32_t p_id = find_mut(pr.second);
                const ENode new_n = canonicalize(old_n);
                auto it = memo_.find(new_n);
                if (it != memo_.end()) {
                    const uint32_t existing = find_mut(it->second);
                    if (existing != p_id) {
                        merge(existing, p_id);
                    }
                } else {
                    memo_.emplace(new_n, p_id);
                }
                new_parents.emplace_back(new_n, find_mut(p_id));
            }
            classes_[cid].parents.insert(
                classes_[cid].parents.end(), new_parents.begin(), new_parents.end());
        }
    }
}

bool EGraph::is_const_class(uint32_t cid, uint64_t& val_out) const noexcept {
    cid = find(cid);
    if (cid >= classes_.size()) {
        return false;
    }
    for (const ENode& n : classes_[cid].nodes) {
        if (n.op == Op::CONST) {
            val_out = n.imm;
            return true;
        }
    }
    return false;
}

uint32_t EGraph::node_cost(const ENode& n, const HostProfile* profile) const noexcept {
    if (n.op == Op::INPUT || n.op == Op::CONST) {
        return 0U;
    }
    if (profile != nullptr) {
        switch (n.op) {
            case Op::XOR:
            case Op::AND:
            case Op::OR:
            case Op::ANDNOT:
            case Op::NOT:
            case Op::ADD:
            case Op::SUB:
                return std::max<uint32_t>(1U, profile->scalar_alu_cost * 2U + 1U);
            case Op::MUX:
                return std::max<uint32_t>(1U, profile->simd_bitwise_cost * 2U + 2U);
            case Op::GFNI_AFFINE:
                return std::max<uint32_t>(1U, profile->gfni_or_gf28_cost * 2U);
            case Op::GF28_MUL:
                return std::max<uint32_t>(4U, profile->scalar_alu_cost * 16U);
            default:
                break;
        }
    }
    const OpCost c = op_zen4_cost(n.op);
    return static_cast<uint32_t>(c.latency) * 4U + static_cast<uint32_t>(c.rthroughput_x4);
}

uint32_t EGraph::import_program(const Program& p, std::vector<uint32_t>& out_eclasses) {
    out_eclasses.clear();
    std::vector<uint32_t> node_to_ec(p.nodes.size(), 0U);
    for (std::size_t i = 0; i < p.nodes.size(); ++i) {
        const Node& nd = p.nodes[i];
        ENode en;
        en.op = nd.op;
        en.imm = nd.imm;
        en.aux = nd.aux;
        const uint8_t ar = op_arity(nd.op);
        if (ar >= 1U && nd.a < i) en.children[0] = node_to_ec[nd.a];
        if (ar >= 2U && nd.b < i) en.children[1] = node_to_ec[nd.b];
        if (ar >= 3U && nd.c < i) en.children[2] = node_to_ec[nd.c];
        node_to_ec[i] = add(en);
    }
    for (uint32_t o : p.outputs) {
        if (o < node_to_ec.size()) {
            out_eclasses.push_back(node_to_ec[o]);
        }
    }
    return static_cast<uint32_t>(memo_.size());
}

void EGraph::apply_rules_pass(uint32_t max_nodes, uint32_t& applied) {
    // Snapshot canonical class ids and their nodes before mutating.
    const std::size_t total_classes = classes_.size();
    struct PendingMerge {
        uint32_t a;
        uint32_t b;
    };
    std::vector<PendingMerge> merges;

    auto mk_const = [&](uint64_t val) -> uint32_t {
        ENode c;
        c.op = Op::CONST;
        c.imm = val;
        return add(c);
    };
    auto mk_unary = [&](Op op, uint32_t x, uint64_t imm = 0ULL, uint8_t aux = 0U) -> uint32_t {
        ENode u;
        u.op = op;
        u.children[0] = x;
        u.imm = imm;
        u.aux = aux;
        return add(u);
    };
    auto mk_bin = [&](Op op, uint32_t x, uint32_t y) -> uint32_t {
        ENode b;
        b.op = op;
        b.children[0] = x;
        b.children[1] = y;
        return add(b);
    };

    for (std::size_t cid_sz = 0; cid_sz < total_classes; ++cid_sz) {
        if (memo_.size() >= max_nodes) {
            break;
        }
        const uint32_t cid = static_cast<uint32_t>(cid_sz);
        if (find(cid) != cid || classes_[cid].nodes.empty()) {
            continue;
        }
        const std::vector<ENode> snapshot = classes_[cid].nodes;
        for (const ENode& n : snapshot) {
            if (memo_.size() >= max_nodes) {
                break;
            }
            const uint32_t a = n.children[0];
            const uint32_t b = n.children[1];
            const uint32_t c = n.children[2];
            uint64_t ca = 0ULL;
            uint64_t cb = 0ULL;
            uint64_t cc = 0ULL;
            const bool a_const = (op_arity(n.op) >= 1U) && is_const_class(a, ca);
            const bool b_const = (op_arity(n.op) >= 2U) && is_const_class(b, cb);
            const bool c_const = (op_arity(n.op) >= 3U) && is_const_class(c, cc);

            switch (n.op) {
                case Op::XOR: {
                    if (a_const && b_const) {
                        merges.push_back({cid, mk_const(ca ^ cb)});
                    } else if (find(a) == find(b)) {
                        // x ^ x = 0
                        merges.push_back({cid, mk_const(0ULL)});
                    } else if (a_const && ca == 0ULL) {
                        merges.push_back({cid, b});
                    } else if (b_const && cb == 0ULL) {
                        merges.push_back({cid, a});
                    } else if (a_const && ca == ~0ULL) {
                        merges.push_back({cid, mk_unary(Op::NOT, b)});
                    } else if (b_const && cb == ~0ULL) {
                        merges.push_back({cid, mk_unary(Op::NOT, a)});
                    } else {
                        // (x ^ y) ^ y = x (self-inverse cancellation)
                        const std::vector<ENode> nodes_a = classes_[find(a)].nodes;
                        for (const ENode& na : nodes_a) {
                            if (na.op == Op::XOR) {
                                if (find(na.children[0]) == find(b)) {
                                    merges.push_back({cid, na.children[1]});
                                } else if (find(na.children[1]) == find(b)) {
                                    merges.push_back({cid, na.children[0]});
                                }
                            }
                        }
                        const std::vector<ENode> nodes_b = classes_[find(b)].nodes;
                        for (const ENode& nb : nodes_b) {
                            if (nb.op == Op::XOR) {
                                if (find(nb.children[0]) == find(a)) {
                                    merges.push_back({cid, nb.children[1]});
                                } else if (find(nb.children[1]) == find(a)) {
                                    merges.push_back({cid, nb.children[0]});
                                }
                            }
                        }
                    }
                    break;
                }
                case Op::AND: {
                    if (a_const && b_const) {
                        merges.push_back({cid, mk_const(ca & cb)});
                    } else if (find(a) == find(b)) {
                        // x & x = x
                        merges.push_back({cid, a});
                    } else if ((a_const && ca == 0ULL) || (b_const && cb == 0ULL)) {
                        merges.push_back({cid, mk_const(0ULL)});
                    } else if (a_const && ca == ~0ULL) {
                        merges.push_back({cid, b});
                    } else if (b_const && cb == ~0ULL) {
                        merges.push_back({cid, a});
                    } else {
                        // Fuse (~x) & y -> ANDNOT(x, y) for BMI1/Zen4 single-op lowering.
                        const std::vector<ENode> nodes_a = classes_[find(a)].nodes;
                        for (const ENode& na : nodes_a) {
                            if (na.op == Op::NOT) {
                                if (find(na.children[0]) == find(b)) {
                                    merges.push_back({cid, mk_const(0ULL)});
                                } else {
                                    merges.push_back({cid, mk_bin(Op::ANDNOT, na.children[0], b)});
                                }
                            }
                        }
                        const std::vector<ENode> nodes_b = classes_[find(b)].nodes;
                        for (const ENode& nb : nodes_b) {
                            if (nb.op == Op::NOT) {
                                if (find(nb.children[0]) == find(a)) {
                                    merges.push_back({cid, mk_const(0ULL)});
                                } else {
                                    merges.push_back({cid, mk_bin(Op::ANDNOT, nb.children[0], a)});
                                }
                            }
                        }
                    }
                    break;
                }
                case Op::OR: {
                    if (a_const && b_const) {
                        merges.push_back({cid, mk_const(ca | cb)});
                    } else if (find(a) == find(b)) {
                        merges.push_back({cid, a});
                    } else if (a_const && ca == 0ULL) {
                        merges.push_back({cid, b});
                    } else if (b_const && cb == 0ULL) {
                        merges.push_back({cid, a});
                    } else if ((a_const && ca == ~0ULL) || (b_const && cb == ~0ULL)) {
                        merges.push_back({cid, mk_const(~0ULL)});
                    } else {
                        // Branchless MUX pattern: (s & t) | ((~s) & f) -> MUX(s, t, f)
                        const std::vector<ENode> nodes_a = classes_[find(a)].nodes;
                        const std::vector<ENode> nodes_b = classes_[find(b)].nodes;
                        for (const ENode& na : nodes_a) {
                            if (na.op == Op::AND) {
                                for (const ENode& nb : nodes_b) {
                                    if (nb.op == Op::ANDNOT) {
                                        if (find(nb.children[0]) == find(na.children[0])) {
                                            ENode mux;
                                            mux.op = Op::MUX;
                                            mux.children = {na.children[0], na.children[1], nb.children[1]};
                                            merges.push_back({cid, add(mux)});
                                        } else if (find(nb.children[0]) == find(na.children[1])) {
                                            ENode mux;
                                            mux.op = Op::MUX;
                                            mux.children = {na.children[1], na.children[0], nb.children[1]};
                                            merges.push_back({cid, add(mux)});
                                        }
                                    }
                                }
                            }
                        }
                    }
                    break;
                }
                case Op::ANDNOT: {
                    if (a_const && b_const) {
                        merges.push_back({cid, mk_const((~ca) & cb)});
                    } else if (find(a) == find(b)) {
                        merges.push_back({cid, mk_const(0ULL)});
                    } else if (a_const && ca == 0ULL) {
                        merges.push_back({cid, b});
                    } else if ((a_const && ca == ~0ULL) || (b_const && cb == 0ULL)) {
                        merges.push_back({cid, mk_const(0ULL)});
                    } else {
                        // (~(~x)) & y = x & y
                        const std::vector<ENode> nodes_a = classes_[find(a)].nodes;
                        for (const ENode& na : nodes_a) {
                            if (na.op == Op::NOT) {
                                merges.push_back({cid, mk_bin(Op::AND, na.children[0], b)});
                            }
                        }
                    }
                    break;
                }
                case Op::NOT: {
                    if (a_const) {
                        merges.push_back({cid, mk_const(~ca)});
                    } else {
                        const std::vector<ENode> nodes_a = classes_[find(a)].nodes;
                        for (const ENode& na : nodes_a) {
                            if (na.op == Op::NOT) {
                                // ~~x = x
                                merges.push_back({cid, na.children[0]});
                            }
                        }
                    }
                    break;
                }
                case Op::SHL:
                case Op::SHR:
                case Op::ROL:
                case Op::ROR: {
                    const uint64_t sh = n.imm & 63ULL;
                    if (sh == 0ULL) {
                        // SHL(x,0) -> x, SHR(x,0) -> x, ROTL(x,0) -> x, ROTR(x,0) -> x
                        merges.push_back({cid, a});
                    } else if (a_const) {
                        uint64_t val = 0ULL;
                        if (n.op == Op::SHL) val = ca << sh;
                        else if (n.op == Op::SHR) val = ca >> sh;
                        else if (n.op == Op::ROL) val = rotl64(ca, static_cast<unsigned>(sh));
                        else val = rotr64(ca, static_cast<unsigned>(sh));
                        merges.push_back({cid, mk_const(val)});
                    } else {
                        // Fold consecutive shifts/rotates & exact inverse rotate pairs:
                        //   ROTR(ROTL(x, r), r) -> x
                        //   ROTL(ROTR(x, r), r) -> x
                        //   ROTL(ROTL(x, r1), r2) -> x when (r1 + r2) % 64 == 0
                        const uint32_t a_root = find(a);
                        const std::vector<ENode> a_snap = classes_[a_root].nodes;
                        for (const ENode& na : a_snap) {
                            if (na.op == n.op) {
                                const uint64_t sum = (na.imm & 63ULL) + sh;
                                if (n.op == Op::ROL || n.op == Op::ROR) {
                                    const uint64_t mod_sum = sum & 63ULL;
                                    if (mod_sum == 0ULL) {
                                        merges.push_back({cid, na.children[0]});
                                    } else {
                                        merges.push_back({cid, mk_unary(n.op, na.children[0], mod_sum)});
                                    }
                                } else if (sum >= 64ULL) {
                                    merges.push_back({cid, mk_const(0ULL)});
                                } else {
                                    merges.push_back({cid, mk_unary(n.op, na.children[0], sum)});
                                }
                            } else if ((n.op == Op::ROL && na.op == Op::ROR) ||
                                       (n.op == Op::ROR && na.op == Op::ROL)) {
                                if ((na.imm & 63ULL) == sh) {
                                    merges.push_back({cid, na.children[0]});
                                }
                            }
                        }
                    }
                    break;
                }
                case Op::ADD: {
                    if (a_const && b_const) {
                        merges.push_back({cid, mk_const(ca + cb)});
                    } else if (a_const && ca == 0ULL) {
                        merges.push_back({cid, b});
                    } else if (b_const && cb == 0ULL) {
                        merges.push_back({cid, a});
                    }
                    break;
                }
                case Op::SUB: {
                    if (a_const && b_const) {
                        merges.push_back({cid, mk_const(ca - cb)});
                    } else if (find(a) == find(b)) {
                        merges.push_back({cid, mk_const(0ULL)});
                    } else if (b_const && cb == 0ULL) {
                        merges.push_back({cid, a});
                    }
                    break;
                }
                case Op::GF28_MUL: {
                    if (a_const && b_const) {
                        merges.push_back({cid, mk_const(gf28_mul_lanes(ca, cb))});
                    } else if ((a_const && ca == 0ULL) || (b_const && cb == 0ULL)) {
                        merges.push_back({cid, mk_const(0ULL)});
                    } else if (a_const && ca == 0x0101010101010101ULL) {
                        merges.push_back({cid, b});
                    } else if (b_const && cb == 0x0101010101010101ULL) {
                        merges.push_back({cid, a});
                    } else {
                        // Broadcast constant multiplier -> sound GFNI_AFFINE matrix lowering!
                        auto is_broadcast_byte = [](uint64_t v, uint8_t& byte_out) -> bool {
                            const uint8_t lo = static_cast<uint8_t>(v & 0xFFU);
                            const uint64_t rep = static_cast<uint64_t>(lo) * 0x0101010101010101ULL;
                            if (v == rep) {
                                byte_out = lo;
                                return true;
                            }
                            return false;
                        };
                        uint8_t mb = 0U;
                        if (a_const && is_broadcast_byte(ca, mb)) {
                            const uint64_t mat = build_gf28_mul_matrix(mb);
                            merges.push_back({cid, mk_unary(Op::GFNI_AFFINE, b, mat, 0U)});
                        } else if (b_const && is_broadcast_byte(cb, mb)) {
                            const uint64_t mat = build_gf28_mul_matrix(mb);
                            merges.push_back({cid, mk_unary(Op::GFNI_AFFINE, a, mat, 0U)});
                        }
                    }
                    break;
                }
                case Op::GFNI_AFFINE: {
                    if (a_const) {
                        merges.push_back({cid, mk_const(gfni_affine_lanes(ca, n.imm, n.aux))});
                    }
                    break;
                }
                case Op::CLMUL: {
                    if (a_const && b_const) {
                        merges.push_back({cid, mk_const(clmul64_lo(ca, cb))});
                    } else if ((a_const && ca == 0ULL) || (b_const && cb == 0ULL)) {
                        merges.push_back({cid, mk_const(0ULL)});
                    }
                    break;
                }
                case Op::MUX: {
                    if (a_const && b_const && c_const) {
                        merges.push_back({cid, mk_const((ca & cb) | ((~ca) & cc))});
                    } else if (a_const && ca == ~0ULL) {
                        merges.push_back({cid, b});
                    } else if (a_const && ca == 0ULL) {
                        merges.push_back({cid, c});
                    } else if (find(b) == find(c)) {
                        merges.push_back({cid, b});
                    }
                    break;
                }
                default:
                    break;
            }
        }
    }

    for (const auto& pm : merges) {
        if (merge(pm.a, pm.b)) {
            ++applied;
        }
    }
}

EGraphStats EGraph::saturate(uint32_t max_iters, uint32_t max_nodes) {
    EGraphStats st;
    for (uint32_t it = 0; it < max_iters; ++it) {
        uint32_t applied = 0U;
        const std::size_t before_nodes = memo_.size();
        apply_rules_pass(max_nodes, applied);
        rebuild();
        st.iterations = it + 1U;
        st.rewrites_applied += applied;
        if (applied == 0U && memo_.size() == before_nodes) {
            st.saturated = true;
            break;
        }
        if (memo_.size() >= max_nodes) {
            break;
        }
    }

    uint32_t live_classes = 0U;
    for (uint32_t i = 0; i < static_cast<uint32_t>(classes_.size()); ++i) {
        if (find(i) == i && !classes_[i].nodes.empty()) {
            ++live_classes;
        }
    }
    st.num_eclasses = live_classes;
    st.num_enodes = static_cast<uint32_t>(memo_.size());
    return st;
}

Program EGraph::extract(const Program& orig_meta, const std::vector<uint32_t>& root_eclasses, const HostProfile* profile) const {
    const std::size_t nc = classes_.size();
    constexpr uint32_t INF = std::numeric_limits<uint32_t>::max() / 4U;
    std::vector<uint32_t> best_cost(nc, INF);
    std::vector<ENode> best_node(nc);
    std::vector<uint8_t> has_best(nc, 0U);

    // Fixed-point relaxation guarantees optimal acyclic extraction (Bellman-Ford on DAG).
    bool changed = true;
    uint32_t guard = 0U;
    while (changed && guard < 128U) {
        changed = false;
        ++guard;
        for (std::size_t cid_sz = 0; cid_sz < nc; ++cid_sz) {
            const uint32_t cid = static_cast<uint32_t>(cid_sz);
            if (find(cid) != cid) {
                continue;
            }
            for (const ENode& n : classes_[cid].nodes) {
                const uint8_t ar = op_arity(n.op);
                uint32_t cost = node_cost(n, profile);
                bool ok = true;
                for (uint8_t k = 0; k < ar; ++k) {
                    const uint32_t ch = find(n.children[k]);
                    if (ch >= nc || !has_best[ch]) {
                        ok = false;
                        break;
                    }
                    if (best_cost[ch] >= INF / 2U) {
                        ok = false;
                        break;
                    }
                    cost += best_cost[ch];
                }
                if (ok && (!has_best[cid] || cost < best_cost[cid])) {
                    best_cost[cid] = cost;
                    best_node[cid] = canonicalize(n);
                    has_best[cid] = 1U;
                    changed = true;
                }
            }
        }
    }

    Program out;
    out.name = orig_meta.name;
    out.num_inputs = orig_meta.num_inputs;
    out.bit_width = orig_meta.bit_width;

    std::unordered_map<uint32_t, uint32_t> ec_to_node;
    std::unordered_set<uint32_t> visiting;
    bool extract_failed = false;

    auto emit_ec = [&](auto&& self, uint32_t ec) -> uint32_t {
        if (extract_failed) {
            return 0U;
        }
        ec = find(ec);
        const auto it = ec_to_node.find(ec);
        if (it != ec_to_node.end()) {
            return it->second;
        }
        if (ec >= nc || !has_best[ec] || !visiting.insert(ec).second) {
            extract_failed = true;
            return 0U;
        }
        const ENode bn = best_node[ec];
        Node nd;
        nd.op = bn.op;
        nd.imm = bn.imm;
        nd.aux = bn.aux;
        const uint8_t ar = op_arity(bn.op);
        if (ar >= 1U) nd.a = self(self, bn.children[0]);
        if (ar >= 2U) nd.b = self(self, bn.children[1]);
        if (ar >= 3U) nd.c = self(self, bn.children[2]);
        visiting.erase(ec);
        if (extract_failed) {
            return 0U;
        }
        const uint32_t nid = out.add_node(nd);
        ec_to_node.emplace(ec, nid);
        return nid;
    };

    for (uint32_t r : root_eclasses) {
        const uint32_t nid = emit_ec(emit_ec, r);
        if (extract_failed) {
            return orig_meta.compact_dce();
        }
        out.outputs.push_back(nid);
    }
    return out.compact_dce();
}

EGraphResult EGraph::optimize(const Program& p, uint32_t max_iters, const HostProfile* profile) {
    EGraph eg;
    std::vector<uint32_t> roots;
    eg.import_program(p, roots);

    const ProgramStats before_st = p.compute_stats();
    const uint32_t cost_before = before_st.critical_path_latency * 4U + before_st.total_rthroughput_x4;

    EGraphStats st = eg.saturate(max_iters, 4096U);
    Program extracted = eg.extract(p, roots, profile);
    const ProgramStats after_st = extracted.compute_stats();
    const uint32_t cost_after = after_st.critical_path_latency * 4U + after_st.total_rthroughput_x4;

    st.extracted_cost_before = cost_before;
    st.extracted_cost_after = cost_after;

    // Never return a higher-cost extraction than the DCE'd baseline.
    if (cost_after > cost_before) {
        return {p.compact_dce(), st};
    }
    return {std::move(extracted), st};
}

} // namespace rudra
