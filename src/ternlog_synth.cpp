#include "ternlog_synth.hpp"

#include <algorithm>
#include <iomanip>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace rudra {

namespace {

bool is_ternlog_bitwise_op(Op op) noexcept {
    switch (op) {
        case Op::XOR:
        case Op::AND:
        case Op::OR:
        case Op::ANDNOT:
        case Op::NOT:
        case Op::MUX:
        case Op::CONST:
            return true;
        default:
            return false;
    }
}

uint64_t eval_cone_node(
    const Program& p,
    uint32_t root_id,
    const std::unordered_map<uint32_t, uint64_t>& frontier_vals,
    std::unordered_map<uint32_t, uint64_t>& memo) {
    auto lookup = [&](uint32_t id, uint64_t& val_out) -> bool {
        const auto fit = frontier_vals.find(id);
        if (fit != frontier_vals.end()) {
            val_out = fit->second;
            return true;
        }
        const auto mit = memo.find(id);
        if (mit != memo.end()) {
            val_out = mit->second;
            return true;
        }
        return false;
    };

    uint64_t quick = 0ULL;
    if (lookup(root_id, quick)) {
        return quick;
    }
    if (root_id >= p.nodes.size()) {
        return 0ULL;
    }

    struct EvalFrame {
        uint32_t id = 0U;
        uint8_t expanded = 0U;
    };
    std::vector<EvalFrame> stack;
    stack.push_back({root_id, 0U});

    while (!stack.empty()) {
        EvalFrame frame = stack.back();
        stack.pop_back();

        uint64_t cached = 0ULL;
        if (lookup(frame.id, cached)) {
            continue;
        }
        if (frame.id >= p.nodes.size()) {
            memo.emplace(frame.id, 0ULL);
            continue;
        }
        const Node& nd = p.nodes[frame.id];
        if (!frame.expanded) {
            stack.push_back({frame.id, 1U});
            const uint8_t ar = op_arity(nd.op);
            if (ar >= 3U && nd.c < p.nodes.size() && !lookup(nd.c, cached)) {
                stack.push_back({nd.c, 0U});
            }
            if (ar >= 2U && nd.b < p.nodes.size() && !lookup(nd.b, cached)) {
                stack.push_back({nd.b, 0U});
            }
            if (ar >= 1U && nd.a < p.nodes.size() && !lookup(nd.a, cached)) {
                stack.push_back({nd.a, 0U});
            }
            continue;
        }

        auto val_of = [&](uint32_t cid) -> uint64_t {
            uint64_t cv = 0ULL;
            return lookup(cid, cv) ? cv : 0ULL;
        };

        uint64_t v = 0ULL;
        switch (nd.op) {
            case Op::CONST:
                v = nd.imm;
                break;
            case Op::NOT:
                v = ~val_of(nd.a);
                break;
            case Op::XOR:
                v = val_of(nd.a) ^ val_of(nd.b);
                break;
            case Op::AND:
                v = val_of(nd.a) & val_of(nd.b);
                break;
            case Op::OR:
                v = val_of(nd.a) | val_of(nd.b);
                break;
            case Op::ANDNOT:
                v = (~val_of(nd.a)) & val_of(nd.b);
                break;
            case Op::MUX: {
                const uint64_t s = val_of(nd.a);
                const uint64_t t = val_of(nd.b);
                const uint64_t f = val_of(nd.c);
                v = (s & t) | ((~s) & f);
                break;
            }
            default:
                v = 0ULL;
                break;
        }
        memo.emplace(frame.id, v);
    }

    uint64_t out_v = 0ULL;
    return lookup(root_id, out_v) ? out_v : 0ULL;
}

// Collect a pure-bitwise cone rooted at `root_id` with at most 3 distinct frontier nodes.
// Expands non-frontier nodes greedily (preferring bitwise nodes so we collapse as many ops as possible)
// while never allowing the frontier size to exceed 3.
void collect_maximal_3var_cone(
    const Program& p,
    uint32_t root_id,
    std::vector<uint32_t>& out_frontier,
    std::unordered_set<uint32_t>& out_interior) {
    out_frontier.clear();
    out_interior.clear();
    if (root_id >= p.nodes.size()) return;
    if (!is_ternlog_bitwise_op(p.nodes[root_id].op) || p.nodes[root_id].op == Op::CONST) {
        return;
    }

    std::vector<uint32_t> frontier;
    auto push_unique = [](std::vector<uint32_t>& vec, uint32_t x) {
        if (std::find(vec.begin(), vec.end(), x) == vec.end()) {
            vec.push_back(x);
        }
    };

    auto can_expand = [&](uint32_t nid, const std::vector<uint32_t>& cur_frontier, std::vector<uint32_t>& next_frontier) -> bool {
        const Node& nd = p.nodes[nid];
        if (!is_ternlog_bitwise_op(nd.op) || nd.op == Op::CONST) {
            return false;
        }
        next_frontier.clear();
        for (uint32_t f : cur_frontier) {
            if (f != nid) {
                next_frontier.push_back(f);
            }
        }
        const uint8_t ar = op_arity(nd.op);
        if (ar >= 1U && p.nodes[nd.a].op != Op::CONST && out_interior.find(nd.a) == out_interior.end()) {
            push_unique(next_frontier, nd.a);
        }
        if (ar >= 2U && p.nodes[nd.b].op != Op::CONST && out_interior.find(nd.b) == out_interior.end()) {
            push_unique(next_frontier, nd.b);
        }
        if (ar >= 3U && p.nodes[nd.c].op != Op::CONST && out_interior.find(nd.c) == out_interior.end()) {
            push_unique(next_frontier, nd.c);
        }
        return next_frontier.size() <= 3U;
    };

    frontier.push_back(root_id);
    std::vector<uint32_t> next_frontier;
    bool expanded = true;
    while (expanded) {
        expanded = false;
        // Prefer expanding nodes with highest index first (closer to root, topological order).
        std::size_t best_idx = frontier.size();
        std::size_t best_new_size = 999U;
        for (std::size_t i = 0; i < frontier.size(); ++i) {
            if (can_expand(frontier[i], frontier, next_frontier)) {
                if (best_idx == frontier.size() || next_frontier.size() < best_new_size ||
                    (next_frontier.size() == best_new_size && frontier[i] > frontier[best_idx])) {
                    best_idx = i;
                    best_new_size = next_frontier.size();
                }
            }
        }
        if (best_idx < frontier.size()) {
            const uint32_t chosen = frontier[best_idx];
            (void)can_expand(chosen, frontier, next_frontier);
            out_interior.insert(chosen);
            frontier.swap(next_frontier);
            expanded = true;
        }
    }

    // Preserve deterministic input ordering (ascending node ID = program argument order a, b, c).
    std::sort(frontier.begin(), frontier.end());
    out_frontier = std::move(frontier);
}

int32_t encode_cone_cnf(
    const Program& p,
    uint32_t root_id,
    CnfFormula& cnf,
    int32_t lit_zero,
    const std::unordered_map<uint32_t, int32_t>& frontier_lits,
    std::unordered_map<uint32_t, int32_t>& memo) {
    auto lookup = [&](uint32_t id, int32_t& lit_out) -> bool {
        const auto fit = frontier_lits.find(id);
        if (fit != frontier_lits.end()) {
            lit_out = fit->second;
            return true;
        }
        const auto mit = memo.find(id);
        if (mit != memo.end()) {
            lit_out = mit->second;
            return true;
        }
        return false;
    };

    int32_t quick = lit_zero;
    if (lookup(root_id, quick)) {
        return quick;
    }
    if (root_id >= p.nodes.size()) {
        return lit_zero;
    }

    struct EncFrame {
        uint32_t id = 0U;
        uint8_t expanded = 0U;
    };
    std::vector<EncFrame> stack;
    stack.push_back({root_id, 0U});

    while (!stack.empty()) {
        EncFrame frame = stack.back();
        stack.pop_back();

        int32_t cached = lit_zero;
        if (lookup(frame.id, cached)) {
            continue;
        }
        if (frame.id >= p.nodes.size()) {
            memo.emplace(frame.id, lit_zero);
            continue;
        }
        const Node& nd = p.nodes[frame.id];
        if (!frame.expanded) {
            stack.push_back({frame.id, 1U});
            const uint8_t ar = op_arity(nd.op);
            if (ar >= 3U && nd.c < p.nodes.size() && !lookup(nd.c, cached)) {
                stack.push_back({nd.c, 0U});
            }
            if (ar >= 2U && nd.b < p.nodes.size() && !lookup(nd.b, cached)) {
                stack.push_back({nd.b, 0U});
            }
            if (ar >= 1U && nd.a < p.nodes.size() && !lookup(nd.a, cached)) {
                stack.push_back({nd.a, 0U});
            }
            continue;
        }

        auto lit_of = [&](uint32_t cid) -> int32_t {
            int32_t cl = lit_zero;
            return lookup(cid, cl) ? cl : lit_zero;
        };

        int32_t out = lit_zero;
        switch (nd.op) {
            case Op::CONST:
                out = (nd.imm & 1ULL) ? -lit_zero : lit_zero;
                break;
            case Op::NOT:
                out = -lit_of(nd.a);
                break;
            case Op::XOR: {
                const int32_t a = lit_of(nd.a);
                const int32_t b = lit_of(nd.b);
                out = cnf.new_var();
                cnf.add_xor(out, a, b);
                break;
            }
            case Op::AND: {
                const int32_t a = lit_of(nd.a);
                const int32_t b = lit_of(nd.b);
                out = cnf.new_var();
                cnf.add_and(out, a, b);
                break;
            }
            case Op::OR: {
                const int32_t a = lit_of(nd.a);
                const int32_t b = lit_of(nd.b);
                out = cnf.new_var();
                cnf.add_or(out, a, b);
                break;
            }
            case Op::ANDNOT: {
                const int32_t a = lit_of(nd.a);
                const int32_t b = lit_of(nd.b);
                out = cnf.new_var();
                cnf.add_and(out, -a, b);
                break;
            }
            case Op::MUX: {
                const int32_t s = lit_of(nd.a);
                const int32_t t = lit_of(nd.b);
                const int32_t f = lit_of(nd.c);
                const int32_t st = cnf.new_var();
                cnf.add_and(st, s, t);
                const int32_t nf = cnf.new_var();
                cnf.add_and(nf, -s, f);
                out = cnf.new_var();
                cnf.add_or(out, st, nf);
                break;
            }
            default:
                out = lit_zero;
                break;
        }
        memo.emplace(frame.id, out);
    }

    int32_t out_lit = lit_zero;
    return lookup(root_id, out_lit) ? out_lit : lit_zero;
}

int32_t encode_ternlog_imm8_cnf(CnfFormula& cnf, int32_t lit_zero, int32_t a, int32_t b, int32_t c, uint8_t imm8) {
    // Canonical 3-variable DNF over all minterms where bit (4*a + 2*b + c) of imm8 is 1.
    int32_t acc = lit_zero;
    for (int idx = 0; idx < 8; ++idx) {
        if (((imm8 >> idx) & 1U) == 0U) continue;
        const int32_t la = (idx & 4) ? a : -a;
        const int32_t lb = (idx & 2) ? b : -b;
        const int32_t lc = (idx & 1) ? c : -c;
        const int32_t ab = cnf.new_var();
        cnf.add_and(ab, la, lb);
        const int32_t minterm = cnf.new_var();
        cnf.add_and(minterm, ab, lc);
        if (acc == lit_zero) {
            acc = minterm;
        } else {
            const int32_t next = cnf.new_var();
            cnf.add_or(next, acc, minterm);
            acc = next;
        }
    }
    return acc;
}

std::string build_expr_desc(uint8_t num_args, uint8_t imm8) {
    std::ostringstream oss;
    oss << "vpternlogq(vA, " << (num_args >= 2 ? "vB" : "vA") << ", "
        << (num_args >= 3 ? "vC" : "vA") << ", " << format_imm8_hex(imm8) << ")";
    return oss.str();
}

} // namespace

uint64_t ternlog_eval_u64(uint64_t a, uint64_t b, uint64_t c, uint8_t imm8) noexcept {
    // Exact bitwise evaluation of VPTERNLOGQ(a, b, c, imm8) across all 64 bits in parallel.
    uint64_t out = 0ULL;
    for (unsigned idx = 0U; idx < 8U; ++idx) {
        if (((imm8 >> idx) & 1U) == 0U) continue;
        const uint64_t ma = (idx & 4U) ? a : ~a;
        const uint64_t mb = (idx & 2U) ? b : ~b;
        const uint64_t mc = (idx & 1U) ? c : ~c;
        out |= (ma & mb & mc);
    }
    return out;
}

std::string format_imm8_hex(uint8_t imm8) {
    std::ostringstream oss;
    oss << "0x" << std::uppercase << std::hex << std::setw(2) << std::setfill('0')
        << static_cast<unsigned>(imm8);
    return oss.str();
}

ProofResult verify_ternlog_sat_miter(
    const Program& p,
    uint32_t root_id,
    const std::array<uint32_t, 3>& arg_nodes,
    uint8_t imm8,
    const std::string& export_drat_path,
    const std::string& export_lrat_path,
    const std::string& export_cnf_path) {
    ProofResult res;
    res.method = "cdcl-drat-lrat-ternlog-miter";

    CnfFormula cnf;
    const int32_t lit_zero = cnf.new_var();
    cnf.add_unit(-lit_zero);

    const int32_t la = cnf.new_var();
    const int32_t lb = (arg_nodes[1] == arg_nodes[0]) ? la : cnf.new_var();
    const int32_t lc = (arg_nodes[2] == arg_nodes[0])
        ? la
        : ((arg_nodes[2] == arg_nodes[1]) ? lb : cnf.new_var());

    std::unordered_map<uint32_t, int32_t> flits;
    flits[arg_nodes[0]] = la;
    flits[arg_nodes[1]] = lb;
    flits[arg_nodes[2]] = lc;

    std::unordered_map<uint32_t, int32_t> memo;
    const int32_t y_dag = encode_cone_cnf(p, root_id, cnf, lit_zero, flits, memo);
    const int32_t y_tl = encode_ternlog_imm8_cnf(cnf, lit_zero, la, lb, lc, imm8);

    const int32_t diff = cnf.new_var();
    cnf.add_xor(diff, y_dag, y_tl);
    cnf.add_unit(diff);

    std::string eff_cnf = export_cnf_path;
    if (eff_cnf.empty() && export_drat_path.size() > 5U &&
        export_drat_path.compare(export_drat_path.size() - 5U, 5U, ".drat") == 0) {
        eff_cnf = export_drat_path.substr(0U, export_drat_path.size() - 5U) + ".cnf";
    }

    const SatSolveResult sr = solve_cnf_certified(cnf, 5.0, export_drat_path, export_lrat_path, eff_cnf);
    res.sat_vars = static_cast<uint64_t>(cnf.num_vars);
    res.states_or_clauses = static_cast<uint64_t>(cnf.clauses.size());
    res.sat_decisions = sr.decisions;
    res.sat_conflicts = sr.conflicts;
    res.drat_proof_generated = sr.drat_proof_generated;
    res.drat_proof_verified = sr.drat_proof_verified;
    res.lrat_proof_verified = sr.lrat_proof_verified;
    res.drat_steps = sr.drat_steps;
    res.lrat_steps = sr.lrat_steps;
    res.cnf_path = (sr.drat_proof_verified ? eff_cnf : "");
    res.drat_path = (sr.drat_proof_verified ? export_drat_path : "");
    res.lrat_path = (sr.lrat_proof_verified ? export_lrat_path : "");
    res.cnf_sha256 = sr.cnf_sha256;
    res.drat_sha256 = sr.drat_sha256;
    res.lrat_sha256 = sr.lrat_sha256;
    res.merkle_seal = sr.merkle_seal;
    res.cert_status = sr.cert_status;

    if (sr.status == SatStatus::UNSAT) {
        if (sr.drat_proof_verified && sr.lrat_proof_verified) {
            res.verdict = EquivVerdict::PROVEN_EQUIV_SAT_UNSAT;
            res.cert_status = "UNSAT_PROVEN";
            res.note = "Certified DRAT+LRAT CDCL miter UNSAT for VPTERNLOGQ imm8=" + format_imm8_hex(imm8);
        } else {
            res.verdict = EquivVerdict::UNVERIFIED_BOUNDED;
            res.cert_status = "UNSAT_UNVERIFIED";
            res.note = "CDCL returned UNSAT without full DRAT+LRAT verification for imm8=" + format_imm8_hex(imm8);
        }
    } else if (sr.status == SatStatus::SAT) {
        res.verdict = EquivVerdict::COUNTEREXAMPLE_FOUND;
        res.cert_status = "SAT_PROVEN";
        res.note = "Counterexample found for VPTERNLOGQ imm8=" + format_imm8_hex(imm8);
    } else {
        res.verdict = EquivVerdict::UNVERIFIED_BOUNDED;
        res.cert_status = "UNVERIFIED";
        res.note = "SAT budget exceeded on VPTERNLOGQ miter.";
    }
    return res;
}

bool synthesize_ternlog_from_subdag(
    const Program& p,
    uint32_t root_id,
    uint32_t output_index,
    TernlogMatch& out,
    uint32_t min_ops_to_collapse,
    const std::string& export_drat_path,
    const std::string& export_lrat_path,
    const std::string& export_cnf_path) {
    out = TernlogMatch{};
    if (root_id >= p.nodes.size()) return false;

    std::vector<uint32_t> frontier;
    std::unordered_set<uint32_t> interior;
    collect_maximal_3var_cone(p, root_id, frontier, interior);

    if (frontier.empty() || frontier.size() > 3U) return false;
    if (interior.size() < min_ops_to_collapse) return false;

    // Require that constants in the cone are bitwise-uniform (0 or ~0) so per-bit truth table holds across all 64 bits.
    for (uint32_t nid : interior) {
        const Node& nd = p.nodes[nid];
        const uint8_t ar = op_arity(nd.op);
        auto check_const_uniform = [&](uint32_t child) {
            if (p.nodes[child].op == Op::CONST) {
                const uint64_t v = p.nodes[child].imm;
                return (v == 0ULL || v == ~0ULL);
            }
            return true;
        };
        if (ar >= 1U && !check_const_uniform(nd.a)) return false;
        if (ar >= 2U && !check_const_uniform(nd.b)) return false;
        if (ar >= 3U && !check_const_uniform(nd.c)) return false;
    }

    std::array<uint32_t, 3> args = {frontier[0], frontier[0], frontier[0]};
    if (frontier.size() >= 2U) args[1] = frontier[1];
    if (frontier.size() >= 3U) args[2] = frontier[2];

    // Derive exact 8-bit imm8 from the cone's behavior on all 8 Boolean triples.
    uint8_t imm8 = 0U;
    for (unsigned idx = 0U; idx < 8U; ++idx) {
        const uint64_t va = (idx & 4U) ? ~0ULL : 0ULL;
        const uint64_t vb = (idx & 2U) ? ~0ULL : 0ULL;
        const uint64_t vc = (idx & 1U) ? ~0ULL : 0ULL;
        std::unordered_map<uint32_t, uint64_t> fvals;
        fvals[args[0]] = va;
        if (args[1] != args[0]) fvals[args[1]] = vb;
        if (args[2] != args[0] && args[2] != args[1]) fvals[args[2]] = vc;
        // Skip impossible assignments where aliased variables disagree (handled by uniform binding above).
        std::unordered_map<uint32_t, uint64_t> memo;
        const uint64_t res = eval_cone_node(p, root_id, fvals, memo);
        // If result is not uniform 0 or ~0, reject safely.
        if (res != 0ULL && res != ~0ULL) return false;
        if (res == ~0ULL) {
            imm8 = static_cast<uint8_t>(imm8 | (1U << idx));
        }
    }

    // Step 1: Exhaustively verify all 8 Boolean input triples against ternlog_eval_u64.
    bool tt_ok = true;
    for (unsigned idx = 0U; idx < 8U; ++idx) {
        const uint64_t va = (idx & 4U) ? ~0ULL : 0ULL;
        const uint64_t vb = (idx & 2U) ? ~0ULL : 0ULL;
        const uint64_t vc = (idx & 1U) ? ~0ULL : 0ULL;
        std::unordered_map<uint32_t, uint64_t> fvals;
        fvals[args[0]] = va;
        const uint64_t eff_b = (args[1] == args[0]) ? va : vb;
        const uint64_t eff_c = (args[2] == args[0]) ? va : ((args[2] == args[1]) ? eff_b : vc);
        fvals[args[1]] = eff_b;
        fvals[args[2]] = eff_c;
        std::unordered_map<uint32_t, uint64_t> memo;
        const uint64_t got_dag = eval_cone_node(p, root_id, fvals, memo);
        const uint64_t got_tl = ternlog_eval_u64(va, eff_b, eff_c, imm8);
        if (got_dag != got_tl) {
            tt_ok = false;
            break;
        }
    }
    if (!tt_ok) return false;

    // Step 2: Independently prove equivalence using the certified DRAT/LRAT CDCL SAT miter.
    const ProofResult pr = verify_ternlog_sat_miter(
        p, root_id, args, imm8, export_drat_path, export_lrat_path, export_cnf_path);
    if (pr.verdict != EquivVerdict::PROVEN_EQUIV_SAT_UNSAT) {
        return false;
    }

    out.root_node_id = root_id;
    out.output_index = output_index;
    out.arg_nodes = args;
    out.num_args = static_cast<uint8_t>(frontier.size());
    out.imm8 = imm8;
    out.ops_collapsed = static_cast<uint32_t>(interior.size());
    out.truth_table_verified = true;
    out.sat_verified = true;
    out.drat_proof_verified = pr.drat_proof_verified;
    out.lrat_proof_verified = pr.lrat_proof_verified;
    out.drat_steps = pr.drat_steps;
    out.lrat_steps = pr.lrat_steps;
    out.cert_status = pr.cert_status;
    out.cnf_path = pr.cnf_path;
    out.drat_path = pr.drat_path;
    out.lrat_path = pr.lrat_path;
    out.cnf_sha256 = pr.cnf_sha256;
    out.drat_sha256 = pr.drat_sha256;
    out.lrat_sha256 = pr.lrat_sha256;
    out.merkle_seal = pr.merkle_seal;
    out.proof_verdict = pr.verdict;
    out.sat_clauses = pr.states_or_clauses;
    out.sat_decisions = pr.sat_decisions;
    out.expression_desc = build_expr_desc(out.num_args, imm8);
    return true;
}

std::vector<TernlogMatch> discover_all_ternlogs(
    const Program& p,
    uint32_t min_ops_to_collapse) {
    std::vector<TernlogMatch> matches;
    for (std::size_t oi = 0; oi < p.outputs.size(); ++oi) {
        TernlogMatch m;
        if (synthesize_ternlog_from_subdag(p, p.outputs[oi], static_cast<uint32_t>(oi), m, min_ops_to_collapse)) {
            matches.push_back(std::move(m));
        }
    }
    return matches;
}

bool synthesize_xor3_ternlog_auto(
    TernlogMatch& out,
    const std::string& export_drat_path,
    const std::string& export_lrat_path,
    const std::string& export_cnf_path) {
    Program p;
    p.name = "xor3_probe";
    p.num_inputs = 3U;
    p.bit_width = 64U;
    const uint32_t a = p.add_input(0U);
    const uint32_t b = p.add_input(1U);
    const uint32_t c = p.add_input(2U);
    Node x1; x1.op = Op::XOR; x1.a = a; x1.b = b;
    const uint32_t t = p.add_node(x1);
    Node x2; x2.op = Op::XOR; x2.a = t; x2.b = c;
    const uint32_t r = p.add_node(x2);
    p.outputs = {r};
    return synthesize_ternlog_from_subdag(p, r, 0U, out, 2U, export_drat_path, export_lrat_path, export_cnf_path);
}

bool synthesize_keccak_chi_ternlog_auto(
    TernlogMatch& out,
    const std::string& export_drat_path,
    const std::string& export_lrat_path,
    const std::string& export_cnf_path) {
    Program p;
    p.name = "keccak_chi_probe";
    p.num_inputs = 3U;
    p.bit_width = 64U;
    const uint32_t a = p.add_input(0U);
    const uint32_t b = p.add_input(1U);
    const uint32_t c = p.add_input(2U);
    Node an; an.op = Op::ANDNOT; an.a = b; an.b = c;
    const uint32_t t = p.add_node(an);
    Node xo; xo.op = Op::XOR; xo.a = a; xo.b = t;
    const uint32_t r = p.add_node(xo);
    p.outputs = {r};
    return synthesize_ternlog_from_subdag(p, r, 0U, out, 2U, export_drat_path, export_lrat_path, export_cnf_path);
}

} // namespace rudra
