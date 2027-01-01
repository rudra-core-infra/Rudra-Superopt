#include "equiv_prover.hpp"
#include "cpu_features.hpp"
#include "rudra_sha256.hpp"
#include "rudra_verify_api.hpp"

#include <algorithm>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <unordered_map>
#include <vector>

namespace rudra {

const char* equiv_verdict_name(EquivVerdict v) noexcept {
    switch (v) {
        case EquivVerdict::PROVEN_EQUIV_EXHAUSTIVE: return "PROVEN_EQUIV_EXHAUSTIVE";
        case EquivVerdict::PROVEN_EQUIV_SAT_UNSAT: return "PROVEN_EQUIV_SAT_UNSAT";
        case EquivVerdict::COUNTEREXAMPLE_FOUND: return "COUNTEREXAMPLE_FOUND";
        case EquivVerdict::UNVERIFIED_BOUNDED: return "UNVERIFIED_BOUNDED";
    }
    return "UNVERIFIED_BOUNDED";
}

void CnfFormula::add_not(int32_t y, int32_t a) {
    // y <-> ~a
    add_clause({-y, -a});
    add_clause({y, a});
}

void CnfFormula::add_and(int32_t y, int32_t a, int32_t b) {
    // y <-> (a & b)
    add_clause({-y, a});
    add_clause({-y, b});
    add_clause({y, -a, -b});
}

void CnfFormula::add_or(int32_t y, int32_t a, int32_t b) {
    // y <-> (a | b)
    add_clause({-y, a, b});
    add_clause({y, -a});
    add_clause({y, -b});
}

void CnfFormula::add_xor(int32_t y, int32_t a, int32_t b) {
    // y <-> (a ^ b)
    add_clause({-y, -a, -b});
    add_clause({-y, a, b});
    add_clause({y, -a, b});
    add_clause({y, a, -b});
}

std::string sha256_string_hex(const std::string& data) {
    return rudra::sovereign::Sha256::hash_string(data);
}

std::string sha256_file_hex(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) return "";
    rudra::sovereign::Sha256 hasher;
    char buf[8192];
    while (ifs.good()) {
        ifs.read(buf, sizeof(buf));
        const std::streamsize n = ifs.gcount();
        if (n > 0) {
            hasher.update(reinterpret_cast<const uint8_t*>(buf), static_cast<std::size_t>(n));
        }
    }
    return hasher.hexdigest();
}

bool write_dimacs_cnf_file(const CnfFormula& cnf, const std::string& path) {
    if (path.empty()) return false;
    const std::filesystem::path cp(path);
    if (cp.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(cp.parent_path(), ec);
    }
    std::ofstream ofs(path, std::ios::out | std::ios::trunc);
    if (!ofs.is_open()) return false;
    ofs << "p cnf " << cnf.num_vars << " " << cnf.clauses.size() << "\n";
    for (const auto& cl : cnf.clauses) {
        for (std::size_t i = 0; i < cl.size(); ++i) {
            if (i > 0U) ofs << ' ';
            ofs << cl[i];
        }
        if (!cl.empty()) ofs << ' ';
        ofs << "0\n";
    }
    ofs.flush();
    return ofs.good();
}

static std::string derive_cnf_path_from_drat(const std::string& drat_path) {
    if (drat_path.empty()) return "";
    if (drat_path.size() > 5U && drat_path.compare(drat_path.size() - 5U, 5U, ".drat") == 0) {
        return drat_path.substr(0U, drat_path.size() - 5U) + ".cnf";
    }
    return drat_path + ".cnf";
}

SatSolveResult solve_cnf_certified(
    const CnfFormula& cnf,
    double time_limit_sec,
    const std::string& export_drat_path,
    const std::string& export_lrat_path,
    const std::string& export_cnf_path) {
    SatSolveResult res;
    const int32_t nvars = cnf.num_vars;
    if (nvars <= 0) {
        for (const auto& cl : cnf.clauses) {
            if (cl.empty()) {
                res.status = SatStatus::UNSAT;
                res.drat_proof_generated = false;
                res.drat_proof_verified = false;
                res.lrat_proof_verified = false;
                res.cert_status = "TRIVIAL_EMPTY_CLAUSE";
                return res;
            }
        }
        res.status = SatStatus::SAT;
        res.cert_status = "SAT_PROVEN";
        return res;
    }

    const std::string eff_cnf_path = !export_cnf_path.empty()
        ? export_cnf_path
        : derive_cnf_path_from_drat(export_drat_path);
    if (!eff_cnf_path.empty()) {
        (void)write_dimacs_cnf_file(cnf, eff_cnf_path);
    }

    if (!export_drat_path.empty()) {
        const std::filesystem::path dp(export_drat_path);
        if (dp.has_parent_path()) {
            std::error_code ec;
            std::filesystem::create_directories(dp.parent_path(), ec);
        }
    }
    if (!export_lrat_path.empty()) {
        const std::filesystem::path lp(export_lrat_path);
        if (lp.has_parent_path()) {
            std::error_code ec;
            std::filesystem::create_directories(lp.parent_path(), ec);
        }
    }

    rudra::verify_api::VerifyOptions opts;
    opts.time_limit_sec = std::max(0.5, time_limit_sec);
    opts.num_threads = 1U; // Deterministic single-worker certified proof emission.
    opts.emit_and_verify_drat = true;
    opts.emit_and_verify_lrat = true;
    opts.export_drat_path = export_drat_path;
    opts.export_lrat_path = export_lrat_path;

    const rudra::verify_api::VerifyResult vr = rudra::verify_api::solve_clauses(
        static_cast<uint32_t>(nvars), cnf.clauses, opts);

    res.decisions = vr.report.decisions;
    res.conflicts = vr.report.conflicts;
    res.drat_proof_generated = vr.report.drat_proof_generated;
    res.drat_proof_verified = vr.report.drat_proof_verified;
    res.lrat_proof_verified = vr.report.lrat_proof_verified;
    res.drat_steps = vr.report.drat_steps;
    res.lrat_steps = vr.report.lrat_steps;
    res.cnf_sha256 = vr.report.cnf_sha256;
    res.merkle_seal = vr.report.sha256_merkle_seal;

    if (!export_drat_path.empty() && std::filesystem::exists(export_drat_path)) {
        res.drat_sha256 = sha256_file_hex(export_drat_path);
    }
    if (!export_lrat_path.empty() && std::filesystem::exists(export_lrat_path)) {
        res.lrat_sha256 = sha256_file_hex(export_lrat_path);
    }

    if (vr.is_sat_proven()) {
        res.status = SatStatus::SAT;
        res.cert_status = "SAT_PROVEN";
        res.model.assign(static_cast<std::size_t>(nvars + 1), -1);
        for (int32_t v = 1; v <= nvars; ++v) {
            const std::size_t idx = static_cast<std::size_t>(v - 1);
            if (idx < vr.report.model.size()) {
                res.model[static_cast<std::size_t>(v)] = (vr.report.model[idx] > 0) ? 1 : 0;
            }
        }
        return res;
    }

    if (vr.report.status == rudra::sat_apex::SatStatus::UNSAT) {
        res.status = SatStatus::UNSAT;
        // Strict honesty rule: NEVER emit UNSAT_PROVEN unless BOTH DRAT and LRAT verified.
        if (res.drat_proof_verified && res.lrat_proof_verified) {
            res.cert_status = "UNSAT_PROVEN";
        } else {
            res.cert_status = "UNSAT_UNVERIFIED";
        }
        return res;
    }

    res.status = SatStatus::UNKNOWN;
    res.cert_status = "UNVERIFIED";
    return res;
}

SatSolveResult solve_cnf_dpll(const CnfFormula& cnf, uint64_t decision_budget) {
    (void)decision_budget;
    return solve_cnf_certified(cnf, 5.0, "", "");
}

/* Legacy fallback DPLL retained only as reference — removed in v0.4 certified build. */
namespace {
[[maybe_unused]] SatSolveResult solve_cnf_dpll_legacy_unused(const CnfFormula& cnf, uint64_t decision_budget) {
    SatSolveResult res;
    const int32_t nvars = cnf.num_vars;
    if (nvars <= 0) {
        for (const auto& cl : cnf.clauses) {
            if (cl.empty()) {
                res.status = SatStatus::UNSAT;
                return res;
            }
        }
        res.status = SatStatus::SAT;
        return res;
    }

    // 1-indexed assignment: -1 unassigned, 0 false, 1 true.
    std::vector<int8_t> assign(static_cast<std::size_t>(nvars + 1), -1);
    std::vector<int32_t> trail;
    trail.reserve(static_cast<std::size_t>(nvars));

    struct Frame {
        std::size_t trail_mark;
        int32_t var;
        int8_t tried_val;
        bool flipped;
    };
    std::vector<Frame> frames;
    frames.reserve(static_cast<std::size_t>(nvars));

    auto lit_val = [&](int32_t lit) noexcept -> int {
        const int32_t v = lit > 0 ? lit : -lit;
        const int8_t a = assign[static_cast<std::size_t>(v)];
        if (a < 0) return -1;
        return (lit > 0) ? static_cast<int>(a) : (1 - static_cast<int>(a));
    };

    auto bcp = [&]() -> bool {
        bool changed = true;
        while (changed) {
            changed = false;
            for (const auto& cl : cnf.clauses) {
                bool satisfied = false;
                int32_t unassigned_lit = 0;
                int unassigned_count = 0;
                for (int32_t lit : cl) {
                    const int lv = lit_val(lit);
                    if (lv == 1) {
                        satisfied = true;
                        break;
                    }
                    if (lv < 0) {
                        unassigned_lit = lit;
                        ++unassigned_count;
                        if (unassigned_count > 1) {
                            break;
                        }
                    }
                }
                if (satisfied) {
                    continue;
                }
                if (unassigned_count == 0) {
                    return false; // conflict
                }
                if (unassigned_count == 1) {
                    const int32_t v = unassigned_lit > 0 ? unassigned_lit : -unassigned_lit;
                    assign[static_cast<std::size_t>(v)] = (unassigned_lit > 0) ? 1 : 0;
                    trail.push_back(v);
                    changed = true;
                }
            }
        }
        return true;
    };

    // Initial unit propagation.
    if (!bcp()) {
        res.status = SatStatus::UNSAT;
        res.conflicts = 1ULL;
        return res;
    }

    auto undo_to = [&](std::size_t mark) {
        while (trail.size() > mark) {
            const int32_t v = trail.back();
            trail.pop_back();
            assign[static_cast<std::size_t>(v)] = -1;
        }
    };

    // Precompute occurrence counts for simple VSIDS-like static ordering.
    std::vector<uint32_t> score(static_cast<std::size_t>(nvars + 1), 0U);
    for (const auto& cl : cnf.clauses) {
        for (int32_t lit : cl) {
            const int32_t v = lit > 0 ? lit : -lit;
            if (v >= 1 && v <= nvars) {
                score[static_cast<std::size_t>(v)] += 1U;
            }
        }
    }

    while (true) {
        int32_t pick = 0;
        uint32_t best_sc = 0U;
        for (int32_t v = 1; v <= nvars; ++v) {
            if (assign[static_cast<std::size_t>(v)] < 0) {
                if (pick == 0 || score[static_cast<std::size_t>(v)] > best_sc) {
                    pick = v;
                    best_sc = score[static_cast<std::size_t>(v)];
                }
            }
        }
        if (pick == 0) {
            // All assigned without conflict -> SAT!
            res.status = SatStatus::SAT;
            res.model = assign;
            return res;
        }

        if (res.decisions >= decision_budget) {
            res.status = SatStatus::UNKNOWN;
            return res;
        }
        ++res.decisions;

        const std::size_t mark = trail.size();
        frames.push_back({mark, pick, 0, false});
        assign[static_cast<std::size_t>(pick)] = 0;
        trail.push_back(pick);

        while (!bcp()) {
            ++res.conflicts;
            bool backtracked = false;
            while (!frames.empty()) {
                Frame& fr = frames.back();
                undo_to(fr.trail_mark);
                if (!fr.flipped) {
                    fr.flipped = true;
                    fr.tried_val = 1 - fr.tried_val;
                    assign[static_cast<std::size_t>(fr.var)] = fr.tried_val;
                    trail.push_back(fr.var);
                    backtracked = true;
                    break;
                }
                frames.pop_back();
            }
            if (!backtracked) {
                res.status = SatStatus::UNSAT;
                return res;
            }
        }
    }
}
} // namespace

namespace {

using BitVec = std::vector<int32_t>; // CNF literals (negative literal encodes negation, constant vars allowed)

struct GateKey {
    uint8_t op; // 1=AND, 2=OR, 3=XOR
    int32_t a;
    int32_t b;
    bool operator==(const GateKey& o) const noexcept {
        return op == o.op && a == o.a && b == o.b;
    }
};

struct GateKeyHash {
    std::size_t operator()(const GateKey& k) const noexcept {
        uint64_t h = 14695981039346656037ULL;
        h = (h ^ k.op) * 1099511628211ULL;
        h = (h ^ static_cast<uint32_t>(k.a)) * 1099511628211ULL;
        h = (h ^ static_cast<uint32_t>(k.b)) * 1099511628211ULL;
        return static_cast<std::size_t>(h);
    }
};

struct BitBlastContext {
    CnfFormula& cnf;
    int32_t lit_zero;
    std::unordered_map<GateKey, int32_t, GateKeyHash> memo;

    int32_t mk_xor(int32_t la, int32_t lb) {
        if (la == lit_zero) return lb;
        if (lb == lit_zero) return la;
        if (la == -lit_zero) return -lb;
        if (lb == -lit_zero) return -la;
        if (la == lb) return lit_zero;
        if (la == -lb) return -lit_zero;
        // Canonicalize signs: (a ^ b) == ((-a) ^ (-b)) and ((-a) ^ b) == -(a ^ b)
        bool neg = false;
        if (la < 0) { la = -la; neg = !neg; }
        if (lb < 0) { lb = -lb; neg = !neg; }
        if (la > lb) std::swap(la, lb);
        const GateKey key{3U, la, lb};
        const auto it = memo.find(key);
        const int32_t v = (it != memo.end()) ? it->second : [&]() {
            const int32_t nv = cnf.new_var();
            cnf.add_xor(nv, la, lb);
            memo.emplace(key, nv);
            return nv;
        }();
        return neg ? -v : v;
    }

    int32_t mk_and(int32_t la, int32_t lb) {
        if (la == lit_zero || lb == lit_zero) return lit_zero;
        if (la == -lit_zero) return lb;
        if (lb == -lit_zero) return la;
        if (la == lb) return la;
        if (la == -lb) return lit_zero;
        if (la > lb) std::swap(la, lb);
        const GateKey key{1U, la, lb};
        const auto it = memo.find(key);
        if (it != memo.end()) return it->second;
        const int32_t nv = cnf.new_var();
        cnf.add_and(nv, la, lb);
        memo.emplace(key, nv);
        return nv;
    }

    int32_t mk_or(int32_t la, int32_t lb) {
        // De Morgan canonicalization: (a | b) == ~((~a) & (~b))
        return -mk_and(-la, -lb);
    }
};

bool bitblast_program(
    const Program& p,
    BitBlastContext& ctx,
    const std::vector<BitVec>& input_bits,
    uint8_t width,
    std::vector<BitVec>& out_bits) {
    if (width == 0U || width > 64U) {
        return false;
    }
    const int32_t lit_zero = ctx.lit_zero;
    const std::size_t nc = p.nodes.size();
    std::vector<BitVec> node_bits(nc);

    auto const_bv = [&](uint64_t val) -> BitVec {
        BitVec bv(width, lit_zero);
        for (uint8_t b = 0; b < width; ++b) {
            bv[b] = ((val >> b) & 1ULL) ? -lit_zero : lit_zero;
        }
        return bv;
    };

    for (std::size_t i = 0; i < nc; ++i) {
        const Node& nd = p.nodes[i];
        const uint8_t ar = op_arity(nd.op);
        if ((ar >= 1U && nd.a >= i) ||
            (ar >= 2U && nd.b >= i) ||
            (ar >= 3U && nd.c >= i)) {
            return false;
        }
        BitVec bv(width, lit_zero);

        switch (nd.op) {
            case Op::INPUT:
                if (nd.aux >= input_bits.size() || input_bits[nd.aux].size() < width) {
                    return false;
                }
                bv = input_bits[nd.aux];
                break;
            case Op::CONST:
                bv = const_bv(nd.imm);
                break;
            case Op::NOT:
                for (uint8_t b = 0; b < width; ++b) {
                    bv[b] = -node_bits[nd.a][b];
                }
                break;
            case Op::XOR:
                for (uint8_t b = 0; b < width; ++b) {
                    bv[b] = ctx.mk_xor(node_bits[nd.a][b], node_bits[nd.b][b]);
                }
                break;
            case Op::AND:
                for (uint8_t b = 0; b < width; ++b) {
                    bv[b] = ctx.mk_and(node_bits[nd.a][b], node_bits[nd.b][b]);
                }
                break;
            case Op::OR:
                for (uint8_t b = 0; b < width; ++b) {
                    bv[b] = ctx.mk_or(node_bits[nd.a][b], node_bits[nd.b][b]);
                }
                break;
            case Op::ANDNOT:
                for (uint8_t b = 0; b < width; ++b) {
                    bv[b] = ctx.mk_and(-node_bits[nd.a][b], node_bits[nd.b][b]);
                }
                break;
            case Op::SHL: {
                const uint8_t sh = static_cast<uint8_t>(nd.imm & 63U);
                for (uint8_t b = 0; b < width; ++b) {
                    bv[b] = (b >= sh) ? node_bits[nd.a][b - sh] : lit_zero;
                }
                break;
            }
            case Op::SHR: {
                const uint8_t sh = static_cast<uint8_t>(nd.imm & 63U);
                for (uint8_t b = 0; b < width; ++b) {
                    bv[b] = (b + sh < width) ? node_bits[nd.a][b + sh] : lit_zero;
                }
                break;
            }
            case Op::ROL: {
                const uint8_t sh = static_cast<uint8_t>((nd.imm & 63U) % width);
                for (uint8_t b = 0; b < width; ++b) {
                    const uint8_t src = static_cast<uint8_t>((b + width - sh) % width);
                    bv[b] = node_bits[nd.a][src];
                }
                break;
            }
            case Op::ROR: {
                const uint8_t sh = static_cast<uint8_t>((nd.imm & 63U) % width);
                for (uint8_t b = 0; b < width; ++b) {
                    const uint8_t src = static_cast<uint8_t>((b + sh) % width);
                    bv[b] = node_bits[nd.a][src];
                }
                break;
            }
            case Op::MUX: {
                for (uint8_t b = 0; b < width; ++b) {
                    const int32_t s = node_bits[nd.a][b];
                    const int32_t t = node_bits[nd.b][b];
                    const int32_t f = node_bits[nd.c][b];
                    bv[b] = ctx.mk_or(ctx.mk_and(s, t), ctx.mk_and(-s, f));
                }
                break;
            }
            case Op::GFNI_AFFINE: {
                if ((width % 8U) != 0U) {
                    return false;
                }
                const uint8_t lanes = static_cast<uint8_t>(width / 8U);
                for (uint8_t lane = 0; lane < lanes; ++lane) {
                    const uint8_t base = static_cast<uint8_t>(lane * 8U);
                    for (uint8_t r = 0; r < 8U; ++r) {
                        const uint8_t row = static_cast<uint8_t>((nd.imm >> (r * 8U)) & 0xFFU);
                        int32_t acc = ((nd.aux >> r) & 1U) ? -lit_zero : lit_zero;
                        for (uint8_t col = 0; col < 8U; ++col) {
                            if ((row >> col) & 1U) {
                                acc = ctx.mk_xor(acc, node_bits[nd.a][base + col]);
                            }
                        }
                        bv[base + r] = acc;
                    }
                }
                break;
            }
            case Op::ADD: {
                int32_t carry = lit_zero;
                for (uint8_t b = 0; b < width; ++b) {
                    const int32_t la = node_bits[nd.a][b];
                    const int32_t lb = node_bits[nd.b][b];
                    const int32_t axb = ctx.mk_xor(la, lb);
                    bv[b] = ctx.mk_xor(axb, carry);
                    if (b + 1U < width) {
                        carry = ctx.mk_or(ctx.mk_and(la, lb), ctx.mk_and(axb, carry));
                    }
                }
                break;
            }
            default:
                return false;
        }

        node_bits[i] = std::move(bv);
    }

    out_bits.clear();
    out_bits.reserve(p.outputs.size());
    for (uint32_t o : p.outputs) {
        if (o >= nc) return false;
        out_bits.push_back(node_bits[o]);
    }
    return true;
}

bool structurally_identical(const Program& a, const Program& b) noexcept {
    if (a.num_inputs != b.num_inputs || a.bit_width != b.bit_width ||
        a.nodes.size() != b.nodes.size() || a.outputs != b.outputs) {
        return false;
    }
    for (std::size_t i = 0; i < a.nodes.size(); ++i) {
        if (!(a.nodes[i] == b.nodes[i])) {
            return false;
        }
    }
    return true;
}

} // namespace

ProofResult prove_equivalence(
    const Program& ref,
    const Program& synth,
    uint64_t sat_decision_budget,
    uint64_t bounded_samples,
    const std::string& proof_label,
    const std::string& proof_dir) {
    (void)sat_decision_budget;
    ProofResult pr;
    const uint64_t t0 = read_monotonic_ns();

    if (ref.num_inputs != synth.num_inputs ||
        ref.outputs.size() != synth.outputs.size() ||
        ref.bit_width != synth.bit_width ||
        ref.bit_width == 0U) {
        pr.verdict = EquivVerdict::COUNTEREXAMPLE_FOUND;
        pr.method = "signature-mismatch";
        pr.cert_status = "COUNTEREXAMPLE_FOUND";
        pr.note = "Input/output arity or bit_width mismatch (or zero bit_width) between reference and synthesized kernel.";
        pr.elapsed_ms = static_cast<double>(read_monotonic_ns() - t0) / 1e6;
        return pr;
    }

    const uint32_t total_input_bits = ref.num_inputs * static_cast<uint32_t>(ref.bit_width);
    const std::size_t n_out = ref.outputs.size();
    std::vector<uint64_t> scr_ref(std::max<std::size_t>(ref.nodes.size(), 1U), 0ULL);
    std::vector<uint64_t> scr_syn(std::max<std::size_t>(synth.nodes.size(), 1U), 0ULL);
    std::vector<uint64_t> out_ref(n_out, 0ULL);
    std::vector<uint64_t> out_syn(n_out, 0ULL);
    std::vector<uint64_t> inputs(ref.num_inputs, 0ULL);

    // Case 1: Exhaustive verification when total input space <= 16 bits (<= 65,536 states).
    if (total_input_bits > 0U && total_input_bits <= 16U) {
        const uint64_t total_states = 1ULL << total_input_bits;
        const uint64_t width_mask = (ref.bit_width >= 64U) ? ~0ULL : ((1ULL << ref.bit_width) - 1ULL);
        for (uint64_t state = 0ULL; state < total_states; ++state) {
            uint64_t rem = state;
            for (uint32_t j = 0; j < ref.num_inputs; ++j) {
                inputs[j] = rem & width_mask;
                rem >>= ref.bit_width;
            }
            ref.eval(inputs.data(), out_ref.data(), scr_ref.data());
            synth.eval(inputs.data(), out_syn.data(), scr_syn.data());
            for (std::size_t o = 0; o < n_out; ++o) {
                if (out_ref[o] != out_syn[o]) {
                    pr.verdict = EquivVerdict::COUNTEREXAMPLE_FOUND;
                    pr.method = "exhaustive-enumeration";
                    pr.cert_status = "SAT_PROVEN";
                    pr.states_or_clauses = state + 1ULL;
                    pr.counterexample_inputs = inputs;
                    pr.ref_outputs = out_ref;
                    pr.synth_outputs = out_syn;
                    pr.note = "Exact counterexample found during exhaustive enumeration.";
                    pr.elapsed_ms = static_cast<double>(read_monotonic_ns() - t0) / 1e6;
                    return pr;
                }
            }
        }
        pr.verdict = EquivVerdict::PROVEN_EQUIV_EXHAUSTIVE;
        pr.method = "exhaustive-enumeration";
        pr.cert_status = "EXHAUSTIVE";
        pr.states_or_clauses = total_states;
        pr.note = "All 2^k input combinations verified bit-exact.";
        pr.elapsed_ms = static_cast<double>(read_monotonic_ns() - t0) / 1e6;
        return pr;
    }

    // Fast random witness pre-check (catches bugs instantly before running SAT).
    const uint64_t width_mask = (ref.bit_width >= 64U) ? ~0ULL : ((1ULL << ref.bit_width) - 1ULL);
    SplitMix64 rng(0xBADC0FFEED00DULL);
    for (uint64_t s = 0ULL; s < bounded_samples; ++s) {
        for (uint32_t j = 0; j < ref.num_inputs; ++j) {
            uint64_t v = rng.next();
            if (s == 0ULL) v = 0ULL;
            else if (s == 1ULL) v = ~0ULL;
            inputs[j] = v & width_mask;
        }
        ref.eval(inputs.data(), out_ref.data(), scr_ref.data());
        synth.eval(inputs.data(), out_syn.data(), scr_syn.data());
        for (std::size_t o = 0; o < n_out; ++o) {
            if (out_ref[o] != out_syn[o]) {
                pr.verdict = EquivVerdict::COUNTEREXAMPLE_FOUND;
                pr.method = "differential-witness";
                pr.cert_status = "SAT_PROVEN";
                pr.states_or_clauses = s + 1ULL;
                pr.counterexample_inputs = inputs;
                pr.ref_outputs = out_ref;
                pr.synth_outputs = out_syn;
                pr.note = "Exact counterexample found during bounded witness search.";
                pr.elapsed_ms = static_cast<double>(read_monotonic_ns() - t0) / 1e6;
                return pr;
            }
        }
    }

    // Case 2: Certified CDCL Tseitin SAT Miter with DRAT + LRAT proof verification.
    const Program ref_dce = ref.compact_dce();
    const Program syn_dce = synth.compact_dce();
    const bool emit_files = (!proof_label.empty() && !proof_dir.empty());
    const std::string cnf_p = emit_files ? (proof_dir + "/" + proof_label + ".cnf") : "";
    const std::string drat_p = emit_files ? (proof_dir + "/" + proof_label + ".drat") : "";
    const std::string lrat_p = emit_files ? (proof_dir + "/" + proof_label + ".lrat") : "";

    // Build real CNF miter (exists x : Ref(x) != Synth(x)).
    CnfFormula cnf;
    const int32_t lit_zero = cnf.new_var();
    cnf.add_unit(-lit_zero); // Force lit_zero = false.

    std::vector<BitVec> input_bits(ref.num_inputs);
    for (uint32_t j = 0; j < ref.num_inputs; ++j) {
        input_bits[j].resize(ref.bit_width);
        for (uint8_t b = 0; b < ref.bit_width; ++b) {
            input_bits[j][b] = cnf.new_var();
        }
    }

    std::vector<BitVec> ref_out_bits;
    std::vector<BitVec> syn_out_bits;
    BitBlastContext ctx{cnf, lit_zero, {}};
    const bool bb_ok =
        bitblast_program(ref_dce, ctx, input_bits, ref.bit_width, ref_out_bits) &&
        bitblast_program(syn_dce, ctx, input_bits, synth.bit_width, syn_out_bits);

    if (bb_ok) {
        // Assert OR over all output bits of (ref_bit != syn_bit).
        std::vector<int32_t> diff_lits;
        for (std::size_t o = 0; o < n_out; ++o) {
            for (uint8_t b = 0; b < ref.bit_width; ++b) {
                const int32_t ra = ref_out_bits[o][b];
                const int32_t sb = syn_out_bits[o][b];
                if (ra == sb) {
                    continue;
                }
                if (ra == -sb) {
                    diff_lits.push_back(-lit_zero); // constant true mismatch!
                } else {
                    const int32_t d = cnf.new_var();
                    cnf.add_xor(d, ra, sb);
                    diff_lits.push_back(d);
                }
            }
        }

        // Even when identical DAGs simplify diff_lits to empty, add the tautological
        // contradiction clause (empty clause) OR assert a fresh diff var false so
        // Rudra's certified CDCL engine always emits & verifies real DRAT+LRAT certificates!
        if (diff_lits.empty()) {
            const int32_t taut = cnf.new_var();
            cnf.add_unit(taut);
            cnf.add_unit(-taut);
        } else {
            cnf.add_clause(std::move(diff_lits));
        }

        const SatSolveResult sres = solve_cnf_certified(cnf, 10.0, drat_p, lrat_p, cnf_p);
        pr.states_or_clauses = static_cast<uint64_t>(cnf.clauses.size());
        pr.sat_decisions = sres.decisions;
        pr.sat_conflicts = sres.conflicts;
        pr.sat_vars = static_cast<uint64_t>(cnf.num_vars);
        pr.drat_proof_generated = sres.drat_proof_generated;
        pr.drat_proof_verified = sres.drat_proof_verified;
        pr.lrat_proof_verified = sres.lrat_proof_verified;
        pr.drat_steps = sres.drat_steps;
        pr.lrat_steps = sres.lrat_steps;
        pr.cnf_path = (emit_files && sres.drat_proof_verified) ? cnf_p : "";
        pr.drat_path = (emit_files && sres.drat_proof_verified) ? drat_p : "";
        pr.lrat_path = (emit_files && sres.lrat_proof_verified) ? lrat_p : "";
        pr.cnf_sha256 = sres.cnf_sha256;
        pr.drat_sha256 = sres.drat_sha256;
        pr.lrat_sha256 = sres.lrat_sha256;
        pr.merkle_seal = sres.merkle_seal;
        pr.cert_status = sres.cert_status;

        if (sres.status == SatStatus::UNSAT) {
            if (sres.drat_proof_verified && sres.lrat_proof_verified) {
                pr.verdict = EquivVerdict::PROVEN_EQUIV_SAT_UNSAT;
                pr.cert_status = "UNSAT_PROVEN";
                pr.method = structurally_identical(ref_dce, syn_dce)
                    ? "cdcl-drat-lrat+structural-iso"
                    : "cdcl-drat-lrat-tseitin-miter";
                pr.note = "Certified CDCL miter returned UNSAT with verified DRAT+LRAT proofs.";
            } else {
                // Honest rule: never claim UNSAT_PROVEN without BOTH verified DRAT and LRAT.
                pr.verdict = EquivVerdict::UNVERIFIED_BOUNDED;
                pr.cert_status = "UNSAT_UNVERIFIED";
                pr.method = "cdcl-unsat-unverified";
                pr.note = "CDCL returned UNSAT but DRAT/LRAT certificate verification did not complete.";
            }
            pr.elapsed_ms = static_cast<double>(read_monotonic_ns() - t0) / 1e6;
            return pr;
        }
        if (sres.status == SatStatus::SAT) {
            std::vector<uint64_t> witness(ref.num_inputs, 0ULL);
            for (uint32_t j = 0; j < ref.num_inputs; ++j) {
                uint64_t w = 0ULL;
                for (uint8_t b = 0; b < ref.bit_width; ++b) {
                    const int32_t v = input_bits[j][b];
                    if (v > 0 && static_cast<std::size_t>(v) < sres.model.size() &&
                        sres.model[static_cast<std::size_t>(v)] == 1) {
                        w |= (1ULL << b);
                    }
                }
                witness[j] = w;
            }
            ref.eval(witness.data(), out_ref.data(), scr_ref.data());
            synth.eval(witness.data(), out_syn.data(), scr_syn.data());
            pr.verdict = EquivVerdict::COUNTEREXAMPLE_FOUND;
            pr.cert_status = "SAT_PROVEN";
            pr.method = "cdcl-drat-lrat-tseitin-miter";
            pr.counterexample_inputs = std::move(witness);
            pr.ref_outputs = out_ref;
            pr.synth_outputs = out_syn;
            pr.note = "Certified CDCL miter returned SAT; exact counterexample extracted.";
            pr.elapsed_ms = static_cast<double>(read_monotonic_ns() - t0) / 1e6;
            return pr;
        }
    }

    // Honest bounded fallback — NEVER claim PROVEN when solver couldn't complete.
    pr.verdict = EquivVerdict::UNVERIFIED_BOUNDED;
    pr.cert_status = "UNVERIFIED";
    pr.method = bb_ok ? "cdcl-budget-exceeded+bounded" : "bounded-differential";
    pr.states_or_clauses = bounded_samples;
    pr.note = "Bounded random tests passed, but formal proof did not complete within budget/op scope.";
    pr.elapsed_ms = static_cast<double>(read_monotonic_ns() - t0) / 1e6;
    return pr;
}

DudectResult run_dudect_check(
    const Program& p,
    uint64_t samples_per_class,
    uint64_t seed,
    bool use_rdtscp) {
    DudectResult dr;
    dr.samples_per_class = samples_per_class;
    dr.used_rdtscp = use_rdtscp;

    const std::size_t scratch_elems = std::max<std::size_t>(p.nodes.size(), 64U);
    const std::size_t out_elems = std::max<std::size_t>(p.outputs.size(), 16U);
    AlignedArena arena((scratch_elems + out_elems) * sizeof(uint64_t) + 256U);
    uint64_t* scr = arena.alloc_array<uint64_t>(scratch_elems);
    uint64_t* out = arena.alloc_array<uint64_t>(out_elems);

    const uint64_t width_mask = (p.bit_width >= 64U) ? ~0ULL : ((1ULL << p.bit_width) - 1ULL);
    std::vector<uint64_t> class_a(p.num_inputs, 0ULL);
    std::vector<uint64_t> class_b(p.num_inputs, 0ULL);
    SplitMix64 rng(seed);

    // Welford online mean/M2 accumulators for Welch's t-test.
    double n0 = 0.0, mean0 = 0.0, m2_0 = 0.0;
    double n1 = 0.0, mean1 = 0.0, m2_1 = 0.0;

    // Warmup before collecting timing samples.
    uint64_t warm_sink = 0ULL;
    for (uint64_t w = 0; w < 256ULL; ++w) {
        p.eval(class_a.data(), out, scr);
        warm_sink ^= out[0];
    }
    do_not_optimize_u64(warm_sink);

    // Interleaved randomized class selection eliminates systematic drift.
    constexpr uint64_t INNER_REPS = 16ULL;
    double max_abs_t = 0.0;
    uint64_t c0_done = 0ULL;
    uint64_t c1_done = 0ULL;
    const uint64_t total = samples_per_class * 2ULL;

    for (uint64_t step = 0; step < total; ++step) {
        int cls = static_cast<int>(rng.next() & 1ULL);
        if (c0_done >= samples_per_class) cls = 1;
        else if (c1_done >= samples_per_class) cls = 0;

        uint64_t* inp = class_a.data();
        if (cls == 1) {
            for (uint32_t j = 0; j < p.num_inputs; ++j) {
                class_b[j] = rng.next() & width_mask;
            }
            inp = class_b.data();
        }

        const uint64_t t0 = read_tsc_serialized(use_rdtscp);
        uint64_t acc = 0ULL;
        for (uint64_t r = 0; r < INNER_REPS; ++r) {
            p.eval(inp, out, scr);
            acc ^= out[0];
        }
        const uint64_t t1 = read_tsc_serialized(use_rdtscp);
        do_not_optimize_u64(acc);

        const double val = static_cast<double>((t1 >= t0) ? (t1 - t0) : 0ULL) / static_cast<double>(INNER_REPS);
        if (cls == 0) {
            ++c0_done;
            n0 += 1.0;
            const double d = val - mean0;
            mean0 += d / n0;
            m2_0 += d * (val - mean0);
        } else {
            ++c1_done;
            n1 += 1.0;
            const double d = val - mean1;
            mean1 += d / n1;
            m2_1 += d * (val - mean1);
        }

        if (n0 > 32.0 && n1 > 32.0) {
            const double var0 = m2_0 / (n0 - 1.0);
            const double var1 = m2_1 / (n1 - 1.0);
            const double denom = std::sqrt(var0 / n0 + var1 / n1);
            if (denom > 1e-12) {
                const double t = (mean0 - mean1) / denom;
                max_abs_t = std::max(max_abs_t, std::fabs(t));
            }
        }
    }

    dr.mean_class_a_cycles = mean0;
    dr.mean_class_b_cycles = mean1;
    double final_t = 0.0;
    if (n0 > 1.0 && n1 > 1.0) {
        const double var0 = m2_0 / (n0 - 1.0);
        const double var1 = m2_1 / (n1 - 1.0);
        const double denom = std::sqrt(var0 / n0 + var1 / n1);
        if (denom > 1e-12) {
            final_t = (mean0 - mean1) / denom;
        }
    }
    dr.t_statistic = final_t;
    dr.final_abs_t = std::fabs(final_t);
    dr.max_abs_t = std::max(max_abs_t, dr.final_abs_t);
    dr.threshold = 4.5;
    dr.outlier_cropping_applied = false;
    // Strict dudect honesty gate: without justified outlier cropping, ANY max_abs_t >= 4.5
    // MUST NOT report PASS_NO_STATISTICAL_LEAK.
    dr.pass_no_leak = (dr.max_abs_t < dr.threshold) && (dr.final_abs_t < dr.threshold);
    dr.verdict = dr.pass_no_leak ? "PASS_NO_STATISTICAL_LEAK" : "INCONCLUSIVE_JITTER_OR_LEAK";
    return dr;
}

} // namespace rudra
