#pragma once
/*
 * ==============================================================================
 * RUDRA-VERIFY-APEX v6.5 (STAGE B) — COMMERCIAL FORMAL VERIFICATION SUITE
 * ==============================================================================
 * Pure C++20, zero external dependencies (-O3 -march=native -fopenmp -std=c++20).
 *
 * 4 Industry-Grade Formal Verification Engines built on RUDRA-SAT-APEX:
 *   1. Incremental Assumption-Based CDCL Solver + Recursive Minimization
 *      + Minimal Unsat Core (MUS) + AllSAT Diverse Counterexample Enumeration
 *   2. Exact Stratified Core-Guided Weighted Partial MaxSAT Engine (RC2 / OLL
 *      with Unit Pre-Cancellation, Core Hardening & Incremental Totalizer)
 *   3. Hardware AIGER (.aig Binary + .aag ASCII) Circuit Verifier:
 *      Cone-of-Influence Pruning + Topo-Sort Validation + BMC + True Simple-Path
 *      k-Induction Infinite-Time Prover + Gate Simulator + DRAT/LRAT Proofs
 *   4. Native QF_BV (.smt2) Arbitrary-Width (1..512-Bit / uint256) SMT Solver:
 *      Constant-Folding Bit-Blaster (incl. bvudiv/bvurem/bvsdiv/bvsrem/bvsmod,
 *      bvcomp, repeat, rotate, define-fun) + Exact BigBV Concrete Verifier
 * ==============================================================================
 */

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <numeric>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "rudra_sat_apex_engine.hpp"

namespace rudra {
namespace verify_apex {

using rudra::sat_apex::CnfFormula;
using rudra::sat_apex::SatStatus;
using rudra::sat_apex::INVALID_LIT;
using rudra::sat_apex::INVALID_CREF;
using rudra::sat_apex::BINARY_TAG;
using rudra::sat_apex::REASON_NONE;
using rudra::sat_apex::REASON_BIN;
using rudra::sat_apex::mk_lit;
using rudra::sat_apex::lit_var;
using rudra::sat_apex::lit_sign;
using rudra::sat_apex::lit_neg;
using rudra::sat_apex::lit_to_dimacs;
using rudra::sat_apex::dimacs_to_lit;

// ============================================================================
// 1. INCREMENTAL ASSUMPTION CDCL + EXACT UNSAT CORE (MUS) + ALLSAT ENGINE
// ============================================================================
class IncrementalCdclSolver {
public:
    IncrementalCdclSolver() = default;

    void reset(uint32_t initial_vars = 0) {
        nvars_ = 0;
        unsat_root_ = false;
        arena_.clear();
        learnt_crefs_.clear();
        watches_.clear();
        val_.clear();
        level_.clear();
        reason_.clear();
        saved_phase_.clear();
        trail_.clear();
        trail_lim_.clear();
        qhead_ = 0;
        activity_.clear();
        var_inc_ = 1.0;
        heap_.clear();
        heap_pos_.clear();
        seen_.clear();
        seen_stamp_ = 1;
        lvl_seen_.clear();
        lvl_stamp_ = 1;
        lock_stamp_vec_.clear();
        lock_stamp_ = 1;
        conflicts_ = 0;
        decisions_ = 0;
        propagations_ = 0;
        orig_clauses_log_.clear();
        drat_steps_log_.clear();
        ensure_vars(initial_vars);
    }

    void enable_drat_logging(bool on) noexcept { drat_logging_ = on; }

    uint32_t new_var() {
        uint32_t v = nvars_++;
        watches_.emplace_back();
        watches_.emplace_back();
        val_.push_back(0);
        level_.push_back(0);
        reason_.push_back(REASON_NONE);
        saved_phase_.push_back(-1);
        activity_.push_back(0.0);
        heap_pos_.push_back(-1);
        seen_.push_back(0);
        lvl_seen_.push_back(0);
        if (lvl_seen_.size() <= nvars_ + 2u) lvl_seen_.resize(nvars_ + 4u, 0);
        heap_insert(v);
        return v;
    }

    void ensure_vars(uint32_t n) {
        while (nvars_ < n) new_var();
    }

    uint32_t num_vars() const noexcept { return nvars_; }
    bool is_root_unsat() const noexcept { return unsat_root_; }
    uint64_t conflicts() const noexcept { return conflicts_; }
    uint64_t decisions() const noexcept { return decisions_; }
    uint64_t propagations() const noexcept { return propagations_; }

    // Add a permanent clause (always at decision level 0)
    bool add_clause(const std::vector<uint32_t>& raw) {
        if (decision_level() > 0) backtrack(0);
        if (unsat_root_) return false;
        if (drat_logging_) {
            std::vector<uint32_t> clean = raw;
            for (uint32_t l : clean) {
                uint32_t v = lit_var(l);
                if (v >= nvars_) ensure_vars(v + 1u);
            }
            std::sort(clean.begin(), clean.end());
            size_t cw = 0;
            for (size_t i = 0; i < clean.size(); ++i) if (cw == 0 || clean[i] != clean[cw - 1]) clean[cw++] = clean[i];
            clean.resize(cw);
            bool taut = false;
            for (size_t i = 0; i + 1 < clean.size(); ++i) {
                if (clean[i] == lit_neg(clean[i + 1])) { taut = true; break; }
            }
            if (!taut) orig_clauses_log_.push_back(std::move(clean));
        }

        std::vector<uint32_t> lits;
        lits.reserve(raw.size());
        for (uint32_t l : raw) {
            uint32_t v = lit_var(l);
            if (v >= nvars_) ensure_vars(v + 1u);
            int8_t lv = lit_val(l);
            if (lv > 0) return true;
            if (lv < 0) continue;
            lits.push_back(l);
        }
        std::sort(lits.begin(), lits.end());
        size_t lw = 0;
        for (size_t i = 0; i < lits.size(); ++i) if (lw == 0 || lits[i] != lits[lw - 1]) lits[lw++] = lits[i];
        lits.resize(lw);
        for (size_t i = 0; i + 1 < lits.size(); ++i) {
            if (lits[i] == lit_neg(lits[i + 1])) return true;
        }
        if (lits.empty()) { unsat_root_ = true; return false; }
        if (lits.size() == 1) {
            if (!enqueue(lits[0], REASON_NONE) || propagate() != INVALID_CREF) {
                unsat_root_ = true;
                return false;
            }
            return true;
        }
        if (lits.size() == 2) {
            add_binary_watch(lits[0], lits[1]);
            return true;
        }
        uint32_t cref = alloc_clause(lits, false, static_cast<uint16_t>(std::min<size_t>(lits.size(), 65535u)));
        attach_clause(cref);
        return true;
    }

    // Convenience Tseitin gate helpers (zero-overhead native incremental encoding)
    void add_and_gate(uint32_t out_lit, uint32_t a, uint32_t b) {
        // out <=> (a & b)
        add_clause({lit_neg(out_lit), a});
        add_clause({lit_neg(out_lit), b});
        add_clause({out_lit, lit_neg(a), lit_neg(b)});
    }

    void add_or_gate(uint32_t out_lit, uint32_t a, uint32_t b) {
        // out <=> (a | b)
        add_clause({out_lit, lit_neg(a)});
        add_clause({out_lit, lit_neg(b)});
        add_clause({lit_neg(out_lit), a, b});
    }

    void add_xor_gate(uint32_t out_lit, uint32_t a, uint32_t b) {
        // out <=> (a ^ b)
        add_clause({lit_neg(out_lit), lit_neg(a), lit_neg(b)});
        add_clause({lit_neg(out_lit), a, b});
        add_clause({out_lit, lit_neg(a), b});
        add_clause({out_lit, a, lit_neg(b)});
    }

    void add_equiv(uint32_t a, uint32_t b) {
        add_clause({lit_neg(a), b});
        add_clause({a, lit_neg(b)});
    }

    void add_ite_gate(uint32_t out_lit, uint32_t cond, uint32_t t_lit, uint32_t f_lit) {
        // out <=> (cond ? t : f)
        add_clause({lit_neg(cond), lit_neg(t_lit), out_lit});
        add_clause({lit_neg(cond), t_lit, lit_neg(out_lit)});
        add_clause({cond, lit_neg(f_lit), out_lit});
        add_clause({cond, f_lit, lit_neg(out_lit)});
        // Redundant consensus clauses boost BCP strength
        add_clause({lit_neg(t_lit), lit_neg(f_lit), out_lit});
        add_clause({t_lit, f_lit, lit_neg(out_lit)});
    }

    // Solve under temporary assumptions; on SAT populates last_model(), on UNSAT populates out_core subset of assumptions!
    SatStatus solve_assumptions(
        const std::vector<uint32_t>& assumptions,
        double time_limit_sec,
        std::vector<uint32_t>& out_core
    ) {
        out_core.clear();
        if (decision_level() > 0) backtrack(0);
        if (unsat_root_) return SatStatus::UNSAT;
        if (propagate() != INVALID_CREF) { unsat_root_ = true; return SatStatus::UNSAT; }

        for (uint32_t a : assumptions) {
            if (lit_var(a) >= nvars_) ensure_vars(lit_var(a) + 1u);
        }

        const auto t0 = std::chrono::steady_clock::now();
        uint64_t next_reduce = conflicts_ + 2500;
        uint64_t luby_idx = 1;
        uint64_t conf_since_restart = 0;
        uint64_t luby_limit = 100;

        while (true) {
            if ((conflicts_ & 255ULL) == 0) {
                double el = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                if (el >= time_limit_sec) {
                    backtrack(0);
                    return SatStatus::UNKNOWN_TIMEOUT;
                }
            }

            uint32_t confl = propagate();
            if (confl != INVALID_CREF) {
                conflicts_++;
                conf_since_restart++;
                if (decision_level() == 0) {
                    unsat_root_ = true;
                    return SatStatus::UNSAT;
                }
                uint32_t bt_lvl = 0;
                uint16_t lbd = 1;
                analyze(confl, learnt_buf_, bt_lvl, lbd);
                if (drat_logging_) {
                    drat_steps_log_.push_back({false, learnt_buf_});
                }
                backtrack(bt_lvl);

                if (learnt_buf_.size() == 1) {
                    if (!enqueue(learnt_buf_[0], REASON_NONE)) { unsat_root_ = true; return SatStatus::UNSAT; }
                } else if (learnt_buf_.size() == 2) {
                    add_binary_watch(learnt_buf_[0], learnt_buf_[1]);
                    if (!enqueue(learnt_buf_[0], REASON_BIN | learnt_buf_[1])) { unsat_root_ = true; return SatStatus::UNSAT; }
                } else {
                    uint32_t cref = alloc_clause(learnt_buf_, true, lbd);
                    attach_clause(cref);
                    if (!enqueue(learnt_buf_[0], cref)) { unsat_root_ = true; return SatStatus::UNSAT; }
                }
                var_inc_ *= (1.0 / 0.95);
            } else {
                // Restarts only above the assumption prefix (keep assumptions intact!)
                if (conf_since_restart >= luby_limit && decision_level() > assumptions.size()) {
                    backtrack(static_cast<uint32_t>(assumptions.size()));
                    conf_since_restart = 0;
                    luby_idx++;
                    luby_limit = luby_seq(luby_idx) * 100ULL;
                    if (conflicts_ >= next_reduce) {
                        reduce_db();
                        next_reduce = conflicts_ + 3000 + (learnt_crefs_.size() / 3);
                    }
                }

                // First satisfy assumptions one level at a time
                uint32_t next_lit = INVALID_LIT;
                while (decision_level() < assumptions.size()) {
                    uint32_t a = assumptions[decision_level()];
                    int8_t av = lit_val(a);
                    if (av > 0) {
                        // Already satisfied: push empty decision level to align assumption index
                        new_decision_level();
                    } else if (av < 0) {
                        // Conflict directly with assumption a! Extract exact UNSAT core!
                        analyze_final(lit_neg(a), out_core);
                        backtrack(0);
                        return SatStatus::UNSAT;
                    } else {
                        next_lit = a;
                        break;
                    }
                }

                if (next_lit == INVALID_LIT) {
                    uint32_t v = pick_branch_var();
                    if (v == INVALID_LIT) {
                        // Complete valid SAT model!
                        last_model_.assign(nvars_, 1);
                        for (uint32_t i = 0; i < nvars_; ++i) {
                            last_model_[i] = (val_[i] != 0) ? val_[i] : saved_phase_[i];
                        }
                        backtrack(0);
                        return SatStatus::SAT;
                    }
                    decisions_++;
                    next_lit = mk_lit(v, saved_phase_[v] < 0);
                }

                new_decision_level();
                enqueue(next_lit, REASON_NONE);
            }
        }
    }

    // Destructive Minimal Unsat Core (MUS) Shrinking: tracks tested essentials by literal value and stops cleanly on timeout
    std::vector<uint32_t> minimize_unsat_core(const std::vector<uint32_t>& initial_core, double budget_sec = 5.0) {
        const auto t0 = std::chrono::steady_clock::now();
        std::vector<uint32_t> mus = initial_core;
        std::sort(mus.begin(), mus.end());
        mus.erase(std::unique(mus.begin(), mus.end()), mus.end());
        std::unordered_set<uint32_t> essential;

        while (true) {
            double el = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
            if (el >= budget_sec) break;

            uint32_t candidate = INVALID_LIT;
            size_t cand_idx = 0;
            for (size_t i = 0; i < mus.size(); ++i) {
                if (essential.find(mus[i]) == essential.end()) {
                    candidate = mus[i];
                    cand_idx = i;
                    break;
                }
            }
            if (candidate == INVALID_LIT) break;

            std::vector<uint32_t> trial;
            trial.reserve(mus.size() - 1);
            for (size_t j = 0; j < mus.size(); ++j) {
                if (j != cand_idx) trial.push_back(mus[j]);
            }
            std::vector<uint32_t> sub_core;
            SatStatus st = solve_assumptions(trial, std::max(0.05, budget_sec - el), sub_core);
            if (st == SatStatus::UNSAT) {
                std::sort(sub_core.begin(), sub_core.end());
                sub_core.erase(std::unique(sub_core.begin(), sub_core.end()), sub_core.end());
                mus = std::move(sub_core); // Even smaller core found!
                std::unordered_set<uint32_t> active(mus.begin(), mus.end());
                for (auto it = essential.begin(); it != essential.end(); ) {
                    if (active.find(*it) == active.end()) it = essential.erase(it);
                    else ++it;
                }
            } else if (st == SatStatus::SAT) {
                essential.insert(candidate); // Proven essential to UNSAT
            } else {
                break; // Timeout: do NOT falsely mark untested literal as essential
            }
        }
        return mus;
    }

    // AllSAT: Enumerate up to max_models distinct solutions on projection variables
    std::vector<std::vector<int8_t>> enumerate_models(
        const std::vector<uint32_t>& proj_vars,
        size_t max_models,
        double time_limit_sec = 5.0
    ) {
        std::vector<std::vector<int8_t>> out;
        const auto t0 = std::chrono::steady_clock::now();
        std::vector<uint32_t> core;
        while (out.size() < max_models) {
            double rem = time_limit_sec - std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
            if (rem <= 0.01) break;
            SatStatus st = solve_assumptions({}, rem, core);
            if (st != SatStatus::SAT) break;
            out.push_back(last_model_);
            // Add blocking clause over proj_vars
            std::vector<uint32_t> blk;
            blk.reserve(proj_vars.size());
            for (uint32_t v : proj_vars) {
                if (v < last_model_.size()) {
                    blk.push_back(mk_lit(v, last_model_[v] > 0));
                }
            }
            if (blk.empty() || !add_clause(blk)) break;
        }
        return out;
    }

    const std::vector<int8_t>& last_model() const noexcept { return last_model_; }

    int8_t model_lit_val(uint32_t lit) const noexcept {
        uint32_t v = lit_var(lit);
        if (v >= last_model_.size()) return 0;
        int8_t mv = last_model_[v];
        return lit_sign(lit) ? static_cast<int8_t>(-mv) : mv;
    }

    // Export standalone DIMACS .cnf + clean-room verified .drat & .lrat proofs for UNSAT verdicts!
    bool verify_and_export_drat_proof(
        const std::string& cnf_path,
        const std::string& drat_path,
        size_t& out_steps,
        bool& out_lrat_verified
    ) const {
        out_steps = 0;
        out_lrat_verified = false;
        if (!drat_logging_ || !unsat_root_) return false;
        CnfFormula cnf;
        cnf.num_vars = nvars_;
        cnf.clauses = orig_clauses_log_;
        std::vector<rudra::sat_apex::DratStep> proof = drat_steps_log_;
        if (proof.empty() || !proof.back().lits.empty()) {
            proof.push_back({false, {}}); // terminal empty clause (0)
        }
        auto chk = rudra::sat_apex::DratProofChecker::verify(cnf, proof);
        if (!chk.verified) return false;
        out_steps = proof.size();
        if (!cnf_path.empty() && !rudra::sat_apex::DratProofChecker::export_dimacs_cnf(cnf, cnf_path)) return false;
        if (!drat_path.empty() && !rudra::sat_apex::DratProofChecker::export_drat_file(proof, drat_path)) return false;
        std::vector<rudra::sat_apex::LratStep> lrat;
        std::string lerr;
        if (rudra::sat_apex::DratProofChecker::synthesize_and_verify_lrat(cnf, proof, lrat, lerr)) {
            out_lrat_verified = true;
            if (!drat_path.empty()) {
                std::string lp = (drat_path.size() >= 5 && drat_path.substr(drat_path.size() - 5) == ".drat")
                    ? (drat_path.substr(0, drat_path.size() - 5) + ".lrat")
                    : (drat_path + ".lrat");
                if (!rudra::sat_apex::DratProofChecker::export_lrat_file(lrat, lp)) {
                    out_lrat_verified = false;
                }
            }
        }
        return true;
    }

private:
    bool drat_logging_ = false;
    std::vector<std::vector<uint32_t>> orig_clauses_log_;
    std::vector<rudra::sat_apex::DratStep> drat_steps_log_;
    struct Watcher { uint32_t blocker; uint32_t cref; };
    static constexpr uint32_t HDR_WORDS    = 2u;
    static constexpr uint32_t META_LEARNED = (1u << 16u);
    static constexpr uint32_t META_DELETED = (1u << 17u);
    static constexpr uint32_t META_USED    = (1u << 18u);
    static constexpr uint32_t BIN_CONFL    = 0xFFFFFFFEu;

    inline uint32_t  cl_size(uint32_t cref) const noexcept { return arena_[cref]; }
    inline uint32_t& cl_meta(uint32_t cref) noexcept { return arena_[cref + 1u]; }
    inline uint16_t  cl_lbd(uint32_t cref) const noexcept { return static_cast<uint16_t>(arena_[cref + 1u] & 0xFFFFu); }
    inline bool      cl_learned(uint32_t cref) const noexcept { return (arena_[cref + 1u] & META_LEARNED) != 0u; }
    inline bool      cl_deleted(uint32_t cref) const noexcept { return (arena_[cref + 1u] & META_DELETED) != 0u; }
    inline uint32_t* cl_lits(uint32_t cref) noexcept { return &arena_[cref + HDR_WORDS]; }
    inline const uint32_t* cl_lits(uint32_t cref) const noexcept { return &arena_[cref + HDR_WORDS]; }

    uint32_t nvars_ = 0;
    bool unsat_root_ = false;
    std::vector<uint32_t> arena_;
    std::vector<uint32_t> learnt_crefs_;
    std::vector<std::vector<Watcher>> watches_;
    std::vector<int8_t>   val_;
    std::vector<uint32_t> level_;
    std::vector<uint32_t> reason_;
    std::vector<int8_t>   saved_phase_;
    std::vector<int8_t>   last_model_;
    std::vector<uint32_t> trail_;
    std::vector<uint32_t> trail_lim_;
    size_t qhead_ = 0;

    std::vector<double>   activity_;
    double                var_inc_ = 1.0;
    std::vector<uint32_t> heap_;
    std::vector<int32_t>  heap_pos_;

    std::vector<uint32_t> seen_;
    uint32_t seen_stamp_ = 1;
    std::vector<uint32_t> lvl_seen_;
    uint32_t lvl_stamp_ = 1;
    std::vector<uint32_t> lock_stamp_vec_;
    uint32_t lock_stamp_ = 1;
    std::vector<uint32_t> min_buf_;
    std::vector<uint32_t> min_stack_;
    std::vector<uint32_t> learnt_buf_;

    uint32_t bin_confl_a_ = INVALID_LIT;
    uint32_t bin_confl_b_ = INVALID_LIT;
    uint64_t conflicts_ = 0, decisions_ = 0, propagations_ = 0;

    inline int8_t lit_val(uint32_t lit) const noexcept {
        int8_t v = val_[lit_var(lit)];
        return lit_sign(lit) ? static_cast<int8_t>(-v) : v;
    }
    inline uint32_t decision_level() const noexcept { return static_cast<uint32_t>(trail_lim_.size()); }
    inline void new_decision_level() { trail_lim_.push_back(static_cast<uint32_t>(trail_.size())); }

    static uint64_t luby_seq(uint64_t i) noexcept {
        uint64_t size = 1, seq = 0;
        while (size < i + 1) { seq++; size = 2 * size + 1; }
        while (size - 1 != i) {
            size = (size - 1) >> 1;
            seq--;
            if (i >= size) i -= size;
        }
        return 1ULL << seq;
    }

    inline bool heap_gt(uint32_t a, uint32_t b) const noexcept { return activity_[a] > activity_[b]; }
    void heap_sift_up(size_t i) {
        uint32_t v = heap_[i];
        while (i > 0) {
            size_t p = (i - 1) >> 1;
            if (!heap_gt(v, heap_[p])) break;
            heap_[i] = heap_[p]; heap_pos_[heap_[i]] = static_cast<int32_t>(i); i = p;
        }
        heap_[i] = v; heap_pos_[v] = static_cast<int32_t>(i);
    }
    void heap_sift_down(size_t i) {
        uint32_t v = heap_[i];
        const size_t n = heap_.size();
        while (true) {
            size_t l = (i << 1) + 1;
            if (l >= n) break;
            size_t r = l + 1;
            size_t b = (r < n && heap_gt(heap_[r], heap_[l])) ? r : l;
            if (!heap_gt(heap_[b], v)) break;
            heap_[i] = heap_[b]; heap_pos_[heap_[i]] = static_cast<int32_t>(i); i = b;
        }
        heap_[i] = v; heap_pos_[v] = static_cast<int32_t>(i);
    }
    void heap_insert(uint32_t v) {
        if (heap_pos_[v] >= 0) return;
        size_t i = heap_.size();
        heap_.push_back(v);
        heap_pos_[v] = static_cast<int32_t>(i);
        heap_sift_up(i);
    }
    uint32_t heap_pop() {
        uint32_t top = heap_[0], last = heap_.back();
        heap_.pop_back(); heap_pos_[top] = -1;
        if (!heap_.empty()) { heap_[0] = last; heap_pos_[last] = 0; heap_sift_down(0); }
        return top;
    }
    void var_bump(uint32_t v) {
        activity_[v] += var_inc_;
        if (activity_[v] > 1e100) {
            for (double& a : activity_) a *= 1e-100;
            var_inc_ *= 1e-100;
        }
        if (heap_pos_[v] >= 0) heap_sift_up(static_cast<size_t>(heap_pos_[v]));
    }

    uint32_t alloc_clause(const std::vector<uint32_t>& lits, bool learned, uint16_t lbd) {
        constexpr std::size_t kMaxArena = static_cast<std::size_t>(BINARY_TAG - HDR_WORDS);
        if (arena_.size() >= kMaxArena || lits.size() > (kMaxArena - arena_.size())) {
            throw std::overflow_error("IncrementalCdclSolver clause arena exceeded BINARY_TAG limit");
        }
        uint32_t cref = static_cast<uint32_t>(arena_.size());
        arena_.resize(cref + HDR_WORDS + lits.size());
        arena_[cref] = static_cast<uint32_t>(lits.size());
        arena_[cref + 1u] = static_cast<uint32_t>(lbd) | (learned ? META_LEARNED : 0u) | META_USED;
        std::memcpy(&arena_[cref + HDR_WORDS], lits.data(), lits.size() * sizeof(uint32_t));
        if (learned) learnt_crefs_.push_back(cref);
        return cref;
    }
    void add_binary_watch(uint32_t a, uint32_t b) {
        watches_[a].push_back({b, BINARY_TAG | b});
        watches_[b].push_back({a, BINARY_TAG | a});
    }
    void attach_clause(uint32_t cref) {
        const uint32_t* lits = cl_lits(cref);
        watches_[lits[0]].push_back({lits[1], cref});
        watches_[lits[1]].push_back({lits[0], cref});
    }

    inline bool enqueue(uint32_t lit, uint32_t r) {
        int8_t v = lit_val(lit);
        if (v > 0) return true;
        if (v < 0) return false;
        uint32_t var = lit_var(lit);
        val_[var] = lit_sign(lit) ? -1 : 1;
        saved_phase_[var] = val_[var];
        level_[var] = decision_level();
        reason_[var] = r;
        trail_.push_back(lit);
        return true;
    }

    void backtrack(uint32_t target_lvl) {
        if (decision_level() <= target_lvl) return;
        uint32_t cut = trail_lim_[target_lvl];
        for (size_t i = trail_.size(); i > cut; --i) {
            uint32_t v = lit_var(trail_[i - 1]);
            val_[v] = 0;
            reason_[v] = REASON_NONE;
            heap_insert(v);
        }
        trail_.resize(cut);
        trail_lim_.resize(target_lvl);
        qhead_ = cut;
    }

    uint32_t propagate() {
        while (qhead_ < trail_.size()) {
            uint32_t p = trail_[qhead_++];
            propagations_++;
            uint32_t false_lit = lit_neg(p);
            auto& ws = watches_[false_lit];
            size_t out_i = 0;
            const size_t n = ws.size();
            uint32_t confl = INVALID_CREF;

            for (size_t i = 0; i < n; ++i) {
                Watcher w = ws[i];
                if (lit_val(w.blocker) > 0) { ws[out_i++] = w; continue; }
                if (w.cref & BINARY_TAG) {
                    uint32_t other = w.cref & ~BINARY_TAG;
                    ws[out_i++] = w;
                    int8_t ov = lit_val(other);
                    if (ov < 0) {
                        bin_confl_a_ = false_lit; bin_confl_b_ = other;
                        confl = BIN_CONFL;
                        for (size_t rem = i + 1; rem < n; ++rem) ws[out_i++] = ws[rem];
                        break;
                    } else if (ov == 0) {
                        enqueue(other, REASON_BIN | false_lit);
                    }
                    continue;
                }
                uint32_t cref = w.cref;
                if (cl_deleted(cref)) continue;
                uint32_t* lits = cl_lits(cref);
                const uint32_t sz = cl_size(cref);
                if (lits[0] == false_lit) { lits[0] = lits[1]; lits[1] = false_lit; }
                uint32_t first = lits[0];
                int8_t fv = lit_val(first);
                if (fv > 0) { ws[out_i++] = {first, cref}; continue; }
                bool found = false;
                for (uint32_t k = 2; k < sz; ++k) {
                    if (lit_val(lits[k]) >= 0) {
                        lits[1] = lits[k]; lits[k] = false_lit;
                        watches_[lits[1]].push_back({first, cref});
                        found = true; break;
                    }
                }
                if (found) continue;
                ws[out_i++] = {first, cref};
                if (fv < 0) {
                    confl = cref;
                    for (size_t rem = i + 1; rem < n; ++rem) ws[out_i++] = ws[rem];
                    break;
                } else {
                    enqueue(first, cref);
                }
            }
            ws.resize(out_i);
            if (confl != INVALID_CREF) { qhead_ = trail_.size(); return confl; }
        }
        return INVALID_CREF;
    }

    uint32_t next_seen() {
        if (++seen_stamp_ == 0) { std::fill(seen_.begin(), seen_.end(), 0); seen_stamp_ = 1; }
        return seen_stamp_;
    }

    void analyze(uint32_t confl, std::vector<uint32_t>& out_learnt, uint32_t& out_bt, uint16_t& out_lbd) {
        out_learnt.clear();
        out_learnt.push_back(INVALID_LIT);
        const uint32_t st = next_seen();
        const uint32_t cur_lvl = decision_level();
        int path_c = 0;
        uint32_t p = INVALID_LIT;
        size_t idx = trail_.size();

        auto inspect = [&](uint32_t q) {
            uint32_t v = lit_var(q);
            if (seen_[v] != st && level_[v] > 0) {
                seen_[v] = st;
                var_bump(v);
                if (level_[v] >= cur_lvl) path_c++;
                else out_learnt.push_back(q);
            }
        };

        do {
            if (confl == BIN_CONFL) {
                inspect(bin_confl_a_); inspect(bin_confl_b_);
            } else if (confl & REASON_BIN) {
                inspect(confl & ~REASON_BIN);
            } else {
                const uint32_t* lits = cl_lits(confl);
                const uint32_t sz = cl_size(confl);
                if (cl_learned(confl)) cl_meta(confl) |= META_USED;
                for (uint32_t j = (p == INVALID_LIT ? 0u : 1u); j < sz; ++j) inspect(lits[j]);
            }
            while (idx > 0 && seen_[lit_var(trail_[--idx])] != st) {}
            p = trail_[idx];
            confl = reason_[lit_var(p)];
            path_c--;
        } while (path_c > 0);

        out_learnt[0] = lit_neg(p);

        // Recursive self-subsuming conflict clause minimization (strictly RUP-preserving!)
        if (out_learnt.size() > 1) {
            uint64_t abstract_lvls = 0ULL;
            for (size_t i = 1; i < out_learnt.size(); ++i) {
                uint32_t lv = level_[lit_var(out_learnt[i])];
                abstract_lvls |= (1ULL << (lv & 63u));
            }
            auto lit_redundant = [&](uint32_t lit) -> bool {
                min_stack_.clear();
                min_stack_.push_back(lit);
                size_t top_saved = min_buf_.size();
                while (!min_stack_.empty()) {
                    uint32_t cur = min_stack_.back();
                    min_stack_.pop_back();
                    uint32_t cv = lit_var(cur);
                    uint32_t r = reason_[cv];
                    if (r == REASON_NONE) {
                        for (size_t k = top_saved; k < min_buf_.size(); ++k) seen_[min_buf_[k]] = 0;
                        min_buf_.resize(top_saved);
                        return false;
                    }
                    auto push_ante = [&](uint32_t q) -> bool {
                        uint32_t qv = lit_var(q);
                        if (seen_[qv] == st || level_[qv] == 0) return true;
                        uint32_t qlv = level_[qv];
                        if (reason_[qv] != REASON_NONE && ((abstract_lvls & (1ULL << (qlv & 63u))) != 0ULL)) {
                            seen_[qv] = st;
                            min_buf_.push_back(qv);
                            min_stack_.push_back(q);
                            return true;
                        }
                        return false;
                    };
                    bool ok = true;
                    if (r & REASON_BIN) {
                        ok = push_ante(r & ~REASON_BIN);
                    } else {
                        const uint32_t* lits = cl_lits(r);
                        const uint32_t sz = cl_size(r);
                        for (uint32_t j = 1; j < sz; ++j) {
                            if (!push_ante(lits[j])) { ok = false; break; }
                        }
                    }
                    if (!ok) {
                        for (size_t k = top_saved; k < min_buf_.size(); ++k) seen_[min_buf_[k]] = 0;
                        min_buf_.resize(top_saved);
                        return false;
                    }
                }
                return true;
            };
            min_buf_.clear();
            size_t j = 1;
            for (size_t i = 1; i < out_learnt.size(); ++i) {
                uint32_t q = out_learnt[i];
                if (reason_[lit_var(q)] == REASON_NONE || !lit_redundant(q)) {
                    out_learnt[j++] = q;
                }
            }
            out_learnt.resize(j);
        }

        if (out_learnt.size() == 1) {
            out_bt = 0; out_lbd = 1;
        } else {
            size_t mi = 1;
            uint32_t ml = level_[lit_var(out_learnt[1])];
            for (size_t i = 2; i < out_learnt.size(); ++i) {
                uint32_t lv = level_[lit_var(out_learnt[i])];
                if (lv > ml) { ml = lv; mi = i; }
            }
            std::swap(out_learnt[1], out_learnt[mi]);
            out_bt = ml;
            if (++lvl_stamp_ == 0) { std::fill(lvl_seen_.begin(), lvl_seen_.end(), 0); lvl_stamp_ = 1; }
            uint16_t lbd = 0;
            for (uint32_t l : out_learnt) {
                uint32_t lv = level_[lit_var(l)];
                if (lv >= lvl_seen_.size()) lvl_seen_.resize(lv + 64u, 0);
                if (lvl_seen_[lv] != lvl_stamp_) { lvl_seen_[lv] = lvl_stamp_; lbd++; }
            }
            out_lbd = std::max<uint16_t>(1, lbd);
        }
    }

    // Exact Assumption Unsat Core Extraction: traces conflicting literal back to decision assumptions
    void analyze_final(uint32_t confl_true_lit, std::vector<uint32_t>& out_core) {
        out_core.clear();
        // confl_true_lit is currently TRUE on trail, contradicting assumption lit_neg(confl_true_lit)
        out_core.push_back(lit_neg(confl_true_lit));
        if (level_[lit_var(confl_true_lit)] == 0) return; // contradicted by root clauses alone

        const uint32_t st = next_seen();
        seen_[lit_var(confl_true_lit)] = st;
        const size_t root_end = trail_lim_.empty() ? 0 : trail_lim_[0];

        for (size_t i = trail_.size(); i > root_end; --i) {
            uint32_t l = trail_[i - 1];
            uint32_t v = lit_var(l);
            if (seen_[v] != st) continue;
            uint32_t r = reason_[v];
            if (r == REASON_NONE) {
                out_core.push_back(l);
            } else if (r & REASON_BIN) {
                uint32_t ov = lit_var(r & ~REASON_BIN);
                if (level_[ov] > 0) seen_[ov] = st;
            } else {
                const uint32_t* lits = cl_lits(r);
                const uint32_t sz = cl_size(r);
                for (uint32_t j = 1; j < sz; ++j) {
                    uint32_t ov = lit_var(lits[j]);
                    if (level_[ov] > 0) seen_[ov] = st;
                }
            }
        }
    }

    uint32_t pick_branch_var() {
        while (!heap_.empty()) {
            uint32_t v = heap_pop();
            if (val_[v] == 0) return v;
        }
        for (uint32_t v = 0; v < nvars_; ++v) if (val_[v] == 0) return v;
        return INVALID_LIT;
    }

    void reduce_db() {
        // Lock clauses currently used as reasons on trail using O(1) stamp array (zero heap alloc!)
        if (++lock_stamp_ == 0) {
            std::fill(lock_stamp_vec_.begin(), lock_stamp_vec_.end(), 0u);
            lock_stamp_ = 1u;
        }
        if (lock_stamp_vec_.size() < arena_.size()) {
            lock_stamp_vec_.resize(arena_.size(), 0u);
        }
        for (uint32_t l : trail_) {
            uint32_t r = reason_[lit_var(l)];
            if (r != REASON_NONE && !(r & REASON_BIN) && r < lock_stamp_vec_.size()) {
                lock_stamp_vec_[r] = lock_stamp_;
            }
        }
        std::vector<uint32_t> cand;
        size_t keep = 0;
        for (uint32_t cref : learnt_crefs_) {
            if (cl_deleted(cref)) continue;
            bool is_locked = (cref < lock_stamp_vec_.size() && lock_stamp_vec_[cref] == lock_stamp_);
            if (cl_lbd(cref) <= 2 || is_locked) {
                learnt_crefs_[keep++] = cref;
            } else if (cl_lbd(cref) <= 6 && (cl_meta(cref) & META_USED)) {
                cl_meta(cref) &= ~META_USED;
                learnt_crefs_[keep++] = cref;
            } else {
                cand.push_back(cref);
            }
        }
        learnt_crefs_.resize(keep);
        std::sort(cand.begin(), cand.end(), [&](uint32_t a, uint32_t b) {
            uint16_t la = cl_lbd(a), lb = cl_lbd(b);
            if (la != lb) return la < lb;
            return cl_size(a) < cl_size(b);
        });
        size_t half = cand.size() / 2;
        for (size_t i = 0; i < half; ++i) learnt_crefs_.push_back(cand[i]);
        for (size_t i = half; i < cand.size(); ++i) cl_meta(cand[i]) |= META_DELETED;
    }
};

// ============================================================================
// 2. CORE-GUIDED WEIGHTED PARTIAL MAXSAT ENGINE (RC2 / OLL + TOTALIZER)
// ============================================================================
struct SoftClause {
    uint64_t weight = 1;
    std::vector<uint32_t> lits;
};

struct WcnfFormula {
    uint32_t num_vars = 0;
    std::vector<std::vector<uint32_t>> hard_clauses;
    std::vector<SoftClause> soft_clauses;
    std::string source_name = "inline.wcnf";

    bool verify_solution(const std::vector<int8_t>& model, size_t& hard_unsat, uint64_t& exact_cost) const {
        hard_unsat = 0;
        exact_cost = 0;
        auto cl_sat = [&](const std::vector<uint32_t>& cl) -> bool {
            for (uint32_t l : cl) {
                uint32_t v = lit_var(l);
                int8_t mv = (v < model.size()) ? model[v] : 0;
                if ((lit_sign(l) && mv < 0) || (!lit_sign(l) && mv > 0)) return true;
            }
            return false;
        };
        constexpr uint64_t MAXU = std::numeric_limits<uint64_t>::max();
        for (const auto& hc : hard_clauses) if (!cl_sat(hc)) hard_unsat++;
        for (const auto& sc : soft_clauses) {
            if (!cl_sat(sc.lits)) {
                exact_cost = (exact_cost > MAXU - sc.weight) ? MAXU : (exact_cost + sc.weight);
            }
        }
        return hard_unsat == 0;
    }
};

inline bool load_wcnf_file(const std::string& path, WcnfFormula& out, std::string& err) {
    out = WcnfFormula{};
    out.source_name = path;

    std::string raw;
    bool is_gz = (path.size() > 3 && path.compare(path.size() - 3, 3, ".gz") == 0);
    if (is_gz) {
        if (!rudra::sat_apex::detail::decompress_gz_safe(path, raw, err)) return false;
    } else {
        std::ifstream fin(path);
        if (!fin.is_open()) { err = "Cannot open WCNF file: " + path; return false; }
        std::ostringstream ss; ss << fin.rdbuf(); raw = ss.str();
    }

    std::istringstream in(raw);
    std::string line;
    uint64_t top_weight = std::numeric_limits<uint64_t>::max();
    uint32_t max_var = 0;

    while (std::getline(in, line)) {
        std::istringstream ls(line);
        std::string first;
        if (!(ls >> first)) continue;
        if (first == "c" || first == "%") continue;
        if (first == "p") {
            std::string fmt;
            uint32_t nv = 0; size_t nc = 0; uint64_t top = 0;
            if (ls >> fmt >> nv >> nc) {
                out.num_vars = nv;
                if (ls >> top) top_weight = top;
            }
            continue;
        }
        bool is_hard = false;
        uint64_t w = 0;
        if (first == "h" || first == "H") {
            is_hard = true;
        } else {
            try { w = std::stoull(first); } catch (...) { continue; }
            if (w >= top_weight) is_hard = true;
        }
        std::vector<uint32_t> cl;
        std::string tok;
        while (ls >> tok) {
            int d = 0;
            if (!rudra::sat_apex::parse_dimacs_int(tok, d)) {
                err = "Invalid DIMACS literal token '" + tok + "' in WCNF file: " + path;
                return false;
            }
            if (d == 0) break;
            uint32_t v = static_cast<uint32_t>(d > 0 ? d : -d);
            if (v > max_var) max_var = v;
            cl.push_back(dimacs_to_lit(d));
        }
        if (is_hard) out.hard_clauses.push_back(std::move(cl));
        else if (w > 0) out.soft_clauses.push_back({w, std::move(cl)});
    }
    out.num_vars = std::max(out.num_vars, max_var);
    if (out.hard_clauses.empty() && out.soft_clauses.empty()) {
        err = "Empty or invalid WCNF file: " + path;
        return false;
    }
    return true;
}

struct MaxSatReport {
    bool optimal_proven = false;
    bool hard_infeasible = false;
    bool timed_out = false;
    bool cost_verified = false;
    uint64_t optimal_cost = 0;
    uint64_t lower_bound = 0;
    uint64_t total_soft_weight = 0;
    size_t hard_clauses = 0;
    size_t soft_clauses = 0;
    size_t cores_found = 0;
    size_t totalizers_built = 0;
    double elapsed_ms = 0.0;
    std::vector<int8_t> model;
    std::string sha256_seal;
};

class Rc2MaxSatEngine {
public:
    static inline uint64_t sat_add(uint64_t a, uint64_t b) noexcept {
        constexpr uint64_t MAXU = std::numeric_limits<uint64_t>::max();
        return (a > MAXU - b) ? MAXU : (a + b);
    }

    static MaxSatReport solve(const WcnfFormula& wf, double time_limit_sec = 15.0) {
        const auto t0 = std::chrono::steady_clock::now();
        MaxSatReport rep;
        rep.hard_clauses = wf.hard_clauses.size();
        rep.soft_clauses = wf.soft_clauses.size();
        for (const auto& sc : wf.soft_clauses) rep.total_soft_weight = sat_add(rep.total_soft_weight, sc.weight);

        IncrementalCdclSolver solver;
        solver.reset(wf.num_vars);

        for (const auto& hc : wf.hard_clauses) {
            if (!solver.add_clause(hc)) {
                rep.hard_infeasible = true;
                finalize(rep, t0);
                return rep;
            }
        }

        // Check hard satisfiability alone first (and save initial verified incumbent!)
        std::vector<uint32_t> core;
        SatStatus init_st = solver.solve_assumptions({}, time_limit_sec, core);
        if (init_st == SatStatus::UNSAT) {
            rep.hard_infeasible = true;
            finalize(rep, t0);
            return rep;
        }
        if (init_st == SatStatus::UNKNOWN_TIMEOUT) {
            rep.timed_out = true;
            finalize(rep, t0);
            return rep;
        }

        uint64_t best_cost = std::numeric_limits<uint64_t>::max();
        auto update_incumbent = [&](const std::vector<int8_t>& raw_model) {
            std::vector<int8_t> m = raw_model;
            m.resize(wf.num_vars, -1);
            size_t h_unsat = 0;
            uint64_t exact_c = 0;
            if (wf.verify_solution(m, h_unsat, exact_c) && exact_c < best_cost) {
                best_cost = exact_c;
                rep.optimal_cost = exact_c;
                rep.model = std::move(m);
            }
        };
        update_incumbent(solver.last_model());

        // Totalizer registry for RC2 / OLL lazy cardinality bounds
        struct Totalizer {
            std::vector<uint32_t> outputs; // outputs[k] == true iff >= (k+1) inputs are true
        };
        std::vector<Totalizer> totalizers;

        // Build unary Totalizer tree: returns output literals o[0..n-1]
        std::function<std::vector<uint32_t>(const std::vector<uint32_t>&)> build_tot =
            [&](const std::vector<uint32_t>& in) -> std::vector<uint32_t> {
                if (in.size() <= 1) return in;
                size_t mid = in.size() / 2;
                std::vector<uint32_t> left(in.begin(), in.begin() + mid);
                std::vector<uint32_t> right(in.begin() + mid, in.end());
                auto lo = build_tot(left);
                auto ro = build_tot(right);
                std::vector<uint32_t> out(lo.size() + ro.size());
                for (size_t k = 0; k < out.size(); ++k) out[k] = mk_lit(solver.new_var(), false);
                for (size_t i = 0; i <= lo.size(); ++i) {
                    for (size_t j = 0; j <= ro.size(); ++j) {
                        if (i == 0 && j == 0) continue;
                        uint32_t o = out[i + j - 1];
                        if (i == 0) solver.add_clause({lit_neg(ro[j - 1]), o});
                        else if (j == 0) solver.add_clause({lit_neg(lo[i - 1]), o});
                        else solver.add_clause({lit_neg(lo[i - 1]), lit_neg(ro[j - 1]), o});
                    }
                }
                return out;
            };

        // Active assumption map: assumption_lit -> {weight, tot_id (-1 if soft), bound_idx}
        struct AssumpInfo {
            uint64_t weight = 0;
            int32_t  tot_id = -1;
            size_t   bound_idx = 0;
        };
        std::unordered_map<uint32_t, AssumpInfo> active;

        bool lb_overflow = false;
        auto checked_add_lb = [&](uint64_t delta) {
            constexpr uint64_t MAXU = std::numeric_limits<uint64_t>::max();
            if (rep.lower_bound > MAXU - delta) {
                lb_overflow = true;
                rep.lower_bound = MAXU;
            } else {
                rep.lower_bound += delta;
            }
        };

        for (const auto& sc : wf.soft_clauses) {
            if (sc.weight == 0) continue;
            if (sc.lits.empty()) {
                checked_add_lb(sc.weight);
                continue;
            }
            uint32_t assum = INVALID_LIT;
            if (sc.lits.size() == 1) {
                assum = sc.lits[0];
            } else {
                // Check if clause is already a tautology
                std::vector<uint32_t> sorted = sc.lits;
                std::sort(sorted.begin(), sorted.end());
                bool taut = false;
                for (size_t i = 0; i + 1 < sorted.size(); ++i) {
                    if (sorted[i] == lit_neg(sorted[i + 1])) { taut = true; break; }
                }
                if (taut) continue;
                uint32_t sel_v = solver.new_var();
                uint32_t sel_pos = mk_lit(sel_v, false);
                std::vector<uint32_t> relaxed = sc.lits;
                relaxed.push_back(sel_pos);
                solver.add_clause(relaxed);
                assum = lit_neg(sel_pos);
            }
            auto it = active.find(assum);
            if (it != active.end()) it->second.weight = sat_add(it->second.weight, sc.weight);
            else active[assum] = {sc.weight, -1, 0};
        }

        // O(1) Complementary Soft Unit Pre-Cancellation: (x, w1) & (~x, w2) => pay min(w1, w2) immediately!
        std::vector<uint32_t> unit_keys;
        unit_keys.reserve(active.size());
        for (const auto& kv : active) unit_keys.push_back(kv.first);
        for (uint32_t a : unit_keys) {
            auto ita = active.find(a);
            if (ita == active.end() || ita->second.weight == 0) continue;
            auto itn = active.find(lit_neg(a));
            if (itn == active.end() || itn->second.weight == 0) continue;
            uint64_t cancel = std::min(ita->second.weight, itn->second.weight);
            checked_add_lb(cancel);
            ita->second.weight -= cancel;
            itn->second.weight -= cancel;
            if (ita->second.weight == 0) active.erase(ita);
            if (itn->second.weight == 0) active.erase(itn);
        }

        // True RC2 Weight Stratification Threshold
        uint64_t max_w = 0;
        for (const auto& kv : active) max_w = std::max(max_w, kv.second.weight);
        uint64_t weight_thresh = max_w;

        // Stratified RC2 / OLL Core-Guided Main Loop
        while (true) {
            if (!lb_overflow && best_cost <= rep.lower_bound) {
                size_t h_unsat = 0;
                uint64_t exact_c = 0;
                bool ok = wf.verify_solution(rep.model, h_unsat, exact_c);
                rep.optimal_cost = exact_c;
                rep.optimal_proven = ok && (exact_c <= rep.lower_bound);
                rep.cost_verified = rep.optimal_proven;
                break;
            }
            double rem = time_limit_sec - std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
            if (rem <= 0.01) { rep.timed_out = true; break; }

            // Collect assumptions at or above current stratification threshold
            std::vector<uint32_t> assum_list;
            assum_list.reserve(active.size());
            uint64_t next_lower_w = 0;
            for (const auto& [a, info] : active) {
                if (info.weight == 0) continue;
                if (info.weight >= weight_thresh) assum_list.push_back(a);
                else next_lower_w = std::max(next_lower_w, info.weight);
            }
            std::sort(assum_list.begin(), assum_list.end(), [&](uint32_t a, uint32_t b) {
                return active[a].weight > active[b].weight;
            });

            core.clear();
            SatStatus st = solver.solve_assumptions(assum_list, rem, core);
            if (st == SatStatus::UNKNOWN_TIMEOUT) { rep.timed_out = true; break; }

            if (st == SatStatus::SAT) {
                update_incumbent(solver.last_model());
                if ((!lb_overflow && best_cost <= rep.lower_bound) || next_lower_w == 0) {
                    size_t h_unsat = 0;
                    uint64_t exact_c = 0;
                    bool ok = wf.verify_solution(rep.model, h_unsat, exact_c);
                    rep.optimal_cost = exact_c;
                    rep.optimal_proven = !lb_overflow && ok && (exact_c == rep.lower_bound);
                    rep.cost_verified = rep.optimal_proven;
                    break;
                }
                // Step stratification threshold cleanly down to exact next weight tier (RC2)
                weight_thresh = (next_lower_w > 0) ? next_lower_w : 1;
                continue;
            }

            if (core.empty()) {
                rep.hard_infeasible = true;
                break;
            }

            // Deduplicate core literals
            std::sort(core.begin(), core.end());
            size_t cw = 0;
            for (size_t i = 0; i < core.size(); ++i) if (cw == 0 || core[i] != core[cw - 1]) core[cw++] = core[i];
            core.resize(cw);

            // Fast destructive core minimization for non-trivial cores (shrinks Totalizer size!)
            if (core.size() > 1 && core.size() <= 24) {
                double rem_min = std::min(0.15, std::max(0.02, rem * 0.1));
                auto shrunk = solver.minimize_unsat_core(core, rem_min);
                if (solver.is_root_unsat()) {
                    core.clear();
                } else if (!shrunk.empty() && shrunk.size() < core.size()) {
                    std::sort(shrunk.begin(), shrunk.end());
                    size_t sw = 0;
                    for (size_t i = 0; i < shrunk.size(); ++i) if (sw == 0 || shrunk[i] != shrunk[sw - 1]) shrunk[sw++] = shrunk[i];
                    shrunk.resize(sw);
                    core = std::move(shrunk);
                }
                if (core.empty()) { rep.hard_infeasible = true; break; }
            }

            rep.cores_found++;
            uint64_t min_w = std::numeric_limits<uint64_t>::max();
            for (uint32_t a : core) {
                auto it = active.find(a);
                if (it != active.end() && it->second.weight > 0) {
                    min_w = std::min(min_w, it->second.weight);
                }
            }
            if (min_w == std::numeric_limits<uint64_t>::max()) {
                rep.hard_infeasible = true;
                break;
            }
            checked_add_lb(min_w);

            // Size-1 core hardening: literal a is strictly impossible under hard clauses -> assert ~a permanently!
            if (core.size() == 1) {
                solver.add_clause({lit_neg(core[0])});
            }

            // Relax core assumptions & lazily advance any Totalizer bounds in the core
            std::vector<uint32_t> tot_inputs;
            tot_inputs.reserve(core.size());
            for (uint32_t a : core) {
                auto it = active.find(a);
                if (it == active.end()) continue;
                it->second.weight -= min_w;
                int32_t tid = it->second.tot_id;
                size_t bidx = it->second.bound_idx;
                if (it->second.weight == 0) active.erase(it);

                // If a came from a Totalizer bound (~out[bidx]), lazily advance to ~out[bidx+1]!
                if (tid >= 0) {
                    const auto& tot = totalizers[static_cast<size_t>(tid)];
                    if (bidx + 1 < tot.outputs.size()) {
                        uint32_t next_a = lit_neg(tot.outputs[bidx + 1]);
                        auto nit = active.find(next_a);
                        if (nit != active.end()) nit->second.weight = sat_add(nit->second.weight, min_w);
                        else active[next_a] = {min_w, tid, bidx + 1};
                    }
                }
                tot_inputs.push_back(lit_neg(a)); // violation indicator literal
            }

            if (tot_inputs.size() > 1) {
                auto outs = build_tot(tot_inputs);
                int32_t tid = static_cast<int32_t>(totalizers.size());
                totalizers.push_back({outs});
                rep.totalizers_built++;
                // At least 1 violation is paid via lower_bound += min_w; now assume ~outs[1] (<= 1 violation)!
                uint32_t next_a = lit_neg(outs[1]);
                auto nit = active.find(next_a);
                if (nit != active.end()) nit->second.weight = sat_add(nit->second.weight, min_w);
                else active[next_a] = {min_w, tid, 1};
            }
        }

        // Preserve verified incumbent cost on timeout
        if (rep.timed_out && best_cost < std::numeric_limits<uint64_t>::max()) {
            size_t h_unsat = 0;
            uint64_t exact_c = 0;
            bool ok = wf.verify_solution(rep.model, h_unsat, exact_c);
            rep.optimal_cost = exact_c;
            rep.cost_verified = !lb_overflow && ok && (exact_c == rep.lower_bound);
            if (rep.cost_verified) rep.optimal_proven = true;
        }

        finalize(rep, t0);
        return rep;
    }

private:
    static void finalize(MaxSatReport& rep, const std::chrono::steady_clock::time_point& t0) {
        rep.elapsed_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        rudra::sovereign::Sha256 h;
        std::ostringstream ss;
        ss << "RUDRA_MAXSAT_RC2|" << rep.optimal_proven << "|" << rep.optimal_cost
           << "|" << rep.lower_bound << "|" << rep.cores_found;
        std::string s = ss.str();
        h.update(reinterpret_cast<const uint8_t*>(s.data()), s.size());
        rep.sha256_seal = h.hexdigest();
    }
};

// ============================================================================
// 3. HARDWARE AIGER (.aig / .aag) BMC + EXACT k-INDUCTION SAFETY PROVER
// ============================================================================
struct AigerLatch {
    uint32_t lit = 0;      // even AIGER literal (2*v)
    uint32_t next_lit = 0; // next-state literal
    int8_t   init = 0;     // 0=false, 1=true, -1=unconstrained (X)
};

struct AigerAnd {
    uint32_t lhs = 0;
    uint32_t rhs0 = 0;
    uint32_t rhs1 = 0;
};

struct AigerCircuit {
    uint32_t M = 0, I = 0, L = 0, O = 0, A = 0, B = 0, C = 0;
    std::vector<uint32_t> inputs;
    std::vector<AigerLatch> latches;
    std::vector<uint32_t> outputs;
    std::vector<uint32_t> bads;
    std::vector<uint32_t> constraints;
    std::vector<AigerAnd> ands;
    std::string source_name;

    std::vector<uint32_t> active_bad_lits() const {
        return !bads.empty() ? bads : outputs;
    }

    // Cycle-accurate clean-room hardware simulator to independently verify any BMC counterexample!
    bool simulate_counterexample(
        const std::vector<std::vector<uint8_t>>& input_trace,
        const std::vector<uint8_t>& init_latch_vals,
        int& bad_hit_cycle_out
    ) const {
        bad_hit_cycle_out = -1;
        std::vector<uint8_t> val(M + 1u, 0u);
        auto eval_lit = [&](uint32_t alit) -> uint8_t {
            if (alit == 0) return 0u;
            if (alit == 1) return 1u;
            uint8_t v = val[alit >> 1u];
            return (alit & 1u) ? static_cast<uint8_t>(v ^ 1u) : v;
        };

        std::vector<uint8_t> latch_state(L, 0u);
        for (size_t i = 0; i < L; ++i) {
            if (latches[i].init == 0) latch_state[i] = 0u;
            else if (latches[i].init == 1) latch_state[i] = 1u;
            else latch_state[i] = (i < init_latch_vals.size() ? init_latch_vals[i] : 0u);
        }

        const auto bad_list = active_bad_lits();
        for (size_t cyc = 0; cyc < input_trace.size(); ++cyc) {
            for (size_t i = 0; i < I && i < input_trace[cyc].size(); ++i) {
                val[inputs[i] >> 1u] = input_trace[cyc][i] ? 1u : 0u;
            }
            for (size_t i = 0; i < L; ++i) {
                val[latches[i].lit >> 1u] = latch_state[i];
            }
            for (const auto& g : ands) {
                val[g.lhs >> 1u] = static_cast<uint8_t>(eval_lit(g.rhs0) & eval_lit(g.rhs1));
            }
            for (uint32_t cl : constraints) {
                if (eval_lit(cl) == 0u) return false; // environment constraint violated
            }
            for (uint32_t bl : bad_list) {
                if (eval_lit(bl) == 1u) {
                    bad_hit_cycle_out = static_cast<int>(cyc);
                    return true;
                }
            }
            std::vector<uint8_t> next_state(L, 0u);
            for (size_t i = 0; i < L; ++i) next_state[i] = eval_lit(latches[i].next_lit);
            latch_state = std::move(next_state);
        }
        return false;
    }
};

inline bool load_aiger_file(const std::string& path, AigerCircuit& out, std::string& err) {
    out = AigerCircuit{};
    out.source_name = path;
    std::ifstream fin(path, std::ios::binary);
    if (!fin.is_open()) { err = "Cannot open AIGER file: " + path; return false; }

    std::string header;
    if (!std::getline(fin, header)) { err = "Empty AIGER file"; return false; }
    if (!header.empty() && header.back() == '\r') header.pop_back();

    std::istringstream hs(header);
    std::string magic;
    if (!(hs >> magic >> out.M >> out.I >> out.L >> out.O >> out.A)) {
        err = "Invalid AIGER header: " + header;
        return false;
    }
    uint32_t J = 0, F = 0;
    hs >> out.B;
    hs >> out.C;
    hs >> J;
    hs >> F;

    bool is_binary = (magic == "aig");
    if (!is_binary && magic != "aag") {
        err = "Unsupported AIGER magic (expected 'aig' or 'aag'): " + magic;
        return false;
    }
    if (J > 0 || F > 0) {
        err = "AIGER 1.9 justice/fairness properties (J=" + std::to_string(J) + ", F=" + std::to_string(F) + ") are not supported";
        return false;
    }
    if (out.M >= (1u << 26u)) {
        err = "AIGER max variable index M exceeds safety cap";
        return false;
    }
    if (is_binary && static_cast<uint64_t>(out.I) + out.L + out.A > out.M) {
        err = "Invalid binary AIGER header: I + L + A > M";
        return false;
    }

    auto read_line_toks = [&](std::vector<uint32_t>& toks) -> bool {
        toks.clear();
        std::string ln;
        if (!std::getline(fin, ln)) return false;
        std::istringstream ss(ln);
        uint32_t x = 0;
        while (ss >> x) toks.push_back(x);
        return !toks.empty();
    };

    std::vector<uint32_t> toks;
    if (is_binary) {
        for (uint32_t i = 0; i < out.I; ++i) out.inputs.push_back(2u * (i + 1u));
        for (uint32_t i = 0; i < out.L; ++i) {
            if (!read_line_toks(toks)) { err = "Truncated AIGER binary latches"; return false; }
            AigerLatch lt;
            lt.lit = 2u * (out.I + i + 1u);
            lt.next_lit = toks[0];
            if (toks.size() >= 2) {
                lt.init = (toks[1] == 0u) ? 0 : (toks[1] == 1u ? 1 : -1);
            } else {
                lt.init = 0;
            }
            out.latches.push_back(lt);
        }
        for (uint32_t i = 0; i < out.O; ++i) {
            if (!read_line_toks(toks)) { err = "Truncated AIGER outputs"; return false; }
            out.outputs.push_back(toks[0]);
        }
        for (uint32_t i = 0; i < out.B; ++i) {
            if (!read_line_toks(toks)) { err = "Truncated AIGER bad states"; return false; }
            out.bads.push_back(toks[0]);
        }
        for (uint32_t i = 0; i < out.C; ++i) {
            if (!read_line_toks(toks)) { err = "Truncated AIGER constraints"; return false; }
            out.constraints.push_back(toks[0]);
        }
        // Decode unsigned LEB128 delta-encoded AND gates
        auto read_uvarint = [&](uint32_t& val) -> bool {
            val = 0;
            uint32_t shift = 0;
            while (true) {
                int c = fin.get();
                if (c == EOF) return false;
                uint32_t b = static_cast<uint32_t>(c);
                if (shift == 28u && (b & 0x70u) != 0u) return false;
                val |= ((b & 0x7Fu) << shift);
                if ((b & 0x80u) == 0u) return true;
                shift += 7u;
                if (shift >= 35u) return false;
            }
        };
        for (uint32_t i = 0; i < out.A; ++i) {
            uint32_t lhs = 2u * (out.I + out.L + i + 1u);
            uint32_t d0 = 0, d1 = 0;
            if (!read_uvarint(d0) || !read_uvarint(d1)) {
                err = "Truncated AIGER binary AND delta stream";
                return false;
            }
            if (d0 > lhs) { err = "Invalid AIGER binary delta0 (underflow)"; return false; }
            uint32_t rhs0 = lhs - d0;
            if (d1 > rhs0) { err = "Invalid AIGER binary delta1 (underflow)"; return false; }
            uint32_t rhs1 = rhs0 - d1;
            out.ands.push_back({lhs, rhs0, rhs1});
        }
    } else {
        for (uint32_t i = 0; i < out.I; ++i) {
            if (!read_line_toks(toks)) { err = "Truncated AAG inputs"; return false; }
            out.inputs.push_back(toks[0]);
        }
        for (uint32_t i = 0; i < out.L; ++i) {
            if (!read_line_toks(toks) || toks.size() < 2) { err = "Truncated AAG latches"; return false; }
            AigerLatch lt;
            lt.lit = toks[0];
            lt.next_lit = toks[1];
            if (toks.size() >= 3) lt.init = (toks[2] == 0u) ? 0 : (toks[2] == 1u ? 1 : -1);
            else lt.init = 0;
            out.latches.push_back(lt);
        }
        for (uint32_t i = 0; i < out.O; ++i) {
            if (!read_line_toks(toks)) { err = "Truncated AAG outputs"; return false; }
            out.outputs.push_back(toks[0]);
        }
        for (uint32_t i = 0; i < out.B; ++i) {
            if (!read_line_toks(toks)) { err = "Truncated AAG bads"; return false; }
            out.bads.push_back(toks[0]);
        }
        for (uint32_t i = 0; i < out.C; ++i) {
            if (!read_line_toks(toks)) { err = "Truncated AAG constraints"; return false; }
            out.constraints.push_back(toks[0]);
        }
        for (uint32_t i = 0; i < out.A; ++i) {
            if (!read_line_toks(toks) || toks.size() < 3) { err = "Truncated AAG AND gates"; return false; }
            out.ands.push_back({toks[0], toks[1], toks[2]});
        }
    }
    return true;
}

struct AigerVerifyReport {
    std::string status = "BOUNDED_SAFE"; // BUG_COUNTEREXAMPLE_FOUND | SAFETY_PROVEN_K_INDUCTION | BOUNDED_SAFE
    int depth_reached = 0;
    int counterexample_cycle = -1;
    bool sim_verified = false;
    bool k_induction_proven = false;
    bool simple_path_used = false;
    size_t coi_gates_pruned = 0;
    bool drat_proof_verified = false;
    bool lrat_proof_verified = false;
    size_t drat_steps = 0;
    std::string cnf_proof_path;
    std::string drat_proof_path;
    std::vector<std::vector<uint8_t>> cex_inputs;
    double elapsed_ms = 0.0;
    std::string sha256_seal;
};

class AigerBmcInductionEngine {
public:
    // Topologically sort AND gates (handles unsorted ASCII .aag files) and validate literal bounds
    static bool canonicalize_and_toposort(const AigerCircuit& src, AigerCircuit& dst, std::string& err) {
        dst = src;
        auto valid_lit = [&](uint32_t alit) -> bool {
            return (alit >> 1u) <= src.M;
        };
        auto valid_def_lit = [&](uint32_t alit) -> bool {
            return alit >= 2u && (alit & 1u) == 0u && (alit >> 1u) <= src.M;
        };
        if (src.M >= (1u << 26u)) { err = "AIGER max variable index M exceeds safety cap"; return false; }
        std::vector<uint8_t> var_kind(src.M + 1u, 0u); // 0=undef, 1=input, 2=latch, 3=and
        for (uint32_t il : src.inputs) {
            if (!valid_def_lit(il)) { err = "AIGER input literal invalid or out of bounds"; return false; }
            if (var_kind[il >> 1u] != 0u) { err = "AIGER duplicate input variable definition"; return false; }
            var_kind[il >> 1u] = 1u;
        }
        for (const auto& lt : src.latches) {
            if (!valid_def_lit(lt.lit) || !valid_lit(lt.next_lit)) { err = "AIGER latch literal invalid or out of bounds"; return false; }
            if (var_kind[lt.lit >> 1u] != 0u) { err = "AIGER duplicate/colliding latch variable definition"; return false; }
            var_kind[lt.lit >> 1u] = 2u;
        }
        for (uint32_t bl : src.active_bad_lits()) if (!valid_lit(bl)) { err = "AIGER bad/output literal out of bounds"; return false; }
        for (uint32_t cl : src.constraints) if (!valid_lit(cl)) { err = "AIGER constraint literal out of bounds"; return false; }
        for (const auto& g : src.ands) {
            if (!valid_def_lit(g.lhs) || !valid_lit(g.rhs0) || !valid_lit(g.rhs1)) {
                err = "AIGER AND gate literal invalid or out of bounds";
                return false;
            }
            if (var_kind[g.lhs >> 1u] != 0u) {
                err = "AIGER duplicate/colliding AND gate LHS variable definition";
                return false;
            }
            var_kind[g.lhs >> 1u] = 3u;
        }
        auto is_defined = [&](uint32_t alit) -> bool {
            return alit <= 1u || var_kind[alit >> 1u] != 0u;
        };
        for (const auto& lt : src.latches) {
            if (!is_defined(lt.next_lit)) {
                err = "AIGER latch next-state references undefined variable " + std::to_string(lt.next_lit >> 1u);
                return false;
            }
        }
        for (uint32_t bl : src.active_bad_lits()) {
            if (!is_defined(bl)) {
                err = "AIGER bad/output property references undefined variable " + std::to_string(bl >> 1u);
                return false;
            }
        }
        for (uint32_t cl : src.constraints) {
            if (!is_defined(cl)) {
                err = "AIGER constraint references undefined variable " + std::to_string(cl >> 1u);
                return false;
            }
        }
        for (const auto& g : src.ands) {
            if (!is_defined(g.rhs0) || !is_defined(g.rhs1)) {
                err = "AIGER AND gate references undefined variable";
                return false;
            }
        }
        if (src.ands.empty()) return true;

        // Check if already topologically ordered (common fast path for binary .aig)
        std::vector<int32_t> def_gate(src.M + 1u, -1);
        for (size_t i = 0; i < src.ands.size(); ++i) {
            def_gate[src.ands[i].lhs >> 1u] = static_cast<int32_t>(i);
        }
        bool already_sorted = true;
        for (size_t i = 0; i < src.ands.size(); ++i) {
            int32_t d0 = def_gate[src.ands[i].rhs0 >> 1u];
            int32_t d1 = def_gate[src.ands[i].rhs1 >> 1u];
            if ((d0 >= static_cast<int32_t>(i)) || (d1 >= static_cast<int32_t>(i))) {
                already_sorted = false;
                break;
            }
        }
        if (already_sorted) return true;

        // Iterative DFS topological sort (rejects combinational cycles!)
        std::vector<uint8_t> color(src.ands.size(), 0u); // 0=unvisited, 1=visiting, 2=done
        std::vector<AigerAnd> sorted;
        sorted.reserve(src.ands.size());
        std::vector<std::pair<size_t, uint8_t>> stk;
        for (size_t i = 0; i < src.ands.size(); ++i) {
            if (color[i] != 0u) continue;
            stk.emplace_back(i, 0u);
            while (!stk.empty()) {
                auto& [gi, stage] = stk.back();
                if (stage == 0u) {
                    if (color[gi] == 2u) { stk.pop_back(); continue; }
                    if (color[gi] == 1u) { err = "Combinational cycle detected in AIGER AND gates"; return false; }
                    color[gi] = 1u;
                    stage = 1u;
                    int32_t d0 = def_gate[src.ands[gi].rhs0 >> 1u];
                    int32_t d1 = def_gate[src.ands[gi].rhs1 >> 1u];
                    if (d1 >= 0 && color[static_cast<size_t>(d1)] == 1u) { err = "Combinational cycle detected in AIGER AND gates"; return false; }
                    if (d0 >= 0 && color[static_cast<size_t>(d0)] == 1u) { err = "Combinational cycle detected in AIGER AND gates"; return false; }
                    if (d1 >= 0 && color[static_cast<size_t>(d1)] == 0u) stk.emplace_back(static_cast<size_t>(d1), 0u);
                    if (d0 >= 0 && color[static_cast<size_t>(d0)] == 0u) stk.emplace_back(static_cast<size_t>(d0), 0u);
                } else {
                    if (color[gi] != 2u) {
                        color[gi] = 2u;
                        sorted.push_back(src.ands[gi]);
                    }
                    stk.pop_back();
                }
            }
        }
        dst.ands = std::move(sorted);
        return true;
    }

    // Backward Cone-of-Influence (COI) pruning relative to active bad states and environment constraints
    static AigerCircuit prune_coi(const AigerCircuit& cir, size_t& gates_pruned_out) {
        gates_pruned_out = 0;
        if (cir.ands.empty()) return cir;
        std::vector<int32_t> def_gate(cir.M + 1u, -1);
        std::vector<int32_t> def_latch(cir.M + 1u, -1);
        for (size_t i = 0; i < cir.ands.size(); ++i) def_gate[cir.ands[i].lhs >> 1u] = static_cast<int32_t>(i);
        for (size_t i = 0; i < cir.latches.size(); ++i) def_latch[cir.latches[i].lit >> 1u] = static_cast<int32_t>(i);

        std::vector<uint8_t> keep_gate(cir.ands.size(), 0u);
        std::vector<uint8_t> keep_latch(cir.latches.size(), 0u);
        std::vector<uint32_t> work;
        auto mark_lit = [&](uint32_t alit) {
            if (alit <= 1u) return;
            uint32_t v = alit >> 1u;
            if (v <= cir.M) work.push_back(v);
        };
        for (uint32_t bl : cir.active_bad_lits()) mark_lit(bl);
        for (uint32_t cl : cir.constraints) mark_lit(cl);

        while (!work.empty()) {
            uint32_t v = work.back();
            work.pop_back();
            int32_t gi = def_gate[v];
            if (gi >= 0 && !keep_gate[static_cast<size_t>(gi)]) {
                keep_gate[static_cast<size_t>(gi)] = 1u;
                mark_lit(cir.ands[static_cast<size_t>(gi)].rhs0);
                mark_lit(cir.ands[static_cast<size_t>(gi)].rhs1);
            }
            int32_t li = def_latch[v];
            if (li >= 0 && !keep_latch[static_cast<size_t>(li)]) {
                keep_latch[static_cast<size_t>(li)] = 1u;
                mark_lit(cir.latches[static_cast<size_t>(li)].next_lit);
            }
        }

        AigerCircuit out;
        out.M = cir.M;
        out.I = cir.I;
        out.O = cir.O;
        out.B = cir.B;
        out.C = cir.C;
        out.inputs = cir.inputs;
        out.outputs = cir.outputs;
        out.bads = cir.bads;
        out.constraints = cir.constraints;
        out.source_name = cir.source_name;
        for (size_t i = 0; i < cir.latches.size(); ++i) {
            if (keep_latch[i]) out.latches.push_back(cir.latches[i]);
        }
        out.L = static_cast<uint32_t>(out.latches.size());
        for (size_t i = 0; i < cir.ands.size(); ++i) {
            if (keep_gate[i]) out.ands.push_back(cir.ands[i]);
            else gates_pruned_out++;
        }
        out.A = static_cast<uint32_t>(out.ands.size());
        return out;
    }

    static AigerVerifyReport verify(
        const AigerCircuit& orig_cir,
        int max_depth = 30,
        double time_limit_sec = 15.0,
        const std::string& proof_prefix = "aiger_kinduction"
    ) {
        const auto t0 = std::chrono::steady_clock::now();
        AigerVerifyReport rep;
        AigerCircuit topo_cir;
        std::string topo_err;
        if (!canonicalize_and_toposort(orig_cir, topo_cir, topo_err)) {
            rep.status = "INVALID_CIRCUIT:" + topo_err;
            finalize(rep, t0);
            return rep;
        }
        const auto orig_bads = topo_cir.active_bad_lits();
        if (orig_bads.empty()) {
            rep.status = "SAFETY_PROVEN_K_INDUCTION";
            rep.k_induction_proven = true;
            finalize(rep, t0);
            return rep;
        }

        AigerCircuit cir = prune_coi(topo_cir, rep.coi_gates_pruned);
        const auto bad_lits = cir.active_bad_lits();

        IncrementalCdclSolver bmc;
        IncrementalCdclSolver ind;
        bmc.reset(0);
        ind.reset(0);

        // Constant FALSE var = 0 in both solvers (forced ~x0)
        uint32_t bmc_const0 = mk_lit(bmc.new_var(), false);
        bmc.add_clause({lit_neg(bmc_const0)});
        uint32_t ind_const0 = mk_lit(ind.new_var(), false);
        ind.add_clause({lit_neg(ind_const0)});

        auto map_frame = [&](IncrementalCdclSolver& s, uint32_t c0, bool apply_init,
                             const std::vector<uint32_t>& prev_frame,
                             std::vector<uint32_t>& cur_frame,
                             uint32_t& out_bad_disj) {
            cur_frame.assign(cir.M + 1u, c0);
            auto sat_lit = [&](uint32_t alit) -> uint32_t {
                if (alit == 0) return c0;
                if (alit == 1) return lit_neg(c0);
                uint32_t base = cur_frame[alit >> 1u];
                return (alit & 1u) ? lit_neg(base) : base;
            };

            // Allocate input vars
            for (uint32_t il : cir.inputs) cur_frame[il >> 1u] = mk_lit(s.new_var(), false);

            // Allocate latch vars (linked to init at t=0 for BMC, or prev_frame next_lit for t>0)
            for (size_t i = 0; i < cir.L; ++i) {
                uint32_t lv_idx = cir.latches[i].lit >> 1u;
                if (prev_frame.empty()) {
                    if (apply_init && cir.latches[i].init == 0) {
                        cur_frame[lv_idx] = c0;
                    } else if (apply_init && cir.latches[i].init == 1) {
                        cur_frame[lv_idx] = lit_neg(c0);
                    } else {
                        cur_frame[lv_idx] = mk_lit(s.new_var(), false);
                    }
                } else {
                    uint32_t nl = cir.latches[i].next_lit;
                    if (nl == 0) cur_frame[lv_idx] = c0;
                    else if (nl == 1) cur_frame[lv_idx] = lit_neg(c0);
                    else {
                        uint32_t base = prev_frame[nl >> 1u];
                        cur_frame[lv_idx] = (nl & 1u) ? lit_neg(base) : base;
                    }
                }
            }

            // Encode AND gates (constant-folded for c0/c1!)
            for (const auto& g : cir.ands) {
                uint32_t r0 = sat_lit(g.rhs0);
                uint32_t r1 = sat_lit(g.rhs1);
                if (r0 == c0 || r1 == c0 || r0 == lit_neg(r1)) {
                    cur_frame[g.lhs >> 1u] = c0;
                } else if (r0 == lit_neg(c0)) {
                    cur_frame[g.lhs >> 1u] = r1;
                } else if (r1 == lit_neg(c0)) {
                    cur_frame[g.lhs >> 1u] = r0;
                } else if (r0 == r1) {
                    cur_frame[g.lhs >> 1u] = r0;
                } else {
                    uint32_t out_l = mk_lit(s.new_var(), false);
                    cur_frame[g.lhs >> 1u] = out_l;
                    s.add_and_gate(out_l, r0, r1);
                }
            }

            // Assert environment constraints permanently for this frame
            for (uint32_t cl : cir.constraints) s.add_clause({sat_lit(cl)});

            // Build disjunction of all bad states at this cycle
            if (bad_lits.size() == 1) {
                out_bad_disj = sat_lit(bad_lits[0]);
            } else {
                out_bad_disj = mk_lit(s.new_var(), false);
                std::vector<uint32_t> cl_pos = {lit_neg(out_bad_disj)};
                for (uint32_t bl : bad_lits) {
                    uint32_t sl = sat_lit(bl);
                    s.add_clause({lit_neg(sl), out_bad_disj});
                    cl_pos.push_back(sl);
                }
                s.add_clause(cl_pos);
            }
        };

        // Add pairwise latch-state distinctness clause s(i) != s(j) (Simple-Path constraint!)
        auto add_state_distinct = [&](IncrementalCdclSolver& s, uint32_t c0,
                                      const std::vector<uint32_t>& fi,
                                      const std::vector<uint32_t>& fj) {
            std::vector<uint32_t> diff_cl;
            diff_cl.reserve(cir.L);
            for (size_t l = 0; l < cir.L; ++l) {
                uint32_t lv = cir.latches[l].lit >> 1u;
                uint32_t a = fi[lv];
                uint32_t b = fj[lv];
                if (a == b) continue;
                if (a == lit_neg(b)) return; // Already trivially distinct!
                if (a == c0) { diff_cl.push_back(b); continue; }
                if (a == lit_neg(c0)) { diff_cl.push_back(lit_neg(b)); continue; }
                if (b == c0) { diff_cl.push_back(a); continue; }
                if (b == lit_neg(c0)) { diff_cl.push_back(lit_neg(a)); continue; }
                uint32_t d = mk_lit(s.new_var(), false);
                s.add_xor_gate(d, a, b);
                diff_cl.push_back(d);
            }
            s.add_clause(diff_cl); // empty clause => states identical => UNSAT (sound!)
        };

        auto emit_proof = [&](int win_k, bool with_simple_path, double rem_budget) {
            IncrementalCdclSolver pind;
            pind.reset(0);
            pind.enable_drat_logging(true);
            uint32_t pc0 = mk_lit(pind.new_var(), false);
            pind.add_clause({lit_neg(pc0)});
            std::vector<std::vector<uint32_t>> pframes;
            std::vector<uint32_t> pbads;
            for (int t = 0; t <= win_k; ++t) {
                std::vector<uint32_t> pf;
                uint32_t pbad = pc0;
                map_frame(pind, pc0, false, pframes.empty() ? std::vector<uint32_t>{} : pframes.back(), pf, pbad);
                pframes.push_back(std::move(pf));
                pbads.push_back(pbad);
            }
            for (int t = 0; t < win_k; ++t) pind.add_clause({lit_neg(pbads[static_cast<size_t>(t)])});
            pind.add_clause({pbads[static_cast<size_t>(win_k)]});
            if (with_simple_path) {
                for (int i = 0; i < win_k; ++i) {
                    for (int j = i + 1; j <= win_k; ++j) {
                        add_state_distinct(pind, pc0, pframes[static_cast<size_t>(i)], pframes[static_cast<size_t>(j)]);
                    }
                }
            }
            std::vector<uint32_t> pcore;
            if (pind.solve_assumptions({}, std::min(2.0, std::max(0.25, rem_budget)), pcore) == SatStatus::UNSAT) {
                const std::string cnf_out = proof_prefix + ".cnf";
                const std::string drat_out = proof_prefix + ".drat";
                if (pind.verify_and_export_drat_proof(cnf_out, drat_out,
                                                      rep.drat_steps, rep.lrat_proof_verified)) {
                    rep.drat_proof_verified = true;
                    rep.cnf_proof_path = cnf_out;
                    rep.drat_proof_path = drat_out;
                }
            }
        };

        std::vector<std::vector<uint32_t>> bmc_frames, ind_frames;
        std::vector<uint32_t> ind_bads;
        std::vector<uint32_t> core;

        for (int k = 0; k <= max_depth; ++k) {
            double rem = time_limit_sec - std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
            if (rem <= 0.02) break;
            rep.depth_reached = k;

            // Step 1: BMC Base Case at cycle k
            std::vector<uint32_t> b_frame;
            uint32_t b_bad = bmc_const0;
            map_frame(bmc, bmc_const0, true, bmc_frames.empty() ? std::vector<uint32_t>{} : bmc_frames.back(), b_frame, b_bad);
            bmc_frames.push_back(b_frame);

            SatStatus bst = bmc.solve_assumptions({b_bad}, rem * 0.55, core);
            if (bst == SatStatus::SAT) {
                rep.status = "BUG_COUNTEREXAMPLE_FOUND";
                rep.counterexample_cycle = k;
                rep.cex_inputs.resize(static_cast<size_t>(k + 1));
                for (int t = 0; t <= k; ++t) {
                    rep.cex_inputs[static_cast<size_t>(t)].resize(orig_cir.I, 0u);
                    for (size_t i = 0; i < orig_cir.I; ++i) {
                        uint32_t sl = bmc_frames[static_cast<size_t>(t)][orig_cir.inputs[i] >> 1u];
                        rep.cex_inputs[static_cast<size_t>(t)][i] = (bmc.model_lit_val(sl) > 0) ? 1u : 0u;
                    }
                }
                std::vector<uint8_t> init_l(orig_cir.L, 0u);
                for (size_t i = 0; i < orig_cir.L; ++i) {
                    uint32_t sl = bmc_frames[0][orig_cir.latches[i].lit >> 1u];
                    init_l[i] = (bmc.model_lit_val(sl) > 0) ? 1u : 0u;
                }
                int sim_hit = -1;
                rep.sim_verified = topo_cir.simulate_counterexample(rep.cex_inputs, init_l, sim_hit) && (sim_hit == k);
                finalize(rep, t0);
                return rep;
            }
            if (bst == SatStatus::UNKNOWN_TIMEOUT) break;
            bmc.add_clause({lit_neg(b_bad)});

            // Step 2: Plain k-Induction (unconstrained s_0; fastest & smallest proof when sufficient)
            std::vector<uint32_t> i_frame;
            uint32_t i_bad = ind_const0;
            map_frame(ind, ind_const0, false, ind_frames.empty() ? std::vector<uint32_t>{} : ind_frames.back(), i_frame, i_bad);
            ind_frames.push_back(i_frame);
            ind_bads.push_back(i_bad);

            std::vector<uint32_t> ind_assumps;
            for (int t = 0; t < k; ++t) ind_assumps.push_back(lit_neg(ind_bads[static_cast<size_t>(t)]));
            ind_assumps.push_back(i_bad);

            double rem2 = time_limit_sec - std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
            if (rem2 > 0.02) {
                SatStatus ist = ind.solve_assumptions(ind_assumps, rem2 * 0.30, core);
                if (ist == SatStatus::UNSAT) {
                    rep.status = "SAFETY_PROVEN_K_INDUCTION";
                    rep.k_induction_proven = true;
                    rep.simple_path_used = false;
                    emit_proof(k, false, rem2 * 0.30);
                    finalize(rep, t0);
                    return rep;
                }
            }

            // Step 3: True Complete Simple-Path k-Induction (adds pairwise latch distinctness s_i != s_j!)
            const size_t sp_xor_est = static_cast<size_t>(k) * static_cast<size_t>(k + 1) / 2u * cir.L;
            if (k >= 1 && cir.L > 0 && cir.L <= 256 && k <= 48 && sp_xor_est <= 50000u) {
                double rem3 = time_limit_sec - std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                if (rem3 > 0.04) {
                    IncrementalCdclSolver sp;
                    sp.reset(0);
                    uint32_t sc0 = mk_lit(sp.new_var(), false);
                    sp.add_clause({lit_neg(sc0)});
                    std::vector<std::vector<uint32_t>> sframes;
                    std::vector<uint32_t> sbads;
                    for (int t = 0; t <= k; ++t) {
                        std::vector<uint32_t> sf;
                        uint32_t sbad = sc0;
                        map_frame(sp, sc0, false, sframes.empty() ? std::vector<uint32_t>{} : sframes.back(), sf, sbad);
                        sframes.push_back(std::move(sf));
                        sbads.push_back(sbad);
                    }
                    for (int t = 0; t < k; ++t) sp.add_clause({lit_neg(sbads[static_cast<size_t>(t)])});
                    sp.add_clause({sbads[static_cast<size_t>(k)]});
                    for (int i = 0; i < k; ++i) {
                        for (int j = i + 1; j <= k; ++j) {
                            add_state_distinct(sp, sc0, sframes[static_cast<size_t>(i)], sframes[static_cast<size_t>(j)]);
                        }
                    }
                    if (sp.solve_assumptions({}, rem3 * 0.35, core) == SatStatus::UNSAT) {
                        rep.status = "SAFETY_PROVEN_K_INDUCTION";
                        rep.k_induction_proven = true;
                        rep.simple_path_used = true;
                        emit_proof(k, true, rem3 * 0.35);
                        finalize(rep, t0);
                        return rep;
                    }
                }
            }
        }

        rep.status = "BOUNDED_SAFE";
        finalize(rep, t0);
        return rep;
    }

private:
    static void finalize(AigerVerifyReport& rep, const std::chrono::steady_clock::time_point& t0) {
        rep.elapsed_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        rudra::sovereign::Sha256 h;
        std::ostringstream ss;
        ss << "RUDRA_AIGER_BMC|" << rep.status << "|" << rep.depth_reached
           << "|" << rep.counterexample_cycle << "|" << rep.sim_verified
           << "|" << rep.k_induction_proven << "|" << rep.simple_path_used;
        std::string s = ss.str();
        h.update(reinterpret_cast<const uint8_t*>(s.data()), s.size());
        rep.sha256_seal = h.hexdigest();
    }
};

// ============================================================================
// 4. NATIVE QF_BV (.smt2) ARBITRARY-WIDTH (1..512-BIT / uint256) SMT SOLVER
// ============================================================================
struct SExpr {
    bool is_atom = true;
    std::string atom;
    std::vector<SExpr> list;
};

struct BigBV {
    uint32_t width = 0; // 0 = Bool (1 bit stored), 1..512 = BitVec
    std::vector<uint64_t> w;

    BigBV() : width(0), w(1, 0ULL) {}
    explicit BigBV(uint32_t bits) : width(bits), w(nwords(bits), 0ULL) {}

    static inline size_t nwords(uint32_t bits) noexcept {
        return (std::max<uint32_t>(1u, bits) + 63u) / 64u;
    }
    inline void mask_top() noexcept {
        uint32_t eff = (width == 0u) ? 1u : width;
        uint32_t rem = eff & 63u;
        if (rem != 0u && !w.empty()) w.back() &= ((1ULL << rem) - 1ULL);
    }
    inline bool get_bit(uint32_t i) const noexcept {
        uint32_t eff = (width == 0u) ? 1u : width;
        if (i >= eff) return false;
        return ((w[i >> 6u] >> (i & 63u)) & 1ULL) != 0ULL;
    }
    inline void set_bit(uint32_t i, bool v) noexcept {
        uint32_t eff = (width == 0u) ? 1u : width;
        if (i >= eff) return;
        uint64_t m = 1ULL << (i & 63u);
        if (v) w[i >> 6u] |= m;
        else w[i >> 6u] &= ~m;
    }
    inline bool is_zero() const noexcept {
        for (uint64_t x : w) if (x != 0ULL) return false;
        return true;
    }
    inline bool is_neg() const noexcept {
        return width > 0u && get_bit(width - 1u);
    }
    inline uint64_t to_u64() const noexcept { return w.empty() ? 0ULL : w[0]; }
    inline bool operator==(const BigBV& o) const noexcept {
        if (width != o.width) return false;
        return w == o.w;
    }
    inline bool operator!=(const BigBV& o) const noexcept { return !(*this == o); }

    static BigBV make_bool(bool b) {
        BigBV r(0); r.w[0] = b ? 1ULL : 0ULL; return r;
    }
    static BigBV from_u64(uint64_t v, uint32_t bits) {
        BigBV r(bits); r.w[0] = v; r.mask_top(); return r;
    }
    static BigBV all_ones(uint32_t bits) {
        BigBV r(bits);
        std::fill(r.w.begin(), r.w.end(), ~0ULL);
        r.mask_top();
        return r;
    }
    static BigBV from_bin(const std::string& s) {
        if (s.empty() || s.size() > 512u) throw std::runtime_error("Binary BitVec literal width must be in 1..512");
        uint32_t bits = static_cast<uint32_t>(s.size());
        BigBV r(bits);
        for (uint32_t i = 0; i < bits; ++i) {
            char c = s[s.size() - 1u - i];
            if (c == '1') r.set_bit(i, true);
            else if (c != '0') throw std::runtime_error("Invalid character in binary BitVec literal: #b" + s);
        }
        return r;
    }
    static BigBV from_hex(const std::string& s) {
        if (s.empty() || s.size() * 4u > 512u) throw std::runtime_error("Hex BitVec literal width must be in 4..512");
        uint32_t bits = static_cast<uint32_t>(s.size() * 4u);
        BigBV r(bits);
        for (size_t i = 0; i < s.size(); ++i) {
            char c = s[s.size() - 1u - i];
            uint32_t nib = 0;
            if (c >= '0' && c <= '9') nib = static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') nib = static_cast<uint32_t>(10 + (c - 'a'));
            else if (c >= 'A' && c <= 'F') nib = static_cast<uint32_t>(10 + (c - 'A'));
            else throw std::runtime_error("Invalid character in hex BitVec literal: #x" + s);
            for (uint32_t b = 0; b < 4u; ++b) {
                if ((nib >> b) & 1u) r.set_bit(static_cast<uint32_t>(i * 4u + b), true);
            }
        }
        return r;
    }
    static BigBV from_dec(const std::string& s, uint32_t bits) {
        BigBV r(bits);
        for (char c : s) {
            if (c < '0' || c > '9') continue;
            uint64_t carry = static_cast<uint64_t>(c - '0');
            for (uint64_t& word : r.w) {
                __uint128_t prod = static_cast<__uint128_t>(word) * 10u + carry;
                word = static_cast<uint64_t>(prod);
                carry = static_cast<uint64_t>(prod >> 64u);
            }
        }
        r.mask_top();
        return r;
    }
    std::string to_hex() const {
        uint32_t nibs = (std::max<uint32_t>(1u, width) + 3u) / 4u;
        std::string s(nibs, '0');
        static const char* H = "0123456789ABCDEF";
        for (uint32_t i = 0; i < nibs; ++i) {
            uint32_t v = 0;
            for (uint32_t b = 0; b < 4u; ++b) if (get_bit(i * 4u + b)) v |= (1u << b);
            s[nibs - 1u - i] = H[v];
        }
        return s;
    }
    static BigBV bv_not(const BigBV& a) {
        BigBV r(a.width);
        for (size_t i = 0; i < r.w.size(); ++i) r.w[i] = ~a.w[i];
        r.mask_top();
        return r;
    }
    static BigBV bv_and(const BigBV& a, const BigBV& b) {
        BigBV r(a.width);
        for (size_t i = 0; i < r.w.size(); ++i) r.w[i] = a.w[i] & b.w[i];
        r.mask_top(); return r;
    }
    static BigBV bv_or(const BigBV& a, const BigBV& b) {
        BigBV r(a.width);
        for (size_t i = 0; i < r.w.size(); ++i) r.w[i] = a.w[i] | b.w[i];
        r.mask_top(); return r;
    }
    static BigBV bv_xor(const BigBV& a, const BigBV& b) {
        BigBV r(a.width);
        for (size_t i = 0; i < r.w.size(); ++i) r.w[i] = a.w[i] ^ b.w[i];
        r.mask_top(); return r;
    }
    static BigBV bv_add(const BigBV& a, const BigBV& b) {
        BigBV r(a.width);
        uint64_t carry = 0ULL;
        for (size_t i = 0; i < r.w.size(); ++i) {
            __uint128_t s = static_cast<__uint128_t>(a.w[i]) + b.w[i] + carry;
            r.w[i] = static_cast<uint64_t>(s);
            carry = static_cast<uint64_t>(s >> 64u);
        }
        r.mask_top(); return r;
    }
    static BigBV bv_neg(const BigBV& a) {
        return bv_add(bv_not(a), from_u64(1ULL, a.width));
    }
    static BigBV bv_sub(const BigBV& a, const BigBV& b) {
        return bv_add(a, bv_neg(b));
    }
    static BigBV bv_mul(const BigBV& a, const BigBV& b) {
        BigBV r(a.width);
        for (size_t i = 0; i < r.w.size(); ++i) {
            uint64_t carry = 0ULL;
            for (size_t j = 0; i + j < r.w.size(); ++j) {
                __uint128_t cur = static_cast<__uint128_t>(a.w[i]) * b.w[j] + r.w[i + j] + carry;
                r.w[i + j] = static_cast<uint64_t>(cur);
                carry = static_cast<uint64_t>(cur >> 64u);
            }
        }
        r.mask_top(); return r;
    }
    static int cmp_unsigned(const BigBV& a, const BigBV& b) noexcept {
        size_t nw = std::max(a.w.size(), b.w.size());
        for (size_t i = nw; i > 0; --i) {
            uint64_t aw = (i - 1 < a.w.size()) ? a.w[i - 1] : 0ULL;
            uint64_t bw = (i - 1 < b.w.size()) ? b.w[i - 1] : 0ULL;
            if (aw < bw) return -1;
            if (aw > bw) return 1;
        }
        return 0;
    }
    static int cmp_signed(const BigBV& a, const BigBV& b) noexcept {
        bool an = a.is_neg(), bn = b.is_neg();
        if (an != bn) return an ? -1 : 1;
        return cmp_unsigned(a, b);
    }
    static BigBV bv_shl(const BigBV& a, const BigBV& sh) {
        BigBV r(a.width);
        if (sh.w.size() > 1) {
            for (size_t i = 1; i < sh.w.size(); ++i) if (sh.w[i] != 0ULL) return r;
        }
        uint64_t s = sh.to_u64();
        if (s >= a.width) return r;
        for (uint32_t i = 0; i + s < a.width; ++i) r.set_bit(static_cast<uint32_t>(i + s), a.get_bit(i));
        return r;
    }
    static BigBV bv_lshr(const BigBV& a, const BigBV& sh) {
        BigBV r(a.width);
        if (sh.w.size() > 1) {
            for (size_t i = 1; i < sh.w.size(); ++i) if (sh.w[i] != 0ULL) return r;
        }
        uint64_t s = sh.to_u64();
        if (s >= a.width) return r;
        for (uint32_t i = static_cast<uint32_t>(s); i < a.width; ++i) r.set_bit(i - static_cast<uint32_t>(s), a.get_bit(i));
        return r;
    }
    static BigBV bv_ashr(const BigBV& a, const BigBV& sh) {
        bool sgn = a.is_neg();
        BigBV r = sgn ? all_ones(a.width) : BigBV(a.width);
        if (sh.w.size() > 1) {
            for (size_t i = 1; i < sh.w.size(); ++i) if (sh.w[i] != 0ULL) return r;
        }
        uint64_t s = sh.to_u64();
        if (s >= a.width) return r;
        for (uint32_t i = 0; i < a.width; ++i) {
            uint32_t src = i + static_cast<uint32_t>(s);
            r.set_bit(i, src < a.width ? a.get_bit(src) : sgn);
        }
        return r;
    }
    static BigBV bv_rotl(const BigBV& a, uint32_t k) {
        if (a.width == 0u) return a;
        uint32_t s = k % a.width;
        BigBV r(a.width);
        for (uint32_t i = 0; i < a.width; ++i) r.set_bit((i + s) % a.width, a.get_bit(i));
        return r;
    }
    static BigBV bv_rotr(const BigBV& a, uint32_t k) {
        if (a.width == 0u) return a;
        uint32_t s = k % a.width;
        return bv_rotl(a, (a.width - s) % a.width);
    }
    static std::pair<BigBV, BigBV> bv_udiv_rem(const BigBV& a, const BigBV& b) {
        if (b.is_zero()) return {all_ones(a.width), a};
        BigBV q(a.width), rem(a.width + 1u);
        BigBV ext_b(a.width + 1u);
        for (uint32_t i = 0; i < a.width; ++i) ext_b.set_bit(i, b.get_bit(i));
        for (uint32_t i = a.width; i > 0; --i) {
            uint32_t bit_idx = i - 1u;
            for (uint32_t j = a.width; j > 0; --j) rem.set_bit(j, rem.get_bit(j - 1u));
            rem.set_bit(0, a.get_bit(bit_idx));
            if (cmp_unsigned(rem, ext_b) >= 0) {
                rem = bv_sub(rem, ext_b);
                q.set_bit(bit_idx, true);
            }
        }
        BigBV r(a.width);
        for (uint32_t i = 0; i < a.width; ++i) r.set_bit(i, rem.get_bit(i));
        return {q, r};
    }
    static BigBV bv_sdiv(const BigBV& a, const BigBV& b) {
        bool an = a.is_neg(), bn = b.is_neg();
        if (b.is_zero()) return an ? from_u64(1ULL, a.width) : all_ones(a.width);
        BigBV aa = an ? bv_neg(a) : a;
        BigBV bb = bn ? bv_neg(b) : b;
        auto [u, r] = bv_udiv_rem(aa, bb);
        (void)r;
        return (an ^ bn) ? bv_neg(u) : u;
    }
    static BigBV bv_srem(const BigBV& a, const BigBV& b) {
        bool an = a.is_neg(), bn = b.is_neg();
        BigBV aa = an ? bv_neg(a) : a;
        BigBV bb = bn ? bv_neg(b) : b;
        auto [q, r] = bv_udiv_rem(aa, bb);
        (void)q;
        return an ? bv_neg(r) : r;
    }
    static BigBV bv_smod(const BigBV& a, const BigBV& b) {
        if (b.is_zero()) return a;
        bool an = a.is_neg(), bn = b.is_neg();
        BigBV aa = an ? bv_neg(a) : a;
        BigBV bb = bn ? bv_neg(b) : b;
        auto [q, u] = bv_udiv_rem(aa, bb);
        (void)q;
        if (u.is_zero()) return u;
        if (!an && !bn) return u;
        if (an && !bn) return bv_add(bv_neg(u), b);
        if (!an && bn) return bv_add(b, u);
        return bv_neg(u);
    }
    static BigBV bv_concat(const BigBV& hi, const BigBV& lo) {
        uint32_t nw = hi.width + lo.width;
        BigBV r(nw);
        for (uint32_t i = 0; i < lo.width; ++i) r.set_bit(i, lo.get_bit(i));
        for (uint32_t i = 0; i < hi.width; ++i) r.set_bit(lo.width + i, hi.get_bit(i));
        return r;
    }
    static BigBV bv_extract(const BigBV& a, uint32_t hi, uint32_t lo) {
        uint32_t nw = hi - lo + 1u;
        BigBV r(nw);
        for (uint32_t i = 0; i < nw; ++i) r.set_bit(i, a.get_bit(lo + i));
        return r;
    }
    static BigBV bv_zext(const BigBV& a, uint32_t k) {
        BigBV r(a.width + k);
        for (uint32_t i = 0; i < a.width; ++i) r.set_bit(i, a.get_bit(i));
        return r;
    }
    static BigBV bv_sext(const BigBV& a, uint32_t k) {
        bool sgn = a.is_neg();
        BigBV r(a.width + k);
        for (uint32_t i = 0; i < a.width; ++i) r.set_bit(i, a.get_bit(i));
        for (uint32_t i = 0; i < k; ++i) r.set_bit(a.width + i, sgn);
        return r;
    }
    static BigBV bv_repeat(const BigBV& a, uint32_t k) {
        BigBV r(a.width * k);
        for (uint32_t c = 0; c < k; ++c) {
            for (uint32_t i = 0; i < a.width; ++i) r.set_bit(c * a.width + i, a.get_bit(i));
        }
        return r;
    }
};

struct SmtModelEntry {
    std::string name;
    uint32_t width = 0; // 0 = Bool, 1..512 = BitVec
    uint64_t value = 0; // Low 64 bits (full exact value for <=64-bit)
    std::string value_hex; // Full exact uppercase hex for any width 1..512
};

struct SmtBvReport {
    SatStatus status = SatStatus::UNKNOWN_TIMEOUT;
    bool assertions_verified = false;
    bool drat_proof_verified = false;
    bool lrat_proof_verified = false;
    size_t drat_steps = 0;
    std::string cnf_proof_path;
    std::string drat_proof_path;
    size_t num_assertions = 0;
    size_t sat_vars = 0;
    size_t sat_clauses_est = 0;
    std::vector<SmtModelEntry> model;
    double elapsed_ms = 0.0;
    std::string error_msg;
    std::string sha256_seal;
};

class QfBvSmtEngine {
public:
    static SmtBvReport solve_file(const std::string& path, double time_limit_sec = 15.0,
                                  const std::string& proof_prefix = "smtbv_unsat") {
        const auto t0 = std::chrono::steady_clock::now();
        std::ifstream fin(path);
        if (!fin.is_open()) {
            SmtBvReport r; r.error_msg = "Cannot open SMT2 file: " + path;
            finalize(r, t0);
            return r;
        }
        std::ostringstream ss; ss << fin.rdbuf();
        return solve_script(ss.str(), time_limit_sec, proof_prefix);
    }

    static SmtBvReport solve_script(const std::string& script, double time_limit_sec = 15.0,
                                    const std::string& proof_prefix = "smtbv_unsat") {
        const auto t0 = std::chrono::steady_clock::now();
        SmtBvReport rep;

        std::vector<SExpr> forms;
        if (!parse_sexprs(script, forms, rep.error_msg)) {
            finalize(rep, t0);
            return rep;
        }

        IncrementalCdclSolver sat;
        sat.reset(0);
        sat.enable_drat_logging(true);
        uint32_t c0 = mk_lit(sat.new_var(), false); // constant FALSE
        sat.add_clause({lit_neg(c0)});
        uint32_t c1 = lit_neg(c0);                  // constant TRUE

        // Smart constant-propagating gate builders (dramatically cut SAT vars & clauses!)
        auto mk_and = [&](uint32_t a, uint32_t b) -> uint32_t {
            if (a == c0 || b == c0 || a == lit_neg(b)) return c0;
            if (a == c1) return b;
            if (b == c1) return a;
            if (a == b) return a;
            uint32_t o = mk_lit(sat.new_var(), false);
            sat.add_and_gate(o, a, b);
            return o;
        };
        auto mk_or = [&](uint32_t a, uint32_t b) -> uint32_t {
            if (a == c1 || b == c1 || a == lit_neg(b)) return c1;
            if (a == c0) return b;
            if (b == c0) return a;
            if (a == b) return a;
            uint32_t o = mk_lit(sat.new_var(), false);
            sat.add_or_gate(o, a, b);
            return o;
        };
        auto mk_xor = [&](uint32_t a, uint32_t b) -> uint32_t {
            if (a == c0) return b;
            if (b == c0) return a;
            if (a == c1) return lit_neg(b);
            if (b == c1) return lit_neg(a);
            if (a == b) return c0;
            if (a == lit_neg(b)) return c1;
            uint32_t o = mk_lit(sat.new_var(), false);
            sat.add_xor_gate(o, a, b);
            return o;
        };
        auto mk_ite = [&](uint32_t cond, uint32_t t, uint32_t f) -> uint32_t {
            if (cond == c1) return t;
            if (cond == c0) return f;
            if (t == f) return t;
            if (t == c1 && f == c0) return cond;
            if (t == c0 && f == c1) return lit_neg(cond);
            if (t == c1) return mk_or(cond, f);
            if (t == c0) return mk_and(lit_neg(cond), f);
            if (f == c0) return mk_and(cond, t);
            if (f == c1) return mk_or(lit_neg(cond), t);
            uint32_t o = mk_lit(sat.new_var(), false);
            sat.add_ite_gate(o, cond, t, f);
            return o;
        };

        struct VarSym {
            uint32_t width = 0; // 0 = Bool, >0 = BitVec
            std::vector<uint32_t> bits; // LSB at index 0
        };
        struct FunDef {
            std::vector<std::string> params;
            SExpr body;
        };
        std::map<std::string, VarSym> syms;
        std::unordered_map<std::string, FunDef> defs;
        std::vector<SExpr> asserts;

        auto parse_u32_strict = [](const std::string& s, const char* ctx) -> uint32_t {
            if (s.empty()) throw std::runtime_error(std::string("Empty unsigned integer in ") + ctx);
            uint64_t val = 0;
            for (char c : s) {
                if (c < '0' || c > '9') throw std::runtime_error(std::string("Invalid unsigned integer '") + s + "' in " + ctx);
                val = val * 10u + static_cast<uint64_t>(c - '0');
                if (val > static_cast<uint64_t>(std::numeric_limits<uint32_t>::max())) {
                    throw std::runtime_error(std::string("Integer overflow in ") + ctx);
                }
            }
            return static_cast<uint32_t>(val);
        };
        auto require_bool = [](const VarSym& a, const char* op) {
            if (a.width != 0u || a.bits.size() != 1u) {
                throw std::runtime_error(std::string("Expected Bool operand in operator: ") + op);
            }
        };
        auto require_bv = [](const VarSym& a, const char* op) {
            if (a.width == 0u || a.bits.size() != a.width) {
                throw std::runtime_error(std::string("Expected BitVec operand in operator: ") + op);
            }
        };
        auto ensure_same_width = [](const VarSym& a, const VarSym& b, const char* op) {
            if (a.width != b.width || a.bits.size() != b.bits.size()) {
                throw std::runtime_error(std::string("Width/sort mismatch in operator: ") + op);
            }
        };

        auto bv_to_lits = [&](const BigBV& v) -> std::vector<uint32_t> {
            uint32_t eff = (v.width == 0u) ? 1u : v.width;
            std::vector<uint32_t> bits(eff);
            for (uint32_t i = 0; i < eff; ++i) bits[i] = v.get_bit(i) ? c1 : c0;
            return bits;
        };

        auto bv_add = [&](const std::vector<uint32_t>& a, const std::vector<uint32_t>& b, uint32_t cin) -> std::vector<uint32_t> {
            const size_t w = a.size();
            std::vector<uint32_t> sum(w);
            uint32_t carry = cin;
            for (size_t i = 0; i < w; ++i) {
                uint32_t axb = mk_xor(a[i], b[i]);
                sum[i] = mk_xor(axb, carry);
                if (i + 1 < w) {
                    carry = mk_or(mk_and(a[i], b[i]), mk_and(carry, axb));
                }
            }
            return sum;
        };

        auto bv_neg = [&](const std::vector<uint32_t>& a) -> std::vector<uint32_t> {
            std::vector<uint32_t> inv(a.size()), zeros(a.size(), c0);
            for (size_t i = 0; i < a.size(); ++i) inv[i] = lit_neg(a[i]);
            return bv_add(inv, zeros, c1);
        };

        auto bv_sub = [&](const std::vector<uint32_t>& a, const std::vector<uint32_t>& b) -> std::vector<uint32_t> {
            std::vector<uint32_t> nb(b.size());
            for (size_t i = 0; i < b.size(); ++i) nb[i] = lit_neg(b[i]);
            return bv_add(a, nb, c1);
        };

        auto bv_eq = [&](const std::vector<uint32_t>& a, const std::vector<uint32_t>& b) -> uint32_t {
            uint32_t acc = c1;
            for (size_t i = 0; i < a.size(); ++i) {
                acc = mk_and(acc, lit_neg(mk_xor(a[i], b[i])));
                if (acc == c0) return c0;
            }
            return acc;
        };

        auto bv_is_zero = [&](const std::vector<uint32_t>& a) -> uint32_t {
            uint32_t any = c0;
            for (uint32_t b : a) {
                any = mk_or(any, b);
                if (any == c1) return c0;
            }
            return lit_neg(any);
        };

        auto bv_ult = [&](const std::vector<uint32_t>& a, const std::vector<uint32_t>& b) -> uint32_t {
            uint32_t lt = c0;
            for (size_t i = 0; i < a.size(); ++i) {
                uint32_t na_b = mk_and(lit_neg(a[i]), b[i]);
                uint32_t eq_lt = mk_and(lit_neg(mk_xor(a[i], b[i])), lt);
                lt = mk_or(na_b, eq_lt);
            }
            return lt;
        };

        auto bv_slt = [&](const std::vector<uint32_t>& a, const std::vector<uint32_t>& b) -> uint32_t {
            if (a.empty()) return c0;
            auto fa = a, fb = b;
            fa.back() = lit_neg(fa.back());
            fb.back() = lit_neg(fb.back());
            return bv_ult(fa, fb);
        };

        auto bv_ite_vec = [&](uint32_t cond, const std::vector<uint32_t>& t, const std::vector<uint32_t>& f) -> std::vector<uint32_t> {
            std::vector<uint32_t> out(t.size());
            for (size_t i = 0; i < t.size(); ++i) out[i] = mk_ite(cond, t[i], f[i]);
            return out;
        };

        auto bv_mul = [&](const std::vector<uint32_t>& a, const std::vector<uint32_t>& b) -> std::vector<uint32_t> {
            const size_t w = a.size();
            std::vector<uint32_t> acc(w, c0);
            for (size_t i = 0; i < w; ++i) {
                if (b[i] == c0) continue;
                std::vector<uint32_t> pp(w, c0);
                for (size_t j = 0; j + i < w; ++j) pp[i + j] = mk_and(a[j], b[i]);
                acc = bv_add(acc, pp, c0);
            }
            return acc;
        };

        // Restoring unsigned division: naturally satisfies SMT-LIB2 bvudiv(x,0)=ALL_ONES and bvurem(x,0)=x!
        auto bv_udiv_rem = [&](const std::vector<uint32_t>& a, const std::vector<uint32_t>& b)
            -> std::pair<std::vector<uint32_t>, std::vector<uint32_t>> {
            const size_t w = a.size();
            std::vector<uint32_t> q(w, c0);
            std::vector<uint32_t> rem(w + 1u, c0);
            std::vector<uint32_t> ext_b(w + 1u, c0);
            for (size_t i = 0; i < w; ++i) ext_b[i] = b[i];
            for (size_t i = w; i > 0; --i) {
                size_t bi = i - 1u;
                for (size_t j = w; j > 0; --j) rem[j] = rem[j - 1u];
                rem[0] = a[bi];
                uint32_t ge = lit_neg(bv_ult(rem, ext_b));
                auto diff = bv_sub(rem, ext_b);
                q[bi] = ge;
                rem = bv_ite_vec(ge, diff, rem);
            }
            rem.resize(w);
            return {q, rem};
        };

        std::unordered_map<std::string, VarSym> nullary_def_cache;
        std::unordered_set<std::string> active_def_stack;
        uint64_t blast_nodes = 0;
        auto check_blast_budget = [&]() {
            if ((++blast_nodes & 1023ULL) == 0ULL) {
                double el = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                if (el >= time_limit_sec) {
                    throw std::runtime_error("SMT bit-blasting exceeded time budget");
                }
                if (sat.num_vars() > 500000u) {
                    throw std::runtime_error("SMT bit-blasting exceeded SAT variable budget (500000)");
                }
            }
        };

        using EnvMap = std::unordered_map<std::string, VarSym>;
        std::function<VarSym(const SExpr&, const EnvMap&, int)> blast =
            [&](const SExpr& e, const EnvMap& env, int depth) -> VarSym {
            if (depth > 256) throw std::runtime_error("SMT expression nesting too deep (possible recursive define-fun)");
            check_blast_budget();
            if (e.is_atom) {
                if (e.atom == "true")  return {0, {c1}};
                if (e.atom == "false") return {0, {c0}};
                if (e.atom.size() > 2 && e.atom[0] == '#' && e.atom[1] == 'b') {
                    BigBV bv = BigBV::from_bin(e.atom.substr(2));
                    return {bv.width, bv_to_lits(bv)};
                }
                if (e.atom.size() > 2 && e.atom[0] == '#' && e.atom[1] == 'x') {
                    BigBV bv = BigBV::from_hex(e.atom.substr(2));
                    return {bv.width, bv_to_lits(bv)};
                }
                auto eit = env.find(e.atom);
                if (eit != env.end()) return eit->second;
                auto sit = syms.find(e.atom);
                if (sit != syms.end()) return sit->second;
                auto dit = defs.find(e.atom);
                if (dit != defs.end() && dit->second.params.empty()) {
                    auto cit = nullary_def_cache.find(e.atom);
                    if (cit != nullary_def_cache.end()) return cit->second;
                    if (active_def_stack.find(e.atom) != active_def_stack.end()) {
                        throw std::runtime_error("Recursive define-fun detected: " + e.atom);
                    }
                    active_def_stack.insert(e.atom);
                    EnvMap empty_call;
                    VarSym res = blast(dit->second.body, empty_call, depth + 1);
                    active_def_stack.erase(e.atom);
                    nullary_def_cache[e.atom] = res;
                    return res;
                }
                throw std::runtime_error("Unknown SMT symbol: " + e.atom);
            }

            if (e.list.empty()) throw std::runtime_error("Empty S-expression");

            // Indexed constants: (_ bvN W)
            if (e.list[0].is_atom && e.list[0].atom == "_" && e.list.size() == 3 &&
                e.list[1].is_atom && e.list[1].atom.rfind("bv", 0) == 0 && e.list[2].is_atom) {
                std::string num = e.list[1].atom.substr(2);
                if (num.empty()) throw std::runtime_error("Invalid indexed BitVec constant");
                for (char c : num) if (c < '0' || c > '9') throw std::runtime_error("Invalid decimal digit in indexed BitVec constant");
                uint32_t w = parse_u32_strict(e.list[2].atom, "(_ bvN W)");
                if (w == 0u || w > 512u) throw std::runtime_error("BitVec width must be in 1..512");
                BigBV bv = BigBV::from_dec(num, w);
                return {w, bv_to_lits(bv)};
            }

            // Indexed unary operators: extract, zero_extend, sign_extend, repeat, rotate_left, rotate_right
            if (!e.list[0].is_atom && e.list[0].list.size() >= 3 && e.list[0].list[0].is_atom && e.list[0].list[0].atom == "_") {
                if (e.list.size() != 2 || !e.list[0].list[1].is_atom) {
                    throw std::runtime_error("Malformed indexed SMT operator");
                }
                const std::string& iop = e.list[0].list[1].atom;
                VarSym arg = blast(e.list[1], env, depth + 1);
                require_bv(arg, iop.c_str());
                if (iop == "extract" && e.list[0].list.size() == 4) {
                    uint32_t hi = parse_u32_strict(e.list[0].list[2].atom, "extract hi");
                    uint32_t lo = parse_u32_strict(e.list[0].list[3].atom, "extract lo");
                    if (hi < lo || hi >= arg.bits.size()) {
                        throw std::runtime_error("Invalid extract indices (require lo <= hi < width)");
                    }
                    std::vector<uint32_t> bits(arg.bits.begin() + lo, arg.bits.begin() + hi + 1u);
                    return {static_cast<uint32_t>(bits.size()), bits};
                }
                if (iop == "zero_extend" && e.list[0].list.size() == 3) {
                    uint32_t k = parse_u32_strict(e.list[0].list[2].atom, "zero_extend");
                    if (k > 512u || arg.bits.size() + k > 512u) throw std::runtime_error("BitVec width > 512");
                    auto bits = arg.bits;
                    bits.insert(bits.end(), k, c0);
                    return {static_cast<uint32_t>(bits.size()), bits};
                }
                if (iop == "sign_extend" && e.list[0].list.size() == 3) {
                    uint32_t k = parse_u32_strict(e.list[0].list[2].atom, "sign_extend");
                    if (k > 512u || arg.bits.size() + k > 512u) throw std::runtime_error("BitVec width > 512");
                    auto bits = arg.bits;
                    bits.insert(bits.end(), k, bits.back());
                    return {static_cast<uint32_t>(bits.size()), bits};
                }
                if (iop == "repeat" && e.list[0].list.size() == 3) {
                    uint32_t k = parse_u32_strict(e.list[0].list[2].atom, "repeat");
                    if (k == 0u || k > 512u || arg.bits.size() * k > 512u) throw std::runtime_error("Invalid repeat width");
                    std::vector<uint32_t> bits;
                    bits.reserve(arg.bits.size() * k);
                    for (uint32_t c = 0; c < k; ++c) bits.insert(bits.end(), arg.bits.begin(), arg.bits.end());
                    return {static_cast<uint32_t>(bits.size()), bits};
                }
                if ((iop == "rotate_left" || iop == "rotate_right") && e.list[0].list.size() == 3) {
                    uint32_t w = arg.width;
                    uint32_t k = parse_u32_strict(e.list[0].list[2].atom, iop.c_str()) % w;
                    uint32_t s = (iop == "rotate_left") ? k : ((w - k) % w);
                    std::vector<uint32_t> out(w);
                    for (uint32_t i = 0; i < w; ++i) out[(i + s) % w] = arg.bits[i];
                    return {w, out};
                }
                throw std::runtime_error("Unsupported indexed QF_BV operator: " + iop);
            }

            if (!e.list[0].is_atom) throw std::runtime_error("Operator head must be a symbol");
            const std::string& op = e.list[0].atom;

            // User-defined function expansion (define-fun) — strictly lexical scoping + recursion cycle guard!
            auto dit = defs.find(op);
            if (dit != defs.end() && e.list.size() == dit->second.params.size() + 1u) {
                if (dit->second.params.empty()) {
                    auto cit = nullary_def_cache.find(op);
                    if (cit != nullary_def_cache.end()) return cit->second;
                }
                if (active_def_stack.find(op) != active_def_stack.end()) {
                    throw std::runtime_error("Recursive define-fun detected: " + op);
                }
                EnvMap call_env;
                for (size_t i = 0; i < dit->second.params.size(); ++i) {
                    call_env[dit->second.params[i]] = blast(e.list[i + 1u], env, depth + 1);
                }
                active_def_stack.insert(op);
                VarSym res = blast(dit->second.body, call_env, depth + 1);
                active_def_stack.erase(op);
                if (dit->second.params.empty()) nullary_def_cache[op] = res;
                return res;
            }

            if (op == "let" && e.list.size() == 3) {
                if (e.list[1].is_atom) throw std::runtime_error("Malformed let binding list");
                EnvMap child = env;
                for (const auto& b : e.list[1].list) {
                    if (b.is_atom || b.list.size() != 2 || !b.list[0].is_atom) {
                        throw std::runtime_error("Malformed let binding pair");
                    }
                    child[b.list[0].atom] = blast(b.list[1], env, depth + 1);
                }
                return blast(e.list[2], child, depth + 1);
            }
            if (op == "not" && e.list.size() == 2) {
                VarSym a = blast(e.list[1], env, depth + 1);
                require_bool(a, "not");
                return {0, {lit_neg(a.bits[0])}};
            }
            if (op == "and") {
                uint32_t acc = c1;
                for (size_t i = 1; i < e.list.size(); ++i) {
                    VarSym a = blast(e.list[i], env, depth + 1);
                    require_bool(a, "and");
                    acc = mk_and(acc, a.bits[0]);
                }
                return {0, {acc}};
            }
            if (op == "or") {
                uint32_t acc = c0;
                for (size_t i = 1; i < e.list.size(); ++i) {
                    VarSym a = blast(e.list[i], env, depth + 1);
                    require_bool(a, "or");
                    acc = mk_or(acc, a.bits[0]);
                }
                return {0, {acc}};
            }
            if (op == "xor" && e.list.size() >= 3) {
                VarSym first = blast(e.list[1], env, depth + 1);
                require_bool(first, "xor");
                uint32_t acc = first.bits[0];
                for (size_t i = 2; i < e.list.size(); ++i) {
                    VarSym cur = blast(e.list[i], env, depth + 1);
                    require_bool(cur, "xor");
                    acc = mk_xor(acc, cur.bits[0]);
                }
                return {0, {acc}};
            }
            if (op == "=>" && e.list.size() >= 3) {
                VarSym last = blast(e.list.back(), env, depth + 1);
                require_bool(last, "=>");
                uint32_t acc = last.bits[0];
                for (size_t i = e.list.size() - 1; i > 1; --i) {
                    VarSym cur = blast(e.list[i - 1], env, depth + 1);
                    require_bool(cur, "=>");
                    acc = mk_or(lit_neg(cur.bits[0]), acc);
                }
                return {0, {acc}};
            }
            if (op == "ite" && e.list.size() == 4) {
                VarSym cv = blast(e.list[1], env, depth + 1);
                require_bool(cv, "ite");
                VarSym t = blast(e.list[2], env, depth + 1), f = blast(e.list[3], env, depth + 1);
                ensure_same_width(t, f, "ite");
                return {t.width, bv_ite_vec(cv.bits[0], t.bits, f.bits)};
            }
            if (op == "=" && e.list.size() >= 3) {
                VarSym first = blast(e.list[1], env, depth + 1);
                uint32_t acc = c1;
                for (size_t i = 2; i < e.list.size(); ++i) {
                    VarSym cur = blast(e.list[i], env, depth + 1);
                    ensure_same_width(first, cur, "=");
                    acc = mk_and(acc, bv_eq(first.bits, cur.bits));
                }
                return {0, {acc}};
            }
            if (op == "distinct" && e.list.size() >= 3) {
                std::vector<VarSym> args;
                args.reserve(e.list.size() - 1);
                for (size_t i = 1; i < e.list.size(); ++i) args.push_back(blast(e.list[i], env, depth + 1));
                uint32_t acc = c1;
                for (size_t i = 0; i < args.size(); ++i) {
                    for (size_t j = i + 1; j < args.size(); ++j) {
                        ensure_same_width(args[i], args[j], "distinct");
                        acc = mk_and(acc, lit_neg(bv_eq(args[i].bits, args[j].bits)));
                    }
                }
                return {0, {acc}};
            }
            if (op == "bvcomp" && e.list.size() == 3) {
                VarSym a = blast(e.list[1], env, depth + 1), b = blast(e.list[2], env, depth + 1);
                require_bv(a, "bvcomp");
                ensure_same_width(a, b, "bvcomp");
                return {1, {bv_eq(a.bits, b.bits)}};
            }
            if (op == "bvnot" && e.list.size() == 2) {
                VarSym a = blast(e.list[1], env, depth + 1);
                require_bv(a, "bvnot");
                for (uint32_t& b : a.bits) b = lit_neg(b);
                return a;
            }
            if (op == "bvneg" && e.list.size() == 2) {
                VarSym a = blast(e.list[1], env, depth + 1);
                require_bv(a, "bvneg");
                return {a.width, bv_neg(a.bits)};
            }
            if ((op == "bvnand" || op == "bvnor" || op == "bvxnor") && e.list.size() == 3) {
                VarSym a = blast(e.list[1], env, depth + 1), b = blast(e.list[2], env, depth + 1);
                require_bv(a, op.c_str());
                ensure_same_width(a, b, op.c_str());
                std::vector<uint32_t> out(a.bits.size());
                for (size_t i = 0; i < a.bits.size(); ++i) {
                    uint32_t o = (op == "bvnand") ? mk_and(a.bits[i], b.bits[i])
                               : (op == "bvnor")  ? mk_or(a.bits[i], b.bits[i])
                                                  : mk_xor(a.bits[i], b.bits[i]);
                    out[i] = lit_neg(o);
                }
                return {a.width, out};
            }
            if ((op == "bvand" || op == "bvor" || op == "bvxor") && e.list.size() >= 3) {
                VarSym acc = blast(e.list[1], env, depth + 1);
                require_bv(acc, op.c_str());
                for (size_t k = 2; k < e.list.size(); ++k) {
                    VarSym b = blast(e.list[k], env, depth + 1);
                    ensure_same_width(acc, b, op.c_str());
                    std::vector<uint32_t> out(acc.bits.size());
                    for (size_t i = 0; i < acc.bits.size(); ++i) {
                        out[i] = (op == "bvand") ? mk_and(acc.bits[i], b.bits[i])
                               : (op == "bvor")  ? mk_or(acc.bits[i], b.bits[i])
                                                 : mk_xor(acc.bits[i], b.bits[i]);
                    }
                    acc.bits = std::move(out);
                }
                return acc;
            }
            if (op == "bvadd" && e.list.size() >= 3) {
                VarSym acc = blast(e.list[1], env, depth + 1);
                require_bv(acc, "bvadd");
                for (size_t i = 2; i < e.list.size(); ++i) {
                    VarSym b = blast(e.list[i], env, depth + 1);
                    ensure_same_width(acc, b, "bvadd");
                    acc.bits = bv_add(acc.bits, b.bits, c0);
                }
                return acc;
            }
            if (op == "bvsub" && e.list.size() == 3) {
                VarSym a = blast(e.list[1], env, depth + 1), b = blast(e.list[2], env, depth + 1);
                require_bv(a, "bvsub");
                ensure_same_width(a, b, "bvsub");
                return {a.width, bv_sub(a.bits, b.bits)};
            }
            if (op == "bvmul" && e.list.size() >= 3) {
                VarSym acc = blast(e.list[1], env, depth + 1);
                require_bv(acc, "bvmul");
                for (size_t i = 2; i < e.list.size(); ++i) {
                    VarSym b = blast(e.list[i], env, depth + 1);
                    ensure_same_width(acc, b, "bvmul");
                    acc.bits = bv_mul(acc.bits, b.bits);
                }
                return acc;
            }
            if ((op == "bvudiv" || op == "bvurem") && e.list.size() == 3) {
                VarSym a = blast(e.list[1], env, depth + 1), b = blast(e.list[2], env, depth + 1);
                require_bv(a, op.c_str());
                ensure_same_width(a, b, op.c_str());
                auto [q, r] = bv_udiv_rem(a.bits, b.bits);
                return {a.width, (op == "bvudiv") ? q : r};
            }
            if ((op == "bvsdiv" || op == "bvsrem" || op == "bvsmod") && e.list.size() == 3) {
                VarSym a = blast(e.list[1], env, depth + 1), b = blast(e.list[2], env, depth + 1);
                require_bv(a, op.c_str());
                ensure_same_width(a, b, op.c_str());
                uint32_t msb_s = a.bits.back();
                uint32_t msb_t = b.bits.back();
                auto aa = bv_ite_vec(msb_s, bv_neg(a.bits), a.bits);
                auto bb = bv_ite_vec(msb_t, bv_neg(b.bits), b.bits);
                auto [u, rem] = bv_udiv_rem(aa, bb);
                if (op == "bvsdiv") {
                    uint32_t b_zero = bv_is_zero(b.bits);
                    auto res_nz = bv_ite_vec(mk_xor(msb_s, msb_t), bv_neg(u), u);
                    std::vector<uint32_t> one(a.width, c0); one[0] = c1;
                    std::vector<uint32_t> ones(a.width, c1);
                    auto res_z = bv_ite_vec(msb_s, one, ones);
                    return {a.width, bv_ite_vec(b_zero, res_z, res_nz)};
                }
                if (op == "bvsrem") {
                    return {a.width, bv_ite_vec(msb_s, bv_neg(rem), rem)};
                }
                // bvsmod exact SMT-LIB2 semantics
                uint32_t b_zero = bv_is_zero(b.bits);
                uint32_t u_zero = bv_is_zero(rem);
                auto pos_pos = rem;
                auto neg_pos = bv_add(bv_neg(rem), b.bits, c0);
                auto pos_neg = bv_add(b.bits, rem, c0);
                auto neg_neg = bv_neg(rem);
                auto s_pos = bv_ite_vec(msb_t, pos_neg, pos_pos);
                auto s_neg = bv_ite_vec(msb_t, neg_neg, neg_pos);
                auto nz = bv_ite_vec(msb_s, s_neg, s_pos);
                auto res = bv_ite_vec(u_zero, std::vector<uint32_t>(a.width, c0), nz);
                return {a.width, bv_ite_vec(b_zero, a.bits, res)};
            }
            if ((op == "bvshl" || op == "bvlshr" || op == "bvashr") && e.list.size() == 3) {
                VarSym a = blast(e.list[1], env, depth + 1), sh = blast(e.list[2], env, depth + 1);
                require_bv(a, op.c_str());
                ensure_same_width(a, sh, op.c_str());
                size_t w = a.bits.size();
                std::vector<uint32_t> cur = a.bits;
                uint32_t sgn = a.bits.back();
                for (size_t k = 0; k < w && k < 62 && (1ULL << k) < w; ++k) {
                    size_t step = static_cast<size_t>(1ULL << k);
                    if (sh.bits[k] == c0) continue;
                    std::vector<uint32_t> nxt(w);
                    for (size_t i = 0; i < w; ++i) {
                        uint32_t shifted = c0;
                        if (op == "bvshl") shifted = (i >= step) ? cur[i - step] : c0;
                        else if (op == "bvlshr") shifted = (i + step < w) ? cur[i + step] : c0;
                        else shifted = (i + step < w) ? cur[i + step] : sgn;
                        nxt[i] = mk_ite(sh.bits[k], shifted, cur[i]);
                    }
                    cur = std::move(nxt);
                }
                uint32_t hi_any = c0;
                for (size_t k = 0; k < w; ++k) {
                    if (k >= 62 || (1ULL << k) >= w) hi_any = mk_or(hi_any, sh.bits[k]);
                }
                if (hi_any != c0) {
                    uint32_t fill = (op == "bvashr") ? sgn : c0;
                    cur = bv_ite_vec(hi_any, std::vector<uint32_t>(w, fill), cur);
                }
                return {a.width, cur};
            }
            if (op == "concat" && e.list.size() == 3) {
                VarSym hi = blast(e.list[1], env, depth + 1), lo = blast(e.list[2], env, depth + 1);
                require_bv(hi, "concat");
                require_bv(lo, "concat");
                if (hi.width + lo.width > 512u) throw std::runtime_error("concat width > 512");
                std::vector<uint32_t> out = lo.bits;
                out.insert(out.end(), hi.bits.begin(), hi.bits.end());
                return {hi.width + lo.width, out};
            }
            if ((op == "bvult" || op == "bvugt" || op == "bvule" || op == "bvuge" ||
                 op == "bvslt" || op == "bvsgt" || op == "bvsle" || op == "bvsge") && e.list.size() == 3) {
                VarSym a = blast(e.list[1], env, depth + 1), b = blast(e.list[2], env, depth + 1);
                require_bv(a, op.c_str());
                ensure_same_width(a, b, op.c_str());
                if (op == "bvult") return {0, {bv_ult(a.bits, b.bits)}};
                if (op == "bvugt") return {0, {bv_ult(b.bits, a.bits)}};
                if (op == "bvule") return {0, {lit_neg(bv_ult(b.bits, a.bits))}};
                if (op == "bvuge") return {0, {lit_neg(bv_ult(a.bits, b.bits))}};
                if (op == "bvslt") return {0, {bv_slt(a.bits, b.bits)}};
                if (op == "bvsgt") return {0, {bv_slt(b.bits, a.bits)}};
                if (op == "bvsle") return {0, {lit_neg(bv_slt(b.bits, a.bits))}};
                return {0, {lit_neg(bv_slt(a.bits, b.bits))}};
            }

            throw std::runtime_error("Unsupported QF_BV operator: " + op);
        };

        auto parse_sort_width = [&](const SExpr& sort) -> uint32_t {
            if (sort.is_atom && sort.atom == "Bool") return 0u;
            if (!sort.is_atom && sort.list.size() == 3 && sort.list[0].is_atom && sort.list[0].atom == "_" &&
                sort.list[1].is_atom && sort.list[1].atom == "BitVec" && sort.list[2].is_atom) {
                uint32_t w = parse_u32_strict(sort.list[2].atom, "(_ BitVec W)");
                if (w == 0u || w > 512u) throw std::runtime_error("BitVec width must be in 1..512");
                return w;
            }
            throw std::runtime_error("Unsupported SMT sort (expected Bool or (_ BitVec W))");
        };

        try {
            struct ScopeFrame {
                std::vector<SExpr> commands;
            };
            std::vector<ScopeFrame> stack(1);
            std::vector<SExpr> query_cmds;
            bool saw_check_sat = false;

            for (const auto& cmd : forms) {
                if (cmd.is_atom || cmd.list.empty() || !cmd.list[0].is_atom) continue;
                const std::string& head = cmd.list[0].atom;
                if (head == "push") {
                    uint32_t n = 1u;
                    if (cmd.list.size() == 2 && cmd.list[1].is_atom) {
                        n = parse_u32_strict(cmd.list[1].atom, "push");
                    } else if (cmd.list.size() != 1) {
                        throw std::runtime_error("Malformed push command");
                    }
                    if (n > 1024u || stack.size() + n > 4096u) {
                        throw std::runtime_error("SMT push depth exceeds safety limit");
                    }
                    for (uint32_t i = 0; i < n; ++i) stack.emplace_back();
                } else if (head == "pop") {
                    uint32_t n = 1u;
                    if (cmd.list.size() == 2 && cmd.list[1].is_atom) {
                        n = parse_u32_strict(cmd.list[1].atom, "pop");
                    } else if (cmd.list.size() != 1) {
                        throw std::runtime_error("Malformed pop command");
                    }
                    if (n >= stack.size()) {
                        throw std::runtime_error("SMT pop underflow");
                    }
                    for (uint32_t i = 0; i < n; ++i) stack.pop_back();
                } else if (head == "reset") {
                    stack.clear();
                    stack.emplace_back();
                } else if (head == "reset-assertions") {
                    for (auto& fr : stack) {
                        std::vector<SExpr> kept;
                        for (const auto& c : fr.commands) {
                            if (!c.is_atom && !c.list.empty() && c.list[0].is_atom && c.list[0].atom == "assert") continue;
                            kept.push_back(c);
                        }
                        fr.commands = std::move(kept);
                    }
                } else if (head == "check-sat" || head == "check-sat-assuming") {
                    if (head == "check-sat-assuming") {
                        throw std::runtime_error("check-sat-assuming is not yet supported in QF_BV script mode");
                    }
                    saw_check_sat = true;
                    query_cmds.clear();
                    for (const auto& fr : stack) {
                        for (const auto& c : fr.commands) query_cmds.push_back(c);
                    }
                } else if (head == "declare-const" || head == "declare-fun" || head == "define-fun" || head == "assert") {
                    stack.back().commands.push_back(cmd);
                }
            }
            if (!saw_check_sat) {
                for (const auto& fr : stack) {
                    for (const auto& c : fr.commands) query_cmds.push_back(c);
                }
            }

            EnvMap empty_env;
            for (const auto& cmd : query_cmds) {
                const std::string& head = cmd.list[0].atom;
                if (head == "declare-const" && cmd.list.size() == 3) {
                    if (!cmd.list[1].is_atom) throw std::runtime_error("declare-const name must be a symbol");
                    uint32_t w = parse_sort_width(cmd.list[2]);
                    VarSym vs; vs.width = w;
                    uint32_t nbits = (w == 0u) ? 1u : w;
                    for (uint32_t i = 0; i < nbits; ++i) vs.bits.push_back(mk_lit(sat.new_var(), false));
                    syms[cmd.list[1].atom] = std::move(vs);
                    nullary_def_cache.clear();
                } else if (head == "declare-fun" && cmd.list.size() == 4) {
                    if (!cmd.list[1].is_atom) throw std::runtime_error("declare-fun name must be a symbol");
                    if (cmd.list[2].is_atom || !cmd.list[2].list.empty()) {
                        throw std::runtime_error("Uninterpreted functions with arguments are not supported in QF_BV");
                    }
                    uint32_t w = parse_sort_width(cmd.list[3]);
                    VarSym vs; vs.width = w;
                    uint32_t nbits = (w == 0u) ? 1u : w;
                    for (uint32_t i = 0; i < nbits; ++i) vs.bits.push_back(mk_lit(sat.new_var(), false));
                    syms[cmd.list[1].atom] = std::move(vs);
                    nullary_def_cache.clear();
                } else if (head == "define-fun" && cmd.list.size() == 5) {
                    if (!cmd.list[1].is_atom || cmd.list[2].is_atom) throw std::runtime_error("Malformed define-fun header");
                    (void)parse_sort_width(cmd.list[3]);
                    FunDef fd;
                    for (const auto& pr : cmd.list[2].list) {
                        if (pr.is_atom || pr.list.size() != 2 || !pr.list[0].is_atom) {
                            throw std::runtime_error("Malformed define-fun parameter");
                        }
                        (void)parse_sort_width(pr.list[1]);
                        fd.params.push_back(pr.list[0].atom);
                    }
                    fd.body = cmd.list[4];
                    defs[cmd.list[1].atom] = std::move(fd);
                    nullary_def_cache.clear();
                } else if (head == "assert" && cmd.list.size() == 2) {
                    asserts.push_back(cmd.list[1]);
                    VarSym cond = blast(cmd.list[1], empty_env, 0);
                    require_bool(cond, "assert");
                    sat.add_clause({cond.bits[0]});
                }
            }
        } catch (const std::exception& ex) {
            rep.error_msg = ex.what();
            finalize(rep, t0);
            return rep;
        }

        rep.num_assertions = asserts.size();
        rep.sat_vars = sat.num_vars();

        std::vector<uint32_t> core;
        double rem = std::max(0.05, time_limit_sec - std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
        rep.status = sat.solve_assumptions({}, rem, core);

        if (rep.status == SatStatus::SAT) {
            std::unordered_map<std::string, BigBV> concrete;
            for (const auto& [name, vs] : syms) {
                BigBV bv(vs.width);
                for (uint32_t i = 0; i < vs.bits.size(); ++i) {
                    if (sat.model_lit_val(vs.bits[i]) > 0) bv.set_bit(i, true);
                }
                rep.model.push_back({name, vs.width, bv.to_u64(), bv.to_hex()});
                concrete[name] = bv;
            }
            bool all_ok = true;
            try {
                std::unordered_map<std::string, BigBV> empty_locals;
                for (const auto& a : asserts) {
                    BigBV r = eval_concrete(a, concrete, empty_locals, defs, 0);
                    if (r.is_zero()) { all_ok = false; break; }
                }
            } catch (...) {
                all_ok = false;
            }
            rep.assertions_verified = all_ok;
        } else if (rep.status == SatStatus::UNSAT) {
            const std::string cnf_out = proof_prefix + ".cnf";
            const std::string drat_out = proof_prefix + ".drat";
            if (sat.verify_and_export_drat_proof(cnf_out, drat_out,
                                                 rep.drat_steps, rep.lrat_proof_verified)) {
                rep.drat_proof_verified = true;
                rep.cnf_proof_path = cnf_out;
                rep.drat_proof_path = drat_out;
            }
        }

        finalize(rep, t0);
        return rep;
    }

private:
    template<typename DefMap>
    static BigBV eval_concrete(
        const SExpr& e,
        const std::unordered_map<std::string, BigBV>& globals,
        const std::unordered_map<std::string, BigBV>& env,
        const DefMap& defs,
        int depth
    ) {
        if (depth > 256) throw std::runtime_error("eval_concrete recursion limit exceeded");
        auto parse_u32_eval = [](const std::string& s) -> uint32_t {
            if (s.empty()) throw std::runtime_error("Empty integer in eval_concrete");
            uint64_t val = 0;
            for (char c : s) {
                if (c < '0' || c > '9') throw std::runtime_error("Invalid integer in eval_concrete: " + s);
                val = val * 10u + static_cast<uint64_t>(c - '0');
                if (val > static_cast<uint64_t>(std::numeric_limits<uint32_t>::max())) {
                    throw std::runtime_error("Integer overflow in eval_concrete: " + s);
                }
            }
            return static_cast<uint32_t>(val);
        };
        if (e.is_atom) {
            if (e.atom == "true") return BigBV::make_bool(true);
            if (e.atom == "false") return BigBV::make_bool(false);
            if (e.atom.size() > 2 && e.atom[0] == '#' && e.atom[1] == 'b') return BigBV::from_bin(e.atom.substr(2));
            if (e.atom.size() > 2 && e.atom[0] == '#' && e.atom[1] == 'x') return BigBV::from_hex(e.atom.substr(2));
            auto it = env.find(e.atom);
            if (it != env.end()) return it->second;
            auto git = globals.find(e.atom);
            if (git != globals.end()) return git->second;
            auto dit = defs.find(e.atom);
            if (dit != defs.end() && dit->second.params.empty()) {
                std::unordered_map<std::string, BigBV> empty_locals;
                return eval_concrete(dit->second.body, globals, empty_locals, defs, depth + 1);
            }
            throw std::runtime_error("Unknown atom in eval_concrete: " + e.atom);
        }
        if (e.list.empty()) throw std::runtime_error("Empty S-expression in eval_concrete");
        if (e.list[0].is_atom && e.list[0].atom == "_" && e.list.size() == 3 && e.list[1].is_atom &&
            e.list[1].atom.rfind("bv", 0) == 0 && e.list[2].is_atom) {
            uint32_t w = parse_u32_eval(e.list[2].atom);
            return BigBV::from_dec(e.list[1].atom.substr(2), w);
        }
        if (!e.list[0].is_atom && e.list[0].list.size() >= 3 && e.list[0].list[0].is_atom &&
            e.list[0].list[0].atom == "_" && e.list.size() == 2 && e.list[0].list[1].is_atom) {
            const std::string& iop = e.list[0].list[1].atom;
            BigBV v = eval_concrete(e.list[1], globals, env, defs, depth + 1);
            if (iop == "extract" && e.list[0].list.size() == 4) {
                return BigBV::bv_extract(v, parse_u32_eval(e.list[0].list[2].atom),
                                         parse_u32_eval(e.list[0].list[3].atom));
            }
            if (iop == "zero_extend" && e.list[0].list.size() == 3) return BigBV::bv_zext(v, parse_u32_eval(e.list[0].list[2].atom));
            if (iop == "sign_extend" && e.list[0].list.size() == 3) return BigBV::bv_sext(v, parse_u32_eval(e.list[0].list[2].atom));
            if (iop == "repeat" && e.list[0].list.size() == 3)      return BigBV::bv_repeat(v, parse_u32_eval(e.list[0].list[2].atom));
            if (iop == "rotate_left" && e.list[0].list.size() == 3) return BigBV::bv_rotl(v, parse_u32_eval(e.list[0].list[2].atom));
            if (iop == "rotate_right" && e.list[0].list.size() == 3)return BigBV::bv_rotr(v, parse_u32_eval(e.list[0].list[2].atom));
            throw std::runtime_error("Unsupported indexed operator in eval_concrete: " + iop);
        }
        if (!e.list[0].is_atom) throw std::runtime_error("Non-atom operator head in eval_concrete");
        const std::string& op = e.list[0].atom;
        auto dit = defs.find(op);
        if (dit != defs.end() && e.list.size() == dit->second.params.size() + 1u) {
            std::unordered_map<std::string, BigBV> child;
            for (size_t i = 0; i < dit->second.params.size(); ++i) {
                child[dit->second.params[i]] = eval_concrete(e.list[i + 1u], globals, env, defs, depth + 1);
            }
            return eval_concrete(dit->second.body, globals, child, defs, depth + 1);
        }
        if (op == "let") {
            auto child = env;
            for (const auto& b : e.list[1].list) {
                if (!b.is_atom && b.list.size() == 2 && b.list[0].is_atom) {
                    child[b.list[0].atom] = eval_concrete(b.list[1], globals, env, defs, depth + 1);
                }
            }
            return eval_concrete(e.list[2], globals, child, defs, depth + 1);
        }
        if (op == "not") return BigBV::make_bool(eval_concrete(e.list[1], globals, env, defs, depth + 1).is_zero());
        if (op == "and") {
            for (size_t i = 1; i < e.list.size(); ++i) if (eval_concrete(e.list[i], globals, env, defs, depth + 1).is_zero()) return BigBV::make_bool(false);
            return BigBV::make_bool(true);
        }
        if (op == "or") {
            for (size_t i = 1; i < e.list.size(); ++i) if (!eval_concrete(e.list[i], globals, env, defs, depth + 1).is_zero()) return BigBV::make_bool(true);
            return BigBV::make_bool(false);
        }
        if (op == "xor") {
            bool r = !eval_concrete(e.list[1], globals, env, defs, depth + 1).is_zero();
            for (size_t i = 2; i < e.list.size(); ++i) r ^= !eval_concrete(e.list[i], globals, env, defs, depth + 1).is_zero();
            return BigBV::make_bool(r);
        }
        if (op == "=>") {
            bool r = !eval_concrete(e.list.back(), globals, env, defs, depth + 1).is_zero();
            for (size_t i = e.list.size() - 1; i > 1; --i) r = eval_concrete(e.list[i - 1], globals, env, defs, depth + 1).is_zero() || r;
            return BigBV::make_bool(r);
        }
        if (op == "ite") {
            return !eval_concrete(e.list[1], globals, env, defs, depth + 1).is_zero()
                ? eval_concrete(e.list[2], globals, env, defs, depth + 1)
                : eval_concrete(e.list[3], globals, env, defs, depth + 1);
        }
        if (op == "=") {
            BigBV f = eval_concrete(e.list[1], globals, env, defs, depth + 1);
            for (size_t i = 2; i < e.list.size(); ++i) if (f != eval_concrete(e.list[i], globals, env, defs, depth + 1)) return BigBV::make_bool(false);
            return BigBV::make_bool(true);
        }
        if (op == "distinct") {
            std::vector<BigBV> vs;
            for (size_t i = 1; i < e.list.size(); ++i) vs.push_back(eval_concrete(e.list[i], globals, env, defs, depth + 1));
            for (size_t i = 0; i < vs.size(); ++i)
                for (size_t j = i + 1; j < vs.size(); ++j)
                    if (vs[i] == vs[j]) return BigBV::make_bool(false);
            return BigBV::make_bool(true);
        }

        BigBV a = eval_concrete(e.list[1], globals, env, defs, depth + 1);
        if (op == "bvnot") return BigBV::bv_not(a);
        if (op == "bvneg") return BigBV::bv_neg(a);

        BigBV b = eval_concrete(e.list[2], globals, env, defs, depth + 1);
        if (op == "bvcomp") return BigBV::from_u64(a == b ? 1ULL : 0ULL, 1u);
        if (op == "bvnand") return BigBV::bv_not(BigBV::bv_and(a, b));
        if (op == "bvnor")  return BigBV::bv_not(BigBV::bv_or(a, b));
        if (op == "bvxnor") return BigBV::bv_not(BigBV::bv_xor(a, b));
        if (op == "bvand" || op == "bvor" || op == "bvxor") {
            BigBV acc = a;
            for (size_t i = 2; i < e.list.size(); ++i) {
                BigBV bi = (i == 2) ? b : eval_concrete(e.list[i], globals, env, defs, depth + 1);
                if (op == "bvand") acc = BigBV::bv_and(acc, bi);
                else if (op == "bvor") acc = BigBV::bv_or(acc, bi);
                else acc = BigBV::bv_xor(acc, bi);
            }
            return acc;
        }
        if (op == "bvadd") {
            BigBV acc = a;
            for (size_t i = 2; i < e.list.size(); ++i) acc = BigBV::bv_add(acc, (i == 2) ? b : eval_concrete(e.list[i], globals, env, defs, depth + 1));
            return acc;
        }
        if (op == "bvsub")  return BigBV::bv_sub(a, b);
        if (op == "bvmul") {
            BigBV acc = a;
            for (size_t i = 2; i < e.list.size(); ++i) acc = BigBV::bv_mul(acc, (i == 2) ? b : eval_concrete(e.list[i], globals, env, defs, depth + 1));
            return acc;
        }
        if (op == "bvudiv") return BigBV::bv_udiv_rem(a, b).first;
        if (op == "bvurem") return BigBV::bv_udiv_rem(a, b).second;
        if (op == "bvsdiv") return BigBV::bv_sdiv(a, b);
        if (op == "bvsrem") return BigBV::bv_srem(a, b);
        if (op == "bvsmod") return BigBV::bv_smod(a, b);
        if (op == "bvshl")  return BigBV::bv_shl(a, b);
        if (op == "bvlshr") return BigBV::bv_lshr(a, b);
        if (op == "bvashr") return BigBV::bv_ashr(a, b);
        if (op == "concat") return BigBV::bv_concat(a, b);
        if (op == "bvult")  return BigBV::make_bool(BigBV::cmp_unsigned(a, b) < 0);
        if (op == "bvule")  return BigBV::make_bool(BigBV::cmp_unsigned(a, b) <= 0);
        if (op == "bvugt")  return BigBV::make_bool(BigBV::cmp_unsigned(a, b) > 0);
        if (op == "bvuge")  return BigBV::make_bool(BigBV::cmp_unsigned(a, b) >= 0);
        if (op == "bvslt")  return BigBV::make_bool(BigBV::cmp_signed(a, b) < 0);
        if (op == "bvsle")  return BigBV::make_bool(BigBV::cmp_signed(a, b) <= 0);
        if (op == "bvsgt")  return BigBV::make_bool(BigBV::cmp_signed(a, b) > 0);
        if (op == "bvsge")  return BigBV::make_bool(BigBV::cmp_signed(a, b) >= 0);
        throw std::runtime_error("Unsupported operator in eval_concrete: " + op);
    }

    static bool parse_sexprs(const std::string& src, std::vector<SExpr>& out, std::string& err) {
        size_t pos = 0;
        auto skip_ws = [&]() {
            while (pos < src.size()) {
                if (src[pos] == ';') {
                    while (pos < src.size() && src[pos] != '\n') pos++;
                } else if (src[pos] == ' ' || src[pos] == '\t' || src[pos] == '\r' || src[pos] == '\n') {
                    pos++;
                } else break;
            }
        };

        std::function<bool(SExpr&)> parse_one = [&](SExpr& node) -> bool {
            skip_ws();
            if (pos >= src.size()) return false;
            if (src[pos] == '(') {
                pos++;
                node.is_atom = false;
                node.list.clear();
                while (true) {
                    skip_ws();
                    if (pos >= src.size()) { err = "Unclosed '(' in SMT2 input"; return false; }
                    if (src[pos] == ')') { pos++; return true; }
                    SExpr child;
                    if (!parse_one(child)) return false;
                    node.list.push_back(std::move(child));
                }
            }
            if (src[pos] == ')') { err = "Unexpected ')' in SMT2 input"; return false; }
            node.is_atom = true;
            size_t start = pos;
            if (src[pos] == '|') {
                pos++;
                while (pos < src.size() && src[pos] != '|') pos++;
                if (pos >= src.size()) { err = "Unclosed '|' symbol in SMT2 input"; return false; }
                pos++;
            } else if (src[pos] == '"') {
                pos++;
                while (pos < src.size()) {
                    if (src[pos] == '"' && pos + 1 < src.size() && src[pos + 1] == '"') { pos += 2; continue; }
                    if (src[pos] == '"') break;
                    pos++;
                }
                if (pos >= src.size()) { err = "Unclosed string literal in SMT2 input"; return false; }
                pos++;
            } else {
                while (pos < src.size() && src[pos] != '(' && src[pos] != ')' &&
                       src[pos] != ' ' && src[pos] != '\t' && src[pos] != '\r' && src[pos] != '\n' && src[pos] != ';') {
                    pos++;
                }
            }
            node.atom = src.substr(start, pos - start);
            return true;
        };

        while (true) {
            skip_ws();
            if (pos >= src.size()) break;
            SExpr form;
            if (!parse_one(form)) return false;
            out.push_back(std::move(form));
        }
        return true;
    }

    static void finalize(SmtBvReport& rep, const std::chrono::steady_clock::time_point& t0) {
        rep.elapsed_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        rudra::sovereign::Sha256 h;
        std::ostringstream ss;
        ss << "RUDRA_QFBV_SMT|" << rudra::sat_apex::sat_status_str(rep.status)
           << "|" << rep.assertions_verified << "|" << rep.num_assertions << "|" << rep.sat_vars;
        std::string s = ss.str();
        h.update(reinterpret_cast<const uint8_t*>(s.data()), s.size());
        rep.sha256_seal = h.hexdigest();
    }
};

} // namespace verify_apex
} // namespace rudra
