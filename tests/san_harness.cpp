#include "cpu_features.hpp"
#include "ct_gate.hpp"
#include "egraph.hpp"
#include "equiv_prover.hpp"
#include "ir.hpp"
#include "ir_parser.hpp"
#include "json_writer.hpp"
#include "kernels.hpp"
#include "maxsat_extractor.hpp"
#include "native_bench.hpp"
#include "program_vec_index.hpp"
#include "rudra/c_frontend.hpp"
#include "rudra/full_nist_bench.hpp"
#include "rudra/host_profile.hpp"
#include "rudra/scheduler.hpp"
#include "rudra_verify/rudra_sat_apex_engine.hpp"
#include "search_oracle.hpp"
#include "ternlog_synth.hpp"

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>

#if defined(__linux__) || defined(__unix__)
#include <unistd.h>
#endif

using namespace rudra;

namespace {

int g_checks = 0;

void check(bool cond, const char* msg) {
    ++g_checks;
    if (!cond) {
        throw std::runtime_error(std::string("ASSERTION FAILED: ") + msg);
    }
}

void test_cpu_and_arena() {
    const CpuCapabilities caps = detect_cpu_capabilities();
    check(!caps.vendor.empty(), "CPU vendor should be non-empty");
    check(safe_abs_i64(std::numeric_limits<int64_t>::min()) ==
              static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1ULL,
          "INT64_MIN safe_abs_i64 must not overflow");
    const Uint128Parts p = mul_u64_wide(0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL);
    check(p.lo == 1ULL && p.hi == 0xFFFFFFFFFFFFFFFEULL, "mul_u64_wide exactness");

    AlignedArena arena(4096U);
    uint64_t* arr = arena.alloc_array<uint64_t>(16U);
    check(arr != nullptr, "AlignedArena allocation failed");
    check((reinterpret_cast<uintptr_t>(arr) & 63U) == 0U, "AlignedArena must be 64-byte aligned");
    arr[0] = 42ULL;
    arr[15] = 99ULL;
    arena.reset();
    check(arena.used() == 0U, "AlignedArena reset");
}

void test_egraph() {
    // 1. Test HQC GF(2^8) mul-by-const -> GFNI_AFFINE exactness for ALL 256 byte values.
    const KernelSpec hqc = make_kernel("hqc_gf28_mul_const");
    const EGraphResult opt_hqc = EGraph::optimize(hqc.ir, 6U);
    check(opt_hqc.stats.rewrites_applied > 0U, "E-Graph should rewrite hqc_gf28_mul_const");
    const ProofResult pr_hqc = prove_equivalence(hqc.ir, opt_hqc.program);
    check(pr_hqc.verdict == EquivVerdict::PROVEN_EQUIV_EXHAUSTIVE,
          "hqc_gf28_mul_const must prove exhaustive equivalence");

    // 2. Test Keccak chi fusion (~a1) & (~~a2) -> ANDNOT(a1, a2).
    const KernelSpec kec = make_kernel("keccak_chi_row64");
    const EGraphResult opt_kec = EGraph::optimize(kec.ir, 6U);
    check(opt_kec.stats.extracted_cost_after <= opt_kec.stats.extracted_cost_before,
          "E-Graph must not worsen Keccak cost");
    const ProofResult pr_kec = prove_equivalence(kec.ir, opt_kec.program);
    check(pr_kec.verdict == EquivVerdict::PROVEN_EQUIV_SAT_UNSAT,
          "keccak_chi_row64 must prove SAT UNSAT equivalence");

    // 3. Test bit_permute_butterfly ROL/ROR cancellation.
    const KernelSpec bpb = make_kernel("bit_permute_butterfly");
    const EGraphResult opt_bpb = EGraph::optimize(bpb.ir, 6U);
    check(opt_bpb.stats.rewrites_applied > 0U, "E-Graph should cancel ROL/ROR pair");
    const ProofResult pr_bpb = prove_equivalence(bpb.ir, opt_bpb.program);
    check(pr_bpb.verdict == EquivVerdict::PROVEN_EQUIV_SAT_UNSAT,
          "bit_permute_butterfly must prove SAT UNSAT equivalence");

    // 4. Test XOR cancellation x ^ x -> 0.
    Program xp;
    xp.num_inputs = 1U;
    xp.bit_width = 64U;
    const uint32_t x = xp.add_input(0U);
    Node xr;
    xr.op = Op::XOR;
    xr.a = x;
    xr.b = x;
    xp.outputs = {xp.add_node(xr)};
    const EGraphResult xopt = EGraph::optimize(xp, 4U);
    const auto vals = xopt.program.eval_vec({0xDEADBEEFCAFEBABEULL});
    check(vals[0] == 0ULL, "x ^ x must fold to 0");
}

void test_vector_index_and_simd_dispatch() {
    const CpuCapabilities caps = detect_cpu_capabilities();
    SplitMix64 rng(0x12345678ULL);
    for (int t = 0; t < 32; ++t) {
        Fingerprint512 a;
        Fingerprint512 b;
        for (std::size_t i = 0; i < 8; ++i) {
            a.words[i] = rng.next();
            b.words[i] = rng.next();
        }
        const uint32_t d_port = hamming512_portable(a, b);
        if (caps.has_avx2) {
            check(hamming512_avx2(a, b) == d_port, "AVX2 hamming512 must match portable");
        }
        if (caps.has_avx512f && caps.has_vpopcntdq) {
            check(hamming512_avx512(a, b) == d_port, "AVX-512 VPOPCNTDQ hamming512 must match portable");
        }
    }

    const ProbeSuite probes = ProbeSuite::generate(1U, 8U, 42ULL, 64U);
    AlignedArena arena(8192U);
    uint64_t* scr = arena.alloc_array<uint64_t>(256U);
    uint64_t* out = arena.alloc_array<uint64_t>(16U);

    ProgramVecIndex idx(select_popcnt_backend(caps), 16U);
    const KernelSpec k = make_kernel("hqc_gf28_mul_const");
    const Fingerprint512 fp0 = compute_fingerprint512(k.ir, probes, scr, out);
    idx.insert(fp0, k.ir, 10.0);
    const auto knn = idx.query_knn(fp0, 1U);
    check(knn.size() == 1U && knn[0].hamming_distance == 0U, "KNN self-query must return distance 0");
}

void test_ct_gate() {
    // Clean kernels must pass.
    for (const auto& name : list_builtin_kernels()) {
        const KernelSpec s = make_kernel(name);
        check(CtGate::verify_ir(s.ir).passed, "Builtin kernel must pass CT gate");
        const std::string hdr = s.ir.emit_cpp_header("test_fn", s.supports_gfni);
        check(CtGate::verify_emitted_source(hdr).passed, "Emitted C++20 header must pass CT gate");
    }

    // Secret branch must be rejected.
    {
        Program bad;
        bad.num_inputs = 2U;
        const uint32_t a = bad.add_input(0U);
        const uint32_t b = bad.add_input(1U);
        Node br;
        br.op = Op::SECRET_BRANCH;
        br.a = a;
        br.b = b;
        bad.outputs = {bad.add_node(br)};
        check(!CtGate::verify_ir(bad).passed, "SECRET_BRANCH must fail CT gate");
    }

    // Zen 4 vpcompressw/vpcompressd trap must be rejected both in IR and text scan.
    {
        Program trap;
        trap.num_inputs = 1U;
        const uint32_t a = trap.add_input(0U);
        Node vt;
        vt.op = Op::VPCOMPRESS_MEM_TRAP;
        vt.a = a;
        trap.outputs = {trap.add_node(vt)};
        check(!CtGate::verify_ir(trap).passed, "VPCOMPRESS_MEM_TRAP must fail CT gate");
    }
    check(!CtGate::verify_emitted_source("_mm_mask_compressstoreu_epi16(p, m, v);").passed,
          "_mm_mask_compressstoreu_epi16 must be rejected");
    check(!CtGate::verify_emitted_source("_mm_mask_compressstoreu_epi32(p, m, v);").passed,
          "_mm_mask_compressstoreu_epi32 must be rejected");
}

void test_sat_miter_and_counterexample() {
    // Direct CNF SAT test.
    CnfFormula sat_f;
    const int32_t x1 = sat_f.new_var();
    const int32_t x2 = sat_f.new_var();
    sat_f.add_clause({x1, x2});
    sat_f.add_clause({-x1, x2});
    const SatSolveResult r_sat = solve_cnf_dpll(sat_f);
    check(r_sat.status == SatStatus::SAT && r_sat.model[static_cast<std::size_t>(x2)] == 1,
          "Simple SAT formula must solve to x2=1");

    // Direct CNF UNSAT test.
    CnfFormula unsat_f;
    const int32_t u = unsat_f.new_var();
    unsat_f.add_clause({u});
    unsat_f.add_clause({-u});
    check(solve_cnf_dpll(unsat_f).status == SatStatus::UNSAT, "Contradictory CNF must be UNSAT");

    // Intentional buggy kernel must yield COUNTEREXAMPLE_FOUND.
    Program ref;
    ref.num_inputs = 1U;
    ref.bit_width = 64U;
    const uint32_t ri = ref.add_input(0U);
    Node rn;
    rn.op = Op::XOR;
    rn.a = ri;
    rn.b = ref.add_const(0xFFULL);
    ref.outputs = {ref.add_node(rn)};

    Program bug;
    bug.num_inputs = 1U;
    bug.bit_width = 64U;
    const uint32_t bi = bug.add_input(0U);
    Node bn;
    bn.op = Op::XOR;
    bn.a = bi;
    bn.b = bug.add_const(0xFEULL);
    bug.outputs = {bug.add_node(bn)};

    const ProofResult pr = prove_equivalence(ref, bug);
    check(pr.verdict == EquivVerdict::COUNTEREXAMPLE_FOUND, "Buggy kernel must produce counterexample");
    check(!pr.counterexample_inputs.empty(), "Counterexample witness must be non-empty");
}

void test_json_writer() {
    JsonWriter jw(false);
    jw.begin_object();
    jw.kv_double("neg_zero", -0.0);
    jw.kv_double("nan_val", std::numeric_limits<double>::quiet_NaN());
    jw.kv_double("inf_val", std::numeric_limits<double>::infinity());
    jw.kv_string("esc", "line1\n\"quoted\"\\tab\t");
    jw.kv_bool("ok", true);
    jw.end_object();
    const std::string s = jw.str();
    check(s.find("-0.0") == std::string::npos, "JSON must normalize -0.0 to 0.0");
    check(s.find(":nan") == std::string::npos && s.find(":NaN") == std::string::npos,
          "JSON must emit null for NaN");
    check(s.find(":inf") == std::string::npos && s.find(":Inf") == std::string::npos &&
              s.find(":-inf") == std::string::npos && s.find(":-Inf") == std::string::npos,
          "JSON must emit null for Inf");
    check(s.find("\"nan_val\":null") != std::string::npos, "nan_val must be null");
    check(s.find("\"inf_val\":null") != std::string::npos, "inf_val must be null");
    check(s.find("\"neg_zero\":0.0") != std::string::npos, "neg_zero must serialize as 0.0");
}

void test_determinism_1t_2t_8t() {
    const CpuCapabilities caps = detect_cpu_capabilities();
    const KernelSpec spec = make_kernel("keccak_chi_row64");
    SearchConfig c1;
    c1.iterations = 120U;
    c1.seed = 0xABCDEF01ULL;
    c1.warmup_reps = 16U;
    c1.sample_rounds = 3U;
    c1.calls_per_sample = 32U;
    c1.threads = 1U;

    SearchConfig c2 = c1;
    c2.threads = 2U;
    SearchConfig c8 = c1;
    c8.threads = 8U;

    const SearchResult r1 = run_scep_vector_search(spec.ir, c1, caps);
    const SearchResult r2 = run_scep_vector_search(spec.ir, c2, caps);
    const SearchResult r8 = run_scep_vector_search(spec.ir, c8, caps);
    check(r1.deterministic_signature == r2.deterministic_signature, "Determinism failed: 1T != 2T");
    check(r1.deterministic_signature == r8.deterministic_signature, "Determinism failed: 1T != 8T");
}

void test_egraph_identities_v02() {
    // 1. ROTR(ROTL(x, r), r) -> x and ROTL(ROTR(x, r), r) -> x
    {
        Program p;
        p.num_inputs = 1U;
        p.bit_width = 64U;
        const uint32_t x = p.add_input(0U);
        Node rl; rl.op = Op::ROL; rl.a = x; rl.imm = 19ULL;
        const uint32_t t1 = p.add_node(rl);
        Node rr; rr.op = Op::ROR; rr.a = t1; rr.imm = 19ULL;
        p.outputs = {p.add_node(rr)};
        const EGraphResult opt = EGraph::optimize(p, 6U);
        const ProgramStats st = opt.program.compute_stats();
        check(st.live_nodes == 0U, "ROTR(ROTL(x, 19), 19) must collapse to 0 live ops");
        check(opt.program.eval_vec({0x0123456789ABCDEFULL})[0] == 0x0123456789ABCDEFULL,
              "ROTR(ROTL(x, 19), 19) must preserve x");
    }
    {
        Program p;
        p.num_inputs = 1U;
        p.bit_width = 64U;
        const uint32_t x = p.add_input(0U);
        Node rr; rr.op = Op::ROR; rr.a = x; rr.imm = 7ULL;
        const uint32_t t1 = p.add_node(rr);
        Node rl; rl.op = Op::ROL; rl.a = t1; rl.imm = 7ULL;
        p.outputs = {p.add_node(rl)};
        const EGraphResult opt = EGraph::optimize(p, 6U);
        check(opt.program.compute_stats().live_nodes == 0U, "ROTL(ROTR(x, 7), 7) must collapse to 0 live ops");
    }

    // 2. XOR(x, 0)->x, XOR(0, x)->x, AND(x, ~0)->x, OR(x, 0)->x
    auto check_bin_identity = [](Op op, uint64_t cval, bool const_on_left, const char* msg) {
        Program p;
        p.num_inputs = 1U;
        p.bit_width = 64U;
        const uint32_t x = p.add_input(0U);
        const uint32_t c = p.add_const(cval);
        Node n;
        n.op = op;
        n.a = const_on_left ? c : x;
        n.b = const_on_left ? x : c;
        p.outputs = {p.add_node(n)};
        const EGraphResult opt = EGraph::optimize(p, 6U);
        check(opt.program.compute_stats().live_nodes == 0U, msg);
        check(opt.program.eval_vec({0xFEDCBA9876543210ULL})[0] == 0xFEDCBA9876543210ULL, msg);
    };
    check_bin_identity(Op::XOR, 0ULL, false, "XOR(x, 0) must collapse to x");
    check_bin_identity(Op::XOR, 0ULL, true, "XOR(0, x) must collapse to x");
    check_bin_identity(Op::AND, ~0ULL, false, "AND(x, ~0) must collapse to x");
    check_bin_identity(Op::OR, 0ULL, false, "OR(x, 0) must collapse to x");

    // 3. ROTL(x, 0)->x, ROTR(x, 0)->x, SHL(x, 0)->x, SHR(x, 0)->x
    auto check_zero_shift = [](Op op, const char* msg) {
        Program p;
        p.num_inputs = 1U;
        p.bit_width = 64U;
        const uint32_t x = p.add_input(0U);
        Node n; n.op = op; n.a = x; n.imm = 0ULL;
        p.outputs = {p.add_node(n)};
        const EGraphResult opt = EGraph::optimize(p, 6U);
        check(opt.program.compute_stats().live_nodes == 0U, msg);
    };
    check_zero_shift(Op::ROL, "ROTL(x, 0) must collapse to x");
    check_zero_shift(Op::ROR, "ROTR(x, 0) must collapse to x");
    check_zero_shift(Op::SHL, "SHL(x, 0) must collapse to x");
    check_zero_shift(Op::SHR, "SHR(x, 0) must collapse to x");

    // 4. Verify hqc_gf28_mul_const eliminates v0^0 AND emits real GFNI intrinsic.
    const KernelSpec hqc = make_kernel("hqc_gf28_mul_const");
    const EGraphResult hopt = EGraph::optimize(hqc.ir, 6U);
    check(hopt.program.compute_stats().live_nodes == 1U, "hqc_gf28_mul_const must reduce to 1 GFNI_AFFINE op");
    const std::string hdr = hopt.program.emit_cpp_header("rudra_hqc_gf28_mul_const", true);
    check(hdr.find("_mm_gf2p8affine_epi64_epi8") != std::string::npos,
          "hqc_gf28_mul_const header must emit real _mm_gf2p8affine_epi64_epi8 intrinsic");
    check(hdr.find("v0 ^ v1") == std::string::npos,
          "hqc_gf28_mul_const header must not contain dead XOR 0");
    check(hdr.find("gf28_mul_lanes_ct") == std::string::npos,
          "hqc_gf28_mul_const GFNI-lowered header must not emit software gf28_mul_lanes_ct loop");
}

void test_dudect_honesty_v02() {
    const CpuCapabilities caps = detect_cpu_capabilities();
    const KernelSpec spec = make_kernel("keccak_chi_row64");
    const DudectResult dr = run_dudect_check(spec.ir, 512ULL, 0xD0DEC7ULL, caps.has_rdtscp);
    check(dr.threshold == 4.5, "dudect threshold must be 4.5");
    check(!dr.outlier_cropping_applied, "outlier_cropping_applied must be accurately false");
    const bool expected_pass = (dr.max_abs_t < 4.5) && (dr.final_abs_t < 4.5);
    check(dr.pass_no_leak == expected_pass, "dudect pass_no_leak must strictly honor max_abs_t < 4.5");
    if (!dr.pass_no_leak) {
        check(dr.verdict == "INCONCLUSIVE_JITTER_OR_LEAK",
              "Elevated max_abs_t must emit INCONCLUSIVE_JITTER_OR_LEAK");
    } else {
        check(dr.verdict == "PASS_NO_STATISTICAL_LEAK",
              "Clean max_abs_t < 4.5 must emit PASS_NO_STATISTICAL_LEAK");
    }
}

void test_ternlog_and_v03_vectors() {
    // 1. Automated discovery of Keccak chi imm8 == 0xD2 (NEVER hard-coded!).
    TernlogMatch chi;
    check(synthesize_keccak_chi_ternlog_auto(chi), "keccak_chi VPTERNLOGQ synthesis must succeed");
    check(chi.imm8 == 0xD2U, "keccak_chi (a ^ ((~b) & c)) must auto-discover imm8 == 0xD2");
    check(chi.truth_table_verified, "keccak_chi imm8 must pass 8/8 truth table");
    check(chi.sat_verified && chi.proof_verdict == EquivVerdict::PROVEN_EQUIV_SAT_UNSAT,
          "keccak_chi imm8 must be proven UNSAT by DPLL SAT miter");

    // 2. Automated discovery of 3-input XOR imm8 == 0x96.
    TernlogMatch xor3;
    check(synthesize_xor3_ternlog_auto(xor3), "xor3 VPTERNLOGQ synthesis must succeed");
    check(xor3.imm8 == 0x96U, "xor3 (a ^ b ^ c) must auto-discover imm8 == 0x96");
    check(xor3.truth_table_verified && xor3.sat_verified, "xor3 imm8 must pass 8/8 + SAT miter");

    // 3. Multi-bit random spot-check of ternlog_eval_u64.
    for (uint64_t i = 0; i < 64ULL; ++i) {
        const uint64_t a = i * 0x9E3779B97F4A7C15ULL;
        const uint64_t b = (i + 7ULL) * 0xBF58476D1CE4E5B9ULL;
        const uint64_t c = (i + 13ULL) * 0x94D049BB133111EBULL;
        check(ternlog_eval_u64(a, b, c, chi.imm8) == (a ^ ((~b) & c)),
              "ternlog_eval_u64(0xD2) must match Keccak chi on all 64 bits");
        check(ternlog_eval_u64(a, b, c, xor3.imm8) == (a ^ b ^ c),
              "ternlog_eval_u64(0x96) must match 3-input XOR on all 64 bits");
    }

    // 4. Verify keccak_chi_row64 emitted header keeps pure GPR (MaxSAT GPR<->XMM fix)
    //    while recording certified DRAT+LRAT imm8 = 0xD2 proof for wide SIMD lowering.
    const KernelSpec ks = make_kernel("keccak_chi_row64");
    const std::string khdr = ks.ir.emit_cpp_header("rudra_keccak_chi_row64", false);
    check(khdr.find("GPR<->XMM") != std::string::npos,
          "keccak_chi_row64 header must document MaxSAT GPR<->XMM decision");
    check(khdr.find("0xD2") != std::string::npos,
          "keccak_chi_row64 header must record auto-discovered imm8 0xD2 proof");
    check(khdr.find("_mm_ternarylogic_epi64") == std::string::npos,
          "scalar 64-bit keccak_chi_row64 must stay in pure GPR (no 1-lane XMM crossing)");
    check(CtGate::verify_emitted_source(khdr).passed,
          "keccak_chi_row64 emitted header must pass CT & Zen-4 trap gate");

    // 5. Verify all 6 vectorized emitted headers pass CT/Zen-4 trap gate and contain real target intrinsics.
    const std::vector<std::string> vnames = list_vector_benchmarks();
    check(vnames.size() == 6U, "v0.4 must expose 6 vectorized benchmarks");
    for (const std::string& vn : vnames) {
        const std::string vh = emit_vector_kernel_header(vn, chi.imm8, xor3.imm8);
        check(CtGate::verify_emitted_source(vh).passed, "vector header must pass CT & Zen-4 trap gate");
        check(vh.find("__builtin_cpu_supports") != std::string::npos,
              "vector header must include runtime CPUID guard");
    }
    check(emit_vector_kernel_header("aes_sbox_gfni_vec64", chi.imm8, xor3.imm8).find("_mm512_gf2p8affineinv_epi64_epi8") != std::string::npos,
          "aes_sbox_gfni_vec64 must emit _mm512_gf2p8affineinv_epi64_epi8");
    check(emit_vector_kernel_header("qldpc_syndrome_parity_vec64", chi.imm8, xor3.imm8).find("_mm512_popcnt_epi64") != std::string::npos,
          "qldpc_syndrome_parity_vec64 must emit _mm512_popcnt_epi64");
    check(emit_vector_kernel_header("ascon_sbox_vec8", chi.imm8, xor3.imm8).find("_mm512_ternarylogic_epi64") != std::string::npos,
          "ascon_sbox_vec8 must emit _mm512_ternarylogic_epi64");
}

void test_v04_certified_drat_maxsat_ascon() {
    // 1. Certified DRAT+LRAT UNSAT miter on Keccak chi 0xD2 and XOR3 0x96.
    TernlogMatch chi;
    check(synthesize_keccak_chi_ternlog_auto(chi), "chi DRAT/LRAT miter must succeed");
    check(chi.drat_proof_verified && chi.lrat_proof_verified,
          "chi proof must verify BOTH DRAT and LRAT");
    check(chi.cert_status == "UNSAT_PROVEN",
          "chi cert_status must be UNSAT_PROVEN only when DRAT+LRAT verified");

    TernlogMatch xor3;
    check(synthesize_xor3_ternlog_auto(xor3), "xor3 DRAT/LRAT miter must succeed");
    check(xor3.drat_proof_verified && xor3.lrat_proof_verified,
          "xor3 proof must verify BOTH DRAT and LRAT");

    // 2. Certified SAT counterexample witness.
    CnfFormula f;
    const int32_t a = f.new_var();
    const int32_t b = f.new_var();
    f.add_clause({a, b});
    f.add_clause({-a});
    const SatSolveResult sr = solve_cnf_certified(f);
    check(sr.status == SatStatus::SAT && sr.cert_status == "SAT_PROVEN",
          "satisfiable formula must return SAT_PROVEN");
    check(sr.model[static_cast<std::size_t>(a)] == 0 && sr.model[static_cast<std::size_t>(b)] == 1,
          "SAT witness model indexing must yield a=0, b=1");

    // 3. Exact RC2 MaxSAT extraction optimality + shared-DAG beats naive greedy.
    const MaxSatExtractResult demo = solve_maxsat_choice_graph_demo();
    check(demo.maxsat_optimal && demo.cost_verified, "MaxSAT demo must prove verified optimality");
    check(demo.maxsat_exact_cost == 7ULL && demo.maxsat_exact_cost < demo.greedy_cost,
          "Exact MaxSAT must beat naive tree greedy (7 < 11)");

    const KernelSpec kec = make_kernel("keccak_chi_row64");
    const MaxSatExtractResult kms = extract_program_maxsat_report(kec.ir, false, 6U, 5.0);
    check(kms.maxsat_optimal && kms.maxsat_exact_cost <= kms.greedy_cost,
          "keccak_chi_row64 MaxSAT must prove optimal cost <= greedy");
    check(kms.prefer_scalar_gpr_over_xmm && kms.gpr_xmm_crossings_avoided >= 1U,
          "keccak_chi_row64 scalar MaxSAT must avoid GPR<->XMM crossing");

    // 4. Ascon 5-bit S-box certified DRAT/LRAT miter proof.
    const ProofResult ascon_pr = prove_ascon_sbox_certified(chi.imm8, "");
    check(ascon_pr.verdict == EquivVerdict::PROVEN_EQUIV_SAT_UNSAT,
          "ascon_sbox_vec8 must be proven SAT UNSAT");
    check(ascon_pr.drat_proof_verified && ascon_pr.lrat_proof_verified &&
              ascon_pr.cert_status == "UNSAT_PROVEN",
          "ascon_sbox_vec8 must verify BOTH DRAT and LRAT");

    // 5. SHA-256 NIST standard vector check ("abc").
    check(sha256_string_hex("abc") ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "SHA-256('abc') must match NIST FIPS 180-4 test vector");
}

void test_v05_bitstrata_ann() {
    const CpuCapabilities caps = detect_cpu_capabilities();

    // 1. Verify exact 64B cacheline size & alignment + 128B dual-cacheline scratch heap alignment.
    check(sizeof(Fingerprint512) == 64U, "Fingerprint512 must be exactly 64 bytes");
    check(alignof(Fingerprint512) == 64U, "Fingerprint512 must be alignas(64)");
    check(alignof(TopKScratch) == 128U, "TopKScratch must be alignas(128)");

    FlatHammingAnnIndex idx(256U);
    idx.resize(256U);
    check(idx.is_aligned_64(), "FlatHammingAnnIndex base pointer must be 64-byte aligned");
    check(idx.bytes() == 256U * 64U, "FlatHammingAnnIndex byte footprint must equal N * 64");

    // 2. Deterministic tie-breaking on (hamming_dist, program_id).
    SplitMix64 rng(0xB17572A7AULL);
    Fingerprint512 base_fp;
    for (std::size_t w = 0U; w < 8U; ++w) base_fp.words[w] = rng.next();

    // Place identical clones at arbitrary indices to force exact distance ties.
    for (std::size_t i = 0U; i < 256U; ++i) {
        for (std::size_t w = 0U; w < 8U; ++w) {
            idx.data()[i].words[w] = rng.next();
        }
    }
    idx.data()[17] = base_fp;
    idx.data()[42] = base_fp;
    idx.data()[5] = base_fp;
    idx.data()[199] = base_fp;

    // Flip exactly 3 bits at indices 80 and 12 (should tie at dist=3, 12 < 80).
    auto flip_bits = [](const Fingerprint512& src, std::size_t count) {
        Fingerprint512 fp = src;
        for (std::size_t b = 0U; b < count; ++b) {
            fp.words[b >> 6U] ^= (1ULL << (b & 63U));
        }
        return fp;
    };
    idx.data()[80] = flip_bits(base_fp, 3U);
    idx.data()[12] = flip_bits(base_fp, 3U);

    TopKScratch sc_port, sc_simd;
    idx.query_top_k(base_fp, 10U, PopcntBackend::SCALAR_FALLBACK, sc_port);
    check(sc_port.size == 10U, "Top-10 query must return 10 matches");
    check(sc_port.heap[0].hamming_dist == 0U && sc_port.heap[0].program_id == 5U, "Tie #1 must pick pid=5");
    check(sc_port.heap[1].hamming_dist == 0U && sc_port.heap[1].program_id == 17U, "Tie #2 must pick pid=17");
    check(sc_port.heap[2].hamming_dist == 0U && sc_port.heap[2].program_id == 42U, "Tie #3 must pick pid=42");
    check(sc_port.heap[3].hamming_dist == 0U && sc_port.heap[3].program_id == 199U, "Tie #4 must pick pid=199");
    check(sc_port.heap[4].hamming_dist == 3U && sc_port.heap[4].program_id == 12U, "Tie #5 (d=3) must pick pid=12");
    check(sc_port.heap[5].hamming_dist == 3U && sc_port.heap[5].program_id == 80U, "Tie #6 (d=3) must pick pid=80");

    // 3. Verify SIMD (AVX-512 VPOPCNTDQ / AVX2) matches portable scalar bit-exact for top-10.
    const PopcntBackend simd_b = select_popcnt_backend(caps);
    idx.query_top_k(base_fp, 10U, simd_b, sc_simd);
    check(sc_simd.size == sc_port.size, "SIMD top-10 size must equal scalar top-10");
    for (std::size_t r = 0U; r < 10U; ++r) {
        check(sc_simd.heap[r] == sc_port.heap[r], "SIMD top-10 match must equal scalar bit-for-bit");
    }

    // 4. Verify non-multiple-of-4 tail handling (N = 259) and OpenMP 1T == 2T == 8T exact recall@10.
    idx.resize(259U);
    for (std::size_t i = 256U; i < 259U; ++i) {
        idx.data()[i] = flip_bits(base_fp, 1U + (i - 256U));
    }
    AlignedFp512Vec queries;
    queries.resize(16U);
    for (std::size_t q = 0U; q < 16U; ++q) {
        queries[q] = (q == 0U) ? base_fp : idx.data()[q * 11U];
    }
    std::vector<AnnMatch> out_s, out_1t, out_2t, out_8t;
    idx.query_batch_parallel(queries.data(), queries.size(), 10U, PopcntBackend::SCALAR_FALLBACK, 1U, out_s);
    idx.query_batch_parallel(queries.data(), queries.size(), 10U, simd_b, 1U, out_1t);
    idx.query_batch_parallel(queries.data(), queries.size(), 10U, simd_b, 2U, out_2t);
    idx.query_batch_parallel(queries.data(), queries.size(), 10U, simd_b, 8U, out_8t);
    check(out_1t == out_s && out_2t == out_s && out_8t == out_s,
          "ANN batch 1T/2T/8T must equal scalar bit-for-bit (recall@10 == 1.0)");

    // 5. Compact 50K-compatible smoke run (2,048 states, 32 queries) verifying recall@10 == 1.0000 in sanitizer.
    const AnnBenchReport rep = run_ann_50k_benchmark(caps, 4U, 0x5CE92026ULL, 2048U, 32U, 10U);
    check(rep.aligned_64_ok, "ANN benchmark table must be 64-byte aligned");
    check(rep.exact_match_simd_vs_scalar && rep.exact_match_omp_vs_scalar,
          "ANN benchmark must achieve exact 1.0000 recall@10 across SIMD and OpenMP");
    check(rep.recall_at_10 == 1.0, "ANN recall@10 must equal exactly 1.0");
}

void test_v110_ir_parser_and_custom_pipeline() {
    // 1. Valid example 1: Keccak chi (auto-discovers 0xD2 + DRAT/LRAT UNSAT_PROVEN).
    const IrParseResult r_chi = parse_ir_file("examples/custom_keccak_chi3.ir");
    check(r_chi.ok, "examples/custom_keccak_chi3.ir must parse cleanly");
    check(r_chi.program.name == "custom_keccak_chi3", "chi IR name mismatch");
    check(r_chi.program.bit_width == 64U && r_chi.program.num_inputs == 3U, "chi IR header mismatch");
    check(CtGate::verify_ir(r_chi.program).passed, "chi IR must pass CT gate");
    const EGraphResult eg_chi = EGraph::optimize(r_chi.program, 6U);
    auto tls_chi = discover_all_ternlogs(eg_chi.program, 2U);
    if (tls_chi.empty()) tls_chi = discover_all_ternlogs(r_chi.program, 2U);
    check(!tls_chi.empty() && tls_chi[0].imm8 == 0xD2U, "custom_keccak_chi3.ir must auto-discover imm8=0xD2");
    check(tls_chi[0].drat_proof_verified && tls_chi[0].lrat_proof_verified,
          "custom_keccak_chi3.ir ternlog must have verified DRAT+LRAT proof");
    const ProofResult pr_chi = prove_equivalence(r_chi.program, eg_chi.program);
    check(pr_chi.verdict == EquivVerdict::PROVEN_EQUIV_SAT_UNSAT && pr_chi.cert_status == "UNSAT_PROVEN",
          "custom_keccak_chi3.ir e-graph equivalence must be UNSAT_PROVEN");

    // 2. Valid example 2: 3-input XOR mix (cancels redundant ops + discovers 0x96).
    const IrParseResult r_xor = parse_ir_file("examples/custom_xor3_mix.ir");
    check(r_xor.ok, "examples/custom_xor3_mix.ir must parse cleanly");
    const ProgramStats st_xor_before = r_xor.program.compute_stats();
    const EGraphResult eg_xor = EGraph::optimize(r_xor.program, 6U);
    const ProgramStats st_xor_after = eg_xor.program.compute_stats();
    check(st_xor_after.live_nodes < st_xor_before.live_nodes,
          "custom_xor3_mix.ir e-graph must cancel redundant ops");
    auto tls_xor = discover_all_ternlogs(eg_xor.program, 2U);
    check(!tls_xor.empty() && tls_xor[0].imm8 == 0x96U, "custom_xor3_mix.ir must auto-discover imm8=0x96");
    check(tls_xor[0].drat_proof_verified && tls_xor[0].lrat_proof_verified,
          "custom_xor3_mix.ir ternlog must have verified DRAT+LRAT proof");
    const ProofResult pr_xor = prove_equivalence(r_xor.program, eg_xor.program);
    check(pr_xor.verdict == EquivVerdict::PROVEN_EQUIV_SAT_UNSAT && pr_xor.cert_status == "UNSAT_PROVEN",
          "custom_xor3_mix.ir e-graph equivalence must be UNSAT_PROVEN");

    // 3. Acyclic out-of-order definitions accepted & topologically sorted.
    const char* ooo_ir =
        "kernel ooo_ok 64 2\n"
        "y = xor a b\n"
        "a = in 0\n"
        "b = in 1\n"
        "out y\n";
    const IrParseResult r_ooo = parse_ir_text(ooo_ir);
    check(r_ooo.ok, "acyclic forward-reference IR should topologically sort cleanly");
    check(r_ooo.program.eval_vec({0x55ULL, 0xAAULL})[0] == 0xFFULL, "topological eval correctness");

    // 4. Exhaustive malformed / fuzz input rejection (zero crashes / UB).
    const char* bad_inputs[] = {
        "",
        "   # comment only\n",
        "v0 = in 0\nout v0\n",                                   // missing kernel header
        "kernel ../evil 64 1\nv0 = in 0\nout v0\n",              // path traversal name
        "kernel bad_bw 12 1\nv0 = in 0\nout v0\n",               // unsupported bit width
        "kernel bad_ni 64 0\nv0 = const 1\nout v0\n",            // zero inputs
        "kernel bad_in 64 2\nv0 = in 2\nout v0\n",               // input out of range
        "kernel undef_r 64 1\nv0 = xor a b\nout v0\n",           // undefined register
        "kernel dup_r 64 1\nv0 = in 0\nv0 = not v0\nout v0\n",   // duplicate definition
        "kernel cyc_r 64 1\nv0 = in 0\nv1 = xor v0 v2\nv2 = xor v0 v1\nout v1\n", // cycle
        "kernel self_cyc 64 1\nv0 = not v0\nout v0\n",           // self-cycle
        "kernel bad_op 64 2\nv0 = in 0\nv1 = in 1\nv2 = secret_branch v0 v1\nout v2\n", // disallowed op
        "kernel unk_op 64 1\nv0 = in 0\nv1 = foobar v0\nout v1\n", // unknown op
        "kernel arity_xor 64 1\nv0 = in 0\nv1 = xor v0\nout v1\n", // wrong arity
        "kernel arity_not 64 1\nv0 = in 0\nv1 = not v0 v0\nout v1\n", // wrong arity
        "kernel no_out 64 1\nv0 = in 0\n",                       // missing out
        "kernel bad_sh 64 1\nv0 = in 0\nv1 = shl v0 64\nout v1\n", // shift >= 64
        "kernel neg_c 64 1\nv0 = const -5\nout v0\n",            // negative constant
        "kernel dup_k 64 1\nkernel dup_k 64 1\nv0 = in 0\nout v0\n", // duplicate kernel
        "kernel dup_o 64 1\nv0 = in 0\nout v0\nout v0\n",        // duplicate out
        "kernel aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 64 1\nv0 = in 0\nout v0\n", // >64 char name
    };
    for (const char* bad : bad_inputs) {
        const IrParseResult br = parse_ir_text(bad);
        check(!br.ok, "malformed IR input must be cleanly rejected");
    }
    check(!parse_ir_file("examples/does_not_exist_12345.ir").ok, "missing IR file must return error");
}

void test_batch1_fixes() {
    // F-01: Real constant-time GF28_INV and CLMUL emission + refusal on unsupported ops.
    {
        Program p;
        p.name = "f01_inv_clmul";
        p.num_inputs = 2;
        p.bit_width = 64;
        const uint32_t x = p.add_input(0);
        const uint32_t y = p.add_input(1);
        Node n_inv;
        n_inv.op = Op::GF28_INV;
        n_inv.a = x;
        const uint32_t inv_id = p.add_node(n_inv);
        Node n_clm;
        n_clm.op = Op::CLMUL;
        n_clm.a = x;
        n_clm.b = y;
        const uint32_t clm_id = p.add_node(n_clm);
        p.outputs = {inv_id, clm_id};

        const std::string hdr = p.emit_cpp_header("rudra_f01_test", false);
        check(!hdr.empty(), "F-01 header with GF28_INV and CLMUL must emit");
        check(hdr.find("gf28_inv_lanes_ct(") != std::string::npos,
              "F-01 header must emit gf28_inv_lanes_ct helper");
        check(hdr.find("clmul64_lo_ct(") != std::string::npos,
              "F-01 header must emit clmul64_lo_ct helper");
        check(hdr.find("v2 = v0;") == std::string::npos,
              "F-01 must not emit identity placeholder for GF28_INV");
        check(hdr.find("v3 = v0 ^ v1;") == std::string::npos,
              "F-01 must not emit XOR placeholder for CLMUL");

#if defined(__linux__) || defined(__unix__)
        char tmpl[] = "/tmp/rudra_f01_XXXXXX";
        char* dptr = mkdtemp(tmpl);
        check(dptr != nullptr, "F-01 mkdtemp must succeed");
        const std::filesystem::path tmp_dir(dptr);
        const std::filesystem::path hdr_file = tmp_dir / "f01.hpp";
        const std::filesystem::path src_file = tmp_dir / "driver.cpp";
        const std::filesystem::path bin_file = tmp_dir / "driver";
        {
            std::ofstream ofs(hdr_file, std::ios::binary | std::ios::trunc);
            ofs << hdr;
        }
        {
            std::ofstream ofs(src_file, std::ios::binary | std::ios::trunc);
            ofs << "#include \"f01.hpp\"\n"
                << "#include <array>\n"
                << "#include <cstdint>\n"
                << "#include <iostream>\n"
                << "int main() {\n"
                << "    const std::array<std::array<uint64_t, 2>, 5> vs = {{\n"
                << "        {0ULL, 0ULL},\n"
                << "        {1ULL, 0x13ULL},\n"
                << "        {0x53ULL, 0xCAULL},\n"
                << "        {0xFF00AA5512345678ULL, 0x87654321FEDCBA98ULL},\n"
                << "        {0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL}\n"
                << "    }};\n"
                << "    for (const auto& v : vs) {\n"
                << "        const auto r = rudra_synth::rudra_f01_test(v);\n"
                << "        std::cout << r[0] << ' ' << r[1] << '\\n';\n"
                << "    }\n"
                << "    return 0;\n"
                << "}\n";
        }
        const std::string cmd =
            "g++ -O2 -std=c++20 -Wall -Wextra -Werror \"" + src_file.string() +
            "\" -o \"" + bin_file.string() + "\" && \"" + bin_file.string() + "\"";
        FILE* pipe = popen(cmd.c_str(), "r");
        check(pipe != nullptr, "F-01 popen compile+run");
        std::string out_txt;
        char buf[256];
        while (fgets(buf, sizeof(buf), pipe) != nullptr) {
            out_txt += buf;
        }
        const int rc = pclose(pipe);
        std::error_code rm_ec;
        std::filesystem::remove_all(tmp_dir, rm_ec);
        check(rc == 0, "F-01 emitted header must compile cleanly and run");
        const std::array<std::array<uint64_t, 2>, 5> vs = {{
            {0ULL, 0ULL},
            {1ULL, 0x13ULL},
            {0x53ULL, 0xCAULL},
            {0xFF00AA5512345678ULL, 0x87654321FEDCBA98ULL},
            {0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL}
        }};
        std::istringstream iss(out_txt);
        for (const auto& v : vs) {
            uint64_t got0 = 0ULL;
            uint64_t got1 = 0ULL;
            check(static_cast<bool>(iss >> got0 >> got1), "F-01 emitted header output parse");
            const std::vector<uint64_t> exp = p.eval_vec({v[0], v[1]});
            check(got0 == exp[0], "F-01 GF28_INV emitted C++ must match Program::eval bit-for-bit");
            check(got1 == exp[1], "F-01 CLMUL emitted C++ must match Program::eval bit-for-bit");
        }
#endif

        Program bad;
        bad.name = "f01_bad";
        bad.num_inputs = 2;
        bad.bit_width = 64;
        const uint32_t bx = bad.add_input(0);
        const uint32_t by = bad.add_input(1);
        Node sb;
        sb.op = Op::SECRET_BRANCH;
        sb.a = bx;
        sb.b = by;
        bad.outputs = {bad.add_node(sb)};
        check(bad.emit_cpp_header("rudra_f01_bad", false).empty(),
              "F-01 emit_cpp_header must return empty string for unsupported/non-CT op");
    }

    // F-02: Stress EGraph rewrite/rebuild loops to trigger reallocations under ASan/UBSan.
    {
        Program p;
        p.name = "f02_stress";
        p.num_inputs = 4;
        p.bit_width = 64;
        const uint32_t a = p.add_input(0);
        const uint32_t b = p.add_input(1);
        const uint32_t c = p.add_input(2);
        const uint32_t d = p.add_input(3);
        uint32_t cur = a;
        for (int k = 0; k < 40; ++k) {
            Node n1; n1.op = Op::NOT; n1.a = cur;
            const uint32_t nt = p.add_node(n1);
            Node n2; n2.op = Op::AND; n2.a = nt; n2.b = (k % 2 == 0) ? b : c;
            const uint32_t an = p.add_node(n2);
            Node n3; n3.op = Op::XOR; n3.a = an; n3.b = (k % 3 == 0) ? d : b;
            const uint32_t xr = p.add_node(n3);
            Node n4; n4.op = Op::OR; n4.a = xr; n4.b = cur;
            const uint32_t or_id = p.add_node(n4);
            Node n5; n5.op = Op::NOT; n5.a = or_id;
            const uint32_t n5_id = p.add_node(n5);
            Node n6; n6.op = Op::NOT; n6.a = n5_id;
            cur = p.add_node(n6);
        }
        p.outputs = {cur};
        const EGraphResult opt = EGraph::optimize(p, 5U);
        const std::vector<uint64_t> in = {0x1234ULL, 0xABCDULL, 0x55AAULL, 0xF0F0ULL};
        check(opt.program.eval_vec(in)[0] == p.eval_vec(in)[0],
              "F-02 EGraph stress optimization must preserve semantics cleanly");
    }

    // F-03: >512-node DAG in run_scep_vector_search must dynamically size AlignedArena.
    {
        Program p;
        p.name = "f03_big_dag";
        p.num_inputs = 2;
        p.bit_width = 64;
        uint32_t x = p.add_input(0);
        const uint32_t y = p.add_input(1);
        for (int k = 0; k < 650; ++k) {
            Node n;
            n.op = (k % 2 == 0) ? Op::XOR : Op::OR;
            n.a = x;
            n.b = y;
            x = p.add_node(n);
        }
        p.outputs = {x};
        check(p.nodes.size() > 512U, "F-03 test DAG must exceed old 512-node arena limit");
        SearchConfig cfg;
        cfg.iterations = 12U;
        cfg.threads = 2U;
        cfg.seed = 0xBADC0DEULL;
        const SearchResult sr = run_scep_vector_search(p, cfg, detect_cpu_capabilities());
        const std::vector<uint64_t> in = {0xDEADBEEFULL, 0x0123456789ABCDEFULL};
        check(sr.best.eval_vec(in)[0] == p.eval_vec(in)[0],
              "F-03 big DAG search must not overflow and must preserve output");
    }

    // F-04: prove_equivalence must reject mismatched bit_width or bit_width == 0.
    {
        Program p8;
        p8.name = "f04_8";
        p8.num_inputs = 1;
        p8.bit_width = 8;
        p8.outputs = {p8.add_input(0)};

        Program p16 = p8;
        p16.bit_width = 16;

        Program p0 = p8;
        p0.bit_width = 0;

        const ProofResult mm = prove_equivalence(p8, p16);
        check(mm.verdict == EquivVerdict::COUNTEREXAMPLE_FOUND && mm.method == "signature-mismatch",
              "F-04 mismatched bit_width must return signature-mismatch COUNTEREXAMPLE_FOUND");
        const ProofResult zbw = prove_equivalence(p0, p0);
        check(zbw.verdict == EquivVerdict::COUNTEREXAMPLE_FOUND && zbw.method == "signature-mismatch",
              "F-04 zero bit_width must return signature-mismatch COUNTEREXAMPLE_FOUND");
    }

    // F-05: Width-aware masking and shifts/rotates for bit_width < 64.
    {
        Program p;
        p.name = "f05_w8";
        p.num_inputs = 1;
        p.bit_width = 8;
        const uint32_t x = p.add_input(0);
        Node n_not; n_not.op = Op::NOT; n_not.a = x;
        const uint32_t nx = p.add_node(n_not);
        Node n_shr; n_shr.op = Op::SHR; n_shr.a = nx; n_shr.imm = 4U;
        const uint32_t shr_id = p.add_node(n_shr);
        Node n_rol; n_rol.op = Op::ROL; n_rol.a = x; n_rol.imm = 10U; // 10 % 8 == 2
        const uint32_t rol_id = p.add_node(n_rol);
        Node n_ror; n_ror.op = Op::ROR; n_ror.a = x; n_ror.imm = 9U;  // 9 % 8 == 1
        const uint32_t ror_id = p.add_node(n_ror);
        Node n_shl_ov; n_shl_ov.op = Op::SHL; n_shl_ov.a = x; n_shl_ov.imm = 8U;
        const uint32_t shl_ov = p.add_node(n_shl_ov);
        p.outputs = {shr_id, rol_id, ror_id, shl_ov};

        const std::vector<uint64_t> out = p.eval_vec({0xFFFF01ULL}); // masked to 0x01
        check(out[0] == 0x0FU, "F-05 8-bit SHR(NOT(0x01), 4) must be 0x0F");
        check(out[1] == 0x04ULL, "F-05 8-bit ROL(0x01, 10) must be 0x04");
        check(out[2] == 0x80ULL, "F-05 8-bit ROR(0x01, 9) must be 0x80");
        check(out[3] == 0x00ULL, "F-05 8-bit SHL(0x01, 8) must be 0x00");

        Program ref;
        ref.name = "f05_w8_ref";
        ref.num_inputs = 1;
        ref.bit_width = 8;
        const uint32_t rx = ref.add_input(0);
        Node rn_not; rn_not.op = Op::NOT; rn_not.a = rx;
        const uint32_t rnx = ref.add_node(rn_not);
        Node rn_shr; rn_shr.op = Op::SHR; rn_shr.a = rnx; rn_shr.imm = 4U;
        const uint32_t r_shr = ref.add_node(rn_shr);
        Node rn_rol; rn_rol.op = Op::ROL; rn_rol.a = rx; rn_rol.imm = 2U;
        const uint32_t r_rol = ref.add_node(rn_rol);
        Node rn_ror; rn_ror.op = Op::ROR; rn_ror.a = rx; rn_ror.imm = 1U;
        const uint32_t r_ror = ref.add_node(rn_ror);
        const uint32_t r_zero = ref.add_const(0ULL);
        ref.outputs = {r_shr, r_rol, r_ror, r_zero};
        const ProofResult pr = prove_equivalence(p, ref);
        check(pr.verdict == EquivVerdict::PROVEN_EQUIV_EXHAUSTIVE,
              "F-05 8-bit rotate/shift semantics must prove exhaustive equivalence");
    }

    // F-07: solve_cnf_certified with nvars <= 0 and empty clause must not fake proof flags.
    {
        CnfFormula cnf;
        cnf.num_vars = 0;
        cnf.add_clause({});
        const SatSolveResult sr = solve_cnf_certified(cnf, 1.0);
        check(sr.status == SatStatus::UNSAT, "F-07 empty clause must be UNSAT");
        check(!sr.drat_proof_generated && !sr.drat_proof_verified && !sr.lrat_proof_verified,
              "F-07 trivial empty clause must not claim DRAT/LRAT verified");
        check(sr.cert_status == "TRIVIAL_EMPTY_CLAUSE",
              "F-07 cert_status must be TRIVIAL_EMPTY_CLAUSE");
    }

    // F-08: Multi-output MaxSAT extraction must include unmatched outputs in opt_tl.child_classes.
    {
        Program single;
        single.name = "f08_single";
        single.num_inputs = 3;
        single.bit_width = 64;
        const uint32_t sa = single.add_input(0);
        const uint32_t sb = single.add_input(1);
        const uint32_t sc = single.add_input(2);
        Node s_andn; s_andn.op = Op::ANDNOT; s_andn.a = sb; s_andn.b = sc;
        const uint32_t s_t = single.add_node(s_andn);
        Node s_xor; s_xor.op = Op::XOR; s_xor.a = sa; s_xor.b = s_t;
        single.outputs = {single.add_node(s_xor)};

        Program multi = single;
        multi.name = "f08_multi";
        Node m_add; m_add.op = Op::ADD; m_add.a = sa; m_add.b = sb;
        const uint32_t m_a = multi.add_node(m_add);
        Node m_shl; m_shl.op = Op::SHL; m_shl.a = m_a; m_shl.imm = 3U;
        multi.outputs.push_back(multi.add_node(m_shl));

        const MaxSatExtractResult r_single = extract_program_maxsat_report(single, true);
        const MaxSatExtractResult r_multi = extract_program_maxsat_report(multi, true);
        check(r_multi.maxsat_optimal, "F-08 multi-output wide-SIMD MaxSAT report should remain optimal");
        check(r_multi.maxsat_exact_cost > r_single.maxsat_exact_cost,
              "F-08 multi-output wide-SIMD MaxSAT cost must include unmatched output");
        const MaxSatExtractResult r_multi_scalar = extract_program_maxsat_report(multi, false);
        check(r_multi_scalar.maxsat_optimal, "F-08 multi-output scalar MaxSAT report should remain optimal");
    }

    // F-10: EGraph::extract must fall back to orig_meta.compact_dce() on missing/cyclic eclass.
    {
        Program orig;
        orig.name = "f10_orig";
        orig.num_inputs = 1;
        orig.bit_width = 64;
        orig.outputs = {orig.add_const(0x12345678ULL)};

        EGraph eg;
        const Program fb_oob = eg.extract(orig, {999U});
        check(fb_oob.eval_vec({0ULL})[0] == 0x12345678ULL,
              "F-10 out-of-range root eclass must fall back to orig_meta");

        ENode n0; n0.op = Op::NOT; n0.children = {0U, 0U, 0U};
        const uint32_t cyc = eg.add(n0);
        const Program fb_cyc = eg.extract(orig, {cyc});
        check(fb_cyc.eval_vec({0ULL})[0] == 0x12345678ULL,
              "F-10 cyclic e-node with no base case must fall back to orig_meta");
    }
}

void test_batch2_fixes() {
    // F-11: parse_ir_file cleanly rejects missing path / directory read error.
    {
        check(!parse_ir_file("examples/nonexistent_f11.ir").ok,
              "F-11 nonexistent IR file must fail cleanly");
        check(!parse_ir_file("examples").ok,
              "F-11 directory path must fail cleanly on read/size check");
    }

    // F-12: Deep 4096-node pure-bitwise chain in ternlog_synth (no stack overflow).
    {
        Program deep;
        deep.name = "f12_deep_4096";
        deep.num_inputs = 1;
        deep.bit_width = 64;
        uint32_t cur = deep.add_input(0);
        // 4096 NOT gates in a single linear chain (even count => identity).
        for (int k = 0; k < 4096; ++k) {
            Node nt;
            nt.op = Op::NOT;
            nt.a = cur;
            cur = deep.add_node(nt);
        }
        deep.outputs = {cur};
        const ProofResult pr_tl = verify_ternlog_sat_miter(deep, cur, {0U, 0U, 0U}, 0xF0U);
        check(pr_tl.verdict == EquivVerdict::PROVEN_EQUIV_SAT_UNSAT,
              "F-12 4096-node bitwise chain SAT miter must run iteratively without stack overflow");
        TernlogMatch tm;
        const bool ok_tl = synthesize_ternlog_from_subdag(deep, cur, 0U, tm, 2U);
        check(ok_tl && tm.ops_collapsed == 4096U && tm.imm8 == 0xF0U,
              "F-12 4096-node NOT chain must synthesize imm8=0xF0 without stack overflow");
    }

    // F-14: MaxSAT lowering graph must reject empty referenced e-classes and self-loops.
    {
        LoweringOption root_empty_ref;
        root_empty_ref.class_id = 1U;
        root_empty_ref.cost = 2U;
        root_empty_ref.child_classes = {0U}; // class 0 has NO options!
        const MaxSatExtractResult r_empty = solve_lowering_graph_maxsat({root_empty_ref}, 2U, 1U, 10ULL);
        check(r_empty.hard_infeasible && !r_empty.maxsat_optimal,
              "F-14 empty referenced child e-class must set hard_infeasible");

        LoweringOption self_loop;
        self_loop.class_id = 0U;
        self_loop.cost = 1U;
        self_loop.child_classes = {0U};
        const MaxSatExtractResult r_loop = solve_lowering_graph_maxsat({self_loop}, 1U, 0U, 10ULL);
        check(r_loop.hard_infeasible && !r_loop.maxsat_optimal,
              "F-14 self-loop in lowering graph must set hard_infeasible");
    }

    // F-16: Program::emit_cpp_header emits target("gfni,sse2") fast path with cached runtime dispatch.
    {
        const KernelSpec hqc = make_kernel("hqc_gf28_mul_const");
        const EGraphResult opt = EGraph::optimize(hqc.ir, 6U);
        const std::string hdr = opt.program.emit_cpp_header("rudra_f16_gfni", true);
        check(hdr.find("target(\"gfni,sse2\")") != std::string::npos,
              "F-16 emitted GFNI header must use target(\"gfni,sse2\")");
        check(hdr.find("__builtin_cpu_supports(\"gfni\")") != std::string::npos,
              "F-16 emitted GFNI header must guard dispatch with __builtin_cpu_supports(\"gfni\")");
        check(hdr.find("gfni_affine_lanes_ct_fallback(") != std::string::npos,
              "F-16 emitted GFNI header must include pure scalar CT fallback");
    }

    // F-17: DRAT / DIMACS / LRAT exporters must return false on unwriteable paths.
    {
        rudra::sat_apex::CnfFormula empty_cnf;
        empty_cnf.num_vars = 1;
        check(!rudra::sat_apex::DratProofChecker::export_dimacs_cnf(empty_cnf, "/nonexistent_rudra_dir_xyz/a.cnf"),
              "F-17 export_dimacs_cnf must return false on write failure");
        check(!rudra::sat_apex::DratProofChecker::export_drat_file({}, "/nonexistent_rudra_dir_xyz/a.drat"),
              "F-17 export_drat_file must return false on write failure");
        check(!rudra::sat_apex::DratProofChecker::export_lrat_file({}, "/nonexistent_rudra_dir_xyz/a.lrat"),
              "F-17 export_lrat_file must return false on write failure");
    }

    // F-18: CtGate rejects out-of-range Op::INPUT and skips /* ... */ block comments properly.
    {
        Program bad_in;
        bad_in.name = "f18_bad_in";
        bad_in.num_inputs = 2;
        bad_in.bit_width = 64;
        Node n_in;
        n_in.op = Op::INPUT;
        n_in.aux = 2; // out of range (valid: 0..1)
        bad_in.outputs = {bad_in.add_node(n_in)};
        check(!CtGate::verify_ir(bad_in).passed,
              "F-18 CtGate::verify_ir must reject Op::INPUT with aux >= num_inputs");

        const std::string benign_comments =
            "/* vpcompressw vpcompressd */\n"
            "/* multi-line\n"
            "   _mm512_mask_compressstoreu_epi32\n"
            "*/\n"
            "// vpcompressw\n"
            "int ok() { return 0; }\n";
        check(CtGate::verify_emitted_source(benign_comments).passed,
              "F-18 CtGate::verify_emitted_source must ignore /* ... */ block comments");

        const std::string sneaky_code = "/* safe */ _mm512_mask_compressstoreu_epi16(p, m, v);\n";
        check(!CtGate::verify_emitted_source(sneaky_code).passed,
              "F-18 CtGate::verify_emitted_source must still catch trap token after closing */");
    }

    // F-20: Overflow guards in AlignedArena and FlatHammingAnnIndex::query_batch_parallel.
    {
        bool arena_threw = false;
        try {
            AlignedArena bad_arena(std::numeric_limits<std::size_t>::max() - 10U);
            (void)bad_arena.used();
        } catch (const std::bad_alloc&) {
            arena_threw = true;
        }
        check(arena_threw, "F-20 AlignedArena must throw std::bad_alloc on capacity + 63 overflow");

        FlatHammingAnnIndex idx(4U);
        idx.resize(4U);
        std::vector<AnnMatch> out;
        bool ann_threw = false;
        try {
            const Fingerprint512 q{};
            idx.query_batch_parallel(&q, std::numeric_limits<std::size_t>::max() / 2U, 4U,
                                     PopcntBackend::SCALAR_FALLBACK, 1U, out);
        } catch (const std::overflow_error&) {
            ann_threw = true;
        }
        check(ann_threw, "F-20 query_batch_parallel must throw std::overflow_error on num_queries * eff_k overflow");
    }

    // F-21: Program::emit_cpp_header rejects invalid C++ identifier fn_name values.
    {
        Program simple;
        simple.name = "f21_ok";
        simple.num_inputs = 1;
        simple.bit_width = 64;
        simple.outputs = {simple.add_input(0)};
        const char* bad_names[] = {"", "1abc", "bad;evil()", "foo bar", "a-b", "ns::fn"};
        for (const char* bn : bad_names) {
            check(simple.emit_cpp_header(bn, false).empty(),
                  "F-21 emit_cpp_header must reject invalid fn_name identifier");
        }
        check(!simple.emit_cpp_header("_valid_fn_123", false).empty(),
              "F-21 emit_cpp_header must accept valid C++ identifier fn_name");
    }

    // F-23: bitblast_program rejects width == 0 and out-of-range/forward operand refs cleanly.
    {
        Program bad_dag;
        bad_dag.name = "f23_bad_dag";
        bad_dag.num_inputs = 1;
        bad_dag.bit_width = 64;
        Node fwd;
        fwd.op = Op::NOT;
        fwd.a = 0U; // self-reference (>= i)
        bad_dag.outputs = {bad_dag.add_node(fwd)};
        const ProofResult pr_fwd = prove_equivalence(bad_dag, bad_dag);
        check(pr_fwd.verdict == EquivVerdict::UNVERIFIED_BOUNDED || pr_fwd.verdict == EquivVerdict::COUNTEREXAMPLE_FOUND ||
                  pr_fwd.method == "structural-identity",
              "F-23 malformed DAG must not crash or trigger UB");

        Program bad_dag2;
        bad_dag2.name = "f23_bad_dag2";
        bad_dag2.num_inputs = 1;
        bad_dag2.bit_width = 64;
        Node c0;
        c0.op = Op::CONST;
        c0.imm = 0ULL;
        const uint32_t id0 = bad_dag2.add_node(c0);
        Node fwd2;
        fwd2.op = Op::NOT;
        fwd2.a = 1U; // self-reference (not structurally identical to bad_dag)
        (void)id0;
        bad_dag2.outputs = {bad_dag2.add_node(fwd2)};
        const ProofResult pr_diff = prove_equivalence(bad_dag, bad_dag2);
        check(pr_diff.verdict == EquivVerdict::UNVERIFIED_BOUNDED || pr_diff.verdict == EquivVerdict::COUNTEREXAMPLE_FOUND,
              "F-23 non-identical malformed DAGs must fail cleanly without UB");
    }
}

void test_v130_features() {
    const CpuCapabilities caps = detect_cpu_capabilities();

    // 1. --calibrate -> JSON write -> --profile round-trip load.
    {
        const HostProfile live = calibrate_host_profile(caps, 5U);
        std::string err;
        check(validate_host_profile(live, err), "v1.3.0 live calibrated HostProfile must validate");
        check(live.schema_version == 1U && live.calibrated && live.profile_source == "live_microprobe",
              "v1.3.0 calibrated HostProfile metadata mismatch");
        check(!live.arch.empty() && !live.os.empty(), "v1.3.0 HostProfile arch/os must be non-empty");

#if defined(__linux__) || defined(__unix__) || defined(__APPLE__)
        char tmpl[] = "/tmp/rudra_prof_XXXXXX";
        char* dptr = mkdtemp(tmpl);
        check(dptr != nullptr, "v1.3.0 mkdtemp for profile round-trip must succeed");
        const std::filesystem::path tmp_dir(dptr);
        const std::string ppath = (tmp_dir / "host_profile.json").string();
        check(write_host_profile_json(live, ppath, err), "v1.3.0 write_host_profile_json must succeed");

        HostProfile loaded;
        check(load_host_profile_json(ppath, loaded, err), "v1.3.0 load_host_profile_json must succeed");
        check(loaded.schema_version == live.schema_version &&
                  loaded.arch == live.arch &&
                  loaded.os == live.os &&
                  loaded.scalar_alu_cost == live.scalar_alu_cost &&
                  loaded.simd_bitwise_cost == live.simd_bitwise_cost &&
                  loaded.gpr_simd_cross_penalty == live.gpr_simd_cross_penalty &&
                  loaded.gfni_or_gf28_cost == live.gfni_or_gf28_cost &&
                  loaded.popcnt_simd_cost == live.popcnt_simd_cost &&
                  loaded.trap_vpcompressw_detected == live.trap_vpcompressw_detected,
              "v1.3.0 HostProfile JSON round-trip must preserve exact weights and flags");

        // 2. Strict rejection of malformed, missing-field, zero, negative, out-of-range, and bad-schema JSON.
        auto write_and_expect_reject = [&](const char* name, const std::string& content, const char* msg) {
            const std::string fp = (tmp_dir / name).string();
            {
                std::ofstream ofs(fp, std::ios::binary | std::ios::trunc);
                ofs << content;
            }
            HostProfile bad_hp;
            std::string bad_err;
            check(!load_host_profile_json(fp, bad_hp, bad_err), msg);
            check(!bad_err.empty(), "v1.3.0 rejected profile must provide non-empty error");
        };

        const std::string valid_base =
            "{\n"
            "  \"schema_version\": 1,\n"
            "  \"arch\": \"x86_64\",\n"
            "  \"os\": \"linux\",\n"
            "  \"cpu_vendor\": \"Test\",\n"
            "  \"cpu_brand\": \"Test CPU\",\n"
            "  \"calibrated\": true,\n"
            "  \"profile_source\": \"live_microprobe\",\n"
            "  \"isa\": {\"avx2\": true, \"avx512f\": false, \"avx512vl\": false, \"avx512bw\": false, "
            "\"gfni\": false, \"vpclmulqdq\": false, \"vpopcntdq\": false, \"neon\": false, "
            "\"sha3\": false, \"pmull\": false, \"dit\": false},\n"
            "  \"raw_ticks\": {\"scalar_alu\": 1.0, \"simd_bitwise\": 1.0, \"gpr_simd_cross\": 2.0, "
            "\"gfni_or_gf28\": 3.0, \"popcnt_simd\": 2.0, \"vpcompressw_ratio\": 1.0},\n"
            "  \"weights\": {\"scalar_alu_cost\": 2, \"simd_bitwise_cost\": 1, "
            "\"gpr_simd_cross_penalty\": 6, \"gfni_or_gf28_cost\": 3, \"popcnt_simd_cost\": 2},\n"
            "  \"trap_vpcompressw_detected\": false\n"
            "}\n";
        HostProfile sanity_hp;
        check(write_host_profile_json(live, (tmp_dir / "sanity.json").string(), err), "sanity write");
        std::string valid_actual;
        {
            std::ifstream ifs((tmp_dir / "sanity.json").string(), std::ios::binary);
            valid_actual.assign((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        }
        auto replace_once = [](std::string s, const std::string& from, const std::string& to) {
            const std::size_t pos = s.find(from);
            if (pos != std::string::npos) s.replace(pos, from.size(), to);
            return s;
        };

        write_and_expect_reject("malformed.json", "{not valid json", "v1.3.0 malformed JSON must be rejected");
        write_and_expect_reject("missing_field.json",
                                replace_once(valid_actual, "\"scalar_alu_cost\"", "\"missing_scalar\""),
                                "v1.3.0 missing required weight field must be rejected");
        write_and_expect_reject("zero_weight.json",
                                replace_once(valid_actual, "\"scalar_alu_cost\": " + std::to_string(live.scalar_alu_cost),
                                             "\"scalar_alu_cost\": 0"),
                                "v1.3.0 zero weight must be rejected");
        write_and_expect_reject("neg_weight.json",
                                replace_once(valid_actual, "\"gpr_simd_cross_penalty\": " + std::to_string(live.gpr_simd_cross_penalty),
                                             "\"gpr_simd_cross_penalty\": -4"),
                                "v1.3.0 negative weight must be rejected");
        write_and_expect_reject("oob_weight.json",
                                replace_once(valid_actual, "\"popcnt_simd_cost\": " + std::to_string(live.popcnt_simd_cost),
                                             "\"popcnt_simd_cost\": 2048"),
                                "v1.3.0 out-of-range weight (>1024) must be rejected");
        write_and_expect_reject("bad_schema.json",
                                replace_once(valid_actual, "\"schema_version\": 1", "\"schema_version\": 99"),
                                "v1.3.0 unsupported schema_version must be rejected");
        (void)valid_base;
        (void)sanity_hp;

        std::error_code rm_ec;
        std::filesystem::remove_all(tmp_dir, rm_ec);
#endif
    }

    // 3. Deterministic Rc2MaxSatEngine lowering flip between low and high GPR<->SIMD crossing penalty.
    {
        const KernelSpec kec = make_kernel("keccak_chi_row64");
        HostProfile low_cross = canonical_host_profile(caps);
        low_cross.scalar_alu_cost = 2U;
        low_cross.simd_bitwise_cost = 1U;
        low_cross.gpr_simd_cross_penalty = 1U;

        HostProfile high_cross = low_cross;
        high_cross.gpr_simd_cross_penalty = 16U;

        const MaxSatExtractResult r_low = extract_program_maxsat_report(kec.ir, false, 6U, 5.0, &low_cross);
        const MaxSatExtractResult r_high = extract_program_maxsat_report(kec.ir, false, 6U, 5.0, &high_cross);
        check(r_low.maxsat_optimal && r_high.maxsat_optimal,
              "v1.3.0 MaxSAT lowering flip runs must both prove optimality");
        check(!r_low.prefer_scalar_gpr_over_xmm,
              "v1.3.0 low gpr_simd_cross_penalty must allow VPTERNLOGQ lowering");
        check(r_high.prefer_scalar_gpr_over_xmm,
              "v1.3.0 high gpr_simd_cross_penalty must keep pure GPR lowering");
        check(r_low.maxsat_exact_cost < r_high.maxsat_exact_cost,
              "v1.3.0 low crossing penalty exact cost must be strictly lower than high");
    }

    // 4. TCHES-2025 DOIT/DIT disassembly auditor tests (x86-64 objdump + ARM64 otool/objdump).
    {
        const std::string bad_x86 =
            "0000000000001000 <bench_ref_kernel>:\n"
            "  1000: 48 31 f7   xor %rsi,%rdi\n"
            "  1003: c3         ret\n"
            "0000000000001100 <bench_synth_kernel>:\n"
            "  1100: 48 f7 f6   div %rsi\n"
            "  1103: 48 f7 fe   idiv %rsi\n"
            "  1106: 62 f2 7d 48 63 07  vpcompressw %zmm0,(%rdi){%k1}\n"
            "  110c: c3         ret\n";
        const DisasmAuditResult bx = audit_disassembly_text(bad_x86, "objdump", false);
        check(bx.doit_dit_subset_clean == "FAIL" && !bx.zen4_trap_clean && bx.flagged_insns.size() >= 3U,
              "v1.3.0 DOIT auditor must FAIL on div, idiv, and vpcompressw");

        const std::string bad_arm =
            "0000000000002000 <bench_ref_kernel>:\n"
            "  2000: ca010000  eor x0, x0, x1\n"
            "  2004: d65f03c0  ret\n"
            "0000000000002100 <bench_synth_kernel>:\n"
            "  2100: 9ac10800  udiv x0, x0, x1\n"
            "  2104: 9ac10c00  sdiv x0, x0, x1\n"
            "  2108: d65f03c0  ret\n";
        const DisasmAuditResult ba = audit_disassembly_text(bad_arm, "llvm-objdump", true);
        check(ba.doit_dit_subset_clean == "FAIL" && ba.flagged_insns.size() >= 2U,
              "v1.3.0 DIT auditor must FAIL on ARM64 udiv and sdiv");

        const std::string clean_x86 =
            "0000000000003000 <bench_ref_kernel>:\n"
            "  3000: 48 31 f7   xor %rsi,%rdi\n"
            "  3003: c3         ret\n"
            "0000000000003100 <bench_synth_kernel>:\n"
            "  3100: 62 f3 fd 48 ce c1 00  vgf2p8affineqb $0x0,%zmm1,%zmm0,%zmm0\n"
            "  3107: 62 f3 ed 48 25 c2 d2  vpternlogq $0xd2,%zmm2,%zmm2,%zmm0\n"
            "  310e: c3         ret\n";
        const DisasmAuditResult cx = audit_disassembly_text(clean_x86, "objdump", false);
        check(cx.doit_dit_subset_clean == "PASS" && cx.zen4_trap_clean && cx.flagged_insns.empty(),
              "v1.3.0 DOIT auditor must PASS clean vgf2p8affineqb + vpternlogq listing");

        const std::string clean_arm =
            "_bench_ref_kernel:\n"
            "  0000000000004000\teor\tx0, x0, x1\n"
            "  0000000000004004\tret\n"
            "_bench_synth_kernel:\n"
            "  0000000000004100\tbcax.16b\tv0, v0, v1, v2\n"
            "  0000000000004104\teor3.16b\tv0, v0, v1, v2\n"
            "  0000000000004108\tret\n";
        const DisasmAuditResult ca = audit_disassembly_text(clean_arm, "otool", true);
        check(ca.doit_dit_subset_clean == "PASS" && ca.zen4_trap_clean && ca.flagged_insns.empty(),
              "v1.3.0 DIT auditor must PASS clean ARM64 bcax + eor3 otool listing");
    }

    // 5. Cross-arch popcount & ANN exact parity against scalar portable reference.
    {
        SplitMix64 rng(0xC05515A1ULL);
        for (int t = 0; t < 64; ++t) {
            Fingerprint512 a, b;
            for (std::size_t w = 0U; w < 8U; ++w) {
                a.words[w] = rng.next();
                b.words[w] = rng.next();
            }
            const uint32_t d_ref = hamming512_portable(a, b);
            check(hamming512_neon(a, b) == d_ref, "v1.3.0 hamming512_neon must match portable");
            check(hamming512_dispatch(a, b, PopcntBackend::ARM64_NEON_VCNT) == d_ref,
                  "v1.3.0 ARM64_NEON_VCNT dispatch must match portable");
            check(hamming512_dispatch(a, b, select_popcnt_backend(caps)) == d_ref,
                  "v1.3.0 active host popcnt backend must match portable");
        }
        FlatHammingAnnIndex idx(129U);
        idx.resize(129U);
        for (std::size_t i = 0U; i < 129U; ++i) {
            for (std::size_t w = 0U; w < 8U; ++w) idx.data()[i].words[w] = rng.next();
        }
        Fingerprint512 q = idx.data()[73];
        TopKScratch sc_ref, sc_neon;
        idx.query_top_k(q, 10U, PopcntBackend::SCALAR_FALLBACK, sc_ref);
        idx.query_top_k(q, 10U, PopcntBackend::ARM64_NEON_VCNT, sc_neon);
        check(sc_ref.size == sc_neon.size, "v1.3.0 ANN NEON vs scalar size parity");
        for (std::size_t r = 0U; r < sc_ref.size; ++r) {
            check(sc_ref.heap[r] == sc_neon.heap[r], "v1.3.0 ANN NEON vs scalar top-10 exact parity");
        }
    }
}

void test_v200_features() {
    const CpuCapabilities caps = detect_cpu_capabilities();

    // 1. Official NIST SP 800-232 Ascon-p12 + FIPS 202 Keccak-f[1600] + SHA3-256("") KATs
    {
        const FullNistKatResult kr = verify_full_nist_kats(caps);
        check(kr.ascon_p12_nist_kat_ok, "v2.0.0 ASCON-p12 must match official NIST SP 800-232 Table 12 KAT");
        check(kr.ascon_p12_lane_parity_ok, "v2.0.0 ASCON-p12 8-lane SIMD must match scalar ref");
        check(kr.keccak_f1600_fips202_kat_ok, "v2.0.0 Keccak-f[1600] all-zero state must match FIPS 202 KAT");
        check(kr.keccak_f1600_lane_parity_ok, "v2.0.0 Keccak-f[1600] 8-lane SIMD must match scalar ref");
        check(kr.sha3_256_empty_kat_ok, "v2.0.0 SHA3-256(\"\") must match official FIPS 202 digest");
    }

    // 2. Emitted standalone headers pass CT gate & include ARM64 ScopedDitGuard
    {
        const std::string ah = emit_ascon_p12_header();
        const std::string kh = emit_keccak_f1600_header();
        check(CtGate::verify_emitted_source(ah).passed, "v2.0.0 ASCON-p12 header must pass CT gate");
        check(CtGate::verify_emitted_source(kh).passed, "v2.0.0 Keccak-f[1600] header must pass CT gate");
        check(ah.find("ScopedDitGuard") != std::string::npos && kh.find("ScopedDitGuard") != std::string::npos,
              "v2.0.0 NIST headers must include ARM64 ScopedDitGuard");
    }

    // 3. DIMACS .cnf + .drat export format integrity check
    {
#if defined(__linux__) || defined(__unix__) || defined(__APPLE__)
        char tmpl[] = "/tmp/rudra_cnf_XXXXXX";
        char* dptr = mkdtemp(tmpl);
        check(dptr != nullptr, "v2.0.0 mkdtemp for CNF/DRAT check");
        const std::filesystem::path tmp(dptr);
        const std::string cnf_p = (tmp / "chi.cnf").string();
        const std::string drat_p = (tmp / "chi.drat").string();
        const std::string lrat_p = (tmp / "chi.lrat").string();

        TernlogMatch chi;
        check(synthesize_keccak_chi_ternlog_auto(chi, drat_p, lrat_p, cnf_p),
              "v2.0.0 chi ternlog with CNF/DRAT/LRAT export must succeed");
        check(chi.cnf_path == cnf_p && std::filesystem::exists(cnf_p), "v2.0.0 DIMACS .cnf file must be written");
        check(std::filesystem::exists(drat_p), "v2.0.0 .drat file must be written");

        std::ifstream cfs(cnf_p);
        std::string hdr, p_tok, cnf_tok;
        int nvars = 0, nclauses = 0;
        check(static_cast<bool>(cfs >> p_tok >> cnf_tok >> nvars >> nclauses), "v2.0.0 DIMACS header parse");
        check(p_tok == "p" && cnf_tok == "cnf" && nvars > 0 && nclauses > 0, "v2.0.0 DIMACS header validity");
        int seen_clauses = 0;
        int lit = 0;
        while (cfs >> lit) {
            if (lit == 0) {
                ++seen_clauses;
            } else {
                check(std::abs(lit) >= 1 && std::abs(lit) <= nvars, "v2.0.0 DIMACS literal in range");
            }
        }
        check(seen_clauses == nclauses, "v2.0.0 DIMACS clause count must match header");

        std::ifstream dfs(drat_p);
        std::string drat_txt((std::istreambuf_iterator<char>(dfs)), std::istreambuf_iterator<char>());
        check(drat_txt.size() >= 2U && drat_txt.find("0\n") != std::string::npos,
              "v2.0.0 DRAT file must contain terminating 0\\n");

        std::error_code rm_ec;
        std::filesystem::remove_all(tmp, rm_ec);
#endif
    }

    // 4. Direct C-subset frontend: valid files, precedence, parens, rotl64/rotr64, and strict rejections
    {
        const CFrontendResult r_chi = parse_c_function_file("examples/keccak_chi.c");
        check(r_chi.ok, "v2.0.0 examples/keccak_chi.c must parse cleanly");
        auto tls = discover_all_ternlogs(r_chi.program, 2U);
        check(!tls.empty() && tls[0].imm8 == 0xD2U, "v2.0.0 keccak_chi.c must auto-discover 0xD2");

        const CFrontendResult r_asc = parse_c_function_file("examples/ascon_sbox_step.c");
        check(r_asc.ok, "v2.0.0 examples/ascon_sbox_step.c must parse cleanly");
        check(r_asc.program.eval_vec({0xF0F0ULL, 0x0FF0ULL, 0xAAAAULL})[0] ==
                  (0xF0F0ULL ^ ((~0x0FF0ULL) & 0xAAAAULL)),
              "v2.0.0 ascon_sbox_step.c evaluation must match C semantics");

        const char* prec_src =
            "uint64_t prec(uint64_t a, uint64_t b, uint64_t c) {\n"
            "  // precedence: ~ > + > << > & > ^ > |\n"
            "  return a | b ^ c & (a + 1ULL) ^ rotl64(b, 7) ^ rotr64(c, 13);\n"
            "}\n";
        const CFrontendResult r_prec = parse_c_function_string(prec_src);
        check(r_prec.ok, "v2.0.0 precedence + rotl64/rotr64 C function must parse");
        const uint64_t a = 0x0123456789ABCDEFULL, b = 0xFEDCBA9876543210ULL, c = 0x55AA55AA11223344ULL;
        const uint64_t expected = a | (b ^ (c & (a + 1ULL)) ^ rotl64(b, 7U) ^ rotr64(c, 13U));
        check(r_prec.program.eval_vec({a, b, c})[0] == expected,
              "v2.0.0 C frontend precedence and rotates must match C++ exactly");

        const char* bad_c[] = {
            "uint64_t f(uint64_t a) { if (a) return a; return 0; }",
            "uint64_t f(uint64_t a) { while (a) { return a; } return 0; }",
            "uint64_t f(uint64_t a) { for (uint64_t i = 0; i < 4; i++) return a; return 0; }",
            "uint64_t f(uint64_t a, uint64_t b) { return a / b; }",
            "uint64_t f(uint64_t a, uint64_t b) { return a % b; }",
            "uint64_t f(uint64_t a, uint64_t b) { return a * b; }",
            "uint64_t f(uint64_t a, uint64_t b) { return a ? b : 0; }",
            "uint64_t f(uint64_t a) { return a[0]; }",
            "uint64_t f(uint64_t a, uint64_t b) { return a && b; }",
            "uint64_t f(uint64_t a, uint64_t b) { return a || b; }",
            "uint64_t f(uint64_t a) { return undef_var; }",
            "uint64_t f(uint64_t a) { uint64_t x = a; }",
            "uint64_t f(uint64_t a, uint64_t b) { return a << b; }",
            "uint64_t f(uint64_t a) { return a << 64; }",
            "uint64_t f(uint64_t a) { /* unterminated return a; }"
        };
        for (const char* bc : bad_c) {
            check(!parse_c_function_string(bc).ok, "v2.0.0 unsafe/malformed C function must be rejected");
        }
    }

    // 5. Critical-path scheduler: exact equivalence over 1,000 random vectors
    {
        Program p;
        p.name = "sched_test";
        p.num_inputs = 4U;
        p.bit_width = 64U;
        const uint32_t i0 = p.add_input(0U);
        const uint32_t i1 = p.add_input(1U);
        const uint32_t i2 = p.add_input(2U);
        const uint32_t i3 = p.add_input(3U);
        Node n1; n1.op = Op::XOR; n1.a = i0; n1.b = i1;
        const uint32_t t1 = p.add_node(n1);
        Node n2; n2.op = Op::ROL; n2.a = i2; n2.imm = 13ULL;
        const uint32_t t2 = p.add_node(n2);
        Node n3; n3.op = Op::ADD; n3.a = t2; n3.b = i3;
        const uint32_t t3 = p.add_node(n3);
        Node n4; n4.op = Op::ANDNOT; n4.a = t1; n4.b = t3;
        const uint32_t t4 = p.add_node(n4);
        Node n5; n5.op = Op::ROR; n5.a = t4; n5.imm = 7ULL;
        const uint32_t t5 = p.add_node(n5);
        Node n6; n6.op = Op::XOR; n6.a = t5; n6.b = t1;
        p.outputs = {p.add_node(n6)};

        const HostProfile prof = canonical_host_profile(caps);
        const ScheduleResult sr = schedule_program_critical_path(p, &prof);
        check(sr.stats.topologically_valid, "v2.0.0 scheduler output must be topologically valid");
        check(sr.stats.peak_live_after <= sr.stats.peak_live_before,
              "v2.0.0 scheduler must not worsen peak live registers");

        SplitMix64 rng(0x5C4ED2026ULL);
        for (int s = 0; s < 1000; ++s) {
            const std::vector<uint64_t> vec = {rng.next(), rng.next(), rng.next(), rng.next()};
            check(p.eval_vec(vec)[0] == sr.program.eval_vec(vec)[0],
                  "v2.0.0 scheduled program must match original across 1,000 vectors");
        }
    }

    // 6. Disassembly stack spill estimation check
    {
        const std::string x86_spill =
            "0000000000001000 <bench_synth_kernel>:\n"
            "  1000: 48 89 44 24 08   mov %rax,0x8(%rsp)\n"
            "  1005: 48 8b 44 24 10   mov 0x10(%rsp),%rax\n"
            "  100a: c3               ret\n";
        const DisasmAuditResult sx = audit_disassembly_text(x86_spill, "objdump", false);
        check(sx.stack_spills_est == 2, "v2.0.0 x86-64 stack spill estimator must count (%rsp) accesses");

        const std::string arm_spill =
            "0000000000001000 <bench_synth_kernel>:\n"
            "  1000: f90007e0   str x0, [sp, #8]\n"
            "  1004: d65f03c0   ret\n";
        const DisasmAuditResult sa = audit_disassembly_text(arm_spill, "llvm-objdump", true);
        check(sa.stack_spills_est == 1, "v2.0.0 ARM64 stack spill estimator must count [sp, accesses");
    }
}

} // namespace

int main() {
    try {
        test_cpu_and_arena();
        test_egraph();
        test_egraph_identities_v02();
        test_vector_index_and_simd_dispatch();
        test_ct_gate();
        test_sat_miter_and_counterexample();
        test_json_writer();
        test_dudect_honesty_v02();
        test_ternlog_and_v03_vectors();
        test_v04_certified_drat_maxsat_ascon();
        test_v05_bitstrata_ann();
        test_v110_ir_parser_and_custom_pipeline();
        test_batch1_fixes();
        test_batch2_fixes();
        test_v130_features();
        test_v200_features();
        test_determinism_1t_2t_8t();
        std::cout << "[PASS] All " << g_checks << " Rudra-Superopt v2.0.0 sanitizer checks succeeded.\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "[FAIL] " << ex.what() << "\n";
        return 1;
    }
}
