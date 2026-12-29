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
#include "search_oracle.hpp"
#include "ternlog_synth.hpp"

#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>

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
        test_determinism_1t_2t_8t();
        std::cout << "[PASS] All " << g_checks << " Rudra-Superopt v1.1.0 sanitizer checks succeeded.\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "[FAIL] " << ex.what() << "\n";
        return 1;
    }
}
