#ifndef RUDRA_EGRAPH_HPP
#define RUDRA_EGRAPH_HPP

#include "ir.hpp"

#include <cstdint>
#include <unordered_map>
#include <vector>

namespace rudra {

// Stage 1 — Lightweight non-destructive Equality Saturation E-Graph.
// Implements union-find e-classes, hashconsed e-nodes, algebraically sound
// bit-vector & GF(2^8) rewrite rules, and cost-guided DAG extraction.

struct ENode {
    Op op = Op::CONST;
    std::array<uint32_t, 3> children{0, 0, 0};
    uint64_t imm = 0;
    uint8_t aux = 0;

    bool operator==(const ENode& o) const noexcept {
        return op == o.op && children == o.children && imm == o.imm && aux == o.aux;
    }
};

struct ENodeHash {
    std::size_t operator()(const ENode& n) const noexcept;
};

struct EGraphStats {
    uint32_t iterations = 0;
    uint32_t num_eclasses = 0;
    uint32_t num_enodes = 0;
    uint32_t rewrites_applied = 0;
    bool saturated = false;
    uint32_t extracted_cost_before = 0;
    uint32_t extracted_cost_after = 0;
};

struct EGraphResult {
    Program program;
    EGraphStats stats;
};

struct HostProfile;

class EGraph {
public:
    EGraph() = default;

    uint32_t find(uint32_t id) const noexcept;
    uint32_t find_mut(uint32_t id) noexcept;
    uint32_t add(ENode node);
    bool merge(uint32_t id1, uint32_t id2);
    void rebuild();

    uint32_t import_program(const Program& p, std::vector<uint32_t>& out_eclasses);
    EGraphStats saturate(uint32_t max_iters = 6, uint32_t max_nodes = 4096);
    Program extract(const Program& orig_meta, const std::vector<uint32_t>& root_eclasses, const HostProfile* profile = nullptr) const;

    static EGraphResult optimize(const Program& p, uint32_t max_iters = 6, const HostProfile* profile = nullptr);

private:
    struct EClass {
        std::vector<ENode> nodes;
        std::vector<std::pair<ENode, uint32_t>> parents;
    };

    ENode canonicalize(ENode n) const noexcept;
    uint32_t node_cost(const ENode& n, const HostProfile* profile = nullptr) const noexcept;
    bool is_const_class(uint32_t cid, uint64_t& val_out) const noexcept;
    void apply_rules_pass(uint32_t max_nodes, uint32_t& applied);

    std::vector<uint32_t> parent_;
    std::vector<EClass> classes_;
    std::unordered_map<ENode, uint32_t, ENodeHash> memo_;
    std::vector<uint32_t> worklist_;
};

} // namespace rudra

#endif // RUDRA_EGRAPH_HPP
