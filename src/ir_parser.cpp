#include "ir_parser.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace rudra {

namespace {

constexpr std::size_t kMaxIrFileBytes = 1024U * 1024U; // 1 MiB safety limit
constexpr std::size_t kMaxStatements = 4096U;
constexpr std::size_t kMaxOutputs = 64U;
constexpr uint32_t kMaxInputs = 64U;

std::string trim_ws(std::string_view sv) {
    std::size_t start = 0U;
    while (start < sv.size() && std::isspace(static_cast<unsigned char>(sv[start]))) {
        ++start;
    }
    std::size_t end = sv.size();
    while (end > start && std::isspace(static_cast<unsigned char>(sv[end - 1U]))) {
        --end;
    }
    return std::string(sv.substr(start, end - start));
}

std::string to_lower_ascii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (char c : sv) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

std::vector<std::string> split_ws(const std::string& s) {
    std::vector<std::string> toks;
    std::size_t i = 0U;
    while (i < s.size()) {
        while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
        if (i >= s.size()) break;
        std::size_t j = i;
        while (j < s.size() && !std::isspace(static_cast<unsigned char>(s[j]))) ++j;
        toks.push_back(s.substr(i, j - i));
        i = j;
    }
    return toks;
}

bool is_safe_kernel_name(const std::string& s) noexcept {
    if (s.empty() || s.size() > 64U) return false;
    for (char c : s) {
        const bool ok = (c >= 'A' && c <= 'Z') ||
                        (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') ||
                        (c == '_');
        if (!ok) return false;
    }
    return true;
}

bool is_valid_reg_name(const std::string& s) noexcept {
    if (s.empty() || s.size() > 32U) return false;
    const unsigned char first = static_cast<unsigned char>(s[0]);
    if (!std::isalpha(first) && s[0] != '_') return false;
    for (char c : s) {
        const bool ok = (c >= 'A' && c <= 'Z') ||
                        (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') ||
                        (c == '_');
        if (!ok) return false;
    }
    const std::string low = to_lower_ascii(s);
    if (low == "kernel" || low == "out" || low == "in" || low == "const") return false;
    return true;
}

bool parse_strict_u64(const std::string& s, uint64_t& out) noexcept {
    if (s.empty() || s[0] == '-' || s[0] == '+' || std::isspace(static_cast<unsigned char>(s[0]))) {
        return false;
    }
    errno = 0;
    char* end = nullptr;
    const int base = (s.size() > 2U && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) ? 16 : 10;
    if (base == 10) {
        for (char c : s) {
            if (c < '0' || c > '9') return false;
        }
    } else {
        for (std::size_t i = 2U; i < s.size(); ++i) {
            if (!std::isxdigit(static_cast<unsigned char>(s[i]))) return false;
        }
    }
    const unsigned long long val = std::strtoull(s.c_str(), &end, base);
    if (errno != 0 || !end || *end != '\0') return false;
    out = static_cast<uint64_t>(val);
    return true;
}

IrParseResult make_err(std::size_t line, const std::string& msg) {
    IrParseResult r;
    r.ok = false;
    r.line = line;
    r.error = msg;
    return r;
}

struct PendingStmt {
    std::string reg_name;
    Op op = Op::CONST;
    std::vector<std::string> arg_regs;
    uint64_t imm = 0ULL;
    uint8_t aux = 0U;
    std::size_t line = 0U;
};

} // namespace

IrParseResult parse_ir_text(std::string_view text, std::string_view source_name) {
    if (text.size() > kMaxIrFileBytes) {
        return make_err(0U, "IR input exceeds 1 MiB safety limit: " + std::string(source_name));
    }

    bool saw_kernel = false;
    bool saw_out = false;
    std::string kernel_name;
    uint32_t bit_width = 0U;
    uint32_t num_inputs = 0U;

    std::vector<PendingStmt> stmts;
    std::unordered_map<std::string, std::size_t> reg_to_stmt;
    std::vector<std::string> out_regs;
    std::size_t out_line = 0U;

    std::size_t line_no = 0U;
    std::size_t pos = 0U;
    while (pos <= text.size()) {
        std::size_t nl = text.find('\n', pos);
        const bool last = (nl == std::string_view::npos);
        std::string_view raw_line = last ? text.substr(pos) : text.substr(pos, nl - pos);
        ++line_no;
        if (!raw_line.empty() && raw_line.back() == '\r') {
            raw_line.remove_suffix(1U);
        }

        const std::size_t hash_pos = raw_line.find('#');
        if (hash_pos != std::string_view::npos) {
            raw_line = raw_line.substr(0U, hash_pos);
        }
        const std::string line = trim_ws(raw_line);

        if (!line.empty()) {
            const std::vector<std::string> toks = split_ws(line);
            const std::string head_low = to_lower_ascii(toks[0]);

            if (!saw_kernel) {
                if (head_low != "kernel" || toks.size() != 4U) {
                    return make_err(
                        line_no,
                        "Expected header: kernel <name> <bit_width> <num_inputs>");
                }
                if (!is_safe_kernel_name(toks[1])) {
                    return make_err(
                        line_no,
                        "Invalid kernel name '" + toks[1] + "' (allowed: [A-Za-z0-9_]{1,64})");
                }
                uint64_t bw = 0ULL;
                uint64_t ni = 0ULL;
                if (!parse_strict_u64(toks[2], bw) ||
                    (bw != 8ULL && bw != 16ULL && bw != 32ULL && bw != 64ULL)) {
                    return make_err(
                        line_no,
                        "Invalid bit_width '" + toks[2] + "' (allowed: 8, 16, 32, 64)");
                }
                if (!parse_strict_u64(toks[3], ni) || ni == 0ULL || ni > kMaxInputs) {
                    return make_err(
                        line_no,
                        "Invalid num_inputs '" + toks[3] + "' (allowed: 1..64)");
                }
                kernel_name = toks[1];
                bit_width = static_cast<uint32_t>(bw);
                num_inputs = static_cast<uint32_t>(ni);
                saw_kernel = true;
            } else if (head_low == "kernel") {
                return make_err(line_no, "Duplicate 'kernel' header statement");
            } else if (head_low == "out") {
                if (saw_out) {
                    return make_err(line_no, "Duplicate 'out' statement");
                }
                if (toks.size() < 2U) {
                    return make_err(line_no, "'out' requires at least one register");
                }
                if (toks.size() - 1U > kMaxOutputs) {
                    return make_err(line_no, "Too many outputs (max 64)");
                }
                for (std::size_t i = 1U; i < toks.size(); ++i) {
                    out_regs.push_back(toks[i]);
                }
                saw_out = true;
                out_line = line_no;
            } else {
                // Assignment: <reg> = <op> [args...] (also support glued '=' such as v0=xor ...? Require clean '=' token or split).
                std::string eq_line = line;
                // Normalize a single '=' with spaces so both `v0=xor a b` and `v0 = xor a b` parse cleanly,
                // while still rejecting multiple '='.
                const std::size_t eq_pos = eq_line.find('=');
                if (eq_pos == std::string::npos) {
                    return make_err(line_no, "Expected assignment '<reg> = <op> ...' or 'out <reg>...'");
                }
                if (eq_line.find('=', eq_pos + 1U) != std::string::npos) {
                    return make_err(line_no, "Malformed assignment: multiple '=' characters");
                }
                const std::string lhs = trim_ws(std::string_view(eq_line).substr(0U, eq_pos));
                const std::string rhs = trim_ws(std::string_view(eq_line).substr(eq_pos + 1U));
                if (!is_valid_reg_name(lhs)) {
                    return make_err(line_no, "Invalid register name '" + lhs + "'");
                }
                if (reg_to_stmt.count(lhs) != 0U) {
                    return make_err(line_no, "Duplicate definition of register '" + lhs + "'");
                }
                if (stmts.size() >= kMaxStatements) {
                    return make_err(line_no, "Statement count exceeds limit (4096)");
                }

                const std::vector<std::string> rtoks = split_ws(rhs);
                if (rtoks.empty()) {
                    return make_err(line_no, "Empty right-hand side for register '" + lhs + "'");
                }

                const std::string op_s = to_lower_ascii(rtoks[0]);
                PendingStmt ps;
                ps.reg_name = lhs;
                ps.line = line_no;

                if (op_s == "in") {
                    if (rtoks.size() != 2U) {
                        return make_err(line_no, "'in' expects exactly 1 input index");
                    }
                    uint64_t idx = 0ULL;
                    if (!parse_strict_u64(rtoks[1], idx) || idx >= num_inputs) {
                        return make_err(
                            line_no,
                            "Input index '" + rtoks[1] + "' out of range [0, " +
                                std::to_string(num_inputs - 1U) + "]");
                    }
                    ps.op = Op::INPUT;
                    ps.aux = static_cast<uint8_t>(idx);
                } else if (op_s == "const") {
                    if (rtoks.size() != 2U) {
                        return make_err(line_no, "'const' expects exactly 1 numeric literal");
                    }
                    uint64_t val = 0ULL;
                    if (!parse_strict_u64(rtoks[1], val)) {
                        return make_err(line_no, "Invalid integer constant '" + rtoks[1] + "'");
                    }
                    ps.op = Op::CONST;
                    ps.imm = val;
                } else if (op_s == "not" || op_s == "gf28_inv") {
                    if (rtoks.size() != 2U) {
                        return make_err(line_no, "Unary op '" + op_s + "' expects exactly 1 operand");
                    }
                    ps.op = (op_s == "not") ? Op::NOT : Op::GF28_INV;
                    ps.arg_regs.push_back(rtoks[1]);
                } else if (op_s == "shl" || op_s == "shr" || op_s == "rol" || op_s == "ror") {
                    if (rtoks.size() != 3U) {
                        return make_err(line_no, "Shift/rotate op '" + op_s + "' expects <reg> <imm>");
                    }
                    uint64_t sh = 0ULL;
                    if (!parse_strict_u64(rtoks[2], sh) || sh >= 64ULL) {
                        return make_err(line_no, "Shift/rotate immediate '" + rtoks[2] + "' out of range [0, 63]");
                    }
                    if (op_s == "shl") ps.op = Op::SHL;
                    else if (op_s == "shr") ps.op = Op::SHR;
                    else if (op_s == "rol") ps.op = Op::ROL;
                    else ps.op = Op::ROR;
                    ps.arg_regs.push_back(rtoks[1]);
                    ps.imm = sh;
                } else if (op_s == "xor" || op_s == "and" || op_s == "or" || op_s == "andnot" ||
                           op_s == "add" || op_s == "sub" || op_s == "gf28_mul" || op_s == "clmul") {
                    if (rtoks.size() != 3U) {
                        return make_err(line_no, "Binary op '" + op_s + "' expects exactly 2 operands");
                    }
                    if (op_s == "xor") ps.op = Op::XOR;
                    else if (op_s == "and") ps.op = Op::AND;
                    else if (op_s == "or") ps.op = Op::OR;
                    else if (op_s == "andnot") ps.op = Op::ANDNOT;
                    else if (op_s == "add") ps.op = Op::ADD;
                    else if (op_s == "sub") ps.op = Op::SUB;
                    else if (op_s == "gf28_mul") ps.op = Op::GF28_MUL;
                    else ps.op = Op::CLMUL;
                    ps.arg_regs.push_back(rtoks[1]);
                    ps.arg_regs.push_back(rtoks[2]);
                } else if (op_s == "mux") {
                    if (rtoks.size() != 4U) {
                        return make_err(line_no, "'mux' expects exactly 3 operands: <sel> <t> <f>");
                    }
                    ps.op = Op::MUX;
                    ps.arg_regs.push_back(rtoks[1]);
                    ps.arg_regs.push_back(rtoks[2]);
                    ps.arg_regs.push_back(rtoks[3]);
                } else {
                    return make_err(line_no, "Unsupported opcode '" + rtoks[0] + "'");
                }

                reg_to_stmt[lhs] = stmts.size();
                stmts.push_back(std::move(ps));
            }
        }

        if (last) break;
        pos = nl + 1U;
    }

    if (!saw_kernel) {
        return make_err(0U, "Missing required 'kernel <name> <bit_width> <num_inputs>' header");
    }
    if (stmts.empty()) {
        return make_err(0U, "IR kernel '" + kernel_name + "' contains no statements");
    }
    if (!saw_out || out_regs.empty()) {
        return make_err(0U, "Missing required 'out <reg>...' statement");
    }

    // Validate all register references exist.
    std::vector<std::vector<std::size_t>> deps(stmts.size());
    for (std::size_t i = 0U; i < stmts.size(); ++i) {
        for (const std::string& arg : stmts[i].arg_regs) {
            const auto it = reg_to_stmt.find(arg);
            if (it == reg_to_stmt.end()) {
                return make_err(
                    stmts[i].line,
                    "Undefined register '" + arg + "' referenced by '" + stmts[i].reg_name + "'");
            }
            deps[i].push_back(it->second);
        }
    }
    for (const std::string& oreg : out_regs) {
        if (reg_to_stmt.find(oreg) == reg_to_stmt.end()) {
            return make_err(out_line, "Undefined output register '" + oreg + "'");
        }
    }

    // 3-color iterative DFS cycle detection + topological ordering.
    // 0 = unvisited, 1 = visiting (on stack), 2 = visited.
    std::vector<uint8_t> color(stmts.size(), 0U);
    std::vector<std::size_t> topo;
    topo.reserve(stmts.size());

    struct Frame {
        std::size_t idx = 0U;
        std::size_t next_edge = 0U;
    };

    for (std::size_t root = 0U; root < stmts.size(); ++root) {
        if (color[root] != 0U) continue;
        std::vector<Frame> stack;
        stack.push_back({root, 0U});
        color[root] = 1U;
        while (!stack.empty()) {
            Frame& top = stack.back();
            if (top.next_edge < deps[top.idx].size()) {
                const std::size_t d = deps[top.idx][top.next_edge++];
                if (color[d] == 1U) {
                    return make_err(
                        stmts[top.idx].line,
                        "Cyclic reference detected involving register '" + stmts[top.idx].reg_name +
                            "' -> '" + stmts[d].reg_name + "'");
                }
                if (color[d] == 0U) {
                    color[d] = 1U;
                    stack.push_back({d, 0U});
                }
            } else {
                color[top.idx] = 2U;
                topo.push_back(top.idx);
                stack.pop_back();
            }
        }
    }

    Program prog;
    prog.name = kernel_name;
    prog.bit_width = static_cast<uint8_t>(bit_width);
    prog.num_inputs = num_inputs;
    prog.nodes.reserve(stmts.size());

    std::vector<uint32_t> stmt_to_node(stmts.size(), 0U);
    for (std::size_t sidx : topo) {
        const PendingStmt& ps = stmts[sidx];
        Node n;
        n.op = ps.op;
        n.imm = ps.imm;
        n.aux = ps.aux;
        if (ps.arg_regs.size() >= 1U) n.a = stmt_to_node[deps[sidx][0U]];
        if (ps.arg_regs.size() >= 2U) n.b = stmt_to_node[deps[sidx][1U]];
        if (ps.arg_regs.size() >= 3U) n.c = stmt_to_node[deps[sidx][2U]];
        stmt_to_node[sidx] = prog.add_node(n);
    }

    for (const std::string& oreg : out_regs) {
        prog.outputs.push_back(stmt_to_node[reg_to_stmt[oreg]]);
    }

    IrParseResult res;
    res.ok = true;
    res.program = std::move(prog);
    return res;
}

IrParseResult parse_ir_file(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) {
        return make_err(0U, "Failed to open IR file: " + path);
    }
    const std::streampos sz = ifs.tellg();
    if (sz < 0 || static_cast<std::size_t>(sz) > kMaxIrFileBytes) {
        return make_err(0U, "IR file size invalid or exceeds 1 MiB limit: " + path);
    }
    ifs.seekg(0, std::ios::beg);
    std::string buf(static_cast<std::size_t>(sz), '\0');
    if (!buf.empty()) {
        ifs.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        if (!ifs.good() || ifs.gcount() != static_cast<std::streamsize>(buf.size())) {
            return make_err(0U, "Short read or I/O error while reading IR file: " + path);
        }
    }
    return parse_ir_text(buf, path);
}

} // namespace rudra
