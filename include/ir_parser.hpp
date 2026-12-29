#ifndef RUDRA_IR_PARSER_HPP
#define RUDRA_IR_PARSER_HPP

#include "ir.hpp"

#include <cstddef>
#include <string>
#include <string_view>

namespace rudra {

// Zero-dependency straight-line bitwise/SIMD IR text parser for `--ir <file.ir>`.
//
// Format:
//   # comment
//   kernel <name> <bit_width> <num_inputs>
//   v0 = in 0
//   v1 = xor v0 v2
//   v2 = andnot v0 v1
//   out v3
//
// Enforces safe kernel identifiers ([A-Za-z0-9_]{1,64}), valid bit widths ({8,16,32,64}),
// bounded input counts (1..64), duplicate/undefined register rejection, cycle detection
// (3-color DFS + topological ordering), and strict opcode/arity/immediate checks.
struct IrParseResult {
    bool ok = false;
    Program program;
    std::string error;
    std::size_t line = 0; // 1-based line number when applicable, else 0
};

IrParseResult parse_ir_text(std::string_view text, std::string_view source_name = "<memory>");
IrParseResult parse_ir_file(const std::string& path);

} // namespace rudra

#endif // RUDRA_IR_PARSER_HPP
