#ifndef RUDRA_C_FRONTEND_HPP
#define RUDRA_C_FRONTEND_HPP

#include "ir.hpp"

#include <string>
#include <vector>

namespace rudra {

// Rudra-Superopt v2.0.0 — Direct Straight-Line Constant-Time C-Subset Frontend.
// Parses a single pure bitwise C99/C++20 function into a Rudra DAG Program.
//
// Supported:
//   - Types: uint64_t, uint32_t, uint16_t, uint8_t (optional static / inline / const)
//   - Local declarations: <uint_t> [const] name = <expr>;
//   - Return statement: return <expr>;
//   - Operators (full C precedence): (), ~, + (unary/bin), - (unary/bin), <<, >>, &, ^, |
//   - Helpers: rotl64(x, k), rotr64(x, k)
//   - Literals: decimal, 0x hex, 0b binary (optional U/L/UL/ULL suffixes)
//   - Comments: // and /* ... */
//
// Strictly rejected:
//   if, else, for, while, do, switch, case, goto, ?:, /, %, *, [...],
//   &&, ||, !, comparisons, pointers, undefined variables, non-constant shifts.
struct CFrontendResult {
    bool ok = false;
    Program program;
    std::string function_name;
    std::vector<std::string> param_names;
    std::string error_message;
};

CFrontendResult parse_c_function_string(const std::string& source, const std::string& source_name = "<memory>");
CFrontendResult parse_c_function_file(const std::string& path);

} // namespace rudra

#endif // RUDRA_C_FRONTEND_HPP
