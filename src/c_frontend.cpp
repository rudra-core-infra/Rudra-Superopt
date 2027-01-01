#include "rudra/c_frontend.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <fstream>
#include <limits>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace rudra {

namespace {

enum class TokKind : uint8_t {
    END = 0,
    IDENT,
    NUMBER,
    LPAREN,
    RPAREN,
    LBRACE,
    RBRACE,
    COMMA,
    SEMI,
    ASSIGN,
    TILDE,
    AMP,
    PIPE,
    CARET,
    PLUS,
    MINUS,
    SHL,
    SHR
};

struct Token {
    TokKind kind = TokKind::END;
    std::string text;
    uint64_t num = 0ULL;
    uint32_t line = 1U;
    uint32_t col = 1U;
};

bool is_ident_start(char c) noexcept {
    return std::isalpha(static_cast<unsigned char>(c)) || c == '_';
}

bool is_ident_char(char c) noexcept {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

bool is_forbidden_keyword(const std::string& s) noexcept {
    static const char* const kBanned[] = {
        "if", "else", "for", "while", "do", "switch", "case", "default",
        "goto", "break", "continue", "struct", "union", "enum", "typedef",
        "sizeof", "volatile", "extern", "register", "auto", "signed", "float",
        "double", "void", "char", "short", "int", "long", "bool", "_Bool"
    };
    for (const char* kw : kBanned) {
        if (s == kw) return true;
    }
    return false;
}

uint8_t type_bit_width(const std::string& s) noexcept {
    if (s == "uint64_t") return 64U;
    if (s == "uint32_t") return 32U;
    if (s == "uint16_t") return 16U;
    if (s == "uint8_t")  return 8U;
    return 0U;
}

std::string make_err(uint32_t line, uint32_t col, const std::string& msg) {
    std::ostringstream oss;
    oss << "line " << line << ":" << col << ": " << msg;
    return oss.str();
}

bool parse_u64_literal(const std::string& raw, uint32_t line, uint32_t col, uint64_t& out, std::string& err) {
    std::string s = raw;
    // Strip standard C unsigned/long integer suffixes (U, L, UL, ULL, LU, LLU).
    while (!s.empty()) {
        const char ch = static_cast<char>(std::tolower(static_cast<unsigned char>(s.back())));
        if (ch == 'u' || ch == 'l') {
            s.pop_back();
        } else {
            break;
        }
    }
    if (s.empty()) {
        err = make_err(line, col, "invalid integer literal '" + raw + "'");
        return false;
    }

    int base = 10;
    std::size_t start = 0U;
    if (s.size() >= 2U && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        start = 2U;
    } else if (s.size() >= 2U && s[0] == '0' && (s[1] == 'b' || s[1] == 'B')) {
        base = 2;
        start = 2U;
    }
    if (start >= s.size()) {
        err = make_err(line, col, "empty integer literal '" + raw + "'");
        return false;
    }

    uint64_t val = 0ULL;
    for (std::size_t i = start; i < s.size(); ++i) {
        const char ch = s[i];
        if (ch == '\'') continue; // C23/C++14 digit separator
        unsigned digit = 0U;
        if (ch >= '0' && ch <= '9') {
            digit = static_cast<unsigned>(ch - '0');
        } else if (ch >= 'a' && ch <= 'f') {
            digit = static_cast<unsigned>(ch - 'a') + 10U;
        } else if (ch >= 'A' && ch <= 'F') {
            digit = static_cast<unsigned>(ch - 'A') + 10U;
        } else {
            err = make_err(line, col, "invalid digit in literal '" + raw + "'");
            return false;
        }
        if (digit >= static_cast<unsigned>(base)) {
            err = make_err(line, col, "digit out of base in literal '" + raw + "'");
            return false;
        }
        if (val > (std::numeric_limits<uint64_t>::max() - digit) / static_cast<uint64_t>(base)) {
            err = make_err(line, col, "integer literal overflows uint64_t: '" + raw + "'");
            return false;
        }
        val = val * static_cast<uint64_t>(base) + digit;
    }
    out = val;
    return true;
}

bool lex_c_source(const std::string& src, std::vector<Token>& tokens, std::string& err) {
    tokens.clear();
    std::size_t i = 0U;
    uint32_t line = 1U;
    uint32_t col = 1U;
    const std::size_t n = src.size();

    auto advance = [&]() -> char {
        const char c = src[i++];
        if (c == '\n') {
            ++line;
            col = 1U;
        } else {
            ++col;
        }
        return c;
    };

    while (i < n) {
        const char c = src[i];
        if (std::isspace(static_cast<unsigned char>(c))) {
            (void)advance();
            continue;
        }
        if (c == '/' && i + 1U < n && src[i + 1U] == '/') {
            (void)advance();
            (void)advance();
            while (i < n && src[i] != '\n') (void)advance();
            continue;
        }
        if (c == '/' && i + 1U < n && src[i + 1U] == '*') {
            const uint32_t start_l = line;
            const uint32_t start_c = col;
            (void)advance();
            (void)advance();
            bool closed = false;
            while (i + 1U < n) {
                if (src[i] == '*' && src[i + 1U] == '/') {
                    (void)advance();
                    (void)advance();
                    closed = true;
                    break;
                }
                (void)advance();
            }
            if (!closed) {
                err = make_err(start_l, start_c, "unterminated block comment");
                return false;
            }
            continue;
        }

        const uint32_t tl = line;
        const uint32_t tc = col;

        // Explicitly reject forbidden non-CT or unsupported operators with clear messages.
        if (c == '/' || c == '%' || c == '*' || c == '?' || c == ':' || c == '[' || c == ']') {
            err = make_err(tl, tc, std::string("unsupported/non-CT operator '") + c + "'");
            return false;
        }
        if (c == '!' || c == '=') {
            if (c == '=' && (i + 1U >= n || src[i + 1U] != '=')) {
                (void)advance();
                tokens.push_back({TokKind::ASSIGN, "=", 0ULL, tl, tc});
                continue;
            }
            err = make_err(tl, tc, "comparison/logical negation operators are not allowed in CT subset");
            return false;
        }
        if (c == '&' && i + 1U < n && src[i + 1U] == '&') {
            err = make_err(tl, tc, "short-circuit '&&' is not allowed in CT subset");
            return false;
        }
        if (c == '|' && i + 1U < n && src[i + 1U] == '|') {
            err = make_err(tl, tc, "short-circuit '||' is not allowed in CT subset");
            return false;
        }
        if (c == '<') {
            if (i + 1U < n && src[i + 1U] == '<') {
                if (i + 2U < n && src[i + 2U] == '=') {
                    err = make_err(tl, tc, "compound assignment '<<=' is not supported");
                    return false;
                }
                (void)advance();
                (void)advance();
                tokens.push_back({TokKind::SHL, "<<", 0ULL, tl, tc});
                continue;
            }
            err = make_err(tl, tc, "comparison '<' is not allowed in CT subset");
            return false;
        }
        if (c == '>') {
            if (i + 1U < n && src[i + 1U] == '>') {
                if (i + 2U < n && src[i + 2U] == '=') {
                    err = make_err(tl, tc, "compound assignment '>>=' is not supported");
                    return false;
                }
                (void)advance();
                (void)advance();
                tokens.push_back({TokKind::SHR, ">>", 0ULL, tl, tc});
                continue;
            }
            err = make_err(tl, tc, "comparison '>' is not allowed in CT subset");
            return false;
        }

        if (is_ident_start(c)) {
            std::string id;
            while (i < n && is_ident_char(src[i])) {
                id.push_back(advance());
            }
            tokens.push_back({TokKind::IDENT, std::move(id), 0ULL, tl, tc});
            continue;
        }

        if (std::isdigit(static_cast<unsigned char>(c))) {
            std::string raw;
            while (i < n && (std::isalnum(static_cast<unsigned char>(src[i])) || src[i] == '\'')) {
                raw.push_back(advance());
            }
            uint64_t val = 0ULL;
            if (!parse_u64_literal(raw, tl, tc, val, err)) {
                return false;
            }
            tokens.push_back({TokKind::NUMBER, std::move(raw), val, tl, tc});
            continue;
        }

        // Single-char punctuation
        TokKind kind = TokKind::END;
        switch (c) {
            case '(': kind = TokKind::LPAREN; break;
            case ')': kind = TokKind::RPAREN; break;
            case '{': kind = TokKind::LBRACE; break;
            case '}': kind = TokKind::RBRACE; break;
            case ',': kind = TokKind::COMMA;  break;
            case ';': kind = TokKind::SEMI;   break;
            case '~': kind = TokKind::TILDE;  break;
            case '&': kind = TokKind::AMP;    break;
            case '|': kind = TokKind::PIPE;   break;
            case '^': kind = TokKind::CARET;  break;
            case '+': kind = TokKind::PLUS;   break;
            case '-': kind = TokKind::MINUS;  break;
            default:
                err = make_err(tl, tc, std::string("unexpected character '") + c + "'");
                return false;
        }
        (void)advance();
        tokens.push_back({kind, std::string(1U, c), 0ULL, tl, tc});
    }

    tokens.push_back({TokKind::END, "", 0ULL, line, col});
    return true;
}

class CParser {
public:
    explicit CParser(std::vector<Token> toks, std::string source_name)
        : tokens_(std::move(toks)), source_name_(std::move(source_name)) {}

    CFrontendResult parse() {
        CFrontendResult out;
        out.program.name = source_name_;

        // Allow optional static / inline / const qualifiers before return type.
        while (peek().kind == TokKind::IDENT &&
               (peek().text == "static" || peek().text == "inline" || peek().text == "const")) {
            (void)bump();
        }

        const Token ret_tok = peek();
        if (ret_tok.kind != TokKind::IDENT) {
            out.error_message = make_err(ret_tok.line, ret_tok.col, "expected unsigned return type (uint64_t/uint32_t/uint16_t/uint8_t)");
            return out;
        }
        if (is_forbidden_keyword(ret_tok.text)) {
            out.error_message = make_err(ret_tok.line, ret_tok.col, "unsupported return type or keyword '" + ret_tok.text + "'");
            return out;
        }
        const uint8_t bw = type_bit_width(ret_tok.text);
        if (bw == 0U) {
            out.error_message = make_err(ret_tok.line, ret_tok.col, "unsupported return type '" + ret_tok.text + "' (expected uint64_t/uint32_t/uint16_t/uint8_t)");
            return out;
        }
        (void)bump();
        out.program.bit_width = bw;
        bit_width_ = bw;
        width_mask_ = (bw >= 64U) ? ~0ULL : ((1ULL << bw) - 1ULL);

        const Token fn_tok = peek();
        if (fn_tok.kind != TokKind::IDENT || is_forbidden_keyword(fn_tok.text)) {
            out.error_message = make_err(fn_tok.line, fn_tok.col, "expected valid function name");
            return out;
        }
        (void)bump();
        out.function_name = fn_tok.text;
        out.program.name = fn_tok.text;

        if (!expect(TokKind::LPAREN, "'('", out.error_message)) return out;
        if (peek().kind != TokKind::RPAREN) {
            while (true) {
                while (peek().kind == TokKind::IDENT && peek().text == "const") {
                    (void)bump();
                }
                const Token ptype = peek();
                if (ptype.kind != TokKind::IDENT || type_bit_width(ptype.text) == 0U) {
                    out.error_message = make_err(ptype.line, ptype.col, "expected parameter type uint64_t/uint32_t/uint16_t/uint8_t");
                    return out;
                }
                if (type_bit_width(ptype.text) != bw) {
                    out.error_message = make_err(ptype.line, ptype.col, "all parameters must match function bit_width (" + std::to_string(bw) + ")");
                    return out;
                }
                (void)bump();
                const Token pname = peek();
                if (pname.kind != TokKind::IDENT || is_forbidden_keyword(pname.text) || type_bit_width(pname.text) != 0U) {
                    out.error_message = make_err(pname.line, pname.col, "expected parameter identifier");
                    return out;
                }
                if (env_.find(pname.text) != env_.end()) {
                    out.error_message = make_err(pname.line, pname.col, "duplicate parameter name '" + pname.text + "'");
                    return out;
                }
                (void)bump();
                if (out.param_names.size() >= 64U) {
                    out.error_message = make_err(pname.line, pname.col, "too many function parameters (max 64)");
                    return out;
                }
                const uint32_t id = out.program.add_input(static_cast<uint8_t>(out.param_names.size()));
                env_.emplace(pname.text, id);
                out.param_names.push_back(pname.text);

                if (peek().kind == TokKind::COMMA) {
                    (void)bump();
                    continue;
                }
                break;
            }
        }
        if (!expect(TokKind::RPAREN, "')'", out.error_message)) return out;
        if (out.param_names.empty()) {
            out.error_message = make_err(fn_tok.line, fn_tok.col, "function must take at least one input parameter");
            return out;
        }
        out.program.num_inputs = static_cast<uint32_t>(out.param_names.size());

        if (!expect(TokKind::LBRACE, "'{'", out.error_message)) return out;

        prog_ = &out.program;
        bool saw_return = false;

        while (peek().kind != TokKind::RBRACE && peek().kind != TokKind::END) {
            const Token tok = peek();
            if (tok.kind == TokKind::IDENT && tok.text == "return") {
                if (saw_return) {
                    out.error_message = make_err(tok.line, tok.col, "multiple return statements are not allowed in straight-line CT subset");
                    return out;
                }
                (void)bump();
                uint32_t ret_id = 0U;
                if (!parse_bitor(ret_id, out.error_message)) return out;
                if (!expect(TokKind::SEMI, "';'", out.error_message)) return out;
                out.program.outputs = {ret_id};
                saw_return = true;
                continue;
            }
            if (tok.kind == TokKind::IDENT && is_forbidden_keyword(tok.text)) {
                out.error_message = make_err(tok.line, tok.col, "control-flow/unsupported keyword '" + tok.text + "' rejected in CT subset");
                return out;
            }

            // Local variable declaration: [const] uintXX_t [const] name = expr;
            if (tok.kind == TokKind::IDENT && (tok.text == "const" || type_bit_width(tok.text) != 0U)) {
                if (tok.text == "const") (void)bump();
                const Token ttok = peek();
                if (ttok.kind != TokKind::IDENT || type_bit_width(ttok.text) == 0U) {
                    out.error_message = make_err(ttok.line, ttok.col, "expected unsigned type in local declaration");
                    return out;
                }
                if (type_bit_width(ttok.text) != bw) {
                    out.error_message = make_err(ttok.line, ttok.col, "local variable type must match function bit_width (" + std::to_string(bw) + ")");
                    return out;
                }
                (void)bump();
                if (peek().kind == TokKind::IDENT && peek().text == "const") {
                    (void)bump();
                }
                const Token vtok = peek();
                if (vtok.kind != TokKind::IDENT || is_forbidden_keyword(vtok.text) || type_bit_width(vtok.text) != 0U) {
                    out.error_message = make_err(vtok.line, vtok.col, "expected local variable name");
                    return out;
                }
                if (env_.find(vtok.text) != env_.end()) {
                    out.error_message = make_err(vtok.line, vtok.col, "redeclaration of variable '" + vtok.text + "'");
                    return out;
                }
                (void)bump();
                if (!expect(TokKind::ASSIGN, "'='", out.error_message)) return out;
                uint32_t rhs_id = 0U;
                if (!parse_bitor(rhs_id, out.error_message)) return out;
                if (!expect(TokKind::SEMI, "';'", out.error_message)) return out;
                env_.emplace(vtok.text, rhs_id);
                continue;
            }

            out.error_message = make_err(tok.line, tok.col, "unexpected statement starting with '" + tok.text + "'");
            return out;
        }

        if (!expect(TokKind::RBRACE, "'}'", out.error_message)) return out;
        if (peek().kind != TokKind::END) {
            out.error_message = make_err(peek().line, peek().col, "unexpected trailing tokens after function body");
            return out;
        }
        if (!saw_return) {
            out.error_message = make_err(peek().line, peek().col, "missing return statement");
            return out;
        }

        out.program = out.program.compact_dce();
        out.ok = true;
        return out;
    }

private:
    const Token& peek() const noexcept { return tokens_[pos_]; }
    const Token& bump() noexcept {
        const Token& t = tokens_[pos_];
        if (pos_ + 1U < tokens_.size()) ++pos_;
        return t;
    }

    bool expect(TokKind kind, const char* what, std::string& err) {
        if (peek().kind != kind) {
            err = make_err(peek().line, peek().col, std::string("expected ") + what + ", got '" + peek().text + "'");
            return false;
        }
        (void)bump();
        return true;
    }

    // Precedence (low to high): |  ^  &  (<< >>)  (+ -)  unary(~ + -)  primary
    bool parse_bitor(uint32_t& out_id, std::string& err) {
        if (!parse_bitxor(out_id, err)) return false;
        while (peek().kind == TokKind::PIPE) {
            (void)bump();
            uint32_t rhs = 0U;
            if (!parse_bitxor(rhs, err)) return false;
            Node nd; nd.op = Op::OR; nd.a = out_id; nd.b = rhs;
            out_id = prog_->add_node(nd);
        }
        return true;
    }

    bool parse_bitxor(uint32_t& out_id, std::string& err) {
        if (!parse_bitand(out_id, err)) return false;
        while (peek().kind == TokKind::CARET) {
            (void)bump();
            uint32_t rhs = 0U;
            if (!parse_bitand(rhs, err)) return false;
            Node nd; nd.op = Op::XOR; nd.a = out_id; nd.b = rhs;
            out_id = prog_->add_node(nd);
        }
        return true;
    }

    bool parse_bitand(uint32_t& out_id, std::string& err) {
        if (!parse_shift(out_id, err)) return false;
        while (peek().kind == TokKind::AMP) {
            (void)bump();
            uint32_t rhs = 0U;
            if (!parse_shift(rhs, err)) return false;
            // Recognize (~a) & b idiom directly as ANDNOT for cleaner IR & VPTERNLOGQ cones.
            if (prog_->nodes[out_id].op == Op::NOT) {
                Node nd; nd.op = Op::ANDNOT; nd.a = prog_->nodes[out_id].a; nd.b = rhs;
                out_id = prog_->add_node(nd);
            } else if (prog_->nodes[rhs].op == Op::NOT) {
                Node nd; nd.op = Op::ANDNOT; nd.a = prog_->nodes[rhs].a; nd.b = out_id;
                out_id = prog_->add_node(nd);
            } else {
                Node nd; nd.op = Op::AND; nd.a = out_id; nd.b = rhs;
                out_id = prog_->add_node(nd);
            }
        }
        return true;
    }

    bool parse_shift(uint32_t& out_id, std::string& err) {
        if (!parse_add(out_id, err)) return false;
        while (peek().kind == TokKind::SHL || peek().kind == TokKind::SHR) {
            const Token op = bump();
            uint32_t rhs = 0U;
            if (!parse_add(rhs, err)) return false;
            if (prog_->nodes[rhs].op != Op::CONST) {
                err = make_err(op.line, op.col, "shift count must be a compile-time constant in CT subset");
                return false;
            }
            const uint64_t sh = prog_->nodes[rhs].imm;
            if (sh >= bit_width_) {
                err = make_err(op.line, op.col, "shift count " + std::to_string(sh) + " >= bit_width " + std::to_string(bit_width_));
                return false;
            }
            Node nd;
            nd.op = (op.kind == TokKind::SHL) ? Op::SHL : Op::SHR;
            nd.a = out_id;
            nd.imm = sh;
            out_id = prog_->add_node(nd);
        }
        return true;
    }

    bool parse_add(uint32_t& out_id, std::string& err) {
        if (!parse_unary(out_id, err)) return false;
        while (peek().kind == TokKind::PLUS || peek().kind == TokKind::MINUS) {
            const Token op = bump();
            uint32_t rhs = 0U;
            if (!parse_unary(rhs, err)) return false;
            Node nd;
            nd.op = (op.kind == TokKind::PLUS) ? Op::ADD : Op::SUB;
            nd.a = out_id;
            nd.b = rhs;
            out_id = prog_->add_node(nd);
        }
        return true;
    }

    bool parse_unary(uint32_t& out_id, std::string& err) {
        if (depth_ >= 128U) {
            err = make_err(peek().line, peek().col, "expression nesting depth limit exceeded");
            return false;
        }
        if (peek().kind == TokKind::TILDE) {
            (void)bump();
            ++depth_;
            uint32_t x = 0U;
            const bool ok = parse_unary(x, err);
            --depth_;
            if (!ok) return false;
            if (prog_->nodes[x].op == Op::CONST) {
                out_id = prog_->add_const((~prog_->nodes[x].imm) & width_mask_);
            } else {
                Node nd; nd.op = Op::NOT; nd.a = x;
                out_id = prog_->add_node(nd);
            }
            return true;
        }
        if (peek().kind == TokKind::PLUS) {
            (void)bump();
            ++depth_;
            const bool ok = parse_unary(out_id, err);
            --depth_;
            return ok;
        }
        if (peek().kind == TokKind::MINUS) {
            (void)bump();
            ++depth_;
            uint32_t x = 0U;
            const bool ok = parse_unary(x, err);
            --depth_;
            if (!ok) return false;
            if (prog_->nodes[x].op == Op::CONST) {
                out_id = prog_->add_const((0ULL - prog_->nodes[x].imm) & width_mask_);
            } else {
                const uint32_t z = prog_->add_const(0ULL);
                Node nd; nd.op = Op::SUB; nd.a = z; nd.b = x;
                out_id = prog_->add_node(nd);
            }
            return true;
        }
        return parse_primary(out_id, err);
    }

    bool parse_primary(uint32_t& out_id, std::string& err) {
        const Token tok = peek();
        if (tok.kind == TokKind::NUMBER) {
            (void)bump();
            out_id = prog_->add_const(tok.num & width_mask_);
            return true;
        }
        if (tok.kind == TokKind::LPAREN) {
            (void)bump();
            ++depth_;
            const bool ok = parse_bitor(out_id, err);
            --depth_;
            if (!ok) return false;
            return expect(TokKind::RPAREN, "')'", err);
        }
        if (tok.kind == TokKind::IDENT) {
            if (is_forbidden_keyword(tok.text)) {
                err = make_err(tok.line, tok.col, "keyword '" + tok.text + "' is not allowed in expression");
                return false;
            }
            (void)bump();
            if (peek().kind == TokKind::LPAREN) {
                if (tok.text != "rotl64" && tok.text != "rotr64") {
                    err = make_err(tok.line, tok.col, "unsupported function call '" + tok.text + "' (only rotl64/rotr64 allowed)");
                    return false;
                }
                if (bit_width_ != 64U) {
                    err = make_err(tok.line, tok.col, tok.text + " requires uint64_t function bit_width");
                    return false;
                }
                (void)bump();
                uint32_t x = 0U;
                if (!parse_bitor(x, err)) return false;
                if (!expect(TokKind::COMMA, "','", err)) return false;
                uint32_t k = 0U;
                if (!parse_bitor(k, err)) return false;
                if (!expect(TokKind::RPAREN, "')'", err)) return false;
                if (prog_->nodes[k].op != Op::CONST || prog_->nodes[k].imm >= 64ULL) {
                    err = make_err(tok.line, tok.col, tok.text + " rotation count must be a constant in 0..63");
                    return false;
                }
                Node nd;
                nd.op = (tok.text == "rotl64") ? Op::ROL : Op::ROR;
                nd.a = x;
                nd.imm = prog_->nodes[k].imm;
                out_id = prog_->add_node(nd);
                return true;
            }
            const auto it = env_.find(tok.text);
            if (it == env_.end()) {
                err = make_err(tok.line, tok.col, "undefined identifier '" + tok.text + "'");
                return false;
            }
            out_id = it->second;
            return true;
        }
        err = make_err(tok.line, tok.col, "expected expression, got '" + tok.text + "'");
        return false;
    }

    std::vector<Token> tokens_;
    std::string source_name_;
    std::size_t pos_ = 0U;
    uint32_t depth_ = 0U;
    uint8_t bit_width_ = 64U;
    uint64_t width_mask_ = ~0ULL;
    Program* prog_ = nullptr;
    std::unordered_map<std::string, uint32_t> env_;
};

} // namespace

CFrontendResult parse_c_function_string(const std::string& source, const std::string& source_name) {
    CFrontendResult res;
    std::vector<Token> tokens;
    if (!lex_c_source(source, tokens, res.error_message)) {
        return res;
    }
    CParser parser(std::move(tokens), source_name);
    return parser.parse();
}

CFrontendResult parse_c_function_file(const std::string& path) {
    CFrontendResult res;
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) {
        res.error_message = "cannot open C source file: " + path;
        return res;
    }
    const std::streampos end_pos = ifs.tellg();
    if (end_pos < 0 || end_pos > static_cast<std::streampos>(1024 * 1024)) {
        res.error_message = "C source file size invalid or exceeds 1 MiB limit: " + path;
        return res;
    }
    const std::size_t sz = static_cast<std::size_t>(end_pos);
    std::string buf(sz, '\0');
    ifs.seekg(0, std::ios::beg);
    if (sz > 0U) {
        ifs.read(buf.data(), static_cast<std::streamsize>(sz));
        if (!ifs.good() || ifs.gcount() != static_cast<std::streamsize>(sz)) {
            res.error_message = "short read while loading C source file: " + path;
            return res;
        }
    }
    return parse_c_function_string(buf, path);
}

} // namespace rudra
