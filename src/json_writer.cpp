#include "json_writer.hpp"

#include <cmath>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <locale>
#include <sstream>

namespace rudra {

JsonWriter::JsonWriter(bool pretty) : pretty_(pretty) {}

double JsonWriter::normalize_double(double v, bool& is_finite_out) noexcept {
    if (!std::isfinite(v)) {
        is_finite_out = false;
        return 0.0;
    }
    is_finite_out = true;
    // Normalize negative zero (-0.0) to positive zero (0.0).
    if (v == 0.0) {
        return 0.0;
    }
    return v;
}

std::string JsonWriter::escape_string(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (unsigned char ch : s) {
        switch (ch) {
            case '"':
                out.append("\\\"");
                break;
            case '\\':
                out.append("\\\\");
                break;
            case '\b':
                out.append("\\b");
                break;
            case '\f':
                out.append("\\f");
                break;
            case '\n':
                out.append("\\n");
                break;
            case '\r':
                out.append("\\r");
                break;
            case '\t':
                out.append("\\t");
                break;
            default:
                if (ch < 0x20U) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(ch));
                    out.append(buf);
                } else {
                    out.push_back(static_cast<char>(ch));
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

void JsonWriter::newline_and_indent() {
    if (!pretty_) {
        return;
    }
    out_.push_back('\n');
    for (int i = 0; i < depth_; ++i) {
        out_.append("  ");
    }
}

void JsonWriter::prepare_value() {
    if (after_key_) {
        after_key_ = false;
        return;
    }
    if (need_comma_) {
        out_.push_back(',');
    }
    if (depth_ > 0 && pretty_) {
        newline_and_indent();
    }
}

void JsonWriter::begin_object() {
    prepare_value();
    out_.push_back('{');
    ++depth_;
    need_comma_ = false;
}

void JsonWriter::end_object() {
    --depth_;
    if (need_comma_ && pretty_) {
        newline_and_indent();
    }
    out_.push_back('}');
    need_comma_ = true;
}

void JsonWriter::begin_array() {
    prepare_value();
    out_.push_back('[');
    ++depth_;
    need_comma_ = false;
}

void JsonWriter::end_array() {
    --depth_;
    if (need_comma_ && pretty_) {
        newline_and_indent();
    }
    out_.push_back(']');
    need_comma_ = true;
}

void JsonWriter::key(std::string_view k) {
    if (need_comma_) {
        out_.push_back(',');
    }
    newline_and_indent();
    out_.append(escape_string(k));
    out_.append(pretty_ ? ": " : ":");
    need_comma_ = false;
    after_key_ = true;
}

void JsonWriter::value_null() {
    prepare_value();
    out_.append("null");
    need_comma_ = true;
}

void JsonWriter::value_bool(bool b) {
    prepare_value();
    out_.append(b ? "true" : "false");
    need_comma_ = true;
}

void JsonWriter::value_int(int64_t v) {
    prepare_value();
    out_.append(std::to_string(v));
    need_comma_ = true;
}

void JsonWriter::value_uint(uint64_t v) {
    prepare_value();
    out_.append(std::to_string(v));
    need_comma_ = true;
}

void JsonWriter::value_double(double v, int precision) {
    prepare_value();
    bool finite_ok = false;
    const double norm = normalize_double(v, finite_ok);
    if (!finite_ok) {
        out_.append("null");
    } else {
        std::ostringstream oss;
        oss.imbue(std::locale::classic());
        oss << std::fixed << std::setprecision(precision) << norm;
        std::string s = oss.str();
        // Strip trailing zeros after decimal point while keeping at least one digit.
        const auto dot = s.find('.');
        if (dot != std::string::npos) {
            while (s.size() > dot + 2 && s.back() == '0') {
                s.pop_back();
            }
        }
        // Guard against formatted "-0.0" from tiny negative values rounded to 0.
        if (s == "-0.0" || s == "-0") {
            s = "0.0";
        }
        out_.append(s);
    }
    need_comma_ = true;
}

void JsonWriter::value_string(std::string_view s) {
    prepare_value();
    out_.append(escape_string(s));
    need_comma_ = true;
}

void JsonWriter::kv_null(std::string_view k) {
    key(k);
    value_null();
}

void JsonWriter::kv_bool(std::string_view k, bool b) {
    key(k);
    value_bool(b);
}

void JsonWriter::kv_int(std::string_view k, int64_t v) {
    key(k);
    value_int(v);
}

void JsonWriter::kv_uint(std::string_view k, uint64_t v) {
    key(k);
    value_uint(v);
}

void JsonWriter::kv_double(std::string_view k, double v, int precision) {
    key(k);
    value_double(v, precision);
}

void JsonWriter::kv_string(std::string_view k, std::string_view s) {
    key(k);
    value_string(s);
}

std::string JsonWriter::str() const {
    return out_;
}

bool JsonWriter::write_to_file(const std::string& path) const {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        return false;
    }
    ofs << out_ << '\n';
    return ofs.good();
}

} // namespace rudra
