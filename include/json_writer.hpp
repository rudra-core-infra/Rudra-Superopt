#ifndef RUDRA_JSON_WRITER_HPP
#define RUDRA_JSON_WRITER_HPP

#include <cstdint>
#include <string>
#include <string_view>

namespace rudra {

// Strict RFC 8259 JSON serializer:
// - Escapes all control chars, quotes, backslashes.
// - Normalizes -0.0 to 0.0.
// - Replaces NaN / +/-Inf with null.
// - Never emits unquoted units.
class JsonWriter {
public:
    explicit JsonWriter(bool pretty = true);

    void begin_object();
    void end_object();
    void begin_array();
    void end_array();

    void key(std::string_view k);
    void value_null();
    void value_bool(bool b);
    void value_int(int64_t v);
    void value_uint(uint64_t v);
    void value_double(double v, int precision = 6);
    void value_string(std::string_view s);

    void kv_null(std::string_view k);
    void kv_bool(std::string_view k, bool b);
    void kv_int(std::string_view k, int64_t v);
    void kv_uint(std::string_view k, uint64_t v);
    void kv_double(std::string_view k, double v, int precision = 6);
    void kv_string(std::string_view k, std::string_view s);

    std::string str() const;
    bool write_to_file(const std::string& path) const;

    static std::string escape_string(std::string_view s);
    static double normalize_double(double v, bool& is_finite_out) noexcept;

private:
    void prepare_value();
    void newline_and_indent();

    std::string out_;
    bool pretty_ = true;
    int depth_ = 0;
    bool need_comma_ = false;
    bool after_key_ = false;
};

} // namespace rudra

#endif // RUDRA_JSON_WRITER_HPP
