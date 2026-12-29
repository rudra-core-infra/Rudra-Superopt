#pragma once

#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace rudra::sovereign {

// Zero-dependency bit-exact NIST FIPS 180-4 SHA-256 engine
// Extracted verbatim from Rudra Engine for standalone Option [2] packaging.
class Sha256 {
public:
    Sha256() { reset(); }

    void reset() {
        state_[0] = 0x6a09e667U;
        state_[1] = 0xbb67ae85U;
        state_[2] = 0x3c6ef372U;
        state_[3] = 0xa54ff53aU;
        state_[4] = 0x510e527fU;
        state_[5] = 0x9b05688cU;
        state_[6] = 0x1f83d9abU;
        state_[7] = 0x5be0cd19U;
        bit_len_ = 0ULL;
        buf_len_ = 0;
    }

    void update(const void* data, size_t len) {
        const auto* bytes = static_cast<const uint8_t*>(data);
        for (size_t i = 0; i < len; ++i) {
            buf_[buf_len_++] = bytes[i];
            if (buf_len_ == 64) {
                transform(buf_.data());
                bit_len_ += 512ULL;
                buf_len_ = 0;
            }
        }
    }

    void update_str(const std::string& s) {
        if (!s.empty()) update(s.data(), s.size());
    }

    void update_u8(uint8_t v) { update(&v, 1); }

    void update_i8(int8_t v) {
        uint8_t u = static_cast<uint8_t>(v);
        update(&u, 1);
    }

    void update_u64(uint64_t v) {
        uint8_t b[8];
        for (int i = 0; i < 8; ++i) b[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFU);
        update(b, 8);
    }

    void update_i64(int64_t v) { update_u64(static_cast<uint64_t>(v)); }

    void update_f64(double x) {
        double canon = (x == 0.0) ? 0.0 : x;
        uint64_t bits = 0;
        if (std::isnan(canon)) {
            bits = 0x7ff8000000000000ULL;
        } else {
            std::memcpy(&bits, &canon, sizeof(bits));
        }
        update_u64(bits);
    }

    std::array<uint8_t, 32> digest() {
        std::array<uint8_t, 64> pad_buf = buf_;
        size_t i = buf_len_;
        uint64_t total_bits = bit_len_ + static_cast<uint64_t>(buf_len_) * 8ULL;

        pad_buf[i++] = 0x80U;
        if (i > 56) {
            while (i < 64) pad_buf[i++] = 0x00U;
            transform(pad_buf.data());
            i = 0;
        }
        while (i < 56) pad_buf[i++] = 0x00U;

        for (int k = 7; k >= 0; --k) {
            pad_buf[56 + (7 - k)] = static_cast<uint8_t>((total_bits >> (8 * k)) & 0xFFU);
        }
        transform(pad_buf.data());

        std::array<uint8_t, 32> out{};
        for (int k = 0; k < 8; ++k) {
            out[k * 4 + 0] = static_cast<uint8_t>((state_[k] >> 24) & 0xFFU);
            out[k * 4 + 1] = static_cast<uint8_t>((state_[k] >> 16) & 0xFFU);
            out[k * 4 + 2] = static_cast<uint8_t>((state_[k] >> 8) & 0xFFU);
            out[k * 4 + 3] = static_cast<uint8_t>((state_[k]) & 0xFFU);
        }
        return out;
    }

    std::string hexdigest() {
        auto d = digest();
        static constexpr char kHex[] = "0123456789abcdef";
        std::string out(64, '0');
        for (size_t i = 0; i < 32; ++i) {
            out[2 * i]     = kHex[(d[i] >> 4) & 0x0FU];
            out[2 * i + 1] = kHex[d[i] & 0x0FU];
        }
        return out;
    }

    static std::string hash_string(const std::string& s) {
        Sha256 h;
        h.update_str(s);
        return h.hexdigest();
    }

    static std::string hash_spins(const std::vector<int8_t>& spins) {
        Sha256 h;
        h.update_str("RUDRA_SPINS_V1:");
        h.update_u64(static_cast<uint64_t>(spins.size()));
        for (int8_t s : spins) h.update_i8(s);
        return h.hexdigest();
    }

private:
    static inline uint32_t rotr(uint32_t x, uint32_t n) noexcept {
        return (x >> n) | (x << (32U - n));
    }

    void transform(const uint8_t block[64]) noexcept {
        static constexpr uint32_t kK[64] = {
            0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
            0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
            0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
            0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
            0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
            0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
            0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
            0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
        };

        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8)  |
                   (static_cast<uint32_t>(block[i * 4 + 3]));
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];

        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = h + S1 + ch + kK[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
        state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
    }

    uint32_t state_[8]{};
    uint64_t bit_len_ = 0;
    std::array<uint8_t, 64> buf_{};
    size_t buf_len_ = 0;
};

} // namespace rudra::sovereign
