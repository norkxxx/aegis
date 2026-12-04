#pragma once

#include "aegis/common.hpp"

#include <cstddef>

namespace aegis {

class Writer final {
public:
    void u8(std::uint8_t value);
    void u32(std::uint32_t value);
    void u64(std::uint64_t value);
    void bytes(std::span<const Byte> value);
    void fixed(std::span<const Byte> value);
    void text(std::string_view value);
    [[nodiscard]] const Bytes& data() const noexcept;
    [[nodiscard]] Bytes take() noexcept;

private:
    Bytes data_;
};

class Reader final {
public:
    explicit Reader(std::span<const Byte> data);
    [[nodiscard]] std::uint8_t u8();
    [[nodiscard]] std::uint32_t u32();
    [[nodiscard]] std::uint64_t u64();
    [[nodiscard]] Bytes bytes(std::size_t max_size = 16U * 1024U * 1024U);
    [[nodiscard]] Bytes fixed(std::size_t size);
    [[nodiscard]] std::string text(std::size_t max_size = 1024U * 1024U);
    void finish() const;

private:
    [[nodiscard]] std::span<const Byte> consume(std::size_t size);
    std::span<const Byte> data_;
    std::size_t offset_{0};
};

std::string base64(std::span<const Byte> data);
Bytes unbase64(std::string_view encoded);
std::string base64url(std::span<const Byte> data);
Bytes unbase64url(std::string_view encoded);
std::string hex(std::span<const Byte> data);
std::string base32_bits(std::span<const Byte> data, std::size_t bit_count);

std::string armor(std::string_view type, std::span<const Byte> data);
Bytes unarmor(std::string_view expected_type, std::string_view text);

} // namespace aegis

