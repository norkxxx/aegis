#include "aegis/codec.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <limits>
#include <openssl/evp.h>

namespace aegis {
namespace {

constexpr std::string_view kBase32Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

std::string trim_ascii(std::string_view value) {
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())) != 0) {
        value.remove_prefix(1);
    }
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())) != 0) {
        value.remove_suffix(1);
    }
    return std::string(value);
}

} // namespace

void Writer::u8(const std::uint8_t value) {
    data_.push_back(value);
}

void Writer::u32(const std::uint32_t value) {
    for (int shift = 24; shift >= 0; shift -= 8) {
        data_.push_back(static_cast<Byte>((value >> static_cast<unsigned int>(shift)) & 0xffU));
    }
}

void Writer::u64(const std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        data_.push_back(static_cast<Byte>((value >> static_cast<unsigned int>(shift)) & 0xffU));
    }
}

void Writer::bytes(const std::span<const Byte> value) {
    if (value.size() > std::numeric_limits<std::uint32_t>::max()) {
        throw Error("encoded field is too large");
    }
    u32(static_cast<std::uint32_t>(value.size()));
    fixed(value);
}

void Writer::fixed(const std::span<const Byte> value) {
    data_.insert(data_.end(), value.begin(), value.end());
}

void Writer::text(const std::string_view value) {
    bytes(std::span<const Byte>(reinterpret_cast<const Byte*>(value.data()), value.size()));
}

const Bytes& Writer::data() const noexcept {
    return data_;
}

Bytes Writer::take() noexcept {
    return std::move(data_);
}

Reader::Reader(const std::span<const Byte> data) : data_(data) {}

std::span<const Byte> Reader::consume(const std::size_t size) {
    if (size > data_.size() - offset_) {
        throw Error("truncated encoded object");
    }
    const auto result = data_.subspan(offset_, size);
    offset_ += size;
    return result;
}

std::uint8_t Reader::u8() {
    return consume(1).front();
}

std::uint32_t Reader::u32() {
    const auto value = consume(4);
    std::uint32_t result = 0;
    for (const Byte byte : value) {
        result = static_cast<std::uint32_t>((result << 8U) | byte);
    }
    return result;
}

std::uint64_t Reader::u64() {
    const auto value = consume(8);
    std::uint64_t result = 0;
    for (const Byte byte : value) {
        result = (result << 8U) | byte;
    }
    return result;
}

Bytes Reader::bytes(const std::size_t max_size) {
    const std::size_t size = u32();
    if (size > max_size) {
        throw Error("encoded field exceeds limit");
    }
    const auto value = consume(size);
    return Bytes(value.begin(), value.end());
}

Bytes Reader::fixed(const std::size_t size) {
    const auto value = consume(size);
    return Bytes(value.begin(), value.end());
}

std::string Reader::text(const std::size_t max_size) {
    return as_string(bytes(max_size));
}

void Reader::finish() const {
    if (offset_ != data_.size()) {
        throw Error("trailing bytes in encoded object");
    }
}

std::string base64(const std::span<const Byte> data) {
    if (data.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw Error("base64 input is too large");
    }
    std::string output(4U * ((data.size() + 2U) / 3U), '\0');
    const int result = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(output.data()),
                                       data.data(),
                                       static_cast<int>(data.size()));
    if (result < 0) {
        throw Error("base64 encoding failed");
    }
    output.resize(static_cast<std::size_t>(result));
    return output;
}

Bytes unbase64(const std::string_view encoded) {
    const std::string input = trim_ascii(encoded);
    if (input.empty()) {
        return {};
    }
    if (input.size() % 4U != 0U || input.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw Error("invalid base64 length");
    }
    Bytes output((input.size() / 4U) * 3U);
    const int result = EVP_DecodeBlock(output.data(),
                                       reinterpret_cast<const unsigned char*>(input.data()),
                                       static_cast<int>(input.size()));
    if (result < 0) {
        throw Error("invalid base64 data");
    }
    std::size_t size = static_cast<std::size_t>(result);
    if (!input.empty() && input.back() == '=') {
        --size;
    }
    if (input.size() >= 2U && input[input.size() - 2U] == '=') {
        --size;
    }
    output.resize(size);
    return output;
}

std::string base64url(const std::span<const Byte> data) {
    std::string output = base64(data);
    std::replace(output.begin(), output.end(), '+', '-');
    std::replace(output.begin(), output.end(), '/', '_');
    while (!output.empty() && output.back() == '=') {
        output.pop_back();
    }
    return output;
}

Bytes unbase64url(const std::string_view encoded) {
    std::string input(encoded);
    std::replace(input.begin(), input.end(), '-', '+');
    std::replace(input.begin(), input.end(), '_', '/');
    while (input.size() % 4U != 0U) {
        input.push_back('=');
    }
    return unbase64(input);
}

std::string hex(const std::span<const Byte> data) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string output;
    output.reserve(data.size() * 2U);
    for (const Byte value : data) {
        output.push_back(kHex[value >> 4U]);
        output.push_back(kHex[value & 0x0fU]);
    }
    return output;
}

std::string base32_bits(const std::span<const Byte> data, const std::size_t bit_count) {
    if (bit_count > data.size() * 8U || bit_count % 5U != 0U) {
        throw Error("invalid base32 bit count");
    }
    std::string output;
    output.reserve(bit_count / 5U);
    for (std::size_t bit = 0; bit < bit_count; bit += 5U) {
        unsigned value = 0;
        for (std::size_t part = 0; part < 5U; ++part) {
            const std::size_t position = bit + part;
            const Byte current = data[position / 8U];
            const unsigned selected = (current >> (7U - static_cast<unsigned>(position % 8U))) & 1U;
            value = (value << 1U) | selected;
        }
        output.push_back(kBase32Alphabet[value]);
    }
    return output;
}

std::string armor(const std::string_view type, const std::span<const Byte> data) {
    return "-----BEGIN AEGIS " + std::string(type) + "-----\n" + base64(data) +
           "\n-----END AEGIS " + std::string(type) + "-----\n";
}

Bytes unarmor(const std::string_view expected_type, const std::string_view text) {
    const std::string begin = "-----BEGIN AEGIS " + std::string(expected_type) + "-----";
    const std::string end = "-----END AEGIS " + std::string(expected_type) + "-----";
    const auto begin_pos = text.find(begin);
    const auto end_pos = text.find(end);
    if (begin_pos != 0U || end_pos == std::string_view::npos || end_pos <= begin.size()) {
        throw Error("invalid Aegis armored object");
    }
    const auto payload_start = text.find('\n', begin.size());
    if (payload_start == std::string_view::npos || payload_start >= end_pos) {
        throw Error("invalid Aegis armored payload");
    }
    return unbase64(text.substr(payload_start + 1U, end_pos - payload_start - 1U));
}

} // namespace aegis
