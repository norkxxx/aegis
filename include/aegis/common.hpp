#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace aegis {

using Byte = std::uint8_t;
using Bytes = std::vector<Byte>;
using RecordMap = std::map<std::string, Bytes, std::less<>>;

class Error final : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

Bytes as_bytes(std::string_view value);
std::string as_string(std::span<const Byte> value);
std::int64_t unix_time();

Bytes read_binary_file(const std::filesystem::path& path);
std::string read_text_file(const std::filesystem::path& path);
void atomic_write(const std::filesystem::path& path, std::span<const Byte> data);
void atomic_write_text(const std::filesystem::path& path, std::string_view data);

} // namespace aegis

