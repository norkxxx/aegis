#pragma once

#include "aegis/crypto.hpp"

namespace aegis {

class Vault final {
public:
    static void create(const std::filesystem::path& path,
                       std::string_view pin,
                       const RecordMap& records,
                       const crypto::Argon2Params& params = {});

    static RecordMap open(const std::filesystem::path& path, std::string_view pin);
    static void save(const std::filesystem::path& path,
                     std::string_view pin,
                     const RecordMap& records,
                     const crypto::Argon2Params& params = {});

    // A blocked profile retains its original ciphertext and a public, signed delivery receipt.
    static Bytes blocked_ack(const std::filesystem::path& path);
    static void block(const std::filesystem::path& path, std::string_view pin,
                      const Bytes& installation_key, const Bytes& ack);

    static Bytes management_id(const std::filesystem::path&);
    static void enable_management(const std::filesystem::path&, std::string_view pin,
                                  const Bytes& installation_key, const Bytes& binding);
    static Bytes block_managed(const std::filesystem::path&, const Bytes& binding, const Bytes& ack);

    static bool valid_pin(std::string_view pin) noexcept;
};

} // namespace aegis

