#pragma once

#include "aegis/mirror.hpp"

namespace aegis::presence {

constexpr std::int64_t freshness_seconds = 60;
constexpr std::size_t frame_limit = 8192;

struct Receipt {
    std::string account;
    std::string device;
    Bytes primary_key;
    Bytes device_key;
    Bytes linked_mirror; // Current mirror descriptor attested by primary
    bool mirror{};
    std::int64_t seen{};
};

Bytes challenge(std::span<const Byte> binding, std::span<const Byte> nonce);
Bytes make_permit(const ActivationCertificate& primary, const crypto::KeyPair& admin);
Receipt check_permit(const Bytes& permit, const Bytes& root);
Bytes observer_request(const Bytes& question, const Bytes& key);
Bytes observer_permit(const Bytes& key);
Bytes member(std::string_view id, const Bytes& key);
Bytes proof(const Bytes& challenge, const Bytes& activation, const Bytes& mirror,
            const Bytes& linked_mirror, const Bytes& private_key);
Receipt authenticate(const Bytes& response, const Bytes& challenge, const Bytes& root);
Bytes receipt_body(const Receipt& row);
Bytes signed_object(const Bytes& body, const Bytes& signature);
Bytes verified_body(const Bytes& object, const Bytes& public_key);
Receipt read_receipt(const Bytes& object, const Bytes& service_key);
bool fresh(const Receipt& row, std::int64_t now);
Bytes read_small(const std::filesystem::path& path);

} // namespace aegis::presence
