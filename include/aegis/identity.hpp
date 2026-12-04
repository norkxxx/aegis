#pragma once

#include "aegis/crypto.hpp"

namespace aegis {

struct DeviceIdentity final {
    crypto::KeyPair signing;
    crypto::KeyPair exchange;
    Bytes install_nonce;
    std::string device_id;

    static DeviceIdentity generate();
};

std::string make_device_id(std::span<const Byte> signing_public,
                           std::span<const Byte> exchange_public,
                           std::span<const Byte> install_nonce);
std::string make_account_id(std::span<const Byte> signing_public);

Bytes serialize_identity_secret(const DeviceIdentity& identity);
DeviceIdentity deserialize_identity_secret(std::span<const Byte> data);

} // namespace aegis

