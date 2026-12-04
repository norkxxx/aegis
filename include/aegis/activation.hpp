#pragma once

#include "aegis/identity.hpp"

namespace aegis {

struct EnrollmentRequest final {
    std::string alias;
    std::string device_id;
    Bytes signing_public;
    Bytes exchange_public;
    Bytes install_nonce;
    std::int64_t created_at{0};
    Bytes device_signature;
};

struct ActivationCertificate final {
    std::string account_id;
    std::string alias;
    std::string device_id;
    Bytes signing_public;
    Bytes exchange_public;
    Bytes admin_public;
    Bytes serial;
    std::int64_t issued_at{0};
    std::uint32_t max_mirrors{1};
    Bytes admin_signature;
};

EnrollmentRequest make_enrollment_request(const DeviceIdentity& identity,
                                          std::string alias,
                                          std::int64_t now = unix_time());
bool verify_enrollment_request(const EnrollmentRequest& request);
bool allowed_admin_root(std::span<const Byte> key);

ActivationCertificate issue_activation(const EnrollmentRequest& request,
                                       const crypto::KeyPair& admin_signing,
                                       std::int64_t now = unix_time());
bool verify_activation(const ActivationCertificate& certificate,
                       std::span<const Byte> expected_admin_public = {});
bool activation_matches_identity(const ActivationCertificate& certificate,
                                 const DeviceIdentity& identity);

Bytes serialize(const EnrollmentRequest& request);
EnrollmentRequest deserialize_enrollment_request(std::span<const Byte> data);
Bytes serialize(const ActivationCertificate& certificate);
ActivationCertificate deserialize_activation_certificate(std::span<const Byte> data);

} // namespace aegis

