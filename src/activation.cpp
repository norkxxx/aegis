#include "aegis/activation.hpp"

#include "aegis/codec.hpp"

namespace aegis {
namespace {

Bytes enrollment_payload(const EnrollmentRequest& request) {
    Writer writer;
    writer.text("AEGIS-ENROLLMENT-V1");
    writer.text(request.alias);
    writer.text(request.device_id);
    writer.bytes(request.signing_public);
    writer.bytes(request.exchange_public);
    writer.bytes(request.install_nonce);
    writer.u64(static_cast<std::uint64_t>(request.created_at));
    return writer.take();
}

Bytes activation_payload(const ActivationCertificate& certificate) {
    Writer writer;
    writer.text("AEGIS-ACTIVATION-V1");
    writer.text(certificate.account_id);
    writer.text(certificate.alias);
    writer.text(certificate.device_id);
    writer.bytes(certificate.signing_public);
    writer.bytes(certificate.exchange_public);
    writer.bytes(certificate.admin_public);
    writer.bytes(certificate.serial);
    writer.u64(static_cast<std::uint64_t>(certificate.issued_at));
    writer.u32(certificate.max_mirrors);
    return writer.take();
}

void validate_alias(const std::string_view alias) {
    if (alias.empty() || alias.size() > 64) {
        throw Error("alias must contain 1..64 bytes");
    }
    for (const unsigned char value : alias) {
        if (value < 0x20U || value == 0x7fU) {
            throw Error("alias contains control characters");
        }
    }
}

} // namespace

EnrollmentRequest make_enrollment_request(const DeviceIdentity& identity,
                                          std::string alias,
                                          const std::int64_t now) {
    validate_alias(alias);
    EnrollmentRequest request;
    request.alias = std::move(alias);
    request.device_id = identity.device_id;
    request.signing_public = identity.signing.public_key;
    request.exchange_public = identity.exchange.public_key;
    request.install_nonce = identity.install_nonce;
    request.created_at = now;
    request.device_signature = crypto::ed25519_sign(identity.signing.private_key,
                                                    enrollment_payload(request));
    return request;
}

bool verify_enrollment_request(const EnrollmentRequest& request) {
    try {
        validate_alias(request.alias);
        if (request.signing_public.size() != crypto::kEd25519PublicSize ||
            request.exchange_public.size() != crypto::kX25519PublicSize ||
            request.install_nonce.size() != 16 || request.device_signature.size() != 64 ||
            request.device_id != make_device_id(request.signing_public,
                                                request.exchange_public,
                                                request.install_nonce)) {
            return false;
        }
        return crypto::ed25519_verify(request.signing_public,
                                      enrollment_payload(request),
                                      request.device_signature);
    } catch (const Error&) {
        return false;
    }
}

ActivationCertificate issue_activation(const EnrollmentRequest& request,
                                       const crypto::KeyPair& admin_signing,
                                       const std::int64_t now) {
    if (!verify_enrollment_request(request) ||
        admin_signing.public_key.size() != crypto::kEd25519PublicSize ||
        admin_signing.private_key.size() != crypto::kEd25519PrivateSize) {
        throw Error("cannot issue activation for invalid request");
    }
    ActivationCertificate certificate;
    certificate.account_id = make_account_id(request.signing_public);
    certificate.alias = request.alias;
    certificate.device_id = request.device_id;
    certificate.signing_public = request.signing_public;
    certificate.exchange_public = request.exchange_public;
    certificate.admin_public = admin_signing.public_key;
    certificate.serial = crypto::random(16);
    certificate.issued_at = now;
    certificate.max_mirrors = 1;
    certificate.admin_signature = crypto::ed25519_sign(admin_signing.private_key,
                                                       activation_payload(certificate));
    return certificate;
}

bool allowed_admin_root(std::span<const Byte> key) {
    if(key.size()!=crypto::kEd25519PublicSize) return false;
#ifdef AEGIS_ROOT_SHA256
    return hex(crypto::sha256(key))==AEGIS_ROOT_SHA256;
#else
    return true; // Independently provisioned per-installation pin in bootstrap builds.
#endif
}

bool verify_activation(const ActivationCertificate& certificate,
                       const std::span<const Byte> expected_admin_public) {
    try {
        validate_alias(certificate.alias);
        if (certificate.signing_public.size() != crypto::kEd25519PublicSize ||
            certificate.exchange_public.size() != crypto::kX25519PublicSize ||
            !allowed_admin_root(certificate.admin_public) ||
            certificate.serial.size() != 16 || certificate.admin_signature.size() != 64 ||
            certificate.max_mirrors != 1 ||
            certificate.account_id != make_account_id(certificate.signing_public)) {
            return false;
        }
        if (!expected_admin_public.empty() &&
            !crypto::constant_time_equal(certificate.admin_public, expected_admin_public)) {
            return false;
        }
        return crypto::ed25519_verify(certificate.admin_public,
                                      activation_payload(certificate),
                                      certificate.admin_signature);
    } catch (const Error&) {
        return false;
    }
}

bool activation_matches_identity(const ActivationCertificate& certificate,
                                 const DeviceIdentity& identity) {
    return verify_activation(certificate) && certificate.device_id == identity.device_id &&
           crypto::constant_time_equal(certificate.signing_public, identity.signing.public_key) &&
           crypto::constant_time_equal(certificate.exchange_public, identity.exchange.public_key);
}

Bytes serialize(const EnrollmentRequest& request) {
    Writer writer;
    writer.fixed(enrollment_payload(request));
    writer.bytes(request.device_signature);
    return writer.take();
}

EnrollmentRequest deserialize_enrollment_request(const std::span<const Byte> data) {
    Reader reader(data);
    if (reader.text(64) != "AEGIS-ENROLLMENT-V1") {
        throw Error("unsupported enrollment request format");
    }
    EnrollmentRequest request;
    request.alias = reader.text(64);
    request.device_id = reader.text(64);
    request.signing_public = reader.bytes(64);
    request.exchange_public = reader.bytes(64);
    request.install_nonce = reader.bytes(64);
    request.created_at = static_cast<std::int64_t>(reader.u64());
    request.device_signature = reader.bytes(128);
    reader.finish();
    if (!verify_enrollment_request(request)) {
        throw Error("invalid enrollment request");
    }
    return request;
}

Bytes serialize(const ActivationCertificate& certificate) {
    Writer writer;
    writer.fixed(activation_payload(certificate));
    writer.bytes(certificate.admin_signature);
    return writer.take();
}

ActivationCertificate deserialize_activation_certificate(const std::span<const Byte> data) {
    Reader reader(data);
    if (reader.text(64) != "AEGIS-ACTIVATION-V1") {
        throw Error("unsupported activation certificate format");
    }
    ActivationCertificate certificate;
    certificate.account_id = reader.text(64);
    certificate.alias = reader.text(64);
    certificate.device_id = reader.text(64);
    certificate.signing_public = reader.bytes(64);
    certificate.exchange_public = reader.bytes(64);
    certificate.admin_public = reader.bytes(64);
    certificate.serial = reader.bytes(64);
    certificate.issued_at = static_cast<std::int64_t>(reader.u64());
    certificate.max_mirrors = reader.u32();
    certificate.admin_signature = reader.bytes(128);
    reader.finish();
    if (!verify_activation(certificate)) {
        throw Error("invalid activation certificate");
    }
    return certificate;
}

} // namespace aegis
