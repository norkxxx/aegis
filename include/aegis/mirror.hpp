#pragma once

#include "aegis/activation.hpp"

namespace aegis {

struct MirrorOffer final {
    Bytes offer_id;
    std::string mirror_id;
    std::string mirror_name;
    std::string platform;
    Bytes signing_public;
    Bytes exchange_public;
    Bytes install_nonce;
    Bytes ephemeral_public;
    std::int64_t created_at{0};
    std::int64_t expires_at{0};
    Bytes mirror_signature;
};

struct PendingMirror final {
    DeviceIdentity identity;
    crypto::KeyPair ephemeral;
    MirrorOffer offer;
};

struct MirrorCertificate final {
    std::string account_id;
    std::string primary_device_id;
    std::string mirror_id;
    std::string mirror_name;
    std::string platform;
    Bytes mirror_signing_public;
    Bytes mirror_exchange_public;
    Bytes serial;
    std::int64_t issued_at{0};
    Bytes primary_signature;
};

struct MirrorResponse final {
    Bytes offer_id;
    std::string primary_device_id;
    Bytes primary_signing_public;
    Bytes primary_ephemeral_public;
    crypto::AeadBox encrypted_certificate;
};

struct PrimaryPairingResult final {
    MirrorResponse response;
    MirrorCertificate certificate;
    Bytes link_key;
    std::string confirmation_code;
};

struct MirrorPairingResult final {
    MirrorCertificate certificate;
    Bytes link_key;
    std::string confirmation_code;
};

struct MirrorEnvelope final {
    std::uint64_t sequence{0};
    std::string kind;
    crypto::AeadBox payload;
};

enum class MirrorDirection : std::uint8_t {
    PrimaryToMirror = 1,
    MirrorToPrimary = 2,
};

PendingMirror create_mirror_offer(std::string mirror_name,
                                  std::string platform,
                                  std::int64_t now = unix_time());
bool verify_mirror_offer(const MirrorOffer& offer, std::int64_t now = unix_time());

PrimaryPairingResult accept_mirror_offer(const MirrorOffer& offer,
                                         const DeviceIdentity& primary,
                                         const ActivationCertificate& activation,
                                         std::int64_t now = unix_time());
MirrorPairingResult complete_mirror_pairing(const PendingMirror& pending,
                                            const MirrorResponse& response);

bool verify_mirror_certificate(const MirrorCertificate& certificate,
                               std::span<const Byte> primary_signing_public);

Bytes derive_mirror_channel_key(std::span<const Byte> link_key, MirrorDirection direction);

MirrorEnvelope encrypt_mirror_envelope(std::span<const Byte> link_key,
                                       std::uint64_t sequence,
                                       std::string kind,
                                       std::span<const Byte> plaintext);
Bytes decrypt_mirror_envelope(std::span<const Byte> link_key,
                              const MirrorEnvelope& envelope,
                              std::uint64_t minimum_sequence);

Bytes serialize(const MirrorOffer& offer);
MirrorOffer deserialize_mirror_offer(std::span<const Byte> data);
Bytes serialize(const PendingMirror& pending);
PendingMirror deserialize_pending_mirror(std::span<const Byte> data);
Bytes serialize(const MirrorCertificate& certificate);
MirrorCertificate deserialize_mirror_certificate(std::span<const Byte> data);
Bytes serialize(const MirrorResponse& response);
MirrorResponse deserialize_mirror_response(std::span<const Byte> data);
Bytes serialize(const MirrorEnvelope& envelope);
MirrorEnvelope deserialize_mirror_envelope(std::span<const Byte> data);

std::string mirror_offer_uri(const MirrorOffer& offer);
MirrorOffer mirror_offer_from_uri(std::string_view uri);

} // namespace aegis
