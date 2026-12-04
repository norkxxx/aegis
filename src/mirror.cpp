#include "aegis/mirror.hpp"

#include "aegis/codec.hpp"

#include <iomanip>
#include <sstream>

namespace aegis {
namespace {

Bytes offer_payload(const MirrorOffer& offer) {
    Writer writer;
    writer.text("AEGIS-MIRROR-OFFER-V1");
    writer.bytes(offer.offer_id);
    writer.text(offer.mirror_id);
    writer.text(offer.mirror_name);
    writer.text(offer.platform);
    writer.bytes(offer.signing_public);
    writer.bytes(offer.exchange_public);
    writer.bytes(offer.install_nonce);
    writer.bytes(offer.ephemeral_public);
    writer.u64(static_cast<std::uint64_t>(offer.created_at));
    writer.u64(static_cast<std::uint64_t>(offer.expires_at));
    return writer.take();
}

Bytes certificate_payload(const MirrorCertificate& certificate) {
    Writer writer;
    writer.text("AEGIS-MIRROR-CERTIFICATE-V1");
    writer.text(certificate.account_id);
    writer.text(certificate.primary_device_id);
    writer.text(certificate.mirror_id);
    writer.text(certificate.mirror_name);
    writer.text(certificate.platform);
    writer.bytes(certificate.mirror_signing_public);
    writer.bytes(certificate.mirror_exchange_public);
    writer.bytes(certificate.serial);
    writer.u64(static_cast<std::uint64_t>(certificate.issued_at));
    return writer.take();
}

Bytes response_transcript(const MirrorOffer& offer,
                          const std::string_view primary_device_id,
                          const std::span<const Byte> primary_signing_public,
                          const std::span<const Byte> primary_ephemeral_public) {
    Writer writer;
    writer.text("AEGIS-MIRROR-TRANSCRIPT-V1");
    writer.bytes(serialize(offer));
    writer.text(primary_device_id);
    writer.bytes(primary_signing_public);
    writer.bytes(primary_ephemeral_public);
    return crypto::sha256(writer.data());
}

Bytes pairing_info(const std::span<const Byte> transcript) {
    Writer writer;
    writer.text("AEGIS-MIRROR-LINK-V1");
    writer.bytes(transcript);
    return writer.take();
}

std::string confirmation_code(const std::span<const Byte> transcript) {
    if (transcript.size() < 4) {
        throw Error("pairing transcript is too short");
    }
    const std::uint32_t value = (static_cast<std::uint32_t>(transcript[0]) << 24U) |
                                (static_cast<std::uint32_t>(transcript[1]) << 16U) |
                                (static_cast<std::uint32_t>(transcript[2]) << 8U) |
                                static_cast<std::uint32_t>(transcript[3]);
    std::ostringstream stream;
    stream << std::setw(6) << std::setfill('0') << value % 1'000'000U;
    return stream.str();
}

void validate_label(const std::string_view value, const std::string_view field) {
    if (value.empty() || value.size() > 64U) {
        throw Error(std::string(field) + " must contain 1..64 bytes");
    }
}

Bytes envelope_aad(const std::uint64_t sequence, const std::string_view kind) {
    Writer writer;
    writer.text("AEGIS-MIRROR-ENVELOPE-V1");
    writer.u64(sequence);
    writer.text(kind);
    return writer.take();
}

} // namespace

PendingMirror create_mirror_offer(std::string mirror_name,
                                  std::string platform,
                                  const std::int64_t now) {
    validate_label(mirror_name, "mirror name");
    validate_label(platform, "platform");
    PendingMirror pending;
    pending.identity = DeviceIdentity::generate();
    pending.ephemeral = crypto::generate_x25519();
    pending.offer.offer_id = crypto::random(16);
    pending.offer.mirror_id = pending.identity.device_id;
    pending.offer.mirror_name = std::move(mirror_name);
    pending.offer.platform = std::move(platform);
    pending.offer.signing_public = pending.identity.signing.public_key;
    pending.offer.exchange_public = pending.identity.exchange.public_key;
    pending.offer.install_nonce = pending.identity.install_nonce;
    pending.offer.ephemeral_public = pending.ephemeral.public_key;
    pending.offer.created_at = now;
    pending.offer.expires_at = now + 120;
    pending.offer.mirror_signature = crypto::ed25519_sign(pending.identity.signing.private_key,
                                                          offer_payload(pending.offer));
    return pending;
}

bool verify_mirror_offer(const MirrorOffer& offer, const std::int64_t now) {
    try {
        validate_label(offer.mirror_name, "mirror name");
        validate_label(offer.platform, "platform");
        if (offer.offer_id.size() != 16 || offer.mirror_id.size() != 12 ||
            offer.signing_public.size() != crypto::kEd25519PublicSize ||
            offer.exchange_public.size() != crypto::kX25519PublicSize ||
            offer.install_nonce.size() != 16 ||
            offer.ephemeral_public.size() != crypto::kX25519PublicSize ||
            offer.mirror_signature.size() != 64 || offer.expires_at <= offer.created_at ||
            offer.expires_at - offer.created_at > 120 || now < offer.created_at - 30 ||
            now > offer.expires_at ||
            offer.mirror_id != make_device_id(offer.signing_public,
                                              offer.exchange_public,
                                              offer.install_nonce)) {
            return false;
        }
        return crypto::ed25519_verify(offer.signing_public,
                                      offer_payload(offer),
                                      offer.mirror_signature);
    } catch (const Error&) {
        return false;
    }
}

PrimaryPairingResult accept_mirror_offer(const MirrorOffer& offer,
                                         const DeviceIdentity& primary,
                                         const ActivationCertificate& activation,
                                         const std::int64_t now) {
    if (!verify_mirror_offer(offer, now) || !activation_matches_identity(activation, primary) ||
        activation.max_mirrors != 1) {
        throw Error("mirror offer or primary activation is invalid");
    }
    crypto::KeyPair ephemeral = crypto::generate_x25519();
    Bytes shared = crypto::x25519(ephemeral.private_key, offer.ephemeral_public);
    const Bytes transcript = response_transcript(offer,
                                                 primary.device_id,
                                                 primary.signing.public_key,
                                                 ephemeral.public_key);
    Bytes info = pairing_info(transcript);
    Bytes link_key = crypto::hkdf_sha256(shared, offer.offer_id, info, 32);
    crypto::wipe(shared);
    crypto::wipe(info);

    MirrorCertificate certificate;
    certificate.account_id = activation.account_id;
    certificate.primary_device_id = primary.device_id;
    certificate.mirror_id = offer.mirror_id;
    certificate.mirror_name = offer.mirror_name;
    certificate.platform = offer.platform;
    certificate.mirror_signing_public = offer.signing_public;
    certificate.mirror_exchange_public = offer.exchange_public;
    certificate.serial = crypto::random(16);
    certificate.issued_at = now;
    certificate.primary_signature = crypto::ed25519_sign(primary.signing.private_key,
                                                          certificate_payload(certificate));

    MirrorResponse response;
    response.offer_id = offer.offer_id;
    response.primary_device_id = primary.device_id;
    response.primary_signing_public = primary.signing.public_key;
    response.primary_ephemeral_public = ephemeral.public_key;
    response.encrypted_certificate = crypto::xchacha20poly1305_encrypt(link_key,
                                                                       serialize(certificate),
                                                                       transcript);
    crypto::wipe(ephemeral.private_key);
    return PrimaryPairingResult{std::move(response),
                                std::move(certificate),
                                std::move(link_key),
                                confirmation_code(transcript)};
}

MirrorPairingResult complete_mirror_pairing(const PendingMirror& pending,
                                            const MirrorResponse& response) {
    if (!crypto::constant_time_equal(pending.offer.offer_id, response.offer_id) ||
        response.primary_device_id.empty() ||
        response.primary_signing_public.size() != crypto::kEd25519PublicSize ||
        response.primary_ephemeral_public.size() != crypto::kX25519PublicSize) {
        throw Error("mirror response does not match pending offer");
    }
    Bytes shared = crypto::x25519(pending.ephemeral.private_key,
                                  response.primary_ephemeral_public);
    const Bytes transcript = response_transcript(pending.offer,
                                                 response.primary_device_id,
                                                 response.primary_signing_public,
                                                 response.primary_ephemeral_public);
    Bytes info = pairing_info(transcript);
    Bytes link_key = crypto::hkdf_sha256(shared, pending.offer.offer_id, info, 32);
    crypto::wipe(shared);
    crypto::wipe(info);
    const Bytes plaintext = crypto::xchacha20poly1305_decrypt(link_key,
                                                              response.encrypted_certificate,
                                                              transcript);
    MirrorCertificate certificate = deserialize_mirror_certificate(plaintext);
    if (!verify_mirror_certificate(certificate, response.primary_signing_public) ||
        certificate.primary_device_id != response.primary_device_id ||
        certificate.mirror_id != pending.identity.device_id ||
        !crypto::constant_time_equal(certificate.mirror_signing_public,
                                     pending.identity.signing.public_key) ||
        !crypto::constant_time_equal(certificate.mirror_exchange_public,
                                     pending.identity.exchange.public_key)) {
        crypto::wipe(link_key);
        throw Error("mirror certificate does not match pairing identities");
    }
    return MirrorPairingResult{std::move(certificate),
                               std::move(link_key),
                               confirmation_code(transcript)};
}

bool verify_mirror_certificate(const MirrorCertificate& certificate,
                               const std::span<const Byte> primary_signing_public) {
    try {
        validate_label(certificate.mirror_name, "mirror name");
        validate_label(certificate.platform, "platform");
        if (certificate.account_id.size() != 16 || certificate.primary_device_id.size() != 12 ||
            certificate.mirror_id.size() != 12 || certificate.serial.size() != 16 ||
            certificate.mirror_signing_public.size() != crypto::kEd25519PublicSize ||
            certificate.mirror_exchange_public.size() != crypto::kX25519PublicSize ||
            certificate.primary_signature.size() != 64 ||
            primary_signing_public.size() != crypto::kEd25519PublicSize) {
            return false;
        }
        return crypto::ed25519_verify(primary_signing_public,
                                      certificate_payload(certificate),
                                      certificate.primary_signature);
    } catch (const Error&) {
        return false;
    }
}

Bytes derive_mirror_channel_key(const std::span<const Byte> link_key,
                                const MirrorDirection direction) {
    if (link_key.size() != 32) {
        throw Error("invalid mirror link key");
    }
    Writer writer;
    writer.text("AEGIS-MIRROR-DIRECTION-V1");
    writer.u8(static_cast<std::uint8_t>(direction));
    const Bytes info = writer.take();
    const Bytes salt = crypto::sha256(as_bytes("AEGIS-MIRROR-DIRECTION-SALT-V1"));
    return crypto::hkdf_sha256(link_key, salt, info, 32);
}

MirrorEnvelope encrypt_mirror_envelope(const std::span<const Byte> link_key,
                                       const std::uint64_t sequence,
                                       std::string kind,
                                       const std::span<const Byte> plaintext) {
    validate_label(kind, "envelope kind");
    MirrorEnvelope envelope;
    envelope.sequence = sequence;
    envelope.kind = std::move(kind);
    envelope.payload = crypto::xchacha20poly1305_encrypt(link_key,
                                                        plaintext,
                                                        envelope_aad(sequence, envelope.kind));
    return envelope;
}

Bytes decrypt_mirror_envelope(const std::span<const Byte> link_key,
                              const MirrorEnvelope& envelope,
                              const std::uint64_t minimum_sequence) {
    validate_label(envelope.kind, "envelope kind");
    if (envelope.sequence < minimum_sequence) {
        throw Error("replayed mirror envelope");
    }
    return crypto::xchacha20poly1305_decrypt(link_key,
                                             envelope.payload,
                                             envelope_aad(envelope.sequence, envelope.kind));
}

Bytes serialize(const MirrorOffer& offer) {
    Writer writer;
    writer.fixed(offer_payload(offer));
    writer.bytes(offer.mirror_signature);
    return writer.take();
}

MirrorOffer deserialize_mirror_offer(const std::span<const Byte> data) {
    Reader reader(data);
    if (reader.text(64) != "AEGIS-MIRROR-OFFER-V1") {
        throw Error("unsupported mirror offer format");
    }
    MirrorOffer offer;
    offer.offer_id = reader.bytes(64);
    offer.mirror_id = reader.text(64);
    offer.mirror_name = reader.text(64);
    offer.platform = reader.text(64);
    offer.signing_public = reader.bytes(64);
    offer.exchange_public = reader.bytes(64);
    offer.install_nonce = reader.bytes(64);
    offer.ephemeral_public = reader.bytes(64);
    offer.created_at = static_cast<std::int64_t>(reader.u64());
    offer.expires_at = static_cast<std::int64_t>(reader.u64());
    offer.mirror_signature = reader.bytes(128);
    reader.finish();
    return offer;
}

Bytes serialize(const PendingMirror& pending) {
    Writer writer;
    writer.text("AEGIS-PENDING-MIRROR-V1");
    writer.bytes(serialize_identity_secret(pending.identity));
    writer.bytes(pending.ephemeral.public_key);
    writer.bytes(pending.ephemeral.private_key);
    writer.bytes(serialize(pending.offer));
    return writer.take();
}

PendingMirror deserialize_pending_mirror(const std::span<const Byte> data) {
    Reader reader(data);
    if (reader.text(64) != "AEGIS-PENDING-MIRROR-V1") {
        throw Error("unsupported pending mirror format");
    }
    PendingMirror pending;
    pending.identity = deserialize_identity_secret(reader.bytes());
    pending.ephemeral.public_key = reader.bytes(64);
    pending.ephemeral.private_key = reader.bytes(64);
    pending.offer = deserialize_mirror_offer(reader.bytes());
    reader.finish();
    if (pending.ephemeral.public_key.size() != crypto::kX25519PublicSize ||
        pending.ephemeral.private_key.size() != crypto::kX25519PrivateSize ||
        !crypto::constant_time_equal(pending.ephemeral.public_key, pending.offer.ephemeral_public) ||
        pending.offer.mirror_id != pending.identity.device_id) {
        throw Error("invalid pending mirror state");
    }
    return pending;
}

Bytes serialize(const MirrorCertificate& certificate) {
    Writer writer;
    writer.fixed(certificate_payload(certificate));
    writer.bytes(certificate.primary_signature);
    return writer.take();
}

MirrorCertificate deserialize_mirror_certificate(const std::span<const Byte> data) {
    Reader reader(data);
    if (reader.text(64) != "AEGIS-MIRROR-CERTIFICATE-V1") {
        throw Error("unsupported mirror certificate format");
    }
    MirrorCertificate certificate;
    certificate.account_id = reader.text(64);
    certificate.primary_device_id = reader.text(64);
    certificate.mirror_id = reader.text(64);
    certificate.mirror_name = reader.text(64);
    certificate.platform = reader.text(64);
    certificate.mirror_signing_public = reader.bytes(64);
    certificate.mirror_exchange_public = reader.bytes(64);
    certificate.serial = reader.bytes(64);
    certificate.issued_at = static_cast<std::int64_t>(reader.u64());
    certificate.primary_signature = reader.bytes(128);
    reader.finish();
    return certificate;
}

Bytes serialize(const MirrorResponse& response) {
    Writer writer;
    writer.text("AEGIS-MIRROR-RESPONSE-V1");
    writer.bytes(response.offer_id);
    writer.text(response.primary_device_id);
    writer.bytes(response.primary_signing_public);
    writer.bytes(response.primary_ephemeral_public);
    writer.bytes(response.encrypted_certificate.nonce);
    writer.bytes(response.encrypted_certificate.ciphertext);
    writer.bytes(response.encrypted_certificate.tag);
    return writer.take();
}

MirrorResponse deserialize_mirror_response(const std::span<const Byte> data) {
    Reader reader(data);
    if (reader.text(64) != "AEGIS-MIRROR-RESPONSE-V1") {
        throw Error("unsupported mirror response format");
    }
    MirrorResponse response;
    response.offer_id = reader.bytes(64);
    response.primary_device_id = reader.text(64);
    response.primary_signing_public = reader.bytes(64);
    response.primary_ephemeral_public = reader.bytes(64);
    response.encrypted_certificate.nonce = reader.bytes(64);
    response.encrypted_certificate.ciphertext = reader.bytes();
    response.encrypted_certificate.tag = reader.bytes(64);
    reader.finish();
    return response;
}

Bytes serialize(const MirrorEnvelope& envelope) {
    Writer writer;
    writer.text("AEGIS-MIRROR-ENVELOPE-V1");
    writer.u64(envelope.sequence);
    writer.text(envelope.kind);
    writer.bytes(envelope.payload.nonce);
    writer.bytes(envelope.payload.ciphertext);
    writer.bytes(envelope.payload.tag);
    return writer.take();
}

MirrorEnvelope deserialize_mirror_envelope(const std::span<const Byte> data) {
    Reader reader(data);
    if (reader.text(64) != "AEGIS-MIRROR-ENVELOPE-V1") {
        throw Error("unsupported mirror envelope format");
    }
    MirrorEnvelope envelope;
    envelope.sequence = reader.u64();
    envelope.kind = reader.text(64);
    envelope.payload.nonce = reader.bytes(64);
    envelope.payload.ciphertext = reader.bytes();
    envelope.payload.tag = reader.bytes(64);
    reader.finish();
    return envelope;
}

std::string mirror_offer_uri(const MirrorOffer& offer) {
    return "aegis://mirror/v1/" + base64url(serialize(offer));
}

MirrorOffer mirror_offer_from_uri(const std::string_view uri) {
    constexpr std::string_view prefix = "aegis://mirror/v1/";
    if (!uri.starts_with(prefix)) {
        throw Error("invalid mirror QR URI");
    }
    return deserialize_mirror_offer(unbase64url(uri.substr(prefix.size())));
}

} // namespace aegis
