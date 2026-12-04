#include "aegis/identity.hpp"

#include "aegis/codec.hpp"

namespace aegis {
namespace {

Bytes device_id_material(const std::span<const Byte> signing_public,
                         const std::span<const Byte> exchange_public,
                         const std::span<const Byte> install_nonce) {
    Writer writer;
    writer.text("AEGIS-DEVICE-ID-V1");
    writer.bytes(signing_public);
    writer.bytes(exchange_public);
    writer.bytes(install_nonce);
    return writer.take();
}

} // namespace

DeviceIdentity DeviceIdentity::generate() {
    DeviceIdentity identity;
    identity.signing = crypto::generate_ed25519();
    identity.exchange = crypto::generate_x25519();
    identity.install_nonce = crypto::random(16);
    identity.device_id = make_device_id(identity.signing.public_key,
                                        identity.exchange.public_key,
                                        identity.install_nonce);
    return identity;
}

std::string make_device_id(const std::span<const Byte> signing_public,
                           const std::span<const Byte> exchange_public,
                           const std::span<const Byte> install_nonce) {
    if (signing_public.size() != crypto::kEd25519PublicSize ||
        exchange_public.size() != crypto::kX25519PublicSize || install_nonce.size() != 16) {
        throw Error("invalid identity fields for device ID");
    }
    const Bytes digest = crypto::sha256(device_id_material(signing_public, exchange_public, install_nonce));
    const std::string payload = base32_bits(digest, 50);
    const Bytes checksum_digest = crypto::sha256(as_bytes(payload));
    return payload + base32_bits(checksum_digest, 10);
}

std::string make_account_id(const std::span<const Byte> signing_public) {
    Writer writer;
    writer.text("AEGIS-ACCOUNT-ID-V1");
    writer.bytes(signing_public);
    return base32_bits(crypto::sha256(writer.data()), 80);
}

Bytes serialize_identity_secret(const DeviceIdentity& identity) {
    Writer writer;
    writer.text("AEGIS-IDENTITY-V1");
    writer.text(identity.device_id);
    writer.bytes(identity.signing.public_key);
    writer.bytes(identity.signing.private_key);
    writer.bytes(identity.exchange.public_key);
    writer.bytes(identity.exchange.private_key);
    writer.bytes(identity.install_nonce);
    return writer.take();
}

DeviceIdentity deserialize_identity_secret(const std::span<const Byte> data) {
    Reader reader(data);
    if (reader.text(64) != "AEGIS-IDENTITY-V1") {
        throw Error("unsupported identity format");
    }
    DeviceIdentity identity;
    identity.device_id = reader.text(64);
    identity.signing.public_key = reader.bytes(64);
    identity.signing.private_key = reader.bytes(64);
    identity.exchange.public_key = reader.bytes(64);
    identity.exchange.private_key = reader.bytes(64);
    identity.install_nonce = reader.bytes(64);
    reader.finish();
    if (identity.signing.public_key.size() != crypto::kEd25519PublicSize ||
        identity.signing.private_key.size() != crypto::kEd25519PrivateSize ||
        identity.exchange.public_key.size() != crypto::kX25519PublicSize ||
        identity.exchange.private_key.size() != crypto::kX25519PrivateSize ||
        identity.install_nonce.size() != 16 ||
        make_device_id(identity.signing.public_key, identity.exchange.public_key, identity.install_nonce) !=
            identity.device_id) {
        throw Error("invalid identity object");
    }
    return identity;
}

} // namespace aegis

