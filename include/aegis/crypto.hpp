#pragma once

#include "aegis/common.hpp"

#include <cstdint>

namespace aegis::crypto {

inline constexpr std::size_t kEd25519PublicSize = 32;
inline constexpr std::size_t kEd25519PrivateSize = 32;
inline constexpr std::size_t kX25519PublicSize = 32;
inline constexpr std::size_t kX25519PrivateSize = 32;
inline constexpr std::size_t kHashSize = 32;
inline constexpr std::size_t kXChaChaNonceSize = 24;
inline constexpr std::size_t kAeadTagSize = 16;

struct KeyPair final {
    Bytes public_key;
    Bytes private_key;
};

struct AeadBox final {
    Bytes nonce;
    Bytes ciphertext;
    Bytes tag;
};

struct Argon2Params final {
    std::uint32_t iterations{3};
    std::uint32_t memory_kib{64U * 1024U};
    std::uint32_t lanes{1};
};

Bytes random(std::size_t size);
Bytes sha256(std::span<const Byte> data);
Bytes hmac_sha256(std::span<const Byte> key, std::span<const Byte> data);

KeyPair generate_ed25519();
KeyPair generate_x25519();
Bytes ed25519_sign(std::span<const Byte> private_key, std::span<const Byte> message);
bool ed25519_verify(std::span<const Byte> public_key,
                    std::span<const Byte> message,
                    std::span<const Byte> signature);
Bytes x25519(std::span<const Byte> private_key, std::span<const Byte> peer_public_key);

Bytes hkdf_sha256(std::span<const Byte> key,
                  std::span<const Byte> salt,
                  std::span<const Byte> info,
                  std::size_t output_size);
Bytes argon2id(std::string_view password,
               std::span<const Byte> salt,
               const Argon2Params& params,
               std::size_t output_size = 32);

AeadBox xchacha20poly1305_encrypt(std::span<const Byte> key,
                                  std::span<const Byte> plaintext,
                                  std::span<const Byte> aad = {});
Bytes xchacha20poly1305_decrypt(std::span<const Byte> key,
                               const AeadBox& box,
                               std::span<const Byte> aad = {});

bool constant_time_equal(std::span<const Byte> left, std::span<const Byte> right);
void wipe(Bytes& value) noexcept;

} // namespace aegis::crypto

