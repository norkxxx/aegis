#include "aegis/crypto.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <climits>
#include <memory>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/thread.h>

namespace aegis::crypto {
namespace {

template <typename T, void (*FreeFunction)(T*)>
using OpenSslPtr = std::unique_ptr<T, decltype(FreeFunction)>;

using PkeyPtr = OpenSslPtr<EVP_PKEY, EVP_PKEY_free>;
using PkeyContextPtr = OpenSslPtr<EVP_PKEY_CTX, EVP_PKEY_CTX_free>;
using MdContextPtr = OpenSslPtr<EVP_MD_CTX, EVP_MD_CTX_free>;
using CipherContextPtr = OpenSslPtr<EVP_CIPHER_CTX, EVP_CIPHER_CTX_free>;
using KdfPtr = OpenSslPtr<EVP_KDF, EVP_KDF_free>;
using KdfContextPtr = OpenSslPtr<EVP_KDF_CTX, EVP_KDF_CTX_free>;

[[noreturn]] void fail(const std::string_view operation) {
    const unsigned long code = ERR_get_error();
    std::array<char, 256> message{};
    if (code != 0) {
        ERR_error_string_n(code, message.data(), message.size());
        throw Error(std::string(operation) + ": " + message.data());
    }
    throw Error(std::string(operation));
}

void require_size(const std::span<const Byte> data,
                  const std::size_t expected,
                  const std::string_view name) {
    if (data.size() != expected) {
        throw Error(std::string(name) + " has invalid length");
    }
}

KeyPair generate_key_pair(const int type, const std::size_t private_size, const std::size_t public_size) {
    PkeyContextPtr context(EVP_PKEY_CTX_new_id(type, nullptr), EVP_PKEY_CTX_free);
    if (!context || EVP_PKEY_keygen_init(context.get()) != 1) {
        fail("key generation initialization failed");
    }
    EVP_PKEY* raw_key = nullptr;
    if (EVP_PKEY_keygen(context.get(), &raw_key) != 1) {
        fail("key generation failed");
    }
    PkeyPtr key(raw_key, EVP_PKEY_free);

    KeyPair pair;
    pair.private_key.resize(private_size);
    pair.public_key.resize(public_size);
    std::size_t actual_private = pair.private_key.size();
    std::size_t actual_public = pair.public_key.size();
    if (EVP_PKEY_get_raw_private_key(key.get(), pair.private_key.data(), &actual_private) != 1 ||
        EVP_PKEY_get_raw_public_key(key.get(), pair.public_key.data(), &actual_public) != 1 ||
        actual_private != private_size || actual_public != public_size) {
        fail("raw key export failed");
    }
    return pair;
}

PkeyPtr raw_private_key(const int type, const std::span<const Byte> key) {
    EVP_PKEY* value = EVP_PKEY_new_raw_private_key(type, nullptr, key.data(), key.size());
    if (value == nullptr) {
        fail("private key import failed");
    }
    return PkeyPtr(value, EVP_PKEY_free);
}

PkeyPtr raw_public_key(const int type, const std::span<const Byte> key) {
    EVP_PKEY* value = EVP_PKEY_new_raw_public_key(type, nullptr, key.data(), key.size());
    if (value == nullptr) {
        fail("public key import failed");
    }
    return PkeyPtr(value, EVP_PKEY_free);
}

std::uint32_t load32(const Byte* input) {
    return static_cast<std::uint32_t>(input[0]) |
           (static_cast<std::uint32_t>(input[1]) << 8U) |
           (static_cast<std::uint32_t>(input[2]) << 16U) |
           (static_cast<std::uint32_t>(input[3]) << 24U);
}

void store32(Byte* output, const std::uint32_t value) {
    output[0] = static_cast<Byte>(value);
    output[1] = static_cast<Byte>(value >> 8U);
    output[2] = static_cast<Byte>(value >> 16U);
    output[3] = static_cast<Byte>(value >> 24U);
}

void quarter_round(std::uint32_t& a, std::uint32_t& b, std::uint32_t& c, std::uint32_t& d) {
    a += b;
    d ^= a;
    d = std::rotl(d, 16);
    c += d;
    b ^= c;
    b = std::rotl(b, 12);
    a += b;
    d ^= a;
    d = std::rotl(d, 8);
    c += d;
    b ^= c;
    b = std::rotl(b, 7);
}

Bytes hchacha20(const std::span<const Byte> key, const std::span<const Byte> nonce) {
    require_size(key, 32, "XChaCha20 key");
    require_size(nonce, 16, "HChaCha20 nonce");
    constexpr std::array<std::uint32_t, 4> constants{
        0x61707865U, 0x3320646eU, 0x79622d32U, 0x6b206574U};
    std::array<std::uint32_t, 16> state{};
    std::copy(constants.begin(), constants.end(), state.begin());
    for (std::size_t index = 0; index < 8; ++index) {
        state[4 + index] = load32(key.data() + index * 4U);
    }
    for (std::size_t index = 0; index < 4; ++index) {
        state[12 + index] = load32(nonce.data() + index * 4U);
    }
    for (unsigned round = 0; round < 10; ++round) {
        quarter_round(state[0], state[4], state[8], state[12]);
        quarter_round(state[1], state[5], state[9], state[13]);
        quarter_round(state[2], state[6], state[10], state[14]);
        quarter_round(state[3], state[7], state[11], state[15]);
        quarter_round(state[0], state[5], state[10], state[15]);
        quarter_round(state[1], state[6], state[11], state[12]);
        quarter_round(state[2], state[7], state[8], state[13]);
        quarter_round(state[3], state[4], state[9], state[14]);
    }
    Bytes output(32);
    store32(output.data(), state[0]);
    store32(output.data() + 4, state[1]);
    store32(output.data() + 8, state[2]);
    store32(output.data() + 12, state[3]);
    store32(output.data() + 16, state[12]);
    store32(output.data() + 20, state[13]);
    store32(output.data() + 24, state[14]);
    store32(output.data() + 28, state[15]);
    OPENSSL_cleanse(state.data(), state.size() * sizeof(state.front()));
    return output;
}

std::array<Byte, 12> ietf_nonce(const std::span<const Byte> xnonce) {
    require_size(xnonce, kXChaChaNonceSize, "XChaCha20 nonce");
    std::array<Byte, 12> nonce{};
    std::copy(xnonce.begin() + 16, xnonce.end(), nonce.begin() + 4);
    return nonce;
}

int checked_int_size(const std::size_t value, const std::string_view field) {
    if (value > static_cast<std::size_t>(INT_MAX)) {
        throw Error(std::string(field) + " is too large");
    }
    return static_cast<int>(value);
}

} // namespace

Bytes random(const std::size_t size) {
    Bytes output(size);
    if (!output.empty() && RAND_bytes(output.data(), checked_int_size(output.size(), "random request")) != 1) {
        fail("secure random generation failed");
    }
    return output;
}

Bytes sha256(const std::span<const Byte> data) {
    Bytes output(kHashSize);
    unsigned int size = 0;
    if (EVP_Digest(data.data(), data.size(), output.data(), &size, EVP_sha256(), nullptr) != 1 ||
        size != kHashSize) {
        fail("SHA-256 failed");
    }
    return output;
}

Bytes hmac_sha256(const std::span<const Byte> key, const std::span<const Byte> data) {
    Bytes output(EVP_MAX_MD_SIZE);
    unsigned int size = 0;
    if (HMAC(EVP_sha256(),
             key.data(),
             checked_int_size(key.size(), "HMAC key"),
             data.data(),
             data.size(),
             output.data(),
             &size) == nullptr) {
        fail("HMAC-SHA-256 failed");
    }
    output.resize(size);
    return output;
}

KeyPair generate_ed25519() {
    return generate_key_pair(EVP_PKEY_ED25519, kEd25519PrivateSize, kEd25519PublicSize);
}

KeyPair generate_x25519() {
    return generate_key_pair(EVP_PKEY_X25519, kX25519PrivateSize, kX25519PublicSize);
}

Bytes ed25519_sign(const std::span<const Byte> private_key, const std::span<const Byte> message) {
    require_size(private_key, kEd25519PrivateSize, "Ed25519 private key");
    auto key = raw_private_key(EVP_PKEY_ED25519, private_key);
    MdContextPtr context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!context || EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
        fail("Ed25519 signing initialization failed");
    }
    std::size_t size = 0;
    if (EVP_DigestSign(context.get(), nullptr, &size, message.data(), message.size()) != 1) {
        fail("Ed25519 signature sizing failed");
    }
    Bytes signature(size);
    if (EVP_DigestSign(context.get(), signature.data(), &size, message.data(), message.size()) != 1) {
        fail("Ed25519 signing failed");
    }
    signature.resize(size);
    return signature;
}

bool ed25519_verify(const std::span<const Byte> public_key,
                    const std::span<const Byte> message,
                    const std::span<const Byte> signature) {
    require_size(public_key, kEd25519PublicSize, "Ed25519 public key");
    auto key = raw_public_key(EVP_PKEY_ED25519, public_key);
    MdContextPtr context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!context || EVP_DigestVerifyInit(context.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
        fail("Ed25519 verification initialization failed");
    }
    const int result = EVP_DigestVerify(context.get(),
                                        signature.data(),
                                        signature.size(),
                                        message.data(),
                                        message.size());
    if (result < 0) {
        fail("Ed25519 verification failed");
    }
    return result == 1;
}

Bytes x25519(const std::span<const Byte> private_key, const std::span<const Byte> peer_public_key) {
    require_size(private_key, kX25519PrivateSize, "X25519 private key");
    require_size(peer_public_key, kX25519PublicSize, "X25519 public key");
    auto own_key = raw_private_key(EVP_PKEY_X25519, private_key);
    auto peer_key = raw_public_key(EVP_PKEY_X25519, peer_public_key);
    PkeyContextPtr context(EVP_PKEY_CTX_new(own_key.get(), nullptr), EVP_PKEY_CTX_free);
    if (!context || EVP_PKEY_derive_init(context.get()) != 1 ||
        EVP_PKEY_derive_set_peer(context.get(), peer_key.get()) != 1) {
        fail("X25519 derivation initialization failed");
    }
    std::size_t size = 0;
    if (EVP_PKEY_derive(context.get(), nullptr, &size) != 1) {
        fail("X25519 secret sizing failed");
    }
    Bytes secret(size);
    if (EVP_PKEY_derive(context.get(), secret.data(), &size) != 1) {
        fail("X25519 derivation failed");
    }
    secret.resize(size);
    const Bytes zeros(secret.size(), 0);
    if (constant_time_equal(secret, zeros)) {
        wipe(secret);
        throw Error("X25519 produced an invalid all-zero secret");
    }
    return secret;
}

Bytes hkdf_sha256(const std::span<const Byte> key,
                  const std::span<const Byte> salt,
                  const std::span<const Byte> info,
                  const std::size_t output_size) {
    KdfPtr kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr), EVP_KDF_free);
    KdfContextPtr context(kdf ? EVP_KDF_CTX_new(kdf.get()) : nullptr, EVP_KDF_CTX_free);
    if (!kdf || !context) {
        fail("HKDF initialization failed");
    }
    char digest[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                          const_cast<Byte*>(key.data()), key.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                          const_cast<Byte*>(salt.data()), salt.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
                                          const_cast<Byte*>(info.data()), info.size()),
        OSSL_PARAM_construct_end()};
    Bytes output(output_size);
    if (EVP_KDF_derive(context.get(), output.data(), output.size(), params) != 1) {
        fail("HKDF derivation failed");
    }
    return output;
}

Bytes argon2id(const std::string_view password,
               const std::span<const Byte> salt,
               const Argon2Params& params,
               const std::size_t output_size) {
    if (salt.size() < 16 || params.iterations == 0 || params.memory_kib < 8U * params.lanes ||
        params.lanes == 0 || params.lanes > 64 || params.memory_kib > 1024U * 1024U) {
        throw Error("invalid Argon2id parameters");
    }
    KdfPtr kdf(EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr), EVP_KDF_free);
    KdfContextPtr context(kdf ? EVP_KDF_CTX_new(kdf.get()) : nullptr, EVP_KDF_CTX_free);
    if (!kdf || !context) {
        fail("Argon2id initialization failed");
    }
    std::uint32_t iterations = params.iterations;
    std::uint32_t memory = params.memory_kib;
    std::uint32_t lanes = params.lanes;
    std::uint32_t threads = 1;
    std::uint32_t early_clean = 1;
    OSSL_PARAM arguments[] = {
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD,
                                          const_cast<char*>(password.data()), password.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                          const_cast<Byte*>(salt.data()), salt.size()),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iterations),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memory),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_EARLY_CLEAN, &early_clean),
        OSSL_PARAM_construct_end()};
    Bytes output(output_size);
    if (EVP_KDF_derive(context.get(), output.data(), output.size(), arguments) != 1) {
        fail("Argon2id derivation failed");
    }
    return output;
}

AeadBox xchacha20poly1305_encrypt(const std::span<const Byte> key,
                                  const std::span<const Byte> plaintext,
                                  const std::span<const Byte> aad) {
    require_size(key, 32, "XChaCha20-Poly1305 key");
    AeadBox box;
    box.nonce = random(kXChaChaNonceSize);
    Bytes subkey = hchacha20(key, std::span<const Byte>(box.nonce).first<16>());
    const auto nonce = ietf_nonce(box.nonce);
    CipherContextPtr context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!context || EVP_EncryptInit_ex(context.get(), EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1 ||
        EVP_EncryptInit_ex(context.get(), nullptr, nullptr, subkey.data(), nonce.data()) != 1) {
        wipe(subkey);
        fail("XChaCha20-Poly1305 initialization failed");
    }
    int produced = 0;
    if (!aad.empty() && EVP_EncryptUpdate(context.get(), nullptr, &produced, aad.data(),
                                          checked_int_size(aad.size(), "AEAD associated data")) != 1) {
        wipe(subkey);
        fail("XChaCha20-Poly1305 associated data failed");
    }
    box.ciphertext.resize(plaintext.size() + 16U);
    int total = 0;
    if (!plaintext.empty() &&
        EVP_EncryptUpdate(context.get(), box.ciphertext.data(), &produced, plaintext.data(),
                          checked_int_size(plaintext.size(), "AEAD plaintext")) != 1) {
        wipe(subkey);
        fail("XChaCha20-Poly1305 encryption failed");
    }
    total += produced;
    if (EVP_EncryptFinal_ex(context.get(), box.ciphertext.data() + total, &produced) != 1) {
        wipe(subkey);
        fail("XChaCha20-Poly1305 finalization failed");
    }
    total += produced;
    box.ciphertext.resize(static_cast<std::size_t>(total));
    box.tag.resize(kAeadTagSize);
    if (EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_GET_TAG,
                            static_cast<int>(box.tag.size()), box.tag.data()) != 1) {
        wipe(subkey);
        fail("XChaCha20-Poly1305 tag export failed");
    }
    wipe(subkey);
    return box;
}

Bytes xchacha20poly1305_decrypt(const std::span<const Byte> key,
                               const AeadBox& box,
                               const std::span<const Byte> aad) {
    require_size(key, 32, "XChaCha20-Poly1305 key");
    require_size(box.nonce, kXChaChaNonceSize, "XChaCha20-Poly1305 nonce");
    require_size(box.tag, kAeadTagSize, "XChaCha20-Poly1305 tag");
    Bytes subkey = hchacha20(key, std::span<const Byte>(box.nonce).first<16>());
    const auto nonce = ietf_nonce(box.nonce);
    CipherContextPtr context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!context || EVP_DecryptInit_ex(context.get(), EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1 ||
        EVP_DecryptInit_ex(context.get(), nullptr, nullptr, subkey.data(), nonce.data()) != 1) {
        wipe(subkey);
        fail("XChaCha20-Poly1305 initialization failed");
    }
    int produced = 0;
    if (!aad.empty() && EVP_DecryptUpdate(context.get(), nullptr, &produced, aad.data(),
                                          checked_int_size(aad.size(), "AEAD associated data")) != 1) {
        wipe(subkey);
        fail("XChaCha20-Poly1305 associated data failed");
    }
    Bytes plaintext(box.ciphertext.size() + 16U);
    int total = 0;
    if (!box.ciphertext.empty() &&
        EVP_DecryptUpdate(context.get(), plaintext.data(), &produced, box.ciphertext.data(),
                          checked_int_size(box.ciphertext.size(), "AEAD ciphertext")) != 1) {
        wipe(subkey);
        fail("XChaCha20-Poly1305 decryption failed");
    }
    total += produced;
    if (EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_TAG,
                            static_cast<int>(box.tag.size()), const_cast<Byte*>(box.tag.data())) != 1) {
        wipe(subkey);
        fail("XChaCha20-Poly1305 tag import failed");
    }
    const int final_result = EVP_DecryptFinal_ex(context.get(), plaintext.data() + total, &produced);
    wipe(subkey);
    if (final_result != 1) {
        wipe(plaintext);
        throw Error("authentication failed");
    }
    total += produced;
    plaintext.resize(static_cast<std::size_t>(total));
    return plaintext;
}

bool constant_time_equal(const std::span<const Byte> left, const std::span<const Byte> right) {
    return left.size() == right.size() &&
           (left.empty() || CRYPTO_memcmp(left.data(), right.data(), left.size()) == 0);
}

void wipe(Bytes& value) noexcept {
    if (!value.empty()) {
        OPENSSL_cleanse(value.data(), value.size());
        value.clear();
        value.shrink_to_fit();
    }
}

} // namespace aegis::crypto
