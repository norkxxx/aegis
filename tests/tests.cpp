#include "aegis/activation.hpp"
#include "aegis/codec.hpp"
#include "aegis/crypto.hpp"
#include "aegis/mirror.hpp"
#include "aegis/vault.hpp"
#include "aegis/presence.hpp"

#include <filesystem>
#include <functional>
#include <iostream>
#include <string>
#if !defined(_WIN32)
#include <sys/stat.h>
#endif

namespace {

using namespace aegis;

int failures = 0;

void expect(const bool condition, const std::string_view message) {
    if (!condition) {
        ++failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

template <typename Function>
void expect_error(Function&& function, const std::string_view message) {
    try {
        std::invoke(std::forward<Function>(function));
        expect(false, message);
    } catch (const Error&) {
        expect(true, message);
    }
}

std::filesystem::path temporary_directory() {
    for (unsigned attempt = 0; attempt < 32; ++attempt) {
        const auto candidate = std::filesystem::temp_directory_path() /
                               ("aegis-tests-" + hex(crypto::random(8)));
        if (std::filesystem::create_directory(candidate)) {
            return candidate;
        }
    }
    throw Error("cannot create temporary test directory");
}

void test_codec() {
    const Bytes data{0, 1, 2, 3, 250, 251, 252, 253, 254, 255};
    expect(unbase64(base64(data)) == data, "base64 roundtrip");
    expect(unbase64url(base64url(data)) == data, "base64url roundtrip");
    expect(unarmor("TEST", armor("TEST", data)) == data, "armor roundtrip");

    Writer writer;
    writer.u8(7);
    writer.u32(0x10203040U);
    writer.u64(0x0102030405060708ULL);
    writer.text("hello");
    Reader reader(writer.data());
    expect(reader.u8() == 7, "codec u8");
    expect(reader.u32() == 0x10203040U, "codec u32");
    expect(reader.u64() == 0x0102030405060708ULL, "codec u64");
    expect(reader.text() == "hello", "codec text");
    reader.finish();
}

void test_crypto() {
    const auto signing = crypto::generate_ed25519();
    const Bytes message = as_bytes("signed message");
    Bytes signature = crypto::ed25519_sign(signing.private_key, message);
    expect(crypto::ed25519_verify(signing.public_key, message, signature), "Ed25519 verifies");
    signature.front() ^= 1U;
    expect(!crypto::ed25519_verify(signing.public_key, message, signature), "Ed25519 rejects tamper");

    const auto alice = crypto::generate_x25519();
    const auto bob = crypto::generate_x25519();
    const Bytes alice_secret = crypto::x25519(alice.private_key, bob.public_key);
    const Bytes bob_secret = crypto::x25519(bob.private_key, alice.public_key);
    expect(crypto::constant_time_equal(alice_secret, bob_secret), "X25519 shared secrets match");

    const Bytes key = crypto::random(32);
    const Bytes aad = as_bytes("header");
    auto box = crypto::xchacha20poly1305_encrypt(key, message, aad);
    expect(crypto::xchacha20poly1305_decrypt(key, box, aad) == message,
           "XChaCha20-Poly1305 roundtrip");
    box.tag.front() ^= 1U;
    expect_error([&] { static_cast<void>(crypto::xchacha20poly1305_decrypt(key, box, aad)); },
                 "XChaCha20-Poly1305 rejects tamper");

    const crypto::Argon2Params small{2, 8192, 1};
    const Bytes salt(16, 0x42);
    const Bytes derived_a = crypto::argon2id("123456", salt, small);
    const Bytes derived_b = crypto::argon2id("123456", salt, small);
    const Bytes derived_c = crypto::argon2id("654321", salt, small);
    expect(derived_a == derived_b, "Argon2id deterministic");
    expect(derived_a != derived_c, "Argon2id separates credentials");
}

void test_activation() {
    const DeviceIdentity identity = DeviceIdentity::generate();
    expect(identity.device_id.size() == 12, "device ID length");
    expect(deserialize_identity_secret(serialize_identity_secret(identity)).device_id == identity.device_id,
           "identity serialization");

    auto request = make_enrollment_request(identity, "alice", 1'700'000'000);
    expect(verify_enrollment_request(request), "enrollment request verifies");
    expect(deserialize_enrollment_request(serialize(request)).device_id == identity.device_id,
           "enrollment serialization");
    request.alias = "mallory";
    expect(!verify_enrollment_request(request), "enrollment rejects tamper");

    const auto valid_request = make_enrollment_request(identity, "alice", 1'700'000'000);
    const auto admin = crypto::generate_ed25519();
    auto certificate = issue_activation(valid_request, admin, 1'700'000'010);
    auto permit = presence::make_permit(certificate, admin);
    auto question = presence::challenge(crypto::random(32), crypto::random(32));
    auto answer = presence::proof(question, permit, {}, {}, identity.signing.private_key);
    auto row = presence::authenticate(answer, question, admin.public_key);
    expect(row.device == identity.device_id && presence::fresh(row, row.seen + 59),
           "last response remains current through second 59");
    expect(!presence::fresh(row, row.seen + 60) && !presence::fresh(row, row.seen - 1),
           "stale and future receipts are not current");
    auto next = presence::challenge(crypto::random(32), crypto::random(32));
    expect_error([&] { (void)presence::authenticate(answer, next, admin.public_key); },
                 "old proof fails on another challenge");
    answer.push_back(0);
    expect_error([&] { (void)presence::authenticate(answer, question, admin.public_key); },
                 "trailing bytes rejected");
    expect(verify_activation(certificate, admin.public_key), "activation verifies");
    expect(activation_matches_identity(certificate, identity), "activation matches identity");
    expect(deserialize_activation_certificate(serialize(certificate)).account_id == certificate.account_id,
           "activation serialization");
    certificate.max_mirrors = 2;
    expect(!verify_activation(certificate), "activation policy tamper rejected");
}

void test_vault(const std::filesystem::path& directory) {
    const auto path = directory / "profile.aegis";
    const crypto::Argon2Params small{2, 8192, 1};
    const RecordMap expected{{"role", as_bytes("primary")}, {"secret", crypto::random(48)}};
    Vault::create(path, "123456", expected, small);
    expect(Vault::open(path, "123456") == expected, "vault roundtrip");
    expect_error([&] { static_cast<void>(Vault::open(path, "654321")); }, "vault rejects wrong PIN");

#if !defined(_WIN32)
    struct stat status {};
    expect(::stat(path.c_str(), &status) == 0 && (status.st_mode & 0777) == 0600,
           "vault permissions are 0600");
#endif

    Bytes damaged = read_binary_file(path);
    damaged[damaged.size() / 2U] ^= 1U;
    const auto damaged_path = directory / "damaged.aegis";
    atomic_write(damaged_path, damaged);
    expect_error([&] { static_cast<void>(Vault::open(damaged_path, "123456")); },
                 "vault rejects corruption");
}

void test_mirror() {
    constexpr std::int64_t now = 1'700'000'000;
    const DeviceIdentity primary = DeviceIdentity::generate();
    const auto request = make_enrollment_request(primary, "alice", now - 60);
    const auto admin = crypto::generate_ed25519();
    const auto activation = issue_activation(request, admin, now - 30);

    const PendingMirror pending = create_mirror_offer("Alice Phone", "android", now);
    expect(verify_mirror_offer(pending.offer, now + 30), "mirror offer verifies");
    expect(!verify_mirror_offer(pending.offer, now + 121), "expired mirror offer rejected");
    expect(mirror_offer_from_uri(mirror_offer_uri(pending.offer)).mirror_id == pending.offer.mirror_id,
           "mirror QR URI roundtrip");
    expect(deserialize_pending_mirror(serialize(pending)).identity.device_id == pending.identity.device_id,
           "pending mirror serialization");

    auto primary_result = accept_mirror_offer(pending.offer, primary, activation, now + 1);
    const auto response_roundtrip = deserialize_mirror_response(serialize(primary_result.response));
    auto mirror_result = complete_mirror_pairing(pending, response_roundtrip);
    expect(primary_result.confirmation_code == mirror_result.confirmation_code,
           "pairing confirmation codes match");
    expect(crypto::constant_time_equal(primary_result.link_key, mirror_result.link_key),
           "mirror link keys match");
    expect(verify_mirror_certificate(mirror_result.certificate, primary.signing.public_key),
           "mirror certificate verifies");

    const Bytes message = as_bytes("synchronized payload");
    const Bytes primary_send = derive_mirror_channel_key(primary_result.link_key,
                                                         MirrorDirection::PrimaryToMirror);
    const Bytes mirror_receive = derive_mirror_channel_key(mirror_result.link_key,
                                                           MirrorDirection::PrimaryToMirror);
    const Bytes reflected = derive_mirror_channel_key(mirror_result.link_key,
                                                      MirrorDirection::MirrorToPrimary);
    expect(primary_send == mirror_receive && primary_send != reflected,
           "mirror directions use separate keys");
    auto envelope = encrypt_mirror_envelope(primary_send, 7, "sync", message);
    const auto encoded = serialize(envelope);
    envelope = deserialize_mirror_envelope(encoded);
    expect(decrypt_mirror_envelope(mirror_receive, envelope, 7) == message,
           "mirror envelope roundtrip");
    expect_error([&] {
        static_cast<void>(decrypt_mirror_envelope(reflected, envelope, 7));
    }, "mirror envelope rejects reflected direction");
    expect_error([&] {
        static_cast<void>(decrypt_mirror_envelope(mirror_receive, envelope, 8));
    }, "mirror envelope replay rejected");
    envelope.payload.ciphertext.front() ^= 1U;
    expect_error([&] {
        static_cast<void>(decrypt_mirror_envelope(mirror_receive, envelope, 7));
    }, "mirror envelope tamper rejected");
}

} // namespace

int main() {
    try {
        const auto directory = temporary_directory();
        test_codec();
        test_crypto();
        test_activation();
        test_vault(directory);
        test_mirror();
        std::filesystem::remove_all(directory);
    } catch (const std::exception& error) {
        ++failures;
        std::cerr << "UNCAUGHT: " << error.what() << '\n';
    }
    if (failures != 0) {
        std::cerr << failures << " test(s) failed\n";
        return 1;
    }
    std::cout << "All Aegis core tests passed\n";
    return 0;
}
