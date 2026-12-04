#include "aegis/activation.hpp"
#include "aegis/codec.hpp"
#include "aegis/mirror.hpp"
#include "aegis/vault.hpp"

#include "cli_support.hpp"

#include <filesystem>
#include <iostream>

namespace {

using namespace aegis;

void usage() {
    std::cerr
        << "Usage:\n"
        << "  aegis-client init <vault> <request> <admin-public> <alias>\n"
        << "  aegis-client activate <vault> <certificate>\n"
        << "  aegis-client status <vault>\n"
        << "  aegis-client mirror-init <mirror-vault> <offer> <name> <platform>\n"
        << "  aegis-client mirror-accept <primary-vault> <offer> <response>\n"
        << "  aegis-client mirror-complete <mirror-vault> <response>\n"
        << "  aegis-client mirror-encrypt <vault> <kind> <input> <envelope>\n"
        << "  aegis-client mirror-decrypt <vault> <envelope> <output>\n";
}

std::string read_pin(const std::string_view prompt) {
    std::string pin = cli::read_secret(prompt);
    if (!Vault::valid_pin(pin)) {
        throw Error("PIN must contain exactly 4 or 6 digits");
    }
    return pin;
}

std::string read_new_pin() {
    std::string pin = cli::read_new_secret("New 4/6-digit PIN: ", "Repeat PIN: ");
    if (!Vault::valid_pin(pin)) {
        throw Error("PIN must contain exactly 4 or 6 digits");
    }
    return pin;
}

DeviceIdentity primary_identity(const RecordMap& records) {
    if (cli::record_text(records, "role") != "primary") {
        throw Error("operation requires a primary-device vault");
    }
    return deserialize_identity_secret(cli::record(records, "identity"));
}

ActivationCertificate primary_activation(const RecordMap& records) {
    return deserialize_activation_certificate(cli::record(records, "activation"));
}

std::uint64_t load_counter(const RecordMap& records, const std::string_view key) {
    const auto iterator = records.find(key);
    if (iterator == records.end()) {
        return 0;
    }
    Reader reader(iterator->second);
    const auto value = reader.u64();
    reader.finish();
    return value;
}

void store_counter(RecordMap& records, const std::string_view key, const std::uint64_t value) {
    Writer writer;
    writer.u64(value);
    records[std::string(key)] = writer.take();
}

MirrorDirection send_direction(const RecordMap& records) {
    return cli::record_text(records, "role") == "primary"
               ? MirrorDirection::PrimaryToMirror
               : MirrorDirection::MirrorToPrimary;
}

MirrorDirection receive_direction(const RecordMap& records) {
    return cli::record_text(records, "role") == "primary"
               ? MirrorDirection::MirrorToPrimary
               : MirrorDirection::PrimaryToMirror;
}

int run(const int argc, char** argv) {
    if (argc < 3) {
        usage();
        return 2;
    }
    const std::string command = argv[1];
    const std::filesystem::path vault_path = argv[2];

    if (command == "init" && argc == 6) {
        std::string pin = read_new_pin();
        const Bytes admin_public = unarmor("ADMIN PUBLIC KEY", read_text_file(argv[4]));
        if (admin_public.size() != crypto::kEd25519PublicSize) {
            throw Error("invalid administrator trust anchor");
        }
        DeviceIdentity identity = DeviceIdentity::generate();
        const auto request = make_enrollment_request(identity, argv[5]);
        RecordMap records{{"role", as_bytes("primary")},
                          {"status", as_bytes("pending-activation")},
                          {"identity", serialize_identity_secret(identity)},
                          {"alias", as_bytes(argv[5])},
                          {"admin_public", admin_public}};
        Vault::create(vault_path, pin, records);
        atomic_write_text(argv[3], armor("ENROLLMENT REQUEST", serialize(request)));
        std::cout << "Device: " << identity.device_id << "\nStatus: pending activation\n";
        return 0;
    }

    if (command == "activate" && argc == 4) {
        std::string pin = read_pin("PIN: ");
        RecordMap records = Vault::open(vault_path, pin);
        const DeviceIdentity identity = primary_identity(records);
        const auto certificate = deserialize_activation_certificate(
            unarmor("ACTIVATION CERTIFICATE", read_text_file(argv[3])));
        if (!verify_activation(certificate, cli::record(records, "admin_public")) ||
            !activation_matches_identity(certificate, identity)) {
            throw Error("activation certificate belongs to another device");
        }
        records["activation"] = serialize(certificate);
        records["status"] = as_bytes("active");
        records["account_id"] = as_bytes(certificate.account_id);
        Vault::save(vault_path, pin, records);
        std::cout << "Account activated: " << certificate.account_id << '\n';
        return 0;
    }

    if (command == "status" && argc == 3) {
        std::string pin = read_pin("PIN: ");
        const RecordMap records = Vault::open(vault_path, pin);
        const std::string role = cli::record_text(records, "role");
        std::cout << "Role: " << role << '\n';
        if (role == "primary") {
            const auto identity = primary_identity(records);
            std::cout << "Device: " << identity.device_id
                      << "\nStatus: " << cli::record_text(records, "status") << '\n';
            if (records.contains("account_id")) {
                std::cout << "Account: " << cli::record_text(records, "account_id") << '\n';
            }
            std::cout << "Mirror: " << (records.contains("mirror_certificate") ? "linked" : "none") << '\n';
        } else if (role == "mirror") {
            std::cout << "Status: " << cli::record_text(records, "status") << '\n';
            if (records.contains("mirror_certificate")) {
                const auto certificate = deserialize_mirror_certificate(
                    cli::record(records, "mirror_certificate"));
                std::cout << "Account: " << certificate.account_id
                          << "\nPrimary: " << certificate.primary_device_id << '\n';
            }
        }
        return 0;
    }

    if (command == "mirror-init" && argc == 6) {
        std::string pin = read_new_pin();
        PendingMirror pending = create_mirror_offer(argv[4], argv[5]);
        RecordMap records{{"role", as_bytes("mirror")},
                          {"status", as_bytes("pending-pairing")},
                          {"pending_mirror", serialize(pending)}};
        Vault::create(vault_path, pin, records);
        atomic_write_text(argv[3], armor("MIRROR OFFER", serialize(pending.offer)));
        std::cout << "Mirror: " << pending.identity.device_id
                  << "\nQR payload:\n" << mirror_offer_uri(pending.offer) << '\n';
        return 0;
    }

    if (command == "mirror-accept" && argc == 5) {
        std::string pin = read_pin("PIN: ");
        RecordMap records = Vault::open(vault_path, pin);
        if (cli::record_text(records, "status") != "active") {
            throw Error("primary account is not activated");
        }
        const auto offer = deserialize_mirror_offer(
            unarmor("MIRROR OFFER", read_text_file(argv[3])));
        auto result = accept_mirror_offer(offer,
                                          primary_identity(records),
                                          primary_activation(records));
        records["mirror_certificate"] = serialize(result.certificate);
        records["mirror_link_key"] = result.link_key;
        store_counter(records, "mirror_send_sequence", 0);
        store_counter(records, "mirror_receive_sequence", 0);
        Vault::save(vault_path, pin, records);
        atomic_write_text(argv[4], armor("MIRROR RESPONSE", serialize(result.response)));
        std::cout << "Compare on both devices: " << result.confirmation_code << '\n';
        crypto::wipe(result.link_key);
        return 0;
    }

    if (command == "mirror-complete" && argc == 4) {
        std::string pin = read_pin("PIN: ");
        RecordMap records = Vault::open(vault_path, pin);
        if (cli::record_text(records, "role") != "mirror") {
            throw Error("operation requires a mirror vault");
        }
        const PendingMirror pending = deserialize_pending_mirror(cli::record(records, "pending_mirror"));
        const auto response = deserialize_mirror_response(
            unarmor("MIRROR RESPONSE", read_text_file(argv[3])));
        auto result = complete_mirror_pairing(pending, response);
        records.erase("pending_mirror");
        records["identity"] = serialize_identity_secret(pending.identity);
        records["mirror_certificate"] = serialize(result.certificate);
        records["mirror_link_key"] = result.link_key;
        records["primary_signing_public"] = response.primary_signing_public;
        records["status"] = as_bytes("active-mirror");
        store_counter(records, "mirror_send_sequence", 0);
        store_counter(records, "mirror_receive_sequence", 0);
        Vault::save(vault_path, pin, records);
        std::cout << "Compare on both devices: " << result.confirmation_code << '\n';
        crypto::wipe(result.link_key);
        return 0;
    }

    if (command == "mirror-encrypt" && argc == 6) {
        std::string pin = read_pin("PIN: ");
        RecordMap records = Vault::open(vault_path, pin);
        const Bytes key = derive_mirror_channel_key(cli::record(records, "mirror_link_key"),
                                                    send_direction(records));
        const std::uint64_t sequence = load_counter(records, "mirror_send_sequence");
        const auto envelope = encrypt_mirror_envelope(key, sequence, argv[3], read_binary_file(argv[4]));
        store_counter(records, "mirror_send_sequence", sequence + 1U);
        Vault::save(vault_path, pin, records);
        atomic_write_text(argv[5], armor("MIRROR ENVELOPE", serialize(envelope)));
        std::cout << "Encrypted sequence: " << sequence << '\n';
        return 0;
    }

    if (command == "mirror-decrypt" && argc == 5) {
        std::string pin = read_pin("PIN: ");
        RecordMap records = Vault::open(vault_path, pin);
        const Bytes key = derive_mirror_channel_key(cli::record(records, "mirror_link_key"),
                                                    receive_direction(records));
        const auto envelope = deserialize_mirror_envelope(
            unarmor("MIRROR ENVELOPE", read_text_file(argv[3])));
        const std::uint64_t minimum = load_counter(records, "mirror_receive_sequence");
        const Bytes plaintext = decrypt_mirror_envelope(key, envelope, minimum);
        store_counter(records, "mirror_receive_sequence", envelope.sequence + 1U);
        Vault::save(vault_path, pin, records);
        atomic_write(argv[4], plaintext);
        std::cout << "Decrypted sequence: " << envelope.sequence << '\n';
        return 0;
    }

    usage();
    return 2;
}

} // namespace

int main(const int argc, char** argv) {
    try {
        return run(argc, argv);
    } catch (const std::exception& error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }
}
