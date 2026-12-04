#include "aegis/activation.hpp"
#include "aegis/codec.hpp"
#include "aegis/vault.hpp"
#include "aegis/presence.hpp"
#include "aegis/control.hpp"
#include "../admin_route.hpp"
#include <openssl/crypto.h>

#include "cli_support.hpp"

#include <filesystem>
#include <iostream>
#include "aegis/enrollment.hpp"

namespace {

using namespace aegis;

void usage() {
    std::cerr << "Usage:\n"
              << "  aegis-admin init <admin-vault>\n"
              << "  aegis-admin public <admin-vault>\n"
              << "  aegis-admin root-fingerprint <admin.pub>\n"
              << "  aegis-admin export-public <admin-vault> <output>\n"
              << "  aegis-admin issue-mail <admin-vault> <REG_NEW.txt> <activation.asc>\n"
              << "  aegis-admin issue <admin-vault> <request> <certificate>\n"
              << "  aegis-admin android-route <admin-vault> <certificate> <host> <port> <service.pem> <output>\n"
              << "  aegis-admin grant-block <admin-vault> <operator.pub> <grant>\n"
              << "  aegis-admin grant-observer <admin-vault> <observer.pub> <grant>\n"
              << "  aegis-admin presence-permit <admin-vault> <certificate> <permit>\n";
}

crypto::KeyPair admin_key(const RecordMap& records) {
    if (cli::record_text(records, "role") != "admin") {
        throw Error("not an administrator vault");
    }
    return crypto::KeyPair{cli::record(records, "admin_signing_public"),
                           cli::record(records, "admin_signing_private")};
}

int run(const int argc, char** argv) {
    if (argc < 3) {
        usage();
        return 2;
    }
    const std::string command = argv[1];
    const std::filesystem::path vault_path = argv[2];
    if (command=="root-fingerprint" && argc==3) {
        auto pub=unarmor("ADMIN PUBLIC KEY",as_string(presence::read_small(vault_path)));
        if (pub.size()!=32) throw Error("invalid root");
        std::cout<<hex(crypto::sha256(pub))<<'\n'; return 0;
    }
    if (command == "init" && argc == 3) {
        std::string password = cli::read_new_secret("New administrator passphrase: ",
                                                   "Repeat passphrase: ");
        if (password.size() < 12U) {
            throw Error("administrator passphrase must contain at least 12 bytes");
        }
        crypto::KeyPair key = crypto::generate_ed25519();
        RecordMap records{{"role", as_bytes("admin")},
                          {"admin_signing_public", key.public_key},
                          {"admin_signing_private", key.private_key}};
        Vault::create(vault_path, password, records);
        crypto::wipe(key.private_key);
        std::cout << "Administrator root created\nPublic key: " << hex(key.public_key) << '\n';
        return 0;
    }
    if (command == "public" && argc == 3) {
        std::string password = cli::read_secret("Administrator passphrase: ");
        const auto key = admin_key(Vault::open(vault_path, password));
        std::cout << hex(key.public_key) << '\n';
        return 0;
    }
    if (command == "export-public" && argc == 4) {
        std::string password = cli::read_secret("Administrator passphrase: ");
        const auto key = admin_key(Vault::open(vault_path, password));
        atomic_write_text(argv[3], armor("ADMIN PUBLIC KEY", key.public_key));
        std::cout << "Administrator trust anchor exported\n";
        return 0;
    }
    if ((command == "grant-observer" || command == "grant-block") && argc == 5) {
        const bool block = command == "grant-block";
        if (block && std::filesystem::exists(argv[4])) throw Error("select a new grant output file");
        auto pub = unarmor(block ? "BLOCK OPERATOR PUBLIC KEY" : "OBSERVER PUBLIC KEY", as_string(presence::read_small(argv[3])));
        auto payload = block ? control::grant_body(pub) : presence::observer_permit(pub);
        auto password = cli::read_secret("Administrator passphrase: ");
        auto records = Vault::open(vault_path, password);
        auto key = admin_key(records);
        auto signature = crypto::ed25519_sign(key.private_key, payload);
        crypto::wipe(key.private_key);
        for (auto& field : records) crypto::wipe(field.second);
        auto grant = presence::signed_object(payload, signature);
        atomic_write(argv[4], grant);
        std::cout << "Service grant filename: " << hex(crypto::sha256(block ? grant : pub)) << ".grant\n";
        return 0;
    }
    if (command == "android-route" && argc == 8) {
        auto pass = cli::read_secret("Administrator passphrase: ");
        struct Clear { std::string& p; ~Clear(){ OPENSSL_cleanse(p.data(),p.size()); } } clear{pass};
        issue_android_route(vault_path,pass,argv[3],argv[4],argv[5],argv[6],argv[7]);
        return 0;
    }
    if (command == "presence-permit" && argc == 5) {
        auto certificate = deserialize_activation_certificate(
            unarmor("ACTIVATION CERTIFICATE", as_string(presence::read_small(argv[3]))));
        auto password = cli::read_secret("Administrator passphrase: ");
        auto records = Vault::open(vault_path, password);
        auto key = admin_key(records);
        auto permit = presence::make_permit(certificate, key);
        crypto::wipe(key.private_key);
        for (auto& field : records) crypto::wipe(field.second);
        atomic_write(argv[4], permit);
        return 0;
    }
    if(command=="issue-mail" && argc==5){
        auto pass=cli::read_secret("Administrator passphrase: ");
        struct Clear{std::string& p; ~Clear(){OPENSSL_cleanse(p.data(),p.size());}} clear{pass};
        enrollment::issue(vault_path,pass,read_text_file(argv[3]),argv[4]);return 0;
    }
    if (command == "issue" && argc == 5) {
        std::string password = cli::read_secret("Administrator passphrase: ");
        const auto records = Vault::open(vault_path, password);
        crypto::KeyPair key = admin_key(records);
        const auto request = deserialize_enrollment_request(
            unarmor("ENROLLMENT REQUEST", read_text_file(argv[3])));
        const auto certificate = issue_activation(request, key);
        atomic_write_text(argv[4], armor("ACTIVATION CERTIFICATE", serialize(certificate)));
        crypto::wipe(key.private_key);
        std::cout << "Activation issued\nAccount: " << certificate.account_id
                  << "\nDevice: " << certificate.device_id << '\n';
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

