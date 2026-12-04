#include "tls.hpp"
#include "aegis/control.hpp"
#include "aegis/codec.hpp"
#include "aegis/vault.hpp"
#include "cli_support.hpp"

#include <chrono>
#include <thread>
#include <openssl/crypto.h>
#ifndef _WIN32
#include <csignal>
#endif

using namespace aegis;
using namespace aegis::presence;

namespace {
struct Profile {
    RecordMap records;
    DeviceIdentity device;
    Bytes activation, mirror, linked;
    ~Profile() {
        crypto::wipe(device.signing.private_key);
        crypto::wipe(device.exchange.private_key);
        for (auto& field : records) crypto::wipe(field.second);
    }
};

void confirm(const Bytes& ack, const char* host, const char* port, X509* pinned, const Bytes& root) {
    auto packet = control_exchange(host,port,pinned,"AEGIS-BLOCK-ACK-1",ack);
    auto j = control::verify_journal(packet,root,service_public(pinned));
    require(j.stage == control::Stage::applied && j.ack == ack,"missing application confirmation");
    std::cout << "installation blocked; application confirmed" << std::endl;
}

bool report(const Profile& profile, const char* host, const char* port, X509* pinned,
            const Bytes& root, const std::filesystem::path& path, const std::string& pin) {
    SSL* ssl{};
    Bytes question;
    auto connection = connect_service(host, port, pinned, ssl, question);
    auto key = service_public(pinned);
    send_frame(ssl, proof(question, profile.activation, profile.mirror, profile.linked,
                          profile.device.signing.private_key));
    const auto packet = recv_frame(ssl);
    const auto body = verified_body(packet,key);
    Reader message(body);
    if (message.text(64) == "AEGIS-BLOCK-OFFER-1") {
        require(message.bytes(128) == question,"stale block offer");
        auto command = message.bytes(1536);
        message.finish();
        auto target = check_permit(profile.activation,root);
        target.device = profile.device.device_id;
        target.device_key = profile.device.signing.public_key;
        target.mirror = !profile.mirror.empty();
        require(control::matches(control::check_command(command,root,key),target),"wrong block target");
        auto applied = control::ack_body(command,target.device_key);
        auto ack = signed_object(applied,crypto::ed25519_sign(profile.device.signing.private_key,applied));
        Vault::block(path,pin,target.device_key,ack);
        connection.reset();
        confirm(ack,host,port,pinned,root);
        return true;
    }
    const auto ack = read_receipt(packet, key);
    require(ack.device_key == profile.device.signing.public_key && ack.device == profile.device.device_id &&
            ack.mirror == !profile.mirror.empty(), "receipt mismatch");
    std::cout << ack.device << " " << (ack.mirror ? "mirror" : "primary") << " last_seen=" << ack.seen << std::endl;
    return false;
}

int run(int argc, char** argv) {
    if (argc != 8 || (std::string_view(argv[1]) != "once" && std::string_view(argv[1]) != "watch")) {
        std::cerr << "usage: aegis-presence-agent once|watch profile.aegis host port service.pem admin.pub presence.permit\n";
        return 2;
    }
    auto cert = load_certificate(argv[5]);
    auto root = unarmor("ADMIN PUBLIC KEY", as_string(read_small(argv[6])));
    require(root.size() == 32, "invalid root");
    auto pin = cli::read_secret("Profile PIN: ");
    struct Wipe { std::string& value; ~Wipe() { OPENSSL_cleanse(value.data(), value.size()); } } wipe{pin};
    require(Vault::valid_pin(pin), "invalid PIN format");
    const bool watch = std::string_view(argv[1]) == "watch";
    do {
        try {
            auto ack = Vault::blocked_ack(argv[2]);
            if (!ack.empty()) {
                confirm(ack,argv[3],argv[4],cert.get(),root);
                return 0;
            }
            Profile p;
            p.records = Vault::open(argv[2], pin);
            p.device = deserialize_identity_secret(cli::record(p.records, "identity"));
            const auto role = cli::record_text(p.records, "role");
            auto state = cli::record_text(p.records, "status");
            p.activation = read_small(argv[7]);
            auto permit = check_permit(p.activation, root);
            if (role == "primary" && state == "active") {
                require(cli::record(p.records, "admin_public") == root, "root mismatch");
                auto primary = deserialize_activation_certificate(cli::record(p.records, "activation"));
                require(verify_activation(primary, root) && activation_matches_identity(primary, p.device) &&
                        permit.primary_key == primary.signing_public && permit.device == primary.device_id, "primary mismatch");
                if (p.records.contains("mirror_certificate")) {
                    auto m = deserialize_mirror_certificate(cli::record(p.records, "mirror_certificate"));
                    require(verify_mirror_certificate(m, primary.signing_public) && m.primary_device_id == primary.device_id &&
                            m.account_id == primary.account_id, "invalid primary membership");
                    p.linked = member(m.mirror_id, m.mirror_signing_public);
                }
            } else if (role == "mirror" && state == "active-mirror") {
                auto m = deserialize_mirror_certificate(cli::record(p.records, "mirror_certificate"));
                require(verify_mirror_certificate(m, permit.primary_key) && m.mirror_signing_public == p.device.signing.public_key &&
                        m.primary_device_id == permit.device && m.account_id == permit.account &&
                        m.mirror_id == p.device.device_id, "mirror mismatch");
                p.mirror = member(m.mirror_id, m.mirror_signing_public);
            } else throw Error("expected an activated profile and matching role arguments");
            // Drop other vault contents before opening the network connection.
            for (auto& field : p.records) crypto::wipe(field.second);
            p.records.clear();
            crypto::wipe(p.device.exchange.private_key);
            if (report(p,argv[3],argv[4],cert.get(),root,argv[2],pin)) return 0;
        } catch (const Error& e) {
            if (!watch) throw;
            std::cerr << e.what() << " (next attempt in 20s)\n";
        }
        if (watch) std::this_thread::sleep_for(std::chrono::seconds(20));
    } while (watch);
    return 0;
}
}
int main(int argc, char** argv) {
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
#endif
    try { return run(argc, argv); }
    catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
