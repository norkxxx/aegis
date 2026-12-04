#include "tls.hpp"
#include "aegis/control.hpp"
#include "aegis/codec.hpp"
#include "aegis/vault.hpp"
#include "aegis/write_lock.hpp"
#include <algorithm>
#include "cli_support.hpp"
#include <chrono>
#include <thread>
#include <openssl/crypto.h>
#ifndef _WIN32
#include <csignal>
#endif
using namespace aegis;
using namespace aegis::presence;
namespace fs = std::filesystem;
namespace {
Bytes root_key(const fs::path& file) { return unarmor("ADMIN PUBLIC KEY",as_string(read_small(file))); }
void submit(const fs::path& path, const char* host, const char* port, X509* cert, const Bytes& root) {
    auto packet = read_small(path);
    auto service = service_public(cert);
    (void)control::check_command(packet,root,service);
    auto data = control_exchange(host,port,cert,"AEGIS-BLOCK-SUBMIT-1",packet);
    auto j = control::verify_journal(data,root,service);
    require(j.command == packet,"journal command mismatch");
    auto destination = path;
    destination += ".audit";
    WriteLock lock(destination);
    if (fs::exists(destination)) {
        auto saved = control::verify_journal(read_small(destination),root,service);
        require(saved.command == packet && saved.events.size() <= j.events.size() &&
                std::equal(saved.events.begin(),saved.events.end(),j.events.begin()),"journal rollback");
        if (saved.events == j.events) { std::cout << control::label(j.stage) << '\n'; return; }
    }
    atomic_write(destination,data);
    std::cout << control::label(j.stage) << '\n';
}
int run(int argc,char** v) {
    std::string_view action = argc > 1 ? v[1] : "";
    if (action == "init" && argc == 4) {
        auto pass = cli::read_new_secret("Operator passphrase: ","Repeat: ");
        require(pass.size() >= 12 && !fs::exists(v[3]) &&
                fs::weakly_canonical(fs::absolute(v[2])) != fs::weakly_canonical(fs::absolute(v[3])),
                "two distinct new files and a long passphrase required");
        auto key = crypto::generate_ed25519();
        RecordMap fields{{"role",as_bytes("block-operator")},{"public",key.public_key},{"secret",std::move(key.private_key)}};
        Vault::create(v[2],pass,fields);
        crypto::wipe(fields.at("secret"));
        OPENSSL_cleanse(pass.data(),pass.size());
        atomic_write_text(v[3],armor("BLOCK OPERATOR PUBLIC KEY",key.public_key));
        return 0;
    }
    if (action == "sign" && argc == 8) {
        require(!fs::exists(v[7]),"command output already exists");
        auto service = service_public(load_certificate(v[4]).get());
        auto target = read_receipt(read_small(v[5]),service);
        auto pass = cli::read_secret("Operator passphrase: ");
        auto fields = Vault::open(v[2],pass);
        OPENSSL_cleanse(pass.data(),pass.size());
        auto packet = control::make_command(target,service,read_small(v[3]),root_key(v[6]),fields);
        crypto::wipe(fields.at("secret"));
        atomic_write(v[7],packet);
        return 0;
    }
    if (action == "audit" && argc == 5) {
        auto service = service_public(load_certificate(v[3]).get());
        auto root = root_key(v[4]);
        auto j = control::verify_journal(read_small(v[2]),root,service);
        auto c = control::check_command(j.command,root,service);
        std::cout << c.device << " " << (c.mirror ? "mirror" : "primary") << " "
                  << control::label(j.stage) << " events=" << j.events.size()
                  << " installation=" << hex(c.device_key) << " operator=" << hex(c.operator_key) << '\n';
        return 0;
    }
    if ((action == "submit" || action == "watch") && argc == 7) {
        auto cert = load_certificate(v[5]);
        auto root = root_key(v[6]);
        if (action == "submit") submit(v[2],v[3],v[4],cert.get(),root);
        else {
            fs::create_directories(v[2]);
            for (;;) {
                for (const auto& file : fs::directory_iterator(v[2])) {
                    if (file.path().extension() != ".command") continue;
                    try {
                        auto audit = file.path();
                        audit += ".audit";
                        if (fs::exists(audit)) {
                            auto j = control::verify_journal(read_small(audit),root,service_public(cert.get()));
                            if (j.command == read_small(file.path()) &&
                                (j.stage == control::Stage::applied || j.stage == control::Stage::cancelled)) continue;
                        }
                        submit(file.path(),v[3],v[4],cert.get(),root);
                    }
                    catch (const std::exception& e) { std::cerr << file.path().filename() << ": " << e.what() << '\n'; }
                }
                std::this_thread::sleep_for(std::chrono::seconds(5));
            }
        }
        return 0;
    }
    std::cerr << "aegis-operator init vault public\n"
              << "aegis-operator sign vault grant service.pem signed.seen admin.pub output.command\n"
              << "aegis-operator submit command host port service.pem admin.pub\n"
              << "aegis-operator watch cache/commands host port service.pem admin.pub\n"
              << "aegis-operator audit command.audit service.pem admin.pub\n";
    return 2;
}
}
int main(int argc,char** v) {
#ifndef _WIN32
    std::signal(SIGPIPE,SIG_IGN);
#endif
    try { return run(argc,v); }
    catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
