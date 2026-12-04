#include "tls.hpp"
#include "aegis/codec.hpp"
#include "aegis/vault.hpp"
#include "cli_support.hpp"
#include <thread>
#include <chrono>
#include <openssl/crypto.h>
#ifndef _WIN32
#include <csignal>
#endif
using namespace aegis;
using namespace aegis::presence;
int main(int argc,char** v) {
#ifndef _WIN32
    std::signal(SIGPIPE,SIG_IGN);
#endif
    try {
        if(argc==4 && std::string_view(v[1])=="init") {
            auto pass=cli::read_new_secret("Observer passphrase: ","Repeat: ");
            require(pass.size()>=12 && !std::filesystem::exists(v[3]),"new files and a long passphrase required");
            auto key=crypto::generate_ed25519();
            RecordMap fields{{"role",as_bytes("observer")},{"secret",std::move(key.private_key)},{"public",key.public_key}};
            Vault::create(v[2],pass,fields);
            crypto::wipe(fields["secret"]); OPENSSL_cleanse(pass.data(),pass.size());
            atomic_write_text(v[3],armor("OBSERVER PUBLIC KEY",key.public_key)); return 0;
        }
        if(argc!=7 || (std::string_view(v[1])!="once" && std::string_view(v[1])!="watch")) {
            std::cerr<<"aegis-observer init observer.vault observer.pub\n"
                     <<"aegis-observer once|watch observer.vault host port service.pem private-cache-dir\n"; return 2;
        }
        auto pass=cli::read_secret("Observer passphrase: ");
        auto fields=Vault::open(v[2],pass); OPENSSL_cleanse(pass.data(),pass.size());
        require(as_string(fields.at("role"))=="observer","wrong credential");
        auto cert=load_certificate(v[5]);
        const auto service=service_public(cert.get());
        std::filesystem::path cache(v[6]);
        require(std::filesystem::is_directory(cache),"create a private operator cache first");
        do {
            SSL* ssl{}; Bytes q;
            auto connection=connect_service(v[3],v[4],cert.get(),ssl,q);
            auto data=observer_request(q,fields.at("public"));
            send_frame(ssl,signed_object(data,crypto::ed25519_sign(fields.at("secret"),data)));
            auto head=recv_frame(ssl); Reader h(head);
            require(h.text(64)=="AEGIS-ROSTER-1","bad roster"); auto n=h.u32(); h.finish();
            require(n<=4096,"roster size");
            std::map<std::string,Bytes> incoming;
            for(uint32_t i=0;i<n;++i) {
                auto bytes=recv_frame(ssl); auto r=read_receipt(bytes,service);
                auto name=hex(crypto::sha256(r.primary_key))+(r.mirror?".mirror.seen":".primary.seen");
                require(incoming.emplace(name,std::move(bytes)).second,"duplicate row");
            }
            for(auto& [name,bytes]:incoming) atomic_write(cache/name,bytes);
            if(std::string_view(v[1])=="once") break;
            std::this_thread::sleep_for(std::chrono::seconds(5));
        } while(true);
        crypto::wipe(fields.at("secret")); return 0;
    } catch(const std::exception& e){ std::cerr<<e.what()<<'\n'; return 1; }
}
