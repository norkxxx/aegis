// Linux fixture substitutes a disposable PEM signing key for Android Keystore.
#include "aegis/mobile.hpp"
#include "aegis/control.hpp"
#include "aegis/codec.hpp"
#include "aegis/vault.hpp"
#include "tls.hpp"
#include "cli_support.hpp"
#include <iostream>
using namespace aegis;
using namespace aegis::presence;
namespace {
Bytes signature(EVP_PKEY* key,const Bytes& body) {
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    size_t n{};
    require(ctx && EVP_DigestSignInit(ctx.get(),nullptr,EVP_sha256(),nullptr,key)==1 &&
            EVP_DigestSign(ctx.get(),nullptr,&n,body.data(),body.size())==1,"sign init");
    Bytes sig(n);
    require(EVP_DigestSign(ctx.get(),sig.data(),&n,body.data(),body.size())==1,"sign");
    sig.resize(n);
    return signed_object(body,sig);
}
int run(int argc,char** v) {
    if (argc<4) return 2;
    auto mode=std::string_view(v[1]);
    if (mode=="setup" && argc==6) {
        auto pin=cli::read_secret("PIN: ");
        mobile::provision(v[2],pin,read_small(v[3]),read_small(v[4]),unarmor("ADMIN PUBLIC KEY",as_string(read_small(v[5]))));
        return 0;
    }
    if (argc!=6) return 2;
    auto cfg=mobile::load(v[2]);
    std::unique_ptr<BIO,decltype(&BIO_free)> bio(BIO_new_file(v[3],"rb"),BIO_free);
    std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(bio ? PEM_read_bio_PrivateKey(bio.get(),nullptr,nullptr,nullptr):nullptr,EVP_PKEY_free);
    auto cert=load_certificate(v[4]);
    require(key && service_public(cert.get())==cfg.route.service,"service key mismatch");
    if (mode=="ack") {
        auto ack=Vault::blocked_ack(v[2]);
        auto j=control::verify_journal(control_exchange("127.0.0.1",v[5],cert.get(),"AEGIS-BLOCK-ACK-1",ack),cfg.root,cfg.route.service);
        require(j.stage==control::Stage::applied && control::confirms(ack,j.command,control::check_command(j.command,cfg.root,cfg.route.service)),"journal");
        return 0;
    }
    SSL* ssl{}; Bytes q;
    auto connection=connect_service("127.0.0.1",v[5],cert.get(),ssl,q);
    auto req=mobile::poll(cfg,q);
    if (mode=="stale") { auto other=q;other.back()^=1;req=mobile::poll(cfg,other); }
    send_frame(ssl,signature(key.get(),req));
    auto packet=recv_frame(ssl);
    Bytes cmd;
    auto applied=mobile::reply_to_offer(cfg,q,packet,cmd);
    if (mode=="expect-allow") require(applied.empty(),"unexpected block");
    else if (mode=="expect-block") {
        require(!applied.empty(),"missing block");
        auto different=q; different.back()^=1;
        bool rejected=false;
        try { Bytes dummy; (void)mobile::reply_to_offer(cfg,different,packet,dummy); }
        catch (const Error&) {rejected=true;}
        require(rejected,"offer replay accepted");
        auto ack=signature(key.get(),applied);
        mobile::apply(v[2],cfg,cmd,ack);
    }
    return 0;
}
}
int main(int argc,char** v) {
    try{return run(argc,v);}
    catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
