#include "aegis/background.hpp"
#include "aegis/codec.hpp"
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/core_names.h>
#include <memory>

namespace aegis::background {
namespace {
void require(bool ok) { if (!ok) throw Error("invalid background management credential"); }
using Key = std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
Key public_key(const Bytes& der) {
    require(der.size() == 91);
    const auto* ptr = der.data();
    Key key(d2i_PUBKEY(nullptr,&ptr,static_cast<long>(der.size())),EVP_PKEY_free);
    char group[32]{};
    require(key && ptr == der.data()+der.size() && EVP_PKEY_is_a(key.get(),"EC") &&
        EVP_PKEY_get_utf8_string_param(key.get(),OSSL_PKEY_PARAM_GROUP_NAME,group,sizeof(group),nullptr) == 1 &&
        std::string_view(group) == "prime256v1");
    return key;
}
void verify(const Bytes& packet,const Bytes& pub) {
    Reader r(packet);
    auto body = r.bytes(4096);
    auto sig = r.bytes(72);
    r.finish();
    auto key = public_key(pub);
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    require(ctx && EVP_DigestVerifyInit(ctx.get(),nullptr,EVP_sha256(),nullptr,key.get()) == 1 &&
            EVP_DigestVerify(ctx.get(),sig.data(),sig.size(),body.data(),body.size()) == 1);
}
}
Bytes body_of(const Bytes& packet) {
    Reader r(packet);
    return r.bytes(4096);
}
Bytes certificate(const Bytes& device,const Bytes& secret,const Bytes& management,const Bytes& service) {
    (void)public_key(management);
    require(device.size() == 32 && service.size() == 32);
    Writer w;
    w.text("AEGIS-ANDROID-MANAGEMENT-1");
    w.fixed(device);
    w.fixed(service);
    w.bytes(management);
    return presence::signed_object(w.data(),crypto::ed25519_sign(secret,w.data()));
}
Authority inspect(const Bytes& cert) {
    auto body = body_of(cert);
    Reader r(body);
    require(r.text(64) == "AEGIS-ANDROID-MANAGEMENT-1");
    Authority a;
    a.device = r.fixed(32);
    a.service = r.fixed(32);
    a.management = r.bytes(91);
    r.finish();
    (void)public_key(a.management);
    require(presence::verified_body(cert,a.device) == body);
    return a;
}
Bytes delegation_challenge(const Bytes& cert) {
    Writer w;
    w.text("AEGIS-ANDROID-DELEGATION-1");
    w.fixed(crypto::sha256(cert));
    return w.take();
}
Bytes poll_body(const Bytes& q,const Bytes& cert,const Bytes& proof) {
    Writer w;
    w.text("AEGIS-ANDROID-POLL-1");
    w.bytes(q);
    w.bytes(cert);
    w.bytes(proof);
    return w.take();
}
presence::Receipt authenticate_poll(const Bytes& packet,const Bytes& q,const Bytes& root,const Bytes& service) {
    auto body = body_of(packet);
    Reader r(body);
    require(r.text(64) == "AEGIS-ANDROID-POLL-1" && r.bytes(128) == q);
    auto cert = r.bytes(512);
    auto proof = r.bytes(2048);
    r.finish();
    auto a = inspect(cert);
    require(a.service == service);
    verify(packet,a.management);
    auto row = presence::authenticate(proof,delegation_challenge(cert),root);
    require(a.device == row.device_key && row.linked_mirror.empty());
    return row;
}
Bytes applied_body(const Bytes& cert,const Bytes& command) {
    Writer w;
    w.text("AEGIS-ANDROID-APPLIED-1");
    w.bytes(cert);
    w.fixed(crypto::sha256(command));
    return w.take();
}
bool is_applied(const Bytes& ack) {
    auto body = body_of(ack);
    Reader r(body);
    return r.text(64) == "AEGIS-ANDROID-APPLIED-1";
}
Authority check_applied(const Bytes& ack,const Bytes& expected_hash) {
    auto body = body_of(ack);
    Reader r(body);
    require(r.text(64) == "AEGIS-ANDROID-APPLIED-1");
    auto a = inspect(r.bytes(512));
    auto hash = r.fixed(32);
    r.finish();
    if (!expected_hash.empty()) require(hash == expected_hash);
    verify(ack,a.management);
    return a;
}
}
