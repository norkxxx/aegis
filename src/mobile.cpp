#include "aegis/mobile.hpp"
#include "aegis/control.hpp"
#include "aegis/codec.hpp"
#include "aegis/vault.hpp"
#include <openssl/pem.h>
#include <charconv>
#include <memory>

namespace aegis::mobile {
namespace {
using namespace presence;
void check(bool ok) { if (!ok) throw Error("invalid mobile management configuration"); }
Bytes service_key(const Bytes& pem) {
    check(!pem.empty() && pem.size() <= 2048);
    std::unique_ptr<BIO,decltype(&BIO_free)> bio(BIO_new_mem_buf(pem.data(),static_cast<int>(pem.size())),BIO_free);
    std::unique_ptr<X509,decltype(&X509_free)> cert(bio ? PEM_read_bio_X509(bio.get(),nullptr,nullptr,nullptr) : nullptr,X509_free);
    auto* key = cert ? X509_get0_pubkey(cert.get()) : nullptr;
    Bytes raw(32);
    size_t n = raw.size();
    check(key && EVP_PKEY_is_a(key,"ED25519") && EVP_PKEY_get_raw_public_key(key,raw.data(),&n) == 1 && n == 32);
    return raw;
}
Route read_route(const Bytes& packet,const Bytes& root) {
    check(allowed_admin_root(root));
    auto body = verified_body(packet,root);
    Reader r(body);
    check(r.text(64) == "AEGIS-ANDROID-ROUTE-1");
    Route out;
    out.host = r.text(253);
    out.port = r.text(5);
    out.pem = r.bytes(2048);
    out.permit = r.bytes(512);
    r.finish();
    check(!out.host.empty() && out.host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") == out.host.npos);
    unsigned port{};
    auto [end,ec] = std::from_chars(out.port.data(),out.port.data()+out.port.size(),port);
    check(ec == std::errc{} && end == out.port.data()+out.port.size() && port > 0 && port <= 65535);
    out.service = service_key(out.pem);
    (void)check_permit(out.permit,root);
    return out;
}
Config parse(const Bytes& data) {
    Reader r(data);
    Config c;
    c.root = r.fixed(32);
    c.route = read_route(r.bytes(3200),c.root);
    c.cert = r.bytes(512);
    c.proof = r.bytes(1536);
    r.finish();
    auto a = background::inspect(c.cert);
    c.target = authenticate(c.proof,background::delegation_challenge(c.cert),c.root);
    check(c.target.device_key == a.device && c.route.service == a.service &&
          check_permit(c.route.permit,c.root).primary_key == c.target.primary_key);
    c.blob = data;
    return c;
}
std::filesystem::path config_file(const std::filesystem::path& vault,const Bytes& hash) {
    check(hash.size() == 32);
    return vault.parent_path() / "management" / (hex(hash)+".config");
}
}
Bytes make_route(const ActivationCertificate& activation,const crypto::KeyPair& root,std::string_view host,
                 std::string_view port,const Bytes& pem) {
    Writer w;
    w.text("AEGIS-ANDROID-ROUTE-1");
    w.text(host);
    w.text(port);
    w.bytes(pem);
    w.bytes(presence::make_permit(activation,root));
    auto packet = presence::signed_object(w.data(),crypto::ed25519_sign(root.private_key,w.data()));
    (void)read_route(packet,root.public_key);
    return packet;
}
Config provision(const std::filesystem::path& vault,std::string_view pin,const Bytes& mgmt,
                 const Bytes& signed_route,const Bytes& root) {
    auto route = read_route(signed_route,root);
    auto permit = presence::check_permit(route.permit,root);
    auto fields = Vault::open(vault,pin);
    struct Clear { RecordMap& f; ~Clear(){ for (auto& i:f) crypto::wipe(i.second); } } clear{fields};
    auto id = deserialize_identity_secret(fields.at("identity"));
    struct Wipe { DeviceIdentity& id; ~Wipe(){ crypto::wipe(id.signing.private_key); crypto::wipe(id.exchange.private_key); } } wipe{id};
    Bytes member;
    if (as_string(fields.at("role")) == "primary") {
        auto activation = deserialize_activation_certificate(fields.at("activation"));
        check(as_string(fields.at("status")) == "active" && fields.at("admin_public") == root &&
              verify_activation(activation,root) && activation_matches_identity(activation,id) &&
              permit.device == id.device_id && permit.primary_key == id.signing.public_key);
    } else {
        check(as_string(fields.at("role")) == "mirror" && as_string(fields.at("status")) == "active-mirror");
        auto m = deserialize_mirror_certificate(fields.at("mirror_certificate"));
        check(fields.at("primary_signing_public") == permit.primary_key && verify_mirror_certificate(m,permit.primary_key) &&
              m.mirror_id == id.device_id && m.mirror_signing_public == id.signing.public_key &&
              m.primary_device_id == permit.device && m.account_id == permit.account);
        member = presence::member(id.device_id,id.signing.public_key);
    }
    auto cert = background::certificate(id.signing.public_key,id.signing.private_key,mgmt,route.service);
    auto proof = presence::proof(background::delegation_challenge(cert),route.permit,member,{},id.signing.private_key);
    Writer w;
    w.fixed(root);
    w.bytes(signed_route);
    w.bytes(cert);
    w.bytes(proof);
    auto config = parse(w.data());
    auto hash = crypto::sha256(config.blob);
    atomic_write(config_file(vault,hash),config.blob);
    Vault::enable_management(vault,pin,id.signing.public_key,hash);
    return config;
}
Config load(const std::filesystem::path& vault) {
    auto hash = Vault::management_id(vault);
    auto data = presence::read_small(config_file(vault,hash));
    check(crypto::sha256(data) == hash);
    return parse(data);
}
Bytes poll(const Config& cfg,const Bytes& q) {
    Reader r(q);
    check(r.text(64) == "AEGIS-PRESENCE-CHALLENGE-1");
    (void)r.fixed(32); (void)r.fixed(32); r.finish();
    return background::poll_body(q,cfg.cert,cfg.proof);
}
Bytes reply_to_offer(const Config& cfg,const Bytes& q,const Bytes& packet,Bytes& command) {
    auto body = presence::verified_body(packet,cfg.route.service);
    Reader r(body);
    if (r.text(64) == "AEGIS-PRESENCE-RECEIPT-1") {
        auto seen = presence::read_receipt(packet,cfg.route.service);
        check(seen.device_key == cfg.target.device_key && seen.primary_key == cfg.target.primary_key &&
              seen.device == cfg.target.device && seen.mirror == cfg.target.mirror);
        command.clear();
        return {};
    }
    check(r.bytes(128) == q);
    command = r.bytes(1536);
    r.finish();
    check(body == control::offer(q,command) && control::matches(control::check_command(command,cfg.root,cfg.route.service),cfg.target));
    return background::applied_body(cfg.cert,command);
}
Bytes apply(const std::filesystem::path& vault,const Config& cfg,const Bytes& command,const Bytes& ack) {
    auto c = control::check_command(command,cfg.root,cfg.route.service);
    check(control::matches(c,cfg.target) && control::confirms(ack,command,c));
    return Vault::block_managed(vault,crypto::sha256(cfg.blob),ack);
}
} // namespace aegis::mobile
