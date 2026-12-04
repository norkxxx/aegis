#include "aegis/enrollment.hpp"
#include "aegis/codec.hpp"
#include "aegis/delivery.hpp"
#include "aegis/mirror.hpp"
#include "aegis/vault.hpp"
#include <algorithm>
namespace aegis::enrollment {
namespace {
struct PrivateRecords {
    RecordMap data;
    ~PrivateRecords() { for (auto& field : data) crypto::wipe(field.second); }
};
struct PrivateDevice {
    DeviceIdentity device;
    ~PrivateDevice() { crypto::wipe(device.signing.private_key); crypto::wipe(device.exchange.private_key); }
};
std::string field(const RecordMap& r, const char* key) { return as_string(r.at(key)); }
}
namespace {
Bytes claim_body(std::string_view poll,std::string_view hash,std::string_view req) {
    Writer w; w.text("AEGIS-REG-DELIVERY-2"); w.text(poll); w.text(hash); w.text(req); return w.take();
}
}
std::string ticket(const std::filesystem::path& vault, std::string_view pin) {
    PrivateRecords r{Vault::open(vault,pin)};
    if (field(r.data,"role")!="primary" || r.data.at("delivery_token").size()!=32) throw Error("no pending delivery");
    return hex(r.data.at("delivery_token"));
}
std::string poll_token(std::string_view raw) { return hex(crypto::sha256(as_bytes("AEGIS-PICKUP-2:"+std::string(raw)))); }
std::string submission(const std::filesystem::path& vault,std::string_view pin) {
    auto req = request(vault,pin,{});
    PrivateRecords r{Vault::open(vault,pin)};
    PrivateDevice d{deserialize_identity_secret(r.data.at("identity"))};
    if (!r.data.contains("delivery_token")) {
        r.data["delivery_token"]=crypto::random(32);
        Vault::save(vault,pin,r.data);
    }
    auto hash = hex(crypto::sha256(as_bytes(hex(r.data.at("delivery_token")))));
    auto poll = hex(crypto::sha256(as_bytes(poll_token(hex(r.data.at("delivery_token"))))));
    auto sig = crypto::ed25519_sign(d.device.signing.private_key,claim_body(poll,hash,req));
    return poll+"\n"+hash+"\n"+base64(sig)+"\n"+req;
}
MailRequest verify_submission(std::string_view text, bool require_recent) {
    if (text.size()>8192) throw Error("oversized request");
    auto line = [&] {
        auto e = text.find('\n');
        if (e==text.npos) throw Error("truncated request");
        auto v = std::string(text.substr(0,e)); text.remove_prefix(e+1); return v;
    };
    auto poll=line(), hash=line(), encoded=line();
    if (poll.size()!=64 || poll.find_first_not_of("0123456789abcdef")!=poll.npos || hash.size()!=64 || hash.find_first_not_of("0123456789abcdef")!=hash.npos)
        throw Error("invalid delivery metadata");
    auto req=deserialize_enrollment_request(unarmor("ENROLLMENT REQUEST",text));
    auto now=unix_time();
    if ((require_recent && req.created_at<now-7*86400) || req.created_at>now+90 || text!=armor("ENROLLMENT REQUEST",serialize(req)) ||
        !crypto::ed25519_verify(req.signing_public,claim_body(poll,hash,text),unbase64(encoded)))
        throw Error("invalid registration proof");
    return {poll,hash,std::string(text),req};
}
std::string request(const std::filesystem::path& vault, std::string_view pin, std::string alias) {
    if (!Vault::valid_pin(pin)) throw Error("PIN must contain 4 or 6 digits");
    if (std::filesystem::exists(vault)) {
        PrivateRecords r{Vault::open(vault, pin)};
        if (field(r.data,"role") != "primary") throw Error("primary required");
        if (field(r.data,"status") != "pending-activation") active(r.data);
        PrivateDevice d{deserialize_identity_secret(r.data.at("identity"))};
        auto req = make_enrollment_request(d.device, field(r.data,"alias"));
        return armor("ENROLLMENT REQUEST", serialize(req));
    }
    PrivateDevice d{DeviceIdentity::generate()};
    if (alias.empty()) alias = d.device.device_id;
    auto req = make_enrollment_request(d.device, alias);
    PrivateRecords r{{{"role",as_bytes("primary")},{"status",as_bytes("pending-activation")},
                      {"identity",serialize_identity_secret(d.device)},{"alias",as_bytes(alias)}}};
    Vault::create(vault, pin, r.data);
    return armor("ENROLLMENT REQUEST",serialize(req));
}
ActivationCertificate import(const std::filesystem::path& vault, std::string_view pin,
                             std::string_view text, std::span<const Byte> root, bool git_managed) {
    if (!Vault::valid_pin(pin) || text.size()>8192) throw Error("invalid activation input");
    
    PrivateRecords r{Vault::open(vault,pin)};
    if (field(r.data,"role") != "primary") throw Error("primary required");
    if (r.data.contains("admin_public")) {
        const auto& pinned = r.data.at("admin_public");
        if (!root.empty() && !crypto::constant_time_equal(pinned,root)) throw Error("root mismatch");
        root = pinned;
    }
    PrivateDevice d{deserialize_identity_secret(r.data.at("identity"))};
    if(git_managed)r.data["git_envelope_hash"]=crypto::sha256(as_bytes(text));
    std::string decrypted;
    if (text.starts_with("-----BEGIN PGP MESSAGE-----")) {
        auto [tag,id]=delivery::check_seal(text,Bytes(root.begin(),root.end()));
        if(tag!=hex(crypto::sha256(d.device.signing.public_key)).substr(0,40) || id!=d.device.device_id) throw Error("wrong target");
        decrypted=delivery::decrypt_cert(text,d.device); text=decrypted;
    }
    auto cert=deserialize_activation_certificate(unarmor("ACTIVATION CERTIFICATE",text));
    if (root.size()!=32 || !verify_activation(cert,root) || !activation_matches_identity(cert,d.device) ||
        cert.alias != field(r.data,"alias")) throw Error("certificate does not authorize this installation");
    if (field(r.data,"status") == "active") {
        if (r.data.at("activation") == serialize(cert)) return cert;
        auto prior=deserialize_activation_certificate(r.data.at("activation"));
        if (!r.data.contains("delivery_token") || cert.issued_at<prior.issued_at)
            throw Error("unexpected certificate replacement");
    }
    else if (field(r.data,"status") != "pending-activation") throw Error("registration is not pending");
    Bytes pin_copy(root.begin(),root.end());
    r.data["admin_public"] = std::move(pin_copy);
    r.data["activation"] = serialize(cert);
    r.data["account_id"] = as_bytes(cert.account_id);
    r.data["status"] = as_bytes("active");
    if (r.data.contains("delivery_token")) r.data["delivery_imported"]=as_bytes("yes");
    Vault::save(vault,pin,r.data);
    return cert;
}
void active(const RecordMap& r) {
    auto role = field(r,"role");
    PrivateDevice d{deserialize_identity_secret(r.at("identity"))};
    if (role == "primary" && field(r,"status") == "active") {
        auto c = deserialize_activation_certificate(r.at("activation"));
        if (r.at("admin_public").size()==32 && verify_activation(c,r.at("admin_public")) &&
            activation_matches_identity(c,d.device)) return;
    } else if (role == "mirror" && field(r,"status") == "active-mirror") {
        auto c = deserialize_mirror_certificate(r.at("mirror_certificate"));
        if (verify_mirror_certificate(c,r.at("primary_signing_public")) &&
            c.mirror_id == d.device.device_id && c.mirror_signing_public == d.device.signing.public_key &&
            c.mirror_exchange_public == d.device.exchange.public_key) return;
    }
    throw Error("activation required");
}
void pin_root(const std::filesystem::path& vault,std::string_view pin,const Bytes& key) {
    PrivateRecords r{Vault::open(vault,pin)};
    if (!allowed_admin_root(key) || field(r.data,"role")!="primary") throw Error("invalid trust anchor");
    if (r.data.contains("admin_public") && r.data.at("admin_public") != key) throw Error("anchor already pinned");
    r.data["admin_public"]=key;
    Vault::save(vault,pin,r.data);
}
void finish_delivery(const std::filesystem::path& vault,std::string_view pin) {
    PrivateRecords r{Vault::open(vault,pin)};
    active(r.data);
    r.data.erase("delivery_imported");
    if (r.data.erase("delivery_token")) Vault::save(vault,pin,r.data);
}
void issue(const std::filesystem::path& vault, std::string_view passphrase,
           std::string_view text, const std::filesystem::path& out) {
    if (text.size()>8192 || std::filesystem::exists(out)) throw Error("invalid input or output already exists");
    auto req = deserialize_enrollment_request(unarmor("ENROLLMENT REQUEST", text));
    PrivateRecords r{Vault::open(vault,passphrase)};
    if (field(r.data,"role")!="admin") throw Error("offline issuer required");
    crypto::KeyPair key{r.data.at("admin_signing_public"),std::move(r.data.at("admin_signing_private"))};
    try {
        auto c = issue_activation(req,key);
        auto encrypted=delivery::seal(c,key);
        crypto::wipe(key.private_key);
        atomic_write_text(out,encrypted);
    } catch (...) { crypto::wipe(key.private_key); throw; }
}
}
