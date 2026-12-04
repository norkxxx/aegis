#pragma once
#include "aegis/mobile.hpp"
#include "aegis/vault.hpp"
#include "aegis/codec.hpp"

namespace aegis {
inline void issue_android_route(const std::filesystem::path& vault,std::string_view password,
                                const std::filesystem::path& activation,std::string_view host,
                                std::string_view port,const std::filesystem::path& pem,
                                const std::filesystem::path& output) {
    if (std::filesystem::exists(output)) throw Error("select a new route file");
    auto cert = deserialize_activation_certificate(unarmor("ACTIVATION CERTIFICATE",as_string(presence::read_small(activation))));
    auto fields = Vault::open(vault,password);
    struct Clear { RecordMap& fields; ~Clear(){ for (auto& f:fields) crypto::wipe(f.second); } } clear{fields};
    if (as_string(fields.at("role")) != "admin") throw Error("offline issuer required");
    crypto::KeyPair key{fields.at("admin_signing_public"),std::move(fields.at("admin_signing_private"))};
    struct Wipe { Bytes& data; ~Wipe(){crypto::wipe(data);} } wipe{key.private_key};
    atomic_write(output,mobile::make_route(cert,key,host,port,presence::read_small(pem)));
}
} // namespace aegis
