#pragma once
#include "aegis/background.hpp"
namespace aegis::mobile {
struct Route { std::string host, port; Bytes pem, service, permit; };
struct Config { Route route; Bytes root, cert, proof, blob; presence::Receipt target; };
Bytes make_route(const ActivationCertificate&,const crypto::KeyPair& root,std::string_view host,
                 std::string_view port,const Bytes& pem);
Config provision(const std::filesystem::path&,std::string_view pin,const Bytes& management,
                 const Bytes& route,const Bytes& trusted_root);
Config load(const std::filesystem::path&);
Bytes poll(const Config&,const Bytes& question);
Bytes reply_to_offer(const Config&,const Bytes& question,const Bytes& reply,Bytes& command);
Bytes apply(const std::filesystem::path&,const Config&,const Bytes& command,const Bytes& ack);
} // namespace aegis::mobile
