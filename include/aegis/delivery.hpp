#pragma once
#include "aegis/enrollment.hpp"
namespace aegis::delivery {
using Path = std::filesystem::path;
void begin(const Path& vault, std::string_view pin, const std::string& name);
std::string plan(const Path& vault);
void receive(const Path& vault, std::string_view sent, std::string_view response);
bool name_conflict(const Path& vault);
std::string status(const Path& vault);
void activate_if_ready(const Path& vault, std::string_view pin);
void mark_active(const Path& vault);
std::string seal(const ActivationCertificate&, const crypto::KeyPair&);
std::pair<std::string,std::string> check_seal(std::string_view, const Bytes& root);
std::string decrypt_cert(std::string_view, const DeviceIdentity&);
}
