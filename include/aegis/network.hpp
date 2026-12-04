#pragma once
#include "aegis/codec.hpp"
namespace aegis::net {
std::string call(std::string_view op, std::initializer_list<std::span<const Byte>> args = {});
std::string start(const RecordMap&,const std::filesystem::path&,const std::filesystem::path& inbox={});
RecordMap login(const std::filesystem::path&,std::string_view pin);
void login_failure(const std::filesystem::path&);
void login_success(const std::filesystem::path&);
void git_step(const std::filesystem::path&);
}
