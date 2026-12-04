#pragma once
#include "tls.hpp"
namespace aegis::presence {
std::vector<Receipt> roster(const std::filesystem::path& directory, const Bytes& service_key);
}
