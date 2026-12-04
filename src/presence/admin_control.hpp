#pragma once
#include "aegis/presence.hpp"

namespace admin_control {
void request(const aegis::presence::Receipt& target, const aegis::Bytes& service,
             const std::filesystem::path& cache);
void audit(const aegis::Bytes& service);
}
