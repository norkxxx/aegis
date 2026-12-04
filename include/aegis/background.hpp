#pragma once
#include "aegis/presence.hpp"

namespace aegis::background {
struct Authority { Bytes device, management, service; };
// Installation signs a management-only certificate. Public management keys are DER SPKI P-256.
Bytes certificate(const Bytes& device, const Bytes& secret, const Bytes& management, const Bytes& service);
Authority inspect(const Bytes& certificate);
Bytes delegation_challenge(const Bytes& certificate);
Bytes poll_body(const Bytes& question, const Bytes& certificate, const Bytes& proof);
presence::Receipt authenticate_poll(const Bytes& request, const Bytes& question, const Bytes& root, const Bytes& service);
Bytes applied_body(const Bytes& certificate, const Bytes& command);
Authority check_applied(const Bytes& ack, const Bytes& command_hash);
bool is_applied(const Bytes& ack);
Bytes body_of(const Bytes& packet);
} // namespace aegis::background
