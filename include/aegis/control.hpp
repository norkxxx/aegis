#pragma once
#include "aegis/presence.hpp"

namespace aegis::control {
// The installation signing key is authoritative even when two devices share a display ID.
struct Command {
    Bytes service, primary, device_key, operator_key;
    std::string device;
    bool mirror{};
};
enum class Stage : Byte { queued = 1, offered, applied, cancelled };
struct Journal {
    Bytes command;
    std::vector<Bytes> events;
    Bytes ack;
    Stage stage{};
};

Bytes grant_body(const Bytes& pub);
Bytes grant_key(const Bytes& grant, const Bytes& root);
Bytes make_command(const presence::Receipt& target, const Bytes& service, const Bytes& grant,
                   const Bytes& root, const RecordMap& credential);
Command check_command(const Bytes& packet, const Bytes& root, const Bytes& service);
Bytes attached_grant(const Bytes& packet);
bool matches(const Command& command, const presence::Receipt& row);
Bytes ack_body(const Bytes& command, const Bytes& pub);
bool confirms(const Bytes& ack,const Bytes& command,const Command& target);
Bytes ack_key(const Bytes& ack);
Bytes journal_event(const Journal& journal, Stage stage);
Bytes encode(const Journal& journal);
Journal verify_journal(const Bytes& packet, const Bytes& root, const Bytes& service);
const char* label(Stage stage);
Bytes offer(const Bytes& question, const Bytes& command);
} // namespace aegis::control
