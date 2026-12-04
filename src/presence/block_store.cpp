#include "block_store.hpp"
#include "tls.hpp"
#include "aegis/codec.hpp"

namespace aegis::presence {
using control::Journal;
using control::Stage;
namespace fs = std::filesystem;

fs::path BlockStore::active(const Bytes& device) const {
    return directory / "blocks" / (hex(crypto::sha256(device)) + ".audit");
}
fs::path BlockStore::history(const Bytes& command) const {
    return directory / "blocks" / "cancelled" / (hex(crypto::sha256(command)) + ".audit");
}
Journal BlockStore::load(const fs::path& path, const Bytes& device) const {
    auto j = control::verify_journal(read_small(path),root,service);
    require(control::check_command(j.command,root,service).device_key == device,"wrong journal target");
    return j;
}
void BlockStore::append(const fs::path& path, Journal& j, Stage s) {
    auto event = sign(control::journal_event(j,s));
    j.events.push_back(std::move(event));
    j.stage = s;
    atomic_write(path,control::encode(j));
}
bool BlockStore::authorized(const Bytes& packet) const {
    auto grant = control::attached_grant(packet);
    auto path = directory / "operators" / (hex(crypto::sha256(grant)) + ".grant");
    const auto retired = directory / "retired" / path.filename();
    return !fs::exists(retired) && fs::exists(path) && read_small(path) == grant;
}
void BlockStore::cancel_revoked(const fs::path& path, Journal& j) {
    if (j.stage == Stage::queued && !authorized(j.command)) append(path,j,Stage::cancelled);
}
Bytes BlockStore::submit(const Bytes& command) {
    auto c = control::check_command(command,root,service);
    auto archive = history(command);
    if (fs::exists(archive)) {
        auto old = load(archive,c.device_key);
        require(old.stage == Stage::cancelled && old.command == command,"invalid archived command");
        return control::encode(old);
    }
    const auto path = active(c.device_key);
    if (fs::exists(path)) {
        auto j = load(path,c.device_key);
        cancel_revoked(path,j);
        if (j.command == command) return control::encode(j);
        require(j.stage == Stage::cancelled,"another block already exists for this installation");
        atomic_write(history(j.command),control::encode(j));
    }
    require(authorized(command),"block operator grant is inactive");
    auto prefix = directory / hex(crypto::sha256(c.primary));
    auto primary = read_receipt(read_small(prefix.string()+".primary.seen"),service);
    require(!primary.mirror && primary.primary_key == c.primary,"wrong primary");
    if (c.mirror) {
        require(primary.linked_mirror == member(c.device,c.device_key),"mirror is no longer linked");
        auto mirror = read_receipt(read_small(prefix.string()+".mirror.seen"),service);
        require(control::matches(c,mirror),"mirror installation changed");
    } else require(control::matches(c,primary),"primary installation changed");
    Journal j;
    j.command = command;
    append(path,j,Stage::queued);
    return control::encode(j);
}
Bytes BlockStore::pending(const Receipt& row, const Bytes& question) {
    auto path = active(row.device_key);
    if (!fs::exists(path)) return {};
    auto j = load(path,row.device_key);
    require(control::matches(control::check_command(j.command,root,service),row),"block target mismatch");
    cancel_revoked(path,j);
    if (j.stage == Stage::cancelled) return {};
    if (j.stage == Stage::queued) append(path,j,Stage::offered);
    return sign(control::offer(question,j.command));
}
Bytes BlockStore::accept_ack(const Bytes& ack) {
    auto pub = control::ack_key(ack);
    auto path = active(pub);
    auto j = load(path,pub);
    require(control::confirms(ack,j.command,control::check_command(j.command,root,service)),"wrong acknowledgement");
    if (j.stage == Stage::offered) {
        j.ack = ack;
        append(path,j,Stage::applied);
    }
    require(j.stage == Stage::applied,"unexpected acknowledgement");
    return control::encode(j);
}
}
