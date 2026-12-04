#include "aegis/control.hpp"
#include "aegis/background.hpp"
#include "aegis/codec.hpp"
#include <limits>

namespace aegis::control {
namespace {
using presence::verified_body;
void check(bool valid) { if (!valid) throw Error("invalid installation control record"); }
void purpose(Reader& r, std::string_view tag) { check(r.text(64) == tag); }
Bytes signed_record(const Bytes& body, const Bytes& secret) {
    return presence::signed_object(body, crypto::ed25519_sign(secret, body));
}
Bytes event_body(const Journal& j, Stage stage, std::uint64_t time) {
    Writer w;
    w.text("AEGIS-BLOCK-EVENT-1");
    w.fixed(crypto::sha256(j.command));
    w.bytes(j.events.empty() ? Bytes{} : crypto::sha256(j.events.back()));
    w.u8(static_cast<Byte>(stage));
    w.u64(time);
    w.bytes(stage == Stage::applied ? crypto::sha256(j.ack) : Bytes{});
    return w.take();
}
bool transition(const Journal& j, Stage s) {
    if (j.events.empty()) return s == Stage::queued;
    if (j.stage == Stage::queued) return s == Stage::offered || s == Stage::cancelled;
    return j.stage == Stage::offered && s == Stage::applied;
}
}
Bytes grant_body(const Bytes& pub) {
    check(pub.size() == 32);
    Writer w;
    w.text("AEGIS-BLOCK-OPERATOR-1");
    w.fixed(pub);
    w.fixed(crypto::random(32)); // Reissuing authority never revalidates a retired grant.
    return w.take();
}
Bytes grant_key(const Bytes& grant, const Bytes& root) {
    check(allowed_admin_root(root));
    auto body = verified_body(grant,root);
    Reader r(body);
    purpose(r,"AEGIS-BLOCK-OPERATOR-1");
    auto key = r.fixed(32);
    (void)r.fixed(32);
    r.finish();
    return key;
}
Bytes make_command(const presence::Receipt& row, const Bytes& service, const Bytes& grant,
                   const Bytes& root, const RecordMap& credential) {
    auto pub = grant_key(grant,root);
    check(credential.at("public") == pub && as_string(credential.at("role")) == "block-operator");
    check(service.size() == 32 && row.primary_key.size() == 32 && row.device_key.size() == 32);
    Writer w;
    w.text("AEGIS-BLOCK-INSTALLATION-1");
    w.fixed(crypto::sha256(grant));
    w.fixed(service);
    w.fixed(row.primary_key);
    w.fixed(row.device_key);
    w.text(row.device);
    w.u8(row.mirror ? 1 : 0);
    w.fixed(crypto::random(32));
    Writer packet;
    packet.bytes(grant);
    packet.bytes(signed_record(w.data(),credential.at("secret")));
    auto bytes = packet.take();
    (void)check_command(bytes,root,service);
    return bytes;
}
Bytes attached_grant(const Bytes& packet) {
    Reader r(packet);
    return r.bytes(512);
}
Command check_command(const Bytes& packet, const Bytes& root, const Bytes& service) {
    Reader outer(packet);
    const auto grant = outer.bytes(512);
    auto op = grant_key(grant,root);
    auto body = verified_body(outer.bytes(512),op);
    outer.finish();
    Reader r(body);
    purpose(r,"AEGIS-BLOCK-INSTALLATION-1");
    check(r.fixed(32) == crypto::sha256(grant));
    Command c;
    c.service = r.fixed(32);
    c.primary = r.fixed(32);
    c.device_key = r.fixed(32);
    c.device = r.text(12);
    auto role = r.u8();
    (void)r.fixed(32);
    r.finish();
    check(c.service == service && role <= 1 && c.device.size() == 12 &&
          (role == 1 || c.primary == c.device_key));
    c.mirror = role == 1;
    c.operator_key = std::move(op);
    return c;
}
bool matches(const Command& c, const presence::Receipt& r) {
    return c.device == r.device && c.primary == r.primary_key && c.device_key == r.device_key && c.mirror == r.mirror;
}
Bytes ack_body(const Bytes& command, const Bytes& pub) {
    Writer w;
    w.text("AEGIS-BLOCK-APPLIED-1");
    w.fixed(pub);
    w.fixed(crypto::sha256(command));
    return w.take();
}
Bytes ack_key(const Bytes& ack) {
    if (background::is_applied(ack)) return background::check_applied(ack,{}).device;
    Reader outer(ack);
    auto body = outer.bytes(256);
    Reader r(body);
    purpose(r,"AEGIS-BLOCK-APPLIED-1");
    auto pub = r.fixed(32);
    (void)r.fixed(32);
    r.finish();
    (void)verified_body(ack,pub);
    return pub;
}
bool confirms(const Bytes& ack,const Bytes& command,const Command& c) {
    if (background::is_applied(ack)) {
        auto a = background::check_applied(ack,crypto::sha256(command));
        return a.device == c.device_key && a.service == c.service;
    }
    return verified_body(ack,c.device_key) == ack_body(command,c.device_key);
}
Bytes journal_event(const Journal& j, Stage s) {
    check(transition(j,s));
    return event_body(j,s,static_cast<std::uint64_t>(unix_time()));
}
Bytes encode(const Journal& j) {
    Writer w;
    w.text("AEGIS-BLOCK-JOURNAL-1");
    w.bytes(j.command);
    w.u8(static_cast<Byte>(j.events.size()));
    for (const auto& event : j.events) w.bytes(event);
    w.bytes(j.ack);
    return w.take();
}
Journal verify_journal(const Bytes& packet, const Bytes& root, const Bytes& service) {
    Reader r(packet);
    purpose(r,"AEGIS-BLOCK-JOURNAL-1");
    Journal j;
    j.command = r.bytes(1536);
    auto c = check_command(j.command,root,service);
    auto count = r.u8();
    check(count >= 1 && count <= 3);
    std::vector<Bytes> events;
    for (unsigned i=0; i<count; ++i) events.push_back(r.bytes(512));
    j.ack = r.bytes(512);
    r.finish();
    for (const auto& event : events) {
        auto body = verified_body(event,service);
        Reader e(body);
        purpose(e,"AEGIS-BLOCK-EVENT-1");
        (void)e.fixed(32);
        (void)e.bytes(32);
        auto s = static_cast<Stage>(e.u8());
        const auto when = e.u64();
        check(transition(j,s) && body == event_body(j,s,when));
        j.events.push_back(event);
        j.stage = s;
    }
    if (j.stage == Stage::applied)
        check(confirms(j.ack,j.command,c));
    else check(j.ack.empty());
    return j;
}
const char* label(Stage s) {
    switch (s) {
        case Stage::queued: return "queued";
        case Stage::offered: return "offered";
        case Stage::applied: return "applied";
        case Stage::cancelled: return "cancelled";
    }
    throw Error("unknown block event");
}
Bytes offer(const Bytes& question, const Bytes& command) {
    Writer w;
    w.text("AEGIS-BLOCK-OFFER-1");
    w.bytes(question);
    w.bytes(command);
    return w.take();
}
} // namespace aegis::control
