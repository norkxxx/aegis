#include "tls.hpp"
#include "block_store.hpp"
#include "aegis/background.hpp"
#include "aegis/codec.hpp"
#include <sys/file.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <csignal>
#include <iostream>

using namespace aegis;
using namespace aegis::presence;

namespace {
Bytes sign(EVP_PKEY* key, const Bytes& body) {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    Bytes signature(64);
    size_t n = signature.size();
    require(ctx && EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key) == 1 &&
            EVP_DigestSign(ctx.get(), signature.data(), &n, body.data(), body.size()) == 1 &&
            n == signature.size(), "service signature failed");
    return signed_object(body, signature);
}

int lock_directory(const std::filesystem::path& directory) {
    // The operator owns this directory. Serialize slot check and replacement across workers.
    struct stat status{};
    const int fd = open(directory.c_str(), O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_RDONLY);
    require(fd >= 0 && fstat(fd, &status) == 0 && (status.st_mode & 0077) == 0 &&
            status.st_uid == geteuid(), "registry must be private and owned by the service user");
    return fd;
}

void retire(char** argv) {
    auto root = unarmor("ADMIN PUBLIC KEY",as_string(read_small(argv[2])));
    auto grant = read_small(argv[4]);
    (void)control::grant_key(grant,root);
    const std::filesystem::path directory(argv[3]);
    const int fd = lock_directory(directory);
    require(flock(fd,LOCK_EX) == 0,"registry lock");
    atomic_write(directory / "retired" / (hex(crypto::sha256(grant)) + ".grant"),grant);
    close(fd);
}

void handle(char** argv) {
    const auto root = unarmor("ADMIN PUBLIC KEY", as_string(read_small(argv[3])));
    require(allowed_admin_root(root), "invalid root");
    const std::filesystem::path directory(argv[4]);
    const int fd = lock_directory(directory);
    Context ctx(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
    require(ctx && SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION) == 1 &&
            SSL_CTX_use_certificate_file(ctx.get(), argv[1], SSL_FILETYPE_PEM) == 1 &&
            SSL_CTX_use_PrivateKey_file(ctx.get(), argv[2], SSL_FILETYPE_PEM) == 1 &&
            SSL_CTX_check_private_key(ctx.get()) == 1, "invalid TLS configuration");
    auto service = service_public(SSL_CTX_get0_certificate(ctx.get()));
    SSL_CTX_set_num_tickets(ctx.get(), 0);
    Session ssl(SSL_new(ctx.get()), SSL_free);
    require(ssl && SSL_set_fd(ssl.get(), STDIN_FILENO) == 1 && SSL_accept(ssl.get()) == 1, "TLS handshake failed");
    auto question = challenge(binding(ssl.get()), crypto::random(32));
    auto* key = SSL_CTX_get0_privatekey(ctx.get());
    send_frame(ssl.get(), sign(key, question));
    auto packet=recv_frame(ssl.get());
    Reader outer(packet);
    auto body=outer.bytes(frame_limit);
    Reader probe(body);
    const auto tag = probe.text(64);
    BlockStore blocks{directory,root,service,[&](const Bytes& data) { return sign(key,data); }};
    if (tag == "AEGIS-BLOCK-SUBMIT-1" || tag == "AEGIS-BLOCK-ACK-1") {
        require(probe.bytes(128) == question,"control challenge mismatch");
        auto object = probe.bytes(1536);
        probe.finish();
        require(outer.bytes(0).empty(),"unexpected wrapper");
        outer.finish();
        require(flock(fd,LOCK_EX) == 0,"registry lock");
        auto reply = tag == "AEGIS-BLOCK-SUBMIT-1" ? blocks.submit(object) : blocks.accept_ack(object);
        require(flock(fd,LOCK_UN) == 0,"registry unlock");
        close(fd);
        send_frame(ssl.get(),reply);
        SSL_shutdown(ssl.get());
        return;
    }
    if(tag=="AEGIS-ROSTER-READ-1") {
        require(probe.bytes(128)==question,"observer challenge");
        auto pub=probe.bytes(32); probe.finish();
        require(pub.size()==32 && verified_body(packet,pub)==observer_request(question,pub),"invalid observer");
        auto grant=read_small(directory/"observers"/(hex(crypto::sha256(pub))+".grant"));
        require(verified_body(grant,root)==observer_permit(pub),"observer grant rejected");
        std::vector<Bytes> rows;
        require(flock(fd,LOCK_SH)==0,"registry lock");
        for(const auto& item : std::filesystem::directory_iterator(directory)) {
            if(item.path().extension()!=".seen") continue;
            require(rows.size()<4096,"registry limit");
            auto bytes=read_small(item.path());
            (void)read_receipt(bytes,service);
            rows.push_back(std::move(bytes));
        }
        require(flock(fd,LOCK_UN)==0,"registry unlock"); close(fd);
        Writer header; header.text("AEGIS-ROSTER-1"); header.u32(static_cast<uint32_t>(rows.size()));
        send_frame(ssl.get(),header.data());
        for(const auto& r:rows) send_frame(ssl.get(),r);
        SSL_shutdown(ssl.get()); return;
    }
    const bool mobile = tag == "AEGIS-ANDROID-POLL-1";
    auto row = mobile ? background::authenticate_poll(packet,question,root,service) : authenticate(packet,question,root);
    auto prefix = directory / hex(crypto::sha256(row.primary_key));
    auto primary_path = prefix.string() + ".primary.seen";
    require(flock(fd, LOCK_EX) == 0, "cannot lock registry");
    // A background key cannot authorize replacement or removal of another device.
    if (mobile && !row.mirror && std::filesystem::exists(primary_path)) {
        auto previous = read_receipt(read_small(primary_path),service);
        require(previous.primary_key == row.primary_key && previous.device_key == row.device_key &&
                previous.device == row.device && !previous.mirror,"primary binding changed");
        row.linked_mirror = previous.linked_mirror;
    }
    if (row.mirror) {
        auto primary = read_receipt(read_small(primary_path), service);
        require(!primary.mirror && primary.primary_key == row.primary_key &&
                primary.linked_mirror == member(row.device, row.device_key), "mirror is outside last confirmed primary membership");
    }
    auto receipt = blocks.pending(row,question);
    if (receipt.empty()) {
        receipt = sign(key, receipt_body(row));
        atomic_write(row.mirror ? prefix.string() + ".mirror.seen" : primary_path, receipt);
    }
    require(flock(fd, LOCK_UN) == 0, "cannot release registry");
    close(fd);
    send_frame(ssl.get(), receipt);
    SSL_shutdown(ssl.get());
}
}

int main(int argc, char** argv) {
    if (argc != 5) {
        std::cerr << "socket-activated usage: aegis-presenced service.pem service.key admin.pub private-registry\n";
        return 2;
    }
    std::signal(SIGPIPE, SIG_IGN);
    alarm(12); // One process, one connection, absolute limit even on partial TLS records.
    try { if (std::string_view(argv[1]) == "retire") retire(argv); else handle(argv); return 0; }
    catch (const std::exception& e) { std::cerr << "presence rejected: " << e.what() << '\n'; return 1; }
}
