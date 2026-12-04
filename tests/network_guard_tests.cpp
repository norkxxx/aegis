#include "network_guard.hpp"

#include <cerrno>
#include <iostream>
#include <sys/socket.h>
#include <unistd.h>
#include <future>

int main() {
    const int internet_before = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (internet_before < 0) {
        std::cerr << "cannot create AF_INET socket before guard\n";
        return 1;
    }
    ::close(internet_before);

    int pair_before[2]{};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair_before) != 0) {
        std::cerr << "cannot create AF_UNIX socket pair before guard\n";
        return 1;
    }
    ::close(pair_before[0]);
    ::close(pair_before[1]);

    std::promise<void> start;
    std::promise<void> ready;
    auto other = std::async(std::launch::async, [&] {
        ready.set_value();
        start.get_future().wait();
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return errno == EPERM;
        ::close(fd);
        return false;
    });
    ready.get_future().wait();
    const bool installed = aegis::gui::install_network_guard();
    start.set_value();
    if (!installed || !other.get()) {
        std::cerr << "cannot install seccomp network guard\n";
        return 1;
    }

    errno = 0;
    const int ipv4 = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (ipv4 >= 0 || errno != EPERM) {
        if (ipv4 >= 0) ::close(ipv4);
        std::cerr << "AF_INET was not denied with EPERM\n";
        return 1;
    }

    errno = 0;
    const int ipv6 = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (ipv6 >= 0 || errno != EPERM) {
        if (ipv6 >= 0) ::close(ipv6);
        std::cerr << "AF_INET6 was not denied with EPERM\n";
        return 1;
    }

    int pair_after[2]{};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair_after) != 0) {
        std::cerr << "AF_UNIX socket pair was denied by network guard\n";
        return 1;
    }
    ::close(pair_after[0]);
    ::close(pair_after[1]);
    std::cout << "Aegis UI network guard passed\n";
    return 0;
}
