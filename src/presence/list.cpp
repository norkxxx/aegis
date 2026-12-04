#include "roster.hpp"
#include <iostream>
int main(int argc, char** argv) {
    if (argc != 3) { std::cerr << "usage: aegis-roster service.pem registry\n"; return 2; }
    try {
        const auto key = aegis::presence::service_public(aegis::presence::load_certificate(argv[1]).get());
        for (const auto& row : aegis::presence::roster(argv[2], key)) {
            std::cout << row.account << ' ' << row.device << (row.mirror ? " mirror " : " primary ")
                      << row.seen << (aegis::presence::fresh(row, aegis::unix_time()) ? " online" : " stale") << '\n';
        }
        return 0;
    } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
