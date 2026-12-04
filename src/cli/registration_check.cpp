#include "aegis/activation.hpp"
#include "aegis/enrollment.hpp"
#include "aegis/codec.hpp"
#include "aegis/presence.hpp"
#include <iostream>
#include "aegis/delivery.hpp"
using namespace aegis;
int main(int argc, char** argv) {
    try {
        std::string input(8193,'\0');
        std::cin.read(input.data(),8193);
        if (!std::cin.eof() || std::cin.bad()) throw Error("size");
        input.resize(static_cast<size_t>(std::cin.gcount()));
        Bytes key;
        std::string device;
        if (argc==2 && std::string_view(argv[1])=="mail-request") {
            auto req=enrollment::verify_submission(input);
            key=req.device.signing_public; device=req.device.device_id;
        } else if (argc==2 && std::string_view(argv[1])=="request") {
            auto req=deserialize_enrollment_request(unarmor("ENROLLMENT REQUEST",input));
            key=req.signing_public; device=req.device_id;
        } else if(argc==3 && std::string_view(argv[1])=="envelope"){
            auto root=unarmor("ADMIN PUBLIC KEY",as_string(presence::read_small(argv[2])));
            auto [tag,id]=delivery::check_seal(input,root);
            std::cout << tag << ' ' << id << '\n';return 0;
        } else if (argc==3 && std::string_view(argv[1])=="certificate") {
            auto cert=deserialize_activation_certificate(unarmor("ACTIVATION CERTIFICATE",input));
            auto root=unarmor("ADMIN PUBLIC KEY",as_string(presence::read_small(argv[2])));
            if (root.size()!=32 || !verify_activation(cert,root)) throw Error("untrusted issuer");
            key=cert.signing_public; device=cert.device_id;
        } else return 2;
        std::cout << hex(crypto::sha256(key)).substr(0,40) << ' ' << device << '\n';
        return 0;
    } catch (const std::exception&) { return 1; }
}
