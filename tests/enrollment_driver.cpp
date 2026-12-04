#include "aegis/delivery.hpp"
#include "aegis/codec.hpp"
#include "aegis/presence.hpp"
#include "aegis/vault.hpp"
#include <iostream>
using namespace aegis;
int main(int argc,char** v){
    try{
        if(argc!=4)return 2;
        std::string pin;std::getline(std::cin,pin);
        std::string op=v[1]; std::filesystem::path vault=v[2];
        auto read=[](const char* p){return as_string(presence::read_small(p));};
        if(op=="prepare"){delivery::begin(vault,pin,v[3]);std::cout<<delivery::plan(vault);}
        else if(op=="plan")std::cout<<delivery::plan(vault);
        else if(op=="accept")delivery::receive(vault,delivery::plan(vault),read(v[3]));
        else if(op=="activate"){delivery::activate_if_ready(vault,pin);enrollment::active(Vault::open(vault,pin));}
        else if(op=="import")enrollment::import(vault,pin,read(v[3]),{});
        else if(op=="pin")enrollment::pin_root(vault,pin,unarmor("ADMIN PUBLIC KEY",read(v[3])));
        else if(op=="ticket")std::cout<<enrollment::ticket(vault,pin);
        else if(op=="state")std::cout<<delivery::status(vault);
        else return 2;
        return 0;
    }catch(const std::exception& e){std::cerr<<e.what();return 1;}
}
