#include "aegis/delivery.hpp"
#include "aegis/network.hpp"
#include "aegis/vault.hpp"
#include <iostream>
using namespace aegis;
int main(int argc,char** argv){
    try{
        if(argc!=4)return 2;
        std::string mode(argv[1]);std::filesystem::path path(argv[2]);
        constexpr auto pin="4926";
        if(mode=="create"){
            std::string pub,priv;std::getline(std::cin,pub);std::getline(std::cin,priv);
            crypto::KeyPair root{unbase64(pub),unbase64(priv)};
            delivery::begin(path,pin,argv[3]);
            auto submit=delivery::plan(path);
            auto request=enrollment::verify_submission(submit.substr(submit.find('\n')+1));
            auto cert=issue_activation(request.device,root);
            auto envelope=delivery::seal(cert,root);crypto::wipe(root.private_key);
            delivery::receive(path,submit,"GIT1 "+pub);
            delivery::receive(path,delivery::plan(path),envelope);
            auto records=net::login(path,pin);
            enrollment::active(records);
            if(records.at("git_envelope_hash")!=crypto::sha256(as_bytes(envelope)))return 3;
            auto id=deserialize_identity_secret(records.at("identity"));
            std::cout<<id.device_id<<'\n'<<base64(id.signing.private_key)<<'\n'<<base64(records.at("activation"))<<'\n'<<base64(as_bytes(envelope))<<'\n';
        }else if(mode=="serve" || mode=="history"){
            auto st=net::login(path,pin);auto identity=deserialize_identity_secret(st.at("identity"));
            net::call("start-local",{identity.signing.private_key,st.at("activation"),st.at("admin_public"),as_bytes(path.string())});
            if(mode=="history"){
                for(auto line=net::call("timeline");!line.empty();line=net::call("timeline"))std::cout<<base64(as_bytes(line))<<'\n';
                net::call("stop");return 0;
            }
            std::cout<<"ready"<<std::endl;
            std::string address,id,text;std::getline(std::cin,address);std::getline(std::cin,id);std::getline(std::cin,text);
            auto incoming=net::call("timeline");
            net::call("send",{as_bytes(address),as_bytes(id),as_bytes(text)});
            std::cout<<base64(as_bytes(incoming))<<std::endl;net::call("stop");
        }else if(mode=="wrong"){
            try{net::login(path,"1111");return 4;}catch(const Error&){}
            std::cout<<(std::filesystem::exists(path)?"retained":"cleared");
        }else return 2;
        return 0;
    }catch(const std::exception& e){std::cerr<<e.what();return 1;}
}
