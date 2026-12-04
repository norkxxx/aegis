#include "aegis/network.hpp"
#include "aegis/delivery.hpp"
#include "aegis/vault.hpp"
#include "aegis/write_lock.hpp"
extern "C" int aegis_op(const unsigned char*,int,unsigned char*,int);
namespace aegis::net {
std::string call(std::string_view op, std::initializer_list<std::span<const Byte>> args){
    Writer w;w.text(op);for(auto a:args)w.bytes(a);
    auto in=w.take();Bytes out(op=="admin-index"?1048576:(op=="voice-pcm"?1024:65536));
    int n=aegis_op(in.data(),static_cast<int>(in.size()),out.data(),static_cast<int>(out.size()));
    crypto::wipe(in);
    if(n< -1)throw Error(std::string(out.begin(),out.begin()+(-n-2)));
    if(n<0)throw Error("operation failed");
    out.resize(static_cast<size_t>(n));return as_string(out);
}
void login_failure(const std::filesystem::path& path){
    if(!std::filesystem::exists(path))return;
    auto counter=path;counter+=".attempts";WriteLock lock(counter);
    unsigned count=0;if(std::filesystem::exists(counter)){auto b=read_binary_file(counter);if(b.size()!=1||b[0]>5)throw Error("invalid login counter");count=b[0];}
    count=std::min(5u,count+1u);atomic_write(counter,Bytes{static_cast<Byte>(count)});
    if(count==5){
        call("stop");
        auto side=path;side+=".delivery";WriteLock delivery_lock(side);WriteLock vault_lock(path);
        for(auto suffix:{"",".delivery",".access",".history.keys",".history"}){auto file=path;file+=suffix;std::filesystem::remove(file);}
        std::filesystem::remove(counter);
    }
}
void login_success(const std::filesystem::path& path){
    auto counter=path;counter+=".attempts";WriteLock lock(counter);std::filesystem::remove(counter);
}
RecordMap login(const std::filesystem::path& path,std::string_view pin){
    try{delivery::activate_if_ready(path,pin);return Vault::open(path,pin);}
    catch(const Error& e){if(Vault::valid_pin(pin)&&std::string_view(e.what())=="vault authentication failed")login_failure(path);throw;}
}
std::string start(const RecordMap& records,const std::filesystem::path& path,const std::filesystem::path& inbox){
    enrollment::active(records);
    if(as_string(records.at("role"))!="primary")throw Error("primary required");
    auto id=deserialize_identity_secret(records.at("identity"));
    try{std::string result;
        bool managed=records.contains("git_envelope_hash");
        auto packed=managed?records.at("git_envelope_hash"):Bytes{};auto file=path.u8string();packed.insert(packed.end(),file.begin(),file.end());
        auto op=managed?"start":"start-local";
        if(inbox.empty())result=call(op,{id.signing.private_key,records.at("activation"),records.at("admin_public"),packed});
        else{auto dir=inbox.u8string();result=call(op,{id.signing.private_key,records.at("activation"),records.at("admin_public"),packed,id.exchange.private_key,Bytes(dir.begin(),dir.end())});}
        crypto::wipe(id.exchange.private_key);
        login_success(path);crypto::wipe(id.signing.private_key);return result;}
    catch(const Error& e){crypto::wipe(id.exchange.private_key);crypto::wipe(id.signing.private_key);if(std::string_view(e.what())=="access revoked")login_failure(path);throw;}
}
void git_step(const std::filesystem::path& path){
    auto plan=delivery::plan(path);if(plan.empty())return;
    auto cut=plan.find('\n');if(cut==plan.npos)throw Error("invalid registration state");
    auto arg=as_bytes(plan.substr(cut+1));std::string response;
    if(plan.starts_with("/register\n"))response=call("submit",{arg});
    else if(plan.starts_with("/github\n")){
        response=call("pickup",{arg});if(response=="pending\n"&&delivery::name_conflict(path))response="name-taken\n";
    }
    else if(plan.starts_with("/received\n"))response="closed\n";
    else throw Error("legacy mail pending; original gateway required");
    delivery::receive(path,plan,response);
}
}
