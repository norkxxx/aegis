#include "aegis/delivery.hpp"
#include "aegis/codec.hpp"
#include "aegis/network.hpp"
#include "aegis/write_lock.hpp"
#include "aegis/vault.hpp"
namespace aegis::delivery {
namespace {
extern "C" int aegis_pgp(int,const unsigned char*,int,const unsigned char*,const unsigned char*,unsigned char*,int);
std::string pgp(int op,std::string_view text,const Bytes& pub={},const Bytes& secret={}) {
    if(text.empty() || text.size()>8192 || (op!=3 && pub.size()!=32) || (op==2 && secret.size()!=32)) throw Error("OpenPGP input");
    Bytes out(8192);
    int n=aegis_pgp(op,reinterpret_cast<const Byte*>(text.data()),static_cast<int>(text.size()),pub.data(),secret.data(),out.data(),8192);
    if(n<=0 || n>8192) throw Error("OpenPGP verification failed");
    out.resize(static_cast<size_t>(n)); auto result=as_string(out); crypto::wipe(out); return result;
}
constexpr std::string_view header="-----BEGIN PGP MESSAGE-----\n";
constexpr std::string_view comment="Comment: Aegis-V1 ";
std::string proof(std::string_view tag,std::string_view device,std::string_view ct) {
    return "AEGIS-MAIL-ENVELOPE-1\n"+std::string(tag)+"\n"+std::string(device)+"\n"+std::string(ct);
}
struct State {
    std::string phase, request, poll, root, envelope, ack, tag, id;
};
Path side(Path v){v+=".delivery";return v;}
State load(const Path& vault){
    auto path=side(vault);
    if(!std::filesystem::exists(path)) return {};
    if(std::filesystem::file_size(path)>32768) throw Error("invalid mail state");
    auto bytes=read_binary_file(path); Reader r(bytes);
    if(r.text(32)!="AEGIS-MAIL-STATE-1") throw Error("unknown mail state");
    State s{r.text(16),r.text(8192),r.text(64),r.text(8192),r.text(8192),r.text(64),r.text(40),r.text(12)};
    r.finish();return s;
}
void store(const Path& vault,const State& s){
    Writer w;w.text("AEGIS-MAIL-STATE-1");
    for(const auto* field:{&s.phase,&s.request,&s.poll,&s.root,&s.envelope,&s.ack,&s.tag,&s.id}) w.text(*field);
    atomic_write(side(vault),w.data());
}
std::string next(const State& s){
    if(s.phase=="submit") return "/register\n"+s.request;
    if(s.phase=="wait" && s.root.starts_with("GIT1 ")) return "/github\n"+s.id;
    if(s.phase=="wait") return "/pickup\n"+s.poll;
    if(s.phase=="ack") return "/received\n"+s.ack;
    return {};
}
Bytes trusted(std::string_view text){
    auto key=text.starts_with("GIT1 ") ? unbase64(text.substr(5)) : unarmor("ADMIN PUBLIC KEY",pgp(3,text));
    if(!allowed_admin_root(key)) throw Error("organization root mismatch");
    return key;
}
}
std::string seal(const ActivationCertificate& c,const crypto::KeyPair& admin){
    auto armored=pgp(1,armor("ACTIVATION CERTIFICATE",serialize(c)),c.exchange_public);
    if(!armored.starts_with(header)) throw Error("OpenPGP armor");
    auto tag=hex(crypto::sha256(c.signing_public)).substr(0,40);
    auto signature=crypto::ed25519_sign(admin.private_key,as_bytes(proof(tag,c.device_id,armored)));
    armored.insert(header.size(),std::string(comment)+tag+" "+c.device_id+" "+base64(signature)+"\n");
    return armored;
}
std::pair<std::string,std::string> check_seal(std::string_view text,const Bytes& root){
    if(text.size()>8192 || !text.starts_with(header)) throw Error("invalid message");
    auto line=text.substr(header.size()); if(!line.starts_with(comment)) throw Error("missing issuer proof");
    auto end=line.find('\n'); if(end==line.npos) throw Error("truncated proof");
    auto fields=line.substr(comment.size(),end-comment.size());
    if(fields.size()!=142 || fields[40]!=' ' || fields[53]!=' ') throw Error("invalid issuer proof");
    auto tag=std::string(fields.substr(0,40)), device=std::string(fields.substr(41,12));
    auto ct=std::string(header)+std::string(line.substr(end+1));
    if(!crypto::ed25519_verify(root,as_bytes(proof(tag,device,ct)),unbase64(fields.substr(54)))) throw Error("untrusted envelope");
    return {tag,device};
}
std::string decrypt_cert(std::string_view text,const DeviceIdentity& device){
    return pgp(2,text,device.exchange.public_key,device.exchange.private_key);
}
void begin(const Path& vault,std::string_view pin,const std::string& name){
    WriteLock lock(side(vault)); auto s=load(vault);
    if(!name.empty())(void)net::call("namekey",{as_bytes(name),as_bytes("registration")});
    if(s.phase=="rename"){
        if(name.empty())throw Error("choose a new username");
        auto records=Vault::open(vault,pin);
        try{
            if(as_string(records.at("status"))!="pending-activation")throw Error("profile already active");
            records["alias"]=as_bytes(name);
            auto device=deserialize_identity_secret(records.at("identity"));
            crypto::wipe(device.exchange.private_key);
            try{(void)make_enrollment_request(device,name);}catch(...){crypto::wipe(device.signing.private_key);throw;}
            crypto::wipe(device.signing.private_key);Vault::save(vault,pin,records);
        }catch(...){for(auto& it:records)crypto::wipe(it.second);throw;}
        for(auto& it:records){crypto::wipe(it.second);}
        s.phase="submit";
    }
    enrollment::request(vault,pin,name);
    if(!s.phase.empty() && s.phase!="active" && s.phase!="submit") return;
    s={}; s.request=enrollment::submission(vault,pin);
    auto req=enrollment::verify_submission(s.request);
    s.poll=enrollment::poll_token(enrollment::ticket(vault,pin));
    s.tag=hex(crypto::sha256(req.device.signing_public)).substr(0,40); s.id=req.device.device_id;
    s.phase="submit"; store(vault,s);
}
std::string plan(const Path& vault){return next(load(vault));}
bool name_conflict(const Path& vault){
    auto s=load(vault);if(s.phase!="wait"||!s.root.starts_with("GIT1 ")||s.poll.size()!=64)return false;
    return net::call("name-conflict",{as_bytes(s.poll),as_bytes(s.id),trusted(s.root)})=="taken";
}
std::string status(const Path& vault){return load(vault).phase;}
void receive(const Path& vault,std::string_view sent,std::string_view response){
    WriteLock lock(side(vault)); auto s=load(vault);
    if(sent.empty() || sent!=next(s)) return;
    if(s.phase=="submit"){
        (void)trusted(response);
        if(response.starts_with("GIT1 ")){
            auto fields=enrollment::verify_submission(s.request,false);
            s.poll=net::call("namekey",{as_bytes(fields.device.alias)});
        }
        s.root=response; s.request.clear(); s.phase="wait";
    }else if(s.phase=="wait"){
        if(response=="pending\n") return;
        if(response=="name-taken\n" && s.root.starts_with("GIT1 ")){s.phase="rename";store(vault,s);return;}
        auto [tag,id]=check_seal(response,trusted(s.root));
        if(tag!=s.tag || id!=s.id) throw Error("wrong envelope recipient");
        s.envelope=response; s.phase="ready"; s.poll.clear();
    }else if(s.phase=="ack"){
        if(response!="closed\n") throw Error("acknowledgment pending");
        s={};s.phase="active";
    }else return;
    store(vault,s);
}
void activate_if_ready(const Path& vault,std::string_view pin){
    WriteLock lock(side(vault)); auto s=load(vault);if(s.phase!="ready")return;
    const auto root=trusted(s.root);
    const auto token=enrollment::ticket(vault,pin);
    enrollment::import(vault,pin,s.envelope,root,s.root.starts_with("GIT1 "));
    s={};s.phase="ack";s.ack=token;store(vault,s);
    enrollment::finish_delivery(vault,pin);
}
void mark_active(const Path& vault){
    if(!delivery::status(vault).empty()) return;
    WriteLock lock(side(vault));if(!load(vault).phase.empty())return;
    State s;s.phase="active";store(vault,s);
}
}
