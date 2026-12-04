#include "../src/presence/admin_table.hpp"
#include <iostream>
#include <stdexcept>
using namespace admin_table;
void require(bool ok,const char* why){if(!ok)throw std::runtime_error(why);}
int main(){
    std::map<std::string,Record> data;
    auto& a=data["a"];a.key="a";a.device="A";a.name="Алиса";a.nameHash="hash";a.signer="sig";a.created=10;a.valid=true;
    auto& b=data["b"];b=a;b.key="b";b.device="B";b.name="Борис";b.created=20;
    auto t=project(data);
    require(t.requests.size()==2&&t.requests[0].record.name=="Борис"&&t.devices.empty(),"pending order");
    auto& issued=data["device/A"];issued.device="A";issued.key="device/A";issued.issued=issued.valid=true;issued.signer=a.signer;issued.nameHash=a.nameHash;
    t=project(data);
    require(t.requests.size()==1&&t.devices.size()==1&&t.devices[0].record.name==a.name&&t.devices[0].record.created==10,"approve moves the request");
    issued.nameHash.clear();
    t=project(data);require(t.requests.size()==2&&t.requests[1].actionable&&t.requests[1].status==L"Закрепить имя","legacy repair");
    issued.nameHash="different";
    t=project(data);require(!t.requests[1].actionable&&t.devices[0].record.name.empty(),"conflicting request");
    issued.nameHash=a.nameHash;issued.revoked=true;
    t=project(data);require(t.requests.size()==1&&!t.devices[0].actionable&&t.devices[0].status==L"Отозван","revoked device");
    data.erase("a");issued.archived=true;issued.name="Алиса";issued.created=10;
    t=project(data);require(t.devices[0].record.name=="Алиса"&&t.devices[0].record.created==10,"archived metadata");
    b.valid=false;t=project(data);require(!t.requests[0].actionable&&t.requests[0].status==L"Ошибка проверки","invalid request");
    std::cout<<"Admin tables passed\n";
}
