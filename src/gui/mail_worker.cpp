#include "mail_worker.hpp"
#include "aegis/network.hpp"
#include "aegis/delivery.hpp"
#include <chrono>
#include <thread>
#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#include "aegis/vault.hpp"
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif
namespace entry {
#ifdef _WIN32
int inbox_worker(const std::filesystem::path& vault,bool interactive){
    auto dir=std::filesystem::path(vault.wstring()+L".inbox");auto raw=dir.u8string();
    auto arg=aegis::Bytes(raw.begin(),raw.end());
    HWND owner=interactive?CreateWindowExW(0,L"STATIC",L"Aegis",0,0,0,0,0,HWND_MESSAGE,nullptr,GetModuleHandleW(nullptr),nullptr):nullptr;
    NOTIFYICONDATAW icon{sizeof(icon)};icon.hWnd=owner;icon.uID=43119;icon.uFlags=NIF_ICON|NIF_TIP;icon.hIcon=LoadIconW(nullptr,IDI_INFORMATION);lstrcpynW(icon.szTip,L"Aegis",128);
    bool tray=false,running=false;
    for(;;){
        try{
            auto eligible=std::filesystem::exists(vault)&&aegis::Vault::blocked_ack(vault).empty()&&std::filesystem::exists(dir/L"local");
            if(eligible&&!running){try{aegis::net::call("inbox-start",{arg});running=true;}catch(const std::exception&){/* The boot worker can already own this port. */}}
            if(!eligible&&running){aegis::net::call("inbox-stop");running=false;}
            if(!std::filesystem::exists(vault)&&std::filesystem::exists(dir))std::filesystem::remove_all(dir);
            if(eligible&&interactive)for(int i=0;i<32;i++){
                auto msg=aegis::net::call("inbox-alert",{arg});if(msg.empty())break;
                if(!tray){icon.uFlags=NIF_ICON|NIF_TIP;tray=Shell_NotifyIconW(NIM_ADD,&icon)!=FALSE;}
                int count=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,msg.data(),(int)msg.size(),nullptr,0);
                if(count<=0||count>=256)continue;
                icon.uFlags=NIF_INFO;icon.dwInfoFlags=NIIF_NONE;icon.szInfoTitle[0]=0;
                MultiByteToWideChar(CP_UTF8,0,msg.data(),(int)msg.size(),icon.szInfo,count);icon.szInfo[count]=0;
                if(!Shell_NotifyIconW(NIM_MODIFY,&icon)){tray=false;break;}aegis::net::call("inbox-notified");
            }
        }catch(const std::exception&){}
        MSG msg;while(PeekMessageW(&msg,nullptr,0,0,PM_REMOVE)){TranslateMessage(&msg);DispatchMessageW(&msg);}
        MsgWaitForMultipleObjects(0,nullptr,FALSE,2000,QS_ALLINPUT);
    }
}
#endif
bool mail_step(const std::filesystem::path& vault){
    auto plan=aegis::delivery::plan(vault);
    if(plan.empty())return false;
    auto cut=plan.find('\n');
    if(plan.starts_with("/pickup\n")){auto answer=post(plan.substr(0,cut),plan.substr(cut+1));aegis::delivery::receive(vault,plan,answer);}
    else aegis::net::git_step(vault);
    return true;
}
int mail_worker(const std::filesystem::path& vault){
    std::filesystem::create_directories(vault.parent_path());
    auto lockpath=vault;lockpath+=".worker";
#ifdef _WIN32
    auto lock=CreateFileW(lockpath.c_str(),GENERIC_WRITE,0,nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
    auto noticepath=vault;noticepath+=L".inbox-notifier";
    auto notifier=CreateFileW(noticepath.c_str(),GENERIC_WRITE,0,nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(lock==INVALID_HANDLE_VALUE){
        if(notifier==INVALID_HANDLE_VALUE)return 0;
        return inbox_worker(vault,true);
    }
    if(notifier!=INVALID_HANDLE_VALUE)std::thread(inbox_worker,vault,true).detach();
#else
    int fd=open(lockpath.c_str(),O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0 || flock(fd,LOCK_EX|LOCK_NB)!=0)return 0;
#endif
    start_registration_network();
    unsigned delay=30;
    for(;;){
        auto sleep=300u;
        try{
            auto before=aegis::delivery::status(vault);
            if(mail_step(vault)){
                auto after=aegis::delivery::status(vault);
                if(before!=after){delay=30;continue;}
                sleep=delay;delay=std::min(900u,delay*2);
            }else delay=30;
        }catch(const std::exception&){sleep=delay;delay=std::min(900u,delay*2);}
        std::this_thread::sleep_for(std::chrono::seconds(sleep));
    }
}
}
