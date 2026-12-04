#include "git_admin_win.hpp"
#include "admin_table.hpp"
#include "entry.hpp"
#include "aegis/network.hpp"
#include "aegis/delivery.hpp"
#include "aegis/vault.hpp"
#include "../../platform/windows/surface.hpp"
#include <shlobj.h>
#include <commctrl.h>
#include <atomic>
#include <ctime>
#include <future>
#include <sstream>

using namespace aegis;
using namespace admin_table;
namespace {
enum Controls { Title=1,Tabs,Grid,Approve,Setup,Refresh,Tools,Notice,Revoke,Unlock };
HWND window,tabs,grid,notice;
HFONT normal,bold;
std::atomic_bool closing{};
bool modal=false, switching=false;
Tables tables;
std::string selected[2];
int tab=0;
struct View {
    Bytes reader,root;
    ~View(){crypto::wipe(reader);}
};
using Cache=std::map<std::string,Record>;
struct Result {
    std::wstring message;
    std::shared_ptr<View> opened{};
    std::optional<Cache> records{};
    bool reload=false;
};
std::shared_ptr<View> session;
Cache cache;
std::future<Result> job;

std::filesystem::path adminPath(){
    PWSTR dir{};if(FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData,0,nullptr,&dir)))throw Error("profile directory");
    auto p=std::filesystem::path(dir)/L"AegisAdmin"/L"admin.aegis";CoTaskMemFree(dir);return p;
}
struct Key{Bytes seed,pub;~Key(){crypto::wipe(seed);}};
Key openRoot(const std::string& pass,bool createNew){
    auto p=adminPath();
    if(!std::filesystem::exists(p)&&createNew){
        if(pass.size()<12)throw Error("Минимальная длина пароля — 12 символов");
        auto key=crypto::generate_ed25519();
        RecordMap r{{"role",as_bytes("admin")},{"admin_signing_public",key.public_key},{"admin_signing_private",std::move(key.private_key)}};
        Vault::create(p,pass,r);crypto::wipe(r.at("admin_signing_private"));
    }
    auto r=Vault::open(p,pass);if(as_string(r.at("role"))!="admin")throw Error("admin profile required");
    return {std::move(r.at("admin_signing_private")),std::move(r.at("admin_signing_public"))};
}
std::wstring wide(std::string_view s){
    if(s.empty())return {};
    int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),int(s.size()),nullptr,0);
    std::wstring w(n,0);MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),int(s.size()),w.data(),n);
    return w;
}
std::wstring date(std::int64_t seconds){
    if(seconds<=0)return L"—";
    std::time_t t=seconds;std::tm local{};wchar_t out[32]{};
    if(localtime_s(&local,&t)!=0 || !wcsftime(out,32,L"%d.%m.%Y %H:%M",&local))return L"—";
    return out;
}
std::shared_ptr<View> openView(const Key& key){
    auto v=std::make_shared<View>();
    auto raw=net::call("view-key",{key.seed});
    v->reader=as_bytes(raw);SecureZeroMemory(raw.data(),raw.size());
    v->root=key.pub;
    return v;
}

Cache loadRows(const View& view,const Cache& previous){
    std::istringstream listing(net::call("admin-index"));
    Cache next;
    std::string line;
    while(!closing && std::getline(listing,line)){
        std::istringstream fields(line);
        Record r;std::string ref,blob,owner,history;
        if(!(fields>>r.key>>ref))throw Error("Некорректная запись реестра");
        r.issued=r.key.starts_with("device/");
        if(r.issued){
            r.device=r.key.substr(7);
            if(!(fields>>blob>>owner>>history)) throw Error("Неполная запись устройства");
        }
        r.revision=r.issued?blob+"/"+owner+"/"+history:ref;
        auto known=previous.find(r.key);
        if(known!=previous.end()&&known->second.valid&&known->second.revision==r.revision){
            next.emplace(known->first,known->second);continue;
        }
        try{
            if(r.issued){
                auto data=net::call("admin-record",{as_bytes(r.device),as_bytes(ref),view.root});
                r.revoked=data=="revoked";
                if(!r.revoked){
                    auto [tag,id]=delivery::check_seal(data,view.root);
                    if(id!=r.device)throw Error("Несовпадение ID");
                    r.signer=tag;
                }
                if(owner!="-"){
                    r.nameHash=net::call("admin-owner",{as_bytes(r.device),as_bytes(ref)});
                    if(r.nameHash.size()!=64||r.nameHash.find_first_not_of("0123456789abcdef")!=r.nameHash.npos)throw Error("Некорректная запись имени");
                }
                if(history!="-"){
                    auto historyData=net::call("admin-history",{as_bytes(r.device),as_bytes(ref),view.reader});
                    auto req=enrollment::verify_submission(historyData,false).device;
                    if(req.device_id!=r.device||(!r.revoked&&r.signer!=hex(crypto::sha256(req.signing_public)).substr(0,40))||
                       (!r.nameHash.empty()&&r.nameHash!=net::call("namekey",{as_bytes(req.alias)})))
                        throw Error("Архив не соответствует устройству");
                    r.name=req.alias;r.created=req.created_at;r.archived=true;
                }
            }else{
                auto data=net::call("view-request",{as_bytes(r.key),as_bytes(ref),view.reader});
                auto req=enrollment::verify_submission(data,false).device;
                r.device=req.device_id;r.name=req.alias;r.created=req.created_at;
                r.signer=hex(crypto::sha256(req.signing_public)).substr(0,40);
                r.nameHash=net::call("namekey",{as_bytes(req.alias)});
            }
            r.valid=true;
        }catch(const std::exception&){r.valid=false;}
        next.emplace(r.key,r);
    }
    return next;
}
const auto& rows(){return tab==0?tables.requests:tables.devices;}
const Row* current(){
    auto i=ListView_GetNextItem(grid,-1,LVNI_SELECTED);
    return i>=0&&size_t(i)<rows().size()?&rows()[i]:nullptr;
}
void controls(){
    const auto* r=current();
    bool free=!job.valid()&&!modal;
    for(int id:{Unlock,Refresh,Setup,Tools})EnableWindow(GetDlgItem(window,id),free&&(id!=Refresh||bool(session)));
    EnableWindow(GetDlgItem(window,Approve),free&&tab==0&&r&&r->actionable);
    EnableWindow(GetDlgItem(window,Revoke),free&&tab==1&&r&&r->actionable);
    ShowWindow(GetDlgItem(window,Approve),tab==0?SW_SHOW:SW_HIDE);
    ShowWindow(GetDlgItem(window,Revoke),tab==1?SW_SHOW:SW_HIDE);
    SetWindowTextW(GetDlgItem(window,Unlock),session?L"Закрыть реестр":L"Открыть реестр");
}
void columns(int width){
    int space=std::max(720,width-48-GetSystemMetrics(SM_CXVSCROLL));
    int offset=tab==0?1:0;
    if(offset)ListView_SetColumnWidth(grid,0,180);
    ListView_SetColumnWidth(grid,offset,158);
    ListView_SetColumnWidth(grid,offset+1,std::max(145,space-158-165-166-180*offset));
    ListView_SetColumnWidth(grid,offset+2,165);
    ListView_SetColumnWidth(grid,offset+3,166);
}
void display(bool headings){
    switching=true;
    SendMessageW(grid,WM_SETREDRAW,FALSE,0);
    ListView_DeleteAllItems(grid);
    if(headings){
        while(ListView_DeleteColumn(grid,0)){}
        std::vector<std::wstring> labels={L"ID устройства",L"Имя",L"Дата заявки",L"Статус"};
        if(tab==0)labels.insert(labels.begin(),L"Номер заявки");
        for(size_t i=0;i<labels.size();++i){
            LVCOLUMNW c{};c.mask=LVCF_TEXT|LVCF_WIDTH;c.pszText=labels[i].data();c.cx=150;
            ListView_InsertColumn(grid,int(i),&c);
        }
        RECT r{};GetClientRect(window,&r);columns(r.right);
    }
    int index=0,restore=-1;
    for(const auto& item:rows()){
        const auto& r=item.record;
        std::vector<std::wstring> values;
        if(tab==0)values.push_back(L"AEGIS-REG-ID"+wide(r.key.substr(9,7)));
        values.push_back(r.device.empty()?L"—":wide(r.device));
        values.push_back(r.name.empty()?L"—":wide(r.name));
        values.push_back(date(r.created));values.push_back(item.status);
        LVITEMW first{};first.mask=LVIF_TEXT;first.iItem=index;first.pszText=values[0].data();
        ListView_InsertItem(grid,&first);
        for(size_t col=1;col<values.size();++col)ListView_SetItemText(grid,index,int(col),values[col].data());
        if(r.key==selected[tab])restore=index;
        ++index;
    }
    if(restore>=0){
        ListView_SetItemState(grid,restore,LVIS_SELECTED|LVIS_FOCUSED,LVIS_SELECTED|LVIS_FOCUSED);
        ListView_EnsureVisible(grid,restore,FALSE);
    }else selected[tab].clear();
    SendMessageW(grid,WM_SETREDRAW,TRUE,0);InvalidateRect(grid,nullptr,TRUE);
    switching=false;controls();
}
template<class Fn>void task(Fn fn){
    if(job.valid())return;
    job=std::async(std::launch::async,[fn=std::move(fn)]()mutable{
        try{return fn();}catch(const std::exception& e){return Result{wide(e.what())};}
    });
    controls();
}
void refresh(){
    if(!session||job.valid()||modal)return;
    task([v=session]{
        auto data=loadRows(*v,cache);
        auto bad=std::count_if(data.begin(),data.end(),[](auto& p){return !p.second.valid;});
        Result result{bad?L"Не удалось проверить записей: "+std::to_wstring(bad):L"Реестр обновлён"};
        result.records=std::move(data);return result;
    });
}
void poll(){
    if(!job.valid()||job.wait_for(std::chrono::seconds(0))!=std::future_status::ready)return;
    auto r=job.get();
    if(r.opened)session=std::move(r.opened);
    if(r.records){cache=std::move(*r.records);tables=project(cache);display(false);}
    SetWindowTextW(notice,r.message.c_str());controls();if(r.reload)refresh();
}
struct ErasePassword {
    std::string& value;
    ~ErasePassword(){SecureZeroMemory(value.data(),value.size());}
};
Result perform(int id,const std::string& branch,std::string& pass){
    ErasePassword wipe{pass};
    auto key=openRoot(pass,id==Setup);
    if(id==Unlock||id==Setup){
        if(id==Setup) net::call("setup",{key.seed});
        return {L"Загрузка реестра…",openView(key),{},true};
    }
    if(id==Revoke){
        net::call("revoke",{as_bytes(branch.substr(7)),key.seed});
        return {L"Отзыв опубликован",{},{},true};
    }
    auto req=enrollment::verify_submission(net::call("read",{as_bytes(branch),key.seed}),false).device;
    auto previous=net::call("admin-pickup",{as_bytes(req.device_id)});
    if(previous!="pending\n"){
        auto seal=delivery::check_seal(previous,key.pub);
        if(seal.first!=hex(crypto::sha256(req.signing_public)).substr(0,40)||seal.second!=req.device_id)
            throw Error("Сертификат принадлежит другой установке");
        net::call("issue",{as_bytes(req.device_id),as_bytes(previous),as_bytes(req.alias),key.seed,as_bytes(branch)});
        return {L"Имя закреплено",{},{},true};
    }
    if(req.created_at<unix_time()-7*86400)throw Error("Заявка старше семи дней. Нужна свежая заявка.");
    crypto::KeyPair signer{key.pub,std::move(key.seed)};
    struct Clear {Bytes& b; ~Clear(){crypto::wipe(b);}} clear{signer.private_key};
    auto cert=issue_activation(req,signer);
    auto envelope=delivery::seal(cert,signer);
    net::call("issue",{as_bytes(cert.device_id),as_bytes(envelope),as_bytes(cert.alias),signer.private_key,as_bytes(branch)});
    return {L"Сертификат опубликован",{},{},true};
}
void command(int id){
    if(modal||job.valid())return;
    if(id==Tools){PostQuitMessage(42);return;}
    if(id==Refresh){refresh();return;}
    if(id==Unlock && session){
        session.reset();cache.clear();tables={};selected[0].clear();selected[1].clear();
        display(false);SetWindowTextW(notice,L"Реестр закрыт");return;
    }
    if(id!=Setup&&id!=Unlock&&id!=Approve&&id!=Revoke)return;
    modal=true;
    struct Done{~Done(){modal=false;controls();}} done;
    controls();
    std::string branch;
    if(id==Approve||id==Revoke){
        auto r=current();
        if(!r||!r->actionable||(id==Revoke)!=(tab==1))return;
        branch=r->record.key;
        std::wstring question=id==Revoke?L"Отозвать доступ устройства?":(r->status==L"Закрепить имя"?L"Закрепить имя за устройством?":L"Одобрить заявку?");
        question+=L"\n\n"+wide(r->record.name)+L"\n"+wide(r->record.device);
        if(MessageBoxW(window,question.c_str(),L"Aegis Admin",MB_YESNO|MB_DEFBUTTON2|MB_ICONQUESTION)!=IDYES)return;
    }
    bool fresh=!std::filesystem::exists(adminPath());
    if(fresh&&id!=Setup){SetWindowTextW(notice,L"Сначала нажмите «Настроить выдачу»");return;}
    auto pass=entry::input(fresh?L"Новый пароль администратора (от 12 символов)":L"Пароль локального хранилища администратора",true);
    if(!pass)return;
    ErasePassword erase{*pass};
    if(fresh){
        auto repeat=entry::input(L"Повторите новый пароль",true);
        if(!repeat)return;
        ErasePassword eraseRepeat{*repeat};
        if(*repeat!=*pass){SetWindowTextW(notice,L"Пароли не совпадают");return;}
    }
    SetWindowTextW(notice,L"Подождите…");
    task([id,branch,secret=std::move(*pass)]()mutable{return perform(id,branch,secret);});
}
constexpr const wchar_t* labels[]={L"Заявки",L"Выданные устройства"};
LRESULT CALLBACK proc(HWND w,UINT m,WPARAM wp,LPARAM lp){
    switch(m){
    case WM_CREATE:{
        window=w;
        normal=surface::font(17);bold=surface::font(27,true,true);
        auto control=[&](const wchar_t* type,const wchar_t* name,int id,DWORD style){
            auto h=CreateWindowW(type,name,WS_VISIBLE|WS_CHILD|style,0,0,1,1,w,reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),nullptr,nullptr);
            SendMessageW(h,WM_SETFONT,(WPARAM)normal,FALSE);return h;
        };
        auto title=control(L"STATIC",L"AEGIS / admin",Title,0);SendMessageW(title,WM_SETFONT,(WPARAM)bold,FALSE);
        tabs=control(WC_TABCONTROLW,L"",Tabs,TCS_OWNERDRAWFIXED|TCS_FIXEDWIDTH|WS_TABSTOP);
        TabCtrl_SetItemSize(tabs,201,35);
        for(int i=0;i<2;++i){TCITEMW item{};item.mask=TCIF_TEXT;item.pszText=const_cast<wchar_t*>(labels[i]);TabCtrl_InsertItem(tabs,i,&item);}
        grid=control(WC_LISTVIEWW,L"",Grid,LVS_REPORT|LVS_SINGLESEL|LVS_SHOWSELALWAYS|LVS_NOSORTHEADER|WS_TABSTOP);
        ListView_SetExtendedListViewStyle(grid,LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER|LVS_EX_GRIDLINES);
        ListView_SetBkColor(grid,surface::bg);ListView_SetTextBkColor(grid,surface::bg);ListView_SetTextColor(grid,surface::ink);
        for(auto [id,label]:std::initializer_list<std::pair<int,const wchar_t*>>{
            {Approve,L"Одобрить заявку"},{Revoke,L"Отозвать доступ"},{Refresh,L"Обновить"},
            {Setup,L"Настроить выдачу"},{Tools,L"Инструменты"},{Unlock,L"Открыть реестр"}})
            control(L"BUTTON",label,id,WS_TABSTOP|BS_OWNERDRAW);
        notice=control(L"STATIC",L"Откройте реестр паролем администратора",Notice,SS_LEFT);
        display(true);SetTimer(w,1,200,nullptr);SetTimer(w,2,30000,nullptr);
        return 0;
    }
    case WM_SIZE:{
        int width=LOWORD(lp),height=HIWORD(lp);
        auto move=[&](int id,int x,int y,int dx,int dy){MoveWindow(GetDlgItem(w,id),x,y,dx,dy,TRUE);};
        move(Title,22,18,280,42);move(Setup,width-347,16,175,38);move(Tools,width-160,16,138,38);
        move(Tabs,20,74,410,40);move(Grid,20,119,width-40,std::max(80,height-220));columns(width);
        move(Notice,22,height-90,width-44,32);move(Unlock,20,height-54,166,38);move(Refresh,198,height-54,120,38);
        for(int id:{Approve,Revoke})move(id,width-206,height-54,186,38);
        return 0;
    }
    case WM_GETMINMAXINFO:reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize={850,465};return 0;
    case WM_NOTIFY:{
        auto* n=reinterpret_cast<NMHDR*>(lp);
        if(n->hwndFrom==tabs&&n->code==TCN_SELCHANGE){tab=TabCtrl_GetCurSel(tabs);display(true);}
        if(n->hwndFrom==grid&&n->code==LVN_ITEMCHANGED&&!switching){
            auto r=current();selected[tab]=r?r->record.key:std::string{};controls();
        }
        return 0;
    }
    case WM_DRAWITEM:{
        auto& d=*reinterpret_cast<DRAWITEMSTRUCT*>(lp);
        if(d.CtlID==Tabs&&d.itemID<2){
            bool active=int(d.itemID)==tab;auto r=d.rcItem;
            surface::fill(d.hDC,r,surface::panel);surface::text(d.hDC,r,labels[d.itemID],normal,active?surface::lime:surface::muted,DT_SINGLELINE|DT_VCENTER|DT_CENTER);
            if(active)surface::fill(d.hDC,{r.left,r.bottom-3,r.right,r.bottom},surface::lime);
            if(d.itemState&ODS_FOCUS){InflateRect(&r,-4,-4);DrawFocusRect(d.hDC,&r);}
        }else surface::drawButton(d,normal,d.CtlID==Approve);
        return TRUE;
    }
    case WM_CTLCOLORSTATIC:{
        auto dc=reinterpret_cast<HDC>(wp);SetTextColor(dc,(HWND)lp==notice?surface::muted:surface::ink);
        SetBkColor(dc,surface::bg);SetDCBrushColor(dc,surface::bg);return (LRESULT)GetStockObject(DC_BRUSH);
    }
    case WM_ERASEBKGND:{RECT r{};GetClientRect(w,&r);surface::fill((HDC)wp,r,surface::bg);return 1;}
    case WM_TIMER:if(wp==1)poll();else refresh();return 0;
    case WM_COMMAND:if(HIWORD(wp)==BN_CLICKED){
        try{command(LOWORD(wp));}catch(const std::exception& e){SetWindowTextW(notice,wide(e.what()).c_str());}
        }return 0;
    case WM_DESTROY:closing=true;PostQuitMessage(0);return 0;
    default:return DefWindowProcW(w,m,wp,lp);
    }
}
}
int git_admin(HINSTANCE inst,int show){
    INITCOMMONCONTROLSEX init{sizeof(init),ICC_LISTVIEW_CLASSES|ICC_TAB_CLASSES};
    if(!InitCommonControlsEx(&init))return 1;
    WNDCLASSW cls{};cls.hInstance=inst;cls.lpfnWndProc=proc;cls.lpszClassName=L"AegisEnrollment";cls.hCursor=LoadCursorW(nullptr,IDC_ARROW);
    if(!RegisterClassW(&cls))return 1;
    auto w=CreateWindowW(cls.lpszClassName,L"Aegis Admin",WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,CW_USEDEFAULT,CW_USEDEFAULT,1060,670,nullptr,nullptr,inst,nullptr);
    if(!w)return 1;
    ShowWindow(w,show);MSG msg{};
    while(GetMessageW(&msg,nullptr,0,0)>0){if(!IsDialogMessageW(w,&msg)){TranslateMessage(&msg);DispatchMessageW(&msg);}}
    auto result=int(msg.wParam);closing=true;if(job.valid())job.get();
    if(IsWindow(w))DestroyWindow(w);session.reset();cache.clear();tables={};
    DeleteObject(normal);DeleteObject(bold);
    PeekMessageW(&msg,nullptr,WM_QUIT,WM_QUIT,PM_REMOVE);return result;
}
