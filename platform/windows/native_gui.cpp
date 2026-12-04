#include "aegis/identity.hpp"
#include "aegis/network.hpp"
#include <future>
#include "aegis/enrollment.hpp"
#include "entry.hpp"
#include "mail_worker.hpp"
#include "aegis/delivery.hpp"
#include <shlobj.h>
#include "aegis/mirror.hpp"
#include "aegis/vault.hpp"

#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>

#include <filesystem>
#include <memory>
#include <string>

#include "surface.hpp"
#include "voice_audio.hpp"
#include <vector>
#include <map>
#include <ctime>
#include <cstring>
#include <sstream>
#include <algorithm>
namespace {
std::wstring utf16(const std::string_view value) {
    if (value.empty()) return {};
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                                        static_cast<int>(value.size()), nullptr, 0);
    if (size <= 0) throw aegis::Error("invalid UTF-8 data");
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                            static_cast<int>(value.size()), result.data(), size) != size) {
        throw aegis::Error("UTF-8 conversion failed");
    }
    return result;
}

std::string utf8(const std::wstring_view value) {
    if (value.empty()) return {};
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                                        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) throw aegis::Error("invalid UTF-16 data");
    std::string result(static_cast<std::size_t>(size), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                            static_cast<int>(value.size()), result.data(), size, nullptr, nullptr) != size) {
        throw aegis::Error("UTF-16 conversion failed");
    }
    return result;
}

std::string record_text(const aegis::RecordMap& records, const std::string_view key) {
    const auto iterator = records.find(key);
    return iterator == records.end() ? std::string{} : aegis::as_string(iterator->second);
}

class StringWiper final {
public:
    explicit StringWiper(std::string& value) : value_(value) {}
    ~StringWiper() {
        if (!value_.empty()) SecureZeroMemory(value_.data(), value_.size());
    }

private:
    std::string& value_;
};

void apply_font(const HWND control, const HFONT font) {
    SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
}

void harden_process() {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_USER_DIRS);
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY extension{};
    extension.DisableExtensionPoints = 1;
    static_cast<void>(SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy,
                                                 &extension, sizeof(extension)));
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY image{};
    image.NoRemoteImages = 1;
    image.NoLowMandatoryLabelImages = 1;
    image.PreferSystem32Images = 1;
    static_cast<void>(SetProcessMitigationPolicy(ProcessImageLoadPolicy, &image, sizeof(image)));
}

using namespace surface;
enum {PIN=1001,ENTER,QUERY,FIND,CONTACTS,BODY,SEND,LOCK,PROGRESS,TABS,SETTINGS,INVITE,RING,ANSWER,HANGUP};
struct Line{std::wstring body,time;bool mine,waiting=false,redacted=false;};
struct Contact{std::wstring name,draft;std::vector<Line> lines;std::map<std::string,size_t> byId;int unread=0;};
struct Result{std::wstring id,name,body,error;bool online=false,primary=false;};
struct WindowState{
 voice_audio::Stream audio;std::string voiceState,voicePhase,voiceToken;std::wstring voiceLabel;
 bool inTray=false,background=false;std::string channelState;ULONGLONG channelChecked=0,routeChecked=0;std::wstring routeStatus;
 std::filesystem::path vault_path;HWND w{};HFONT normal=font(17),title=font(32,true,true),small=font(14),strong=font(19,true);
 HBRUSH field=CreateSolidBrush(panel);
 bool unlocked=false,primary=false,settings=false;int scroll=0;
 std::wstring me,myname,current,status;std::map<std::wstring,Contact> contacts;std::vector<std::wstring> order;
 std::future<Result> opening,finding,sending,inviting;
 ~WindowState(){for(auto f:{normal,title,small,strong})DeleteObject(f);DeleteObject(field);}
};
std::wstring value(HWND w){int n=GetWindowTextLengthW(w);std::wstring s(n+1,0);GetWindowTextW(w,s.data(),n+1);s.resize(n);return s;}
std::wstring stamp(long long ms){time_t ts=ms/1000;std::tm tm{};localtime_s(&tm,&ts);wchar_t out[8]{};wcsftime(out,8,L"%H:%M",&tm);return out;}
RECT area(WindowState& s){RECT r{};GetClientRect(s.w,&r);return r;}
int split(RECT r){return std::clamp(int(r.right*0.32),245,350);}
HWND ctl(WindowState& s,int id){return GetDlgItem(s.w,id);}
void layout(WindowState& s){
 auto r=area(s);int w=r.right,h=r.bottom,l=split(r),x=w/2-165;
 auto pos=[&](int id,int a,int b,int c,int d,bool show){HWND v=ctl(s,id);MoveWindow(v,a,b,c,d,TRUE);ShowWindow(v,show?SW_SHOW:SW_HIDE);};
 bool room=s.unlocked&&!s.settings,thread=room&&!s.current.empty();
 pos(PIN,x,h/2-14,330,38,!s.unlocked);pos(ENTER,x,h/2+40,330,43,!s.unlocked);
 pos(PROGRESS,40,h-26,w-80,6,s.opening.valid());
 pos(QUERY,16,95,l-100,38,room&&s.primary);pos(FIND,l-78,95,64,38,room&&s.primary);
 pos(CONTACTS,10,151,l-20,std::max(40,h-226),room);pos(SETTINGS,14,h-57,l-123,40,s.unlocked);pos(LOCK,l-104,h-57,89,40,s.unlocked);
 pos(INVITE,l+30,275,250,43,s.unlocked&&s.settings&&s.primary);
 pos(RING,w-155,11,140,35,thread&&s.primary&&s.voicePhase.empty());
 pos(ANSWER,w-245,11,112,35,s.unlocked&&s.voicePhase=="incoming");
 pos(HANGUP,w-125,11,112,35,s.unlocked&&!s.voicePhase.empty());
 pos(BODY,l+20,h-64,w-l-112,42,thread);pos(SEND,w-80,h-64,60,42,thread);
 InvalidateRect(s.w,nullptr,TRUE);
}
void select(WindowState& s,std::wstring id){
 if(!s.current.empty())s.contacts[s.current].draft=value(ctl(s,BODY));
 s.current=std::move(id);s.channelState.clear();s.channelChecked=0;s.scroll=0;s.settings=false;
 auto& c=s.contacts[s.current];c.unread=0;SetWindowTextW(ctl(s,BODY),c.draft.c_str());layout(s);
}
void addContact(WindowState& s,const std::wstring& id,const std::wstring& name){
 if(!s.contacts.contains(id)){s.order.push_back(id);SendMessageW(ctl(s,CONTACTS),LB_ADDSTRING,0,(LPARAM)name.c_str());}
 auto& c=s.contacts[id];if(name!=id||c.name.empty())c.name=name;
}
void append(WindowState& s,const std::wstring& id,const std::wstring& txt,bool mine,long long ms,bool restored,const std::string& tag={},bool waiting=false,bool redacted=false){
 auto& c=s.contacts[id];if(!tag.empty())c.byId[tag]=c.lines.size();c.lines.push_back({txt,stamp(ms),mine,waiting,redacted});
 if(!mine&&!restored&&id!=s.current)c.unread++;InvalidateRect(ctl(s,CONTACTS),nullptr,TRUE);InvalidateRect(s.w,nullptr,FALSE);
}
void lock(WindowState& s,bool background=false){
 if(s.inviting.valid()){s.inviting.get();EnableWindow(ctl(s,INVITE),TRUE);}
 if(s.finding.valid())s.finding.get();if(s.sending.valid())s.sending.get();
 s.audio.stop();s.voicePhase.clear();s.voiceState.clear();s.voiceLabel.clear();s.voiceToken.clear();
 s.routeChecked=0;s.routeStatus.clear();s.background=background;aegis::net::call("stop");s.unlocked=false;s.settings=false;s.current.clear();s.contacts.clear();s.order.clear();s.me.clear();s.myname.clear();s.status.clear();
 SendMessageW(ctl(s,CONTACTS),LB_RESETCONTENT,0,0);for(auto id:{QUERY,BODY,PIN})SetWindowTextW(ctl(s,id),L"");SetWindowTextW(ctl(s,SETTINGS),L"Настройки");layout(s);SetFocus(ctl(s,PIN));
}
void unlock(WindowState& s){
 if(s.opening.valid()||s.unlocked)return;
 auto entered=value(ctl(s,PIN));auto pin=utf8(entered);SecureZeroMemory(entered.data(),entered.size()*sizeof(wchar_t));
 if(!aegis::Vault::valid_pin(pin)){s.status=L"Введите PIN из 4 или 6 цифр";InvalidateRect(s.w,nullptr,FALSE);return;}
 SetWindowTextW(ctl(s,PIN),L"");EnableWindow(ctl(s,PIN),FALSE);EnableWindow(ctl(s,ENTER),FALSE);s.status=L"Дешифрация - подождите";
 s.opening=std::async(std::launch::async,[path=s.vault_path,pin=std::move(pin)]()mutable{
  Result r;StringWiper wipe(pin);aegis::RecordMap records;
  try{records=aegis::net::login(path,pin);aegis::enrollment::active(records);aegis::delivery::mark_active(path);
   auto identity=aegis::deserialize_identity_secret(records.at("identity"));r.id=utf16(identity.device_id);aegis::crypto::wipe(identity.signing.private_key);aegis::crypto::wipe(identity.exchange.private_key);
   r.name=utf16(record_text(records,"alias"));r.primary=record_text(records,"role")=="primary";if(r.primary)aegis::net::start(records,path,path.wstring()+L".inbox");
  }catch(const std::exception& e){auto err=std::string_view(e.what());r.error=err=="history unavailable"?L"Не удалось открыть сохранённую историю профиля.":err=="access revoked"?L"Доступ отозван":err=="access check required"?L"Подключитесь к сети для проверки сертификата":L"Не удалось войти. Проверьте PIN и состояние профиля.";}
  for(auto& pair:records)aegis::crypto::wipe(pair.second);return r;
 });layout(s);SendMessageW(ctl(s,PROGRESS),PBM_SETMARQUEE,TRUE,28);
}
void search(WindowState& s){
 if(s.finding.valid()||!s.unlocked||!s.primary)return;auto q=value(ctl(s,QUERY));if(q.empty())return;
 s.status=L"Ищем пользователя…";EnableWindow(ctl(s,FIND),FALSE);
 s.finding=std::async(std::launch::async,[q]{Result r;try{auto out=aegis::net::call("find",{aegis::as_bytes(utf8(q))});
 auto a=out.find('\n'),b=out.find('\n',a+1);if(a!=12||b==out.npos)throw aegis::Error("invalid contact");
 r.id=utf16(out.substr(0,a));r.name=utf16(out.substr(a+1,b-a-1));r.online=out.substr(b+1)=="1";}catch(const std::exception& e){r.error=utf16(e.what());}return r;});InvalidateRect(s.w,nullptr,FALSE);
}
void send(WindowState& s){
 if(s.sending.valid()||s.current.empty()||!s.unlocked)return;auto body=value(ctl(s,BODY));if(body.empty())return;
 auto id=s.current;s.status=L"Отправка…";EnableWindow(ctl(s,SEND),FALSE);
 s.sending=std::async(std::launch::async,[id,body]{Result r;r.id=id;r.body=body;try{aegis::net::call("deliver",{aegis::as_bytes(utf8(id)),aegis::as_bytes(utf8(body))});}catch(...){r.error=L"Не удалось сохранить сообщение в очереди";}return r;});
}
bool ready(std::future<Result>& f){return f.valid()&&f.wait_for(std::chrono::seconds(0))==std::future_status::ready;}
void pollVoice(WindowState& s){
 auto state=aegis::net::call("voice-state");
 if(state==s.voiceState){
   if(s.voicePhase=="active" && s.audio.error()){
     aegis::net::call("voice-end",{aegis::as_bytes(s.voiceToken)});
     s.status=L"Проверьте микрофон и устройство воспроизведения";
   }
   return;
 }
 s.audio.stop();s.voiceState=state;s.voicePhase.clear();s.voiceToken.clear();s.voiceLabel.clear();
 if(!state.empty()){
   std::istringstream input(state);std::string id,name;
   std::getline(input,s.voicePhase);std::getline(input,s.voiceToken);std::getline(input,id);std::getline(input,name);
   std::wstring phase=s.voicePhase=="incoming"?L"Входящий звонок":s.voicePhase=="outgoing"?L"Вызов":s.voicePhase=="active"?L"Разговор":s.voicePhase=="signal"?L"Сигнал вызова · старая версия":L"Соединение";
   s.voiceLabel=phase+L" · "+utf16(name);
   if(s.voicePhase=="incoming"){
     MessageBeep(MB_ICONINFORMATION);
     FLASHWINFO alert{sizeof(FLASHWINFO),s.w,FLASHW_TRAY,3,0};
     FlashWindowEx(&alert);
   }
   if(s.voicePhase=="active")s.audio.start(s.voiceToken);
   SetWindowTextW(ctl(s,HANGUP),s.voicePhase=="incoming"?L"Отклонить":L"Завершить");
 }
 layout(s);
}
void poll(WindowState& s){
 if(ready(s.opening)){
  auto r=s.opening.get();SendMessageW(ctl(s,PROGRESS),PBM_SETMARQUEE,FALSE,0);EnableWindow(ctl(s,PIN),TRUE);EnableWindow(ctl(s,ENTER),TRUE);s.status=r.error;
  if(r.error.empty()){s.background=false;s.unlocked=true;s.primary=r.primary;s.me=r.id;s.myname=r.name;SetFocus(ctl(s,QUERY));}
  else if(!std::filesystem::exists(s.vault_path)){entry::message(L"Локальный профиль очищен. Запустите Aegis для регистрации.");PostQuitMessage(0);}
  layout(s);
 }
 if(!s.unlocked){
    if(s.background){try{if(!aegis::Vault::blocked_ack(s.vault_path).empty()||!std::filesystem::exists(s.vault_path))throw aegis::Error("blocked");aegis::net::call("session");}catch(...){aegis::net::call("stop");s.background=false;}}
    return;
 }
 if(ready(s.inviting)){
  auto r=s.inviting.get();EnableWindow(ctl(s,INVITE),TRUE);s.status=r.error;
  if(s.status.empty()){
    bool ok=false;size_t size=(r.body.size()+1)*sizeof(wchar_t);auto memory=GlobalAlloc(GMEM_MOVEABLE,size);
    if(memory){if(auto dest=GlobalLock(memory)){memcpy(dest,r.body.c_str(),size);GlobalUnlock(memory);
      if(OpenClipboard(s.w)){if(EmptyClipboard())ok=SetClipboardData(CF_UNICODETEXT,memory)!=nullptr;CloseClipboard();}}
      if(!ok)GlobalFree(memory);}
    s.status=ok?L"Приглашение скопировано. Вставьте его в поиск на другом устройстве.":L"Не удалось открыть буфер обмена.";
  }
  InvalidateRect(s.w,nullptr,FALSE);
 }
 if(ready(s.finding)){auto r=s.finding.get();EnableWindow(ctl(s,FIND),TRUE);s.status=r.error;
  if(r.error.empty()){addContact(s,r.id,r.name);select(s,r.id);s.status=r.online?L"Собеседник в сети":L"Сейчас недоступен";}InvalidateRect(s.w,nullptr,FALSE);}
 if(ready(s.sending)){auto r=s.sending.get();EnableWindow(ctl(s,SEND),TRUE);s.status=r.error;
  if(r.error.empty()){if(s.current==r.id&&value(ctl(s,BODY))==r.body)SetWindowTextW(ctl(s,BODY),L"");if(s.contacts[r.id].draft==r.body)s.contacts[r.id].draft.clear();}InvalidateRect(s.w,nullptr,FALSE);}
 try{if(!aegis::Vault::blocked_ack(s.vault_path).empty())throw aegis::Error("blocked");if(!s.primary)return;aegis::net::call("session");pollVoice(s);
 if(s.settings && (!s.routeChecked||GetTickCount64()-s.routeChecked>=5000)){
  s.routeChecked=GetTickCount64();auto route=utf16(aegis::net::call("route-status"));
  if(route!=s.routeStatus){s.routeStatus=std::move(route);InvalidateRect(s.w,nullptr,FALSE);}
 }
 if(!s.current.empty()&&!s.settings&&(!s.channelChecked||GetTickCount64()-s.channelChecked>=2000)){
  s.channelChecked=GetTickCount64();auto channel=aegis::net::call("channel",{aegis::as_bytes(utf8(s.current))});
  bool blocked=channel.starts_with("block");EnableWindow(ctl(s,BODY),!blocked);EnableWindow(ctl(s,SEND),!blocked&&!s.sending.valid());
  if(channel!=s.channelState){s.channelState=channel;InvalidateRect(s.w,nullptr,FALSE);}
 }
 for(int i=0;i<48;i++){
  auto msg=aegis::net::call("timeline");if(msg.empty())break;
  std::istringstream stream(msg);std::string mine,ms,id,name;
  if(!std::getline(stream,mine)||!std::getline(stream,ms)||!std::getline(stream,id)||!std::getline(stream,name))throw aegis::Error("invalid history");
  if(mine=="reload"){for(auto& it:s.contacts){it.second.lines.clear();it.second.byId.clear();it.second.unread=0;}s.scroll=0;s.channelChecked=0;InvalidateRect(ctl(s,CONTACTS),nullptr,TRUE);InvalidateRect(s.w,nullptr,TRUE);continue;}
  auto who=utf16(id);addContact(s,who,utf16(name));if(mine=="contact")continue;auto colon=mine.find(':');auto key=colon==mine.npos?std::string{}:mine.substr(colon+1);auto state=mine.substr(0,colon);
  if(state=="receipt"){auto& c=s.contacts[who];auto line=c.byId.find(key);if(line!=c.byId.end()){c.lines[line->second].waiting=false;InvalidateRect(s.w,nullptr,FALSE);}continue;}
  bool pending=state=="waiting";append(s,who,utf16(msg.substr(size_t(stream.tellg()))),mine=="true"||pending||state=="delivered"||mine=="mine-redacted",std::stoll(ms),mine=="past"||mine.ends_with("redacted"),key,pending,mine.ends_with("redacted"));
 }
 }catch(...){lock(s);s.status=L"Доступ к профилю заблокирован";InvalidateRect(s.w,nullptr,TRUE);}
}
void paint(WindowState& s,HDC dc){
 auto r=area(s);int w=r.right,h=r.bottom,l=split(r);fill(dc,r,bg);
 if(!s.unlocked){int x=w/2-165;text(dc,{x,h/2-120,x+340,h/2-65},L"▰  AEGIS",s.title,lime);text(dc,{x,h/2-63,x+345,h/2-25},L"Вход по PIN",s.strong,ink);
 text(dc,{30,h-77,w-30,h-32},s.status,s.normal,s.opening.valid()?lime:muted,DT_CENTER|DT_SINGLELINE|DT_VCENTER);return;}
 fill(dc,{l,0,l+1,h},line);text(dc,{18,16,l-12,63},L"▰  AEGIS",s.title,lime);text(dc,{18,61,l-10,94},s.settings?L"Профиль":L"Личные диалоги",s.normal,muted);
 if(s.settings){text(dc,{l+30,28,w-16,82},s.voiceLabel.empty()?L"Настройки":s.voiceLabel,s.title,ink);text(dc,{l+30,101,w-20,145},s.myname,s.strong,ink);text(dc,{l+30,152,w-20,188},L"Ваш ID   "+s.me,s.normal,lime);text(dc,{l+30,210,w-20,254},L"Защита переписки   ·   TLS 1.3",s.normal,muted);text(dc,{l+30,330,w-20,420},s.status,s.normal,muted,DT_WORDBREAK);text(dc,{l+30,423,w-20,495},s.routeStatus,s.normal,muted,DT_WORDBREAK);return;}
 text(dc,{l+22,16,w-18,53},s.current.empty()?L"Сообщения":s.contacts[s.current].name,s.title,ink);
 text(dc,{l+22,54,w-18,78},s.current.empty()?L"":s.channelState=="tls13"?L"TLS 1.3  ·  Ключи согласованы":s.channelState=="needs-invite"?L"Первая связь через интернет: вставьте приглашение в поиск":s.channelState=="upgrade"?L"Собеседнику нужна версия 0.3.4":s.channelState=="blocked"?L"Контакт заблокирован":s.channelState=="block-pending"?L"Заблокирован · ждём подтверждения":s.channelState=="revoke-pending"?L"Ключ удалён · ждём подтверждения":L"Нет соединения с собеседником",s.small,s.channelState=="tls13"?lime:muted);fill(dc,{l+1,86,w,87},line);
 text(dc,{l+20,h-102,w-16,h-72},s.voiceLabel.empty()?s.status:s.voiceLabel,s.normal,s.voiceLabel.empty()?muted:lime);
 if(s.current.empty()){text(dc,{l+20,h/2-30,w-20,h/2+30},s.primary?L"Найдите собеседника по имени или ID":L"Чат доступен на основном устройстве",s.normal,muted,DT_CENTER|DT_VCENTER|DT_SINGLELINE);return;}
 auto& log=s.contacts[s.current].lines;int y=h-112;int saved=SaveDC(dc);IntersectClipRect(dc,l+6,91,w-5,h-105);
 for(int i=int(log.size())-1-s.scroll;i>=0&&y>95;i--){
  auto& m=log[i];int maxw=std::max(90,(w-l)*70/100);RECT measure{0,0,maxw-24,0};SelectObject(dc,s.normal);
  DrawTextW(dc,m.body.c_str(),int(m.body.size()),&measure,DT_CALCRECT|DT_WORDBREAK|DT_NOPREFIX|DT_EDITCONTROL);
  int bw=std::clamp(int(measure.right)+28,m.mine?158:100,maxw),bh=int(measure.bottom)+35;int bx=m.mine?w-bw-22:l+22;
  tile(dc,{bx,y-bh,bx+bw,y},m.mine?lime:panel);text(dc,{bx+12,y-bh+7,bx+bw-11,y-20},m.body,s.normal,m.mine?bg:ink,DT_WORDBREAK|DT_EDITCONTROL);
  text(dc,{bx+8,y-22,bx+bw-10,y-2},m.time+(m.mine&&!m.redacted?(m.waiting?L"  ·  Ожидание":L"  ·  Доставлено"):L""),s.small,m.mine?RGB(48,66,35):muted,DT_RIGHT|DT_SINGLELINE|DT_VCENTER);y-=bh+11;
 }RestoreDC(dc,saved);
}
LRESULT CALLBACK window_proc(HWND w,UINT m,WPARAM wp,LPARAM lp){
 auto* p=(WindowState*)GetWindowLongPtrW(w,GWLP_USERDATA);
 if(m==WM_CREATE){
  p=static_cast<WindowState*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);p->w=w;SetWindowLongPtrW(w,GWLP_USERDATA,(LONG_PTR)p);SetWindowDisplayAffinity(w,WDA_EXCLUDEFROMCAPTURE);
  auto add=[&](const wchar_t* type,const wchar_t* label,int id,DWORD style){
   auto v=CreateWindowExW(0,type,label,WS_CHILD|WS_TABSTOP|style,0,0,1,1,w,(HMENU)(INT_PTR)id,nullptr,nullptr);SendMessageW(v,WM_SETFONT,(WPARAM)p->normal,TRUE);return v;};
  auto e=[&](int id,const wchar_t* hint,DWORD flags){auto v=add(L"EDIT",L"",id,ES_AUTOHSCROLL|flags);SendMessageW(v,EM_SETCUEBANNER,TRUE,(LPARAM)hint);SendMessageW(v,EM_SETMARGINS,EC_LEFTMARGIN|EC_RIGHTMARGIN,MAKELPARAM(9,8));return v;};
  SendMessageW(e(PIN,L"PIN",ES_PASSWORD|ES_CENTER|ES_NUMBER),EM_SETLIMITTEXT,6,0);e(QUERY,L"Имя, ID или приглашение",0);e(BODY,L"Сообщение…",0);
  for(auto b:std::vector<std::pair<int,const wchar_t*>>{{ENTER,L"Войти"},{SEND,L"➜"},{FIND,L"Найти"},{LOCK,L"Выход"},{SETTINGS,L"Настройки"},{INVITE,L"Скопировать приглашение"},{RING,L"Вызвать"},{ANSWER,L"Ответить"},{HANGUP,L"Завершить"}})add(L"BUTTON",b.second,b.first,BS_OWNERDRAW);
  add(L"LISTBOX",L"",CONTACTS,LBS_NOTIFY|LBS_OWNERDRAWFIXED|LBS_HASSTRINGS|WS_VSCROLL|LBS_NOINTEGRALHEIGHT);SendMessageW(ctl(*p,CONTACTS),LB_SETITEMHEIGHT,0,63);
  add(PROGRESS_CLASSW,L"",PROGRESS,PBS_MARQUEE);SetTimer(w,1,250,nullptr);layout(*p);SetFocus(ctl(*p,PIN));return 0;
 }
 if(m==WM_GETMINMAXINFO){reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize={760,480};return 0;}
 if(!p)return DefWindowProcW(w,m,wp,lp);
 auto& s=*p;
 switch(m){
 case WM_SIZE:if(wp==SIZE_MINIMIZED&&s.unlocked)lock(s,true);layout(s);return 0;
 case WM_ERASEBKGND:return 1;
 case WM_PAINT:{PAINTSTRUCT ps;auto dc=BeginPaint(w,&ps);paint(s,dc);EndPaint(w,&ps);return 0;}
 case WM_CTLCOLORLISTBOX:case WM_CTLCOLOREDIT:SetTextColor((HDC)wp,ink);SetBkColor((HDC)wp,panel);return (LRESULT)s.field;
 case WM_MEASUREITEM:reinterpret_cast<MEASUREITEMSTRUCT*>(lp)->itemHeight=63;return TRUE;
 case WM_DRAWITEM:{
  auto& d=*reinterpret_cast<DRAWITEMSTRUCT*>(lp);
  if(d.CtlID!=CONTACTS){drawButton(d,s.strong,d.CtlID==FIND||d.CtlID==SEND||d.CtlID==ENTER);return TRUE;}
  if(d.itemID>=s.order.size())return TRUE;
  auto id=s.order[d.itemID];auto& c=s.contacts[id];auto r=d.rcItem;fill(d.hDC,r,id==s.current?line:panel);
  RECT av{r.left+10,r.top+10,r.left+51,r.top+51};tile(d.hDC,av,bg,42);text(d.hDC,av,c.name.substr(0,1),s.strong,lime,DT_CENTER|DT_VCENTER|DT_SINGLELINE);
  text(d.hDC,{r.left+62,r.top+3,r.right-8,r.top+33},c.name+(c.unread?L"   •":L""),s.strong,ink);
  text(d.hDC,{r.left+62,r.top+32,r.right-8,r.bottom-3},c.lines.empty()?id:c.lines.back().body,s.small,muted);return TRUE;}
 case WM_CONTEXTMENU:{
  if((HWND)wp!=ctl(s,CONTACTS)||!s.unlocked||!s.primary)return DefWindowProcW(w,m,wp,lp);
  POINT pt{(short)LOWORD(lp),(short)HIWORD(lp)};auto list=ctl(s,CONTACTS);int index=-1;
  if(pt.x==-1&&pt.y==-1){index=(int)SendMessageW(list,LB_GETCURSEL,0,0);RECT row{};if(index<0||SendMessageW(list,LB_GETITEMRECT,index,(LPARAM)&row)==LB_ERR)return 0;pt={row.left+28,row.bottom};ClientToScreen(list,&pt);}
  else{auto local=pt;ScreenToClient(list,&local);auto hit=SendMessageW(list,LB_ITEMFROMPOINT,0,MAKELPARAM(local.x,local.y));if(HIWORD(hit))return 0;index=LOWORD(hit);RECT row{};if(SendMessageW(list,LB_GETITEMRECT,index,(LPARAM)&row)==LB_ERR||!PtInRect(&row,local))return 0;}
  if(index<0||size_t(index)>=s.order.size())return 0;auto id=s.order[index];
  auto menu=CreatePopupMenu();AppendMenuW(menu,MF_STRING,1,L"Удалить ключ");AppendMenuW(menu,MF_STRING,2,L"Заблокировать");
  auto choice=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_RIGHTBUTTON,pt.x,pt.y,0,w,nullptr);DestroyMenu(menu);if(!choice)return 0;
  auto prompt=choice==2?L"Удалить ключи диалога и навсегда заблокировать переписку с этим контактом?":L"Удалить ключ ваших прежних сообщений? У собеседника они станут недоступны после следующей прямой связи.";
  if(MessageBoxW(w,prompt,s.contacts[id].name.c_str(),MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)!=IDYES)return 0;
  try{aegis::net::call(choice==2?"block-chat":"forget-chat",{aegis::as_bytes(utf8(id))});s.status=choice==2?L"Контакт заблокирован":L"Ключ удалён";s.channelChecked=0;poll(s);}
  catch(const std::exception& e){s.status=utf16(e.what());}InvalidateRect(w,nullptr,FALSE);return 0;}
 case WM_COMMAND:{
  auto id=LOWORD(wp);if(id==CONTACTS&&HIWORD(wp)==LBN_SELCHANGE){auto i=SendMessageW(ctl(s,CONTACTS),LB_GETCURSEL,0,0);if(i>=0&&size_t(i)<s.order.size()){select(s,s.order[i]);s.status.clear();}return 0;}
  if(HIWORD(wp)!=BN_CLICKED)return 0;
  if(id==RING||id==ANSWER||id==HANGUP){try{
    if(id==RING)aegis::net::call("voice-dial",{aegis::as_bytes(utf8(s.current))});
    else aegis::net::call(id==ANSWER?"voice-answer":"voice-end",{aegis::as_bytes(s.voiceToken)});
    pollVoice(s);}catch(const std::exception& e){s.status=utf16(e.what());}InvalidateRect(w,nullptr,FALSE);}
  else if(id==ENTER)unlock(s);else if(id==FIND)search(s);else if(id==SEND)send(s);else if(id==LOCK){lock(s);}
  else if(id==INVITE&&!s.inviting.valid()&&s.primary&&s.unlocked){
  EnableWindow(ctl(s,INVITE),FALSE);s.status=L"Подготовка приглашения…";InvalidateRect(w,nullptr,FALSE);
  s.inviting=std::async(std::launch::async,[]{Result r;try{r.body=utf16(aegis::net::call("invite",{aegis::as_bytes("")}));}catch(const std::exception& e){r.error=utf16(e.what());}return r;});
 }else if(id==SETTINGS){s.settings=!s.settings;SetWindowTextW(ctl(s,SETTINGS),s.settings?L"К диалогам":L"Настройки");layout(s);}return 0;}
 case WM_MOUSEWHEEL:if(!s.current.empty()){auto max=(int)s.contacts[s.current].lines.size()-1;s.scroll=std::clamp(s.scroll+(GET_WHEEL_DELTA_WPARAM(wp)>0?1:-1),0,std::max(0,max));InvalidateRect(w,nullptr,FALSE);}return 0;
 case WM_TIMER:poll(s);return 0;
 case WM_APP+42:{
  if(lp!=WM_LBUTTONUP && lp!=WM_RBUTTONUP)return 0;
  bool exit=false;
  if(lp==WM_RBUTTONUP){auto menu=CreatePopupMenu();AppendMenuW(menu,MF_STRING,1,L"Открыть Aegis");AppendMenuW(menu,MF_STRING,2,L"Завершить Aegis");POINT pt{};GetCursorPos(&pt);SetForegroundWindow(w);auto choice=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_RIGHTBUTTON,pt.x,pt.y,0,w,nullptr);DestroyMenu(menu);if(!choice)return 0;exit=choice==2;}
  NOTIFYICONDATAW ni{sizeof(ni)};ni.hWnd=w;ni.uID=1;Shell_NotifyIconW(NIM_DELETE,&ni);s.inTray=false;
  if(exit){aegis::net::call("stop");DestroyWindow(w);return 0;}
  ShowWindow(w,SW_RESTORE);SetForegroundWindow(w);SetFocus(ctl(s,PIN));SetTimer(w,1,250,nullptr);return 0;
 }
 case WM_CLOSE:
  if(!s.inTray&&((s.unlocked&&s.primary)||s.background)){
    NOTIFYICONDATAW ni{sizeof(ni)};ni.hWnd=w;ni.uID=1;ni.uFlags=NIF_ICON|NIF_TIP|NIF_MESSAGE;ni.uCallbackMessage=WM_APP+42;ni.hIcon=LoadIconW(nullptr,IDI_APPLICATION);lstrcpynW(ni.szTip,L"Aegis · фоновая доставка",128);
    if(Shell_NotifyIconW(NIM_ADD,&ni)){if(s.unlocked)lock(s,true);s.inTray=true;ShowWindow(w,SW_HIDE);SetTimer(w,1,5000,nullptr);return 0;}
  }
  if(s.opening.valid()){s.opening.wait();s.opening.get();}if(s.finding.valid())s.finding.wait();if(s.sending.valid())s.sending.wait();aegis::net::call("stop");DestroyWindow(w);return 0;
 case WM_DESTROY:PostQuitMessage(0);return 0;
 default:return DefWindowProcW(w,m,wp,lp);}
}
} // namespace
int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show) {
    harden_process();
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if(argv && argc==3 && std::wstring_view(argv[1])==L"--inbox-boot"){auto path=std::filesystem::absolute(argv[2]);LocalFree(argv);return entry::inbox_worker(path,false);}
    if(argv && argc==3 && std::wstring_view(argv[1])==L"--background"){
        auto path=std::filesystem::absolute(argv[2]); LocalFree(argv);return entry::mail_worker(path);
    }
    if (argv == nullptr || argc > 2) {
        MessageBoxW(nullptr, L"Usage: aegis-gui.exe <profile.aegis>", L"Aegis", MB_OK | MB_ICONERROR);
        if (argv != nullptr) LocalFree(argv);
        return 2;
    }
    auto state = std::make_unique<WindowState>();
    if (argc == 2) state->vault_path = std::filesystem::path(argv[1]);
    else {
        PWSTR base{};
        if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData,0,nullptr,&base))) { LocalFree(argv); return 1; }
        state->vault_path = std::filesystem::path(base) / L"Aegis" / L"profile.aegis";
        CoTaskMemFree(base);
    }
    LocalFree(argv);
    try { entry::enable_background(std::filesystem::absolute(state->vault_path)); }
    catch(const std::exception&) { entry::message(L"Не удалось включить автозапуск. Ответ можно проверить в Aegis."); }
    if (!entry::startup(state->vault_path)) return 0;

    INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_STANDARD_CLASSES|ICC_PROGRESS_CLASS};
    InitCommonControlsEx(&controls);
    WNDCLASSEXW window_class{sizeof(window_class)};
    window_class.lpfnWndProc = window_proc;
    window_class.hInstance = instance;
    window_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    window_class.lpszClassName = L"AegisNativeWindow";
    window_class.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    if (RegisterClassExW(&window_class) == 0) return 1;

    HWND window = CreateWindowExW(0, window_class.lpszClassName, L"Aegis",
                                  WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT,
                                  920, 660, nullptr, nullptr, instance, state.get());
    if (window == nullptr) return 1;
    ShowWindow(window, show);
    UpdateWindow(window);

    MSG message{};
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        if(message.message==WM_KEYDOWN && message.wParam==VK_RETURN){
            int id=GetDlgCtrlID(GetFocus());if(id==PIN||id==QUERY||id==BODY){SendMessageW(window,WM_COMMAND,id==PIN?ENTER:id==QUERY?FIND:SEND,0);continue;}
        }
        if(IsDialogMessageW(window,&message))continue;
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    return static_cast<int>(message.wParam);
}
