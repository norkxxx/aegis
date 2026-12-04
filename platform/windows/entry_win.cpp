#include "entry.hpp"
#include "surface.hpp"
#include <windows.h>
#include <commdlg.h>
#include <array>
namespace entry {
bool delivery_wait(unsigned seconds) {
    HWND notice=CreateWindowW(L"STATIC",L"Ожидание сертификата. Закройте окно, чтобы продолжить позже.",
        WS_OVERLAPPEDWINDOW|WS_VISIBLE, CW_USEDEFAULT,CW_USEDEFAULT,560,130,nullptr,nullptr,GetModuleHandleW(nullptr),nullptr);
    if (!notice) return false;
    for(unsigned i=0;i<seconds*10;++i) {
        MSG m{};
        while(PeekMessageW(&m,nullptr,0,0,PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        if(!IsWindow(notice)) return false;
        Sleep(100);
    }
    DestroyWindow(notice);
    return true;
}
namespace {
struct Data { const wchar_t* prompt; bool secret; const wchar_t* a; const wchar_t* b; const wchar_t* c; std::wstring result; };
INT_PTR CALLBACK dialog(HWND w, UINT msg, WPARAM wp, LPARAM lp) {
    auto* d = reinterpret_cast<Data*>(GetWindowLongPtrW(w,DWLP_USER));
    if(msg==WM_CTLCOLORDLG || msg==WM_CTLCOLORSTATIC || msg==WM_CTLCOLOREDIT){
        static HBRUSH bg=CreateSolidBrush(RGB(7,17,13)), panel=CreateSolidBrush(RGB(16,30,23));
        auto dc=reinterpret_cast<HDC>(wp);bool field=msg==WM_CTLCOLOREDIT;
        SetBkColor(dc,field?RGB(16,30,23):RGB(7,17,13));SetTextColor(dc,RGB(187,246,129));
        return reinterpret_cast<INT_PTR>(field?panel:bg);
    }
    if(msg==WM_DRAWITEM){
        auto& item=*reinterpret_cast<DRAWITEMSTRUCT*>(lp);
        surface::drawButton(item,reinterpret_cast<HFONT>(SendMessageW(item.hwndItem,WM_GETFONT,0,0)),item.CtlID==IDOK||item.CtlID==410);
        return TRUE;
    }
    if (msg == WM_INITDIALOG) {
        d = reinterpret_cast<Data*>(lp);
        SetWindowLongPtrW(w,DWLP_USER,lp);
        SetWindowDisplayAffinity(w,WDA_EXCLUDEFROMCAPTURE);
        SetDlgItemTextW(w,401,d->prompt);
        for(int id : {IDOK,IDCANCEL,410,411,412})if(auto b=GetDlgItem(w,id)){
            SendMessageW(b,BM_SETSTYLE,BS_OWNERDRAW,TRUE);
            if(id==IDCANCEL)SetWindowTextW(b,L"Отмена");
        }
        if (d->a) {
            SetDlgItemTextW(w,410,d->a);
            SetDlgItemTextW(w,411,d->b);
            if (d->c) SetDlgItemTextW(w,412,d->c); else ShowWindow(GetDlgItem(w,412),SW_HIDE);
        } else {
            SendDlgItemMessageW(w,402,EM_SETLIMITTEXT,254,0);
            if (d->secret) SendDlgItemMessageW(w,402,EM_SETPASSWORDCHAR,0x2022,0);
        }
        return TRUE;
    }
    if (msg == WM_COMMAND) {
        int id = LOWORD(wp);
        if (id==IDOK && d && !d->a) {
            wchar_t buf[256]{};
            GetDlgItemTextW(w,402,buf,256);
            d->result=buf;
            SecureZeroMemory(buf,sizeof(buf));
            SetDlgItemTextW(w,402,L"");
        } else if (id!=IDCANCEL && (id<410 || id>412)) return FALSE;
        EndDialog(w,id);
        return TRUE;
    }
    if (msg==WM_CLOSE) { EndDialog(w,IDCANCEL); return TRUE; }
    return FALSE;
}
}
std::optional<std::string> input(const wchar_t* prompt, bool secret) {
    Data d{prompt,secret,nullptr,nullptr,nullptr,{}};
    if (DialogBoxParamW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(301),nullptr,dialog,reinterpret_cast<LPARAM>(&d))!=IDOK) return {};
    int n = WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,d.result.data(),int(d.result.size()),nullptr,0,nullptr,nullptr);
    std::string out(static_cast<size_t>(n),'\0');
    WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,d.result.data(),int(d.result.size()),out.data(),n,nullptr,nullptr);
    SecureZeroMemory(d.result.data(),d.result.size()*sizeof(wchar_t));
    return out;
}
std::filesystem::path file(const wchar_t* prompt, bool save, const wchar_t* name) {
    std::array<wchar_t,4096> buf{};
    lstrcpynW(buf.data(),name,int(buf.size()));
    OPENFILENAMEW f{};
    f.lStructSize=sizeof(f); f.lpstrFile=buf.data(); f.nMaxFile=static_cast<DWORD>(buf.size()); f.lpstrTitle=prompt;
    f.Flags=OFN_NOCHANGEDIR|(save?OFN_OVERWRITEPROMPT:OFN_FILEMUSTEXIST);
    return (save?GetSaveFileNameW(&f):GetOpenFileNameW(&f)) ? std::filesystem::path(buf.data()) : std::filesystem::path();
}
void message(const wchar_t* value) { MessageBoxW(nullptr,value,L"Aegis",MB_OK); }
int choose(const wchar_t* title, const wchar_t* a, const wchar_t* b, const wchar_t* c) {
    Data d{title,false,a,b,c,{}};
    auto id=DialogBoxParamW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(302),nullptr,dialog,reinterpret_cast<LPARAM>(&d));
    return id>=410 && id<=412 ? int(id-410) : -1;
}
}

namespace entry {
void enable_background(const std::filesystem::path& vault){
    std::wstring exe(32768,L'\0');
    auto n=GetModuleFileNameW(nullptr,exe.data(),static_cast<DWORD>(exe.size()));
    if(!n||n>=exe.size())throw aegis::Error("program path");exe.resize(n);
    auto cmd=L"\""+exe+L"\" --background \""+vault.wstring()+L"\"";
    HKEY run{};
    if(RegCreateKeyExW(HKEY_CURRENT_USER,L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",0,nullptr,0,KEY_SET_VALUE,nullptr,&run,nullptr)!=ERROR_SUCCESS)
        throw aegis::Error("startup registration");
    auto result=RegSetValueExW(run,L"Aegis",0,REG_SZ,reinterpret_cast<const BYTE*>(cmd.c_str()),static_cast<DWORD>((cmd.size()+1)*sizeof(wchar_t)));
    RegCloseKey(run);
    STARTUPINFOW si{};si.cb=sizeof(si); PROCESS_INFORMATION pi{};
    if(result!=ERROR_SUCCESS||!CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,nullptr,&si,&pi)) throw aegis::Error("background launch");
    CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
}
}
