#include "roster.hpp"
#include "git_admin_win.hpp"
#include "admin_control.hpp"
#include "entry.hpp"
#include <windows.h>
#include <commdlg.h>
#include <shlobj.h>
#include <shellapi.h>
#include <ctime>

using namespace aegis::presence;
namespace {
aegis::Bytes service_key;
std::filesystem::path directory;
std::wstring ascii(const std::string& value) { return {value.begin(), value.end()}; }
std::wstring utc(std::int64_t seconds) {
    const auto epoch = static_cast<std::time_t>(seconds);
    std::tm time{};
    wchar_t result[30]{};
    if (gmtime_s(&time, &epoch) != 0 || !wcsftime(result, 30, L"%Y-%m-%d %H:%M:%SZ", &time)) return L"?";
    return result;
}
std::vector<Receipt> displayed;
void refresh(HWND text) {
    try {
        auto n = SendMessageW(text,LB_GETCURSEL,0,0);
        auto selected = n >= 0 && static_cast<size_t>(n) < displayed.size()
            ? displayed[static_cast<size_t>(n)].device_key : aegis::Bytes{};
        displayed = roster(directory, service_key);
        SendMessageW(text,LB_RESETCONTENT,0,0);
        for (const auto& row : displayed) {
            std::wstring out = ascii(row.account) + L"    " + ascii(row.device) + (row.mirror ? L"    Mirror    " : L"    Primary    ");
            out += fresh(row, aegis::unix_time()) ? L"На связи    " : L"Нет свежего ответа    ";
            out += utc(row.seen);
            auto index = SendMessageW(text,LB_ADDSTRING,0,reinterpret_cast<LPARAM>(out.c_str()));
            if (row.device_key == selected) SendMessageW(text,LB_SETCURSEL,index,0);
        }
    } catch (const std::exception&) {
        displayed.clear();
        SendMessageW(text,LB_RESETCONTENT,0,0);
        SendMessageW(text,LB_ADDSTRING,0,reinterpret_cast<LPARAM>(L"Ошибка подписи или чтения реестра"));
    }
}
LRESULT CALLBACK procedure(HWND window, UINT msg, WPARAM w, LPARAM l) {
    switch (msg) {
    case WM_CREATE: {
        CreateWindowW(L"BUTTON",L"Блокировать установку",WS_CHILD | WS_VISIBLE,4,4,205,32,
                      window,reinterpret_cast<HMENU>(2),nullptr,nullptr);
        CreateWindowW(L"BUTTON",L"Проверить журнал",WS_CHILD | WS_VISIBLE,216,4,170,32,
                      window,reinterpret_cast<HMENU>(3),nullptr,nullptr);
        HWND view = CreateWindowW(L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | LBS_NOTIFY, 0, 0, 0, 0, window, reinterpret_cast<HMENU>(1), nullptr, nullptr);
        if (!view) return -1;
        SendMessageW(view, WM_SETFONT, reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)), TRUE);
        refresh(view);
        SetTimer(window, 1, 5000, nullptr);
        return 0;
    }
    case WM_COMMAND:
        if (LOWORD(w) == 2 && HIWORD(w) == BN_CLICKED) {
            auto n = SendMessageW(GetDlgItem(window,1),LB_GETCURSEL,0,0);
            if (n >= 0 && static_cast<size_t>(n) < displayed.size()) {
                auto target = displayed[static_cast<size_t>(n)];
                admin_control::request(target,service_key,directory);
            }
        } else if (LOWORD(w) == 3 && HIWORD(w) == BN_CLICKED) admin_control::audit(service_key);
        return 0;
    case WM_SIZE: MoveWindow(GetDlgItem(window, 1), 0, 42, LOWORD(l), HIWORD(l)>42 ? HIWORD(l)-42 : 0, TRUE); return 0;
    case WM_TIMER: refresh(GetDlgItem(window, 1)); return 0;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    default: return DefWindowProcW(window, msg, w, l);
    }
}
}
int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    int count{};
    auto args = CommandLineToArgvW(GetCommandLineW(), &count);
    if (!args) return 1;
    std::filesystem::path cert;
    if (count == 3) { cert = args[1]; directory = args[2]; }
    LocalFree(args);
    if (count != 1 && count != 3) return 2;
    if (count == 1) {
        int hub=git_admin(instance,show);if(hub!=42)return hub;
        if (!entry::admin_startup()) return 0;
        wchar_t file[MAX_PATH]{}, folder[MAX_PATH]{};
        OPENFILENAMEW dialog{};
        dialog.lStructSize = sizeof(dialog);
        dialog.lpstrTitle = L"Доверенный сертификат службы";
        dialog.lpstrFile = file;
        dialog.nMaxFile = MAX_PATH;
        dialog.Flags = OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;
        if (!GetOpenFileNameW(&dialog)) return 0;
        cert = file;
        BROWSEINFOW browse{};
        browse.lpszTitle = L"Каталог присутствия";
        browse.ulFlags = BIF_RETURNONLYFSDIRS;
        auto id = SHBrowseForFolderW(&browse);
        if (!id) return 0;
        auto ok = SHGetPathFromIDListW(id, folder);
        CoTaskMemFree(id);
        if (!ok) return 1;
        directory = folder;
    }
    try { service_key = service_public(load_certificate(cert).get()); }
    catch (const std::exception&) { MessageBoxW(nullptr, L"Некорректный сертификат службы", L"Aegis Admin", MB_ICONERROR); return 1; }
    WNDCLASSW cls{};
    cls.lpfnWndProc = procedure;
    cls.hInstance = instance;
    cls.lpszClassName = L"AegisAdminRoster";
    cls.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    if (!RegisterClassW(&cls)) return 1;
    HWND window = CreateWindowW(cls.lpszClassName, L"Aegis Admin · Устройства", WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 940, 440, nullptr, nullptr, instance, nullptr);
    if (!window) return 1;
    ShowWindow(window, show);
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    return 0;
}
