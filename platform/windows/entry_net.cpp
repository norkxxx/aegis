#include "entry.hpp"
#include <windows.h>
#include <winhttp.h>
#include <memory>
#include <stdexcept>
#ifndef AEGIS_REG_HOST
#define AEGIS_REG_HOST L"register.aega"
#endif
namespace entry {
void start_registration_network() {}
std::string post(std::string_view op,std::string_view data) {
    if ((op!="/register" && op!="/pickup" && op!="/received") || data.size()>8192) throw std::runtime_error("request");
    using Handle=std::unique_ptr<void,decltype(&WinHttpCloseHandle)>;
    Handle session(WinHttpOpen(L"Aegis",WINHTTP_ACCESS_TYPE_NO_PROXY,nullptr,nullptr,0),WinHttpCloseHandle);
    if (!session) throw std::runtime_error("session");
    WinHttpSetTimeouts(session.get(),6000,6000,6000,6000);
    Handle conn(WinHttpConnect(session.get(),AEGIS_REG_HOST,443,0),WinHttpCloseHandle);
    std::wstring path(op.begin(),op.end());
    Handle req(conn ? WinHttpOpenRequest(conn.get(),L"POST",path.c_str(),nullptr,nullptr,nullptr,WINHTTP_FLAG_SECURE) : nullptr,WinHttpCloseHandle);
    DWORD no_redirect=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    if (!req || !WinHttpSetOption(req.get(),WINHTTP_OPTION_REDIRECT_POLICY,&no_redirect,sizeof(no_redirect)) ||
        !WinHttpSendRequest(req.get(),nullptr,0,const_cast<char*>(data.data()),DWORD(data.size()),DWORD(data.size()),0) ||
        !WinHttpReceiveResponse(req.get(),nullptr)) throw std::runtime_error("HTTPS unavailable");
    DWORD status{}, size=sizeof(status);
    if (!WinHttpQueryHeaders(req.get(),WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,nullptr,&status,&size,nullptr) ||
        (status!=200 && status!=202)) throw std::runtime_error("registration rejected");
    std::string result;
    char buf[1024]; DWORD n{};
    do { if (!WinHttpReadData(req.get(),buf,sizeof(buf),&n) || result.size()+n>8192) throw std::runtime_error("response");
        result.append(buf,n);
    } while(n);
    return result;
}
}
