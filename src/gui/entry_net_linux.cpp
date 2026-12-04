#include "entry.hpp"
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <signal.h>
#include <array>
#include <cerrno>
#include <stdexcept>

#ifndef AEGIS_REG_ORIGIN
#define AEGIS_REG_ORIGIN "https://register.aega"
#endif
namespace entry {
namespace {
int broker=-1;
std::string curl_post(const std::string& path, const std::string& data) {
    int input[2], output[2];
    if (pipe(input) || pipe(output)) throw std::runtime_error("pipe");
    auto pid=fork();
    if (pid<0) throw std::runtime_error("fork");
    if (!pid) {
        dup2(input[0],0); dup2(output[1],1);
        close(input[0]); close(input[1]); close(output[0]); close(output[1]);
        const auto url=std::string(AEGIS_REG_ORIGIN)+path;
        execl("/usr/bin/curl","curl","-q","--noproxy","*","--proto","=https","--max-time","8",
              "--max-filesize","8192","--tlsv1.3","--silent","--fail","--data-binary","@-",url.c_str(),nullptr);
        _exit(127);
    }
    close(input[0]); close(output[1]);
    size_t off=0;
    while (off<data.size()) {
        auto n=write(input[1],data.data()+off,data.size()-off);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) break;
        off+=static_cast<size_t>(n);
    }
    close(input[1]);
    std::string result;
    std::array<char,1024> buf{};
    for (;;) {
        auto n=read(output[0],buf.data(),buf.size());
        if (n<0 && errno==EINTR) continue;
        if (n<=0 || result.size()+static_cast<size_t>(n)>8192) break;
        result.append(buf.data(),static_cast<size_t>(n));
    }
    close(output[0]);
    int status{};
    while(waitpid(pid,&status,0)<0 && errno==EINTR) {}
    if (off!=data.size() || !WIFEXITED(status) || WEXITSTATUS(status)) throw std::runtime_error("HTTPS");
    return result;
}
}
void start_registration_network() {
    int pair[2];
    if (socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)) return;
    auto pid=fork();
    if (pid!=0) { close(pair[1]); if (pid<0) close(pair[0]); else broker=pair[0]; return; }
    close(pair[0]); signal(SIGPIPE,SIG_IGN);
    std::array<char,8208> packet{};
    for (;;) {
        auto n=recv(pair[1],packet.data(),packet.size(),MSG_TRUNC);
        if (n<=0) _exit(0);
        std::string result="!";
        try {
            if (static_cast<size_t>(n)>packet.size()) throw std::runtime_error("oversize");
            std::string req(packet.data(),static_cast<size_t>(n));
            auto cut=req.find('\n');
            auto path=req.substr(0,cut);
            if (cut==req.npos || (path!="/register" && path!="/pickup" && path!="/received")) throw std::runtime_error("route");
            result="+"+curl_post(path,req.substr(cut+1));
        } catch (...) {}
        if (send(pair[1],result.data(),result.size(),MSG_NOSIGNAL)<0) _exit(0);
    }
}
std::string post(std::string_view op,std::string_view data) {
    auto msg=std::string(op)+"\n"+std::string(data);
    if (broker<0 || data.size()>8192 || send(broker,msg.data(),msg.size(),MSG_NOSIGNAL)!=static_cast<ssize_t>(msg.size()))
        throw std::runtime_error("broker unavailable");
    std::array<char,8193> out{};
    auto n=recv(broker,out.data(),out.size(),MSG_TRUNC);
    if (n<1 || static_cast<size_t>(n)>out.size() || out[0]!='+') throw std::runtime_error("registration unavailable");
    return {out.data()+1,static_cast<size_t>(n-1)};
}
}
