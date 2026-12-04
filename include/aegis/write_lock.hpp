#pragma once
#include "aegis/common.hpp"
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif

namespace aegis {
class WriteLock {
#ifdef _WIN32
    HANDLE file_;
    OVERLAPPED region_{};
#else
    int fd_;
#endif
public:
    explicit WriteLock(std::filesystem::path path) {
        if (path.has_parent_path()) std::filesystem::create_directories(path.parent_path());
        path += ".write-lock";
#ifdef _WIN32
        file_ = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file_ == INVALID_HANDLE_VALUE) throw Error("cannot open vault lock");
        if (!LockFileEx(file_, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &region_)) {
            CloseHandle(file_); throw Error("cannot acquire vault lock");
        }
#else
        fd_ = ::open(path.c_str(), O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_RDWR, 0600);
        if (fd_ < 0) throw Error("cannot open vault lock");
        if (flock(fd_, LOCK_EX) != 0) { close(fd_); throw Error("cannot acquire vault lock"); }
#endif
    }
    WriteLock(const WriteLock&) = delete;
    ~WriteLock() {
#ifdef _WIN32
        CloseHandle(file_);
#else
        close(fd_);
#endif
    }
};

} // namespace aegis
