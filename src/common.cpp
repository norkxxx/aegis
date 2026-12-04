#include "aegis/common.hpp"

#include "aegis/crypto.hpp"

#include <cerrno>
#include <chrono>
#include <cstring>
#include <fstream>
#include <limits>
#include <system_error>
#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace aegis {
namespace {

#if defined(_WIN32)
void write_all(const HANDLE file, std::span<const Byte> data) {
    std::size_t offset = 0;
    while (offset < data.size()) {
        const auto remaining = data.size() - offset;
        const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(remaining, 1U << 30U));
        DWORD written = 0;
        if (WriteFile(file, data.data() + offset, chunk, &written, nullptr) == 0 || written == 0) {
            throw Error("WriteFile failed: " + std::to_string(GetLastError()));
        }
        offset += written;
    }
}
#else
void write_all(const int fd, std::span<const Byte> data) {
    std::size_t offset = 0;
    while (offset < data.size()) {
        const auto remaining = data.size() - offset;
        const auto chunk = static_cast<std::size_t>(
            std::min<std::size_t>(remaining, static_cast<std::size_t>(std::numeric_limits<ssize_t>::max())));
        const ssize_t written = ::write(fd, data.data() + offset, chunk);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw Error("write failed: " + std::string(std::strerror(errno)));
        }
        offset += static_cast<std::size_t>(written);
    }
}
#endif

} // namespace

Bytes as_bytes(const std::string_view value) {
    return Bytes(reinterpret_cast<const Byte*>(value.data()),
                 reinterpret_cast<const Byte*>(value.data()) + value.size());
}

std::string as_string(const std::span<const Byte> value) {
    return std::string(reinterpret_cast<const char*>(value.data()), value.size());
}

std::int64_t unix_time() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

Bytes read_binary_file(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    if (!input) {
        throw Error("cannot open file: " + path.string());
    }
    const auto end = input.tellg();
    if (end < 0 || static_cast<std::uint64_t>(end) > 256ULL * 1024ULL * 1024ULL) {
        throw Error("invalid or oversized file: " + path.string());
    }
    Bytes data(static_cast<std::size_t>(end));
    input.seekg(0, std::ios::beg);
    if (!data.empty() && !input.read(reinterpret_cast<char*>(data.data()), end)) {
        throw Error("cannot read file: " + path.string());
    }
    return data;
}

std::string read_text_file(const std::filesystem::path& path) {
    return as_string(read_binary_file(path));
}

void atomic_write(const std::filesystem::path& path, const std::span<const Byte> data) {
    if (path.empty()) {
        throw Error("empty output path");
    }
    const auto parent = path.has_parent_path() ? path.parent_path() : std::filesystem::path(".");
    std::filesystem::create_directories(parent);

    const auto suffix = crypto::random(8);
    static constexpr char kHex[] = "0123456789abcdef";
    std::string token;
    token.reserve(suffix.size() * 2);
    for (const Byte value : suffix) {
        token.push_back(kHex[value >> 4U]);
        token.push_back(kHex[value & 0x0fU]);
    }
    const auto temporary = parent / (path.filename().string() + ".tmp." + token);
#if defined(_WIN32)
    const HANDLE file = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                    FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        throw Error("cannot create temporary file: " + std::to_string(GetLastError()));
    }
    bool closed = false;
    try {
        write_all(file, data);
        if (FlushFileBuffers(file) == 0) {
            throw Error("FlushFileBuffers failed: " + std::to_string(GetLastError()));
        }
        if (CloseHandle(file) == 0) {
            throw Error("CloseHandle failed: " + std::to_string(GetLastError()));
        }
        closed = true;
        if (MoveFileExW(temporary.c_str(), path.c_str(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) == 0) {
            throw Error("MoveFileExW failed: " + std::to_string(GetLastError()));
        }
    } catch (...) {
        if (!closed) {
            static_cast<void>(CloseHandle(file));
        }
        static_cast<void>(DeleteFileW(temporary.c_str()));
        throw;
    }
#else
    const int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
        throw Error("cannot create temporary file: " + std::string(std::strerror(errno)));
    }

    bool closed = false;
    try {
        write_all(fd, data);
        if (::fsync(fd) != 0) {
            throw Error("fsync failed: " + std::string(std::strerror(errno)));
        }
        if (::close(fd) != 0) {
            throw Error("close failed: " + std::string(std::strerror(errno)));
        }
        closed = true;
        std::filesystem::rename(temporary, path);

        const int directory_fd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (directory_fd < 0) throw Error("cannot open output directory for sync");
        const int synced = ::fsync(directory_fd);
        const int closed_directory = ::close(directory_fd);
        if (synced != 0 || closed_directory != 0) throw Error("cannot confirm durable directory write");
    } catch (...) {
        if (!closed) {
            static_cast<void>(::close(fd));
        }
        std::error_code ignored;
        std::filesystem::remove(temporary, ignored);
        throw;
    }
#endif
}

void atomic_write_text(const std::filesystem::path& path, const std::string_view data) {
    atomic_write(path, std::span<const Byte>(reinterpret_cast<const Byte*>(data.data()), data.size()));
}

} // namespace aegis

