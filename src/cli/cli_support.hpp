#pragma once

#include "aegis/common.hpp"

#include <iostream>
#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

namespace aegis::cli {

inline std::string read_secret(const std::string_view prompt) {
    std::cerr << prompt;
#if defined(_WIN32)
    const HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD previous = 0;
    const bool interactive = input != INVALID_HANDLE_VALUE && GetConsoleMode(input, &previous) != 0;
    if (interactive && SetConsoleMode(input, previous & ~ENABLE_ECHO_INPUT) == 0) {
        throw Error("cannot disable console echo");
    }
#else
    termios previous{};
    const bool interactive = ::isatty(STDIN_FILENO) == 1 && ::tcgetattr(STDIN_FILENO, &previous) == 0;
    if (interactive) {
        termios hidden = previous;
        hidden.c_lflag &= static_cast<tcflag_t>(~ECHO);
        if (::tcsetattr(STDIN_FILENO, TCSAFLUSH, &hidden) != 0) {
            throw Error("cannot disable terminal echo");
        }
    }
#endif
    std::string value;
    std::getline(std::cin, value);
    if (interactive) {
#if defined(_WIN32)
        static_cast<void>(SetConsoleMode(input, previous));
#else
        static_cast<void>(::tcsetattr(STDIN_FILENO, TCSAFLUSH, &previous));
#endif
        std::cerr << '\n';
    }
    if (!std::cin) {
        throw Error("cannot read credential");
    }
    return value;
}

inline std::string read_new_secret(const std::string_view first,
                                   const std::string_view second) {
    std::string value = read_secret(first);
    const std::string confirmation = read_secret(second);
    if (value != confirmation) {
        throw Error("credentials do not match");
    }
    return value;
}

inline const Bytes& record(const RecordMap& records, const std::string_view key) {
    const auto iterator = records.find(key);
    if (iterator == records.end()) {
        throw Error("vault record is missing: " + std::string(key));
    }
    return iterator->second;
}

inline std::string record_text(const RecordMap& records, const std::string_view key) {
    return as_string(record(records, key));
}

} // namespace aegis::cli

