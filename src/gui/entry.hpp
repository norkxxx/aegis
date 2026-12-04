#pragma once
#include "aegis/common.hpp"
#include <optional>

namespace entry {
std::optional<std::string> input(const wchar_t* prompt, bool secret = false);
std::filesystem::path file(const wchar_t* prompt, bool save = false, const wchar_t* default_name = L"");
void message(const wchar_t* text);
int choose(const wchar_t* title, const wchar_t* first, const wchar_t* second, const wchar_t* third = nullptr);
bool startup(const std::filesystem::path& vault);
bool admin_startup();
void start_registration_network();
std::string post(std::string_view operation, std::string_view data);
bool delivery_wait(unsigned seconds);
}
