#pragma once
#include "entry.hpp"
namespace entry {
void enable_background(const std::filesystem::path& vault);
int mail_worker(const std::filesystem::path& vault);
int inbox_worker(const std::filesystem::path& vault,bool interactive);
bool mail_step(const std::filesystem::path& vault);
}
