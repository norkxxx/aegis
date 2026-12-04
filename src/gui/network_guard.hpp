#pragma once

namespace aegis::gui {

// Blocks creation of IPv4/IPv6 sockets in the native UI process where the OS
// provides a reliable mechanism. AF_UNIX remains available for the display
// server and future authenticated local IPC.
bool install_network_guard() noexcept;

} // namespace aegis::gui

