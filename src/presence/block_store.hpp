#pragma once
#include "aegis/control.hpp"
#include <functional>

namespace aegis::presence {
// Caller holds the registry's exclusive flock for the entire transaction.
struct BlockStore {
    std::filesystem::path directory;
    Bytes root, service;
    std::function<Bytes(const Bytes&)> sign;
    Bytes submit(const Bytes& command);
    Bytes pending(const Receipt& row, const Bytes& question);
    Bytes accept_ack(const Bytes& ack);
private:
    std::filesystem::path active(const Bytes& device) const;
    std::filesystem::path history(const Bytes& command) const;
    control::Journal load(const std::filesystem::path& path, const Bytes& device) const;
    void append(const std::filesystem::path& path, control::Journal& j, control::Stage stage);
    bool authorized(const Bytes& packet) const;
    void cancel_revoked(const std::filesystem::path& path, control::Journal& j);
};
}
