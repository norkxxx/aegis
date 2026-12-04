#include "roster.hpp"
#include "aegis/codec.hpp"
#include <map>
namespace aegis::presence {
std::vector<Receipt> roster(const std::filesystem::path& directory, const Bytes& key) {
    std::map<std::string, Receipt> decoded;
    for (const auto& entry : std::filesystem::directory_iterator(directory)) {
        if (entry.path().extension() != ".seen") continue;
        if (decoded.size() >= 4096) throw Error("registry display limit reached");
        auto row = read_receipt(read_small(entry.path()), key);
        auto expected = hex(crypto::sha256(row.primary_key)) + (row.mirror ? ".mirror.seen" : ".primary.seen");
        if (entry.path().filename() != expected) throw Error("receipt filename mismatch");
        decoded.emplace(expected, std::move(row));
    }
    std::vector<Receipt> rows;
    for (const auto& [name, row] : decoded) {
        if (row.mirror) {
            const auto it = decoded.find(hex(crypto::sha256(row.primary_key)) + ".primary.seen");
            if (it == decoded.end() || it->second.linked_mirror != member(row.device, row.device_key)) continue;
        }
        rows.push_back(row);
    }
    return rows;
}
}
