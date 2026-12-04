#pragma once
#include <algorithm>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace admin_table {
struct Record {
    std::string key, revision, device, name, signer, nameHash;
    std::int64_t created{};
    bool issued{}, revoked{}, valid{}, archived{};
};
struct Row {
    Record record;
    std::wstring status;
    bool actionable{};
};
struct Tables { std::vector<Row> requests, devices; };

inline Tables project(const std::map<std::string, Record>& records) {
    Tables tables;
    std::map<std::string, std::size_t> byDevice;
    for (const auto& [key, r] : records) {
        if (!r.issued) continue;
        byDevice[r.device] = tables.devices.size();
        tables.devices.push_back({r, !r.valid ? L"Ошибка проверки" :
            (r.revoked ? L"Отозван" : L"Выдан"), r.valid && !r.revoked});
    }
    for (const auto& [key, r] : records) {
        if (r.issued) continue;
        auto at = byDevice.find(r.device);
        if (!r.valid || at == byDevice.end()) {
            tables.requests.push_back({r, r.valid ? L"Ожидает" : L"Ошибка проверки", r.valid});
            continue;
        }
        auto& device = tables.devices[at->second].record;
        if (!device.valid) {
            tables.requests.push_back({r, L"Проверьте сертификат", false});
            continue;
        }
        bool matches = (device.revoked || r.signer == device.signer) &&
            (device.nameHash.empty() || r.nameHash == device.nameHash);
        if (matches && !device.archived && (device.name.empty() || r.created < device.created)) {
            device.name = r.name;
            device.created = r.created;
        }
        if (!device.revoked && device.nameHash.empty() && matches)
            tables.requests.push_back({r, L"Закрепить имя", true});
        else if (!matches && !device.revoked)
            tables.requests.push_back({r, L"Данные отличаются", false});
    }
    std::stable_sort(tables.requests.begin(), tables.requests.end(), [](const Row& a, const Row& b) {
        return a.record.created > b.record.created;
    });
    return tables;
}
}
