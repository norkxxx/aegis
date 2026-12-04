#include "admin_control.hpp"
#include "entry.hpp"
#include "aegis/control.hpp"
#include "aegis/codec.hpp"
#include "aegis/vault.hpp"
#include <openssl/crypto.h>

using namespace aegis;
namespace admin_control {
namespace {
std::wstring wide(const std::string& value) { return {value.begin(),value.end()}; }
Bytes pick_root() {
    auto path = entry::file(L"Открытый ключ доверенного Admin Root");
    if (path.empty()) return {};
    return unarmor("ADMIN PUBLIC KEY",as_string(presence::read_small(path)));
}
}
void request(const presence::Receipt& row, const Bytes& service, const std::filesystem::path& cache) {
    try {
        auto prompt = L"Заблокировать установку " + wide(row.device) + (row.mirror ? L" (зеркало)" : L" (основное устройство)")
                    + L"?\nКлюч установки: " + wide(hex(row.device_key));
        if (entry::choose(prompt.c_str(),L"Подписать блокировку",L"Отмена") != 0) return;
        auto root = pick_root();
        if (root.empty()) return;
        auto grant = entry::file(L"Разрешение оператора блокировки (.grant)");
        if (grant.empty()) return;
        auto vault = entry::file(L"Хранилище ключа оператора");
        if (vault.empty()) return;
        auto pass = entry::input(L"Пароль оператора",true);
        if (!pass) return;
        struct Wipe { std::string& value; ~Wipe() { OPENSSL_cleanse(value.data(),value.size()); } } wipe{*pass};
        auto fields = Vault::open(vault,*pass);
        struct Erase { RecordMap& fields; ~Erase() { for (auto& i : fields) crypto::wipe(i.second); } } erase{fields};
        auto command = control::make_command(row,service,presence::read_small(grant),root,fields);
        auto name = hex(crypto::sha256(command)) + ".command";
        atomic_write(cache / "commands" / name,command);
        entry::message(L"Подписано. Доставку и получение квитанций выполняет aegis-operator watch для каталога commands.");
    } catch (const std::exception&) { entry::message(L"Подпись не выполнена. Проверьте пароль, разрешение и корневой ключ."); }
}
void audit(const Bytes& service) {
    try {
        auto root = pick_root();
        if (root.empty()) return;
        auto path = entry::file(L"Подписанный журнал команды (.audit)");
        if (path.empty()) return;
        auto j = control::verify_journal(presence::read_small(path),root,service);
        auto c = control::check_command(j.command,root,service);
        auto details = L"Установка " + wide(c.device) + L"\nКлюч: " + wide(hex(c.device_key)) +
            L"\nОператор: " + wide(hex(c.operator_key)) + L"\n";
        details += L"Подпись постановки в очередь проверена.";
        if (j.stage == control::Stage::cancelled) details += L"\nОтменено до выдачи устройству.";
        if (j.stage == control::Stage::offered || j.stage == control::Stage::applied)
            details += L"\nСлужба разрешила выдачу.";
        if (j.stage == control::Stage::applied) details += L"\nУстройство подписало подтверждение блокировки.";
        entry::message(details.c_str());
    } catch (const std::exception&) { entry::message(L"Журнал не прошёл проверку подписей."); }
}
}
