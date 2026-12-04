#include "entry.hpp"
#include "mail_worker.hpp"
#include "aegis/delivery.hpp"
#include "../admin_route.hpp"
#include "aegis/enrollment.hpp"
#include "aegis/codec.hpp"
#include "aegis/presence.hpp"
#include "aegis/vault.hpp"
#include <openssl/crypto.h>

namespace entry {
namespace {
struct Secret {
    std::optional<std::string> text;
    ~Secret() { if (text) OPENSSL_cleanse(text->data(),text->size()); }
};
std::string read(const std::filesystem::path& p) { return aegis::as_string(aegis::presence::read_small(p)); }
bool wait_for_mail(const std::filesystem::path& vault) {
    for (;;) {
        auto state=aegis::delivery::status(vault);
        if(state=="ready" || state=="active" || state=="ack")return true;
        if(state=="rename"){message(L"Имя уже занято. Выберите регистрацию, введите другое имя и прежний PIN.");return false;}
        if(!mail_step(vault))return false;
        if(aegis::delivery::status(vault)==state && !delivery_wait(20))return false;
    }
}
}

bool startup(const std::filesystem::path& vault) {
    using namespace aegis;
    for (;;) {
        try {
            if(!Vault::blocked_ack(vault).empty()){message(L"Профиль заблокирован.");return false;}
            auto state=delivery::status(vault);
            if(std::filesystem::exists(vault) && (state=="active" || state=="ready" || state=="ack"))return true;
            auto choice=choose(L"Aegis",L"Войти",L"Регистрация");
            if(choice<0)return false;
            if(choice==0){
                if(!std::filesystem::exists(vault)){message(L"Сначала зарегистрируйте это устройство.");continue;}
                auto option=choose(L"Вход",L"Проверить ответ",L"Войти по PIN",L"Войти с файлом сертификата");
                if(option<0)continue;
                if(option==1)return true;
                if(option==2){
                    auto cert=file(L"Сертификат этой установки");if(cert.empty())continue;
                    auto key=file(L"Доверенный admin.pub");if(key.empty())continue;
                    Secret pin{input(L"PIN",true)};if(!pin.text)continue;
                    enrollment::import(vault,*pin.text,read(cert),unarmor("ADMIN PUBLIC KEY",read(key)));
                    delivery::mark_active(vault);return true;
                }
                if(state.empty()){
                    Secret pin{input(L"PIN этой установки",true)};if(!pin.text)continue;
                    delivery::begin(vault,*pin.text,{});
                }
            }else{
                auto name=input(L"Имя"); if(!name || name->empty())continue;
                Secret pin{input(L"PIN из 4 или 6 цифр",true)};if(!pin.text)continue;
                delivery::begin(vault,*pin.text,*name);
            }
            if(wait_for_mail(vault))return true;
        }catch(const std::exception& e){
            std::string_view detail(e.what());
            if(detail.starts_with("GitHub") || detail.starts_with("Имя") || detail.starts_with("Недопустимый")){
                auto text=std::filesystem::u8path(detail.begin(),detail.end()).wstring();
                message(text.c_str());
            }else message(L"Проверьте имя и PIN. Сохранённая заявка доступна через «Войти → Проверить ответ».");
        }
    }
}

bool admin_startup() {
    using namespace aegis;
    for (;;) {
        int action = choose(L"Aegis Admin",L"Устройства в сети",L"Сертификаты и маршруты",L"Создать корень");
        if (action < 0) return false;
        if (action == 0) return true;
        try {
            if (action == 2) {
                auto vault = file(L"Создать новый офлайн-контейнер администратора",true,L"admin.aegis");
                if (vault.empty()) continue;
                auto pub = file(L"Экспорт публичного доверенного ключа",true,L"admin.pub");
                if (pub.empty()) continue;
                if (vault == pub || std::filesystem::exists(pub) || std::filesystem::exists(vault))
                    throw Error("select two unused paths");
                Secret pass{input(L"Новый пароль администратора (минимум 12 символов)",true)};
                Secret confirm{input(L"Повторите пароль администратора",true)};
                if (!pass.text || pass.text->size()<12 || pass.text != confirm.text) throw Error("invalid passphrase");
                auto keys = crypto::generate_ed25519();
                RecordMap r{{"role",as_bytes("admin")},{"admin_signing_public",keys.public_key},
                            {"admin_signing_private",std::move(keys.private_key)}};
                try { Vault::create(vault,*pass.text,r); }
                catch (...) { crypto::wipe(r.at("admin_signing_private")); throw; }
                crypto::wipe(r.at("admin_signing_private"));
                atomic_write_text(pub,armor("ADMIN PUBLIC KEY",keys.public_key));
                message(L"Корень создан. Установите admin.pub на почтовом сервере.");
                continue;
            }
            auto document = choose(L"Документы установки",L"Выдать сертификат",L"Выдать маршрут Android");
            if (document < 0) continue;
            if (document == 1) {
                auto cert = file(L"Действующий сертификат основного устройства аккаунта");
                if (cert.empty()) continue;
                auto pem = file(L"Доверенный TLS-сертификат службы присутствия");
                if (pem.empty()) continue;
                auto host = input(L"Имя или IPv4-адрес службы присутствия");
                if (!host) continue;
                auto port = input(L"TCP-порт службы присутствия");
                if (!port) continue;
                auto root = file(L"Офлайн-контейнер администратора");
                if (root.empty()) continue;
                auto out = file(L"Сохранить подписанный маршрут",true,L"account.route");
                if (out.empty()) continue;
                Secret pass{input(L"Пароль администратора",true)};
                if (!pass.text) continue;
                issue_android_route(root,*pass.text,cert,*host,*port,pem,out);
                message(L"Маршрут Android выпущен. Передайте файл пользователю.");
                continue;
            }
            auto req = file(L"Импортировать REG_NEW.txt из письма");
            if (req.empty()) continue;
            auto text = read(req);
            auto r = deserialize_enrollment_request(unarmor("ENROLLMENT REQUEST",text));
            std::wstring id(r.device_id.begin(),r.device_id.end());
            if (choose((L"Выдать сертификат установке " + id + L"?").c_str(),L"Выдать",L"Отмена") != 0) continue;
            auto vault = file(L"Открыть офлайн-контейнер администратора");
            if (vault.empty()) continue;
            Secret pass{input(L"Пароль администратора",true)};
            if (!pass.text) continue;
            auto out = file(L"Сохранить новый сертификат для ответа",true,L"activation.asc");
            if (out.empty()) continue;
            enrollment::issue(vault,*pass.text,text,out);
            message(L"Сертификат выпущен. Приложите его к ответу на REG_NEW.");
        } catch (const std::exception&) { message(L"Не удалось выполнить операцию. Проверьте подпись, пароль и путь нового файла."); }
    }
}
}
