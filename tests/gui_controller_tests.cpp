#include "ui_controller.hpp"
#include "aegis/control.hpp"
#include <QTimer>

#include "aegis/identity.hpp"
#include "aegis/codec.hpp"
#include "aegis/vault.hpp"
#include "aegis/enrollment.hpp"

#include <QCoreApplication>

#include <filesystem>
#include <iostream>

int main(int argc, char* argv[]) {
    QCoreApplication application(argc, argv);
    try {
        const auto temporary = std::filesystem::temp_directory_path() /
                               ("aegis-gui-controller-" +
                                aegis::hex(aegis::crypto::random(8)));
        std::filesystem::create_directories(temporary);
        const auto vault_path = temporary / "profile.aegis";
        const auto identity = aegis::DeviceIdentity::generate();
        const aegis::RecordMap records{
            {"role", aegis::as_bytes("primary")},
            {"status", aegis::as_bytes("pending-activation")},
            {"identity", aegis::serialize_identity_secret(identity)},
            {"alias", aegis::as_bytes("alice")},
        };
        aegis::Vault::create(vault_path, "123456", records,
                             aegis::crypto::Argon2Params{2, 8192, 1});

        UiController controller(vault_path);
        if (controller.unlock(QStringLiteral("654321")) || controller.error().isEmpty()) {
            throw aegis::Error("wrong PIN was accepted");
        }
        if (controller.unlock(QStringLiteral("123456"))) throw aegis::Error("pending profile opened");
        auto issuer = aegis::crypto::generate_ed25519();
        auto cert = aegis::issue_activation(aegis::make_enrollment_request(identity,"alice"),issuer);
        aegis::enrollment::import(vault_path,"123456",aegis::armor("ACTIVATION CERTIFICATE",aegis::serialize(cert)),issuer.public_key);
        if (!controller.unlock(QStringLiteral("123456")) || !controller.unlocked() ||
            controller.role() != QStringLiteral("primary") ||
            controller.deviceId() != QString::fromStdString(identity.device_id)) {
            throw aegis::Error("GUI controller did not expose verified vault state");
        }
        controller.lock();
        if (controller.unlocked() || !controller.deviceId().isEmpty()) {
            throw aegis::Error("GUI controller lock did not clear public state");
        }
        if (!controller.unlock(QStringLiteral("123456"))) throw aegis::Error("profile could not reopen");
        auto body = aegis::control::ack_body(aegis::as_bytes("GUI fixture"),identity.signing.public_key);
        auto ack = aegis::presence::signed_object(body,aegis::crypto::ed25519_sign(identity.signing.private_key,body));
        aegis::Vault::block(vault_path,"123456",identity.signing.public_key,ack);
        QTimer::singleShot(1500,&application,&QCoreApplication::quit);
        application.exec();
        if (controller.unlocked() || !controller.deviceId().isEmpty() || controller.unlock(QStringLiteral("123456")))
            throw aegis::Error("remote block did not close the active session");
        std::filesystem::remove_all(temporary);
        std::cout << "Aegis GUI controller tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
