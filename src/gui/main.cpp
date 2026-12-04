#include "ui_controller.hpp"
#include "network_guard.hpp"
#include "entry.hpp"
#include "mail_worker.hpp"
#include <QApplication>
#include <QStandardPaths>

#include <QGuiApplication>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickWindow>

#include <filesystem>
#include <iostream>

namespace {

void usage() {
    std::cerr << "Usage: aegis-gui <profile.aegis>\n";
}

} // namespace

int main(int argc, char* argv[]) {
    if(argc==3 && std::string_view(argv[1])=="--background")return entry::mail_worker(std::filesystem::absolute(argv[2]));
    entry::start_registration_network();
    QCoreApplication::setAttribute(Qt::AA_DisableSessionManager);
    QApplication application(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("Aegis"));
    QCoreApplication::setOrganizationName(QStringLiteral("Aegis"));
    QQuickWindow::setGraphicsApi(QSGRendererInterface::OpenGLRhi);

    if (argc > 2) {
        usage();
        return 2;
    }

    auto path = argc == 2 ? std::filesystem::path(argv[1]) :
        std::filesystem::path(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation).toStdString()) / "profile.aegis";
    try { entry::enable_background(std::filesystem::absolute(path)); }
    catch(const std::exception&) { entry::message(L"Не удалось включить автозапуск. Проверка ответа доступна в Aegis."); }
    if (!aegis::gui::install_network_guard()) {
        std::cerr << "fatal: cannot install UI network guard\n";
        return 1;
    }

    if (!entry::startup(path)) return 0;
    UiController controller{path};
    QQmlApplicationEngine engine;
    engine.rootContext()->setContextProperty(QStringLiteral("AegisController"), &controller);
    QObject::connect(&engine, &QQmlApplicationEngine::objectCreationFailed,
                     &application, [] { QCoreApplication::exit(1); }, Qt::QueuedConnection);
    engine.loadFromModule(QStringLiteral("Aegis.Native"), QStringLiteral("Main"));
    return application.exec();
}

