#include "roster.hpp"
#include "admin_control.hpp"
#include <QPushButton>
#include "entry.hpp"
#include "network_guard.hpp"
#include <QApplication>
#include <QDateTime>
#include <QFileDialog>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QTableWidget>
#include <QTimer>
#include <QTimeZone>
#include <QVBoxLayout>

using namespace aegis::presence;
int main(int argc, char** argv) {
    QApplication app(argc, argv);
    if (!aegis::gui::install_network_guard()) return 1;
    const auto args = app.arguments();
    if (args.size() != 1 && args.size() != 3) return 2;
    if (args.size() == 1 && !entry::admin_startup()) return 0;
    const auto cert = argc == 3 ? args[1] : QFileDialog::getOpenFileName(nullptr, "Доверенный сертификат службы");
    if (cert.isEmpty()) return 0;
    const auto directory = argc == 3 ? args[2] : QFileDialog::getExistingDirectory(nullptr, "Каталог присутствия");
    if (directory.isEmpty()) return 0;
    try {
        const auto key = service_public(load_certificate(cert.toStdString()).get());
        QWidget window;
        window.setWindowTitle("Aegis Admin · Устройства");
        QVBoxLayout layout(&window);
        QLabel status;
        QTableWidget table(0, 5);
        table.setHorizontalHeaderLabels({"Аккаунт", "Устройство", "Роль", "Связь", "Последний ответ (UTC)"});
        table.horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        table.setEditTriggers(QAbstractItemView::NoEditTriggers);
        table.setSelectionBehavior(QAbstractItemView::SelectRows);
        layout.addWidget(&table);
        QPushButton block("Заблокировать выбранную установку"), journal("Проверить журнал");
        layout.addWidget(&block);
        layout.addWidget(&journal);
        layout.addWidget(&status);
        table.setSelectionMode(QAbstractItemView::SingleSelection);
        std::vector<Receipt> rows;
        QObject::connect(&block,&QPushButton::clicked,&window,[&] {
            auto n = table.currentRow();
            if (n < 0 || static_cast<size_t>(n) >= rows.size()) return;
            auto target = rows.at(static_cast<size_t>(n));
            admin_control::request(target,key,directory.toStdString());
        });
        QObject::connect(&journal,&QPushButton::clicked,&window,[&] { admin_control::audit(key); });
        auto refresh = [&] {
            auto nSelected = table.currentRow();
            auto selected = nSelected >= 0 && static_cast<size_t>(nSelected) < rows.size()
                ? rows[static_cast<size_t>(nSelected)].device_key : aegis::Bytes{};
            table.setRowCount(0);
            try {
                rows = roster(directory.toStdString(), key);
                for (const auto& row : rows) {
                    int n = table.rowCount();
                    table.insertRow(n);
                    QStringList cells{QString::fromStdString(row.account), QString::fromStdString(row.device),
                        row.mirror ? "Mirror" : "Primary", fresh(row, aegis::unix_time()) ? "На связи" : "Нет свежего ответа",
                        QDateTime::fromSecsSinceEpoch(row.seen, QTimeZone::UTC).toString(Qt::ISODate)};
                    for (int i = 0; i < cells.size(); ++i) table.setItem(n, i, new QTableWidgetItem(cells[i]));
                    if (row.device_key == selected) table.selectRow(n);
                }
                status.setText(QString("Устройств: %1   ·   Окно присутствия: 60 с").arg(rows.size()));
            } catch (const std::exception&) { table.setRowCount(0); status.setText("Ошибка чтения или подписи реестра"); }
        };
        QTimer timer;
        QObject::connect(&timer, &QTimer::timeout, &window, refresh);
        refresh();
        timer.start(5000);
        window.resize(900, 420);
        window.show();
        return app.exec();
    } catch (const std::exception&) {
        QMessageBox::critical(nullptr, "Aegis Admin", "Не удалось открыть доверенный сертификат службы");
        return 1;
    }
}
