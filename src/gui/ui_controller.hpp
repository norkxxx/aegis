#pragma once

#include "aegis/common.hpp"

#include <QObject>
#include <QString>

#include <filesystem>

class UiController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool unlocked READ unlocked NOTIFY stateChanged)
    Q_PROPERTY(QString error READ error NOTIFY errorChanged)
    Q_PROPERTY(QString role READ role NOTIFY stateChanged)
    Q_PROPERTY(QString status READ status NOTIFY stateChanged)
    Q_PROPERTY(QString accountId READ accountId NOTIFY stateChanged)
    Q_PROPERTY(QString deviceId READ deviceId NOTIFY stateChanged)
    Q_PROPERTY(QString mirrorStatus READ mirrorStatus NOTIFY stateChanged)
    Q_PROPERTY(QString primaryDeviceId READ primaryDeviceId NOTIFY stateChanged)
    Q_PROPERTY(QString vaultPath READ vaultPath CONSTANT)

public:
    explicit UiController(std::filesystem::path vault_path, QObject* parent = nullptr);
    ~UiController() override;

    [[nodiscard]] bool unlocked() const noexcept;
    [[nodiscard]] QString error() const;
    [[nodiscard]] QString role() const;
    [[nodiscard]] QString status() const;
    [[nodiscard]] QString accountId() const;
    [[nodiscard]] QString deviceId() const;
    [[nodiscard]] QString mirrorStatus() const;
    [[nodiscard]] QString primaryDeviceId() const;
    [[nodiscard]] QString vaultPath() const;

    Q_INVOKABLE bool unlock(const QString& pin);
    Q_INVOKABLE void lock();

signals:
    void stateChanged();
    void errorChanged();

private:
    void set_error(QString value);
    void load_public_state();
    void wipe_records() noexcept;

    std::filesystem::path vault_path_;
    aegis::RecordMap records_;
    bool unlocked_{false};
    QString error_;
    QString role_;
    QString status_;
    QString account_id_;
    QString device_id_;
    QString mirror_status_;
    QString primary_device_id_;
};

