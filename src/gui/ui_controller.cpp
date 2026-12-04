#include "ui_controller.hpp"
#include <QTimer>

#include "aegis/activation.hpp"
#include "aegis/enrollment.hpp"
#include "aegis/delivery.hpp"
#include "aegis/identity.hpp"
#include "aegis/mirror.hpp"
#include "aegis/vault.hpp"

#include <QByteArray>
#include <openssl/crypto.h>

namespace {

QString utf8(const std::string_view value) {
    return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size()));
}

std::string record_text(const aegis::RecordMap& records, const std::string_view key) {
    const auto iterator = records.find(key);
    return iterator == records.end() ? std::string{} : aegis::as_string(iterator->second);
}

class ByteArrayWiper final {
public:
    explicit ByteArrayWiper(QByteArray& value) : value_(value) {}
    ~ByteArrayWiper() {
        if (!value_.isEmpty()) {
            OPENSSL_cleanse(value_.data(), static_cast<std::size_t>(value_.size()));
        }
    }

private:
    QByteArray& value_;
};

} // namespace

UiController::UiController(std::filesystem::path vault_path, QObject* parent)
    : QObject(parent), vault_path_(std::move(vault_path)) {
    auto* timer = new QTimer(this);
    connect(timer,&QTimer::timeout,this,[this] {
        if (!unlocked_) return;
        try { if (aegis::Vault::blocked_ack(vault_path_).empty()) return; }
        catch (const std::exception&) {}
        lock();
        set_error(QStringLiteral("Доступ к установке заблокирован"));
    });
    timer->start(1000);
}

UiController::~UiController() {
    wipe_records();
}

bool UiController::unlocked() const noexcept { return unlocked_; }
QString UiController::error() const { return error_; }
QString UiController::role() const { return role_; }
QString UiController::status() const { return status_; }
QString UiController::accountId() const { return account_id_; }
QString UiController::deviceId() const { return device_id_; }
QString UiController::mirrorStatus() const { return mirror_status_; }
QString UiController::primaryDeviceId() const { return primary_device_id_; }
QString UiController::vaultPath() const { return QString::fromStdString(vault_path_.string()); }

bool UiController::unlock(const QString& pin) {
    set_error({});
    QByteArray pin_utf8 = pin.toUtf8();
    ByteArrayWiper pin_wiper(pin_utf8);
    const std::string_view pin_view(pin_utf8.constData(), static_cast<std::size_t>(pin_utf8.size()));
    if (!aegis::Vault::valid_pin(pin_view)) {
        set_error(QStringLiteral("PIN должен содержать ровно 4 или 6 цифр"));
        return false;
    }
    try {
        aegis::delivery::activate_if_ready(vault_path_,pin_view);
        aegis::RecordMap opened = aegis::Vault::open(vault_path_, pin_view);
        wipe_records();
        records_ = std::move(opened);
        aegis::enrollment::active(records_);
        aegis::delivery::mark_active(vault_path_);
        load_public_state();
        unlocked_ = true;
        emit stateChanged();
        return true;
    } catch (const std::exception&) {
        wipe_records();
        set_error(QStringLiteral("Неверный PIN или повреждён контейнер"));
        return false;
    }
}

void UiController::lock() {
    wipe_records();
    unlocked_ = false;
    role_.clear();
    status_.clear();
    account_id_.clear();
    device_id_.clear();
    mirror_status_.clear();
    primary_device_id_.clear();
    set_error({});
    emit stateChanged();
}

void UiController::set_error(QString value) {
    if (error_ == value) {
        return;
    }
    error_ = std::move(value);
    emit errorChanged();
}

void UiController::load_public_state() {
    role_ = utf8(record_text(records_, "role"));
    status_ = utf8(record_text(records_, "status"));
    account_id_ = utf8(record_text(records_, "account_id"));
    mirror_status_ = records_.contains("mirror_certificate") ? QStringLiteral("linked")
                                                               : QStringLiteral("none");
    if (role_ == QStringLiteral("primary")) {
        const auto iterator = records_.find("identity");
        if (iterator == records_.end()) {
            throw aegis::Error("primary identity is missing");
        }
        const auto identity = aegis::deserialize_identity_secret(iterator->second);
        device_id_ = utf8(identity.device_id);
    } else if (role_ == QStringLiteral("mirror")) {
        const auto identity_iterator = records_.find("identity");
        if (identity_iterator != records_.end()) {
            device_id_ = utf8(aegis::deserialize_identity_secret(identity_iterator->second).device_id);
        }
        const auto certificate_iterator = records_.find("mirror_certificate");
        if (certificate_iterator != records_.end()) {
            const auto certificate = aegis::deserialize_mirror_certificate(certificate_iterator->second);
            account_id_ = utf8(certificate.account_id);
            primary_device_id_ = utf8(certificate.primary_device_id);
        }
    } else {
        throw aegis::Error("unsupported vault role");
    }
}

void UiController::wipe_records() noexcept {
    for (auto& [key, value] : records_) {
        static_cast<void>(key);
        aegis::crypto::wipe(value);
    }
    records_.clear();
}

