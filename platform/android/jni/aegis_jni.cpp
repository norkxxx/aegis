#include "aegis/identity.hpp"
#include "aegis/network.hpp"
#include "aegis/enrollment.hpp"
#include "aegis/delivery.hpp"
#include "aegis/codec.hpp"
#include "aegis/mirror.hpp"
#include "aegis/vault.hpp"

#include <jni.h>
#include <openssl/crypto.h>

#include <array>
#include <filesystem>
#include <string>
#include <string_view>

namespace {

class ByteArray final {
public:
    ByteArray(JNIEnv* environment, jbyteArray value)
        : environment_(environment), value_(value), size_(environment->GetArrayLength(value)),
          data_(environment->GetByteArrayElements(value, nullptr)) {
        if (data_ == nullptr) throw aegis::Error("cannot access PIN bytes");
    }

    ~ByteArray() {
        if (data_ != nullptr) {
            OPENSSL_cleanse(data_, static_cast<std::size_t>(size_));
            environment_->ReleaseByteArrayElements(value_, data_, JNI_ABORT);
        }
    }

    std::string_view view() const {
        return {reinterpret_cast<const char*>(data_), static_cast<std::size_t>(size_)};
    }

private:
    JNIEnv* environment_;
    jbyteArray value_;
    jsize size_;
    jbyte* data_;
};

class UtfChars final {
public:
    UtfChars(JNIEnv* environment, jstring value)
        : environment_(environment), value_(value), data_(environment->GetStringUTFChars(value, nullptr)) {
        if (data_ == nullptr) throw aegis::Error("cannot access path");
    }
    ~UtfChars() {
        if (data_ != nullptr) environment_->ReleaseStringUTFChars(value_, data_);
    }
    const char* data() const { return data_; }

private:
    JNIEnv* environment_;
    jstring value_;
    const char* data_;
};

std::string record_text(const aegis::RecordMap& records, const std::string_view key) {
    const auto iterator = records.find(key);
    return iterator == records.end() ? std::string{} : aegis::as_string(iterator->second);
}

void wipe(aegis::RecordMap& records) noexcept {
    for (auto& [key, value] : records) {
        static_cast<void>(key);
        aegis::crypto::wipe(value);
    }
    records.clear();
}

void throw_runtime(JNIEnv* environment, const char* message) {
    jclass type = environment->FindClass("java/lang/RuntimeException");
    if (type != nullptr) environment->ThrowNew(type, message);
}

} // namespace

extern "C" JNIEXPORT jobjectArray JNICALL
Java_io_aegis_messenger_NativeBridge_unlock(JNIEnv* environment, jclass,
                                              jstring path, jbyteArray pin) {
    aegis::RecordMap records;
    try {
        UtfChars native_path(environment, path);
        ByteArray secret(environment, pin);
        records = aegis::net::login(native_path.data(),secret.view());
        aegis::enrollment::active(records);
        aegis::delivery::mark_active(native_path.data());

        std::array<std::string, 6> state{};
        state[0] = record_text(records, "role");
        state[1] = record_text(records, "status");
        state[2] = record_text(records, "account_id");
        state[5] = records.contains("mirror_certificate") ? "linked" : "none";
        if (const auto identity = records.find("identity"); identity != records.end()) {
            state[3] = aegis::deserialize_identity_secret(identity->second).device_id;
        }
        if (const auto certificate = records.find("mirror_certificate"); certificate != records.end()) {
            const auto value = aegis::deserialize_mirror_certificate(certificate->second);
            state[2] = value.account_id;
            state[4] = value.primary_device_id;
        }
        if (state[0] != "primary" && state[0] != "mirror") {
            throw aegis::Error("unsupported vault role");
        }

        jclass string_class = environment->FindClass("java/lang/String");
        jobjectArray output = environment->NewObjectArray(static_cast<jsize>(state.size()), string_class, nullptr);
        for (std::size_t index = 0; index < state.size(); ++index) {
            jstring value = environment->NewStringUTF(state[index].c_str());
            environment->SetObjectArrayElement(output, static_cast<jsize>(index), value);
            environment->DeleteLocalRef(value);
        }
        wipe(records);
        return output;
    } catch (const std::exception&) {
        wipe(records);
        throw_runtime(environment, "vault unlock failed");
        return nullptr;
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_io_aegis_messenger_NativeBridge_blocked(JNIEnv* env,jclass,jstring path) {
    try {
        UtfChars file(env,path);
        return aegis::Vault::blocked_ack(file.data()).empty() ? JNI_FALSE : JNI_TRUE;
    } catch (const std::exception&) {
        return JNI_TRUE;
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_io_aegis_messenger_NativeBridge_version(JNIEnv* environment, jclass) {
    return environment->NewStringUTF("0.3.12");
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_io_aegis_messenger_NativeBridge_enroll(JNIEnv* env,jclass,jstring path,jbyteArray pin,jint op,jbyteArray input) {
    try {
        UtfChars native(env,path);
        ByteArray secret(env,pin);
        auto n=env->GetArrayLength(input);
        if (n>(op==12?16385:(op==27?8205:8192))) throw aegis::Error("input size");
        std::string data(static_cast<size_t>(n),'\0'), out;
        if (n) env->GetByteArrayRegion(input,0,n,reinterpret_cast<jbyte*>(data.data()));
        std::filesystem::path vault(native.data());
        switch(op) {
        case 1: out=aegis::enrollment::request(vault,secret.view(),{}); break;
        case 2: aegis::enrollment::pin_root(vault,secret.view(),aegis::unarmor("ADMIN PUBLIC KEY",data)); break;
        case 3: out=aegis::enrollment::submission(vault,secret.view()); break;
        case 4: out=aegis::enrollment::ticket(vault,secret.view()); break;
        case 5: aegis::enrollment::import(vault,secret.view(),data,{}); break;
        case 6: aegis::enrollment::finish_delivery(vault,secret.view()); break;
        case 9: aegis::delivery::begin(vault,secret.view(),data);break;
        case 20: aegis::net::git_step(vault);break;
        case 21: {auto records=aegis::Vault::open(vault,secret.view());try{out=aegis::net::start(records,vault,std::filesystem::path(data));}catch(...){wipe(records);throw;}wipe(records);break;}
        case 22: out=aegis::net::call("stop");break;
        case 28: out=aegis::net::call("timeline");break;
        case 29: out=aegis::net::call("invite",{aegis::as_bytes(data)});break;
        case 40: std::filesystem::remove_all(vault);break;
        case 48: out=aegis::net::call("route-status");break;
        case 36: out=aegis::net::call("inbox-start",{aegis::as_bytes(native.data()),aegis::as_bytes(data)});break;
        case 37: out=aegis::net::call("inbox-alert-event",{aegis::as_bytes(native.data())});break;
        case 42: out=aegis::net::call("inbox-notified");break;
        case 38: out=aegis::net::call("inbox-stop");break;
        case 43: out=aegis::net::call("voice-state");break;
        case 44: out=aegis::net::call("voice-dial",{aegis::as_bytes(data)});break;
        case 45: out=aegis::net::call("voice-answer",{aegis::as_bytes(data)});break;
        case 46: out=aegis::net::call("voice-end",{aegis::as_bytes(data)});break;
        case 47: out=aegis::net::call("voice-pcm",{aegis::as_bytes(data)});break;
        case 39: out=aegis::net::call("ring",{aegis::as_bytes(data)});break;
        case 31: out=aegis::net::call("forget-chat",{aegis::as_bytes(data)});break;
        case 32: out=aegis::net::call("block-chat",{aegis::as_bytes(data)});break;
        case 30: out=aegis::net::call("channel",{aegis::as_bytes(data)});break;
        case 26: out=aegis::net::call("find",{aegis::as_bytes(data)});break;
        case 27: {auto cut=data.find('\n');if(cut!=12)throw aegis::Error("invalid contact");out=aegis::net::call("deliver",{aegis::as_bytes(data.substr(0,cut)),aegis::as_bytes(data.substr(cut+1))});break;}
        case 25: out=aegis::net::call("session");break;
        case 23: out=aegis::net::call("pop");break;
        case 24: {auto cut=data.find('\n');auto end=data.find('\n',cut+1);if(cut==data.npos||end==data.npos)throw aegis::Error("invalid contact");out=aegis::net::call("send",{aegis::as_bytes(data.substr(0,cut)),aegis::as_bytes(data.substr(cut+1,end-cut-1)),aegis::as_bytes(data.substr(end+1))});break;}
        case 10: out=aegis::delivery::status(vault);break;
        case 11: out=aegis::delivery::plan(vault);break;
        case 12:{
            auto cut=data.find('\0'); if(cut==data.npos || cut>8192 || data.size()-cut-1>8192)throw aegis::Error("bad reply");
            aegis::delivery::receive(vault,std::string_view(data).substr(0,cut),std::string_view(data).substr(cut+1));break;
        }
        default: throw aegis::Error("invalid operation");
        }
        auto result=env->NewByteArray(static_cast<jsize>(out.size()));
        if (result && !out.empty()) env->SetByteArrayRegion(result,0,static_cast<jsize>(out.size()),reinterpret_cast<const jbyte*>(out.data()));
        return result;
    } catch (const std::exception& e) { throw_runtime(env,e.what()); return nullptr; }
}
