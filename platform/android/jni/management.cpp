#include "aegis/mobile.hpp"
#include "aegis/control.hpp"
#include "aegis/codec.hpp"
#include "aegis/vault.hpp"
#include <jni.h>

using namespace aegis;
namespace {
Bytes bytes(JNIEnv* env,jbyteArray value) {
    if (!value) throw Error("missing mobile input");
    const auto n = env->GetArrayLength(value);
    if (n > 8192) throw Error("oversized mobile input");
    Bytes out(static_cast<size_t>(n));
    if (n) env->GetByteArrayRegion(value,0,n,reinterpret_cast<jbyte*>(out.data()));
    if (env->ExceptionCheck()) throw Error("JNI data");
    return out;
}
jbyteArray array(JNIEnv* env,const Bytes& data) {
    auto out = env->NewByteArray(static_cast<jsize>(data.size()));
    if (!out) throw Error("JNI allocation");
    if (!data.empty()) env->SetByteArrayRegion(out,0,static_cast<jsize>(data.size()),reinterpret_cast<const jbyte*>(data.data()));
    return out;
}
std::filesystem::path path(JNIEnv* env,jstring s) {
    if (!s) throw Error("missing vault");
    const char* raw = env->GetStringUTFChars(s,nullptr);
    if (!raw) throw Error("JNI path");
    std::filesystem::path p(raw);
    env->ReleaseStringUTFChars(s,raw);
    return p;
}
void fail(JNIEnv* env) {
    if (!env->ExceptionCheck()) env->ThrowNew(env->FindClass("java/lang/IllegalStateException"),"Management verification failed");
}
Bytes sign(JNIEnv* env,const Bytes& body) {
    auto key = env->FindClass("io/aegis/messenger/ManagementKey");
    if (!key) throw Error("Keystore class");
    auto fn = env->GetStaticMethodID(key,"sign","([B)[B");
    if (!fn) throw Error("Keystore callback");
    auto sig = static_cast<jbyteArray>(env->CallStaticObjectMethod(key,fn,array(env,body)));
    if (!sig || env->ExceptionCheck()) throw Error("management signing failed");
    return presence::signed_object(body,bytes(env,sig));
}
}
extern "C" JNIEXPORT void JNICALL Java_io_aegis_messenger_ManagementKey_setup(
        JNIEnv* env,jclass,jstring v,jbyteArray pin,jbyteArray pub,jbyteArray root,jbyteArray route) {
    try {
        auto secret = bytes(env,pin);
        struct Wipe { Bytes& b; ~Wipe(){ crypto::wipe(b); } } wipe{secret};
        auto trusted = unarmor("ADMIN PUBLIC KEY",as_string(bytes(env,root)));
        (void)mobile::provision(path(env,v),{reinterpret_cast<const char*>(secret.data()),secret.size()},
                                bytes(env,pub),bytes(env,route),trusted);
    } catch (const std::exception&) { fail(env); }
}
extern "C" JNIEXPORT jobjectArray JNICALL Java_io_aegis_messenger_ManagementKey_endpoint(JNIEnv* env,jclass,jstring v) {
    try {
        auto c = mobile::load(path(env,v));
        auto out = env->NewObjectArray(3,env->FindClass("java/lang/String"),nullptr);
        if (!out) throw Error("JNI allocation");
        env->SetObjectArrayElement(out,0,env->NewStringUTF(c.route.host.c_str()));
        env->SetObjectArrayElement(out,1,env->NewStringUTF(c.route.port.c_str()));
        env->SetObjectArrayElement(out,2,env->NewStringUTF(as_string(c.route.pem).c_str()));
        return out;
    } catch (const std::exception&) { fail(env); return nullptr; }
}
extern "C" JNIEXPORT jbyteArray JNICALL Java_io_aegis_messenger_ManagementKey_request(
        JNIEnv* env,jclass,jstring v,jbyteArray challenge,jboolean acknowledging) {
    try {
        auto vault = path(env,v);
        auto c = mobile::load(vault);
        auto q = bytes(env,challenge);
        auto body = mobile::poll(c,q);
        if (!acknowledging) return array(env,sign(env,body));
        auto ack = Vault::blocked_ack(vault);
        if (ack.empty()) throw Error("no pending receipt");
        Writer request;
        request.text("AEGIS-BLOCK-ACK-1");
        request.bytes(q);
        request.bytes(ack);
        return array(env,presence::signed_object(request.data(),{}));
    } catch (const std::exception&) { fail(env); return nullptr; }
}
extern "C" JNIEXPORT jint JNICALL Java_io_aegis_messenger_ManagementKey_complete(
        JNIEnv* env,jclass,jstring v,jbyteArray challenge,jbyteArray reply,jboolean acknowledging) {
    try {
        auto vault = path(env,v);
        auto c = mobile::load(vault);
        auto packet = bytes(env,reply);
        if (acknowledging) {
            auto j = control::verify_journal(packet,c.root,c.route.service);
            auto target = control::check_command(j.command,c.root,c.route.service);
            if (j.stage != control::Stage::applied || !control::matches(target,c.target) ||
                !control::confirms(Vault::blocked_ack(vault),j.command,target)) throw Error("wrong block receipt");
            return 2;
        }
        Bytes command;
        auto body = mobile::reply_to_offer(c,bytes(env,challenge),packet,command);
        if (body.empty()) return 0;
        (void)mobile::apply(vault,c,command,sign(env,body));
        return 1;
    } catch (const std::exception&) { fail(env); return -1; }
}
