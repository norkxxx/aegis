#include "tls.hpp"
#include <jni.h>
#include <string>
using namespace aegis;
using namespace aegis::presence;
namespace {
std::string value(JNIEnv* e,jstring s) {
    const char* raw=e->GetStringUTFChars(s,nullptr);
    if(!raw) throw Error("JNI string");
    std::string out(raw);
    e->ReleaseStringUTFChars(s,raw);
    return out;
}
Bytes bytes(JNIEnv* e,jbyteArray v,size_t limit) {
    if(!v || static_cast<size_t>(e->GetArrayLength(v))>limit) throw Error("JNI input size");
    Bytes out(static_cast<size_t>(e->GetArrayLength(v)));
    e->GetByteArrayRegion(v,0,static_cast<jsize>(out.size()),reinterpret_cast<jbyte*>(out.data()));
    if(e->ExceptionCheck()) throw Error("JNI bytes");
    return out;
}
jbyteArray array(JNIEnv* e,const Bytes& data) {
    auto a=e->NewByteArray(static_cast<jsize>(data.size()));
    if(!a) throw Error("JNI allocation");
    e->SetByteArrayRegion(a,0,static_cast<jsize>(data.size()),reinterpret_cast<const jbyte*>(data.data()));
    return a;
}
}
extern "C" JNIEXPORT jbyteArray JNICALL Java_io_aegis_mail_ManagementProvider_00024Exchange_perform(
        JNIEnv* e,jobject self,jstring host,jstring port,jbyteArray pem) {
    try {
        auto pin=bytes(e,pem,2048);
        std::unique_ptr<BIO,decltype(&BIO_free)> bio(BIO_new_mem_buf(pin.data(),static_cast<int>(pin.size())),BIO_free);
        Certificate cert(bio ? PEM_read_bio_X509(bio.get(),nullptr,nullptr,nullptr) : nullptr,X509_free);
        require(bool(cert),"invalid pin");
        auto h=value(e,host), p=value(e,port);
        SSL* ssl{}; Bytes q;
        auto connection=connect_service(h.c_str(),p.c_str(),cert.get(),ssl,q);
        auto fn=e->GetMethodID(e->GetObjectClass(self),"request","([B)[B");
        if(!fn) throw Error("missing Binder callback");
        auto response=static_cast<jbyteArray>(e->CallObjectMethod(self,fn,array(e,q)));
        if(e->ExceptionCheck()) return nullptr;
        send_frame(ssl,bytes(e,response,frame_limit));
        return array(e,recv_frame(ssl));
    } catch(const std::exception&) {
        if(!e->ExceptionCheck()) e->ThrowNew(e->FindClass("java/lang/IllegalStateException"),"TLS exchange failed");
        return nullptr;
    }
}
