package io.aegis.messenger;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.security.*;
import java.security.spec.ECGenParameterSpec;

final class ManagementKey {
    static { System.loadLibrary("aegis_jni"); }
    private static final String ALIAS="aegis.management.v1";
    static synchronized byte[] publicKey() throws GeneralSecurityException, java.io.IOException {
        KeyStore store=KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (!store.containsAlias(ALIAS)) {
            KeyPairGenerator generator=KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC,"AndroidKeyStore");
            generator.initialize(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256).setUserAuthenticationRequired(false).build());
            generator.generateKeyPair();
        }
        return store.getCertificate(ALIAS).getPublicKey().getEncoded();
    }
    private static byte[] sign(byte[] data) throws GeneralSecurityException, java.io.IOException {
        KeyStore store=KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        Signature signature=Signature.getInstance("SHA256withECDSA");
        signature.initSign((PrivateKey)store.getKey(ALIAS,null));
        signature.update(data);
        return signature.sign();
    }
    static native void setup(String vault,byte[] pin,byte[] pub,byte[] root,byte[] route);
    static native String[] endpoint(String vault);
    static native byte[] request(String vault,byte[] challenge,boolean acknowledging);
    static native int complete(String vault,byte[] challenge,byte[] reply,boolean acknowledging);
}
