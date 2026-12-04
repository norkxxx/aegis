package io.aegis.messenger;

final class NativeBridge {
    static {
        System.loadLibrary("aegis_jni");
    }

    private NativeBridge() {}

    static native String[] unlock(String vaultPath, byte[] pinUtf8);
    static native boolean blocked(String vaultPath);
    static native String version();
    static native byte[] enroll(String vault, byte[] pin, int op, byte[] input);
}
