# Aegis pinned toolchain

The repository contains CMake toolchain descriptions and deterministic build entry points. The downloaded toolchains themselves stay in `toolchain/` and are intentionally excluded from source archives.

Builds use Go 1.25.1 and the pinned ProtonMail/go-crypto module in pgp/go.mod alongside the existing C++ toolchains. Put the Go toolchain on PATH. The server signer is in the Linux package.

| Target | Toolchain | Pinned version |
|---|---|---|
| Linux x86_64 | GCC / CMake / Ninja / Qt Quick | GCC 14.2, CMake 3.31.6, Ninja 1.12.1, Qt 6.8.2 |
| Windows x86_64 | MinGW-w64 POSIX / static OpenSSL | GCC 14.2, OpenSSL 3.5.9 |
| Android arm64 | Android NDK / SDK / Java | NDK r30, API 37, build-tools 37.0.0, OpenJDK 21 |

Android links the Go OpenPGP shared library and both native C++ libraries into one installable package. The private management provider runs in a separate process under the app UID. The release requests INTERNET, ACCESS_NETWORK_STATE and RECEIVE_BOOT_COMPLETED. Linux uses native Qt; Windows uses Win32. The desktop mail helper starts at user sign-in.

## Rebuild

The toolchain directory must contain the pinned components described above. Then run:

```bash
scripts/build-linux.sh
scripts/build-windows.sh
scripts/build-android.sh
```

Android production signing is external to the repository:

```bash
AEGIS_KEYSTORE=/secure/release.p12 \
AEGIS_KEY_ALIAS=aegis-release \
AEGIS_KEYSTORE_PASSWORD='...' \
AEGIS_KEY_PASSWORD='...' \
scripts/build-android.sh
```

Without those variables the script generates a development key inside the disposable build directory. It must not be used for production updates.
