#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
sysroot="$root/toolchain/sysroot"
sdk="$root/toolchain/android-sdk"
build_tools="$sdk/build-tools/37.0.0"
android_jar="$sdk/platforms/android-37.0/android.jar"
java_home="$sysroot/usr/lib/jvm/java-21-openjdk-amd64"
apk_build="$root/build-android-apk"

export PATH="$sysroot/usr/bin:$java_home/bin:$PATH"
export LD_LIBRARY_PATH="$sysroot/usr/lib/x86_64-linux-gnu:$sysroot/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

cmake -S "$root" -B "$root/build-android-native" -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="$root/cmake/toolchains/android-arm64.cmake" \
  -DCMAKE_BUILD_TYPE=Release \
  -DAEGIS_BUILD_GUI=ON \
  -DAEGIS_BUILD_CLI=OFF \
  -DAEGIS_BUILD_TESTS=OFF
cmake --build "$root/build-android-native" -j"${AEGIS_JOBS:-2}"

if [[ "$apk_build" != "$root/build-android-apk" ]]; then
  printf 'refusing unsafe build directory\n' >&2
  exit 1
fi
apk_build="$(mktemp -d "$root/build-android-run-XXXXXXXX")"
mkdir -p "$apk_build/gen" "$apk_build/classes" "$apk_build/dex" "$apk_build/lib/arm64-v8a"

reg_host="${AEGIS_REG_HOST:-register.aega}"
[[ "$reg_host" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]$ ]] || exit 2
cp -r "$root/platform/android/res" "$apk_build/res"
sed -i "s/register[.]aega/$reg_host/g" "$apk_build/res/xml/network_security.xml"
cp -r "$root/platform/android/java" "$apk_build/java"
sed -i "s/register[.]aega/$reg_host/g" "$apk_build/java/io/aegis/messenger/MailJob.java"
"$build_tools/aapt2" compile --dir "$apk_build/res" -o "$apk_build/resources.zip"
application_id="${AEGIS_ANDROID_APPLICATION_ID:-io.aegis.messenger.preview}"
case "$application_id" in io.aegis.messenger|io.aegis.messenger.preview) ;; *) exit 2 ;; esac
sed -e 's/android:name="\./android:name="io.aegis.messenger./g' \
    -e "s/io[.]aegis[.]messenger[.]management/$application_id.management/g" \
    "$root/platform/android/AndroidManifest.xml" > "$apk_build/AndroidManifest.xml"
if [[ "$application_id" == io.aegis.messenger.preview ]]; then
  sed -i 's/android:label="Aegis"/android:label="Aegis 0.3.12"/' "$apk_build/AndroidManifest.xml"
fi
"$build_tools/aapt2" link \
  -I "$android_jar" \
  --manifest "$apk_build/AndroidManifest.xml" --rename-manifest-package "$application_id" \
  --min-sdk-version 28 --target-sdk-version 37 \
  --version-code 312 --version-name 0.3.12 \
  --java "$apk_build/gen" \
  -o "$apk_build/aegis-unsigned.apk" \
  "$apk_build/resources.zip"

mapfile -t java_sources < <(find "$apk_build/java" "$apk_build/gen" -type f -name '*.java' -print | sort)
"$java_home/bin/javac" --release 17 -encoding UTF-8 -classpath "$android_jar" \
  -d "$apk_build/classes" "${java_sources[@]}" "$root/platform/android/mail/ManagementProvider.java"
mapfile -t class_files < <(find "$apk_build/classes" -type f -name '*.class' -print | sort)
"$build_tools/d8" --lib "$android_jar" --min-api 28 --output "$apk_build/dex" "${class_files[@]}"

cp "$root/build-android-native/"{libaegispgp,libaegis_relay}.so "$apk_build/lib/arm64-v8a/"
cp "$root/build-android-native/libaegis_jni.so" "$apk_build/lib/arm64-v8a/"
"$root/toolchain/android-ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip" \
  --strip-unneeded "$apk_build"/lib/arm64-v8a/*.so
(
  cd "$apk_build"
  mkdir -p assets
  cp "$root/pgp/NOTICES.txt" assets/NOTICES.txt
  zip -q aegis-unsigned.apk assets/NOTICES.txt
  zip -q -j aegis-unsigned.apk dex/classes.dex
  zip -q aegis-unsigned.apk lib/arm64-v8a/*.so
)
"$build_tools/zipalign" -f -P 16 4 "$apk_build/aegis-unsigned.apk" "$apk_build/aegis-aligned.apk"

if [[ -n "${AEGIS_KEYSTORE:-}" ]]; then
  : "${AEGIS_KEY_ALIAS:?AEGIS_KEY_ALIAS is required}"
  : "${AEGIS_KEYSTORE_PASSWORD:?AEGIS_KEYSTORE_PASSWORD is required}"
  : "${AEGIS_KEY_PASSWORD:?AEGIS_KEY_PASSWORD is required}"
  keystore="$AEGIS_KEYSTORE"
  key_alias="$AEGIS_KEY_ALIAS"
else
  keystore="$root/build-android-apk/aegis-development.keystore"
  mkdir -p "$root/build-android-apk"
  key_alias="aegis-development"
  AEGIS_KEYSTORE_PASSWORD=android
  AEGIS_KEY_PASSWORD=android
  export AEGIS_KEYSTORE_PASSWORD AEGIS_KEY_PASSWORD
  if [[ ! -f "$keystore" ]]; then "$java_home/bin/keytool" -genkeypair -keystore "$keystore" \
    -storepass "$AEGIS_KEYSTORE_PASSWORD" -keypass "$AEGIS_KEY_PASSWORD" \
    -alias "$key_alias" -keyalg RSA -keysize 3072 -validity 3650 \
    -dname 'CN=Aegis Development,O=Aegis,C=NL' -noprompt; fi
fi

output="$apk_build/Aegis-Messenger-0.3.12-arm64.apk"
"$build_tools/apksigner" sign \
  --ks "$keystore" --ks-key-alias "$key_alias" \
  --ks-pass env:AEGIS_KEYSTORE_PASSWORD --key-pass env:AEGIS_KEY_PASSWORD \
  --out "$output" "$apk_build/aegis-aligned.apk"
"$build_tools/apksigner" verify --verbose --print-certs "$output"
"$build_tools/aapt2" dump permissions "$output" | grep -q 'android.permission.INTERNET'
unzip -t "$output" >/dev/null
mkdir -p "$root/build-android-apk"
cp "$output" "$root/build-android-apk/"
