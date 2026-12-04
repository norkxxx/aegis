#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
mkdir -p "$root/dist"
dist="$(mktemp -d "$root/dist/release-0.3.12-XXXXXXXX")"
windows="$dist/Aegis-Windows-0.3.12"
src="$dist/Aegis-Messenger-0.3.12-source"
mkdir -p "$windows" "$src"
for app in aegis-gui aegis-admin-gui aegis-admin aegis-client aegis-presence-agent aegis-observer aegis-operator; do
    cp "$root/build-windows/$app.exe" "$windows/"
done
cp "$root/build-windows/libaegispgp.dll" "$root/packaging/windows/config.json" "$root/packaging/windows/Setup-InboxBoot.ps1" "$root/docs/START_0.3_RU.md" "$root/pgp/NOTICES.txt" "$windows/"
while IFS= read -r name; do
    [[ -n "$name" && "$name" != /* && "/$name/" != *"/../"* && -f "$root/$name" && ! -L "$root/$name" ]]
    mkdir -p "$src/$(dirname "$name")"
    if [[ "$name" == pgp/client-credentials.json ]]; then
        cp "$root/packaging/windows/config.json" "$src/$name"
    else
        cp -p "$root/$name" "$src/$name"
    fi
done < <(tail -n +2 "$root/TREE.txt")
cp "$root/build-android-apk/Aegis-Messenger-0.3.12-arm64.apk" "$dist/"
(
    cd "$dist"
    zip -q -X -r Aegis-Windows-0.3.12-x86_64.zip Aegis-Windows-0.3.12
    zip -q -X -r Aegis-Messenger-0.3.12-source.zip Aegis-Messenger-0.3.12-source
    sha256sum ./*.zip ./*.apk > SHA256SUMS
)
echo "$dist"
