#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
sysroot="$root/toolchain/sysroot"
export PATH="$sysroot/usr/bin:$PATH"
export LD_LIBRARY_PATH="$sysroot/usr/lib/x86_64-linux-gnu:$sysroot/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

cmake --fresh -S "$root" -B "$root/build-windows" -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="$root/cmake/toolchains/windows-mingw-x64.cmake" \
  -DCMAKE_BUILD_TYPE=Release \
  -DAEGIS_BUILD_GUI=ON \
  -DAEGIS_BUILD_CLI=ON \
  -DAEGIS_BUILD_TESTS=OFF
cmake --build "$root/build-windows" -j"${AEGIS_JOBS:-2}"

for executable in "$root"/build-windows/*.exe; do
  file "$executable"
  if "$sysroot/usr/bin/x86_64-w64-mingw32-objdump" -p "$executable" |
       sed -n '/DLL Name/p' | grep -Eiq 'libgcc|libstdc\+\+|libwinpthread'; then
    printf 'non-system MinGW runtime dependency: %s\n' "$executable" >&2
    exit 1
  fi
done
