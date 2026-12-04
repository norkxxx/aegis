#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
sysroot="$root/toolchain/sysroot"
export PATH="$sysroot/usr/bin:$PATH"
export LD_LIBRARY_PATH="$sysroot/usr/lib/x86_64-linux-gnu:$sysroot/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

cmake --fresh -S "$root" -B "$root/build-linux" -G Ninja \
  -DCMAKE_PREFIX_PATH="$sysroot/usr" \
  -DCMAKE_BUILD_TYPE=Release \
  -DAEGIS_BUILD_GUI=ON \
  -DAEGIS_BUILD_CLI=ON \
  -DAEGIS_BUILD_TESTS=ON
cmake --build "$root/build-linux" -j"${AEGIS_JOBS:-2}"
ctest --test-dir "$root/build-linux" --output-on-failure

set +e
QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software \
  timeout 3s "$root/build-linux/aegis-gui" /tmp/aegis-nonexistent-profile.aegis
status=$?
set -e
if [[ "$status" -ne 124 ]]; then
  printf 'headless GUI smoke test failed: %s\n' "$status" >&2
  exit 1
fi
