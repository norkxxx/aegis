set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)

get_filename_component(AEGIS_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
set(AEGIS_SYSROOT "${AEGIS_ROOT}/toolchain/sysroot")
set(AEGIS_TRIPLE x86_64-w64-mingw32)

set(CMAKE_C_COMPILER "${AEGIS_SYSROOT}/usr/bin/${AEGIS_TRIPLE}-gcc-posix")
set(CMAKE_CXX_COMPILER "${AEGIS_SYSROOT}/usr/bin/${AEGIS_TRIPLE}-g++-posix")
set(CMAKE_RC_COMPILER "${AEGIS_SYSROOT}/usr/bin/${AEGIS_TRIPLE}-windres")
set(CMAKE_RC_FLAGS_INIT
    "--preprocessor=${AEGIS_SYSROOT}/usr/bin/${AEGIS_TRIPLE}-gcc-posix --preprocessor-arg=-E --preprocessor-arg=-xc-header --preprocessor-arg=-DRC_INVOKED"
)

set(CMAKE_FIND_ROOT_PATH
    "${AEGIS_SYSROOT}/usr/${AEGIS_TRIPLE}"
    "${AEGIS_ROOT}/toolchain/windows/openssl"
)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

set(OPENSSL_ROOT_DIR "${AEGIS_ROOT}/toolchain/windows/openssl" CACHE PATH "" FORCE)
set(OPENSSL_USE_STATIC_LIBS TRUE CACHE BOOL "" FORCE)
