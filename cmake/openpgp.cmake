find_program(AEGIS_GO go REQUIRED NO_CMAKE_FIND_ROOT_PATH)
if(ANDROID)
    set(pgp_os android)
    set(pgp_arch arm64)
    set(pgp_cc "${CMAKE_ANDROID_NDK}/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang")
elseif(WIN32)
    set(pgp_os windows)
    set(pgp_arch amd64)
    set(pgp_cc "${CMAKE_C_COMPILER}")
else()
    set(pgp_os linux)
    set(pgp_arch amd64)
    set(pgp_cc "${CMAKE_C_COMPILER}")
endif()
set(pgp_name "libaegispgp${CMAKE_SHARED_LIBRARY_SUFFIX}")
set(pgp_output "${CMAKE_BINARY_DIR}/${pgp_name}")
set(pgp_ldflags "-s -w")
if(NOT WIN32)
    string(APPEND pgp_ldflags " -extldflags=-Wl,-soname,${pgp_name}")
endif()
add_custom_command(OUTPUT "${pgp_output}"
    COMMAND "${CMAKE_COMMAND}" -E env CGO_ENABLED=1 "GOOS=${pgp_os}" "GOARCH=${pgp_arch}" "CC=${pgp_cc}"
        "${AEGIS_GO}" build -buildvcs=false -trimpath -buildmode=c-shared -ldflags "${pgp_ldflags}" -o "${pgp_output}" .
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/pgp"
    DEPENDS pgp/admin_index.go pgp/peer/voice.go pgp/mail_service.go pgp/mailbox/store.go pgp/mailbox/worker.go pgp/mailbox/commit_unix.go pgp/mailbox/commit_windows.go pgp/peer/mailbox.go pgp/peer/commit_windows.go pgp/peer/commit_unix.go pgp/peer/chatkeys.go pgp/peer/outbox.go pgp/peer/journal.go pgp/peer/duplex.go pgp/peer/invite.go pgp/peer/mapping_lease.go pgp/peer/mapping.go pgp/peer/gateway_windows.go pgp/peer/gateway_other.go pgp/directory.go pgp/peer/discovery.go pgp/contact.go pgp/access.go pgp/operations.go pgp/git_api.go pgp/peer/peer.go pgp/client-credentials.json pgp/bridge.go pgp/go.sum pgp/go.mod pgp/request-signer.asc pgp/reply-recipient.asc
    VERBATIM)
add_custom_target(aegis-pgp-build DEPENDS "${pgp_output}")
add_library(aegis-pgp SHARED IMPORTED GLOBAL)
set_target_properties(aegis-pgp PROPERTIES IMPORTED_LOCATION "${pgp_output}" IMPORTED_NO_SONAME TRUE)
if(WIN32)
    set_target_properties(aegis-pgp PROPERTIES IMPORTED_IMPLIB "${pgp_output}")
endif()
add_dependencies(aegis-pgp aegis-pgp-build)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND AEGIS_BUILD_CLI)
    add_custom_command(OUTPUT "${CMAKE_BINARY_DIR}/aegis-mail-signer"
        COMMAND "${CMAKE_COMMAND}" -E env CGO_ENABLED=0 "${AEGIS_GO}" build -buildvcs=false -trimpath -ldflags "-s -w" -o "${CMAKE_BINARY_DIR}/aegis-mail-signer" ./cmd/mail-signer
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/pgp"
        DEPENDS pgp/cmd/mail-signer/main.go pgp/go.sum pgp/go.mod VERBATIM)
    add_custom_target(mail-signer ALL DEPENDS "${CMAKE_BINARY_DIR}/aegis-mail-signer")
endif()
