cmake_minimum_required(VERSION 3.24)

project(AegisMessenger VERSION 0.3.12 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(AEGIS_BUILD_GUI "Build the native Qt Quick GUI" ON)
option(AEGIS_BUILD_CLI "Build command-line administration tools" ON)
option(AEGIS_BUILD_TESTS "Build core tests" ON)
set(AEGIS_REG_HOST "$ENV{AEGIS_REG_HOST}" CACHE STRING "Trusted HTTPS registration host")
if(NOT AEGIS_REG_HOST)
    set(AEGIS_REG_HOST "register.aega")
endif()
if(NOT AEGIS_REG_HOST MATCHES "^[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]$")
    message(FATAL_ERROR "AEGIS_REG_HOST must be a DNS hostname")
endif()

find_package(OpenSSL 3.2 REQUIRED COMPONENTS Crypto)

set(AEGIS_CORE_SOURCES
    src/activation.cpp
    src/background.cpp
    src/control.cpp
    src/codec.cpp
    src/common.cpp
    src/crypto.cpp
    src/network.cpp
    src/delivery.cpp
    src/enrollment.cpp
    src/identity.cpp
    src/mobile.cpp
    src/mirror.cpp
    src/presence.cpp
    src/vault.cpp
)

include(cmake/openpgp.cmake)
add_library(aegis-core STATIC ${AEGIS_CORE_SOURCES})
set(AEGIS_ROOT_SHA256 "$ENV{AEGIS_ROOT_SHA256}" CACHE STRING "Pinned SHA-256 of raw organization Ed25519 root")
if(AEGIS_ROOT_SHA256)
    string(LENGTH "${AEGIS_ROOT_SHA256}" pin_len)
    if(NOT pin_len EQUAL 64 OR NOT AEGIS_ROOT_SHA256 MATCHES "^[0-9a-f]+$")
        message(FATAL_ERROR "AEGIS_ROOT_SHA256 must contain exactly 64 lowercase hex digits")
    endif()
    target_compile_definitions(aegis-core PRIVATE AEGIS_ROOT_SHA256="${AEGIS_ROOT_SHA256}")
endif()
target_include_directories(aegis-core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(aegis-core PUBLIC OpenSSL::Crypto aegis-pgp)

if(WIN32)
    target_link_libraries(aegis-core PUBLIC bcrypt crypt32 ws2_32)
endif()

if(MSVC)
    target_compile_options(aegis-core PRIVATE /W4 /WX /guard:cf /sdl)
else()
    target_compile_options(aegis-core PRIVATE
        -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror
        -fstack-protector-strong
    )
    if(NOT ANDROID)
        target_compile_definitions(aegis-core PRIVATE _FORTIFY_SOURCE=3)
    endif()
endif()

if(AEGIS_BUILD_CLI)
    find_package(OpenSSL 3.2 REQUIRED COMPONENTS SSL)
    add_library(aegis-presence-io STATIC src/presence/tls.cpp src/presence/roster.cpp)
    target_link_libraries(aegis-presence-io PUBLIC aegis-core OpenSSL::SSL)
    add_executable(aegis-presence-agent src/presence/agent.cpp)
    add_executable(aegis-operator src/presence/operator.cpp)
    target_include_directories(aegis-operator PRIVATE src/cli)
    target_link_libraries(aegis-operator PRIVATE aegis-presence-io)
    add_executable(aegis-observer src/presence/observer.cpp)
    target_include_directories(aegis-observer PRIVATE src/cli)
    target_link_libraries(aegis-observer PRIVATE aegis-presence-io)
    target_include_directories(aegis-presence-agent PRIVATE src/cli)
    target_link_libraries(aegis-presence-agent PRIVATE aegis-presence-io)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(aegis-registration-check src/cli/registration_check.cpp)
        target_link_libraries(aegis-registration-check PRIVATE aegis-core)
        add_executable(aegis-presenced src/presence/service.cpp src/presence/block_store.cpp)
        target_link_libraries(aegis-presenced PRIVATE aegis-presence-io)
        add_executable(aegis-roster src/presence/list.cpp)
        target_link_libraries(aegis-roster PRIVATE aegis-presence-io)
    endif()
    if(MINGW)
        target_link_options(aegis-presence-agent PRIVATE -static)
        target_link_options(aegis-operator PRIVATE -static)
        target_link_options(aegis-observer PRIVATE -static)
    endif()
    add_executable(aegis-admin src/cli/aegis_admin.cpp)
    add_executable(aegis-client src/cli/aegis_client.cpp)
    target_link_libraries(aegis-admin PRIVATE aegis-core)
    target_link_libraries(aegis-client PRIVATE aegis-core)
    target_include_directories(aegis-admin PRIVATE src/cli)
    target_include_directories(aegis-client PRIVATE src/cli)
    if(MINGW)
        target_link_options(aegis-admin PRIVATE -static -static-libgcc -static-libstdc++)
        target_link_options(aegis-client PRIVATE -static -static-libgcc -static-libstdc++)
    endif()
endif()

if(AEGIS_BUILD_GUI)
    if(ANDROID)
        find_package(OpenSSL 3.2 REQUIRED COMPONENTS SSL)
        add_library(aegis-jni SHARED platform/android/jni/aegis_jni.cpp platform/android/jni/management.cpp)
        add_library(aegis-relay SHARED platform/android/jni/relay.cpp src/presence/tls.cpp)
        set_target_properties(aegis-relay PROPERTIES OUTPUT_NAME aegis_relay)
        target_include_directories(aegis-relay PRIVATE src/presence)
        target_link_libraries(aegis-relay PRIVATE aegis-core OpenSSL::SSL android log)
        target_link_libraries(aegis-jni PRIVATE aegis-core android log)
        target_compile_definitions(aegis-jni PRIVATE AEGIS_NO_WEBVIEW=1)
        set_target_properties(aegis-jni PROPERTIES OUTPUT_NAME aegis_jni)
    elseif(WIN32)
        configure_file(platform/windows/aegis.manifest aegis.manifest COPYONLY)
        add_executable(aegis-gui WIN32
            platform/windows/native_gui.cpp
            platform/windows/aegis.rc
        )
        target_link_libraries(aegis-gui PRIVATE aegis-core user32 gdi32 shell32 comctl32 winmm)
        target_compile_definitions(aegis-gui PRIVATE
            UNICODE _UNICODE WIN32_LEAN_AND_MEAN
            _WIN32_WINNT=0x0A00
            AEGIS_NO_WEBVIEW=1
        )
        if(MINGW)
            target_link_options(aegis-gui PRIVATE -municode -static -static-libgcc -static-libstdc++)
        endif()
    else()
        find_package(Qt6 6.5 REQUIRED COMPONENTS Core Gui Qml Quick QuickControls2 Widgets)
        qt_standard_project_setup(REQUIRES 6.5)
        qt_policy(SET QTP0004 NEW)

        qt_add_executable(aegis-gui
            src/gui/main.cpp
            src/gui/network_guard.cpp
            src/gui/network_guard.hpp
            src/gui/ui_controller.cpp
            src/gui/ui_controller.hpp
        )

        qt_add_qml_module(aegis-gui
            URI Aegis.Native
            VERSION 1.0
            NO_IMPORT_SCAN
            QML_FILES
                qml/Main.qml
        )

        target_link_libraries(aegis-gui PRIVATE
            aegis-core
            Qt6::Core
            Qt6::Gui
            Qt6::Qml
            Qt6::Quick
            Qt6::QuickControls2
        )
        target_compile_definitions(aegis-gui PRIVATE
            QT_NO_CAST_FROM_ASCII
            QT_NO_CAST_TO_ASCII
            QT_NO_URL_CAST_FROM_STRING
            AEGIS_NO_WEBVIEW=1
        )

        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            target_compile_definitions(aegis-gui PRIVATE AEGIS_LINUX_SECCOMP=1)
        endif()
        set(AEGIS_QT_GUI_BUILT ON)
    endif()
endif()

if(AEGIS_BUILD_TESTS AND NOT ANDROID)
    enable_testing()
    add_executable(aegis-admin-table-tests tests/admin_table_tests.cpp)
    add_test(NAME aegis-admin-tables COMMAND aegis-admin-table-tests)
    add_executable(aegis-tests tests/tests.cpp)
    target_link_libraries(aegis-tests PRIVATE aegis-core)
    add_test(NAME aegis-core COMMAND aegis-tests)
    if(TARGET aegis-presenced)
        find_package(Python3 REQUIRED COMPONENTS Interpreter)
        add_executable(aegis-enrollment-driver tests/enrollment_driver.cpp)
        target_link_libraries(aegis-enrollment-driver PRIVATE aegis-core)
        add_test(NAME aegis-registration-mail COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/mail_e2e.py $<TARGET_FILE_DIR:aegis-presenced>)
        set_tests_properties(aegis-registration-mail PROPERTIES TIMEOUT 90)
        add_test(NAME aegis-presence-e2e COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/presence_e2e.py $<TARGET_FILE_DIR:aegis-presenced>)
        set_tests_properties(aegis-presence-e2e PROPERTIES TIMEOUT 90)
        add_test(NAME aegis-block-e2e COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/block_e2e.py $<TARGET_FILE_DIR:aegis-presenced>)
        set_tests_properties(aegis-block-e2e PROPERTIES TIMEOUT 120)
        add_executable(aegis-mobile-test tests/mobile_driver.cpp)
        target_include_directories(aegis-mobile-test PRIVATE src/presence src/cli)
        target_link_libraries(aegis-mobile-test PRIVATE aegis-presence-io)
        add_test(NAME aegis-mobile-management COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/mobile_e2e.py $<TARGET_FILE_DIR:aegis-presenced>)
        set_tests_properties(aegis-mobile-management PROPERTIES TIMEOUT 120)
    endif()
    if(AEGIS_QT_GUI_BUILT)
        add_executable(aegis-gui-controller-tests
            tests/gui_controller_tests.cpp
            src/gui/ui_controller.cpp
            src/gui/ui_controller.hpp
        )
        target_link_libraries(aegis-gui-controller-tests PRIVATE aegis-core Qt6::Core)
        target_include_directories(aegis-gui-controller-tests PRIVATE src/gui)
        add_test(NAME aegis-gui-controller COMMAND aegis-gui-controller-tests)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            add_executable(aegis-network-guard-tests
                tests/network_guard_tests.cpp
                src/gui/network_guard.cpp
                src/gui/network_guard.hpp
            )
            target_include_directories(aegis-network-guard-tests PRIVATE src/gui)
            target_compile_definitions(aegis-network-guard-tests PRIVATE AEGIS_LINUX_SECCOMP=1)
            add_test(NAME aegis-network-guard COMMAND aegis-network-guard-tests)
        endif()
    endif()
endif()

include(GNUInstallDirs)
if(TARGET aegis-presence-agent AND AEGIS_BUILD_GUI)
    if(WIN32)
        add_executable(aegis-admin-gui WIN32 src/presence/git_admin_win.cpp src/presence/admin_win.cpp)
        target_compile_definitions(aegis-admin-gui PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00)
        target_link_libraries(aegis-admin-gui PRIVATE aegis-presence-io comctl32 comdlg32 shell32 ole32 gdi32)
        if(MINGW)
            target_link_options(aegis-admin-gui PRIVATE -municode -static)
        endif()
    elseif(AEGIS_QT_GUI_BUILT)
        find_package(Qt6 6.5 REQUIRED COMPONENTS Widgets)
        add_executable(aegis-admin-gui src/presence/admin_qt.cpp src/gui/network_guard.cpp)
        target_include_directories(aegis-admin-gui PRIVATE src/gui)
        target_compile_definitions(aegis-admin-gui PRIVATE AEGIS_LINUX_SECCOMP=1)
        target_link_libraries(aegis-admin-gui PRIVATE aegis-presence-io Qt6::Widgets)
    endif()
endif()
if(TARGET aegis-admin-gui)
    target_sources(aegis-admin-gui PRIVATE src/presence/admin_control.cpp)
endif()
if(AEGIS_BUILD_GUI AND NOT ANDROID)
    foreach(app aegis-gui aegis-admin-gui)
        if(TARGET ${app})
            target_sources(${app} PRIVATE src/gui/entry.cpp src/gui/mail_worker.cpp)
            target_include_directories(${app} PRIVATE src/gui)
            if(WIN32)
                target_sources(${app} PRIVATE platform/windows/entry_win.cpp platform/windows/entry_net.cpp platform/windows/entry.rc)
                target_compile_definitions(${app} PRIVATE AEGIS_REG_HOST=L"${AEGIS_REG_HOST}")
                target_link_libraries(${app} PRIVATE comdlg32 shell32 ole32 winhttp)
            else()
                target_sources(${app} PRIVATE src/gui/entry_qt.cpp src/gui/entry_net_linux.cpp)
                target_compile_definitions(${app} PRIVATE AEGIS_REG_ORIGIN="https://${AEGIS_REG_HOST}")
                target_link_libraries(${app} PRIVATE Qt6::Widgets)
            endif()
        endif()
    endforeach()
endif()
foreach(target aegis-operator aegis-observer aegis-admin-gui aegis-presence-agent aegis-presenced aegis-roster)
    if(TARGET ${target})
        install(TARGETS ${target} RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    endif()
endforeach()
if(TARGET aegis-gui)
    install(TARGETS aegis-gui RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} BUNDLE DESTINATION .)
endif()
if(TARGET aegis-admin)
    install(TARGETS aegis-admin aegis-client RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(AEGIS_BUILD_TESTS AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(aegis-chat-fixture tests/chat_fixture.cpp)
    target_link_libraries(aegis-chat-fixture PRIVATE aegis-core)
endif()
