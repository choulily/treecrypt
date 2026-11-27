cmake_minimum_required(VERSION 3.20)
project(TreeCrypt VERSION 0.0.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(WIN32)
    set(_gui_default OFF)
else()
    set(_gui_default ON)
endif()
option(TREECRYPT_BUILD_GUI "Build the Linux Qt lookup GUI (never built on Windows)" ${_gui_default})
option(TREECRYPT_BUILD_TESTS "Build TreeCrypt tests" ON)
option(TREECRYPT_BUILD_EXAMPLES "Build the library embedding example" ON)

if(WIN32 AND TREECRYPT_BUILD_GUI)
    message(FATAL_ERROR "The GUI is Linux-only. Windows builds are headless/encryption-only.")
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
find_package(SQLite3 REQUIRED)
if(TARGET SQLite3::SQLite3)
    set(TREECRYPT_SQLITE_TARGET SQLite3::SQLite3)
else()
    set(TREECRYPT_SQLITE_TARGET SQLite::SQLite3)
endif()

add_library(treecrypt_core
    src/util.cpp
    src/crypto.cpp
    src/process.cpp
    src/sevenzip.cpp
    src/vault.cpp
    src/encryptor.cpp
    src/decryptor.cpp
)
add_library(TreeCrypt::core ALIAS treecrypt_core)
set_target_properties(treecrypt_core PROPERTIES EXPORT_NAME core)
target_include_directories(treecrypt_core
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(treecrypt_core
    PUBLIC PkgConfig::SODIUM
    PRIVATE ${TREECRYPT_SQLITE_TARGET}
)
if(NOT WIN32)
    target_link_libraries(treecrypt_core PRIVATE pthread)
endif()
target_compile_definitions(treecrypt_core PRIVATE TREECRYPT_VERSION="${PROJECT_VERSION}")
if(MSVC)
    target_compile_options(treecrypt_core PRIVATE /W4 /permissive-)
else()
    target_compile_options(treecrypt_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(treecrypt cli/main.cpp)
target_link_libraries(treecrypt PRIVATE TreeCrypt::core)
target_include_directories(treecrypt PRIVATE src)
if(MSVC)
    target_compile_options(treecrypt PRIVATE /W4)
else()
    target_compile_options(treecrypt PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(TREECRYPT_BUILD_EXAMPLES)
    add_executable(treecrypt-embed-demo examples/embed.cpp)
    target_link_libraries(treecrypt-embed-demo PRIVATE TreeCrypt::core)
endif()

if(TREECRYPT_BUILD_GUI)
    find_package(Qt6 QUIET COMPONENTS Widgets)
    if(Qt6_FOUND)
        add_executable(treecrypt-gui gui/main.cpp gui/mainwindow.cpp gui/mainwindow.h)
        target_link_libraries(treecrypt-gui PRIVATE TreeCrypt::core Qt6::Widgets)
        set_target_properties(treecrypt-gui PROPERTIES AUTOMOC ON)
        target_include_directories(treecrypt-gui PRIVATE src)
        if(NOT WIN32)
            target_compile_options(treecrypt-gui PRIVATE -Wall -Wextra)
        endif()
        if(TREECRYPT_BUILD_TESTS)
            add_test(NAME treecrypt_gui_smoke COMMAND treecrypt-gui --smoke-test)
            set_tests_properties(treecrypt_gui_smoke PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 30)
        endif()
    else()
        message(WARNING "Qt6 Widgets not found; treecrypt-gui will not be built")
    endif()
endif()

if(TREECRYPT_BUILD_TESTS)
    enable_testing()
    add_executable(treecrypt_tests tests/unit_tests.cpp)
    target_link_libraries(treecrypt_tests PRIVATE TreeCrypt::core)
    target_include_directories(treecrypt_tests PRIVATE src)
    add_test(NAME treecrypt_unit COMMAND treecrypt_tests)
    if(NOT WIN32)
        add_test(
            NAME treecrypt_cli
            COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_test.sh $<TARGET_FILE:treecrypt>
        )
        set_tests_properties(treecrypt_cli PROPERTIES TIMEOUT 300)
    endif()
endif()

include(GNUInstallDirs)
install(TARGETS treecrypt treecrypt_core
    EXPORT TreeCryptTargets
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT TreeCryptTargets
    FILE TreeCryptTargets.cmake
    NAMESPACE TreeCrypt::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/TreeCrypt
)
include(CMakePackageConfigHelpers)
configure_package_config_file(
    cmake/TreeCryptConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/TreeCryptConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/TreeCrypt
)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/TreeCryptConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/TreeCryptConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/TreeCryptConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/TreeCrypt
)
if(TREECRYPT_BUILD_GUI AND TARGET treecrypt-gui)
    install(TARGETS treecrypt-gui RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    install(FILES packaging/treecrypt-gui.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
endif()
