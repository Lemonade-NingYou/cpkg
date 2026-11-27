# Copyright (C) 2026 Lemonade-NingYou
#
# This file is part of cpkg.
#
# cpkg is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# cpkg is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with cpkg. If not, see <https://www.gnu.org/licenses/>.

cmake_minimum_required(VERSION 3.16)

project(Cpkg
    VERSION 2.0.0
    DESCRIPTION "A lightweight C package manager"
    HOMEPAGE_URL "https://github.com/Lemonade-NingYou/cpkg"
    LANGUAGES C)

# Must match CPKG_VERSION in include/openapi.h.
set(CPKG_VERSION "${PROJECT_VERSION}-beta")

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

include(GNUInstallDirs)

# ---------------- Sources ----------------

set(CPKG_SOURCES
    src/main.c
    src/build.c
    src/install.c
    src/remove.c
    src/list.c
    src/manual.c
    src/outerror.c
    src/utils.c)

set(CPKG_HEADERS
    include/openapi.h
    include/outerror.h
    include/utils.h)

add_executable(cpkg ${CPKG_SOURCES} ${CPKG_HEADERS})

target_include_directories(cpkg PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)

set_target_properties(cpkg PROPERTIES
    C_VISIBILITY_PRESET hidden
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

# ---------------- Dependencies ----------------

find_package(PkgConfig REQUIRED)

pkg_check_modules(LIBARCHIVE REQUIRED IMPORTED_TARGET libarchive)
pkg_check_modules(LIBYAML REQUIRED IMPORTED_TARGET yaml-0.1)
pkg_check_modules(OPENSSL REQUIRED IMPORTED_TARGET openssl)

# Some distributions ship the SHA-256 API in libcrypto only.
pkg_check_modules(LIBCRYPTO REQUIRED IMPORTED_TARGET libcrypto)

# cJSON: prefer pkg-config, fall back to a manual search for the library and
# header used by old distributions that ship no cjson.pc.
pkg_check_modules(CJSON QUIET IMPORTED_TARGET libcjson)
if(NOT CJSON_FOUND)
    find_path(CJSON_INCLUDE_DIR NAMES cjson/cJSON.h)
    find_library(CJSON_LIBRARY NAMES cjson)
    if(NOT CJSON_INCLUDE_DIR OR NOT CJSON_LIBRARY)
        message(FATAL_ERROR
            "cJSON was not found. Install libcjson-dev or set "
            "CJSON_INCLUDE_DIR and CJSON_LIBRARY manually.")
    endif()
    set(CJSON_TARGET cjson_fallback)
    add_library(${CJSON_TARGET} UNKNOWN IMPORTED)
    set_target_properties(${CJSON_TARGET} PROPERTIES
        IMPORTED_LOCATION "${CJSON_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${CJSON_INCLUDE_DIR}")
else()
    set(CJSON_TARGET PkgConfig::CJSON)
endif()

target_link_libraries(cpkg PRIVATE
    PkgConfig::LIBARCHIVE
    PkgConfig::LIBYAML
    PkgConfig::OPENSSL
    PkgConfig::LIBCRYPTO
    ${CJSON_TARGET})

# ---------------- Warnings ----------------

option(CPKG_WARNINGS "Build with -Wall -Wextra -Wpedantic" ON)
option(CPKG_WERROR "Treat warnings as errors" OFF)
option(CPKG_ANALYZER "Run the GCC static analyser (-fanalyzer)" OFF)

if(CPKG_WARNINGS AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cpkg PRIVATE -Wall -Wextra -Wpedantic)
    if(CPKG_WERROR)
        target_compile_options(cpkg PRIVATE -Werror)
    endif()
endif()

if(CPKG_ANALYZER)
    if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
        target_compile_options(cpkg PRIVATE -fanalyzer)
    else()
        message(WARNING "CPKG_ANALYZER needs GCC; the option is ignored.")
    endif()
endif()

# ---------------- Installation ----------------

install(TARGETS cpkg
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

# GNUInstallDirs builds CMAKE_INSTALL_DOCDIR from PROJECT_NAME, which would
# yield share/doc/Cpkg; cpkg documents live in share/doc/cpkg.
set(CPKG_DOCDIR "${CMAKE_INSTALL_DATADIR}/doc/cpkg")

install(FILES README.md LICENSE
    DESTINATION ${CPKG_DOCDIR})

install(DIRECTORY docs/
    DESTINATION ${CPKG_DOCDIR}/docs
    FILES_MATCHING PATTERN "*.md")

# ---------------- CPack ----------------

set(CPACK_GENERATOR "DEB;TGZ")
set(CPACK_PACKAGE_NAME "${PROJECT_NAME}")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "${PROJECT_DESCRIPTION}")
set(CPACK_PACKAGE_VENDOR "Lemonade-NingYou")
set(CPACK_PACKAGE_CONTACT "Lemonade-NingYou <https://github.com/Lemonade-NingYou>")
set(CPACK_PACKAGE_HOMEPAGE_URL "${PROJECT_HOMEPAGE_URL}")
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
set(CPACK_DEBIAN_PACKAGE_SECTION "devel")

include(CPack)

# ---------------- Tests ----------------

enable_testing()

find_program(BASH_PROGRAM bash)
if(BASH_PROGRAM AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/run_tests.sh")
    add_test(NAME cpkg-cli
        COMMAND ${BASH_PROGRAM} ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_tests.sh $<TARGET_FILE:cpkg>)
else()
    message(STATUS "tests/run_tests.sh not found or bash missing: no tests registered")
endif()
