# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Zakanto-Commercial
# Zakanto — local-first licensing, cryptographic token verification,
# and hardware-binding SDK.
#
# Copyright (C) 2026 Anshu Gondi
#
# This file is part of Zakanto v0.3.0 and later editions (the
# `zakanto-native/` directory). It is dual-licensed under the GNU
# General Public License v3 (GPLv3) OR the Zakanto Commercial
# License — see LICENSE and COMMERCIAL-LICENSE.md at the repository
# root.

cmake_minimum_required(VERSION 3.20)
project(zakanto_c_consumer LANGUAGES C)

option(ZAKANTO_BUILD_ZIG_LIB "Build libzakanto via zig build before linking" ON)
option(ZAKANTO_SHARED "Link against shared libzakanto instead of static" OFF)
option(ZAKANTO_ENABLE_ENCRYPTER "Pass -Denable-encrypter=true to zig build" OFF)
option(ZAKANTO_STRICT_WARNINGS "Enable strict compiler warnings" ON)
option(ZAKANTO_COPY_DLL_POST_BUILD "Copy zakanto.dll next to the executable on Windows" ON)
option(ZAKANTO_BUILD_EXAMPLES "Build C C-ABI usage example executables" ON)
option(ZAKANTO_SANITIZERS "Enable AddressSanitizer/LeakSanitizer/UBSan on consumer targets" OFF)
option(ZAKANTO_CHECK_C99 "Add a C99 header/ABI compile-check target" OFF)
option(ZAKANTO_CHECK_C11 "Add a C11 header/ABI compile-check target" OFF)
option(ZAKANTO_CHECK_C23 "Add a C23 header/ABI compile-check target" OFF)

set(ZAKANTO_C_STANDARD "11" CACHE STRING "C standard for the consumer executable (99|11|17|23)")
set_property(CACHE ZAKANTO_C_STANDARD PROPERTY STRINGS "99" "11" "17" "23")

set(ZAKANTO_OPTIMIZE "ReleaseFast" CACHE STRING "Zig -Doptimize mode (Debug|ReleaseSafe|ReleaseFast|ReleaseSmall)")
set_property(CACHE ZAKANTO_OPTIMIZE PROPERTY STRINGS "Debug" "ReleaseSafe" "ReleaseFast" "ReleaseSmall")

set(ZAKANTO_PROFILE "release" CACHE STRING "Zig build profile (debug|release)")
set(ZAKANTO_CARGO_TARGET "" CACHE STRING "Optional Cargo TARGET string passed to zig build")
set(ZAKANTO_LIB_PATH "" CACHE FILEPATH "Path to prebuilt libzakanto (static or shared)")
set(ZAKANTO_IMPLIB_PATH "" CACHE FILEPATH "Path to prebuilt Windows import library (zakanto.lib)")
set(ZAKANTO_ZIG_BIN "zig" CACHE STRING "Path to zig executable")

set(ZAKANTO_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../..")
set(ZAKANTO_INCLUDE_DIR "${ZAKANTO_REPO_ROOT}/include")
set(ZAKANTO_INSTALLED_INCLUDE_DIR "${ZAKANTO_REPO_ROOT}/zig-out/include")

if(NOT ZAKANTO_C_STANDARD MATCHES "^(99|11|17|23)$")
  message(FATAL_ERROR "ZAKANTO_C_STANDARD must be one of: 99, 11, 17, 23 (got '${ZAKANTO_C_STANDARD}')")
endif()

if(ZAKANTO_LIB_PATH STREQUAL "")
  if(WIN32)
    if(ZAKANTO_SHARED)
      set(ZAKANTO_DEFAULT_LIB "${ZAKANTO_REPO_ROOT}/zig-out/bin/zakanto.dll")
    else()
      set(ZAKANTO_DEFAULT_LIB "${ZAKANTO_REPO_ROOT}/zig-out/lib/zakanto.lib")
    endif()
  elseif(APPLE)
    if(ZAKANTO_SHARED)
      set(ZAKANTO_DEFAULT_LIB "${ZAKANTO_REPO_ROOT}/zig-out/lib/libzakanto.dylib")
    else()
      set(ZAKANTO_DEFAULT_LIB "${ZAKANTO_REPO_ROOT}/zig-out/lib/libzakanto.a")
    endif()
  else()
    if(ZAKANTO_SHARED)
      set(ZAKANTO_DEFAULT_LIB "${ZAKANTO_REPO_ROOT}/zig-out/lib/libzakanto.so")
    else()
      set(ZAKANTO_DEFAULT_LIB "${ZAKANTO_REPO_ROOT}/zig-out/lib/libzakanto.a")
    endif()
  endif()
  set(ZAKANTO_LIB_PATH "${ZAKANTO_DEFAULT_LIB}")
endif()

if(WIN32 AND ZAKANTO_SHARED AND ZAKANTO_IMPLIB_PATH STREQUAL "")
  set(ZAKANTO_IMPLIB_PATH "${ZAKANTO_REPO_ROOT}/zig-out/lib/zakanto.lib")
endif()

set(ZIG_BUILD_ARGS
    build
    "-Doptimize=${ZAKANTO_OPTIMIZE}"
    "-Dprofile=${ZAKANTO_PROFILE}"
)
if(ZAKANTO_ENABLE_ENCRYPTER)
  list(APPEND ZIG_BUILD_ARGS "-Denable-encrypter=true")
endif()
if(NOT ZAKANTO_CARGO_TARGET STREQUAL "")
  list(APPEND ZIG_BUILD_ARGS "-Dcargo-target=${ZAKANTO_CARGO_TARGET}")
endif()

set(ZIG_BYPRODUCTS
    "${ZAKANTO_LIB_PATH}"
    "${ZAKANTO_INSTALLED_INCLUDE_DIR}/zakanto.h"
)
if(WIN32 AND ZAKANTO_SHARED)
  list(APPEND ZIG_BYPRODUCTS "${ZAKANTO_IMPLIB_PATH}")
endif()

if(ZAKANTO_BUILD_ZIG_LIB)
  add_custom_target(zakanto_zig_build ALL
        COMMAND "${ZAKANTO_ZIG_BIN}" ${ZIG_BUILD_ARGS}
        WORKING_DIRECTORY "${ZAKANTO_REPO_ROOT}"
        BYPRODUCTS ${ZIG_BYPRODUCTS}
        COMMENT "Building Zakanto native core with Zig (${ZAKANTO_OPTIMIZE})"
    )
endif()

function(zakanto_configure_c_target target_name c_std)
  set_target_properties(${target_name} PROPERTIES
      C_STANDARD ${c_std}
      C_STANDARD_REQUIRED ON
      C_EXTENSIONS OFF
  )

  target_include_directories(${target_name} PRIVATE
      "${ZAKANTO_INCLUDE_DIR}"
      "${ZAKANTO_INSTALLED_INCLUDE_DIR}"
  )
  if(ZAKANTO_ENABLE_ENCRYPTER)
    target_compile_definitions(${target_name} PRIVATE ZAKANTO_HAS_ENCRYPTER=1)
  endif()

  if(ZAKANTO_BUILD_ZIG_LIB)
    add_dependencies(${target_name} zakanto_zig_build)
  endif()

  target_link_libraries(${target_name} PRIVATE zakanto::core)

  if(UNIX AND NOT APPLE)
    target_link_libraries(${target_name} PRIVATE pthread dl m c)
  endif()

  if(ZAKANTO_STRICT_WARNINGS)
    if(MSVC)
      target_compile_options(${target_name} PRIVATE /W4 /WX)
    else()
      target_compile_options(${target_name} PRIVATE
              -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror
          )
    endif()
  endif()

  if(ZAKANTO_SANITIZERS)
    if(MSVC)
      target_compile_options(${target_name} PRIVATE /fsanitize=address /fno-omit-frame-pointer)
    else()
      set(ZAKANTO_SAN_FLAGS -fsanitize=address,undefined -fno-omit-frame-pointer)
      target_compile_options(${target_name} PRIVATE ${ZAKANTO_SAN_FLAGS})
      target_link_options(${target_name} PRIVATE ${ZAKANTO_SAN_FLAGS})
    endif()
  endif()

  if(WIN32 AND ZAKANTO_SHARED AND ZAKANTO_COPY_DLL_POST_BUILD)
    add_custom_command(TARGET ${target_name} POST_BUILD
            COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                "${ZAKANTO_LIB_PATH}"
                "$<TARGET_FILE_DIR:${target_name}>"
            COMMENT "Copying zakanto.dll beside ${target_name}"
        )
  endif()
endfunction()

if(ZAKANTO_SHARED)
  add_library(zakanto::core SHARED IMPORTED)
  set_target_properties(zakanto::core PROPERTIES
        IMPORTED_LOCATION "${ZAKANTO_LIB_PATH}"
        INTERFACE_INCLUDE_DIRECTORIES "${ZAKANTO_INCLUDE_DIR}"
    )

  if(WIN32)
    set_target_properties(zakanto::core PROPERTIES
            IMPORTED_IMPLIB "${ZAKANTO_IMPLIB_PATH}"
        )
    if(NOT ZAKANTO_BUILD_ZIG_LIB)
      if(NOT EXISTS "${ZAKANTO_LIB_PATH}")
        message(FATAL_ERROR "ZAKANTO_SHARED=ON requires DLL at '${ZAKANTO_LIB_PATH}'")
      endif()
      if(NOT EXISTS "${ZAKANTO_IMPLIB_PATH}")
        message(FATAL_ERROR "ZAKANTO_SHARED=ON on Windows requires import lib at '${ZAKANTO_IMPLIB_PATH}'")
      endif()
    endif()
  endif()
else()
  add_library(zakanto::core STATIC IMPORTED)
  set_target_properties(zakanto::core PROPERTIES
        IMPORTED_LOCATION "${ZAKANTO_LIB_PATH}"
        INTERFACE_INCLUDE_DIRECTORIES "${ZAKANTO_INCLUDE_DIR}"
    )
endif()

add_executable(zakanto_c_consumer
    main.c
    bench.c
)
zakanto_configure_c_target(zakanto_c_consumer "${ZAKANTO_C_STANDARD}")

if(ZAKANTO_BUILD_EXAMPLES)
  add_executable(zakanto_c_api_tour
      examples/api_tour.c
  )
  zakanto_configure_c_target(zakanto_c_api_tour "${ZAKANTO_C_STANDARD}")
endif()

function(zakanto_add_c_compat_check target_name c_std)
  add_library(${target_name} OBJECT
        main.c
    )
  set_target_properties(${target_name} PROPERTIES
        C_STANDARD ${c_std}
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
    )
  target_include_directories(${target_name} PRIVATE
        "${ZAKANTO_INCLUDE_DIR}"
        "${ZAKANTO_INSTALLED_INCLUDE_DIR}"
    )
  if(ZAKANTO_ENABLE_ENCRYPTER)
    target_compile_definitions(${target_name} PRIVATE ZAKANTO_HAS_ENCRYPTER=1)
  endif()
  if(ZAKANTO_BUILD_ZIG_LIB)
    add_dependencies(${target_name} zakanto_zig_build)
  endif()
  if(ZAKANTO_STRICT_WARNINGS)
    if(MSVC)
      target_compile_options(${target_name} PRIVATE /W4 /WX)
    else()
      target_compile_options(${target_name} PRIVATE
                -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror
            )
    endif()
  endif()
  if(ZAKANTO_SANITIZERS)
    if(MSVC)
      target_compile_options(${target_name} PRIVATE /fsanitize=address /fno-omit-frame-pointer)
    else()
      target_compile_options(${target_name} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    endif()
  endif()
endfunction()

if(ZAKANTO_CHECK_C99)
  zakanto_add_c_compat_check(zakanto_c99_compat 99)
endif()

if(ZAKANTO_CHECK_C11)
  zakanto_add_c_compat_check(zakanto_c11_compat 11)
endif()

if(ZAKANTO_CHECK_C23)
  zakanto_add_c_compat_check(zakanto_c23_compat 23)
endif()
