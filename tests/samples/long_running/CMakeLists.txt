# Copyright 2026 Morse Micro
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

set(APPLICATION_CONFIG_DIR ${CMAKE_CURRENT_LIST_DIR}/../../../samples/long_running)
set(KCONFIG_ROOT ${APPLICATION_CONFIG_DIR}/Kconfig)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(long_running_test)

include(${APPLICATION_CONFIG_DIR}/CMakeLists.txt)
